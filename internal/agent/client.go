// SPDX-License-Identifier: Apache-2.0

// Package agent implements the PikoProbe agent: enrollment, signed requests
// to the controller, the measurement scheduler and the on-disk result spool.
package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/PikoSystem/pikoprobe/internal/proto"
)

// StatusError is returned when the controller answers with an error status.
type StatusError struct {
	Code int
	Body string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("controller returned %d: %s", e.Code, e.Body)
}

// Permanent reports whether retrying the same request cannot succeed.
func (e *StatusError) Permanent() bool {
	return e.Code >= 400 && e.Code < 500 && e.Code != http.StatusTooManyRequests && e.Code != http.StatusRequestTimeout
}

// NewHTTPClient returns an HTTP client for talking to the controller. If
// caFile is set, only that CA is trusted.
func NewHTTPClient(caFile string) (*http.Client, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("no certificates found in " + caFile)
		}
		cfg.RootCAs = pool
	}
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: cfg, ForceAttemptHTTP2: true},
	}, nil
}

func readError(resp *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return &StatusError{Code: resp.StatusCode, Body: strings.TrimSpace(string(b))}
}

// Enroll registers a new probe with a one-time token.
func Enroll(ctx context.Context, hc *http.Client, baseURL string, req proto.EnrollRequest) (proto.EnrollResponse, error) {
	var out proto.EnrollResponse
	body, err := json.Marshal(req)
	if err != nil {
		return out, err
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/v1/enroll", bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	hr.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(hr)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return out, readError(resp)
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return out, err
	}
	if len(out.ControllerKey) != ed25519.PublicKeySize || out.ProbeID == "" {
		return out, errors.New("invalid enrollment response")
	}
	return out, nil
}

// Client sends signed requests on behalf of an enrolled probe.
type Client struct {
	HTTP  *http.Client
	State *State
	Now   func() time.Time
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.State.ControllerURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	ts := c.now().Unix()
	req.Header.Set(proto.HeaderProbeID, c.State.ProbeID)
	req.Header.Set(proto.HeaderTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(proto.HeaderSignature, proto.SignRequest(c.State.PrivateKey, method, path, ts, body))
	req.Header.Set(proto.HeaderVersion, proto.Version)
	req.Header.Set("User-Agent", "pikoprobe-agent/"+proto.Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return readError(resp)
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out)
}

// Schedule fetches and verifies the probe's current schedule.
func (c *Client) Schedule(ctx context.Context) (proto.Schedule, error) {
	var sg proto.Signed
	if err := c.do(ctx, http.MethodGet, "/v1/agent/schedule", nil, &sg); err != nil {
		return proto.Schedule{}, err
	}
	return proto.VerifySchedule(c.State.ControllerKey, sg, c.State.ProbeID, c.now())
}

// SendResults uploads one batch.
func (c *Client) SendResults(ctx context.Context, b proto.ResultBatch) error {
	body, err := json.Marshal(b)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, "/v1/agent/results", body, nil)
}
