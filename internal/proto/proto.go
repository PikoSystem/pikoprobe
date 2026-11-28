// SPDX-License-Identifier: Apache-2.0

// Package proto defines the messages exchanged between the PikoProbe agent
// and controller, and the Ed25519 signatures that protect them.
//
// Agents authenticate every request by signing it with their own key.
// The controller signs every measurement schedule with its key, which the
// agent pins at enrollment. An agent never runs an unsigned schedule.
package proto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// Version is the PikoProbe software and protocol version.
const Version = "0.1.0"

// HTTP headers used to authenticate agent requests.
const (
	HeaderProbeID   = "X-PikoProbe-ID"
	HeaderTimestamp = "X-PikoProbe-Timestamp"
	HeaderSignature = "X-PikoProbe-Signature"
	HeaderVersion   = "X-PikoProbe-Version"
)

// MaxClockSkew is how far a request timestamp may be from the receiver's clock.
const MaxClockSkew = 5 * time.Minute

// Kind is a measurement type.
type Kind string

// Measurement types supported by the agent.
const (
	KindPing Kind = "ping"
	KindTCP  Kind = "tcp"
	KindDNS  Kind = "dns"
	KindHTTP Kind = "http"
)

// Valid reports whether k is a known measurement type.
func (k Kind) Valid() bool {
	switch k {
	case KindPing, KindTCP, KindDNS, KindHTTP:
		return true
	}
	return false
}

// Measurement is one typed, validated measurement definition. The agent
// understands nothing else: there is no way to send it a command.
type Measurement struct {
	ID       string `json:"id"`
	Kind     Kind   `json:"kind"`
	Target   string `json:"target"`          // host or IP; resolver IP for dns; URL for http
	Port     int    `json:"port,omitempty"`  // tcp only
	Query    string `json:"query,omitempty"` // dns only: name to resolve
	QType    string `json:"qtype,omitempty"` // dns only: A, AAAA, NS, MX or TXT
	Interval int    `json:"interval"`        // seconds between runs
	Count    int    `json:"count,omitempty"` // ping only: packets per run
	Timeout  int    `json:"timeout"`         // seconds
}

// Schedule is the full list of measurements one probe should run.
type Schedule struct {
	ProbeID      string        `json:"probe_id"`
	IssuedAt     int64         `json:"issued_at"`
	ExpiresAt    int64         `json:"expires_at"`
	Measurements []Measurement `json:"measurements"`
}

// Signed carries a JSON payload and the controller's signature over it.
type Signed struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// Result is the outcome of one measurement run. Every kind fills Sent and
// Received so that loss can be computed the same way for all of them; for
// tcp, dns and http a run is one attempt. RTT fields are in milliseconds.
type Result struct {
	MID       string  `json:"mid"`
	Kind      Kind    `json:"kind"`
	Target    string  `json:"target"`
	Time      int64   `json:"ts"` // Unix milliseconds, start of the run
	OK        bool    `json:"ok"`
	Sent      int     `json:"sent"`
	Received  int     `json:"received"`
	RTTMin    float64 `json:"rtt_min,omitempty"`
	RTTAvg    float64 `json:"rtt_avg,omitempty"`
	RTTMax    float64 `json:"rtt_max,omitempty"`
	DNSMs     float64 `json:"dns_ms,omitempty"`
	ConnectMs float64 `json:"connect_ms,omitempty"`
	TLSMs     float64 `json:"tls_ms,omitempty"`
	TTFBMs    float64 `json:"ttfb_ms,omitempty"`
	Status    int     `json:"status,omitempty"` // HTTP status, or DNS rcode
	Error     string  `json:"error,omitempty"`
}

// ResultBatch is what an agent uploads. BatchID lets the controller drop
// duplicates when an agent retries after a lost response.
type ResultBatch struct {
	BatchID string   `json:"batch_id"`
	Load1   float64  `json:"load1"`
	Results []Result `json:"results"`
}

// EnrollRequest registers a new probe with a one-time token.
type EnrollRequest struct {
	Token     string `json:"token"`
	Name      string `json:"name"`
	PublicKey []byte `json:"public_key"`
	Version   string `json:"version"`
	City      string `json:"city,omitempty"`
	Country   string `json:"country,omitempty"`
	Provider  string `json:"provider,omitempty"`
}

// EnrollResponse returns the probe ID and the controller key to pin.
type EnrollResponse struct {
	ProbeID       string `json:"probe_id"`
	ControllerKey []byte `json:"controller_key"`
}

// Domain separation, so a signature for one purpose is never valid for another.
const (
	scheduleContext = "pikoprobe-schedule-v1\n"
	requestContext  = "pikoprobe-request-v1\n"
)

// Errors returned by the verify functions.
var (
	ErrBadSignature = errors.New("bad signature")
	ErrExpired      = errors.New("schedule expired")
	ErrWrongProbe   = errors.New("schedule is for another probe")
)

func withContext(prefix string, b []byte) []byte {
	out := make([]byte, 0, len(prefix)+len(b))
	out = append(out, prefix...)
	return append(out, b...)
}

// SignSchedule encodes and signs a schedule.
func SignSchedule(key ed25519.PrivateKey, s Schedule) (Signed, error) {
	payload, err := json.Marshal(s)
	if err != nil {
		return Signed{}, err
	}
	return Signed{Payload: payload, Signature: ed25519.Sign(key, withContext(scheduleContext, payload))}, nil
}

// VerifySchedule checks the signature, the probe ID and the expiry time,
// and returns the decoded schedule.
func VerifySchedule(pub ed25519.PublicKey, sg Signed, probeID string, now time.Time) (Schedule, error) {
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, withContext(scheduleContext, sg.Payload), sg.Signature) {
		return Schedule{}, ErrBadSignature
	}
	var s Schedule
	if err := json.Unmarshal(sg.Payload, &s); err != nil {
		return Schedule{}, fmt.Errorf("decode schedule: %w", err)
	}
	if s.ProbeID != probeID {
		return Schedule{}, ErrWrongProbe
	}
	if now.Unix() > s.ExpiresAt {
		return Schedule{}, ErrExpired
	}
	return s, nil
}

func requestMessage(method, path string, ts int64, body []byte) []byte {
	sum := sha256.Sum256(body)
	var b bytes.Buffer
	b.WriteString(requestContext)
	b.WriteString(method)
	b.WriteByte('\n')
	b.WriteString(path)
	b.WriteByte('\n')
	b.WriteString(strconv.FormatInt(ts, 10))
	b.WriteByte('\n')
	b.WriteString(hex.EncodeToString(sum[:]))
	return b.Bytes()
}

// SignRequest returns the signature header value for an agent request.
func SignRequest(key ed25519.PrivateKey, method, path string, ts int64, body []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, requestMessage(method, path, ts, body)))
}

// VerifyRequest checks an agent request signature and its timestamp.
func VerifyRequest(pub ed25519.PublicKey, method, path, tsHeader, sigHeader string, body []byte, now time.Time) error {
	ts, err := strconv.ParseInt(tsHeader, 10, 64)
	if err != nil {
		return errors.New("bad timestamp")
	}
	if d := now.Sub(time.Unix(ts, 0)); d > MaxClockSkew || d < -MaxClockSkew {
		return errors.New("timestamp outside the allowed clock skew")
	}
	sig, err := base64.StdEncoding.DecodeString(sigHeader)
	if err != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, requestMessage(method, path, ts, body), sig) {
		return ErrBadSignature
	}
	return nil
}
