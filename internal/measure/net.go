// SPDX-License-Identifier: Apache-2.0

package measure

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/PikoSystem/pikoprobe/internal/policy"
	"github.com/PikoSystem/pikoprobe/internal/proto"
)

func (r Runner) tcp(ctx context.Context, m proto.Measurement, res *proto.Result) {
	addr, err := r.resolve(ctx, m.Target)
	if err != nil {
		res.Error = errString(err)
		return
	}
	start := time.Now()
	c, err := r.dialer().DialContext(ctx, "tcp", netip.AddrPortFrom(addr, uint16(m.Port)).String())
	if err != nil {
		res.Error = errString(err)
		return
	}
	d := ms(time.Since(start))
	c.Close()
	res.OK, res.Received, res.ConnectMs = true, 1, d
	setRTT(res, d)
}

var rcodes = map[int]string{1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}

func buildQuery(id uint16, name string, qtype uint16) ([]byte, error) {
	b := make([]byte, 12, 300)
	binary.BigEndian.PutUint16(b[0:], id)
	b[2] = 0x01                          // recursion desired
	binary.BigEndian.PutUint16(b[4:], 1) // one question
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, errors.New("invalid name")
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	return append(b, 0, byte(qtype>>8), byte(qtype), 0, 1), nil
}

// dns sends one UDP query to the resolver and times the answer. Status holds
// the DNS rcode; OK means NOERROR.
func (r Runner) dns(ctx context.Context, m proto.Measurement, res *proto.Result) {
	server, err := netip.ParseAddr(m.Target)
	if err != nil {
		res.Error = errString(err)
		return
	}
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		res.Error = errString(err)
		return
	}
	id := binary.BigEndian.Uint16(idb[:])
	q, err := buildQuery(id, m.Query, policy.QTypes[strings.ToUpper(m.QType)])
	if err != nil {
		res.Error = errString(err)
		return
	}
	conn, err := r.dialer().DialContext(ctx, "udp", netip.AddrPortFrom(server.Unmap(), 53).String())
	if err != nil {
		res.Error = errString(err)
		return
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	start := time.Now()
	if _, err := conn.Write(q); err != nil {
		res.Error = errString(err)
		return
	}
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			res.Error = errString(err)
			return
		}
		if n < 12 || binary.BigEndian.Uint16(buf) != id || buf[2]&0x80 == 0 {
			continue
		}
		d := ms(time.Since(start))
		rcode := int(buf[3] & 0x0f)
		res.Received, res.Status = 1, rcode
		setRTT(res, d)
		if rcode == 0 {
			res.OK = true
		} else if name, ok := rcodes[rcode]; ok {
			res.Error = name
		} else {
			res.Error = fmt.Sprintf("rcode %d", rcode)
		}
		return
	}
}

// http times one GET request. Redirects are not followed and at most 1 MiB
// of the body is read; the body is never stored. OK means a status below 400.
func (r Runner) http(ctx context.Context, m proto.Measurement, res *proto.Result) {
	// Trace callbacks can run on other goroutines, also after Do returns for
	// a losing dual-stack dial, so they only touch t under mu.
	var mu sync.Mutex
	var t struct {
		dnsStart, connStart, tlsStart, reqStart time.Time
		dns, connect, tls, ttfb                 float64
	}
	trace := &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { mu.Lock(); t.dnsStart = time.Now(); mu.Unlock() },
		DNSDone: func(httptrace.DNSDoneInfo) {
			mu.Lock()
			if !t.dnsStart.IsZero() {
				t.dns = ms(time.Since(t.dnsStart))
			}
			mu.Unlock()
		},
		ConnectStart: func(string, string) {
			mu.Lock()
			if t.connStart.IsZero() {
				t.connStart = time.Now()
			}
			mu.Unlock()
		},
		ConnectDone: func(_, _ string, err error) {
			mu.Lock()
			if err == nil && t.connect == 0 && !t.connStart.IsZero() {
				t.connect = ms(time.Since(t.connStart))
			}
			mu.Unlock()
		},
		TLSHandshakeStart: func() { mu.Lock(); t.tlsStart = time.Now(); mu.Unlock() },
		TLSHandshakeDone: func(tls.ConnectionState, error) {
			mu.Lock()
			if !t.tlsStart.IsZero() {
				t.tls = ms(time.Since(t.tlsStart))
			}
			mu.Unlock()
		},
		GotFirstResponseByte: func() { mu.Lock(); t.ttfb = ms(time.Since(t.reqStart)); mu.Unlock() },
	}
	tr := &http.Transport{
		Proxy:                  nil,
		DialContext:            r.dialer().DialContext,
		ForceAttemptHTTP2:      true,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, m.Target, nil)
	if err != nil {
		res.Error = errString(err)
		return
	}
	req.Header.Set("User-Agent", r.userAgent())
	mu.Lock()
	t.reqStart = time.Now()
	start := t.reqStart
	mu.Unlock()
	resp, err := client.Do(req)
	var total float64
	if err == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		total = ms(time.Since(start))
	}

	mu.Lock()
	res.DNSMs, res.ConnectMs, res.TLSMs, res.TTFBMs = t.dns, t.connect, t.tls, t.ttfb
	mu.Unlock()
	if err != nil {
		res.Error = errString(err)
		return
	}
	res.Received, res.Status = 1, resp.StatusCode
	setRTT(res, total)
	if resp.StatusCode < 400 {
		res.OK = true
	} else {
		res.Error = resp.Status
	}
}
