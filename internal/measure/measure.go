// SPDX-License-Identifier: Apache-2.0

// Package measure runs single measurements: ICMP ping, TCP connect, DNS
// query and HTTP(S) request timing. Every measurement is checked against the
// policy first, and every connection is checked again after DNS resolution.
package measure

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/PikoSystem/pikoprobe/internal/policy"
	"github.com/PikoSystem/pikoprobe/internal/proto"
)

// pingGap is the time between ping packets in one run.
const pingGap = 200 * time.Millisecond

// Runner runs measurements under a policy.
type Runner struct {
	Policy    policy.Policy
	UserAgent string
}

func (r Runner) userAgent() string {
	if r.UserAgent != "" {
		return r.UserAgent
	}
	return "PikoProbe/" + proto.Version + " (+https://github.com/PikoSystem/pikoprobe)"
}

func (r Runner) dialer() *net.Dialer {
	return &net.Dialer{Control: r.Policy.DialControl()}
}

// Run executes one measurement and always returns a result; failures are
// reported in Result.Error.
func (r Runner) Run(ctx context.Context, m proto.Measurement) proto.Result {
	start := time.Now()
	res := proto.Result{MID: m.ID, Kind: m.Kind, Target: m.Target, Time: start.UnixMilli(), Sent: 1}
	if err := r.Policy.Validate(m); err != nil {
		res.Error = "policy: " + err.Error()
		return res
	}
	budget := time.Duration(m.Timeout) * time.Second
	if m.Kind == proto.KindPing {
		budget += time.Duration(m.Count) * pingGap
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	switch m.Kind {
	case proto.KindPing:
		r.ping(ctx, m, &res)
	case proto.KindTCP:
		r.tcp(ctx, m, &res)
	case proto.KindDNS:
		r.dns(ctx, m, &res)
	case proto.KindHTTP:
		r.http(ctx, m, &res)
	}
	return res
}

// resolve returns the address to measure: the literal IP, or the first
// resolved address the policy allows, preferring IPv4.
func (r Runner) resolve(ctx context.Context, host string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap(), r.Policy.CheckAddr(a)
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("resolve %s: %w", host, cleanErr(err))
	}
	var v6 netip.Addr
	var lastErr error = errors.New("no addresses")
	for _, a := range addrs {
		a = a.Unmap()
		if err := r.Policy.CheckAddr(a); err != nil {
			lastErr = err
			continue
		}
		if a.Is4() {
			return a, nil
		}
		if !v6.IsValid() {
			v6 = a
		}
	}
	if v6.IsValid() {
		return v6, nil
	}
	return netip.Addr{}, fmt.Errorf("resolve %s: %w", host, lastErr)
}

func ms(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000
}

func setRTT(res *proto.Result, v float64) {
	res.RTTMin, res.RTTAvg, res.RTTMax = v, v, v
}

// cleanErr shortens network errors for storage.
func cleanErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("timeout")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return errors.New("timeout")
	}
	return err
}

func errString(err error) string {
	s := cleanErr(err).Error()
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
