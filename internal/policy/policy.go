// SPDX-License-Identifier: Apache-2.0

// Package policy decides which measurements and targets are allowed.
//
// The same rules run in three places: in the controller before it signs a
// schedule, in the agent before a measurement runs, and in the agent's
// dialer after DNS resolution, so a hostname cannot be used to reach a
// blocked address.
package policy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"

	"github.com/PikoSystem/pikoprobe/internal/proto"
)

// Limits on measurement parameters.
const (
	MinInterval  = 30
	MaxInterval  = 3600
	MaxTimeout   = 30
	MaxPingCount = 10
	MaxTargetLen = 2048
)

// DefaultPorts are the TCP ports that tcp and http measurements may use.
var DefaultPorts = []int{22, 53, 80, 443, 853, 8080, 8443}

// QTypes are the DNS query types the agent supports.
var QTypes = map[string]uint16{"A": 1, "NS": 2, "MX": 15, "TXT": 16, "AAAA": 28}

// Errors returned for blocked addresses.
var (
	ErrBlocked = errors.New("address is in a blocked range")
	ErrPrivate = errors.New("address is private or loopback")
)

// Policy holds the target rules.
type Policy struct {
	// AllowPrivate permits RFC 1918, CGNAT, unique local and loopback
	// addresses. Use it only for private deployments and tests.
	AllowPrivate bool
	// Ports are the allowed TCP ports for tcp and http measurements.
	Ports map[int]bool
}

// Default returns the policy used unless the operator changes it.
func Default() Policy {
	p := Policy{Ports: map[int]bool{}}
	for _, port := range DefaultPorts {
		p.Ports[port] = true
	}
	return p
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Ranges that are never measured: documentation, benchmarking, reserved,
// 6to4 and Teredo (which can embed other addresses), and similar.
var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
}

// CheckAddr reports whether a may be measured.
func (p Policy) CheckAddr(a netip.Addr) error {
	a = a.Unmap().WithZone("")
	if !a.IsValid() {
		return errors.New("invalid address")
	}
	if a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
		return ErrBlocked
	}
	if a.IsLoopback() || a.IsPrivate() || cgnat.Contains(a) {
		if p.AllowPrivate {
			return nil
		}
		return ErrPrivate
	}
	for _, r := range reserved {
		if r.Contains(a) {
			return ErrBlocked
		}
	}
	return nil
}

// PortAllowed reports whether a TCP port may be used.
func (p Policy) PortAllowed(port int) bool { return p.Ports[port] }

// ValidHostname reports whether h is a syntactically valid DNS name.
func ValidHostname(h string) bool {
	h = strings.TrimSuffix(h, ".")
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// checkHost accepts an IP literal allowed by the policy or a valid hostname.
// Hostnames are checked again after resolution by the dialer.
func (p Policy) checkHost(h string) error {
	if a, err := netip.ParseAddr(h); err == nil {
		return p.CheckAddr(a)
	}
	if !ValidHostname(h) {
		return fmt.Errorf("invalid host %q", h)
	}
	if strings.EqualFold(strings.TrimSuffix(h, "."), "localhost") && !p.AllowPrivate {
		return ErrPrivate
	}
	return nil
}

// Validate checks a measurement definition against the policy.
func (p Policy) Validate(m proto.Measurement) error {
	if m.ID == "" || len(m.ID) > 128 {
		return errors.New("invalid measurement id")
	}
	if m.Interval < MinInterval || m.Interval > MaxInterval {
		return fmt.Errorf("interval must be %d to %d seconds", MinInterval, MaxInterval)
	}
	if m.Timeout < 1 || m.Timeout > MaxTimeout {
		return fmt.Errorf("timeout must be 1 to %d seconds", MaxTimeout)
	}
	if len(m.Target) == 0 || len(m.Target) > MaxTargetLen {
		return errors.New("invalid target")
	}
	switch m.Kind {
	case proto.KindPing:
		if m.Count < 1 || m.Count > MaxPingCount {
			return fmt.Errorf("ping count must be 1 to %d", MaxPingCount)
		}
		return p.checkHost(m.Target)
	case proto.KindTCP:
		if !p.PortAllowed(m.Port) {
			return fmt.Errorf("port %d is not allowed", m.Port)
		}
		return p.checkHost(m.Target)
	case proto.KindDNS:
		a, err := netip.ParseAddr(m.Target)
		if err != nil {
			return errors.New("dns target must be the resolver's IP address")
		}
		if err := p.CheckAddr(a); err != nil {
			return err
		}
		if !ValidHostname(m.Query) {
			return fmt.Errorf("invalid dns query name %q", m.Query)
		}
		if _, ok := QTypes[strings.ToUpper(m.QType)]; !ok {
			return fmt.Errorf("unsupported dns query type %q", m.QType)
		}
		return nil
	case proto.KindHTTP:
		u, err := url.Parse(m.Target)
		if err != nil {
			return fmt.Errorf("invalid url: %w", err)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return errors.New("url scheme must be http or https")
		}
		if u.User != nil {
			return errors.New("credentials in the url are not allowed")
		}
		port := 80
		if u.Scheme == "https" {
			port = 443
		}
		if ps := u.Port(); ps != "" {
			if port, err = strconv.Atoi(ps); err != nil {
				return errors.New("invalid port")
			}
		}
		if !p.PortAllowed(port) {
			return fmt.Errorf("port %d is not allowed", port)
		}
		return p.checkHost(u.Hostname())
	}
	return fmt.Errorf("unknown measurement kind %q", m.Kind)
}

// DialControl returns a net.Dialer Control function that refuses
// connections to addresses or TCP ports the policy does not allow.
func (p Policy) DialControl() func(network, address string, c syscall.RawConn) error {
	return func(network, address string, _ syscall.RawConn) error {
		host, portStr, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		a, err := netip.ParseAddr(host)
		if err != nil {
			return err
		}
		if err := p.CheckAddr(a); err != nil {
			return fmt.Errorf("%s: %w", host, err)
		}
		if strings.HasPrefix(network, "tcp") {
			port, _ := strconv.Atoi(portStr)
			if !p.PortAllowed(port) {
				return fmt.Errorf("port %d is not allowed", port)
			}
		}
		return nil
	}
}
