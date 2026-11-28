// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"net/netip"
	"testing"

	"github.com/PikoSystem/pikoprobe/internal/proto"
)

func TestCheckAddr(t *testing.T) {
	p := Default()
	cases := map[string]bool{
		"1.1.1.1":              true,
		"8.8.8.8":              true,
		"2606:4700:4700::1111": true,
		"10.0.0.1":             false,
		"172.16.5.4":           false,
		"192.168.1.1":          false,
		"100.64.0.1":           false,
		"127.0.0.1":            false,
		"169.254.169.254":      false,
		"0.0.0.0":              false,
		"224.0.0.1":            false,
		"255.255.255.255":      false,
		"192.0.2.1":            false,
		"::1":                  false,
		"fe80::1":              false,
		"fd00::1":              false,
		"ff02::1":              false,
		"2001:db8::1":          false,
		"::ffff:10.0.0.1":      false,
		"::ffff:1.1.1.1":       true,
		"2002:a00:1::1":        false,
		"2001:0:4136:e378::1":  false,
	}
	for s, want := range cases {
		err := p.CheckAddr(netip.MustParseAddr(s))
		if (err == nil) != want {
			t.Errorf("%s: allowed=%v, want %v (err %v)", s, err == nil, want, err)
		}
	}

	priv := Default()
	priv.AllowPrivate = true
	for _, s := range []string{"10.0.0.1", "127.0.0.1", "fd00::1"} {
		if err := priv.CheckAddr(netip.MustParseAddr(s)); err != nil {
			t.Errorf("AllowPrivate: %s refused: %v", s, err)
		}
	}
	for _, s := range []string{"169.254.169.254", "224.0.0.1"} {
		if err := priv.CheckAddr(netip.MustParseAddr(s)); err == nil {
			t.Errorf("AllowPrivate: %s allowed", s)
		}
	}
}

func TestValidate(t *testing.T) {
	p := Default()
	ok := []proto.Measurement{
		{ID: "a", Kind: proto.KindPing, Target: "1.1.1.1", Interval: 60, Count: 5, Timeout: 2},
		{ID: "b", Kind: proto.KindPing, Target: "example.com", Interval: 60, Count: 1, Timeout: 2},
		{ID: "c", Kind: proto.KindTCP, Target: "example.com", Port: 443, Interval: 60, Timeout: 5},
		{ID: "d", Kind: proto.KindDNS, Target: "1.1.1.1", Query: "example.com", QType: "AAAA", Interval: 300, Timeout: 5},
		{ID: "e", Kind: proto.KindHTTP, Target: "https://example.com/health", Interval: 300, Timeout: 10},
	}
	for _, m := range ok {
		if err := p.Validate(m); err != nil {
			t.Errorf("%s: unexpected error %v", m.ID, err)
		}
	}
	bad := []proto.Measurement{
		{ID: "interval", Kind: proto.KindPing, Target: "1.1.1.1", Interval: 5, Count: 5, Timeout: 2},
		{ID: "count", Kind: proto.KindPing, Target: "1.1.1.1", Interval: 60, Count: 50, Timeout: 2},
		{ID: "private", Kind: proto.KindPing, Target: "10.1.1.1", Interval: 60, Count: 5, Timeout: 2},
		{ID: "localhost", Kind: proto.KindPing, Target: "localhost", Interval: 60, Count: 5, Timeout: 2},
		{ID: "port", Kind: proto.KindTCP, Target: "example.com", Port: 25, Interval: 60, Timeout: 5},
		{ID: "dnsname", Kind: proto.KindDNS, Target: "dns.google", Query: "example.com", QType: "A", Interval: 300, Timeout: 5},
		{ID: "qtype", Kind: proto.KindDNS, Target: "1.1.1.1", Query: "example.com", QType: "ANY", Interval: 300, Timeout: 5},
		{ID: "scheme", Kind: proto.KindHTTP, Target: "ftp://example.com/", Interval: 300, Timeout: 10},
		{ID: "creds", Kind: proto.KindHTTP, Target: "https://u:p@example.com/", Interval: 300, Timeout: 10},
		{ID: "httpport", Kind: proto.KindHTTP, Target: "http://example.com:6379/", Interval: 300, Timeout: 10},
		{ID: "metadata", Kind: proto.KindHTTP, Target: "http://169.254.169.254/latest/", Interval: 300, Timeout: 10},
		{ID: "kind", Kind: "exec", Target: "1.1.1.1", Interval: 60, Timeout: 2},
	}
	for _, m := range bad {
		if err := p.Validate(m); err == nil {
			t.Errorf("%s: accepted", m.ID)
		}
	}
}

func TestDialControl(t *testing.T) {
	ctl := Default().DialControl()
	if err := ctl("tcp4", "1.1.1.1:443", nil); err != nil {
		t.Errorf("public 443 refused: %v", err)
	}
	if err := ctl("tcp4", "1.1.1.1:25", nil); err == nil {
		t.Error("port 25 allowed")
	}
	if err := ctl("tcp4", "10.0.0.1:443", nil); err == nil {
		t.Error("private address allowed")
	}
	if err := ctl("udp4", "1.1.1.1:53", nil); err != nil {
		t.Errorf("udp 53 refused: %v", err)
	}
}
