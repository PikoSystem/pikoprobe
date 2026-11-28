// SPDX-License-Identifier: Apache-2.0

package measure

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"testing"

	"github.com/PikoSystem/pikoprobe/internal/policy"
	"github.com/PikoSystem/pikoprobe/internal/proto"
)

// localRunner allows loopback and the given ports, for tests only.
func localRunner(ports ...int) Runner {
	p := policy.Default()
	p.AllowPrivate = true
	for _, port := range ports {
		p.Ports[port] = true
	}
	return Runner{Policy: p}
}

func portOf(t *testing.T, addr string) int {
	_, ps, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(ps)
	return port
}

func TestTCP(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := portOf(t, ln.Addr().String())
	m := proto.Measurement{ID: "t", Kind: proto.KindTCP, Target: "127.0.0.1", Port: port, Interval: 60, Timeout: 2}
	res := localRunner(port).Run(context.Background(), m)
	if !res.OK || res.Received != 1 || res.ConnectMs <= 0 {
		t.Fatalf("tcp: %+v", res)
	}

	// The default policy refuses loopback, at validation time.
	res = Runner{Policy: policy.Default()}.Run(context.Background(), m)
	if res.OK || res.Error == "" {
		t.Fatalf("loopback allowed by default policy: %+v", res)
	}
}

func TestHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://169.254.169.254/", http.StatusFound)
			return
		}
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port := portOf(t, u.Host)
	r := localRunner(port)

	res := r.Run(context.Background(), proto.Measurement{ID: "h", Kind: proto.KindHTTP, Target: srv.URL + "/", Interval: 60, Timeout: 5})
	if !res.OK || res.Status != 200 || res.RTTAvg <= 0 {
		t.Fatalf("http: %+v", res)
	}
	res = r.Run(context.Background(), proto.Measurement{ID: "h", Kind: proto.KindHTTP, Target: srv.URL + "/missing", Interval: 60, Timeout: 5})
	if res.OK || res.Status != 404 {
		t.Fatalf("http 404: %+v", res)
	}
	// Redirects are reported, not followed.
	res = r.Run(context.Background(), proto.Measurement{ID: "h", Kind: proto.KindHTTP, Target: srv.URL + "/redirect", Interval: 60, Timeout: 5})
	if !res.OK || res.Status != 302 {
		t.Fatalf("http redirect: %+v", res)
	}
}

func TestDNSQuery(t *testing.T) {
	q, err := buildQuery(0x1234, "example.com", 28)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 28, 0, 1}
	if string(q) != string(want) {
		t.Fatalf("query bytes:\n got %v\nwant %v", q, want)
	}
}

// TestDNSLocal needs port 53 on loopback, so it runs only as root.
func TestDNSLocal(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to bind port 53")
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:53")
	if err != nil {
		t.Skip("port 53 busy:", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := append([]byte(nil), buf[:n]...)
			resp[2] |= 0x80 // response
			resp[3] = 3     // NXDOMAIN
			binary.BigEndian.PutUint16(resp[6:], 0)
			pc.WriteTo(resp, addr)
		}
	}()
	res := localRunner().Run(context.Background(), proto.Measurement{ID: "d", Kind: proto.KindDNS, Target: "127.0.0.1", Query: "nope.example", QType: "A", Interval: 60, Timeout: 2})
	if res.OK || res.Received != 1 || res.Status != 3 || res.Error != "NXDOMAIN" {
		t.Fatalf("dns: %+v", res)
	}
}

// TestPingLoopback needs ICMP permission: root, CAP_NET_RAW or ping_group_range.
func TestPingLoopback(t *testing.T) {
	c, _, err := listenICMP(false)
	if err != nil {
		t.Skip("no ICMP permission:", err)
	}
	c.Close()
	res := localRunner().Run(context.Background(), proto.Measurement{ID: "p", Kind: proto.KindPing, Target: "127.0.0.1", Count: 3, Interval: 60, Timeout: 2})
	if !res.OK || res.Received != 3 || res.Sent != 3 {
		t.Fatalf("ping: %+v", res)
	}
}
