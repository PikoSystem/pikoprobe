// SPDX-License-Identifier: Apache-2.0

//go:build linux

package measure

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/PikoSystem/pikoprobe/internal/proto"
)

// listenICMP opens an unprivileged ICMP socket when the kernel allows it
// (net.ipv4.ping_group_range), and falls back to a raw socket, which needs
// CAP_NET_RAW. The bool reports whether the socket is datagram-oriented.
func listenICMP(v6 bool) (net.PacketConn, bool, error) {
	family, protocol, network, laddr := syscall.AF_INET, syscall.IPPROTO_ICMP, "ip4:icmp", "0.0.0.0"
	var sa syscall.Sockaddr = &syscall.SockaddrInet4{}
	if v6 {
		family, protocol, network, laddr = syscall.AF_INET6, syscall.IPPROTO_ICMPV6, "ip6:ipv6-icmp", "::"
		sa = &syscall.SockaddrInet6{}
	}
	if s, err := syscall.Socket(family, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, protocol); err == nil {
		if err := syscall.Bind(s, sa); err != nil {
			syscall.Close(s)
		} else {
			f := os.NewFile(uintptr(s), "icmp")
			c, err := net.FilePacketConn(f)
			f.Close()
			if err == nil {
				return c, true, nil
			}
		}
	}
	c, err := net.ListenPacket(network, laddr)
	return c, false, err
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func echoRequest(v6 bool, id, seq int, token []byte) []byte {
	b := make([]byte, 8+len(token))
	b[0] = 8
	if v6 {
		b[0] = 128
	}
	binary.BigEndian.PutUint16(b[4:], uint16(id))
	binary.BigEndian.PutUint16(b[6:], uint16(seq))
	copy(b[8:], token)
	if !v6 { // the kernel fills in the ICMPv6 checksum
		binary.BigEndian.PutUint16(b[2:], checksum(b))
	}
	return b
}

// parseEchoReply returns the sequence number of an echo reply that carries
// our token. Kernel ping sockets rewrite the ID, so the token is what ties a
// reply to this run.
func parseEchoReply(b []byte, v6 bool, token []byte) (int, bool) {
	want := byte(0)
	if v6 {
		want = 129
	}
	if len(b) < 8+len(token) || b[0] != want || b[1] != 0 {
		return 0, false
	}
	if !bytes.Equal(b[8:8+len(token)], token) {
		return 0, false
	}
	return int(binary.BigEndian.Uint16(b[6:])), true
}

func addrOf(a net.Addr) netip.Addr {
	var ip net.IP
	switch v := a.(type) {
	case *net.UDPAddr:
		ip = v.IP
	case *net.IPAddr:
		ip = v.IP
	}
	na, _ := netip.AddrFromSlice(ip)
	return na.Unmap()
}

func (r Runner) ping(ctx context.Context, m proto.Measurement, res *proto.Result) {
	count := m.Count
	res.Sent = count
	addr, err := r.resolve(ctx, m.Target)
	if err != nil {
		res.Error = errString(err)
		return
	}
	v6 := addr.Is6()
	conn, dgram, err := listenICMP(v6)
	if err != nil {
		res.Error = "icmp socket: " + errString(err) + " (grant CAP_NET_RAW or widen net.ipv4.ping_group_range)"
		return
	}
	defer conn.Close()

	ip := net.IP(addr.AsSlice())
	var dst net.Addr = &net.IPAddr{IP: ip}
	if dgram {
		dst = &net.UDPAddr{IP: ip}
	}
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		res.Error = errString(err)
		return
	}
	id := int(binary.BigEndian.Uint16(token))
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetReadDeadline(dl)
	}

	var mu sync.Mutex
	sent := make([]time.Time, count)
	var sendErr error
	go func() {
		for seq := 0; seq < count; seq++ {
			mu.Lock()
			sent[seq] = time.Now()
			mu.Unlock()
			if _, err := conn.WriteTo(echoRequest(v6, id, seq, token), dst); err != nil {
				mu.Lock()
				sendErr = err
				mu.Unlock()
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(pingGap):
			}
		}
	}()

	rtts := make([]float64, 0, count)
	seen := make([]bool, count)
	buf := make([]byte, 1500)
	for len(rtts) < count {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			break // deadline reached
		}
		now := time.Now()
		seq, ok := parseEchoReply(buf[:n], v6, token)
		if !ok || seq < 0 || seq >= count || seen[seq] || addrOf(from) != addr {
			continue
		}
		mu.Lock()
		t := sent[seq]
		mu.Unlock()
		if t.IsZero() {
			continue
		}
		seen[seq] = true
		rtts = append(rtts, ms(now.Sub(t)))
	}

	res.Received = len(rtts)
	if len(rtts) == 0 {
		mu.Lock()
		if sendErr != nil {
			res.Error = errString(sendErr)
		} else {
			res.Error = "no reply"
		}
		mu.Unlock()
		return
	}
	res.OK = true
	res.RTTMin, res.RTTMax = rtts[0], rtts[0]
	var sum float64
	for _, v := range rtts {
		sum += v
		if v < res.RTTMin {
			res.RTTMin = v
		}
		if v > res.RTTMax {
			res.RTTMax = v
		}
	}
	res.RTTAvg = float64(int64(sum/float64(len(rtts))*1000)) / 1000
}
