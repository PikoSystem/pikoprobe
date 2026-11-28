// SPDX-License-Identifier: Apache-2.0

package proto

import (
	"crypto/ed25519"
	"errors"
	"strconv"
	"testing"
	"time"
)

func TestScheduleSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	now := time.Now()
	s := Schedule{ProbeID: "p1", IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(),
		Measurements: []Measurement{{ID: "m", Kind: KindPing, Target: "1.1.1.1", Interval: 60, Timeout: 2}}}
	sg, err := SignSchedule(priv, s)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifySchedule(pub, sg, "p1", now)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(got.Measurements) != 1 || got.Measurements[0].Target != "1.1.1.1" {
		t.Fatalf("unexpected schedule %+v", got)
	}

	if _, err := VerifySchedule(pub, sg, "p2", now); !errors.Is(err, ErrWrongProbe) {
		t.Fatalf("wrong probe: got %v", err)
	}
	if _, err := VerifySchedule(pub, sg, "p1", now.Add(2*time.Hour)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: got %v", err)
	}
	tampered := sg
	tampered.Payload = append([]byte(nil), sg.Payload...)
	tampered.Payload[len(tampered.Payload)-2] ^= 1
	if _, err := VerifySchedule(pub, tampered, "p1", now); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered: got %v", err)
	}
	otherPub, _, _ := ed25519.GenerateKey(nil)
	if _, err := VerifySchedule(otherPub, sg, "p1", now); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("other key: got %v", err)
	}
}

func TestRequestSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	now := time.Now()
	body := []byte(`{"a":1}`)
	ts := now.Unix()
	sig := SignRequest(priv, "POST", "/v1/agent/results", ts, body)
	tsStr := strconv.FormatInt(ts, 10)
	if err := VerifyRequest(pub, "POST", "/v1/agent/results", tsStr, sig, body, now); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := VerifyRequest(pub, "POST", "/v1/agent/results", tsStr, sig, []byte(`{"a":2}`), now); err == nil {
		t.Fatal("changed body accepted")
	}
	if err := VerifyRequest(pub, "GET", "/v1/agent/results", tsStr, sig, body, now); err == nil {
		t.Fatal("changed method accepted")
	}
	if err := VerifyRequest(pub, "POST", "/v1/agent/results", tsStr, sig, body, now.Add(10*time.Minute)); err == nil {
		t.Fatal("old timestamp accepted")
	}
}
