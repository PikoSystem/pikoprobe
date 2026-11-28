// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PikoSystem/pikoprobe/internal/agent"
	"github.com/PikoSystem/pikoprobe/internal/policy"
	"github.com/PikoSystem/pikoprobe/internal/proto"
	"github.com/PikoSystem/pikoprobe/internal/store"
)

const adminToken = "test-admin-token"

func newTestServer(t *testing.T) (*httptest.Server, *Server) {
	t.Helper()
	mem := store.NewMemory()
	_, key, _ := ed25519.GenerateKey(nil)
	pol := policy.Default()
	pol.AllowPrivate = true // probes connect from 127.0.0.1 in tests
	s, err := New(mem, mem, key, Options{AdminToken: adminToken, Policy: pol}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return ts, s
}

func adminDo(t *testing.T, ts *httptest.Server, method, path, body string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func enroll(t *testing.T, ts *httptest.Server, name string) *agent.Client {
	t.Helper()
	code, b := adminDo(t, ts, "POST", "/v1/admin/enroll-tokens", "")
	if code != http.StatusCreated {
		t.Fatalf("create token: %d %s", code, b)
	}
	var tok struct{ Token string }
	_ = json.Unmarshal(b, &tok)
	pub, priv, _ := ed25519.GenerateKey(nil)
	resp, err := agent.Enroll(context.Background(), ts.Client(), ts.URL,
		proto.EnrollRequest{Token: tok.Token, Name: name, PublicKey: pub, Version: proto.Version, City: "Frankfurt", Country: "DE"})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	// A token works once.
	if _, err := agent.Enroll(context.Background(), ts.Client(), ts.URL,
		proto.EnrollRequest{Token: tok.Token, Name: name, PublicKey: pub, Version: proto.Version}); err == nil {
		t.Fatal("token reused")
	}
	return &agent.Client{HTTP: ts.Client(), State: &agent.State{ControllerURL: ts.URL, ProbeID: resp.ProbeID, PrivateKey: priv, ControllerKey: resp.ControllerKey}}
}

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestEndToEnd(t *testing.T) {
	ts, _ := newTestServer(t)
	ctx := context.Background()

	if code, _ := adminDo(t, ts, "POST", "/v1/admin/targets", `{"name":"Example HTTPS","kind":"http","target":"https://example.com/"}`); code != http.StatusCreated {
		t.Fatalf("create target: %d", code)
	}
	if code, b := adminDo(t, ts, "POST", "/v1/admin/targets", `{"kind":"tcp","target":"example.com","port":25}`); code != http.StatusBadRequest {
		t.Fatalf("port 25 target accepted: %d %s", code, b)
	}
	req, _ := http.NewRequest("POST", ts.URL+"/v1/admin/enroll-tokens", nil)
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("admin without token: %d", resp.StatusCode)
	}

	a := enroll(t, ts, "fra-1")
	b := enroll(t, ts, "par-1")

	// b fetches first so that it is online, then a gets a mesh ping to b.
	if _, err := b.Schedule(ctx); err != nil {
		t.Fatalf("schedule b: %v", err)
	}
	sa, err := a.Schedule(ctx)
	if err != nil {
		t.Fatalf("schedule a: %v", err)
	}
	var meshID, targetID string
	for _, m := range sa.Measurements {
		if strings.HasPrefix(m.ID, "mesh:") {
			meshID = m.ID
			if m.Target != "127.0.0.1" || m.Kind != proto.KindPing {
				t.Fatalf("mesh measurement: %+v", m)
			}
		}
		if strings.HasPrefix(m.ID, "t:") {
			targetID = m.ID
		}
	}
	if meshID != "mesh:"+b.State.ProbeID || targetID == "" {
		t.Fatalf("schedule: %+v", sa.Measurements)
	}

	now := time.Now().UnixMilli()
	batch := proto.ResultBatch{BatchID: "b1", Load1: 0.5, Results: []proto.Result{
		{MID: meshID, Kind: proto.KindPing, Target: "127.0.0.1", Time: now, OK: true, Sent: 5, Received: 4, RTTMin: 10, RTTAvg: 12.5, RTTMax: 15},
		{MID: targetID, Kind: proto.KindHTTP, Target: "https://example.com/", Time: now, OK: true, Sent: 1, Received: 1, RTTAvg: 80, RTTMin: 80, RTTMax: 80, Status: 200},
		{MID: "bad", Kind: "exec", Time: now},
	}}
	if err := a.SendResults(ctx, batch); err != nil {
		t.Fatalf("send results: %v", err)
	}
	if err := a.SendResults(ctx, batch); err != nil { // duplicate is accepted and ignored
		t.Fatalf("send duplicate: %v", err)
	}

	// A request signed by another key is refused.
	_, other, _ := ed25519.GenerateKey(nil)
	forged := &agent.Client{HTTP: ts.Client(), State: &agent.State{ControllerURL: ts.URL, ProbeID: a.State.ProbeID, PrivateKey: other, ControllerKey: a.State.ControllerKey}}
	if err := forged.SendResults(ctx, proto.ResultBatch{BatchID: "x"}); err == nil {
		t.Fatal("forged request accepted")
	}

	code, body := get(t, ts.URL+"/api/v1/matrix")
	if code != 200 {
		t.Fatalf("matrix: %d", code)
	}
	var mx struct {
		Cells []struct {
			MID    string   `json:"measurement_id"`
			Target string   `json:"target"`
			P50    *float64 `json:"rtt_p50_ms"`
			Loss   float64  `json:"loss"`
		}
	}
	_ = json.Unmarshal([]byte(body), &mx)
	if len(mx.Cells) != 2 {
		t.Fatalf("matrix cells: %s", body)
	}
	for _, c := range mx.Cells {
		if c.MID == meshID && (c.Target != "par-1" || c.P50 == nil || *c.P50 != 12.5 || c.Loss != 0.2) {
			t.Fatalf("mesh cell: %+v", c)
		}
	}
	if strings.Contains(body, "127.0.0.1") {
		t.Fatal("public matrix leaks a probe IP")
	}
	if code, body := get(t, ts.URL+"/api/v1/probes"); code != 200 || strings.Contains(body, "127.0.0.1") || !strings.Contains(body, "fra-1") {
		t.Fatalf("probes api: %d %s", code, body)
	}

	code, page := get(t, ts.URL+"/")
	if code != 200 || !strings.Contains(page, `class="c-good"`) || !strings.Contains(page, "noindex") {
		t.Fatalf("matrix page: %d\n%s", code, page)
	}
	code, page = get(t, ts.URL+"/history?probe="+a.State.ProbeID+"&mid="+meshID+"&range=1h")
	if code != 200 || !strings.Contains(page, "fra-1 to par-1") || !strings.Contains(page, "<polyline") {
		t.Fatalf("history page: %d\n%s", code, page)
	}
	if code, _ := get(t, ts.URL+"/probes"); code != 200 {
		t.Fatalf("probes page: %d", code)
	}
	if code, m := get(t, ts.URL+"/metrics"); code != 200 || !strings.Contains(m, "pikoprobe_rtt_p50_ms") {
		t.Fatalf("metrics: %d %s", code, m)
	}
	if code, _ := get(t, ts.URL+"/static/style.css"); code != 200 {
		t.Fatalf("static: %d", code)
	}
}

func TestEnrollValidation(t *testing.T) {
	ts, _ := newTestServer(t)
	body, _ := json.Marshal(proto.EnrollRequest{Token: "nope", Name: "x", PublicKey: make([]byte, 32)})
	resp, err := http.Post(ts.URL+"/v1/enroll", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", resp.StatusCode)
	}
}

func TestBudgetStretchesInterval(t *testing.T) {
	_, s := newTestServer(t)
	ctx := context.Background()
	now := time.Now()
	for i := 0; i < 120; i++ {
		_ = s.meta.CreateProbe(ctx, store.Probe{ID: "p" + string(rune('a'+i%26)) + string(rune('a'+i/26)), Name: "n", PublicKey: []byte{byte(i), 1}, IP: "", LastSeen: now, CreatedAt: now})
	}
	_ = s.meta.CreateTarget(ctx, store.Target{ID: "x", Name: "x", Kind: proto.KindTCP, Target: "example.com", Port: 443, Interval: 60, Timeout: 5})
	sched, err := s.buildSchedule(ctx, "paa", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(sched.Measurements) != 1 || sched.Measurements[0].Interval != 120 {
		t.Fatalf("120 probes at 60/min each should stretch to 120 s: %+v", sched.Measurements)
	}
}
