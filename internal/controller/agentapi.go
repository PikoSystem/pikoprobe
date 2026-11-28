// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode"

	"github.com/PikoSystem/pikoprobe/internal/policy"
	"github.com/PikoSystem/pikoprobe/internal/proto"
	"github.com/PikoSystem/pikoprobe/internal/store"
)

const (
	maxResultsPerBatch = 5000
	maxBatchBytes      = 8 << 20
)

// Mesh measurement settings: every probe pings every other online probe.
const (
	meshInterval = 60
	meshCount    = 5
	meshTimeout  = 2
)

type ctxKey struct{}

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

// cleanText keeps short, printable, single-line metadata.
func cleanText(s string, max int) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) > max {
		return "", false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return "", false
		}
	}
	return s, true
}

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var req proto.EnrollRequest
	if err := decodeJSON(r, w, 64<<10, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.PublicKey) != ed25519.PublicKeySize {
		writeError(w, http.StatusBadRequest, "public_key must be a 32-byte Ed25519 key")
		return
	}
	name, ok1 := cleanText(req.Name, 64)
	city, ok2 := cleanText(req.City, 64)
	country, ok3 := cleanText(req.Country, 64)
	provider, ok4 := cleanText(req.Provider, 64)
	version, ok5 := cleanText(req.Version, 32)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || name == "" {
		writeError(w, http.StatusBadRequest, "name, city, country and provider must be printable and at most 64 characters; name is required")
		return
	}
	now := s.now().UTC()
	if err := s.meta.UseEnrollToken(r.Context(), hashToken(req.Token), now); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "enrollment token is invalid, used or expired")
			return
		}
		s.internalError(w, err)
		return
	}
	p := store.Probe{ID: newID("p", 8), Name: name, PublicKey: req.PublicKey, IP: s.clientIP(r),
		City: city, Country: country, Provider: provider, Version: version, CreatedAt: now, LastSeen: now}
	if err := s.meta.CreateProbe(r.Context(), p); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "this public key is already enrolled")
			return
		}
		s.internalError(w, err)
		return
	}
	s.log.Info("probe enrolled", "probe", p.ID, "name", p.Name)
	writeJSON(w, http.StatusCreated, proto.EnrollResponse{ProbeID: p.ID, ControllerKey: s.key.Public().(ed25519.PublicKey)})
}

type agentReq struct {
	probe store.Probe
	body  []byte
}

// agentAuth verifies the request signature of an enrolled probe.
func (s *Server) agentAuth(next func(http.ResponseWriter, *http.Request, agentReq)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBatchBytes))
		if err != nil {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		id := r.Header.Get(proto.HeaderProbeID)
		p, err := s.meta.GetProbe(r.Context(), id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusUnauthorized, "unknown probe")
				return
			}
			s.internalError(w, err)
			return
		}
		if err := proto.VerifyRequest(p.PublicKey, r.Method, r.URL.Path,
			r.Header.Get(proto.HeaderTimestamp), r.Header.Get(proto.HeaderSignature), body, s.now()); err != nil {
			writeError(w, http.StatusUnauthorized, "request signature: "+err.Error())
			return
		}
		next(w, r, agentReq{probe: p, body: body})
	}
}

func (s *Server) handleSchedule(w http.ResponseWriter, r *http.Request, a agentReq) {
	now := s.now().UTC()
	version, _ := cleanText(r.Header.Get(proto.HeaderVersion), 32)
	ip := s.clientIP(r)
	if err := s.meta.TouchProbe(r.Context(), a.probe.ID, ip, version, now); err != nil {
		s.internalError(w, err)
		return
	}
	sched, err := s.buildSchedule(r.Context(), a.probe.ID, now)
	if err != nil {
		s.internalError(w, err)
		return
	}
	sg, err := proto.SignSchedule(s.key, sched)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sg)
}

// buildSchedule creates the mesh pings to every other online probe and one
// measurement per configured target. Target intervals are stretched so the
// whole network stays within MaxPerTargetPerMinute for each target.
func (s *Server) buildSchedule(ctx context.Context, probeID string, now time.Time) (proto.Schedule, error) {
	probes, err := s.meta.ListProbes(ctx)
	if err != nil {
		return proto.Schedule{}, err
	}
	targets, err := s.meta.ListTargets(ctx)
	if err != nil {
		return proto.Schedule{}, err
	}
	online := 0
	var ms []proto.Measurement
	for _, p := range probes {
		if now.Sub(p.LastSeen) > s.opt.OnlineAfter && p.ID != probeID {
			continue
		}
		online++
		if p.ID == probeID {
			continue
		}
		a, err := netip.ParseAddr(p.IP)
		if err != nil || s.opt.Policy.CheckAddr(a) != nil {
			continue
		}
		ms = append(ms, proto.Measurement{ID: "mesh:" + p.ID, Kind: proto.KindPing, Target: a.Unmap().String(),
			Interval: meshInterval, Count: meshCount, Timeout: meshTimeout})
	}
	minInterval := int(math.Ceil(float64(online) * 60 / float64(s.opt.MaxPerTargetPerMinute)))
	for _, t := range targets {
		m := targetMeasurement(t)
		if m.Interval < minInterval {
			m.Interval = min(minInterval, policy.MaxInterval)
		}
		if err := s.opt.Policy.Validate(m); err != nil {
			s.log.Warn("target skipped by policy", "target", t.ID, "err", err)
			continue
		}
		ms = append(ms, m)
	}
	return proto.Schedule{ProbeID: probeID, IssuedAt: now.Unix(), ExpiresAt: now.Add(s.opt.ScheduleTTL).Unix(), Measurements: ms}, nil
}

func targetMeasurement(t store.Target) proto.Measurement {
	return proto.Measurement{ID: "t:" + t.ID, Kind: t.Kind, Target: t.Target, Port: t.Port, Query: t.Query,
		QType: t.QType, Interval: t.Interval, Count: t.Count, Timeout: t.Timeout}
}

func finite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v < 1e6 }

func validResult(r *proto.Result, now time.Time) bool {
	ts := time.UnixMilli(r.Time)
	if !r.Kind.Valid() || r.MID == "" || len(r.MID) > 128 || len(r.Target) > policy.MaxTargetLen {
		return false
	}
	if ts.Before(now.Add(-7*24*time.Hour)) || ts.After(now.Add(proto.MaxClockSkew)) {
		return false
	}
	if r.Sent < 0 || r.Sent > 100 || r.Received < 0 || r.Received > r.Sent || r.Status < 0 || r.Status > 65535 {
		return false
	}
	for _, v := range []float64{r.RTTMin, r.RTTAvg, r.RTTMax, r.DNSMs, r.ConnectMs, r.TLSMs, r.TTFBMs} {
		if !finite(v) {
			return false
		}
	}
	if len(r.Error) > 300 {
		r.Error = r.Error[:300]
	}
	return true
}

func (s *Server) handleResults(w http.ResponseWriter, r *http.Request, a agentReq) {
	var b proto.ResultBatch
	if err := jsonUnmarshal(a.body, &b); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if b.BatchID == "" || len(b.BatchID) > 64 || len(b.Results) > maxResultsPerBatch {
		writeError(w, http.StatusBadRequest, "batch_id is required and a batch holds at most 5000 results")
		return
	}
	now := s.now()
	key := a.probe.ID + "/" + b.BatchID
	if !s.batches.Add(key, now) {
		writeJSON(w, http.StatusAccepted, map[string]any{"accepted": 0, "duplicate": true})
		return
	}
	rows := make([]store.Row, 0, len(b.Results))
	rejected := 0
	for i := range b.Results {
		if !validResult(&b.Results[i], now) {
			rejected++
			continue
		}
		rows = append(rows, store.Row{ProbeID: a.probe.ID, Result: b.Results[i]})
	}
	if err := s.results.Insert(r.Context(), rows); err != nil {
		s.batches.Remove(key)
		s.log.Error("insert failed", "err", err)
		writeError(w, http.StatusServiceUnavailable, "storage unavailable, retry later")
		return
	}
	if finite(b.Load1) {
		_ = s.meta.SetProbeLoad(r.Context(), a.probe.ID, b.Load1)
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"accepted": len(rows), "rejected": rejected})
}
