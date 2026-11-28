// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/PikoSystem/pikoprobe/internal/proto"
	"github.com/PikoSystem/pikoprobe/internal/store"
)

// matrixWindow is the time window summarized by the matrix.
const matrixWindow = 15 * time.Minute

func (s *Server) online(p store.Probe) bool { return s.now().Sub(p.LastSeen) <= s.opt.OnlineAfter }

// publicProbe is what the public API and pages show. IPs and keys are never included.
type publicProbe struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	City     string    `json:"city,omitempty"`
	Country  string    `json:"country,omitempty"`
	Provider string    `json:"provider,omitempty"`
	Version  string    `json:"version,omitempty"`
	Load1    float64   `json:"load1"`
	Online   bool      `json:"online"`
	LastSeen time.Time `json:"last_seen"`
}

func (s *Server) publicProbes(ctx context.Context) ([]publicProbe, map[string]publicProbe, error) {
	probes, err := s.meta.ListProbes(ctx)
	if err != nil {
		return nil, nil, err
	}
	out := make([]publicProbe, 0, len(probes))
	byID := map[string]publicProbe{}
	for _, p := range probes {
		pp := publicProbe{ID: p.ID, Name: p.Name, City: p.City, Country: p.Country, Provider: p.Provider,
			Version: p.Version, Load1: p.Load1, Online: s.online(p), LastSeen: p.LastSeen}
		out = append(out, pp)
		byID[p.ID] = pp
	}
	return out, byID, nil
}

// publicCell is one matrix entry with the target IP of mesh pings hidden.
type publicCell struct {
	ProbeID    string     `json:"probe_id"`
	MID        string     `json:"measurement_id"`
	Kind       proto.Kind `json:"kind"`
	Target     string     `json:"target"`
	DstProbeID string     `json:"dst_probe_id,omitempty"`
	Samples    int        `json:"samples"`
	Sent       int        `json:"sent"`
	Received   int        `json:"received"`
	Loss       float64    `json:"loss"`
	P50        *float64   `json:"rtt_p50_ms"`
	Avg        *float64   `json:"rtt_avg_ms"`
	Last       time.Time  `json:"last"`
}

func round3(p *float64) *float64 {
	if p == nil || math.IsNaN(*p) {
		return nil
	}
	v := math.Round(*p*1000) / 1000
	return &v
}

func (s *Server) publicCells(ctx context.Context, byID map[string]publicProbe, targetNames map[string]string) ([]publicCell, error) {
	cells, err := s.results.Matrix(ctx, s.now().Add(-matrixWindow))
	if err != nil {
		return nil, err
	}
	out := make([]publicCell, 0, len(cells))
	for _, c := range cells {
		pc := publicCell{ProbeID: c.ProbeID, MID: c.MID, Kind: c.Kind, Target: c.Target, Samples: c.Samples,
			Sent: c.Sent, Received: c.Received, Loss: math.Round(c.Loss()*10000) / 10000,
			P50: round3(c.P50), Avg: round3(c.Avg), Last: c.Last.UTC()}
		if dst, ok := strings.CutPrefix(c.MID, "mesh:"); ok {
			pc.DstProbeID = dst
			pc.Target = byID[dst].Name
		} else if name, ok := targetNames[c.MID]; ok && name != "" {
			pc.Target = name
		}
		out = append(out, pc)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ProbeID != out[j].ProbeID {
			return out[i].ProbeID < out[j].ProbeID
		}
		return out[i].MID < out[j].MID
	})
	return out, nil
}

func (s *Server) targetNames(ctx context.Context) (map[string]string, []store.Target, error) {
	ts, err := s.meta.ListTargets(ctx)
	if err != nil {
		return nil, nil, err
	}
	names := map[string]string{}
	for _, t := range ts {
		names["t:"+t.ID] = t.Name
	}
	return names, ts, nil
}

func (s *Server) apiProbes(w http.ResponseWriter, r *http.Request) {
	probes, _, err := s.publicProbes(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, probes)
}

func (s *Server) apiMatrix(w http.ResponseWriter, r *http.Request) {
	_, byID, err := s.publicProbes(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	names, _, err := s.targetNames(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	cells, err := s.publicCells(r.Context(), byID, names)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"window_seconds": int(matrixWindow.Seconds()), "generated": s.now().UTC(), "cells": cells})
}

// ranges maps the history range parameter to its duration and bucket size.
var ranges = []struct {
	Name  string
	Dur   time.Duration
	Step  time.Duration
	Label string
}{
	{"1h", time.Hour, time.Minute, "1 hour"},
	{"6h", 6 * time.Hour, 5 * time.Minute, "6 hours"},
	{"24h", 24 * time.Hour, 10 * time.Minute, "24 hours"},
	{"7d", 7 * 24 * time.Hour, time.Hour, "7 days"},
	{"30d", 30 * 24 * time.Hour, 6 * time.Hour, "30 days"},
	{"365d", 365 * 24 * time.Hour, 24 * time.Hour, "1 year"},
}

type historyPoint struct {
	Time     time.Time `json:"time"`
	Sent     int       `json:"sent"`
	Received int       `json:"received"`
	Loss     float64   `json:"loss"`
	Avg      *float64  `json:"rtt_avg_ms"`
	Min      *float64  `json:"rtt_min_ms"`
	Max      *float64  `json:"rtt_max_ms"`
}

type historyQuery struct {
	ProbeID, MID, Range string
	From, To            time.Time
	Step                time.Duration
}

func (s *Server) parseHistory(r *http.Request) (historyQuery, error) {
	q := historyQuery{ProbeID: r.URL.Query().Get("probe"), MID: r.URL.Query().Get("mid"), Range: r.URL.Query().Get("range")}
	if q.Range == "" {
		q.Range = "24h"
	}
	if q.ProbeID == "" || q.MID == "" || len(q.ProbeID) > 64 || len(q.MID) > 128 {
		return q, fmt.Errorf("probe and mid are required")
	}
	for _, rg := range ranges {
		if rg.Name == q.Range {
			q.To = s.now().UTC().Truncate(rg.Step).Add(rg.Step)
			q.From = q.To.Add(-rg.Dur)
			q.Step = rg.Step
			return q, nil
		}
	}
	return q, fmt.Errorf("range must be one of 1h, 6h, 24h, 7d, 30d, 365d")
}

func (s *Server) history(ctx context.Context, q historyQuery) ([]historyPoint, error) {
	pts, err := s.results.History(ctx, q.ProbeID, q.MID, q.From, q.To, q.Step)
	if err != nil {
		return nil, err
	}
	out := make([]historyPoint, 0, len(pts))
	for _, p := range pts {
		hp := historyPoint{Time: p.Time.UTC(), Sent: p.Sent, Received: p.Received, Avg: round3(p.Avg), Min: round3(p.Min), Max: round3(p.Max)}
		if p.Min != nil && math.IsInf(*p.Min, 0) {
			hp.Min = nil
		}
		if p.Sent > 0 {
			hp.Loss = math.Round((1-float64(p.Received)/float64(p.Sent))*10000) / 10000
		}
		out = append(out, hp)
	}
	return out, nil
}

func (s *Server) apiHistory(w http.ResponseWriter, r *http.Request) {
	q, err := s.parseHistory(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pts, err := s.history(r.Context(), q)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"probe_id": q.ProbeID, "measurement_id": q.MID, "range": q.Range,
		"step_seconds": int(q.Step.Seconds()), "points": pts})
}

// handleMetrics exposes the matrix in the Prometheus text format.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	probes, byID, err := s.publicProbes(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	names, _, err := s.targetNames(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	cells, err := s.publicCells(r.Context(), byID, names)
	if err != nil {
		s.internalError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	var b strings.Builder
	b.WriteString("# HELP pikoprobe_probe_up Whether the probe contacted the controller recently.\n# TYPE pikoprobe_probe_up gauge\n")
	for _, p := range probes {
		up := 0
		if p.Online {
			up = 1
		}
		fmt.Fprintf(&b, "pikoprobe_probe_up{probe=%q,name=%q} %d\n", p.ID, p.Name, up)
	}
	b.WriteString("# HELP pikoprobe_rtt_p50_ms Median round-trip time over the last 15 minutes.\n# TYPE pikoprobe_rtt_p50_ms gauge\n")
	for _, c := range cells {
		if c.P50 != nil {
			fmt.Fprintf(&b, "pikoprobe_rtt_p50_ms{probe=%q,measurement=%q,kind=%q,target=%q} %s\n",
				c.ProbeID, c.MID, c.Kind, c.Target, strconv.FormatFloat(*c.P50, 'f', 3, 64))
		}
	}
	b.WriteString("# HELP pikoprobe_loss_ratio Loss over the last 15 minutes, 0 to 1.\n# TYPE pikoprobe_loss_ratio gauge\n")
	for _, c := range cells {
		fmt.Fprintf(&b, "pikoprobe_loss_ratio{probe=%q,measurement=%q,kind=%q,target=%q} %s\n",
			c.ProbeID, c.MID, c.Kind, c.Target, strconv.FormatFloat(c.Loss, 'f', 4, 64))
	}
	w.Write([]byte(b.String()))
}
