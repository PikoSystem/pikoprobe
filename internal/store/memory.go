// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"bytes"
	"context"
	"sort"
	"sync"
	"time"
)

// Memory implements Meta and Results in memory. It is meant for
// development and tests: everything is lost on restart.
type Memory struct {
	mu      sync.Mutex
	tokens  map[string]tokenRec
	probes  map[string]Probe
	targets map[string]Target
	rows    []Row
	MaxRows int
}

type tokenRec struct {
	expires time.Time
	used    bool
}

// NewMemory returns an empty memory store.
func NewMemory() *Memory {
	return &Memory{tokens: map[string]tokenRec{}, probes: map[string]Probe{}, targets: map[string]Target{}, MaxRows: 500000}
}

func (m *Memory) Close() {}

func (m *Memory) CreateEnrollToken(_ context.Context, h string, exp time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokens[h] = tokenRec{expires: exp}
	return nil
}

func (m *Memory) UseEnrollToken(_ context.Context, h string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tokens[h]
	if !ok || t.used || !now.Before(t.expires) {
		return ErrNotFound
	}
	t.used = true
	m.tokens[h] = t
	return nil
}

func (m *Memory) CreateProbe(_ context.Context, p Probe) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, q := range m.probes {
		if q.ID == p.ID || bytes.Equal(q.PublicKey, p.PublicKey) {
			return ErrConflict
		}
	}
	m.probes[p.ID] = p
	return nil
}

func (m *Memory) GetProbe(_ context.Context, id string) (Probe, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.probes[id]
	if !ok {
		return Probe{}, ErrNotFound
	}
	return p, nil
}

func (m *Memory) ListProbes(context.Context) ([]Probe, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Probe, 0, len(m.probes))
	for _, p := range m.probes {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *Memory) TouchProbe(_ context.Context, id, ip, version string, seen time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.probes[id]
	if !ok {
		return ErrNotFound
	}
	p.IP, p.Version, p.LastSeen = ip, version, seen
	m.probes[id] = p
	return nil
}

func (m *Memory) SetProbeLoad(_ context.Context, id string, load float64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.probes[id]
	if !ok {
		return ErrNotFound
	}
	p.Load1 = load
	m.probes[id] = p
	return nil
}

func (m *Memory) DeleteProbe(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.probes[id]; !ok {
		return ErrNotFound
	}
	delete(m.probes, id)
	return nil
}

func (m *Memory) CreateTarget(_ context.Context, t Target) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.targets[t.ID]; ok {
		return ErrConflict
	}
	m.targets[t.ID] = t
	return nil
}

func (m *Memory) ListTargets(context.Context) ([]Target, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Target, 0, len(m.targets))
	for _, t := range m.targets {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *Memory) DeleteTarget(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.targets[id]; !ok {
		return ErrNotFound
	}
	delete(m.targets, id)
	return nil
}

func (m *Memory) Insert(_ context.Context, rows []Row) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rows = append(m.rows, rows...)
	if over := len(m.rows) - m.MaxRows; over > 0 {
		m.rows = append([]Row(nil), m.rows[over:]...)
	}
	return nil
}

func median(v []float64) *float64 {
	if len(v) == 0 {
		return nil
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	var x float64
	if n := len(s); n%2 == 1 {
		x = s[n/2]
	} else {
		x = (s[n/2-1] + s[n/2]) / 2
	}
	return &x
}

func mean(v []float64) *float64 {
	if len(v) == 0 {
		return nil
	}
	var sum float64
	for _, x := range v {
		sum += x
	}
	x := sum / float64(len(v))
	return &x
}

func (m *Memory) Matrix(_ context.Context, since time.Time) ([]Cell, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	type key struct{ probe, mid string }
	cells := map[key]*Cell{}
	rtts := map[key][]float64{}
	for _, r := range m.rows {
		ts := time.UnixMilli(r.Time)
		if ts.Before(since) {
			continue
		}
		k := key{r.ProbeID, r.MID}
		c := cells[k]
		if c == nil {
			c = &Cell{ProbeID: r.ProbeID, MID: r.MID, Kind: r.Kind, Target: r.Target}
			cells[k] = c
		}
		c.Samples++
		c.Sent += r.Sent
		c.Received += r.Received
		if ts.After(c.Last) {
			c.Last = ts
		}
		if r.Received > 0 {
			rtts[k] = append(rtts[k], r.RTTAvg)
		}
	}
	out := make([]Cell, 0, len(cells))
	for k, c := range cells {
		c.P50 = median(rtts[k])
		c.Avg = mean(rtts[k])
		out = append(out, *c)
	}
	return out, nil
}

func (m *Memory) History(_ context.Context, probeID, mid string, from, to time.Time, step time.Duration) ([]Point, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	type acc struct {
		p    Point
		rtts []float64
	}
	buckets := map[int64]*acc{}
	for _, r := range m.rows {
		if r.ProbeID != probeID || r.MID != mid {
			continue
		}
		ts := time.UnixMilli(r.Time)
		if ts.Before(from) || !ts.Before(to) {
			continue
		}
		b := ts.Truncate(step).Unix()
		a := buckets[b]
		if a == nil {
			a = &acc{p: Point{Time: time.Unix(b, 0).UTC()}}
			buckets[b] = a
		}
		a.p.Sent += r.Sent
		a.p.Received += r.Received
		if r.Received > 0 {
			a.rtts = append(a.rtts, r.RTTAvg)
			lo, hi := r.RTTMin, r.RTTMax
			if a.p.Min == nil || lo < *a.p.Min {
				a.p.Min = &lo
			}
			if a.p.Max == nil || hi > *a.p.Max {
				a.p.Max = &hi
			}
		}
	}
	out := make([]Point, 0, len(buckets))
	for _, a := range buckets {
		a.p.Avg = mean(a.rtts)
		out = append(out, a.p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out, nil
}
