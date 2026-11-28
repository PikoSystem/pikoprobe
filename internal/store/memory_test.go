// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PikoSystem/pikoprobe/internal/proto"
)

func TestMemoryTokens(t *testing.T) {
	m := NewMemory()
	ctx := context.Background()
	now := time.Now()
	_ = m.CreateEnrollToken(ctx, "h", now.Add(time.Hour))
	if err := m.UseEnrollToken(ctx, "h", now); err != nil {
		t.Fatal(err)
	}
	if err := m.UseEnrollToken(ctx, "h", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("token reused: %v", err)
	}
	_ = m.CreateEnrollToken(ctx, "old", now.Add(-time.Second))
	if err := m.UseEnrollToken(ctx, "old", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired token accepted: %v", err)
	}
}

func TestMemoryMatrixAndHistory(t *testing.T) {
	m := NewMemory()
	ctx := context.Background()
	base := time.Now().Truncate(time.Hour).Add(-time.Hour) // aligned to the 5-minute buckets
	var rows []Row
	for i := 0; i < 10; i++ {
		r := Row{ProbeID: "p1", Result: proto.Result{MID: "m", Kind: proto.KindPing, Target: "x", Time: base.Add(time.Duration(i) * time.Minute).UnixMilli(),
			Sent: 5, Received: 5, RTTMin: 9, RTTAvg: float64(10 + i), RTTMax: 30, OK: true}}
		if i == 9 {
			r.Received, r.OK, r.RTTAvg = 0, false, 0
		}
		rows = append(rows, r)
	}
	if err := m.Insert(ctx, rows); err != nil {
		t.Fatal(err)
	}
	cells, _ := m.Matrix(ctx, base)
	if len(cells) != 1 {
		t.Fatalf("cells: %+v", cells)
	}
	c := cells[0]
	if c.Samples != 10 || c.Sent != 50 || c.Received != 45 || c.P50 == nil || *c.P50 != 14 {
		t.Fatalf("cell: %+v p50=%v", c, *c.P50)
	}
	if l := c.Loss(); l < 0.099 || l > 0.101 {
		t.Fatalf("loss %v", l)
	}
	pts, _ := m.History(ctx, "p1", "m", base, base.Add(time.Hour), 5*time.Minute)
	if len(pts) != 2 || pts[0].Avg == nil || *pts[0].Avg != 12 || pts[1].Received != 20 {
		t.Fatalf("history: %+v", pts)
	}
}
