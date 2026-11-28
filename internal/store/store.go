// SPDX-License-Identifier: AGPL-3.0-only

// Package store holds controller state: probe and target metadata
// (PostgreSQL, or memory for development) and measurement results
// (ClickHouse, or memory for development).
package store

import (
	"context"
	"errors"
	"time"

	"github.com/PikoSystem/pikoprobe/internal/proto"
)

// ErrNotFound is returned when a record does not exist.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned when a unique value already exists.
var ErrConflict = errors.New("already exists")

// Probe is an enrolled agent.
type Probe struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	PublicKey []byte    `json:"-"`
	IP        string    `json:"-"` // never published
	City      string    `json:"city,omitempty"`
	Country   string    `json:"country,omitempty"`
	Provider  string    `json:"provider,omitempty"`
	Version   string    `json:"version,omitempty"`
	Load1     float64   `json:"load1"`
	CreatedAt time.Time `json:"created_at"`
	LastSeen  time.Time `json:"last_seen"`
}

// Target is a destination that every probe measures.
type Target struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Kind      proto.Kind `json:"kind"`
	Target    string     `json:"target"`
	Port      int        `json:"port,omitempty"`
	Query     string     `json:"query,omitempty"`
	QType     string     `json:"qtype,omitempty"`
	Interval  int        `json:"interval"`
	Count     int        `json:"count,omitempty"`
	Timeout   int        `json:"timeout"`
	CreatedAt time.Time  `json:"created_at"`
}

// Row is one stored result.
type Row struct {
	ProbeID string
	proto.Result
}

// Cell summarizes one probe and measurement over a time window.
type Cell struct {
	ProbeID  string
	MID      string
	Kind     proto.Kind
	Target   string
	Samples  int
	Sent     int
	Received int
	P50      *float64 // median of per-run average RTT, in ms
	Avg      *float64
	Last     time.Time
}

// Loss returns the packet or attempt loss ratio, 0 to 1.
func (c Cell) Loss() float64 {
	if c.Sent == 0 {
		return 0
	}
	return 1 - float64(c.Received)/float64(c.Sent)
}

// Point is one bucket of a history series.
type Point struct {
	Time     time.Time
	Sent     int
	Received int
	Avg      *float64
	Min      *float64
	Max      *float64
}

// Meta stores probes, targets and enrollment tokens.
type Meta interface {
	CreateEnrollToken(ctx context.Context, tokenHash string, expires time.Time) error
	// UseEnrollToken marks an unused, unexpired token as used, or returns ErrNotFound.
	UseEnrollToken(ctx context.Context, tokenHash string, now time.Time) error
	CreateProbe(ctx context.Context, p Probe) error
	GetProbe(ctx context.Context, id string) (Probe, error)
	ListProbes(ctx context.Context) ([]Probe, error)
	TouchProbe(ctx context.Context, id, ip, version string, seen time.Time) error
	SetProbeLoad(ctx context.Context, id string, load1 float64) error
	DeleteProbe(ctx context.Context, id string) error
	CreateTarget(ctx context.Context, t Target) error
	ListTargets(ctx context.Context) ([]Target, error)
	DeleteTarget(ctx context.Context, id string) error
	Close()
}

// Results stores and queries measurement results.
type Results interface {
	Insert(ctx context.Context, rows []Row) error
	// Matrix summarizes every probe and measurement since the given time.
	Matrix(ctx context.Context, since time.Time) ([]Cell, error)
	// History returns buckets of the given step for one probe and measurement.
	History(ctx context.Context, probeID, mid string, from, to time.Time, step time.Duration) ([]Point, error)
	Close()
}
