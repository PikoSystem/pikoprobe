// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	mrand "math/rand/v2"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PikoSystem/pikoprobe/internal/measure"
	"github.com/PikoSystem/pikoprobe/internal/proto"
)

// Agent runs the schedule it receives from the controller.
type Agent struct {
	Client        *Client
	Runner        measure.Runner
	Log           *slog.Logger
	SpoolPath     string        // results that could not be sent wait here
	SpoolMaxBytes int64         // spool size cap; newer batches are dropped above it
	MaxConcurrent int           // measurements running at the same time
	PollEvery     time.Duration // schedule refresh
	FlushEvery    time.Duration // result upload

	results chan proto.Result
}

type worker struct {
	m      proto.Measurement
	cancel context.CancelFunc
}

func (a *Agent) defaults() {
	if a.Log == nil {
		a.Log = slog.Default()
	}
	if a.MaxConcurrent <= 0 {
		a.MaxConcurrent = 8
	}
	if a.PollEvery <= 0 {
		a.PollEvery = time.Minute
	}
	if a.FlushEvery <= 0 {
		a.FlushEvery = 10 * time.Second
	}
	if a.SpoolMaxBytes <= 0 {
		a.SpoolMaxBytes = 64 << 20
	}
}

// Run blocks until ctx is cancelled. When the controller is unreachable the
// agent keeps running its last valid schedule until that schedule expires,
// and buffers results in the spool.
func (a *Agent) Run(ctx context.Context) error {
	a.defaults()
	a.results = make(chan proto.Result, 10000)
	sem := make(chan struct{}, a.MaxConcurrent)
	workers := map[string]worker{}
	var wg sync.WaitGroup
	var current *proto.Schedule

	flushCtx, stopFlush := context.WithCancel(context.Background())
	flushDone := make(chan struct{})
	go func() { a.flushLoop(flushCtx); close(flushDone) }()

	apply := func(ms []proto.Measurement) {
		want := map[string]proto.Measurement{}
		for _, m := range ms {
			if err := a.Runner.Policy.Validate(m); err != nil {
				a.Log.Warn("measurement refused by local policy", "id", m.ID, "err", err)
				continue
			}
			want[m.ID] = m
		}
		for id, w := range workers {
			if m, ok := want[id]; !ok || m != w.m {
				w.cancel()
				delete(workers, id)
			}
		}
		for id, m := range want {
			if _, ok := workers[id]; ok {
				continue
			}
			wctx, cancel := context.WithCancel(ctx)
			workers[id] = worker{m: m, cancel: cancel}
			wg.Add(1)
			go func(m proto.Measurement) { defer wg.Done(); a.work(wctx, m, sem) }(m)
		}
	}

	poll := time.NewTicker(a.PollEvery)
	defer poll.Stop()
	for {
		s, err := a.Client.Schedule(ctx)
		switch {
		case err == nil:
			if current == nil || len(s.Measurements) != len(current.Measurements) {
				a.Log.Info("schedule received", "measurements", len(s.Measurements))
			}
			current = &s
			apply(s.Measurements)
		case ctx.Err() == nil:
			a.Log.Warn("schedule fetch failed", "err", err)
		}
		if current != nil && time.Now().Unix() > current.ExpiresAt {
			a.Log.Warn("schedule expired, pausing measurements until the controller is reachable")
			current = nil
			apply(nil)
		}
		select {
		case <-ctx.Done():
			apply(nil)
			wg.Wait()
			stopFlush()
			<-flushDone
			return nil
		case <-poll.C:
		}
	}
}

func (a *Agent) work(ctx context.Context, m proto.Measurement, sem chan struct{}) {
	interval := time.Duration(m.Interval) * time.Second
	timer := time.NewTimer(time.Duration(mrand.Int64N(int64(interval)))) // spread the load
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		res := a.Runner.Run(ctx, m)
		<-sem
		if ctx.Err() != nil {
			return
		}
		select {
		case a.results <- res:
		default:
			a.Log.Warn("result queue full, dropping a result", "id", m.ID)
		}
		timer.Reset(interval)
	}
}

func (a *Agent) flushLoop(ctx context.Context) {
	t := time.NewTicker(a.FlushEvery)
	defer t.Stop()
	var pending []proto.Result
	for {
		select {
		case r := <-a.results:
			pending = append(pending, r)
			if len(pending) >= 1000 {
				a.flush(ctx, &pending)
			}
		case <-t.C:
			a.flush(ctx, &pending)
		case <-ctx.Done():
			for {
				select {
				case r := <-a.results:
					pending = append(pending, r)
					continue
				default:
				}
				break
			}
			fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			a.flush(fctx, &pending)
			cancel()
			return
		}
	}
}

func randomID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func loadAvg() float64 {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(f[0], 64)
	return v
}

func (a *Agent) send(ctx context.Context, b proto.ResultBatch) (retry bool, err error) {
	err = a.Client.SendResults(ctx, b)
	var se *StatusError
	if errors.As(err, &se) && se.Permanent() {
		return false, err
	}
	return err != nil, err
}

func (a *Agent) flush(ctx context.Context, pending *[]proto.Result) {
	if len(*pending) > 0 {
		b := proto.ResultBatch{BatchID: randomID(), Load1: loadAvg(), Results: *pending}
		*pending = nil
		if retry, err := a.send(ctx, b); err != nil {
			if !retry {
				a.Log.Error("controller rejected a result batch, dropping it", "err", err)
				return
			}
			a.Log.Warn("result upload failed, spooling", "err", err, "results", len(b.Results))
			a.spool(b)
			return
		}
	}
	a.drainSpool(ctx)
}

func (a *Agent) spool(b proto.ResultBatch) {
	if a.SpoolPath == "" {
		return
	}
	line, err := json.Marshal(b)
	if err != nil {
		return
	}
	if fi, err := os.Stat(a.SpoolPath); err == nil && fi.Size()+int64(len(line)) > a.SpoolMaxBytes {
		a.Log.Error("spool is full, dropping results", "results", len(b.Results))
		return
	}
	f, err := os.OpenFile(a.SpoolPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		a.Log.Error("cannot write spool", "err", err)
		return
	}
	defer f.Close()
	_, _ = f.Write(append(line, '\n'))
}

// drainSpool sends spooled batches in order and keeps the ones that fail.
func (a *Agent) drainSpool(ctx context.Context) {
	if a.SpoolPath == "" {
		return
	}
	data, err := os.ReadFile(a.SpoolPath)
	if err != nil || len(data) == 0 {
		return
	}
	var keep bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1<<20), 32<<20)
	failed := false
	sent := 0
	for sc.Scan() {
		line := sc.Bytes()
		if failed {
			keep.Write(line)
			keep.WriteByte('\n')
			continue
		}
		var b proto.ResultBatch
		if json.Unmarshal(line, &b) != nil {
			continue
		}
		if retry, err := a.send(ctx, b); err != nil && retry {
			failed = true
			keep.Write(line)
			keep.WriteByte('\n')
			continue
		}
		sent++
	}
	if sent > 0 {
		a.Log.Info("spooled batches sent", "batches", sent)
	}
	if keep.Len() == 0 {
		_ = os.Remove(a.SpoolPath)
		return
	}
	tmp := a.SpoolPath + ".tmp"
	if err := os.WriteFile(tmp, keep.Bytes(), 0o600); err == nil {
		_ = os.Rename(tmp, a.SpoolPath)
	}
}
