// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/PikoSystem/pikoprobe/internal/proto"
)

// ClickHouse implements Results over the ClickHouse HTTP interface, so no
// native driver is needed.
//
// Raw results are kept 30 days. Two materialized views keep 1-minute
// rollups for 90 days and 1-hour rollups without a time limit.
type ClickHouse struct {
	endpoint string // scheme://host:port/
	db       string
	user     string
	pass     string
	hc       *http.Client
}

var chSchema = []string{
	`CREATE TABLE IF NOT EXISTS results (
  ts          DateTime64(3, 'UTC'),
  probe_id    LowCardinality(String),
  mid         String,
  kind        LowCardinality(String),
  target      String,
  ok          UInt8,
  sent        UInt16,
  received    UInt16,
  rtt_min     Float32,
  rtt_avg     Float32,
  rtt_max     Float32,
  dns_ms      Float32,
  connect_ms  Float32,
  tls_ms      Float32,
  ttfb_ms     Float32,
  status      UInt16,
  error       String
) ENGINE = MergeTree
PARTITION BY toYYYYMMDD(ts)
ORDER BY (probe_id, mid, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY`,
	rollupTable("results_1m", "INTERVAL 90 DAY"),
	rollupTable("results_1h", ""),
	rollupView("results_1m", "toStartOfMinute"),
	rollupView("results_1h", "toStartOfHour"),
}

// Rollups use only SimpleAggregateFunction columns, which merge with plain
// sum, min and max. Failed runs count toward sent and received but not RTT.
func rollupTable(name, ttl string) string {
	s := `CREATE TABLE IF NOT EXISTS ` + name + ` (
  bucket    DateTime('UTC'),
  probe_id  LowCardinality(String),
  mid       String,
  kind      LowCardinality(String),
  target    String,
  samples   SimpleAggregateFunction(sum, UInt64),
  sent      SimpleAggregateFunction(sum, UInt64),
  received  SimpleAggregateFunction(sum, UInt64),
  rtt_sum   SimpleAggregateFunction(sum, Float64),
  rtt_n     SimpleAggregateFunction(sum, UInt64),
  rtt_min   SimpleAggregateFunction(min, Float64),
  rtt_max   SimpleAggregateFunction(max, Float64)
) ENGINE = AggregatingMergeTree
ORDER BY (probe_id, mid, bucket)`
	if ttl != "" {
		s += "\nTTL bucket + " + ttl
	}
	return s
}

func rollupView(table, fn string) string {
	// The inner query renames the source columns, because ClickHouse lets an
	// output alias such as "received" shadow the column of the same name.
	return `CREATE MATERIALIZED VIEW IF NOT EXISTS ` + table + `_mv TO ` + table + ` AS
SELECT
  ` + fn + `(ts) AS bucket, probe_id, mid, kind, target,
  toUInt64(count()) AS samples,
  sum(toUInt64(src_sent)) AS sent,
  sum(toUInt64(src_received)) AS received,
  sum(if(src_received > 0, toFloat64(src_rtt_avg), 0)) AS rtt_sum,
  toUInt64(countIf(src_received > 0)) AS rtt_n,
  min(if(src_received > 0, toFloat64(src_rtt_min), inf)) AS rtt_min,
  max(if(src_received > 0, toFloat64(src_rtt_max), 0)) AS rtt_max
FROM (
  SELECT ts, probe_id, mid, kind, target, sent AS src_sent, received AS src_received,
    rtt_min AS src_rtt_min, rtt_avg AS src_rtt_avg, rtt_max AS src_rtt_max
  FROM results
)
GROUP BY bucket, probe_id, mid, kind, target`
}

// OpenClickHouse connects with a URL like http://user:pass@host:8123/dbname
// and creates the database and tables if needed.
func OpenClickHouse(ctx context.Context, raw string) (*ClickHouse, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	c := &ClickHouse{db: strings.Trim(u.Path, "/"), hc: &http.Client{Timeout: 60 * time.Second}}
	if c.db == "" {
		c.db = "pikoprobe"
	}
	if u.User != nil {
		c.user = u.User.Username()
		c.pass, _ = u.User.Password()
	}
	u.User, u.Path, u.RawQuery = nil, "/", ""
	c.endpoint = u.String()
	if err := c.exec(ctx, "", "CREATE DATABASE IF NOT EXISTS "+quoteIdent(c.db), nil); err != nil {
		return nil, err
	}
	for _, q := range chSchema {
		if err := c.exec(ctx, c.db, q, nil); err != nil {
			return nil, fmt.Errorf("clickhouse schema: %w", err)
		}
	}
	return c, nil
}

func quoteIdent(s string) string { return "`" + strings.ReplaceAll(s, "`", "") + "`" }

func (c *ClickHouse) Close() {}

// request sends a query. For inserts the query goes in the URL and the
// rows in the body; for selects the query is the body.
func (c *ClickHouse) request(ctx context.Context, db, query string, params map[string]string, body io.Reader) (*http.Response, error) {
	q := url.Values{}
	if db != "" {
		q.Set("database", db)
	}
	q.Set("output_format_json_quote_64bit_integers", "0")
	q.Set("output_format_json_quote_denormals", "0")
	for k, v := range params {
		q.Set("param_"+k, v)
	}
	if body == nil {
		body = strings.NewReader(query)
	} else {
		q.Set("query", query)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"?"+q.Encode(), body)
	if err != nil {
		return nil, err
	}
	if c.user != "" {
		req.Header.Set("X-ClickHouse-User", c.user)
		req.Header.Set("X-ClickHouse-Key", c.pass)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		resp.Body.Close()
		return nil, fmt.Errorf("clickhouse %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return resp, nil
}

func (c *ClickHouse) exec(ctx context.Context, db, query string, params map[string]string) error {
	resp, err := c.request(ctx, db, query, params, nil)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

// selectRows runs a query with FORMAT JSONEachRow and decodes each row.
func (c *ClickHouse) selectRows(ctx context.Context, query string, params map[string]string, each func(*json.Decoder) error) error {
	resp, err := c.request(ctx, c.db, query+"\nFORMAT JSONEachRow", params, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	dec := json.NewDecoder(resp.Body)
	for {
		if err := each(dec); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

type chRow struct {
	TS        string  `json:"ts"`
	ProbeID   string  `json:"probe_id"`
	MID       string  `json:"mid"`
	Kind      string  `json:"kind"`
	Target    string  `json:"target"`
	OK        uint8   `json:"ok"`
	Sent      int     `json:"sent"`
	Received  int     `json:"received"`
	RTTMin    float64 `json:"rtt_min"`
	RTTAvg    float64 `json:"rtt_avg"`
	RTTMax    float64 `json:"rtt_max"`
	DNSMs     float64 `json:"dns_ms"`
	ConnectMs float64 `json:"connect_ms"`
	TLSMs     float64 `json:"tls_ms"`
	TTFBMs    float64 `json:"ttfb_ms"`
	Status    int     `json:"status"`
	Error     string  `json:"error"`
}

func (c *ClickHouse) Insert(ctx context.Context, rows []Row) error {
	if len(rows) == 0 {
		return nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, r := range rows {
		ok := uint8(0)
		if r.OK {
			ok = 1
		}
		if err := enc.Encode(chRow{
			TS: time.UnixMilli(r.Time).UTC().Format("2006-01-02 15:04:05.000"), ProbeID: r.ProbeID, MID: r.MID,
			Kind: string(r.Kind), Target: r.Target, OK: ok, Sent: r.Sent, Received: r.Received,
			RTTMin: r.RTTMin, RTTAvg: r.RTTAvg, RTTMax: r.RTTMax, DNSMs: r.DNSMs, ConnectMs: r.ConnectMs,
			TLSMs: r.TLSMs, TTFBMs: r.TTFBMs, Status: r.Status, Error: r.Error,
		}); err != nil {
			return err
		}
	}
	resp, err := c.request(ctx, c.db, "INSERT INTO results FORMAT JSONEachRow", nil, &buf)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

func (c *ClickHouse) Matrix(ctx context.Context, since time.Time) ([]Cell, error) {
	const q = `SELECT probe_id, mid, any(kind) AS kind, any(target) AS target,
  count() AS samples, sum(sent) AS total_sent, sum(received) AS total_received,
  quantileIf(0.5)(rtt_avg, received > 0) AS p50,
  avgIf(rtt_avg, received > 0) AS avg,
  toUnixTimestamp64Milli(max(ts)) AS last
FROM results
WHERE ts >= fromUnixTimestamp64Milli({since:Int64})
GROUP BY probe_id, mid`
	var out []Cell
	err := c.selectRows(ctx, q, map[string]string{"since": strconv.FormatInt(since.UnixMilli(), 10)}, func(d *json.Decoder) error {
		var r struct {
			ProbeID  string   `json:"probe_id"`
			MID      string   `json:"mid"`
			Kind     string   `json:"kind"`
			Target   string   `json:"target"`
			Samples  int      `json:"samples"`
			Sent     int      `json:"total_sent"`
			Received int      `json:"total_received"`
			P50      *float64 `json:"p50"`
			Avg      *float64 `json:"avg"`
			Last     int64    `json:"last"`
		}
		if err := d.Decode(&r); err != nil {
			return err
		}
		out = append(out, Cell{ProbeID: r.ProbeID, MID: r.MID, Kind: proto.Kind(r.Kind), Target: r.Target,
			Samples: r.Samples, Sent: r.Sent, Received: r.Received, P50: r.P50, Avg: r.Avg, Last: time.UnixMilli(r.Last)})
		return nil
	})
	return out, err
}

func (c *ClickHouse) History(ctx context.Context, probeID, mid string, from, to time.Time, step time.Duration) ([]Point, error) {
	table := "results_1m"
	if to.Sub(from) > 48*time.Hour || step >= time.Hour {
		table = "results_1h"
	}
	q := `SELECT toUnixTimestamp(toStartOfInterval(bucket, toIntervalSecond({step:UInt32}))) AS t,
  sum(sent) AS total_sent, sum(received) AS total_received,
  if(sum(rtt_n) > 0, sum(rtt_sum) / sum(rtt_n), nan) AS avg,
  min(rtt_min) AS mn, max(rtt_max) AS mx
FROM ` + table + `
WHERE probe_id = {probe:String} AND mid = {mid:String}
  AND bucket >= toDateTime({from:UInt32}) AND bucket < toDateTime({to:UInt32})
GROUP BY t ORDER BY t`
	params := map[string]string{
		"step":  strconv.Itoa(int(step / time.Second)),
		"probe": probeID,
		"mid":   mid,
		"from":  strconv.FormatInt(from.Unix(), 10),
		"to":    strconv.FormatInt(to.Unix(), 10),
	}
	var out []Point
	err := c.selectRows(ctx, q, params, func(d *json.Decoder) error {
		var r struct {
			T        int64    `json:"t"`
			Sent     int      `json:"total_sent"`
			Received int      `json:"total_received"`
			Avg      *float64 `json:"avg"`
			Min      *float64 `json:"mn"`
			Max      *float64 `json:"mx"`
		}
		if err := d.Decode(&r); err != nil {
			return err
		}
		p := Point{Time: time.Unix(r.T, 0).UTC(), Sent: r.Sent, Received: r.Received, Avg: r.Avg}
		if r.Received > 0 {
			p.Min, p.Max = r.Min, r.Max
		}
		out = append(out, p)
		return nil
	})
	return out, err
}
