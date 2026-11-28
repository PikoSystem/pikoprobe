// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"context"
	"errors"
	"time"

	"github.com/PikoSystem/pikoprobe/internal/proto"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Postgres implements Meta on PostgreSQL.
type Postgres struct {
	pool *pgxpool.Pool
}

const pgSchema = `
CREATE TABLE IF NOT EXISTS probes (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL,
  public_key  BYTEA NOT NULL UNIQUE,
  ip          TEXT NOT NULL DEFAULT '',
  city        TEXT NOT NULL DEFAULT '',
  country     TEXT NOT NULL DEFAULT '',
  provider    TEXT NOT NULL DEFAULT '',
  version     TEXT NOT NULL DEFAULT '',
  load1       DOUBLE PRECISION NOT NULL DEFAULT 0,
  created_at  TIMESTAMPTZ NOT NULL,
  last_seen   TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS enroll_tokens (
  token_hash  TEXT PRIMARY KEY,
  expires_at  TIMESTAMPTZ NOT NULL,
  used_at     TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS targets (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL,
  kind        TEXT NOT NULL,
  target      TEXT NOT NULL,
  port        INTEGER NOT NULL DEFAULT 0,
  query       TEXT NOT NULL DEFAULT '',
  qtype       TEXT NOT NULL DEFAULT '',
  interval_s  INTEGER NOT NULL,
  count       INTEGER NOT NULL DEFAULT 0,
  timeout_s   INTEGER NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL
);
`

// OpenPostgres connects and creates the schema if needed.
func OpenPostgres(ctx context.Context, dsn string) (*Postgres, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	if _, err := pool.Exec(ctx, pgSchema); err != nil {
		pool.Close()
		return nil, err
	}
	return &Postgres{pool: pool}, nil
}

func (p *Postgres) Close() { p.pool.Close() }

func isUnique(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

func affected(tag pgconn.CommandTag, err error) error {
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) CreateEnrollToken(ctx context.Context, h string, exp time.Time) error {
	_, err := p.pool.Exec(ctx, `INSERT INTO enroll_tokens (token_hash, expires_at) VALUES ($1, $2)`, h, exp)
	return err
}

func (p *Postgres) UseEnrollToken(ctx context.Context, h string, now time.Time) error {
	return affected(p.pool.Exec(ctx,
		`UPDATE enroll_tokens SET used_at = $2 WHERE token_hash = $1 AND used_at IS NULL AND expires_at > $2`, h, now))
}

func (p *Postgres) CreateProbe(ctx context.Context, pr Probe) error {
	_, err := p.pool.Exec(ctx, `INSERT INTO probes
		(id, name, public_key, ip, city, country, provider, version, load1, created_at, last_seen)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		pr.ID, pr.Name, pr.PublicKey, pr.IP, pr.City, pr.Country, pr.Provider, pr.Version, pr.Load1, pr.CreatedAt, pr.LastSeen)
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

const probeCols = `id, name, public_key, ip, city, country, provider, version, load1, created_at, last_seen`

func scanProbe(row pgx.Row) (Probe, error) {
	var pr Probe
	err := row.Scan(&pr.ID, &pr.Name, &pr.PublicKey, &pr.IP, &pr.City, &pr.Country, &pr.Provider, &pr.Version, &pr.Load1, &pr.CreatedAt, &pr.LastSeen)
	if errors.Is(err, pgx.ErrNoRows) {
		return pr, ErrNotFound
	}
	return pr, err
}

func (p *Postgres) GetProbe(ctx context.Context, id string) (Probe, error) {
	return scanProbe(p.pool.QueryRow(ctx, `SELECT `+probeCols+` FROM probes WHERE id = $1`, id))
}

func (p *Postgres) ListProbes(ctx context.Context) ([]Probe, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+probeCols+` FROM probes ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Probe
	for rows.Next() {
		pr, err := scanProbe(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, pr)
	}
	return out, rows.Err()
}

func (p *Postgres) TouchProbe(ctx context.Context, id, ip, version string, seen time.Time) error {
	return affected(p.pool.Exec(ctx, `UPDATE probes SET ip = $2, version = $3, last_seen = $4 WHERE id = $1`, id, ip, version, seen))
}

func (p *Postgres) SetProbeLoad(ctx context.Context, id string, load float64) error {
	return affected(p.pool.Exec(ctx, `UPDATE probes SET load1 = $2 WHERE id = $1`, id, load))
}

func (p *Postgres) DeleteProbe(ctx context.Context, id string) error {
	return affected(p.pool.Exec(ctx, `DELETE FROM probes WHERE id = $1`, id))
}

func (p *Postgres) CreateTarget(ctx context.Context, t Target) error {
	_, err := p.pool.Exec(ctx, `INSERT INTO targets
		(id, name, kind, target, port, query, qtype, interval_s, count, timeout_s, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		t.ID, t.Name, string(t.Kind), t.Target, t.Port, t.Query, t.QType, t.Interval, t.Count, t.Timeout, t.CreatedAt)
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

func (p *Postgres) ListTargets(ctx context.Context) ([]Target, error) {
	rows, err := p.pool.Query(ctx, `SELECT id, name, kind, target, port, query, qtype, interval_s, count, timeout_s, created_at
		FROM targets ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Target
	for rows.Next() {
		var t Target
		var kind string
		if err := rows.Scan(&t.ID, &t.Name, &kind, &t.Target, &t.Port, &t.Query, &t.QType, &t.Interval, &t.Count, &t.Timeout, &t.CreatedAt); err != nil {
			return nil, err
		}
		t.Kind = proto.Kind(kind)
		out = append(out, t)
	}
	return out, rows.Err()
}

func (p *Postgres) DeleteTarget(ctx context.Context, id string) error {
	return affected(p.pool.Exec(ctx, `DELETE FROM targets WHERE id = $1`, id))
}
