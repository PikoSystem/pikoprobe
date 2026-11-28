// SPDX-License-Identifier: AGPL-3.0-only

// Command pikoprobe-controller runs the PikoProbe controller: the agent API,
// the admin and public APIs, Prometheus metrics and the web UI.
//
// Configuration comes from flags or PIKOPROBE_* environment variables.
// Without PIKOPROBE_POSTGRES and PIKOPROBE_CLICKHOUSE it keeps everything
// in memory, which is only meant for trying it out.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/PikoSystem/pikoprobe/internal/controller"
	"github.com/PikoSystem/pikoprobe/internal/policy"
	"github.com/PikoSystem/pikoprobe/internal/proto"
	"github.com/PikoSystem/pikoprobe/internal/store"
)

func env(name, def string) string {
	if v, ok := os.LookupEnv(name); ok {
		return v
	}
	return def
}

func envBool(name string) bool {
	v, _ := strconv.ParseBool(os.Getenv(name))
	return v
}

func main() {
	var (
		listen       = flag.String("listen", env("PIKOPROBE_LISTEN", ":8080"), "listen address")
		pgDSN        = flag.String("postgres", env("PIKOPROBE_POSTGRES", ""), "PostgreSQL URL (env PIKOPROBE_POSTGRES)")
		chURL        = flag.String("clickhouse", env("PIKOPROBE_CLICKHOUSE", ""), "ClickHouse HTTP URL, http://user:pass@host:8123/db (env PIKOPROBE_CLICKHOUSE)")
		keyPath      = flag.String("key", env("PIKOPROBE_KEY", "/var/lib/pikoprobe/controller.key"), "controller signing key, created if missing")
		siteName     = flag.String("site-name", env("PIKOPROBE_SITE_NAME", "PikoProbe"), "name shown in the UI")
		baseURL      = flag.String("base-url", env("PIKOPROBE_BASE_URL", ""), "public URL, for canonical links and the sitemap")
		public       = flag.Bool("public", envBool("PIKOPROBE_PUBLIC"), "let search engines index the overview pages")
		trustProxy   = flag.Bool("trust-proxy", envBool("PIKOPROBE_TRUST_PROXY"), "read the client IP from X-Forwarded-For (only behind your own reverse proxy)")
		allowPrivate = flag.Bool("allow-private", envBool("PIKOPROBE_ALLOW_PRIVATE"), "allow private and loopback targets (private deployments only)")
		tlsCert      = flag.String("tls-cert", env("PIKOPROBE_TLS_CERT", ""), "TLS certificate file; without it, serve plain HTTP behind a TLS proxy")
		tlsKey       = flag.String("tls-key", env("PIKOPROBE_TLS_KEY", ""), "TLS key file")
		showVersion  = flag.Bool("version", false, "print the version and exit")
	)
	flag.Parse()
	if *showVersion {
		fmt.Println("pikoprobe-controller", proto.Version)
		return
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	key, err := loadOrCreateKey(*keyPath)
	if err != nil {
		fatal(log, "signing key", err)
	}

	var meta store.Meta
	var results store.Results
	switch {
	case *pgDSN == "" && *chURL == "":
		log.Warn("no database configured: using the in-memory store, all data is lost on restart")
		mem := store.NewMemory()
		meta, results = mem, mem
	case *pgDSN == "" || *chURL == "":
		fatal(log, "configuration", errors.New("set both PIKOPROBE_POSTGRES and PIKOPROBE_CLICKHOUSE, or neither"))
	default:
		pg, err := retry(ctx, log, "postgres", func() (*store.Postgres, error) { return store.OpenPostgres(ctx, *pgDSN) })
		if err != nil {
			fatal(log, "postgres", err)
		}
		defer pg.Close()
		ch, err := retry(ctx, log, "clickhouse", func() (*store.ClickHouse, error) { return store.OpenClickHouse(ctx, *chURL) })
		if err != nil {
			fatal(log, "clickhouse", err)
		}
		meta, results = pg, ch
	}

	adminToken := os.Getenv("PIKOPROBE_ADMIN_TOKEN")
	if adminToken == "" {
		log.Warn("PIKOPROBE_ADMIN_TOKEN is not set: the admin API is disabled")
	} else if len(adminToken) < 24 {
		fatal(log, "configuration", errors.New("PIKOPROBE_ADMIN_TOKEN must be at least 24 characters"))
	}
	pol := policy.Default()
	pol.AllowPrivate = *allowPrivate
	srv, err := controller.New(meta, results, key, controller.Options{
		AdminToken: adminToken, Public: *public, TrustProxy: *trustProxy,
		SiteName: *siteName, BaseURL: *baseURL, Policy: pol,
	}, log)
	if err != nil {
		fatal(log, "setup", err)
	}
	hs := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	log.Info("controller listening", "addr", *listen, "version", proto.Version, "public", *public)
	if *tlsCert != "" {
		err = hs.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		err = hs.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		fatal(log, "server", err)
	}
}

// retry waits for a database that may still be starting, for up to a minute.
func retry[T any](ctx context.Context, log *slog.Logger, name string, open func() (T, error)) (T, error) {
	var v T
	var err error
	for i := 0; i < 30; i++ {
		if v, err = open(); err == nil {
			return v, nil
		}
		log.Warn("waiting for "+name, "err", err)
		select {
		case <-ctx.Done():
			return v, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return v, err
}

// loadOrCreateKey reads a base64 Ed25519 seed, or creates one with mode 0600.
func loadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, errors.New("key file is not a base64 Ed25519 seed")
		}
		return ed25519.NewKeyFromSeed(seed), nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	data := base64.StdEncoding.EncodeToString(priv.Seed()) + "\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		return nil, err
	}
	return priv, nil
}

func fatal(log *slog.Logger, msg string, err error) {
	log.Error(msg, "err", err)
	os.Exit(1)
}
