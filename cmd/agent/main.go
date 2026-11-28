// SPDX-License-Identifier: Apache-2.0

// Command pikoprobe-agent runs the PikoProbe measurement agent.
//
//	pikoprobe-agent -controller https://probe.example.com -token ppe_... -enroll-only
//	pikoprobe-agent                      # run with the saved state
//	pikoprobe-agent measure -kind ping -target 1.1.1.1
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/PikoSystem/pikoprobe/internal/agent"
	"github.com/PikoSystem/pikoprobe/internal/measure"
	"github.com/PikoSystem/pikoprobe/internal/policy"
	"github.com/PikoSystem/pikoprobe/internal/proto"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "measure" {
		os.Exit(measureCmd(os.Args[2:]))
	}
	host, _ := os.Hostname()
	var (
		controller    = flag.String("controller", "", "controller URL, for example https://probe.example.com (needed to enroll)")
		token         = flag.String("token", "", "one-time enrollment token")
		name          = flag.String("name", host, "probe name shown in the UI")
		city          = flag.String("city", "", "city shown in the UI")
		country       = flag.String("country", "", "country shown in the UI")
		provider      = flag.String("provider", "", "hosting provider or network shown in the UI")
		stateDir      = flag.String("state-dir", "/var/lib/pikoprobe-agent", "directory for the key, state and result spool")
		caFile        = flag.String("ca", "", "PEM file with the only CA to trust for the controller")
		allowPrivate  = flag.Bool("allow-private", false, "allow private and loopback targets (private deployments only)")
		allowInsecure = flag.Bool("allow-insecure", false, "allow a plain http:// controller URL (testing only)")
		enrollOnly    = flag.Bool("enroll-only", false, "enroll, save the state and exit")
		concurrency   = flag.Int("concurrency", 8, "measurements that may run at the same time")
		showVersion   = flag.Bool("version", false, "print the version and exit")
	)
	flag.Parse()
	if *showVersion {
		fmt.Println("pikoprobe-agent", proto.Version)
		return
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	hc, err := agent.NewHTTPClient(*caFile)
	if err != nil {
		fatal(log, "tls setup", err)
	}
	state, err := agent.LoadState(*stateDir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if *controller == "" || *token == "" {
			fatal(log, "not enrolled yet", errors.New("run once with -controller and -token"))
		}
		if err := checkURL(*controller, *allowInsecure); err != nil {
			fatal(log, "controller url", err)
		}
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			fatal(log, "key generation", err)
		}
		ectx, cancel := context.WithTimeout(ctx, 30*time.Second)
		resp, err := agent.Enroll(ectx, hc, *controller, proto.EnrollRequest{
			Token: *token, Name: *name, PublicKey: pub, Version: proto.Version,
			City: *city, Country: *country, Provider: *provider,
		})
		cancel()
		if err != nil {
			fatal(log, "enrollment failed", err)
		}
		state = &agent.State{ControllerURL: *controller, ProbeID: resp.ProbeID, PrivateKey: priv, ControllerKey: resp.ControllerKey}
		if err := state.Save(*stateDir); err != nil {
			fatal(log, "save state", err)
		}
		log.Info("enrolled", "probe", state.ProbeID, "state", *stateDir)
	case err != nil:
		fatal(log, "load state", err)
	default:
		if *token != "" {
			log.Warn("already enrolled, ignoring -token", "probe", state.ProbeID)
		}
	}
	if *enrollOnly {
		return
	}
	if err := checkURL(state.ControllerURL, *allowInsecure); err != nil {
		fatal(log, "controller url", err)
	}

	pol := policy.Default()
	pol.AllowPrivate = *allowPrivate
	a := &agent.Agent{
		Client:        &agent.Client{HTTP: hc, State: state},
		Runner:        measure.Runner{Policy: pol},
		Log:           log,
		SpoolPath:     filepath.Join(*stateDir, "spool.jsonl"),
		MaxConcurrent: *concurrency,
	}
	log.Info("agent started", "probe", state.ProbeID, "controller", state.ControllerURL, "version", proto.Version)
	if err := a.Run(ctx); err != nil {
		fatal(log, "agent stopped", err)
	}
	log.Info("agent stopped")
}

func checkURL(raw string, allowInsecure bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme == "https" || (u.Scheme == "http" && allowInsecure) {
		return nil
	}
	return errors.New("controller URL must use https (use -allow-insecure only for local tests)")
}

func fatal(log *slog.Logger, msg string, err error) {
	log.Error(msg, "err", err)
	os.Exit(1)
}

// measureCmd runs one measurement and prints the result as JSON. It is a
// debugging aid and uses the same policy as the agent.
func measureCmd(args []string) int {
	fl := flag.NewFlagSet("measure", flag.ExitOnError)
	kind := fl.String("kind", "ping", "ping, tcp, dns or http")
	target := fl.String("target", "", "host or IP; resolver IP for dns; URL for http")
	port := fl.Int("port", 443, "tcp port")
	query := fl.String("query", "example.com", "dns name to resolve")
	qtype := fl.String("qtype", "A", "dns query type: A, AAAA, NS, MX or TXT")
	count := fl.Int("count", 5, "ping packets")
	timeout := fl.Int("timeout", 5, "timeout in seconds")
	allowPrivate := fl.Bool("allow-private", false, "allow private and loopback targets")
	_ = fl.Parse(args)
	pol := policy.Default()
	pol.AllowPrivate = *allowPrivate
	m := proto.Measurement{ID: "cli", Kind: proto.Kind(*kind), Target: *target, Interval: policy.MinInterval, Timeout: *timeout}
	switch m.Kind {
	case proto.KindPing:
		m.Count = *count
	case proto.KindTCP:
		m.Port = *port
	case proto.KindDNS:
		m.Query, m.QType = *query, *qtype
	}
	res := measure.Runner{Policy: pol}.Run(context.Background(), m)
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res)
	if !res.OK {
		return 1
	}
	return 0
}
