package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path"
	"strings"
	"syscall"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/apierr"
	"github.com/EyalWorkNow/blackbox/services/control/internal/config"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if len(os.Args) == 3 && os.Args[1] == "config" && os.Args[2] == "check" {
		msg, err := configCheck(os.LookupEnv)
		if err != nil {
			for _, line := range strings.Split(err.Error(), "\n") {
				fmt.Fprintln(os.Stderr, "config error:", line)
			}
			os.Exit(2)
		}
		fmt.Println(msg)
		return
	}
	// Production-unsafe settings are refused by EVERY command, not only by
	// `control config check` (key-file modes, DSN TLS, dev-only escape hatches).
	if err := config.Safety(os.LookupEnv); err != nil {
		log.Error("unsafe configuration", "err", err)
		os.Exit(2)
	}
	if len(os.Args) >= 2 {
		ctx := context.Background()
		var err error
		switch cmd, args := os.Args[1], os.Args[2:]; {
		case cmd == "adopt":
			err = adoptCmd(ctx, args, os.LookupEnv, os.Stdout)
		case cmd == "close-adoption":
			err = closeAdoptionCmd(ctx, args, os.LookupEnv, os.Stdout)
		case len(args) != 0:
			err = errors.New(cmd + " takes no arguments")
		default:
			err = simpleCmd(ctx, cmd, log)
		}
		if err != nil {
			log.Error(os.Args[1]+" failed", "err", err)
			os.Exit(1)
		}
		return
	}
	cfg, err := config.Load(os.LookupEnv)
	if err != nil {
		log.Error("invalid configuration", "err", err)
		os.Exit(2)
	}
	ops := &Ops{Log: log}
	var extra []func(*http.ServeMux)
	if cfg.DataPool != nil {
		svc, closeFn, err := dataPool(context.Background(), cfg, log)
		if err != nil {
			log.Error("data pool unavailable", "err", err)
			os.Exit(2)
		}
		defer closeFn()
		extra = append(extra, svc.Register)
		if d := cfg.DataPool; d.WebDir != "" {
			web, err := newWebApp(d.WebDir, d.OIDCIssuer, d.WebClientID)
			if err != nil {
				log.Error("web app unavailable", "err", err)
				os.Exit(2)
			}
			extra = append(extra, web.Register)
		}
		ops.Checks = poolChecks(svc, cfg.Env, lifecycleAnchor(svc.Life))
	}
	if cfg.OpsListenAddr != "" {
		osrv := &http.Server{Addr: cfg.OpsListenAddr, Handler: ops.OpsHandler(), ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 8 << 10}
		ln, err := net.Listen("tcp", cfg.OpsListenAddr)
		if err != nil {
			log.Error("ops listener failed", "err", err)
			os.Exit(1)
		}
		go func() { _ = osrv.Serve(ln) }()
		defer osrv.Close()
		log.Info("ops listening (GET /readyz, GET /metrics)", "addr", cfg.OpsListenAddr)
	}
	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           ops.Count(Routes(log, extra...)),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(sctx); err != nil {
			log.Error("shutdown incomplete", "err", err)
		}
	}()
	log.Info("control listening", "addr", cfg.ListenAddr, "env", cfg.Env)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("server failed", "err", err)
		os.Exit(1)
	}
	<-drained // ListenAndServe returns immediately on Shutdown; wait for in-flight requests.
}

// Routes is the full public surface. Anything not registered exactly is NOT_FOUND
// in the standard error shape: no ServeMux redirects, no 405 (avoids route
// enumeration; revisit when CORS preflight is needed), no default HTML.
func Routes(log *slog.Logger, extra ...func(*http.ServeMux)) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	for _, register := range extra {
		register(mux)
	}
	return guard(mux, log)
}

func guard(mux *http.ServeMux, log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Always server-generated: client-supplied IDs are untrusted.
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		id := hex.EncodeToString(b)
		h := w.Header()
		h.Set("X-Correlation-ID", id)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")

		// Non-canonical paths would get a ServeMux 301; refuse them instead.
		if r.URL.Path != path.Clean(r.URL.Path) {
			apierr.Write(w, apierr.NotFound, id)
			return
		}
		if _, pattern := mux.Handler(r); pattern == "" {
			apierr.Write(w, apierr.NotFound, id)
			return
		}
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				log.Error("handler panic", "correlation_id", id, "panic", v)
				apierr.Write(w, apierr.Internal, id)
			}
		}()
		mux.ServeHTTP(w, r)
	})
}

// simpleCmd runs the operator commands that take no arguments.
func simpleCmd(ctx context.Context, cmd string, log *slog.Logger) (err error) {
	switch cmd {
	case "migrate":
		if err = migrate(ctx, os.LookupEnv); err == nil {
			log.Info("migrations applied, runtime grants refreshed")
		}
	case "ledger-init":
		var id string
		if id, err = ledgerInit(ctx, os.LookupEnv); err == nil {
			log.Info("ledger ready", "ledger_id", id)
		}
	case "anchor-bootstrap":
		err = anchorBootstrap(ctx, os.LookupEnv, log)
	case "member-create":
		var id string
		if id, err = memberCreate(ctx, os.LookupEnv); err == nil {
			log.Info("membership created through the ledger", "membership_id", id)
		}
	case "tenant-create":
		var id string
		if id, err = tenantCreate(ctx, os.LookupEnv); err == nil {
			log.Info("tenant created with its owner membership through the ledger", "tenant_id", id)
			fmt.Println(id)
		}
	case "sup-grant":
		if err = supGrant(ctx, os.LookupEnv); err == nil {
			log.Info("supervisor role privileges set")
		}
	case "reconcile":
		sctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		err = reconcileLoop(sctx, os.LookupEnv, log)
		stop()
		if errors.Is(err, context.Canceled) {
			err = nil
		}
	default:
		err = errors.New("unknown command (migrate | ledger-init | member-create | tenant-create | sup-grant | adopt | close-adoption | reconcile | anchor-bootstrap | config check)")
	}
	return err
}
