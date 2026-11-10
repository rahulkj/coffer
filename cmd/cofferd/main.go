// Command cofferd is the Coffer secrets server.
//
// It stores secrets encrypted at rest under hierarchical paths and serves
// them over HTTP to authenticated clients. Configuration is entirely from
// the environment — see .envrc.example for the full set.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rahulkj/coffer/internal/crypto"
	"github.com/rahulkj/coffer/internal/server"
	"github.com/rahulkj/coffer/internal/store"
)

const usage = `cofferd — encrypted secrets server

Usage:
  cofferd                 run the server
  cofferd healthcheck     probe a running server and exit 0/1 (for HEALTHCHECK)
  cofferd -h | --help     show this help
  cofferd -version        print version

Environment:
  COFFER_LISTEN           address to listen on            (default :8080)
  COFFER_DB_DRIVER        "postgres" or "sqlite"          (default sqlite)
  DATABASE_URL            postgres connection string
  COFFER_DB_MAX_OPEN_CONNS  postgres connection-pool ceiling (default 10)
  COFFER_DB_MAX_IDLE_CONNS  postgres idle connections        (default 5)
  COFFER_SQLITE_PATH      sqlite file path                (default ./coffer.db)
  COFFER_MASTER_KEY       base64 32-byte key, REQUIRED
  COFFER_ACTIVE_KEY_ID    id the active key is stored under (default k1)
  COFFER_OLD_KEYS         retired keys, "id=base64,id=base64" — decrypt only
  COFFER_TOKEN_TTL        how long a bearer token lives    (default 12h)
  COFFER_ADMIN_USERNAME   bootstrap admin username         (default admin)
  COFFER_ADMIN_PASSWORD   bootstrap admin password; generated if unset
  COFFER_LOG_LEVEL        debug, info, warn, error         (default info)
  COFFER_TRUSTED_PROXIES  CIDRs whose X-Forwarded-For is trusted (default: none)
  COFFER_METRICS_TOKEN    bearer token for GET /metrics; unset = admin session only
  COFFER_LOGIN_RATE       login attempts per minute per address (default 10)
  COFFER_PERSONAL_NAMESPACE  "false" disables the implicit /users/<name> grant (default true)
  COFFER_HEALTH_URL       target for "cofferd healthcheck" (default http://127.0.0.1:8080/healthz)

Exit codes:
  0  clean shutdown (or, for healthcheck, the server answered 2xx)
  1  configuration or startup failure (or healthcheck failed)
`

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "-h", "--help", "help":
			fmt.Print(usage)
			return
		case "-version", "--version", "version":
			fmt.Println(version)
			return
		case "healthcheck":
			// Exit status IS the result: Docker and a k8s exec probe both
			// read the code, so this path prints nothing on success and a
			// single line on failure — anything more would end up in
			// `docker inspect` output nobody reads until something is
			// already wrong.
			os.Exit(runHealthCheck())
		default:
			fmt.Fprintf(os.Stderr, "cofferd: unknown argument %q\n\n%s", os.Args[1], usage)
			os.Exit(1)
		}
	}
	if err := run(); err != nil {
		// Printed to stderr without the structured logger: a startup failure
		// should read as a sentence, not as JSON an operator has to parse
		// while the deployment is not coming up.
		fmt.Fprintln(os.Stderr, "cofferd: "+err.Error())
		os.Exit(1)
	}
}

// version is stamped by the Dockerfile via -ldflags. A zero value in local
// development is expected and harmless.
var version = "dev"

func run() error {
	level := slog.LevelInfo
	switch strings.ToLower(env("COFFER_LOG_LEVEL", "info")) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The master key is checked before anything else opens. A missing key is
	// the most common startup failure and it should be the first thing
	// reported — otherwise the operator sees a database error and goes
	// debugging the wrong layer.
	ring, err := buildRing()
	if err != nil {
		return err
	}

	st, err := openStore(ctx)
	if err != nil {
		return err
	}
	defer st.Close()

	ttl, err := time.ParseDuration(env("COFFER_TOKEN_TTL", "12h"))
	if err != nil || ttl <= 0 {
		return fmt.Errorf("COFFER_TOKEN_TTL must be a positive duration, got %q", os.Getenv("COFFER_TOKEN_TTL"))
	}

	trusted, err := server.ParseTrustedProxies(os.Getenv("COFFER_TRUSTED_PROXIES"))
	if err != nil {
		return err
	}

	loginRate := 10
	if raw := strings.TrimSpace(os.Getenv("COFFER_LOGIN_RATE")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			return fmt.Errorf("COFFER_LOGIN_RATE must be a positive integer, got %q", raw)
		}
		loginRate = n
	}

	cfg := server.Config{
		Addr:              env("COFFER_LISTEN", ":8080"),
		TokenTTL:          ttl,
		BootstrapAdmin:    env("COFFER_ADMIN_USERNAME", "admin"),
		BootstrapPassword: os.Getenv("COFFER_ADMIN_PASSWORD"),
		// Cookies are only set by nothing in this API — tokens travel in
		// the Authorization header. The flag exists for future browser use
		// and defaults to the secure choice.
		InsecureCookies:          strings.EqualFold(os.Getenv("COFFER_INSECURE_COOKIES"), "true"),
		Version:                  version,
		TrustedProxies:           trusted,
		MetricsToken:             strings.TrimSpace(os.Getenv("COFFER_METRICS_TOKEN")),
		LoginAttemptsPerMinute:   loginRate,
		DisablePersonalNamespace: strings.EqualFold(env("COFFER_PERSONAL_NAMESPACE", "true"), "false"),
	}

	if created, err := server.Bootstrap(ctx, st, cfg, log); err != nil {
		return err
	} else if created {
		log.Info("bootstrap admin created")
	}

	srv := server.New(cfg, st, ring, log)

	httpSrv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		// A secrets API serves small documents. A long write timeout would
		// let a slow client hold a connection (and a connection slot) open;
		// nothing legitimate needs more than a few seconds.
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
		// A bearer token and a handful of proxy headers fit easily in 64 KiB.
		// Bounding the header below Go's 1 MiB default removes memory a
		// hostile client would otherwise be allowed to spend per connection.
		MaxHeaderBytes: 64 << 10,
		// Route net/http's own errors (malformed requests, TLS handshake
		// failures) through the structured logger instead of the default
		// stderr sink, so the process emits one log format.
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("cofferd listening",
			"addr", cfg.Addr,
			"version", version,
			"driver", st.Driver(),
			"active_key", ring.ActiveID(),
			"key_ids", ring.KeyIDs(),
		)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		log.Info("shutting down")
	}

	// Graceful: stop accepting, then give in-flight requests a bounded
	// window to finish. K8s sends SIGTERM then SIGKILL after the grace
	// period; matching that with our own deadline means a request is not
	// cut off mid-response by our own shutdown.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	log.Info("stopped")
	return nil
}

// runHealthCheck probes a running server and returns a process exit code.
//
// # Why a subcommand rather than curl
//
// The final image is `scratch`: no shell, no curl, no wget. A HEALTHCHECK in
// shell form would fail with "exec /bin/sh: no such file or directory" — which
// reports as an unhealthy container rather than as a broken image, so the
// first thing noticed is a Deployment that never becomes Ready. Having the
// binary probe itself keeps the probe, the server and the image in agreement
// about what exists.
//
// Kubernetes does not read Docker's HEALTHCHECK at all — its liveness and
// readiness probes are configured in the manifest and use /healthz and
// /readyz over HTTP directly. This exists for `docker run` and
// docker-compose, where nothing else provides it.
//
// # Why /healthz and not /readyz
//
// Liveness must not depend on the database. A Postgres blip should stop the
// pod from receiving traffic (readiness), not restart it (liveness): a
// restart cannot fix an unreachable database and takes down a process that
// would have recovered on its own the moment the database came back. The two
// probes are deliberately different endpoints for exactly this reason.
func runHealthCheck() int {
	target := os.Getenv("COFFER_HEALTH_URL")
	if target == "" {
		target = "http://127.0.0.1:8080/healthz"
	}
	if listen := os.Getenv("COFFER_LISTEN"); listen != "" && os.Getenv("COFFER_HEALTH_URL") == "" {
		// Default to whatever the server is actually bound to, so a
		// non-default port needs no second variable to stay in sync.
		host := listen
		if strings.HasPrefix(host, ":") {
			host = "127.0.0.1" + host
		}
		target = "http://" + host + "/healthz"
	}

	client := &http.Client{
		// The probe has to be bounded well below Docker's 5s default, or
		// a slow response is reported as a timeout by the runner before
		// this code gets to decide for itself.
		Timeout: 3 * time.Second,
	}
	resp, err := client.Get(target)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cofferd healthcheck: "+err.Error())
		return 1
	}
	defer resp.Body.Close()
	// Drain a little of the body so the connection can be reused; nothing
	// in the body matters, the status is the whole answer.
	_, _ = io.CopyN(io.Discard, resp.Body, 4096)

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		fmt.Fprintf(os.Stderr, "cofferd healthcheck: %s returned %d\n", target, resp.StatusCode)
		return 1
	}
	return 0
}

// buildRing loads the master key ring.
//
// COFFER_OLD_KEYS is deliberately strict: malformed entries fail the boot
// rather than being skipped. A silently ignored retired key turns a
// rotation into a decryption failure later, on a row nobody is looking at,
// with an error that says "unknown key" and no hint that it was ever
// configured.
func buildRing() (*crypto.Ring, error) {
	activeID := env("COFFER_ACTIVE_KEY_ID", "k1")
	active := os.Getenv("COFFER_MASTER_KEY")
	if active == "" {
		return nil, errors.New("COFFER_MASTER_KEY is required — generate one with `keyring keygen` " +
			"(base64 of 32 random bytes, e.g. `openssl rand -base64 32`)")
	}

	var old map[string]string
	if spec := os.Getenv("COFFER_OLD_KEYS"); spec != "" {
		old = map[string]string{}
		for _, pair := range strings.Split(spec, ",") {
			pair = strings.TrimSpace(pair)
			if pair == "" {
				continue
			}
			// Split on the first '=' only: base64 uses '=' as padding, so
			// splitting on all of them would truncate the key.
			id, val, ok := strings.Cut(pair, "=")
			if !ok || id == "" || val == "" {
				return nil, fmt.Errorf(
					"COFFER_OLD_KEYS entry %q is malformed — expected id=base64 separated by commas", pair)
			}
			old[strings.TrimSpace(id)] = strings.TrimSpace(val)
		}
		if len(old) == 0 {
			return nil, errors.New("COFFER_OLD_KEYS is set but contains no entries")
		}
	}

	ring, err := crypto.NewRing(activeID, active, old)
	if err != nil {
		return nil, fmt.Errorf("COFFER_MASTER_KEY: %w", err)
	}
	return ring, nil
}

// openStore connects and migrates.
func openStore(ctx context.Context) (*store.Store, error) {
	driver := env("COFFER_DB_DRIVER", "sqlite")

	var dsn string
	switch strings.ToLower(driver) {
	case "sqlite", "sqlite3":
		path := env("COFFER_SQLITE_PATH", "./coffer.db")
		dsn = path
		// modernc.org/sqlite's DSN accepts pragmas as query parameters. WAL
		// and a busy timeout are what keep concurrent reads from failing
		// with SQLITE_BUSY while a write is in flight. secure_delete zeroes
		// freed pages; the payload is encrypted anyway, but defence in depth
		// costs one pragma.
		dsn += "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=secure_delete(1)"
		if err := ensureDir(path); err != nil {
			return nil, err
		}
	case "postgres", "pg":
		dsn = os.Getenv("DATABASE_URL")
		if dsn == "" {
			return nil, errors.New("DATABASE_URL is required when COFFER_DB_DRIVER=postgres")
		}
		driver = store.DriverPostgres
	default:
		return nil, fmt.Errorf("COFFER_DB_DRIVER must be sqlite or postgres, got %q", driver)
	}

	st, err := store.Open(ctx, driver, dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	// A pool per replica multiplies. These overrides let an operator raise
	// concurrency after checking Postgres max_connections, or shrink it when
	// adding replicas, instead of editing the hard-coded default.
	if driver == store.DriverPostgres {
		if raw := strings.TrimSpace(os.Getenv("COFFER_DB_MAX_OPEN_CONNS")); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n <= 0 {
				st.Close()
				return nil, fmt.Errorf("COFFER_DB_MAX_OPEN_CONNS must be a positive integer, got %q", raw)
			}
			st.SetMaxOpenConns(n)
		}
		if raw := strings.TrimSpace(os.Getenv("COFFER_DB_MAX_IDLE_CONNS")); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 0 {
				st.Close()
				return nil, fmt.Errorf("COFFER_DB_MAX_IDLE_CONNS must be a non-negative integer, got %q", raw)
			}
			st.SetMaxIdleConns(n)
		}
	}
	// The directory is created 0700 above, but the file itself is created by
	// the driver under the process umask. Tighten it (and WAL/SHM siblings)
	// explicitly so a permissive umask cannot leave the encrypted database
	// readable by another local account.
	if driver == store.DriverSQLite {
		hardenSQLiteFiles(env("COFFER_SQLITE_PATH", "./coffer.db"))
	}
	return st, nil
}

// ensureDir creates the parent directory of a sqlite file. Without it the
// first boot into a fresh volume fails with a confusing "unable to open
// database file" from deep inside the driver.
func ensureDir(path string) error {
	if path == ":memory:" || strings.HasPrefix(path, "file::memory:") {
		return nil
	}
	i := strings.LastIndexAny(path, "/\\")
	if i <= 0 {
		return nil // relative filename in the working directory
	}
	dir := path[:i]
	// 0700, not 0750: the database is a bearer of ciphertext and the audit
	// log, and there is no reason for a group to read either.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create database directory %s: %w", dir, err)
	}
	return nil
}

// hardenSQLiteFiles best-effort chmods the database and its WAL sidecars.
// Failure is not fatal on platforms where chmod semantics differ, so the
// error is deliberately ignored after the attempt.
func hardenSQLiteFiles(path string) {
	if path == "" || path == ":memory:" || strings.HasPrefix(path, "file::memory:") {
		return
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		_ = os.Chmod(path+suffix, 0o600)
	}
}

// env reads a variable with a default, trimming whitespace so a value
// pasted into a YAML block scalar with a trailing newline still works.
func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}
