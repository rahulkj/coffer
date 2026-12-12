// Package metrics is a dependency-free Prometheus exposition layer.
//
// Coffer deliberately does not pull in a metrics SDK. The server already
// speaks HTTP and has exactly one process to instrument, so a few atomics and
// the text exposition format are enough — and they keep the module graph (and
// therefore the attack surface of the build) unchanged.
//
// Labels are chosen to be bounded on purpose. The route label comes from the
// ServeMux pattern, never the request path: a request for a secret must not
// create a time series named after that secret. There is no per-user label for
// the same reason.
package metrics

import (
	"fmt"
	"io"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// durationBuckets are the histogram boundaries in seconds. They span a health
// probe (sub-millisecond) through a slow Postgres write, with no bucket above
// the server's own 30s write timeout.
var durationBuckets = []float64{
	0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30,
}

type requestKey struct {
	method string
	route  string
	status int
}

type durationKey struct {
	method string
	route  string
}

type opKey struct {
	op      string
	outcome string
}

// Metrics is safe for concurrent use.
type Metrics struct {
	start     time.Time
	version   string
	goVersion string

	requests  sync.Map // requestKey -> *atomic.Uint64
	durations sync.Map // durationKey -> *histogram
	secretOps sync.Map // opKey -> *atomic.Uint64

	loginsAllow     atomic.Uint64
	loginsDeny      atomic.Uint64
	loginsThrottled atomic.Uint64

	auditFailures atomic.Uint64
	inFlight      atomic.Int64
	dbReady       atomic.Int64
	neverTokens   atomic.Int64
}

// New returns a registry scoped to one server process.
func New(version string) *Metrics {
	if version == "" {
		version = "dev"
	}
	return &Metrics{
		start:     time.Now(),
		version:   version,
		goVersion: runtime.Version(),
	}
}

// RequestStarted/RequestFinished bracket a request for the in-flight gauge.
func (m *Metrics) RequestStarted()  { m.inFlight.Add(1) }
func (m *Metrics) RequestFinished() { m.inFlight.Add(-1) }

// ObserveRequest records one completed request. route must be the ServeMux
// pattern (e.g. "/api/v1/secrets/{path...}"), not the concrete path.
func (m *Metrics) ObserveRequest(method, route string, status int, d time.Duration) {
	k := requestKey{method: method, route: route, status: status}
	c, _ := m.requests.LoadOrStore(k, new(atomic.Uint64))
	c.(*atomic.Uint64).Add(1)

	dk := durationKey{method: method, route: route}
	h, _ := m.durations.LoadOrStore(dk, newHistogram())
	h.(*histogram).observe(d.Seconds())
}

// Login records a login attempt outcome: "allow", "deny" or "throttled".
func (m *Metrics) Login(outcome string) {
	switch outcome {
	case "allow":
		m.loginsAllow.Add(1)
	case "throttled":
		m.loginsThrottled.Add(1)
	default:
		m.loginsDeny.Add(1)
	}
}

// SecretOperation records a secret action and its authorization outcome.
func (m *Metrics) SecretOperation(op, outcome string) {
	k := opKey{op: op, outcome: outcome}
	c, _ := m.secretOps.LoadOrStore(k, new(atomic.Uint64))
	c.(*atomic.Uint64).Add(1)
}

// AuditAppendFailed counts audit writes that did not land. It should be zero;
// a non-zero value means the log has a gap.
func (m *Metrics) AuditAppendFailed() { m.auditFailures.Add(1) }

// SetNeverExpiringTokens records how many live tokens never expire. A
// non-zero value is a deliberate operator choice (the create path allows
// it), and the gauge is what makes that choice auditable from outside:
// a pile of forever credentials accumulating unnoticed is the failure
// this exists to catch.
func (m *Metrics) SetNeverExpiringTokens(n int) { m.neverTokens.Store(int64(n)) }

// SetDatabaseReady is updated by the readiness probe.
func (m *Metrics) SetDatabaseReady(ok bool) {
	if ok {
		m.dbReady.Store(1)
		return
	}
	m.dbReady.Store(0)
}

// WriteTo renders the Prometheus text exposition format.
func (m *Metrics) WritePrometheus(w io.Writer) error {
	if err := m.writeHTTP(w); err != nil {
		return err
	}
	if err := m.writeDuration(w); err != nil {
		return err
	}
	if err := m.writeCounter(w, "coffer_auth_logins_total",
		"Login attempts by outcome.",
		map[string]uint64{
			"allow":     m.loginsAllow.Load(),
			"deny":      m.loginsDeny.Load(),
			"throttled": m.loginsThrottled.Load(),
		}); err != nil {
		return err
	}
	if err := m.writeSecretOps(w); err != nil {
		return err
	}

	if _, err := fmt.Fprintf(w,
		"# HELP coffer_http_requests_in_flight Requests currently being served.\n"+
			"# TYPE coffer_http_requests_in_flight gauge\n"+
			"coffer_http_requests_in_flight %d\n", m.inFlight.Load()); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w,
		"# HELP coffer_database_ready Whether the last readiness probe reached the database (1) or not (0).\n"+
			"# TYPE coffer_database_ready gauge\n"+
			"coffer_database_ready %d\n", m.dbReady.Load()); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w,
		"# HELP coffer_audit_append_failures_total Audit writes that failed to append.\n"+
			"# TYPE coffer_audit_append_failures_total counter\n"+
			"coffer_audit_append_failures_total %d\n", m.auditFailures.Load()); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w,
		"# HELP coffer_tokens_never_expiring Live tokens with no expiry.\n"+
			"# TYPE coffer_tokens_never_expiring gauge\n"+
			"coffer_tokens_never_expiring %d\n", m.neverTokens.Load()); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w,
		"# HELP coffer_uptime_seconds Seconds since the server started.\n"+
			"# TYPE coffer_uptime_seconds gauge\n"+
			"coffer_uptime_seconds %s\n", formatFloat(time.Since(m.start).Seconds())); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w,
		"# HELP coffer_build_info Build and runtime information; the value is always 1.\n"+
			"# TYPE coffer_build_info gauge\n"+
			"coffer_build_info{version=\"%s\",go_version=\"%s\"} 1\n",
		escapeLabel(m.version), escapeLabel(m.goVersion)); err != nil {
		return err
	}
	return nil
}

func (m *Metrics) writeHTTP(w io.Writer) error {
	keys := make([]requestKey, 0)
	m.requests.Range(func(k, _ any) bool {
		keys = append(keys, k.(requestKey))
		return true
	})
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].route != keys[j].route {
			return keys[i].route < keys[j].route
		}
		if keys[i].method != keys[j].method {
			return keys[i].method < keys[j].method
		}
		return keys[i].status < keys[j].status
	})

	if _, err := io.WriteString(w,
		"# HELP coffer_http_requests_total HTTP requests served, by method, route pattern and status.\n"+
			"# TYPE coffer_http_requests_total counter\n"); err != nil {
		return err
	}
	for _, k := range keys {
		c, ok := m.requests.Load(k)
		if !ok {
			continue
		}
		if _, err := fmt.Fprintf(w,
			"coffer_http_requests_total{method=\"%s\",route=\"%s\",status=\"%s\"} %d\n",
			escapeLabel(k.method), escapeLabel(k.route), strconv.Itoa(k.status),
			c.(*atomic.Uint64).Load()); err != nil {
			return err
		}
	}
	return nil
}

func (m *Metrics) writeDuration(w io.Writer) error {
	keys := make([]durationKey, 0)
	m.durations.Range(func(k, _ any) bool {
		keys = append(keys, k.(durationKey))
		return true
	})
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].route != keys[j].route {
			return keys[i].route < keys[j].route
		}
		return keys[i].method < keys[j].method
	})

	if _, err := io.WriteString(w,
		"# HELP coffer_http_request_duration_seconds Request latency by method and route pattern.\n"+
			"# TYPE coffer_http_request_duration_seconds histogram\n"); err != nil {
		return err
	}
	for _, k := range keys {
		h, ok := m.durations.Load(k)
		if !ok {
			continue
		}
		hist := h.(*histogram)
		hist.mu.Lock()
		for i, b := range durationBuckets {
			if _, err := fmt.Fprintf(w,
				"coffer_http_request_duration_seconds_bucket{method=\"%s\",route=\"%s\",le=\"%s\"} %d\n",
				escapeLabel(k.method), escapeLabel(k.route), formatFloat(b), hist.counts[i]); err != nil {
				hist.mu.Unlock()
				return err
			}
		}
		if _, err := fmt.Fprintf(w,
			"coffer_http_request_duration_seconds_bucket{method=\"%s\",route=\"%s\",le=\"+Inf\"} %d\n"+
				"coffer_http_request_duration_seconds_sum{method=\"%s\",route=\"%s\"} %s\n"+
				"coffer_http_request_duration_seconds_count{method=\"%s\",route=\"%s\"} %d\n",
			escapeLabel(k.method), escapeLabel(k.route), hist.count,
			escapeLabel(k.method), escapeLabel(k.route), formatFloat(hist.sum),
			escapeLabel(k.method), escapeLabel(k.route), hist.count); err != nil {
			hist.mu.Unlock()
			return err
		}
		hist.mu.Unlock()
	}
	return nil
}

func (m *Metrics) writeSecretOps(w io.Writer) error {
	keys := make([]opKey, 0)
	m.secretOps.Range(func(k, _ any) bool {
		keys = append(keys, k.(opKey))
		return true
	})
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].op != keys[j].op {
			return keys[i].op < keys[j].op
		}
		return keys[i].outcome < keys[j].outcome
	})

	if _, err := io.WriteString(w,
		"# HELP coffer_secret_operations_total Secret operations by action and authorization outcome.\n"+
			"# TYPE coffer_secret_operations_total counter\n"); err != nil {
		return err
	}
	for _, k := range keys {
		c, ok := m.secretOps.Load(k)
		if !ok {
			continue
		}
		if _, err := fmt.Fprintf(w,
			"coffer_secret_operations_total{operation=\"%s\",outcome=\"%s\"} %d\n",
			escapeLabel(k.op), escapeLabel(k.outcome), c.(*atomic.Uint64).Load()); err != nil {
			return err
		}
	}
	return nil
}

func (m *Metrics) writeCounter(w io.Writer, name, help string, values map[string]uint64) error {
	if _, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", name, help, name); err != nil {
		return err
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if _, err := fmt.Fprintf(w, "%s{outcome=\"%s\"} %d\n", name, escapeLabel(k), values[k]); err != nil {
			return err
		}
	}
	return nil
}

type histogram struct {
	mu     sync.Mutex
	counts []uint64 // cumulative; len(durationBuckets) cartesian buckets
	sum    float64
	count  uint64
}

func newHistogram() *histogram {
	return &histogram{counts: make([]uint64, len(durationBuckets))}
}

func (h *histogram) observe(seconds float64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.count++
	h.sum += seconds
	for i, b := range durationBuckets {
		if seconds <= b {
			h.counts[i]++
		}
	}
}

func formatFloat(v float64) string {
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// escapeLabel follows the Prometheus text-format escaping rules for label
// values: backslash, double quote and newline.
func escapeLabel(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`).Replace(s)
}
