package metrics

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestWriteToExposesTheExpectedSeries(t *testing.T) {
	m := New("v9.9.9")
	m.RequestStarted()
	m.RequestFinished()
	m.ObserveRequest("GET", "/api/v1/secrets/{path...}", 200, 2*time.Millisecond)
	m.Login("allow")
	m.Login("deny")
	m.Login("throttled")
	m.SecretOperation("read", "allow")
	m.SecretOperation("write", "deny")
	m.AuditAppendFailed()
	m.SetDatabaseReady(true)

	var buf bytes.Buffer
	if err := m.WritePrometheus(&buf); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	body := buf.String()

	for _, want := range []string{
		`coffer_http_requests_total{method="GET",route="/api/v1/secrets/{path...}",status="200"} 1`,
		`coffer_http_request_duration_seconds_count{method="GET",route="/api/v1/secrets/{path...}"} 1`,
		`coffer_http_request_duration_seconds_bucket{method="GET",route="/api/v1/secrets/{path...}",le="+Inf"} 1`,
		`coffer_auth_logins_total{outcome="allow"} 1`,
		`coffer_auth_logins_total{outcome="deny"} 1`,
		`coffer_auth_logins_total{outcome="throttled"} 1`,
		`coffer_secret_operations_total{operation="read",outcome="allow"} 1`,
		`coffer_secret_operations_total{operation="write",outcome="deny"} 1`,
		`coffer_audit_append_failures_total 1`,
		`coffer_database_ready 1`,
		`coffer_http_requests_in_flight 0`,
		`coffer_build_info{version="v9.9.9",`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q\n%s", want, body)
		}
	}
}

func TestLabelValuesAreEscaped(t *testing.T) {
	var buf bytes.Buffer
	m := New("v1")
	m.ObserveRequest("GET", "weird\"route\nwith\\chars", 200, time.Millisecond)
	if err := m.WritePrometheus(&buf); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "weird\"route") {
		t.Errorf("unescaped quote in label:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), `weird\"route\nwith\\chars`) {
		t.Errorf("label escaping missing:\n%s", buf.String())
	}
}
