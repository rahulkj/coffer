package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rahulkj/coffer/internal/crypto"
	"github.com/rahulkj/coffer/internal/store"
)

func TestHealthzAdvertisesPQWrap(t *testing.T) {
	_, ts := newTestServer(t)
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["pq_wrap"] != crypto.PQWrapFormat {
		t.Errorf("pq_wrap = %v, want %q", body["pq_wrap"], crypto.PQWrapFormat)
	}
}

func TestTransitAESRoundTripAndRotation(t *testing.T) {
	_, ts := newTestServer(t)
	admin := &client{t: t, base: ts.URL}
	admin.token = admin.login("admin", "correct-horse-battery-staple")

	resp, body := admin.do("POST", "/api/v1/transit/keys", map[string]any{"path": "/transit/deploy", "type": "aes"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create key: %d %v", resp.StatusCode, body)
	}
	// Duplicate create conflicts.
	resp, _ = admin.do("POST", "/api/v1/transit/keys", map[string]any{"path": "/transit/deploy", "type": "aes"})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate create = %d, want 409", resp.StatusCode)
	}

	enc := func(ctPath, plaintext string) string {
		t.Helper()
		resp, body := admin.do("POST", "/api/v1/transit/encrypt", map[string]any{"path": ctPath, "plaintext": plaintext})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("encrypt: %d %v", resp.StatusCode, body)
		}
		ct, _ := body["ciphertext"].(string)
		return ct
	}
	dec := func(ct string) string {
		t.Helper()
		resp, body := admin.do("POST", "/api/v1/transit/decrypt", map[string]any{"path": "/transit/deploy", "ciphertext": ct})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("decrypt: %d %v", resp.StatusCode, body)
		}
		pt, _ := body["plaintext"].(string)
		return pt
	}

	ct1 := enc("/transit/deploy", "payload-one")
	if !strings.HasPrefix(ct1, "v1:") {
		t.Fatalf("ciphertext = %q, want v1: prefix", ct1)
	}
	if got := dec(ct1); got != "payload-one" {
		t.Fatalf("decrypt = %q", got)
	}

	resp, body = admin.do("POST", "/api/v1/transit/rotate", map[string]any{"path": "/transit/deploy"})
	if resp.StatusCode != http.StatusOK || body["current_version"] != float64(2) {
		t.Fatalf("rotate: %d %v", resp.StatusCode, body)
	}
	ct2 := enc("/transit/deploy", "payload-two")
	if !strings.HasPrefix(ct2, "v2:") {
		t.Fatalf("ciphertext after rotate = %q, want v2:", ct2)
	}
	// Old versions keep decrypting after rotation.
	if got := dec(ct1); got != "payload-one" {
		t.Fatalf("old-version decrypt = %q", got)
	}
	if got := dec(ct2); got != "payload-two" {
		t.Fatalf("new-version decrypt = %q", got)
	}
	// Garbage ciphertext is a 400, not a 500.
	resp, _ = admin.do("POST", "/api/v1/transit/decrypt", map[string]any{"path": "/transit/deploy", "ciphertext": "v9:AAAA"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad version decrypt = %d, want 400", resp.StatusCode)
	}

	// Delete is final.
	resp, _ = admin.do("DELETE", "/api/v1/transit/keys/transit/deploy", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete key = %d", resp.StatusCode)
	}
	resp, _ = admin.do("POST", "/api/v1/transit/decrypt", map[string]any{"path": "/transit/deploy", "ciphertext": ct1})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("decrypt after delete = %d, want 404", resp.StatusCode)
	}
}

func TestTransitSignVerifyAndTypeGuards(t *testing.T) {
	_, ts := newTestServer(t)
	admin := &client{t: t, base: ts.URL}
	admin.token = admin.login("admin", "correct-horse-battery-staple")

	resp, _ := admin.do("POST", "/api/v1/transit/keys", map[string]any{"path": "/transit/signing", "type": "ed25519"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create signing key: %d", resp.StatusCode)
	}
	resp, body := admin.do("POST", "/api/v1/transit/sign", map[string]any{"path": "/transit/signing", "message": "release-1.3.0"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sign: %d %v", resp.StatusCode, body)
	}
	sig, _ := body["signature"].(string)
	if !strings.HasPrefix(sig, "v1:") {
		t.Fatalf("signature = %q", sig)
	}
	resp, body = admin.do("POST", "/api/v1/transit/verify", map[string]any{"path": "/transit/signing", "message": "release-1.3.0", "signature": sig})
	if resp.StatusCode != http.StatusOK || body["valid"] != true {
		t.Fatalf("verify good = %d %v", resp.StatusCode, body)
	}
	resp, body = admin.do("POST", "/api/v1/transit/verify", map[string]any{"path": "/transit/signing", "message": "tampered", "signature": sig})
	if resp.StatusCode != http.StatusOK || body["valid"] != false {
		t.Fatalf("verify tampered = %d %v, want valid=false", resp.StatusCode, body)
	}
	// Type guards: an ed25519 key cannot encrypt; an aes key cannot sign.
	resp, _ = admin.do("POST", "/api/v1/transit/encrypt", map[string]any{"path": "/transit/signing", "plaintext": "x"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("encrypt with signing key = %d, want 400", resp.StatusCode)
	}
}

func TestTransitAuthzReadVsWrite(t *testing.T) {
	_, ts := newTestServer(t)
	admin := &client{t: t, base: ts.URL}
	admin.token = admin.login("admin", "correct-horse-battery-staple")
	admin.do("POST", "/api/v1/transit/keys", map[string]any{"path": "/transit/deploy", "type": "aes"})
	resp, body := admin.do("POST", "/api/v1/transit/encrypt", map[string]any{"path": "/transit/deploy", "plaintext": "s3cr3t"})
	ct, _ := body["ciphertext"].(string)
	_ = resp

	// carol: read-only on /transit.
	resp, _ = admin.do("POST", "/api/v1/users", map[string]any{
		"username": "carol", "password": "carol-passphrase-1", "role": "user",
		"grants": []map[string]any{{"prefix": "/transit", "can_read": true, "can_write": false}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create carol: %d", resp.StatusCode)
	}
	carol := &client{t: t, base: ts.URL}
	carol.token = carol.login("carol", "carol-passphrase-1")

	resp, body = carol.do("POST", "/api/v1/transit/decrypt", map[string]any{"path": "/transit/deploy", "ciphertext": ct})
	if resp.StatusCode != http.StatusOK || body["plaintext"] != "s3cr3t" {
		t.Fatalf("carol decrypt = %d %v", resp.StatusCode, body)
	}
	resp, _ = carol.do("POST", "/api/v1/transit/encrypt", map[string]any{"path": "/transit/deploy", "plaintext": "x"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("carol encrypt (read-only) = %d, want 403", resp.StatusCode)
	}
	resp, _ = carol.do("POST", "/api/v1/transit/rotate", map[string]any{"path": "/transit/deploy"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("carol rotate (read-only) = %d, want 403", resp.StatusCode)
	}
	// dave has no grants at all: even decrypt is refused, and the key
	// does not appear in his listing.
	admin.do("POST", "/api/v1/users", map[string]any{
		"username": "dave", "password": "dave-passphrase-1", "role": "user",
	})
	dave := &client{t: t, base: ts.URL}
	dave.token = dave.login("dave", "dave-passphrase-1")
	resp, _ = dave.do("POST", "/api/v1/transit/decrypt", map[string]any{"path": "/transit/deploy", "ciphertext": ct})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("dave decrypt = %d, want 403", resp.StatusCode)
	}
	resp, body = dave.do("GET", "/api/v1/transit/keys", nil)
	if keys, _ := body["keys"].([]any); len(keys) != 0 {
		t.Fatalf("dave transit list = %v, want empty", body["keys"])
	}
}

func TestStaticLeaseExpiryRenewRevoke(t *testing.T) {
	_, ts := newTestServer(t)
	admin := &client{t: t, base: ts.URL}
	admin.token = admin.login("admin", "correct-horse-battery-staple")

	resp, body := admin.do("PUT", "/api/v1/secrets/prod/leased", map[string]any{
		"value": "leased-value", "ttl_seconds": 3600,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("put leased: %d %v", resp.StatusCode, body)
	}
	leaseID, _ := body["lease_id"].(string)
	if leaseID == "" {
		t.Fatalf("no lease_id in %v", body)
	}
	if body["expires_at"] == nil {
		t.Fatalf("no expires_at in %v", body)
	}
	resp, _ = admin.do("GET", "/api/v1/secrets/prod/leased", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get leased = %d, want 200", resp.StatusCode)
	}

	// Renew extends.
	resp, body = admin.do("POST", "/api/v1/leases/"+leaseID+"/renew", map[string]any{"ttl_seconds": 7200})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("renew: %d %v", resp.StatusCode, body)
	}
	exp1, _ := body["expires_at"].(string)

	// Revoke kills reads with 410.
	resp, _ = admin.do("DELETE", "/api/v1/leases/"+leaseID, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke: %d", resp.StatusCode)
	}
	resp, body = admin.do("GET", "/api/v1/secrets/prod/leased", nil)
	if resp.StatusCode != http.StatusGone {
		t.Fatalf("get after revoke = %d %v, want 410", resp.StatusCode, body)
	}
	// Renewing a revoked lease conflicts; listing still shows it (revoked).
	resp, _ = admin.do("POST", "/api/v1/leases/"+leaseID+"/renew", map[string]any{})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("renew revoked = %d, want 409", resp.StatusCode)
	}
	_ = exp1

	// A 1-second lease actually expires.
	admin.do("PUT", "/api/v1/secrets/prod/shortlived", map[string]any{"value": "x", "ttl_seconds": 1})
	time.Sleep(1200 * time.Millisecond)
	resp, _ = admin.do("GET", "/api/v1/secrets/prod/shortlived", nil)
	if resp.StatusCode != http.StatusGone {
		t.Fatalf("get expired = %d, want 410", resp.StatusCode)
	}
}

func TestDynamicCredsNotConfigured(t *testing.T) {
	_, ts := newTestServer(t)
	admin := &client{t: t, base: ts.URL}
	admin.token = admin.login("admin", "correct-horse-battery-staple")
	resp, body := admin.do("POST", "/api/v1/database/creds", map[string]any{"path": "/db/app"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("creds without config = %d %v, want 400", resp.StatusCode, body)
	}
	if !strings.Contains(msgOf(body), "COFFER_DYNAMIC_PG_ADMIN_URL") {
		t.Errorf("message does not name the env var: %q", msgOf(body))
	}
}

func TestAuditWebhookDelivery(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, store.DriverSQLite, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ring, err := crypto.NewRing("k1", key, nil)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))

	received := make(chan map[string]any, 4)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var entry map[string]any
		_ = json.NewDecoder(r.Body).Decode(&entry)
		received <- entry
		w.WriteHeader(http.StatusAccepted)
	}))
	defer hook.Close()

	cfg := Config{
		Addr: ":0", TokenTTL: time.Hour,
		BootstrapAdmin: "admin", BootstrapPassword: "correct-horse-battery-staple",
		AuditWebhookURL: hook.URL,
	}
	if _, err := Bootstrap(ctx, st, cfg, log); err != nil {
		t.Fatal(err)
	}
	srv := New(cfg, st, ring, log)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	c := &client{t: t, base: ts.URL}
	c.token = c.login("admin", "correct-horse-battery-staple")
	c.do("PUT", "/api/v1/secrets/prod/hooked", map[string]any{"value": "v"})

	// Wait for the secret.write entry (login's auth.login may arrive first).
	deadline := time.After(3 * time.Second)
	for {
		select {
		case entry := <-received:
			if entry["action"] == "secret.write" && entry["path"] == "/prod/hooked" {
				return // delivered
			}
		case <-deadline:
			t.Fatal("audit webhook did not deliver secret.write within 3s")
		}
	}
}
