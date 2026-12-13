package server

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rahulkj/coffer/internal/store"
)

// ---------------------------------------------------------------------------
// Transit engine
//
// Encrypt/sign as a service: the key material lives server-side (sealed in
// transit_keys, readable by no secrets-API route), and callers exchange
// plaintext for ciphertext — the application never holds the key. Keys are
// versioned: rotation appends a version, old versions keep decrypting and
// verifying forever (until the key is deleted), and every ciphertext and
// signature names its version (`v2:<base64>`), the same shape Vault uses.
//
// Paths travel in request bodies for the verb endpoints, for the reason
// /secrets/generate does: a `…/encrypt` sub-path pattern would shadow a
// key literally named "encrypt".
// ---------------------------------------------------------------------------

// transitBlob is the sealed key material: every version's raw key.
type transitBlob struct {
	Versions []string `json:"versions"` // base64, index+1 = version
}

type transitKeyResponse struct {
	Path           string    `json:"path"`
	Type           string    `json:"type"`
	CurrentVersion int       `json:"current_version"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
	CreatedBy      string    `json:"created_by"`
}

func transitResponseOf(k *store.TransitKey) transitKeyResponse {
	return transitKeyResponse{
		Path: k.Path, Type: k.Type, CurrentVersion: k.CurrentVersion,
		CreatedAt: k.CreatedAt, UpdatedAt: k.UpdatedAt, CreatedBy: k.CreatedBy,
	}
}

// loadTransitKey opens a key record and decrypts its material. The only
// place transit plaintext keys exist, for the length of one request.
func (s *Server) loadTransitKey(ctx context.Context, path string) (*store.TransitKey, [][]byte, error) {
	rec, err := s.store.GetTransitKey(ctx, path)
	if err != nil {
		return nil, nil, err
	}
	plain, err := s.ring.Open(rec.KeyID, rec.Path, rec.WrappedDEK, rec.Nonce, rec.Ciphertext)
	if err != nil {
		return nil, nil, fmt.Errorf("open transit key material: %w", err)
	}
	var blob transitBlob
	if err := json.Unmarshal(plain, &blob); err != nil {
		return nil, nil, fmt.Errorf("decode transit key material: %w", err)
	}
	keys := make([][]byte, len(blob.Versions))
	for i, v := range blob.Versions {
		b, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return nil, nil, fmt.Errorf("decode transit key version %d: %w", i+1, err)
		}
		keys[i] = b
	}
	if len(keys) == 0 {
		return nil, nil, errors.New("transit key has no versions")
	}
	return rec, keys, nil
}

func (s *Server) saveTransitKey(ctx context.Context, rec *store.TransitKey, keys [][]byte) error {
	blob := transitBlob{Versions: make([]string, len(keys))}
	for i, k := range keys {
		blob.Versions[i] = base64.StdEncoding.EncodeToString(k)
	}
	raw, err := json.Marshal(blob)
	if err != nil {
		return err
	}
	wrapped, nonce, ciphertext, err := s.ring.Seal(rec.Path, raw)
	if err != nil {
		return err
	}
	rec.KeyID = s.ring.ActiveID()
	rec.WrappedDEK, rec.Nonce, rec.Ciphertext = wrapped, nonce, ciphertext
	return s.store.PutTransitKey(ctx, rec)
}

func generateTransitKey(typ string) ([]byte, error) {
	switch typ {
	case store.TransitTypeAES:
		b := make([]byte, 32)
		_, err := rand.Read(b)
		return b, err
	case store.TransitTypeEd25519:
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return []byte(priv), err
	default:
		return nil, fmt.Errorf("unknown transit key type %q", typ)
	}
}

type createTransitKeyRequest struct {
	Path string `json:"path"`
	Type string `json:"type,omitempty"`
}

func (s *Server) handleCreateTransitKey(w http.ResponseWriter, r *http.Request) {
	var req createTransitKeyRequest
	if err := decodeBody(r, &req, 4<<10); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	path, ok := validatePath(w, req.Path)
	if !ok {
		return
	}
	typ := req.Type
	if typ == "" {
		typ = store.TransitTypeAES
	}
	if typ != store.TransitTypeAES && typ != store.TransitTypeEd25519 {
		writeError(w, http.StatusBadRequest, "type must be aes or ed25519, got "+typ)
		return
	}
	u, acc := s.check(r.Context(), ActionWrite, path)
	if !acc.Allowed {
		s.auditSecret(r.Context(), "transit.create", u, path, s.clientIP(r), "deny")
		writeError(w, http.StatusForbidden, acc.Reason)
		return
	}
	if _, err := s.store.GetTransitKey(r.Context(), path); err == nil {
		writeError(w, http.StatusConflict, "a transit key already exists at "+path+" — rotate it instead of recreating")
		return
	}
	keyBytes, err := generateTransitKey(typ)
	if err != nil {
		s.log.Error("generate transit key failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	rec := &store.TransitKey{Path: path, Type: typ, CurrentVersion: 1, CreatedBy: u.Username}
	if err := s.saveTransitKey(r.Context(), rec, [][]byte{keyBytes}); err != nil {
		s.log.Error("store transit key failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.auditSecret(r.Context(), "transit.create", u, path, s.clientIP(r), "allow")
	writeJSON(w, http.StatusCreated, transitResponseOf(rec))
}

func (s *Server) handleListTransitKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.store.ListTransitKeys(r.Context())
	if err != nil {
		s.log.Error("list transit keys failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	prefix := r.URL.Query().Get("prefix")
	out := make([]transitKeyResponse, 0, len(keys))
	for i := range keys {
		if prefix != "" && !strings.HasPrefix(keys[i].Path, prefix) && prefix != "/" {
			continue
		}
		if _, acc := s.check(r.Context(), ActionRead, keys[i].Path); !acc.Allowed {
			continue
		}
		out = append(out, transitResponseOf(&keys[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": out, "count": len(out)})
}

func (s *Server) handleGetTransitKey(w http.ResponseWriter, r *http.Request) {
	path, ok := validatePath(w, r.PathValue("path"))
	if !ok {
		return
	}
	u, acc := s.check(r.Context(), ActionRead, path)
	if !acc.Allowed {
		s.auditSecret(r.Context(), "transit.read", u, path, s.clientIP(r), "deny")
		writeError(w, http.StatusForbidden, acc.Reason)
		return
	}
	rec, err := s.store.GetTransitKey(r.Context(), path)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no transit key at "+path)
			return
		}
		s.log.Error("get transit key failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, transitResponseOf(rec))
}

func (s *Server) handleDeleteTransitKey(w http.ResponseWriter, r *http.Request) {
	path, ok := validatePath(w, r.PathValue("path"))
	if !ok {
		return
	}
	u, acc := s.check(r.Context(), ActionWrite, path)
	if !acc.Allowed {
		s.auditSecret(r.Context(), "transit.delete", u, path, s.clientIP(r), "deny")
		writeError(w, http.StatusForbidden, acc.Reason)
		return
	}
	if err := s.store.DeleteTransitKey(r.Context(), path); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no transit key at "+path)
			return
		}
		s.log.Error("delete transit key failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.auditSecret(r.Context(), "transit.delete", u, path, s.clientIP(r), "allow")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": path})
}

// transitPathRequest is the shared body for encrypt/decrypt/sign/verify/rotate.
type transitPathRequest struct {
	Path       string `json:"path"`
	Plaintext  string `json:"plaintext,omitempty"`
	Ciphertext string `json:"ciphertext,omitempty"`
	Message    string `json:"message,omitempty"`
	Signature  string `json:"signature,omitempty"`
	KeyVersion int    `json:"key_version,omitempty"`
}

func parseVersioned(s string) (int, []byte, error) {
	vpart, b64, ok := strings.Cut(s, ":")
	if !ok || !strings.HasPrefix(vpart, "v") {
		return 0, nil, fmt.Errorf("expected v<version>:<base64>, got %q", truncateForError(s))
	}
	n, err := strconv.Atoi(strings.TrimPrefix(vpart, "v"))
	if err != nil || n < 1 {
		return 0, nil, fmt.Errorf("bad version in %q", truncateForError(s))
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return 0, nil, fmt.Errorf("bad base64 payload: %v", err)
	}
	return n, raw, nil
}

func truncateForError(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

func keyAtVersion(keys [][]byte, version int) ([]byte, error) {
	if version == 0 {
		version = len(keys)
	}
	if version < 1 || version > len(keys) {
		return nil, fmt.Errorf("version %d does not exist (key has %d)", version, len(keys))
	}
	return keys[version-1], nil
}

// loadAuthorizedTransitKey is the shared preamble for the verb endpoints:
// validate path, authorize the action, load material, audit denials.
func (s *Server) loadAuthorizedTransitKey(w http.ResponseWriter, r *http.Request, reqPath string, action Action, auditAction string) (*store.TransitKey, [][]byte, string, bool) {
	path, ok := validatePath(w, reqPath)
	if !ok {
		return nil, nil, "", false
	}
	u, acc := s.check(r.Context(), action, path)
	if !acc.Allowed {
		s.auditSecret(r.Context(), auditAction, u, path, s.clientIP(r), "deny")
		writeError(w, http.StatusForbidden, acc.Reason)
		return nil, nil, "", false
	}
	rec, keys, err := s.loadTransitKey(r.Context(), path)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no transit key at "+path)
			return nil, nil, "", false
		}
		s.log.Error("load transit key failed", "err", err, "path", path)
		writeError(w, http.StatusInternalServerError, "internal error")
		return nil, nil, "", false
	}
	return rec, keys, path, true
}

func (s *Server) handleTransitEncrypt(w http.ResponseWriter, r *http.Request) {
	var req transitPathRequest
	if err := decodeBody(r, &req, 64<<10); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rec, keys, path, ok := s.loadAuthorizedTransitKey(w, r, req.Path, ActionWrite, "transit.encrypt")
	if !ok {
		return
	}
	if rec.Type != store.TransitTypeAES {
		writeError(w, http.StatusBadRequest, path+" is a "+rec.Type+" key — it signs, it does not encrypt")
		return
	}
	version := req.KeyVersion
	if version == 0 {
		version = rec.CurrentVersion
	}
	keyBytes, err := keyAtVersion(keys, version)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	block, err := aes.NewCipher(keyBytes)
	if err != nil {
		s.log.Error("transit aes init failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	sealed := gcm.Seal(nil, nonce, []byte(req.Plaintext), []byte(path))
	ciphertext := fmt.Sprintf("v%d:%s", version, base64.StdEncoding.EncodeToString(append(nonce, sealed...)))
	u := userFrom(r.Context())
	s.auditSecret(r.Context(), "transit.encrypt", *u, path, s.clientIP(r), "allow")
	writeJSON(w, http.StatusOK, map[string]any{"ciphertext": ciphertext, "key_version": version})
}

func (s *Server) handleTransitDecrypt(w http.ResponseWriter, r *http.Request) {
	var req transitPathRequest
	if err := decodeBody(r, &req, 64<<10); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rec, keys, path, ok := s.loadAuthorizedTransitKey(w, r, req.Path, ActionRead, "transit.decrypt")
	if !ok {
		return
	}
	if rec.Type != store.TransitTypeAES {
		writeError(w, http.StatusBadRequest, path+" is a "+rec.Type+" key — it signs, it does not decrypt")
		return
	}
	version, raw, err := parseVersioned(req.Ciphertext)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	keyBytes, err := keyAtVersion(keys, version)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	block, err := aes.NewCipher(keyBytes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if len(raw) < gcm.NonceSize() {
		writeError(w, http.StatusBadRequest, "ciphertext too short")
		return
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte(path))
	if err != nil {
		writeError(w, http.StatusBadRequest, "decrypt failed: ciphertext does not authenticate under this key")
		return
	}
	u := userFrom(r.Context())
	s.auditSecret(r.Context(), "transit.decrypt", *u, path, s.clientIP(r), "allow")
	writeJSON(w, http.StatusOK, map[string]any{"plaintext": string(plain), "key_version": version})
}

func (s *Server) handleTransitSign(w http.ResponseWriter, r *http.Request) {
	var req transitPathRequest
	if err := decodeBody(r, &req, 64<<10); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rec, keys, path, ok := s.loadAuthorizedTransitKey(w, r, req.Path, ActionWrite, "transit.sign")
	if !ok {
		return
	}
	if rec.Type != store.TransitTypeEd25519 {
		writeError(w, http.StatusBadRequest, path+" is an aes key — it encrypts, it does not sign")
		return
	}
	version := req.KeyVersion
	if version == 0 {
		version = rec.CurrentVersion
	}
	keyBytes, err := keyAtVersion(keys, version)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	priv := ed25519.PrivateKey(keyBytes)
	sig := ed25519.Sign(priv, []byte(req.Message))
	signature := fmt.Sprintf("v%d:%s", version, base64.StdEncoding.EncodeToString(sig))
	u := userFrom(r.Context())
	s.auditSecret(r.Context(), "transit.sign", *u, path, s.clientIP(r), "allow")
	writeJSON(w, http.StatusOK, map[string]any{"signature": signature, "key_version": version})
}

func (s *Server) handleTransitVerify(w http.ResponseWriter, r *http.Request) {
	var req transitPathRequest
	if err := decodeBody(r, &req, 64<<10); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rec, keys, path, ok := s.loadAuthorizedTransitKey(w, r, req.Path, ActionRead, "transit.verify")
	if !ok {
		return
	}
	if rec.Type != store.TransitTypeEd25519 {
		writeError(w, http.StatusBadRequest, path+" is an aes key — it encrypts, it does not verify")
		return
	}
	version, raw, err := parseVersioned(req.Signature)
	if err != nil {
		// A bare signature (no version prefix) verifies against the
		// current key — accepting it costs nothing and saves a format
		// trip for tools that stored the raw blob.
		raw2, derr := base64.StdEncoding.DecodeString(req.Signature)
		if derr != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		version, raw = rec.CurrentVersion, raw2
	}
	keyBytes, err := keyAtVersion(keys, version)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pub := ed25519.PrivateKey(keyBytes).Public().(ed25519.PublicKey)
	valid := ed25519.Verify(pub, []byte(req.Message), raw)
	u := userFrom(r.Context())
	s.auditSecret(r.Context(), "transit.verify", *u, path, s.clientIP(r), "allow")
	writeJSON(w, http.StatusOK, map[string]any{"valid": valid, "key_version": version})
}

func (s *Server) handleTransitRotate(w http.ResponseWriter, r *http.Request) {
	var req transitPathRequest
	if err := decodeBody(r, &req, 4<<10); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rec, keys, path, ok := s.loadAuthorizedTransitKey(w, r, req.Path, ActionWrite, "transit.rotate_key")
	if !ok {
		return
	}
	fresh, err := generateTransitKey(rec.Type)
	if err != nil {
		s.log.Error("generate rotated transit key failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	keys = append(keys, fresh)
	rec.CurrentVersion = len(keys)
	if err := s.saveTransitKey(r.Context(), rec, keys); err != nil {
		s.log.Error("store rotated transit key failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	u := userFrom(r.Context())
	s.auditSecret(r.Context(), "transit.rotate_key", *u, path, s.clientIP(r), "allow")
	writeJSON(w, http.StatusOK, transitResponseOf(rec))
}
