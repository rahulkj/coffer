package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/rahulkj/coffer/internal/credtype"
	"github.com/rahulkj/coffer/internal/paths"
	"github.com/rahulkj/coffer/internal/rng"
	"github.com/rahulkj/coffer/internal/store"
)

// generateRequest asks the server to mint a value and store it.
//
// The path is in the body rather than the URL on purpose. The obvious REST
// spelling is `POST /api/v1/secrets/{path...}/generate`, and it has a cost
// that is easy to miss: that pattern wins route precedence over the wildcard
// it shares a prefix with, so a secret whose path is literally
// `/services/generate` stops being readable, writable and deletable — the
// sub-path route answers for it. Keeping the verb off the path leaves every
// existing path reachable by every existing verb.
//
// The value is never accepted here. That is the whole reason this endpoint
// exists: a caller who asks the server to mint a credential gets a plaintext
// that appears in the server's memory once and is never sent anywhere.
type generateRequest struct {
	// Path is where to store it, validated exactly as any other path.
	Path string `json:"path"`

	// Length and Alphabet are the shape of the value. Zero/empty means the
	// package default (24 characters, readable).
	Length   int    `json:"length,omitempty"`
	Alphabet string `json:"alphabet,omitempty"`
	Symbols  bool   `json:"symbols,omitempty"`

	// Username turns the stored value into a `{"username", "password"}`
	// bundle instead of a bare string. It is the one field that changes the
	// shape of what gets stored, so it is named rather than inferred: a
	// value with a username and a value without one are different secrets,
	// and which one you meant is not something to guess from the path.
	Username string `json:"username,omitempty"`

	// Type is the stored credential type. Empty means "password", or "user"
	// when a username was given, which is what every existing caller gets.
	// Only password and user can be minted: a certificate or an SSH key
	// needs key material generated on the caller's machine, and this
	// endpoint exists precisely so a value need never be sent to it.
	Type string `json:"type,omitempty"`

	// Note is stored alongside. An existing note is kept when this is empty
	// — see handleGenerateSecret.
	Note string `json:"note,omitempty"`

	// Reveal asks for the value back in the response. It is false by default
	// and the default is the feature: the caller who mints a token for a
	// service should never have to be able to read it.
	Reveal bool `json:"reveal,omitempty"`

	// Overwrite permits replacing an existing value, which is what
	// `keyring rotate` asks for. Absent it, an existing path is a 409 rather
	// than a silent rotation — a re-run script that nobody intended to
	// rotate would otherwise invalidate a live credential.
	Overwrite bool `json:"overwrite,omitempty"`
}

// generateResponse is the stored secret's metadata, plus the value only when
// the request asked for it.
//
// The value is omitted rather than sent as null or "" so that "the server
// chose not to tell me" and "the value is empty" cannot be confused by a
// client that only looks for the key's presence.
type generateResponse struct {
	metaResponse
	Value    string `json:"value,omitempty"`
	Alphabet string `json:"alphabet,omitempty"`
	Length   int    `json:"length,omitempty"`
}

// handleGenerateSecret mints a password and stores it at a path.
//
// Authorization is ActionWrite, because that is what writing the value is.
// Reveal is separately gated on ActionRead: today write implies read, so the
// check changes no answer, but the property "the server will not disclose a
// value to someone who cannot read it" should not be an accident of a rule
// written for a different reason.
func (s *Server) handleGenerateSecret(w http.ResponseWriter, r *http.Request) {
	var req generateRequest
	// 4 KiB. The body is a path and a handful of small fields — a person
	// choosing a username, not a payload.
	if err := decodeBody(r, &req, 4<<10); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	path, err := paths.Validate(req.Path)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid path: "+err.Error())
		return
	}

	u, acc := s.check(r.Context(), ActionWrite, path)
	if !acc.Allowed {
		s.auditSecret(r.Context(), "secret.rotate", u, path, s.clientIP(r), "deny")
		writeError(w, http.StatusForbidden, acc.Reason)
		return
	}
	if req.Reveal {
		if _, acc := s.check(r.Context(), ActionRead, path); !acc.Allowed {
			s.auditSecret(r.Context(), "secret.read", u, path, s.clientIP(r), "deny")
			writeError(w, http.StatusForbidden, acc.Reason)
			return
		}
	}

	// Resolve the type before doing anything with side effects. This
	// endpoint mints a password; it cannot mint a certificate or an SSH key
	// without key material crossing the wire, which is the one thing it
	// exists to avoid. A caller asking for one gets an instruction rather
	// than a password stored under a type that promises something else.
	t := credtype.Password
	if req.Username != "" {
		t = credtype.User
	}
	if req.Type != "" {
		parsed, err := credtype.Parse(req.Type)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		switch parsed {
		case credtype.Password, credtype.User:
			t = parsed
		default:
			writeError(w, http.StatusBadRequest,
				"generate can only mint password or user credentials — "+
					"create a "+string(parsed)+" with `keyring set --type "+string(parsed)+"`")
			return
		}
	}
	if t == credtype.Password && req.Username != "" {
		writeError(w, http.StatusBadRequest,
			"type password does not take a username — ask for type user to store a username+password bundle")
		return
	}

	// Parse the alphabet before doing anything with side effects, so a
	// misspelled one fails as a bad request rather than as a 500 from a nil
	// somewhere below.
	alphabet, err := rng.ParseAlphabet(req.Alphabet)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Whether this is a create or a rotation is decided by what is already
	// there, not by what the caller asked for — the caller can be wrong
	// about it, and the store cannot.
	existing, err := s.store.GetSecret(r.Context(), path)
	switch {
	case err == nil:
		if !req.Overwrite {
			// The refusal names what is in the way, so the fix is one flag
			// rather than an investigation. It does NOT include the value.
			s.auditSecret(r.Context(), "secret.rotate", u, path, s.clientIP(r), "deny")
			writeError(w, http.StatusConflict,
				"a value already exists at "+path+
					" (version "+strconv.Itoa(existing.Version)+", updated "+existing.UpdatedAt.Format(time.RFC3339)+
					" by "+existing.UpdatedBy+") — replacing it invalidates whatever is using it")
			return
		}
	case errors.Is(err, store.ErrNotFound):
		if req.Overwrite {
			// The caller said "replace what is there" and there is nothing.
			// Creating it anyway would make `rotate` a silent creator, and a
			// typo'd path in a rotation script is exactly how you end up
			// with two credentials where you meant one.
			writeError(w, http.StatusConflict,
				"nothing to replace at "+path+" — use this endpoint to create a value, not to rotate one")
			return
		}
	default:
		s.log.Error("generate lookup failed", "err", err, "path", path)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	rotating := existing != nil

	// A note that is not re-sent is carried forward. A generate replaces the
	// value at a path; it is not a second `set` with a chance to quietly drop
	// the metadata that describes it. (PUT does clear it — a PUT carries a
	// whole secret, note included, and answering "no note" as "empty note" is
	// the correct reading there. The two verbs have different contracts and
	// that difference is deliberate.)
	note := req.Note
	if note == "" && existing != nil {
		note = existing.Note
	}

	value, err := rng.Password(rng.Options{
		Length:   req.Length,
		Alphabet: alphabet,
		Symbols:  req.Symbols,
	})
	if err != nil {
		// Only reachable for an out-of-range length: the alphabet was already
		// parsed above. A 400 rather than a 500, because it is the caller's
		// number that is wrong.
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	stored := value
	if t == credtype.User {
		// A username means a credential, and a credential is two fields. With
		// no username the value stays a bare string, so `keyring get <path>
		// --raw` on a generated token hands back the token and not a JSON
		// object with a `password` key inside it — the thing a token's
		// consumer actually has to read.
		fields := map[string]string{"password": value}
		if req.Username != "" {
			fields["username"] = req.Username
		}
		blob, err := json.Marshal(fields)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		stored = string(blob)
	}

	// Encrypt before anything else. The plaintext is in `value` until this
	// line, exactly as in handlePutSecret.
	wrapped, nonce, ciphertext, err := s.ring.Seal(path, []byte(stored))
	if err != nil {
		s.log.Error("encrypt failed", "err", err, "path", path)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	s.ensureNamespaceForWrite(r.Context(), &u, path)

	sec := &store.Secret{
		SecretMeta: store.SecretMeta{
			Path:  path,
			Type:  string(t),
			KeyID: s.ring.ActiveID(),
			Note:  note,
		},
		WrappedDEK: wrapped,
		Nonce:      nonce,
		Ciphertext: ciphertext,
	}
	// A generate replaces the value, not its lease: carry the existing
	// expiry forward (the note already travels; a lease is the same kind
	// of metadata a rotation must not silently drop).
	if existing != nil {
		sec.ExpiresAt = existing.ExpiresAt
		sec.LeaseID = existing.LeaseID
	}
	if err := s.store.PutSecret(r.Context(), sec, u.Username); err != nil {
		s.log.Error("put secret failed", "err", err, "path", path)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	// Two distinct actions in the log, because "a credential was minted" and
	// "a credential was replaced" answer different questions during an
	// incident, and the same question "when did this stop working" has a
	// different fix depending on which it was.
	action := "secret.generate"
	if rotating {
		action = "secret.rotate"
	}
	s.auditSecret(r.Context(), action, u, path, s.clientIP(r), "allow")

	// A disclosed value is a read, and is logged as one. The generate entry
	// above cannot be read as "nobody ever learned this value": a mint whose
	// response carried the secret and a mint whose response did not are the
	// same line in the log otherwise, and the difference is the whole point
	// of a secrets audit.
	if req.Reveal {
		s.auditSecret(r.Context(), "secret.read", u, path, s.clientIP(r), "allow")
	}

	resp := generateResponse{
		metaResponse: metaResponse{
			Path:      sec.Path,
			Type:      sec.Type,
			Version:   sec.Version,
			Note:      sec.Note,
			ExpiresAt: sec.ExpiresAt,
			LeaseID:   sec.LeaseID,
			CreatedAt: sec.CreatedAt,
			UpdatedAt: sec.UpdatedAt,
			UpdatedBy: sec.UpdatedBy,
		},
		Alphabet: alphabet.String(),
		Length:   len(value),
	}
	if req.Reveal {
		resp.Value = value
	}
	writeJSON(w, http.StatusOK, resp)
}
