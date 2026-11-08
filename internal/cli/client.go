package cli

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Client talks to a cofferd server.
//
// It deliberately has no retries. A secrets API that retries a PUT behind the
// caller's back can write a value twice under a version the caller never saw,
// and a retry of a DELETE that already succeeded turns an idempotent-looking
// command into a confusing 404. Every command here is one request, and a
// failed one reports honestly.
type Client struct {
	BaseURL string
	Token   string
	// http is the underlying transport, overridable by tests. It is not
	// exported because no caller should ever need to reach past the four
	// verbs — the whole point of this type is that request shape, auth
	// headers and error decoding live in exactly one place.
	http *http.Client
}

// NewClient builds a client for the given server URL.
func NewClient(server string) *Client {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       30 * time.Second,
	}
	// The switch to insecure TLS is made here, once, rather than being
	// threaded through every request. See insecureTLS for why it exists
	// and why it is never the default.
	if insecureTLS() {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // opt-in, documented, reported by `status`
	}
	return &Client{
		BaseURL: strings.TrimRight(server, "/"),
		http: &http.Client{
			// No client-side timeout on the whole request.
			//
			// The transport timeouts below cover a server that is not
			// answering at all, which is the case worth bounding. A total
			// deadline would instead cut off a legitimate slow response —
			// most likely a large `ls` over a slow link, or a first
			// Argon2 login on an idle machine — and the resulting error
			// would read "context deadline exceeded" while the server
			// completed the work anyway.
			Transport: transport,
		},
	}
}

// APIError is a structured failure from the server.
//
// It carries the HTTP status alongside the server's message, because the
// message alone is not enough to branch on: "no grant covers read of X" is a
// 403 that a script should treat as fatal-but-expected, while the same words
// as a 500 mean something broke. Preserving both lets callers decide.
type APIError struct {
	Status  int
	Code    string
	Message string
	// Path is the request path, included so a wrapped error says which
	// call failed without the caller having to remember to add it.
	Path string
}

func (e *APIError) Error() string {
	switch {
	case e.Status == 0:
		return fmt.Sprintf("%s: no response from server", e.Path)
	case e.Message != "":
		return fmt.Sprintf("%s (HTTP %d): %s", e.Path, e.Status, e.Message)
	default:
		return fmt.Sprintf("%s (HTTP %d %s)", e.Path, e.Status, http.StatusText(e.Status))
	}
}

// IsAuth reports whether the error means "not signed in or session expired".
// Used to turn a bare 401 into an instruction rather than a stack of red text.
func (e *APIError) IsAuth() bool { return e.Status == http.StatusUnauthorized }

// IsForbidden reports whether the error means "signed in, but not allowed".
func (e *APIError) IsForbidden() bool { return e.Status == http.StatusForbidden }

// IsNotFound reports whether the resource simply does not exist.
func (e *APIError) IsNotFound() bool { return e.Status == http.StatusNotFound }

// raw performs a request and returns the decoded body without interpretation.
//
// Every command goes through this one function so that authentication,
// content type, error decoding, and the connection-refused case are handled
// identically everywhere. Duplicating that per command is how a CLI ends up
// with one command that prints a helpful message and eleven that print
// `Post "http://...": dial tcp: connect: connection refused`.
func (c *Client) raw(method, path string, body any) (json.RawMessage, error) {
	if c.BaseURL == "" {
		return nil, fmt.Errorf(
			"no server configured — set one with `keyring login --server https://coffer.example.com` " +
				"or the COFFER_SERVER environment variable")
	}

	var rd io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encode request: %w", err)
		}
		rd = bytes.NewReader(encoded)
	}

	u := c.BaseURL + path
	req, err := http.NewRequest(method, u, rd)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	// A CLI is not a browser, and identifying as one would make the server
	// log misleading UA strings during an incident.
	req.Header.Set("User-Agent", "keyring/"+version)
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		// A dial error is worth translating: "connection refused" on a
		// secrets CLI almost always means the URL is wrong or a tunnel
		// is down, and the raw Go error names a file descriptor.
		return nil, describeTransportError(err, c.BaseURL)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode >= 400 {
		return nil, decodeAPIError(resp.StatusCode, path, raw)
	}
	return json.RawMessage(raw), nil
}

// Get performs a GET with query parameters.
func (c *Client) Get(path string, query url.Values) (json.RawMessage, error) {
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	return c.raw(http.MethodGet, path, nil)
}

// GetText performs a GET and returns the body verbatim.
//
// It exists for /metrics, which is Prometheus text rather than the JSON
// envelope every other endpoint uses. Error bodies are still decoded as the
// normal JSON envelope, so a 401 or 403 reads the same as elsewhere.
func (c *Client) GetText(path string) ([]byte, error) {
	if c.BaseURL == "" {
		return nil, fmt.Errorf(
			"no server configured — set one with `keyring login --server https://coffer.example.com` " +
				"or the COFFER_SERVER environment variable")
	}
	req, err := http.NewRequest(http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "text/plain")
	req.Header.Set("User-Agent", "keyring/"+version)
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, describeTransportError(err, c.BaseURL)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode >= 400 {
		return nil, decodeAPIError(resp.StatusCode, path, raw)
	}
	return raw, nil
}

// Post performs a POST.
func (c *Client) Post(path string, body any) (json.RawMessage, error) {
	return c.raw(http.MethodPost, path, body)
}

// Put performs a PUT.
func (c *Client) Put(path string, body any) (json.RawMessage, error) {
	return c.raw(http.MethodPut, path, body)
}

// Patch performs a PATCH.
func (c *Client) Patch(path string, body any) (json.RawMessage, error) {
	return c.raw(http.MethodPatch, path, body)
}

// Delete performs a DELETE.
func (c *Client) Delete(path string) (json.RawMessage, error) {
	return c.raw(http.MethodDelete, path, nil)
}

// decodeAPIError turns an error response into an *APIError, preserving the
// server's own message where it has one.
//
// The fallbacks matter: a proxy that answers 502 with an HTML body, or a
// server that dies mid-response, would otherwise produce an error reading
// "invalid character '<' looking for beginning of value", which sends the
// reader looking for a JSON bug when the problem is upstream.
func decodeAPIError(status int, path string, raw []byte) error {
	apiErr := &APIError{Status: status, Path: path}

	var envelope struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &envelope); err == nil && envelope.Error.Message != "" {
		apiErr.Code = envelope.Error.Code
		apiErr.Message = envelope.Error.Message
		return apiErr
	}

	// Not our error shape. Trim whatever it was — an HTML error page is
	// the common case — so the message is one readable line.
	msg := strings.TrimSpace(string(raw))
	msg = strings.Join(strings.Fields(msg), " ")
	if len(msg) > 200 {
		msg = msg[:200] + "…"
	}
	if msg == "" {
		msg = http.StatusText(status)
	}
	apiErr.Message = msg
	return apiErr
}

// describeTransportError turns a low-level dial/TLS failure into an
// instruction.
//
// Every case here is one the operator can act on immediately, and the raw
// Go error would only tell them what the HTTP stack already knew. The
// original error is kept as a wrapper so `--debug` or a bug report still
// shows it.
func describeTransportError(err error, server string) error {
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "connection refused"):
		return fmt.Errorf("cannot reach %s: connection refused — is cofferd running, and is the port right? (%w)", server, err)
	case strings.Contains(lower, "no such host"):
		return fmt.Errorf("cannot reach %s: unknown host — check the server name (%w)", server, err)
	case strings.Contains(lower, "context deadline") || strings.Contains(lower, "timeout"):
		return fmt.Errorf("timed out reaching %s — the server may be down or the link saturated (%w)", server, err)
	case strings.Contains(lower, "x509") || strings.Contains(lower, "certificate"):
		return fmt.Errorf("TLS problem reaching %s: %v — if this is an internal host, "+
			"its certificate may be self-signed, and COFFER_INSECURE=1 will skip verification for a lab setup", server, err)
	case strings.Contains(lower, "broken pipe") || strings.Contains(lower, "connection reset"):
		return fmt.Errorf("connection to %s was reset mid-request (%w)", server, err)
	default:
		return fmt.Errorf("cannot reach %s: %w", server, err)
	}
}

// insecureTLS is checked once, at start-up, so the decision to skip
// certificate verification is visible in one place rather than scattered
// through transports.
//
// It exists for lab and internal deployments whose certificates are
// self-signed. It is never on by default and never silently enabled: the
// variable has to be set in the environment, and status reports it, so an
// operator can tell whether their session is protected by TLS they verified.
func insecureTLS() bool {
	v := os.Getenv("COFFER_INSECURE")
	return v == "1" || strings.EqualFold(v, "true")
}

// requireAuth returns an error naming the fix when no token is present.
//
// Written once so every authenticated command gives the same instruction.
// The message names both the interactive and the scripted path, because the
// scripted one (COFFER_TOKEN) is what a CI job needs and would otherwise
// have to be discovered by reading the source.
func requireAuth(cfg Config) error {
	if cfg.Token == "" {
		return fmt.Errorf("not signed in — run `keyring login` first, " +
			"or set COFFER_TOKEN to a token you already hold")
	}
	if cfg.tokenExpired() {
		return fmt.Errorf("your session expired at %s — run `keyring login` again",
			utcStamp(cfg.ExpiresAt))
	}
	return nil
}
