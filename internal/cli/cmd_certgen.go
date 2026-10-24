package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math"
	"math/big"
	"net"
	"os"
	"strings"
	"time"

	"github.com/rahulkj/coffer/internal/credtype"
)

// ---------------------------------------------------------------------------
// Certificates: one implementation, two commands
// ---------------------------------------------------------------------------
//
// certgen issues a certificate, rotate re-issues the one already stored, and
// everything they share — building the template, loading a signing CA,
// encoding the bundle, writing it back — lives in this file. The reason is
// not tidiness: a rotation that reimplemented the issuance path would drift
// from it, and the drift would show up as a rotated certificate that differs
// in some small way from a generated one, which is exactly the kind of
// difference nobody notices until a client rejects the cert.

// certSpec is everything one issuance needs.
//
// Zero values are meaningful — an empty dnsNames is a certificate with no
// SANs, and that is a legitimate thing to want for a name that will never be
// connected to by hostname.
type certSpec struct {
	cn        string
	dnsNames  []string
	ipAddrs   []net.IP
	days      int
	keyType   string
	org       string
	caCertPEM []byte
	caKeyPEM  []byte
	notBefore time.Time
}

// validate checks the spec before any key material is generated, so a typo
// costs nothing.
func (s certSpec) validate() error {
	if s.cn == "" {
		return usagef("--cn is required (e.g. --cn *.example.com)")
	}
	if s.days <= 0 {
		return usagef("--days must be a positive number of days, got %d", s.days)
	}
	if _, err := s.keyAlgorithm(); err != nil {
		return err
	}
	// A CA needs both halves. A certificate signed by a key that does not
	// match its certificate produces something that looks issued and verifies
	// against nothing, which is the worst outcome: it fails at the peer, with
	// an error about the peer.
	if len(s.caCertPEM) == 0 && len(s.caKeyPEM) != 0 {
		return usagef("a CA private key was given without its certificate — both are needed to sign")
	}
	if len(s.caCertPEM) != 0 && len(s.caKeyPEM) == 0 {
		return usagef("a CA certificate was given without its private key — both are needed to sign")
	}
	return nil
}

// keyAlgorithm resolves the string form to a function that makes one.
//
// Returned as a closure rather than a value so the caller keeps the concrete
// type: the private key's type is what decides the PEM block, and the
// switch that emits it needs the switch to still be open.
func (s certSpec) keyAlgorithm() (func() (any, error), error) {
	switch strings.ToLower(s.keyType) {
	case "rsa", "":
		return func() (any, error) {
			k, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				return nil, fmt.Errorf("generate RSA key: %w", err)
			}
			return k, nil
		}, nil
	case "ecdsa":
		return func() (any, error) {
			k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return nil, fmt.Errorf("generate ECDSA key: %w", err)
			}
			return k, nil
		}, nil
	default:
		return nil, usagef("--key-type must be rsa or ecdsa, got %q", s.keyType)
	}
}

// issue generates the key pair and signs the certificate.
//
// The key is generated here, on the machine running the command, and only
// the PEM leaves. That is the whole reason certificate generation is a client
// operation and not a server one: the server holds the master key that opens
// every secret, so a private key created there would be a private key created
// next to the thing that can read all of them.
func (s certSpec) issue() (certPEM, keyPEM []byte, err error) {
	generate, err := s.keyAlgorithm()
	if err != nil {
		return nil, nil, err
	}
	priv, err := generate()
	if err != nil {
		return nil, nil, err
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, fmt.Errorf("generate serial: %w", err)
	}

	notBefore := s.notBefore
	if notBefore.IsZero() {
		notBefore = time.Now().Add(-time.Hour)
	}
	notAfter := notBefore.Add(time.Duration(s.days) * 24 * time.Hour)

	org := s.org
	if org == "" {
		org = defaultCertOrg
	}

	// A self-signed certificate is its own CA, and a CA that cannot sign is
	// not one. KeyUsageCertSign is checked before any verifier will honour a
	// signature, so a certificate marked IsCA without it produces a chain
	// that `openssl verify` rejects — with the error pointing at the leaf,
	// which is fine. It fails in the worst direction: the certificate looks
	// authoritative everywhere it is displayed and is rejected everywhere it
	// is used.
	keyUsage := x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	if len(s.caCertPEM) == 0 {
		keyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   s.cn,
			Organization: []string{org},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              keyUsage,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  len(s.caCertPEM) == 0,
		DNSNames:              s.dnsNames,
		IPAddresses:           s.ipAddrs,
	}

	// Self-signed unless a CA was supplied: the certificate is its own parent,
	// signed with the key just generated.
	parent := tmpl
	var parentKey any = priv
	if len(s.caCertPEM) != 0 {
		block, _ := pem.Decode(s.caCertPEM)
		if block == nil {
			return nil, nil, errors.New("the CA certificate is not valid PEM")
		}
		parentCert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("parse CA certificate: %w", err)
		}
		keyBlock, _ := pem.Decode(s.caKeyPEM)
		if keyBlock == nil {
			return nil, nil, errors.New("the CA private key is not valid PEM")
		}
		parentKey, err = parsePrivateKey(keyBlock.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("parse CA key: %w", err)
		}
		parent = parentCert
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, publicKeyOf(priv), parentKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create certificate: %w", err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(privateKeyBlock(priv)),
		nil
}

// defaultCertOrg is the Organization put in a generated certificate's subject.
//
// Present at all so the subject line is never empty: some clients — and every
// certificate parser a person will run by hand — display it, and an empty
// Organization is the sort of gap that gets filled in by a different field
// later.
const defaultCertOrg = "Coffer"

// certParams is what a stored certificate is read back for, so a rotation
// does not need its issuance arguments retyped.
type certParams struct {
	cn       string
	org      string
	dnsNames []string
	ips      []net.IP
	keyType  string
	days     int
}

// certParamsFrom recovers a certificate's issuance parameters.
//
// This is what makes `keyring rotate /prod/tls/wildcard` a one-word command.
// Rotation is exactly the moment nobody remembers which SANs they issued or
// how long the thing was valid for, and a rotation that silently changes
// either is worse than no rotation: the new certificate is accepted by
// nothing that was not already accepting the old one, or is rejected by
// something that was.
//
// The validity period is recovered as a number of days rather than as an
// expiry instant, because rotation should produce a certificate that is fresh
// now. Reusing the old NotAfter would issue a certificate that is already
// expired — which is the correct answer to "rotate" only in the sense that it
// is the worst one.
func certParamsFrom(certPEM []byte) (certParams, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return certParams{}, errors.New("the stored cert is not valid PEM — regenerate it with `keyring certgen` rather than rotating it")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return certParams{}, fmt.Errorf("parse the stored cert: %w", err)
	}

	var keyType string
	switch cert.PublicKeyAlgorithm {
	case x509.RSA:
		keyType = "rsa"
	case x509.ECDSA:
		keyType = "ecdsa"
	default:
		// Ed25519 and anything Go adds later. Refusing is right: the value is
		// already stored and readable, and a rotation that changed the key
		// algorithm would be a surprise nobody asked for.
		return certParams{}, fmt.Errorf("this certificate's key is %s, which cannot be re-issued by keyring — "+
			"re-issue it with certgen, or convert it first", cert.PublicKeyAlgorithm)
	}

	org := ""
	if len(cert.Subject.Organization) > 0 {
		org = cert.Subject.Organization[0]
	}

	// NotBefore is deliberately an hour in the past for generated certs (clock
	// skew tolerance), so the raw difference overshoots the requested days by
	// an hour. Rounding lands back on the number that was asked for, and
	// anything that does not round is a certificate that was made some other
	// way — in which case its actual lifetime is the better number anyway.
	days := int(math.Round(cert.NotAfter.Sub(cert.NotBefore).Hours() / 24))
	if days <= 0 {
		days = 365
	}

	return certParams{
		cn:       cert.Subject.CommonName,
		org:      org,
		dnsNames: cert.DNSNames,
		ips:      cert.IPAddresses,
		keyType:  keyType,
		days:     days,
	}, nil
}

// ---------------------------------------------------------------------------
// CA material
// ---------------------------------------------------------------------------

// readCAPair loads a CA certificate and key from files.
//
// Both or neither: half a CA is not a usable input to x509.CreateCertificate,
// and the failure it produces there is an opaque one several frames away.
func readCAPair(certPath, keyPath string) ([]byte, []byte, error) {
	if (certPath == "") != (keyPath == "") {
		return nil, nil, usagef("--ca-cert and --ca-key must be given together")
	}
	if certPath == "" {
		return nil, nil, nil
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read CA cert: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read CA key: %w", err)
	}
	return certPEM, keyPEM, nil
}

// readCAPairFromStore loads a CA certificate and key from another secret.
//
// This is what lets a CA-signed leaf be rotated without the CA's private key
// ever leaving Coffer. The key travels from the server to this process and no
// further: it is decrypted here, used to sign, and never written to disk or
// sent back. For an organization that stores its CA in the same secrets store
// as everything else — which is the normal arrangement — that is the only way
// to re-issue a leaf unattended.
//
// The value is read as a bundle, so the CA has to have been stored in the
// shape `keyring set --field cert= --field key=` (or `keyring certgen
// --store`) produces. A CA stored as a bare string cannot be used, and the
// error says so rather than reporting a missing field.
func readCAPairFromStore(client *Client, path string) ([]byte, []byte, error) {
	doc, err := fetchSecret(client, path)
	if err != nil {
		return nil, nil, fmt.Errorf("read the CA from %s: %w", path, err)
	}
	fields, ok := decodeBundle(doc.Value)
	if !ok {
		return nil, nil, usagef("the CA at %s is not a bundle — store it as `keyring set %s "+
			"--field cert=ca.pem --field key=ca.key` (or use `keyring certgen --store %s`)",
			path, path, path)
	}
	certPEM, hasCert := fields["cert"]
	keyPEM, hasKey := fields["key"]
	if !hasCert || !hasKey {
		return nil, nil, usagef("the CA at %s is missing its %s — a CA needs both a certificate and a private key",
			path, missingSide(hasCert, hasKey))
	}
	return []byte(certPEM), []byte(keyPEM), nil
}

func missingSide(hasCert, hasKey bool) string {
	if !hasCert {
		return "certificate"
	}
	return "private key"
}

// ---------------------------------------------------------------------------
// Bundle encoding
// ---------------------------------------------------------------------------

// encodeBundle renders named fields as the one JSON object a secret's value
// may be.
//
// JSON because `get --field <name>` reads it back without the CLI having to
// know anything about what is inside: cert, key, username, password and
// anything else all travel the same way, and the server stores the bytes
// opaquely, so this stays a client convention rather than a schema.
func encodeBundle(fields map[string]string) (string, error) {
	raw, err := json.Marshal(fields)
	if err != nil {
		return "", fmt.Errorf("encode bundle: %w", err)
	}
	return string(raw), nil
}

// decodeBundle parses a stored value as a bundle, reporting whether it is
// one.
//
// A bare string is not a bundle and is not an error: a secret whose value is
// just a password is the normal shape for a token, and a parser that refused
// it would make the caller handle two error shapes for one concept. The bool
// is the answer, and the caller decides what a non-bundle means.
func decodeBundle(value string) (map[string]string, bool) {
	trimmed := strings.TrimSpace(value)
	if !strings.HasPrefix(trimmed, "{") {
		return nil, false
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return nil, false
	}
	if out == nil {
		return nil, false
	}
	return out, true
}

// writeCertFiles writes the two PEMs, or the ones that were asked for.
//
// A missing --out-cert with --out-key is allowed and is the useful case: hand
// the key to something that needs it and let the certificate be fetched back
// out of Coffer.
func writeCertFiles(certPEM, keyPEM []byte, outCert, outKey string) error {
	if outCert != "" {
		// 0644: a certificate is public. Anyone who can read it can verify a
		// signature with it, which tells them nothing.
		if err := os.WriteFile(outCert, certPEM, 0o644); err != nil {
			return fmt.Errorf("write cert: %w", err)
		}
	}
	if outKey != "" {
		// 0600, and re-chmodded like the master key file: os.WriteFile only
		// applies the mode on creation, so a file that already existed as
		// 0644 would keep it while now holding a private key.
		if err := os.WriteFile(outKey, keyPEM, 0o600); err != nil {
			return fmt.Errorf("write key: %w", err)
		}
		if err := os.Chmod(outKey, 0o600); err != nil {
			return fmt.Errorf("lock down %s: %w", outKey, err)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Public keys and PEM
// ---------------------------------------------------------------------------

func publicKeyOf(priv any) any {
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	default:
		return nil
	}
}

func privateKeyBlock(priv any) *pem.Block {
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		return &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}
	case *ecdsa.PrivateKey:
		b, _ := x509.MarshalECPrivateKey(k)
		return &pem.Block{Type: "EC PRIVATE KEY", Bytes: b}
	default:
		return nil
	}
}

func parsePrivateKey(der []byte) (any, error) {
	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return key, nil
	}
	return nil, errors.New("cannot parse private key")
}

func parseIPs(specs []string) []net.IP {
	var ips []net.IP
	for _, s := range specs {
		if ip := net.ParseIP(s); ip != nil {
			ips = append(ips, ip)
		}
	}
	return ips
}

// ---------------------------------------------------------------------------
// certgen
// ---------------------------------------------------------------------------

// cmdCertgen issues a certificate and stores it as a bundle in Coffer.
//
// The certificate is generated locally — the private key never leaves the
// machine. Only the resulting PEM bundle is sent to the server.
func cmdCertgen(fs *flag.FlagSet, args []string) error {
	var (
		cn       = fs.String("cn", "", "Common Name (e.g. *.example.com)")
		dnsNames = newMultiFlag()
		ipAddrs  = newMultiFlag()
		days     = fs.Int("days", 365, "validity period in days")
		keyType  = fs.String("key-type", "rsa", "key type: rsa or ecdsa")
		outCert  = fs.String("out-cert", "", "write certificate PEM to this file")
		outKey   = fs.String("out-key", "", "write private key PEM to this file")
		store    = fs.String("store", "", "store the cert+key bundle at this path in Coffer")
		caCert   = fs.String("ca-cert", "", "CA certificate PEM to sign with (optional)")
		caKey    = fs.String("ca-key", "", "CA private key PEM to sign with (optional)")
		caPath   = fs.String("ca-path", "", "read the CA cert+key from this path in Coffer (optional)")
	)
	fs.Var(dnsNames, "dns", "SAN DNS name, repeatable (e.g. --dns *.example.com)")
	fs.Var(ipAddrs, "ip", "SAN IP address, repeatable (e.g. --ip 10.0.0.1)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usagef("usage: keyring certgen --cn <name> [--dns <name>]... [--ip <addr>]... [--days N] [--store <path>]")
	}
	if *store == "" && *outCert == "" && *outKey == "" {
		return usagef("one of --store, --out-cert, or --out-key is required")
	}
	if (*caCert != "" || *caKey != "") && *caPath != "" {
		return usagef("--ca-path cannot be combined with --ca-cert/--ca-key — " +
			"the CA is either in Coffer or in a file, not both")
	}

	caCertPEM, caKeyPEM, err := readCAPair(*caCert, *caKey)
	if err != nil {
		return err
	}
	if *caPath != "" {
		caPath, err := normalizeArgPath(*caPath)
		if err != nil {
			return err
		}
		_, client, err := authedClient()
		if err != nil {
			return err
		}
		if caCertPEM, caKeyPEM, err = readCAPairFromStore(client, caPath); err != nil {
			return err
		}
	}

	spec := certSpec{
		cn:        *cn,
		dnsNames:  dnsNames.specs,
		ipAddrs:   parseIPs(ipAddrs.specs),
		days:      *days,
		keyType:   *keyType,
		caCertPEM: caCertPEM,
		caKeyPEM:  caKeyPEM,
	}
	if err := spec.validate(); err != nil {
		return err
	}
	certPEM, keyPEM, err := spec.issue()
	if err != nil {
		return err
	}

	if err := writeCertFiles(certPEM, keyPEM, *outCert, *outKey); err != nil {
		return err
	}

	if *store != "" {
		path, err := normalizeArgPath(*store)
		if err != nil {
			return err
		}
		fields := map[string]string{
			"cert": string(certPEM),
			"key":  string(keyPEM),
		}
		// A bundle that also carries the CA is self-contained: whoever reads
		// it has everything needed to verify, without a second path and a
		// second grant.
		if len(caCertPEM) > 0 {
			fields["ca"] = string(caCertPEM)
		}
		bundle, err := encodeBundle(fields)
		if err != nil {
			return err
		}
		if _, _, err := storeValueAt(path, string(credtype.Certificate), bundle, "", false); err != nil {
			return err
		}
	}

	// With nowhere to put it, the PEMs are the output — on stdout, so a
	// caller can pipe them somewhere. Only when there is no --store: with
	// one, stdout is for a human's confirmation and the confirmations go to
	// stderr, so printing key material there too would be inconsistent.
	if *store == "" {
		fmt.Print(string(certPEM))
		fmt.Print(string(keyPEM))
	}
	return nil
}
