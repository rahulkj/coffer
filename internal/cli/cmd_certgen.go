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
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

// cmdCertgen generates a self-signed certificate (optionally with SANs) and
// stores it as a bundle in Coffer.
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
	)
	fs.Var(dnsNames, "dns", "SAN DNS name, repeatable (e.g. --dns *.example.com)")
	fs.Var(ipAddrs, "ip", "SAN IP address, repeatable (e.g. --ip 10.0.0.1)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usagef("usage: keyring certgen --cn <name> [--dns <name>]... [--ip <addr>]... [--days N] [--store <path>]")
	}
	if *cn == "" {
		return usagef("--cn is required (e.g. --cn *.example.com)")
	}
	if *store == "" && *outCert == "" && *outKey == "" {
		return usagef("one of --store, --out-cert, or --out-key is required")
	}
	if (*caCert != "") != (*caKey != "") {
		return usagef("--ca-cert and --ca-key must be given together")
	}

	// Generate or load the private key
	var priv interface{}
	var err error
	if *caCert != "" {
		// When signing with a CA, we still need a key for the cert itself
		priv, err = generateKey(*keyType)
		if err != nil {
			return err
		}
	} else {
		priv, err = generateKey(*keyType)
		if err != nil {
			return err
		}
	}

	// Build the certificate template
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return fmt.Errorf("generate serial: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   *cn,
			Organization: []string{"Coffer"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Duration(*days) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  *caCert == "",
		DNSNames:              dnsNames.specs,
		IPAddresses:           parseIPs(ipAddrs.specs),
	}

	// Determine parent and parent key
	parent := tmpl
	parentKey := priv
	if *caCert != "" {
		caCertPEM, err := os.ReadFile(*caCert)
		if err != nil {
			return fmt.Errorf("read CA cert: %w", err)
		}
		caKeyPEM, err := os.ReadFile(*caKey)
		if err != nil {
			return fmt.Errorf("read CA key: %w", err)
		}
		caCertBlock, _ := pem.Decode(caCertPEM)
		if caCertBlock == nil {
			return errors.New("CA cert is not valid PEM")
		}
		caKeyBlock, _ := pem.Decode(caKeyPEM)
		if caKeyBlock == nil {
			return errors.New("CA key is not valid PEM")
		}
		parentCert, err := x509.ParseCertificate(caCertBlock.Bytes)
		if err != nil {
			return fmt.Errorf("parse CA cert: %w", err)
		}
		parentKey, err = parsePrivateKey(caKeyBlock.Bytes)
		if err != nil {
			return fmt.Errorf("parse CA key: %w", err)
		}
		parent = parentCert
		tmpl.IsCA = false
	}

	// Create the certificate
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, publicKey(priv), parentKey)
	if err != nil {
		return fmt.Errorf("create certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(privKeyBlock(priv))

	// Write to files if requested
	if *outCert != "" {
		if err := os.WriteFile(*outCert, certPEM, 0o644); err != nil {
			return fmt.Errorf("write cert: %w", err)
		}
	}
	if *outKey != "" {
		if err := os.WriteFile(*outKey, keyPEM, 0o600); err != nil {
			return fmt.Errorf("write key: %w", err)
		}
	}

	// Store in Coffer if requested
	if *store != "" {
		path, err := normalizeArgPath(*store)
		if err != nil {
			return err
		}
		cfg, client, err := authedClient()
		if err != nil {
			return err
		}
		bundle, err := json.Marshal(map[string]string{
			"cert": string(certPEM),
			"key":  string(keyPEM),
		})
		if err != nil {
			return fmt.Errorf("encode bundle: %w", err)
		}
		body := map[string]string{"value": string(bundle)}
		raw, err := client.Put("/api/v1/secrets/"+escapePath(path), body)
		if err != nil {
			return explainSecretError(err, path, cfg.Server)
		}
		var saved secretDoc
		if err := json.Unmarshal(raw, &saved); err != nil {
			out.Say("%s stored %s (version unknown)", green("✓"), path)
			return nil
		}
		out.Say("%s stored %s %s", green("✓"), bold(path), dim(fmt.Sprintf("version %d", saved.Version)))
	}

	if *store == "" {
		// Print to stdout when not storing
		fmt.Print(string(certPEM))
		fmt.Print(string(keyPEM))
	}

	return nil
}

func generateKey(keyType string) (interface{}, error) {
	switch strings.ToLower(keyType) {
	case "rsa":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "ecdsa":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		return nil, fmt.Errorf("key-type must be rsa or ecdsa, got %q", keyType)
	}
}

func publicKey(priv interface{}) interface{} {
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	default:
		return nil
	}
}

func privKeyBlock(priv interface{}) *pem.Block {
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

func parsePrivateKey(der []byte) (interface{}, error) {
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
