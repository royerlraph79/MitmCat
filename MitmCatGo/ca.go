package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// caCommonName is also what the companion dylib looks for (TrustCompanion/).
// Keep both in sync.
const caCommonName = "MitmCat Local CA"

const caFileName = "mitmcat-ca.pem"

// localCA signs well-formed leaves for clients that parse the certificate
// themselves (bundled BoringSSL/Cronet). Those clients can never accept the
// malformed leaf: it fails to parse before any trust decision is made.
type localCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
	order  []string
}

const maxCachedLeaves = 128

func newSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
}

func subjectKeyID(pub *ecdsa.PublicKey) ([]byte, error) {
	raw, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha1.Sum(raw)
	return sum[:], nil
}

func generateCA() (*localCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	ski, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: caCommonName, Organization: []string{"MitmCat"}},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		SubjectKeyId:          ski,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &localCA{cert: cert, key: key, leaves: map[string]*tls.Certificate{}}, nil
}

// loadOrCreateCA keeps one CA per installation, so a CA the user has trusted
// stays valid across VPN restarts. An empty dir yields an in-memory CA.
func loadOrCreateCA(dir string) (*localCA, error) {
	if dir == "" {
		return generateCA()
	}
	path := filepath.Join(dir, caFileName)
	if ca, err := readCA(path); err == nil {
		return ca, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		logf("stored CA unusable (%v); creating a new one", err)
	}
	ca, err := generateCA()
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(ca.key)
	if err != nil {
		return nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})...)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return nil, err
	}
	return ca, nil
}

func readCA(path string) (*localCA, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var key *ecdsa.PrivateKey
	var cert *x509.Certificate
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		switch block.Type {
		case "PRIVATE KEY":
			parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, err
			}
			k, ok := parsed.(*ecdsa.PrivateKey)
			if !ok {
				return nil, errors.New("CA key is not ECDSA")
			}
			key = k
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, err
			}
			cert = c
		}
	}
	if key == nil || cert == nil {
		return nil, errors.New("CA file is incomplete")
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("CA key does not match its certificate")
	}
	if time.Now().After(cert.NotAfter) {
		return nil, errors.New("CA has expired")
	}
	return &localCA{cert: cert, key: key, leaves: map[string]*tls.Certificate{}}, nil
}

func (ca *localCA) certPEM() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
}

func (ca *localCA) fingerprint() string {
	sum := sha256.Sum256(ca.cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// leafFor returns a CA-signed certificate for host. Like mitmproxy, it copies
// the names from the genuine certificate so connection coalescing and clients
// that inspect SANs see what they would see upstream.
func (ca *localCA) leafFor(host string, upstream [][]byte) (*tls.Certificate, error) {
	host = normalizeHost(host)
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if leaf, ok := ca.leaves[host]; ok && time.Now().Before(leaf.Leaf.NotAfter.Add(-time.Hour)) {
		return leaf, nil
	}
	leaf, err := ca.issue(host, upstream)
	if err != nil {
		return nil, err
	}
	if _, exists := ca.leaves[host]; !exists {
		ca.order = append(ca.order, host)
		if len(ca.order) > maxCachedLeaves {
			delete(ca.leaves, ca.order[0])
			ca.order = append([]string(nil), ca.order[1:]...)
		}
	}
	ca.leaves[host] = leaf
	return leaf, nil
}

func (ca *localCA) issue(host string, upstream [][]byte) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	ski, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    now.Add(-48 * time.Hour),
		// mitmproxy's value: current clients cap public leaf lifetime at 200 days.
		NotAfter:              now.Add(195 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		SubjectKeyId:          ski,
		AuthorityKeyId:        ca.cert.SubjectKeyId,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	if len(upstream) > 0 {
		if genuine, err := x509.ParseCertificate(upstream[0]); err == nil {
			tmpl.Subject.Organization = genuine.Subject.Organization
			for _, name := range genuine.DNSNames {
				if len(tmpl.DNSNames) >= 100 {
					break
				}
				if !strings.EqualFold(name, host) {
					tmpl.DNSNames = append(tmpl.DNSNames, name)
				}
			}
		}
	}
	if len(host) <= 64 {
		tmpl.Subject.CommonName = host
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{
		Certificate: [][]byte{der, ca.cert.Raw},
		PrivateKey:  key,
		Leaf:        parsed,
	}, nil
}
