// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: Apache-2.0

package issuer_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ohartwig/pod-cert-signer/ca"
	"github.com/ohartwig/pod-cert-signer/fake/kmsfake"
	"github.com/ohartwig/pod-cert-signer/issuer"
	"github.com/ohartwig/pod-cert-signer/kmssigner"
	"github.com/ohartwig/pod-cert-signer/policy"
)

var now = time.Date(2026, 9, 25, 12, 0, 0, 0, time.UTC)

const testPolicy = `{
  "signerName": "example.com/workload",
  "trustDomain": "example.com",
  "dnsNamesAnnotation": "example.com/dns-names",
  "lifetime": "24h",
  "refreshAt": 0.66,
  "keyTypes": ["ECDSAP256", "ED25519"],
  "grants": [
    {"namespace": "monitoring", "serviceAccount": "lapi", "usage": "server",
     "dnsNames": ["lapi.monitoring.svc", "lapi.monitoring.svc.cluster.local"]},
    {"namespace": "kube-system", "serviceAccount": "ingress", "usage": "client", "ou": "agent"},
    {"namespace": "tenant-*", "serviceAccount": "agent", "usage": "client", "ou": "agent"}
  ]
}`

// newIssuer builds an issuer with a fresh CA. The CA key is a local P-256
// key standing in for KMS; the certificate is built by the same code the
// init subcommand uses, name constraints included.
func newIssuer(t *testing.T) (*issuer.Issuer, *x509.Certificate) {
	t.Helper()
	p, err := policy.Parse([]byte(testPolicy))
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := ca.New(key, "test workload CA", p.TrustDomain, nil, now, 5*365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &issuer.Issuer{Policy: p, CA: issuer.CA{Cert: cert, Signer: key}}, cert
}

// stubCSR does what the kubelet does: an empty PKCS#10 request, signed with
// the freshly generated pod key.
func stubCSR(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func p256(t *testing.T) crypto.Signer {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func denied(t *testing.T, err error, want issuer.Reason) {
	t.Helper()
	var d *issuer.Denied
	if !errors.As(err, &d) {
		t.Fatalf("want a denial %s, got %v", want, err)
	}
	if d.Reason != want {
		t.Fatalf("want reason %s, got %s (%s)", want, d.Reason, d.Message)
	}
}

// Check 1 of the design: a ServiceAccount no grant names is denied, and
// nothing is issued.
func TestAnUnnamedServiceAccountGetsNothing(t *testing.T) {
	is, _ := newIssuer(t)
	for _, tc := range []struct{ ns, sa string }{
		{"monitoring", "prometheus"}, // right namespace, wrong SA
		{"kube-system", "lapi"},      // right SA name, wrong namespace
		{"tenantfoo", "agent"},       // looks like the prefix, is not
		{"default", "default"},
	} {
		got, err := is.Issue(issuer.Request{Namespace: tc.ns, ServiceAccountName: tc.sa, StubPKCS10Request: stubCSR(t, p256(t))}, now)
		denied(t, err, issuer.ReasonNoGrant)
		if got != nil {
			t.Fatalf("%s/%s: a certificate came back with the denial", tc.ns, tc.sa)
		}
	}
}

// Check 2: a DNS name outside the grant denies the whole request instead of
// being dropped.
func TestADNSNameOutsideTheGrantDeniesTheRequest(t *testing.T) {
	is, _ := newIssuer(t)
	for _, want := range []string{
		"lapi.monitoring.svc,evil.monitoring.svc",
		"grafana.monitoring.svc",
		"example.com",
	} {
		_, err := is.Issue(issuer.Request{
			Namespace: "monitoring", ServiceAccountName: "lapi",
			StubPKCS10Request: stubCSR(t, p256(t)),
			UserAnnotations:   map[string]string{"example.com/dns-names": want},
		}, now)
		denied(t, err, issuer.ReasonDNSNameNotGranted)
	}
	// And a client grant never carries DNS names, even when asked.
	_, err := is.Issue(issuer.Request{
		Namespace: "kube-system", ServiceAccountName: "ingress",
		StubPKCS10Request: stubCSR(t, p256(t)),
		UserAnnotations:   map[string]string{"example.com/dns-names": "ingress.kube-system.svc"},
	}, now)
	denied(t, err, issuer.ReasonDNSNameNotGranted)
}

// Check 3: notAfter never exceeds the shorter of the policy lifetime and the
// request's maxExpirationSeconds.
func TestTheLifetimeIsCappedByTheShorterLimit(t *testing.T) {
	is, _ := newIssuer(t)
	for _, tc := range []struct {
		name   string
		maxExp int64
		want   time.Duration
	}{
		{"request asks for more than the policy", 91 * 24 * 3600, 24 * time.Hour},
		{"request asks for less", 2 * 3600, 2 * time.Hour},
		{"request leaves it to the signer", 0, 24 * time.Hour},
	} {
		got, err := is.Issue(issuer.Request{
			Namespace: "kube-system", ServiceAccountName: "ingress",
			MaxExpirationSeconds: tc.maxExp, StubPKCS10Request: stubCSR(t, p256(t)),
		}, now)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		cert, _ := x509.ParseCertificate(got.CertificateDER)
		// The whole validity counts, backdating included: the API rejects a
		// certificate whose notAfter - notBefore exceeds maxExpirationSeconds.
		if d := cert.NotAfter.Sub(cert.NotBefore); d != tc.want {
			t.Fatalf("%s: validity %s, want exactly %s", tc.name, d, tc.want)
		}
		if !got.NotAfter.Equal(cert.NotAfter) || !got.NotBefore.Equal(cert.NotBefore) {
			t.Fatalf("%s: status times differ from the certificate", tc.name)
		}
		if !got.BeginRefreshAt.After(got.NotBefore) || !got.BeginRefreshAt.Before(got.NotAfter) {
			t.Fatalf("%s: beginRefreshAt %s outside the validity", tc.name, got.BeginRefreshAt)
		}
	}
	// Below the API floor of one hour the request is denied, not shortened.
	_, err := is.Issue(issuer.Request{Namespace: "kube-system", ServiceAccountName: "ingress",
		MaxExpirationSeconds: 1800, StubPKCS10Request: stubCSR(t, p256(t))}, now)
	denied(t, err, issuer.ReasonBadLifetime)
}

// Check 4: a key type the policy does not list is denied with
// UnsupportedKeyType, the reason the API understands.
func TestAnUnlistedKeyTypeIsDenied(t *testing.T) {
	is, _ := newIssuer(t)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, err := is.Issue(issuer.Request{Namespace: "kube-system", ServiceAccountName: "ingress",
		StubPKCS10Request: stubCSR(t, p384)}, now)
	denied(t, err, issuer.ReasonUnsupportedKeyType)

	// The two listed types pass.
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	for _, k := range []crypto.Signer{p256(t), ed} {
		if _, err := is.Issue(issuer.Request{Namespace: "kube-system", ServiceAccountName: "ingress",
			StubPKCS10Request: stubCSR(t, k)}, now); err != nil {
			t.Fatalf("%T: %v", k, err)
		}
	}
}

// A stub request whose signature does not verify names a key its sender
// does not hold.
func TestAForgedStubRequestIsDenied(t *testing.T) {
	is, _ := newIssuer(t)
	der := stubCSR(t, p256(t))
	der[len(der)-1] ^= 0xff // the last byte is part of the signature
	_, err := is.Issue(issuer.Request{Namespace: "kube-system", ServiceAccountName: "ingress", StubPKCS10Request: der}, now)
	denied(t, err, issuer.ReasonBadCSR)
}

// What is issued verifies against the CA, carries the identity the design
// fixes, and passes the CA's name constraints.
func TestAnIssuedServerCertificateVerifiesAndCarriesItsIdentity(t *testing.T) {
	is, caCert := newIssuer(t)
	got, err := is.Issue(issuer.Request{
		Namespace: "monitoring", ServiceAccountName: "lapi",
		StubPKCS10Request: stubCSR(t, p256(t)),
		UserAnnotations:   map[string]string{"example.com/dns-names": "lapi.monitoring.svc"},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(got.CertificateDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, DNSName: "lapi.monitoring.svc",
		CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if leaf.Subject.CommonName != "monitoring/lapi" {
		t.Fatalf("CN %q", leaf.Subject.CommonName)
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://example.com/ns/monitoring/sa/lapi" {
		t.Fatalf("URIs %v", leaf.URIs)
	}
}

// The name constraints are real: a leaf the CA signs for a public name does
// not verify, even if the policy were bypassed. The certificate is built by
// hand here, around the issuer, because the issuer itself would refuse.
func TestTheCANameConstraintsRejectAPublicName(t *testing.T) {
	is, caCert := newIssuer(t)
	tmpl := &x509.Certificate{
		SerialNumber: big1(), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		DNSNames: []string{"example.org"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	pub := p256(t).Public()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, is.CA.Signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "example.org", CurrentTime: now})
	var cie x509.CertificateInvalidError
	if !errors.As(err, &cie) || cie.Reason != x509.CANotAuthorizedForThisName {
		t.Fatalf("want CANotAuthorizedForThisName, got %v", err)
	}
}

func big1() *big.Int { return big.NewInt(1) }

// A tenant CA: its own name constraints, a grant that serves and dials. The
// proxy's certificate verifies for the short name the edge dials and as a
// client, and the chain is refused for a neighbour's names even when the
// certificate is built around the issuer.
func TestATenantCAIssuesServerAndClientForShortNames(t *testing.T) {
	p, err := policy.Parse([]byte(`{"signerName": "example.com/tenant-kunde-a", "trustDomain": "example.com",
	  "dnsNamesAnnotation": "example.com/dns-names", "lifetime": "24h", "refreshAt": 0.66, "keyTypes": ["ECDSAP256"],
	  "grants": [{"namespace": "kunde-a", "serviceAccount": "caddy-proxy", "usage": "server-and-client",
	              "dnsNames": ["caddy-proxy", "caddy-proxy.kunde-a.svc"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	domains := []string{"kunde-a.svc", "kunde-a.svc.cluster.local", "caddy-proxy", "app", "db", "cache"}
	if err := p.CheckNameConstraints(domains); err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := ca.New(key, "kunde-a CA", p.TrustDomain, domains, now, 5*365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(der)
	if !slices.Equal(caCert.PermittedDNSDomains, domains) || !caCert.PermittedDNSDomainsCritical {
		t.Fatalf("CA constraints %v critical=%v", caCert.PermittedDNSDomains, caCert.PermittedDNSDomainsCritical)
	}
	is := &issuer.Issuer{Policy: p, CA: issuer.CA{Cert: caCert, Signer: key}}
	got, err := is.Issue(issuer.Request{Namespace: "kunde-a", ServiceAccountName: "caddy-proxy", StubPKCS10Request: stubCSR(t, p256(t))}, now)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(got.CertificateDER)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	for _, ku := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "caddy-proxy", CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{ku}}); err != nil {
			t.Fatalf("verify as %v for the short name: %v", ku, err)
		}
	}

	tmpl := &x509.Certificate{
		SerialNumber: big1(), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		DNSNames: []string{"caddy-proxy.kunde-b.svc"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	foreign, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, p256(t).Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	fl, _ := x509.ParseCertificate(foreign)
	_, err = fl.Verify(x509.VerifyOptions{Roots: roots, DNSName: "caddy-proxy.kunde-b.svc", CurrentTime: now})
	var cie x509.CertificateInvalidError
	if !errors.As(err, &cie) || cie.Reason != x509.CANotAuthorizedForThisName {
		t.Fatalf("a neighbour's name must be refused by the chain, got %v", err)
	}
}

// policy.PermittedDNS is what refuses a grant at startup; crypto/x509 is what
// refuses the chain at the handshake. They must agree, or the signer either
// issues certificates nobody accepts or refuses grants that would work.
func TestPermittedDNSAgreesWithX509(t *testing.T) {
	domains := []string{"kunde-a.svc", ".internal", "db"}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := ca.New(key, "agreement CA", "example.com", domains, now, time.Hour*24)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	for _, name := range []string{"db", "x.db", "db.kunde-a.svc", "kunde-a.svc", "kunde-b.svc", "xkunde-a.svc", "internal", "a.internal", "dbx", "cache"} {
		tmpl := &x509.Certificate{SerialNumber: big1(), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), DNSNames: []string{name}}
		d, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, p256(t).Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, _ := x509.ParseCertificate(d)
		_, verr := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
		if x509ok, ours := verr == nil, policy.PermittedDNS(name, domains); x509ok != ours {
			t.Errorf("%q: crypto/x509 says %v (%v), policy.PermittedDNS says %v", name, x509ok, verr, ours)
		}
	}
}

// A P-384 CA behind KMS issues a P-384 pod certificate: the leaf is signed
// ECDSA with SHA-384 and verifies against the CA, the path a rotated CA
// takes (2026-12-03).
func TestAP384KMSCAIssuesAVerifyingLeaf(t *testing.T) {
	pol := strings.Replace(testPolicy, `"keyTypes": ["ECDSAP256", "ED25519"]`, `"keyTypes": ["ECDSAP384"]`, 1)
	p, err := policy.Parse([]byte(pol))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := kmssigner.New(context.Background(), kmsfake.NewP384(), "alias/test-p384")
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.New(signer, "test workload CA P-384", p.TrustDomain, nil, now, 5*365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(der)
	is := &issuer.Issuer{Policy: p, CA: issuer.CA{Cert: caCert, Signer: signer}}
	podKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	got, err := is.Issue(issuer.Request{
		Namespace: "monitoring", ServiceAccountName: "lapi",
		StubPKCS10Request: stubCSR(t, podKey),
		UserAnnotations:   map[string]string{"example.com/dns-names": "lapi.monitoring.svc"},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(got.CertificateDER)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		t.Fatalf("leaf signature algorithm %v, want ECDSAWithSHA384", leaf.SignatureAlgorithm)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, DNSName: "lapi.monitoring.svc",
		CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("verify: %v", err)
	}
}
