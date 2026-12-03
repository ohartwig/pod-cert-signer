// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: Apache-2.0

package kmssigner_test

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/ohartwig/pod-cert-signer/ca"
	"github.com/ohartwig/pod-cert-signer/fake/kmsfake"
	"github.com/ohartwig/pod-cert-signer/kmssigner"
)

// The whole path: a CA certificate signed through the KMS signer is a valid,
// self-verifying certificate for the key KMS holds, and it took exactly one
// DIGEST signature.
func TestACACertificateSignedThroughKMSVerifies(t *testing.T) {
	f := kmsfake.New()
	s, err := kmssigner.New(context.Background(), f, "alias/test")
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.New(s, "test CA", "example.org", nil, time.Now(), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		t.Fatalf("self-signature does not verify: %v", err)
	}
	if f.Calls != 1 || f.Seen[0].MessageType != types.MessageTypeDigest || len(f.Seen[0].Message) != 32 {
		t.Fatalf("want one DIGEST call with a 32-byte digest, got %d calls", f.Calls)
	}
}

// A key of the wrong spec or usage is refused at startup.
func TestTheWrongKeyIsRefusedAtStartup(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(*kmsfake.KMS)
		want string
	}{
		{"spec", func(f *kmsfake.KMS) { f.Spec = types.KeySpecEccNistP521 }, "ECC_NIST_P384"},
		{"spec says P-384, key is P-256", func(f *kmsfake.KMS) { f.Spec = types.KeySpecEccNistP384 }, "P-384"},
		{"usage", func(f *kmsfake.KMS) { f.Usage = types.KeyUsageTypeEncryptDecrypt }, "SIGN_VERIFY"},
	} {
		f := kmsfake.New()
		tc.mod(f)
		if _, err := kmssigner.New(context.Background(), f, "k"); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want an error naming %s, got %v", tc.name, tc.want, err)
		}
	}
}

// A KMS failure surfaces as an error: nothing is issued without a signature.
func TestAKMSFailureIsAnError(t *testing.T) {
	f := kmsfake.New()
	s, _ := kmssigner.New(context.Background(), f, "k")
	f.SignErr = errors.New("ThrottlingException")
	if _, err := ca.New(s, "x", "example.org", nil, time.Now(), time.Hour); err == nil || !strings.Contains(err.Error(), "ThrottlingException") {
		t.Fatalf("want the KMS error, got %v", err)
	}
}

// A P-384 key: the CA certificate is signed ECDSA with SHA-384, through one
// DIGEST call with a 48-byte digest and ECDSA_SHA_384, and verifies.
func TestAP384CACertificateIsSignedWithSHA384(t *testing.T) {
	f := kmsfake.NewP384()
	s, err := kmssigner.New(context.Background(), f, "alias/test-p384")
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.New(s, "test CA P-384", "example.org", nil, time.Now(), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		t.Fatalf("self-signature does not verify: %v", err)
	}
	if cert.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		t.Fatalf("signature algorithm %v, want ECDSAWithSHA384", cert.SignatureAlgorithm)
	}
	if f.Calls != 1 || f.Seen[0].SigningAlgorithm != types.SigningAlgorithmSpecEcdsaSha384 || len(f.Seen[0].Message) != 48 {
		t.Fatalf("want one ECDSA_SHA_384 call with a 48-byte digest, got %d calls", f.Calls)
	}
}

// A digest of the other hash is refused before KMS is asked.
func TestAP384KeyRefusesASHA256Digest(t *testing.T) {
	f := kmsfake.NewP384()
	s, err := kmssigner.New(context.Background(), f, "k")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(nil, make([]byte, 32), crypto.SHA256); err == nil {
		t.Fatal("want a refusal for a SHA-256 digest on a P-384 key")
	}
	if f.Calls != 0 {
		t.Fatalf("KMS was called %d times", f.Calls)
	}
}
