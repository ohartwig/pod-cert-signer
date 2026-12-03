// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: Apache-2.0

// Package kmssigner is the CA key: a crypto.Signer whose private half never
// leaves AWS KMS (design D1). The key is ECC_NIST_P256 or ECC_NIST_P384; the
// curve fixes the hash. crypto/x509 picks SHA-256 for a P-256 key and SHA-384
// for a P-384 key, hands the signer that digest, and KMS signs it with
// ECDSA_SHA_256 or ECDSA_SHA_384 and MessageType DIGEST. The signature comes
// back DER-encoded, which is exactly what x509 expects. Every signature is a
// KMS call, and so a CloudTrail entry.
package kmssigner

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"fmt"
	"io"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// API is the part of the KMS client this package uses; *kms.Client
// satisfies it, and fake/kmsfake does too.
type API interface {
	GetPublicKey(ctx context.Context, in *kms.GetPublicKeyInput, opts ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
	Sign(ctx context.Context, in *kms.SignInput, opts ...func(*kms.Options)) (*kms.SignOutput, error)
}

// Signer signs with one KMS key.
type Signer struct {
	api     API
	keyID   string
	pub     *ecdsa.PublicKey
	hash    crypto.Hash
	alg     types.SigningAlgorithmSpec
	timeout time.Duration
}

// curves are the key specs a CA key may have, with the curve its public half
// must be on, the digest x509 hands over for it and the KMS algorithm that
// signs that digest. P-384 since 2026-12-03 (the owner's decision of
// 2026-12-01: new trust anchors on P-384); P-256 stays for the CAs that
// exist until they are rotated.
var curves = map[types.KeySpec]struct {
	curve elliptic.Curve
	hash  crypto.Hash
	alg   types.SigningAlgorithmSpec
}{
	types.KeySpecEccNistP256: {elliptic.P256(), crypto.SHA256, types.SigningAlgorithmSpecEcdsaSha256},
	types.KeySpecEccNistP384: {elliptic.P384(), crypto.SHA384, types.SigningAlgorithmSpecEcdsaSha384},
}

// New reads the key's public half and refuses anything but a P-256 or P-384
// signing key: a key spec mismatch found here is a startup error, not a
// failed signature on the first request.
func New(ctx context.Context, api API, keyID string) (*Signer, error) {
	out, err := api.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(keyID)})
	if err != nil {
		return nil, fmt.Errorf("kms: GetPublicKey %s: %w", keyID, err)
	}
	if out.KeyUsage != types.KeyUsageTypeSignVerify {
		return nil, fmt.Errorf("kms: key %s has usage %s, want SIGN_VERIFY", keyID, out.KeyUsage)
	}
	c, ok := curves[out.KeySpec]
	if !ok {
		return nil, fmt.Errorf("kms: key %s has spec %s, want ECC_NIST_P256 or ECC_NIST_P384", keyID, out.KeySpec)
	}
	pub, err := x509.ParsePKIXPublicKey(out.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("kms: public key of %s: %w", keyID, err)
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve != c.curve {
		return nil, fmt.Errorf("kms: public key of %s is %T, want ECDSA %s", keyID, pub, c.curve.Params().Name)
	}
	return &Signer{api: api, keyID: keyID, pub: ec, hash: c.hash, alg: c.alg, timeout: 10 * time.Second}, nil
}

// Public implements crypto.Signer.
func (s *Signer) Public() crypto.PublicKey { return s.pub }

// Sign implements crypto.Signer. The random source is unused: KMS draws its
// own nonce.
func (s *Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != s.hash {
		return nil, fmt.Errorf("kms: this key signs %s digests only (%s)", s.hash, s.alg)
	}
	if len(digest) != s.hash.Size() {
		return nil, fmt.Errorf("kms: digest is %d bytes, want %d", len(digest), s.hash.Size())
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	out, err := s.api.Sign(ctx, &kms.SignInput{
		KeyId:            aws.String(s.keyID),
		Message:          digest,
		MessageType:      types.MessageTypeDigest,
		SigningAlgorithm: s.alg,
	})
	if err != nil {
		return nil, fmt.Errorf("kms: Sign: %w", err)
	}
	return out.Signature, nil
}
