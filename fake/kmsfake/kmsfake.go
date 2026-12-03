// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: Apache-2.0

// Package kmsfake answers GetPublicKey and Sign the way KMS does for an
// ECC_NIST_P256 or ECC_NIST_P384 SIGN_VERIFY key, with a local key: a DER-encoded public key,
// and for MessageType DIGEST a DER-encoded ECDSA signature over the digest as
// given. Error paths are exported fields.
package kmsfake

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// KMS is the fake.
type KMS struct {
	Key     *ecdsa.PrivateKey
	Spec    types.KeySpec // defaults to ECC_NIST_P256
	Usage   types.KeyUsageType
	SignErr error // returned by Sign when set
	Calls   int   // Sign calls, for the "every signature is a KMS call" check
	Seen    []*kms.SignInput
}

// New makes a fake with a fresh P-256 key.
func New() *KMS {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &KMS{Key: k, Spec: types.KeySpecEccNistP256, Usage: types.KeyUsageTypeSignVerify}
}

// NewP384 makes a fake with a fresh P-384 key.
func NewP384() *KMS {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	return &KMS{Key: k, Spec: types.KeySpecEccNistP384, Usage: types.KeyUsageTypeSignVerify}
}

func (f *KMS) GetPublicKey(_ context.Context, _ *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	der, err := x509.MarshalPKIXPublicKey(&f.Key.PublicKey)
	if err != nil {
		return nil, err
	}
	return &kms.GetPublicKeyOutput{PublicKey: der, KeySpec: f.Spec, KeyUsage: f.Usage}, nil
}

func (f *KMS) Sign(_ context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	f.Calls++
	f.Seen = append(f.Seen, in)
	if f.SignErr != nil {
		return nil, f.SignErr
	}
	// KMS refuses an algorithm that does not match the key's curve, and a
	// digest of the wrong length for it; so does the fake.
	want, size := types.SigningAlgorithmSpecEcdsaSha256, 32
	if f.Spec == types.KeySpecEccNistP384 {
		want, size = types.SigningAlgorithmSpecEcdsaSha384, 48
	}
	if in.MessageType != types.MessageTypeDigest || in.SigningAlgorithm != want {
		return nil, errors.New("kmsfake: only DIGEST with " + string(want) + " is modelled for this key")
	}
	if len(in.Message) != size {
		return nil, errors.New("kmsfake: digest length does not match the algorithm")
	}
	sig, err := ecdsa.SignASN1(rand.Reader, f.Key, in.Message)
	if err != nil {
		return nil, err
	}
	return &kms.SignOutput{Signature: sig}, nil
}
