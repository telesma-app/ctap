package attestation

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/telesma-app/ctap/cose"
)

func TestVerifyPackedMLDSA(t *testing.T) {
	if !cose.AlgorithmMLDSA44.FIPS140Approved() {
		t.Skip("Go Cryptographic Module v1.0 does not implement ML-DSA")
	}

	credentialKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("generate credential key: %v", err)
	}

	attestationKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("generate attestation key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test ML-DSA attestation"},
		NotBefore:    time.Unix(1, 0),
		NotAfter:     time.Unix(2, 0),
	}

	certificate, err := x509.CreateCertificate(rand.Reader, template, template, attestationKey.PublicKey(), attestationKey)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	message := []byte("packed attestation")

	for _, test := range []struct {
		name      string
		key       *mldsa.PrivateKey
		algorithm cose.Algorithm
		chain     [][]byte
		want      Type
	}{
		{name: "self", key: credentialKey, algorithm: cose.AlgorithmMLDSA44, want: TypeSelf},
		{name: "basic", key: attestationKey, algorithm: cose.AlgorithmMLDSA87, chain: [][]byte{certificate}, want: TypeBasic},
	} {
		t.Run(test.name, func(t *testing.T) {
			signature, err := test.key.Sign(nil, message, nil)
			if err != nil {
				t.Fatalf("sign: %v", err)
			}

			verification, err := VerifyPacked(
				PackedAttestationStatementFormat{Algorithm: test.algorithm, Signature: signature, X509Chain: test.chain},
				false,
				credentialKey.PublicKey(),
				cose.AlgorithmMLDSA44,
				message,
			)
			if err != nil {
				t.Fatalf("VerifyPacked() error = %v", err)
			}

			if verification.Type != test.want || verification.SignatureValid == nil || !*verification.SignatureValid {
				t.Fatalf("VerifyPacked() = %#v, want valid %s attestation", verification, test.want)
			}
		})
	}
}
