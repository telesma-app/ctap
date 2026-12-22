package cose

import (
	"crypto/elliptic"
	cryptofips140 "crypto/fips140"
	"crypto/mldsa"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func requireMLDSA(t *testing.T) {
	t.Helper()

	if !AlgorithmMLDSA44.FIPS140Approved() {
		t.Skip("Go Cryptographic Module v1.0 does not implement ML-DSA")
	}
}

func mldsaKey(t *testing.T, parameters mldsa.Parameters, algorithm Algorithm) (*mldsa.PrivateKey, Key) {
	t.Helper()

	privateKey, err := mldsa.GenerateKey(parameters)
	if err != nil {
		t.Fatalf("generate %s key: %v", parameters, err)
	}

	return privateKey, Key{
		KeyParameterKty:    KeyTypeAKP,
		KeyParameterAlg:    algorithm,
		AKPKeyParameterPub: privateKey.PublicKey().Bytes(),
	}
}

func TestMLDSACredentialKeyAndSignature(t *testing.T) {
	requireMLDSA(t)

	encMode, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		t.Fatalf("create CTAP2 encoding mode: %v", err)
	}

	for _, test := range []struct {
		algorithm  Algorithm
		identifier int
		parameters mldsa.Parameters
	}{
		{algorithm: AlgorithmMLDSA44, identifier: -48, parameters: mldsa.MLDSA44()},
		{algorithm: AlgorithmMLDSA65, identifier: -49, parameters: mldsa.MLDSA65()},
		{algorithm: AlgorithmMLDSA87, identifier: -50, parameters: mldsa.MLDSA87()},
	} {
		t.Run(test.parameters.String(), func(t *testing.T) {
			if int(test.algorithm) != test.identifier {
				t.Fatalf("identifier = %d, want %d", test.algorithm, test.identifier)
			}

			privateKey, key := mldsaKey(t, test.parameters, test.algorithm)

			encoded, err := encMode.Marshal(key)
			if err != nil {
				t.Fatalf("encode credential key: %v", err)
			}

			var decoded Key
			if err := cbor.Unmarshal(encoded, &decoded); err != nil {
				t.Fatalf("decode credential key: %v", err)
			}

			publicKey, err := decoded.PublicKey()
			if err != nil {
				t.Fatalf("convert public key: %v", err)
			}

			message := []byte("credential signature message")

			signature, err := privateKey.Sign(nil, message, nil)
			if err != nil {
				t.Fatalf("sign: %v", err)
			}

			if err := VerifySignature(publicKey, test.algorithm, message, signature); err != nil {
				t.Fatalf("verify signature: %v", err)
			}

			withContext, err := privateKey.Sign(nil, message, &mldsa.Options{Context: "other"})
			if err != nil {
				t.Fatalf("sign with context: %v", err)
			}

			signature[0] ^= 0x01

			for name, invalid := range map[string][]byte{
				"corrupt":           signature,
				"empty":             nil,
				"non-empty context": withContext,
			} {
				if err := VerifySignature(publicKey, test.algorithm, message, invalid); !errors.Is(err, ErrInvalidSignature) {
					t.Errorf("%s signature error = %v, want %v", name, err, ErrInvalidSignature)
				}
			}
		})
	}
}

func TestMLDSACredentialKeyValidation(t *testing.T) {
	requireMLDSA(t)

	privateKey, valid := mldsaKey(t, mldsa.MLDSA44(), AlgorithmMLDSA44)

	for _, test := range []struct {
		name   string
		mutate func(Key)
		want   error
	}{
		{name: "missing pub", mutate: func(key Key) { delete(key, AKPKeyParameterPub) }},
		{name: "invalid pub type", mutate: func(key Key) { key[AKPKeyParameterPub] = "pub" }},
		{name: "short pub", mutate: func(key Key) { key[AKPKeyParameterPub] = make([]byte, mldsa.MLDSA44PublicKeySize-1) }},
		{name: "pub of another parameter set", mutate: func(key Key) { key[KeyParameterAlg] = AlgorithmMLDSA65 }},
		{name: "missing algorithm", mutate: func(key Key) { delete(key, KeyParameterAlg) }},
		{
			name:   "algorithm of another key type",
			mutate: func(key Key) { key[KeyParameterAlg] = AlgorithmES256 },
			want:   ErrKeyAlgorithmMismatch,
		},
		{
			name:   "unknown algorithm",
			mutate: func(key Key) { key[KeyParameterAlg] = Algorithm(12345) },
			want:   ErrUnsupportedAlgorithm,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			key := cloneKey(valid)
			test.mutate(key)

			_, err := key.PublicKey()
			if err == nil {
				t.Fatal("PublicKey succeeded")
			}

			if test.want != nil && !errors.Is(err, test.want) {
				t.Fatalf("PublicKey error = %v, want %v", err, test.want)
			}
		})
	}

	p256 := generateECDSAKey(t, elliptic.P256())

	if _, err := credentialKey(p256, AlgorithmMLDSA44).PublicKey(); !errors.Is(err, ErrKeyAlgorithmMismatch) {
		t.Errorf("EC2 key with ML-DSA algorithm error = %v, want %v", err, ErrKeyAlgorithmMismatch)
	}

	if err := VerifySignature(privateKey.PublicKey(), AlgorithmMLDSA65, nil, nil); !errors.Is(err, ErrKeyAlgorithmMismatch) {
		t.Errorf("ML-DSA-44 key with ML-DSA-65 error = %v, want %v", err, ErrKeyAlgorithmMismatch)
	}
}

// TestMLDSAFIPS140Approval checks that the build constraints select the
// classification matching what crypto/mldsa provides in this build.
func TestMLDSAFIPS140Approval(t *testing.T) {
	_, err := mldsa.GenerateKey(mldsa.MLDSA44())

	available := err == nil
	if got := AlgorithmMLDSA44.FIPS140Approved(); got != available {
		t.Fatalf("ML-DSA approved = %v, but available = %v (%v)", got, available, err)
	}

	if available || !cryptofips140.Enabled() {
		return
	}

	_, err = Key{
		KeyParameterKty:    KeyTypeAKP,
		KeyParameterAlg:    AlgorithmMLDSA44,
		AKPKeyParameterPub: make([]byte, mldsa.MLDSA44PublicKeySize),
	}.PublicKey()
	assertFIPS140NotAllowed(t, err)
}
