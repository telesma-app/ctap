package emulatortest_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	ctapauthenticator "github.com/telesma-app/ctap/authenticator"
	"github.com/telesma-app/ctap/cose"
	"github.com/telesma-app/ctap/credential"
	ctapcrypto "github.com/telesma-app/ctap/crypto"
	"github.com/telesma-app/ctap/extension"
	"github.com/telesma-app/ctap/protocol"
	"github.com/telesma-app/ctap/webauthn"
)

func randomBytes(t *testing.T, size int) []byte {
	t.Helper()

	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		t.Fatalf("random bytes: %v", err)
	}

	return value
}

func (k *emulatorKey) testSelection(t *testing.T) {
	// The emulator confirms presence by itself, so selection returns at once.
	if err := k.device.Selection(k.ctx); err != nil {
		t.Fatalf("selection: %v", err)
	}
}

func (k *emulatorKey) testCredentialManagement(t *testing.T) {
	const rpID = "manage.example.test"

	before := k.passkeyCount(t)
	user := credential.PublicKeyCredentialUserEntity{ID: []byte("manage-user"), Name: "before"}
	created := k.register(t, registration{rpID: rpID, user: user, discoverable: true})

	// Credential management collects no user presence, so one token serves
	// every command below.
	token := k.token(t, protocol.PermissionCredentialManagement, "")

	if got := k.passkeyCountWithToken(t, token); got != before+1 {
		t.Fatalf("passkey count is %d after registration, want %d", got, before+1)
	}

	var rpIDs []string

	for rp, err := range k.device.EnumerateRPs(k.ctx, token) {
		if err != nil {
			t.Fatalf("enumerateRPs: %v", err)
		}

		rpIDs = append(rpIDs, rp.RP.ID)
	}

	if !slices.Contains(rpIDs, rpID) || !slices.Contains(rpIDs, emulatorRPID) {
		t.Fatalf("enumerateRPs returned %v, want %s and %s among them", rpIDs, rpID, emulatorRPID)
	}

	stored := k.storedCredential(t, token, rpID)
	if !bytes.Equal(stored.CredentialID.ID, descriptor(created).ID) {
		t.Fatal("enumerateCredentials returned another credential ID")
	}

	if stored.User.Name != user.Name {
		t.Fatalf("stored user name is %q, want %q", stored.User.Name, user.Name)
	}

	user.Name = "after"
	user.DisplayName = "After"

	if err := k.device.UpdateUserInformation(k.ctx, token, descriptor(created), user); err != nil {
		t.Fatalf("updateUserInformation: %v", err)
	}

	if stored := k.storedCredential(t, token, rpID); stored.User.Name != user.Name || stored.User.DisplayName != user.DisplayName {
		t.Fatalf("stored user is %+v after the update, want %+v", stored.User, user)
	}

	if err := k.device.DeleteCredential(k.ctx, token, descriptor(created)); err != nil {
		t.Fatalf("deleteCredential: %v", err)
	}

	if got := k.passkeyCountWithToken(t, token); got != before {
		t.Fatalf("passkey count is %d after deletion, want %d", got, before)
	}
}

func (k *emulatorKey) passkeyCount(t *testing.T) uint {
	t.Helper()

	return k.passkeyCountWithToken(t, k.token(t, protocol.PermissionCredentialManagement, ""))
}

func (k *emulatorKey) passkeyCountWithToken(t *testing.T, token []byte) uint {
	t.Helper()

	metadata, err := k.device.GetCredsMetadata(k.ctx, token)
	if err != nil {
		t.Fatalf("getCredsMetadata: %v", err)
	}

	if metadata.ExistingResidentCredentialsCount == nil {
		t.Fatal("getCredsMetadata returned no credential count")
	}

	return *metadata.ExistingResidentCredentialsCount
}

// storedCredential returns the only passkey the key holds for rpID.
func (k *emulatorKey) storedCredential(
	t *testing.T,
	token []byte,
	rpID string,
) protocol.AuthenticatorCredentialManagementResponse {
	t.Helper()

	rpIDHash := sha256.Sum256([]byte(rpID))

	var stored []protocol.AuthenticatorCredentialManagementResponse

	for item, err := range k.device.EnumerateCredentials(k.ctx, token, rpIDHash[:]) {
		if err != nil {
			t.Fatalf("enumerateCredentials: %v", err)
		}

		stored = append(stored, item)
	}

	if len(stored) != 1 {
		t.Fatalf("enumerateCredentials returned %d credentials for %s, want 1", len(stored), rpID)
	}

	return stored[0]
}

func (k *emulatorKey) testLargeBlobArray(t *testing.T) {
	initial, err := k.device.GetLargeBlobs(k.ctx)
	if err != nil {
		t.Fatalf("getLargeBlobs: %v", err)
	}

	blobKey := randomBytes(t, 32)
	data := []byte("emulator large blob array entry")

	blob, err := ctapcrypto.EncryptLargeBlob(blobKey, data)
	if err != nil {
		t.Fatalf("encrypt large blob: %v", err)
	}

	token := k.token(t, protocol.PermissionLargeBlobWrite, "")
	if err := k.device.SetLargeBlobs(k.ctx, token, append(slices.Clone(initial), blob)); err != nil {
		t.Fatalf("setLargeBlobs: %v", err)
	}

	stored, err := k.device.GetLargeBlobs(k.ctx)
	if err != nil {
		t.Fatalf("getLargeBlobs after write: %v", err)
	}

	if len(stored) != len(initial)+1 {
		t.Fatalf("the array holds %d blobs after write, want %d", len(stored), len(initial)+1)
	}

	got, err := ctapcrypto.DecryptLargeBlob(blobKey, stored[len(stored)-1])
	if err != nil {
		t.Fatalf("decrypt stored blob: %v", err)
	}

	if !bytes.Equal(got, data) {
		t.Fatalf("stored blob is %q, want %q", got, data)
	}

	token = k.token(t, protocol.PermissionLargeBlobWrite, "")
	if err := k.device.SetLargeBlobs(k.ctx, token, initial); err != nil {
		t.Fatalf("restore large blobs: %v", err)
	}
}

func (k *emulatorKey) testLargeBlobExtension(t *testing.T) {
	const rpID = "blob.example.test"

	data := []byte("emulator largeBlob extension data")

	created := k.register(t, registration{
		rpID:         rpID,
		discoverable: true,
		extensions: &webauthn.CreateAuthenticationExtensionsClientInputs{
			LargeBlobInputs: &webauthn.LargeBlobInputs{
				LargeBlob: webauthn.AuthenticationExtensionsLargeBlobInputs{
					Support: extension.LargeBlobSupportRequired,
				},
			},
		},
	})

	outputs := created.ExtensionOutputs.LargeBlobOutputs
	if outputs == nil || outputs.LargeBlob.Supported == nil || !*outputs.LargeBlob.Supported {
		t.Fatalf("registration did not confirm large-blob support: %+v", outputs)
	}

	written := k.signIn(t, signIn{
		rpID:       rpID,
		credential: created,
		permission: protocol.PermissionLargeBlobWrite,
		extensions: &webauthn.GetAuthenticationExtensionsClientInputs{
			LargeBlobInputs: &webauthn.LargeBlobInputs{
				LargeBlob: webauthn.AuthenticationExtensionsLargeBlobInputs{Write: data},
			},
		},
	}).ExtensionOutputs.LargeBlobOutputs
	if written == nil || written.LargeBlob.Written == nil || !*written.LargeBlob.Written {
		t.Fatalf("the blob was not written: %+v", written)
	}

	read := k.signIn(t, signIn{
		rpID:       rpID,
		credential: created,
		extensions: &webauthn.GetAuthenticationExtensionsClientInputs{
			LargeBlobInputs: &webauthn.LargeBlobInputs{
				LargeBlob: webauthn.AuthenticationExtensionsLargeBlobInputs{Read: new(true)},
			},
		},
	}).ExtensionOutputs.LargeBlobOutputs
	if read == nil || !bytes.Equal(read.LargeBlob.Blob, data) {
		t.Fatalf("read back %+v, want blob %q", read, data)
	}
}

func (k *emulatorKey) testCredentialExtensions(t *testing.T) {
	const rpID = "extensions.example.test"

	credBlob := randomBytes(t, 32)

	created := k.register(t, registration{
		rpID:         rpID,
		discoverable: true,
		extensions: &webauthn.CreateAuthenticationExtensionsClientInputs{
			CreateCredentialBlobInputs:       &webauthn.CreateCredentialBlobInputs{CredBlob: credBlob},
			CreateCredentialPropertiesInputs: &webauthn.CreateCredentialPropertiesInputs{CredentialProperties: true},
			CreateCredentialProtectionInputs: &webauthn.CreateCredentialProtectionInputs{
				CredentialProtectionPolicy:        extension.CredentialProtectionPolicyUserVerificationRequired,
				EnforceCredentialProtectionPolicy: true,
			},
			CreateHMACSecretInputs: &webauthn.CreateHMACSecretInputs{HMACCreateSecret: true},
		},
	})

	if created.AuthData.Extensions == nil || created.AuthData.Extensions.CredProtect != 3 {
		t.Errorf("credProtect output is %+v, want level 3", created.AuthData.Extensions)
	}

	outputs := created.ExtensionOutputs
	if outputs.CreateCredentialBlobOutputs == nil || !outputs.CredBlob {
		t.Error("the credBlob was not stored")
	}

	if outputs.CreateHMACSecretOutputs == nil || !outputs.HMACCreateSecret {
		t.Error("hmac-secret was not enabled")
	}

	if outputs.CreateCredentialPropertiesOutputs == nil ||
		outputs.CredentialProperties.ResidentKey == nil || !*outputs.CredentialProperties.ResidentKey {
		t.Error("credProps did not report a discoverable credential")
	}

	salt1, salt2 := randomBytes(t, 32), randomBytes(t, 32)

	both := k.signIn(t, signIn{
		rpID:       rpID,
		credential: created,
		extensions: &webauthn.GetAuthenticationExtensionsClientInputs{
			GetCredentialBlobInputs: &webauthn.GetCredentialBlobInputs{GetCredBlob: true},
			GetHMACSecretInputs: &webauthn.GetHMACSecretInputs{
				HMACGetSecret: webauthn.HMACGetSecretInput{Salt1: salt1, Salt2: salt2},
			},
		},
	}).ExtensionOutputs

	if both.GetCredentialBlobOutputs == nil || !bytes.Equal(both.GetCredBlob, credBlob) {
		t.Error("getCredBlob did not return the stored credBlob")
	}

	if both.GetHMACSecretOutputs == nil {
		t.Fatal("hmac-secret returned no output")
	}

	secret := both.HMACGetSecret
	if len(secret.Output1) != 32 || len(secret.Output2) != 32 || bytes.Equal(secret.Output1, secret.Output2) {
		t.Fatalf("hmac-secret outputs have lengths %d and %d or are equal", len(secret.Output1), len(secret.Output2))
	}

	first := k.signIn(t, signIn{
		rpID:       rpID,
		credential: created,
		extensions: &webauthn.GetAuthenticationExtensionsClientInputs{
			GetHMACSecretInputs: &webauthn.GetHMACSecretInputs{
				HMACGetSecret: webauthn.HMACGetSecretInput{Salt1: salt1},
			},
		},
	}).ExtensionOutputs

	if first.GetHMACSecretOutputs == nil || !bytes.Equal(first.HMACGetSecret.Output1, secret.Output1) {
		t.Error("hmac-secret is not stable for the same salt")
	}

	// credProtect level 3 hides the credential from a request without user
	// verification.
	allowList := []credential.PublicKeyCredentialDescriptor{descriptor(created)}
	rejected := false

	for _, err := range k.device.GetAssertion(k.ctx, nil, rpID, []byte(`{"type":"webauthn.get"}`), allowList, nil, nil) {
		rejected = err != nil
	}

	if !rejected {
		t.Error("a credential that requires user verification was asserted without it")
	}
}

func (k *emulatorKey) testPRF(t *testing.T) {
	const rpID = "prf.example.test"

	eval := webauthn.AuthenticationExtensionsPRFValues{First: []byte("emulator prf input")}

	created := k.register(t, registration{
		rpID: rpID,
		extensions: &webauthn.CreateAuthenticationExtensionsClientInputs{
			PRFInputs: &webauthn.PRFInputs{PRF: webauthn.AuthenticationExtensionsPRFInputs{Eval: eval}},
		},
	})

	outputs := created.ExtensionOutputs.CreatePRFOutputs
	if outputs == nil || !outputs.PRF.Enabled {
		t.Fatalf("prf was not enabled at registration: %+v", outputs)
	}

	// The key advertises hmac-secret-mc, so it evaluates the PRF at
	// registration too.
	atRegistration := outputs.PRF.Results.First
	if len(atRegistration) != 32 {
		t.Fatalf("prf result at registration has %d bytes, want 32", len(atRegistration))
	}

	asserted := k.signIn(t, signIn{
		rpID:       rpID,
		credential: created,
		extensions: &webauthn.GetAuthenticationExtensionsClientInputs{
			PRFInputs: &webauthn.PRFInputs{PRF: webauthn.AuthenticationExtensionsPRFInputs{Eval: eval}},
		},
	}).ExtensionOutputs.GetPRFOutputs
	if asserted == nil || !bytes.Equal(asserted.PRF.Results.First, atRegistration) {
		t.Fatal("prf result at sign-in differs from the one at registration")
	}
}

// testPostQuantum registers and asserts ML-DSA credentials. The key accepts
// these algorithms even where getInfo does not list them.
func (k *emulatorKey) testPostQuantum(t *testing.T) {
	// The key builds a CCID response in 3072 bytes, and an ML-DSA attestation
	// does not fit.
	if k.smartCard {
		t.Skip("the key serves ML-DSA credentials over CTAPHID only")
	}

	for _, test := range []struct {
		name      string
		algorithm cose.Algorithm
	}{
		{name: "ML-DSA-44", algorithm: cose.AlgorithmMLDSA44},
		{name: "ML-DSA-65", algorithm: cose.AlgorithmMLDSA65},
		{name: "ML-DSA-87", algorithm: cose.AlgorithmMLDSA87},
	} {
		t.Run(test.name, func(t *testing.T) {
			const rpID = "pqc.example.test"

			created := k.register(t, registration{rpID: rpID, algorithm: test.algorithm})

			algorithm, err := created.AuthData.AttestedCredentialData.CredentialPublicKey.Algorithm()
			if err != nil {
				t.Fatalf("credential algorithm: %v", err)
			}

			if algorithm != test.algorithm {
				t.Fatalf("the credential uses algorithm %d, want %d", algorithm, test.algorithm)
			}

			k.signIn(t, signIn{rpID: rpID, credential: created})
		})
	}
}

func (k *emulatorKey) testConfig(t *testing.T) {
	configToken := func() []byte {
		return k.token(t, protocol.PermissionAuthenticatorConfiguration, "")
	}

	t.Run("toggle alwaysUv", func(t *testing.T) {
		for _, want := range []bool{true, false} {
			if err := k.device.ToggleAlwaysUV(k.ctx, configToken()); err != nil {
				t.Fatalf("toggleAlwaysUv: %v", err)
			}

			if got := k.info(t).Options[protocol.OptionAlwaysUv]; got != want {
				t.Fatalf("alwaysUv is %t after the toggle, want %t", got, want)
			}
		}
	})

	t.Run("set minimum PIN length", func(t *testing.T) {
		const rpID = "pinlength.example.test"

		// The current PIN already has six characters, so no change is forced.
		params := protocol.SetMinPINLengthConfigSubCommandParams{
			NewMinPINLength:   new(uint(6)),
			MinPINLengthRPIDs: []string{rpID},
		}
		if err := k.device.SetMinPINLength(k.ctx, configToken(), params); err != nil {
			t.Fatalf("setMinPINLength: %v", err)
		}

		info := k.info(t)
		if info.MinPINLength != 6 || info.ForcePINChange {
			t.Fatalf("minPINLength is %d and forcePINChange is %t, want 6 and false", info.MinPINLength, info.ForcePINChange)
		}

		created := k.register(t, registration{
			rpID: rpID,
			extensions: &webauthn.CreateAuthenticationExtensionsClientInputs{
				CreateMinPinLengthInputs: &webauthn.CreateMinPinLengthInputs{MinPinLength: true},
			},
		})

		if created.AuthData.Extensions == nil || created.AuthData.Extensions.MinPinLength != 6 {
			t.Fatalf("minPinLength output is %+v, want 6", created.AuthData.Extensions)
		}
	})

	t.Run("enable enterprise attestation", func(t *testing.T) {
		if err := k.device.EnableEnterpriseAttestation(k.ctx, configToken()); err != nil {
			t.Fatalf("enableEnterpriseAttestation: %v", err)
		}

		if !k.info(t).Options[protocol.OptionEnterpriseAttestation] {
			t.Fatal("ep is still false after enableEnterpriseAttestation")
		}
	})

	t.Run("unsupported commands are rejected before I/O", func(t *testing.T) {
		// The key lists neither this config subcommand nor built-in user
		// verification.
		if err := k.device.EnableLongTouchForReset(k.ctx, nil); !errors.Is(err, ctapauthenticator.ErrNotSupported) {
			t.Errorf("enableLongTouchForReset returned %v, want ErrNotSupported", err)
		}

		if _, err := k.device.GetUVRetries(k.ctx); !errors.Is(err, ctapauthenticator.ErrNotSupported) {
			t.Errorf("getUVRetries returned %v, want ErrNotSupported", err)
		}
	})
}

func (k *emulatorKey) testChangePIN(t *testing.T) {
	if err := k.device.ChangePIN(k.ctx, k.pin, emulatorChangedPIN); err != nil {
		t.Fatalf("changePIN: %v", err)
	}

	k.pin = emulatorChangedPIN

	// A token from the new PIN proves the change took effect.
	if got := k.passkeyCount(t); got == 0 {
		t.Fatal("the key lost its passkeys after the PIN change")
	}
}

func (k *emulatorKey) testReset(t *testing.T) {
	if err := k.device.Reset(k.ctx); err != nil {
		t.Fatalf("reset: %v", err)
	}

	k.pin = ""

	if k.info(t).Options[protocol.OptionClientPIN] {
		t.Fatal("clientPin is still true after reset")
	}

	// A blank key registers and signs in without a PIN again.
	created := k.register(t, registration{rpID: emulatorRPID})
	k.signIn(t, signIn{rpID: emulatorRPID, credential: created})
}
