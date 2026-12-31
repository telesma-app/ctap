package hid_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	ctapauthenticator "github.com/telesma-app/ctap/authenticator"
	ctaphidbackend "github.com/telesma-app/ctap/backend/hid"
	"github.com/telesma-app/ctap/cose"
	"github.com/telesma-app/ctap/credential"
	"github.com/telesma-app/ctap/protocol"
)

const (
	emulatorRPID = "example.test"
	// emulatorPIN is synthetic. It is only ever set on a throwaway emulated key.
	emulatorPIN = "135790"
)

// TestEmulator drives a blank emulated authenticator through the real hidraw
// path. It changes device state, so it runs only against the HID node named by
// CTAP_EMULATOR_HID and never enumerates other authenticators.
func TestEmulator(t *testing.T) {
	path := os.Getenv("CTAP_EMULATOR_HID")
	if path == "" {
		t.Skip("set CTAP_EMULATOR_HID to the HID node of a blank emulated authenticator")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	transport, err := ctaphidbackend.Open(ctx, path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}

	device, err := ctapauthenticator.New(ctx, transport)
	if err != nil {
		_ = transport.Close()

		t.Fatalf("create device: %v", err)
	}

	t.Cleanup(func() {
		if err := device.Close(); err != nil {
			t.Errorf("close device: %v", err)
		}
	})

	info, err := device.GetInfo(ctx)
	if err != nil {
		t.Fatalf("getInfo: %v", err)
	}

	if len(info.Versions) == 0 {
		t.Fatal("getInfo reported no versions")
	}

	// The log shows which commands and extensions this key can exercise.
	if encoded, err := json.MarshalIndent(info, "", "  "); err != nil {
		t.Errorf("encode getInfo: %v", err)
	} else {
		t.Logf("getInfo:\n%s", encoded)
	}

	if info.Options[protocol.OptionClientPIN] {
		t.Fatal("the authenticator already has a PIN; this test needs a blank key")
	}

	t.Run("ping", func(t *testing.T) {
		if err := device.Ping(ctx, []byte("emulator")); err != nil {
			t.Fatalf("ping: %v", err)
		}
	})

	t.Run("register and sign in without PIN", func(t *testing.T) {
		assertion := registerAndSignIn(ctx, t, device, noToken, false)

		if !assertion.AuthData.Flags.UserPresent() {
			t.Error("assertion does not report user presence")
		}
	})

	t.Run("set PIN", func(t *testing.T) {
		if err := device.SetPIN(ctx, emulatorPIN); err != nil {
			t.Fatalf("setPIN: %v", err)
		}

		info, err := device.GetInfo(ctx)
		if err != nil {
			t.Fatalf("getInfo: %v", err)
		}

		if !info.Options[protocol.OptionClientPIN] {
			t.Fatal("clientPin is still false after setPIN")
		}

		retries, _, err := device.GetPINRetries(ctx)
		if err != nil {
			t.Fatalf("getPINRetries: %v", err)
		}

		if retries == 0 {
			t.Fatal("no PIN retries left on a fresh PIN")
		}
	})

	t.Run("register and sign in with PIN and a passkey", func(t *testing.T) {
		if t.Failed() || !pinIsSet(ctx, t, device) {
			t.Skip("the PIN was not set")
		}

		// The authenticator keeps one token at a time and clears its
		// permissions after a command that collects user presence, so each
		// command gets a token of its own.
		pinToken := func(permission protocol.Permission) []byte {
			token, err := device.GetPinUvAuthTokenUsingPIN(ctx, emulatorPIN, permission, emulatorRPID)
			if err != nil {
				t.Fatalf("get PIN token: %v", err)
			}

			return token
		}

		assertion := registerAndSignIn(ctx, t, device, pinToken, true)

		if !assertion.AuthData.Flags.UserVerified() {
			t.Error("assertion does not report user verification")
		}

		if assertion.User == nil || !slices.Equal(assertion.User.ID, []byte("emulator-user")) {
			t.Errorf("passkey assertion returned user %+v", assertion.User)
		}
	})
}

func noToken(protocol.Permission) []byte { return nil }

func pinIsSet(ctx context.Context, t *testing.T, device *ctapauthenticator.Device) bool {
	t.Helper()

	info, err := device.GetInfo(ctx)
	if err != nil {
		t.Fatalf("getInfo: %v", err)
	}

	return info.Options[protocol.OptionClientPIN]
}

// registerAndSignIn creates an ES256 credential, asserts it and verifies the
// assertion signature with the public key returned at registration. With
// discoverable set, the credential is a passkey and is found without an allow
// list. token supplies the PIN/UV token for each command.
func registerAndSignIn(
	ctx context.Context,
	t *testing.T,
	device *ctapauthenticator.Device,
	token func(protocol.Permission) []byte,
	discoverable bool,
) protocol.AuthenticatorGetAssertionResponse {
	t.Helper()

	var options map[protocol.Option]bool
	if discoverable {
		options = map[protocol.Option]bool{protocol.OptionResidentKeys: true}
	}

	created, err := device.MakeCredential(
		ctx,
		token(protocol.PermissionMakeCredential),
		[]byte(`{"type":"webauthn.create"}`),
		credential.PublicKeyCredentialRpEntity{ID: emulatorRPID, Name: "Emulator"},
		credential.PublicKeyCredentialUserEntity{ID: []byte("emulator-user"), Name: "emulator"},
		[]credential.PublicKeyCredentialParameters{{
			Type:      credential.PublicKeyCredentialTypePublicKey,
			Algorithm: cose.AlgorithmES256,
		}},
		nil,
		nil,
		options,
		0,
		nil,
	)
	if err != nil {
		t.Fatalf("makeCredential: %v", err)
	}

	if created.AuthData == nil || created.AuthData.AttestedCredentialData == nil {
		t.Fatal("makeCredential returned no attested credential data")
	}

	attested := created.AuthData.AttestedCredentialData

	publicKey, err := attested.CredentialPublicKey.PublicKey()
	if err != nil {
		t.Fatalf("credential public key: %v", err)
	}

	algorithm, err := attested.CredentialPublicKey.Algorithm()
	if err != nil {
		t.Fatalf("credential algorithm: %v", err)
	}

	var allowList []credential.PublicKeyCredentialDescriptor
	if !discoverable {
		allowList = []credential.PublicKeyCredentialDescriptor{{
			Type: credential.PublicKeyCredentialTypePublicKey,
			ID:   attested.CredentialID,
		}}
	}

	clientData := []byte(`{"type":"webauthn.get"}`)

	var assertions []protocol.AuthenticatorGetAssertionResponse

	for assertion, err := range device.GetAssertion(ctx, token(protocol.PermissionGetAssertion), emulatorRPID, clientData, allowList, nil, nil) {
		if err != nil {
			t.Fatalf("getAssertion: %v", err)
		}

		assertions = append(assertions, assertion)
	}

	if len(assertions) != 1 {
		t.Fatalf("getAssertion returned %d assertions, want 1", len(assertions))
	}

	assertion := assertions[0]
	if assertion.AuthData == nil {
		t.Fatal("getAssertion returned no parsed authenticator data")
	}

	clientDataHash := sha256.Sum256(clientData)
	message := append(slices.Clone(assertion.AuthDataRaw), clientDataHash[:]...)

	if err := cose.VerifySignature(publicKey, algorithm, message, assertion.Signature); err != nil {
		t.Fatalf("assertion signature: %v", err)
	}

	return assertion
}
