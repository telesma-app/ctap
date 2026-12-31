package emulatortest_test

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
	ctappcscbackend "github.com/telesma-app/ctap/backend/pcsc"
	"github.com/telesma-app/ctap/cose"
	"github.com/telesma-app/ctap/credential"
	"github.com/telesma-app/ctap/protocol"
	ctaptransport "github.com/telesma-app/ctap/transport"
	"github.com/telesma-app/ctap/webauthn"
)

const (
	emulatorRPID = "example.test"
	// The PINs are synthetic. They are only ever set on a throwaway emulated key.
	emulatorPIN        = "135790"
	emulatorChangedPIN = "24680135"
)

// emulatorKey is the emulated authenticator under test. pin is empty until the
// test sets a PIN and follows every later change.
type emulatorKey struct {
	ctx    context.Context //nolint:containedctx // One context spans the whole sequential scenario.
	device *ctapauthenticator.Device
	pin    string
	// smartCard is set when the key is reached through PC/SC.
	smartCard bool
}

// TestEmulatorHID drives a blank emulated authenticator through the real
// hidraw path. It changes device state, so it runs only against the HID node
// named by CTAP_EMULATOR_HID and never enumerates other authenticators.
func TestEmulatorHID(t *testing.T) {
	path := os.Getenv("CTAP_EMULATOR_HID")
	if path == "" {
		t.Skip("set CTAP_EMULATOR_HID to the HID node of a blank emulated authenticator")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()

	transport, err := ctaphidbackend.Open(ctx, path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}

	key := newEmulatorKey(ctx, t, transport)

	t.Run("ping", func(t *testing.T) {
		if err := key.device.Ping(ctx, []byte("emulator")); err != nil {
			t.Fatalf("ping: %v", err)
		}
	})

	key.runScenarios(t)
}

// TestEmulatorPCSC runs the same scenarios through PC/SC, against the reader
// named by CTAP_EMULATOR_READER. Each run ends with a reset, so it can follow
// TestEmulatorHID on the same key.
func TestEmulatorPCSC(t *testing.T) {
	reader := os.Getenv("CTAP_EMULATOR_READER")
	if reader == "" {
		t.Skip("set CTAP_EMULATOR_READER to the PC/SC reader of a blank emulated authenticator")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()

	var readers []string

	for info, err := range ctappcscbackend.Devices(ctx) {
		if err != nil {
			t.Fatalf("list readers: %v", err)
		}

		readers = append(readers, info.Name)
	}

	if !slices.Contains(readers, reader) {
		t.Fatalf("readers with a card are %q, want %q among them", readers, reader)
	}

	transport, err := ctappcscbackend.Open(ctx, reader)
	if err != nil {
		t.Fatalf("open %s: %v", reader, err)
	}

	key := newEmulatorKey(ctx, t, transport)
	key.smartCard = true
	key.runScenarios(t)
}

// newEmulatorKey takes ownership of transport and refuses a key that already
// has a PIN.
func newEmulatorKey(ctx context.Context, t *testing.T, transport ctaptransport.Device) *emulatorKey {
	t.Helper()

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

	key := &emulatorKey{ctx: ctx, device: device}
	info := key.info(t)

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

	return key
}

// runScenarios runs every scenario on one key. The subtests depend on the
// state the earlier ones leave, so they run in order and reset comes last.
func (k *emulatorKey) runScenarios(t *testing.T) {
	t.Helper()

	t.Run("register and sign in without PIN", func(t *testing.T) {
		created := k.register(t, registration{rpID: emulatorRPID})
		assertion := k.signIn(t, signIn{rpID: emulatorRPID, credential: created})

		if !assertion.AuthData.Flags.UserPresent() {
			t.Error("assertion does not report user presence")
		}
	})

	if !t.Run("set PIN", k.testSetPIN) {
		t.Fatal("the remaining scenarios need a PIN")
	}

	t.Run("register and sign in with PIN and a passkey", func(t *testing.T) {
		created := k.register(t, registration{rpID: emulatorRPID, discoverable: true})
		assertion := k.signIn(t, signIn{rpID: emulatorRPID, credential: created, discoverable: true})

		if !assertion.AuthData.Flags.UserVerified() {
			t.Error("assertion does not report user verification")
		}

		if assertion.User == nil || !slices.Equal(assertion.User.ID, []byte("emulator-user")) {
			t.Errorf("passkey assertion returned user %+v", assertion.User)
		}
	})

	t.Run("selection", k.testSelection)
	t.Run("credential management", k.testCredentialManagement)
	t.Run("large blob array", k.testLargeBlobArray)
	t.Run("largeBlob extension", k.testLargeBlobExtension)
	t.Run("credProtect, credBlob and hmac-secret", k.testCredentialExtensions)
	t.Run("prf", k.testPRF)
	t.Run("post-quantum credentials", k.testPostQuantum)
	t.Run("authenticator config", k.testConfig)
	t.Run("change PIN", k.testChangePIN)
	t.Run("reset", k.testReset)
}

func (k *emulatorKey) info(t *testing.T) protocol.AuthenticatorGetInfoResponse {
	t.Helper()

	info, err := k.device.GetInfo(k.ctx)
	if err != nil {
		t.Fatalf("getInfo: %v", err)
	}

	return info
}

// token returns a fresh PIN token, or nil while the key has no PIN.
//
// The authenticator keeps one token at a time and clears its permissions,
// except large-blob write, after a command that collects user presence. Each
// command therefore asks for a token of its own.
func (k *emulatorKey) token(t *testing.T, permission protocol.Permission, rpID string) []byte {
	t.Helper()

	if k.pin == "" {
		return nil
	}

	token, err := k.device.GetPinUvAuthTokenUsingPIN(k.ctx, k.pin, permission, rpID)
	if err != nil {
		t.Fatalf("get PIN token: %v", err)
	}

	return token
}

func (k *emulatorKey) testSetPIN(t *testing.T) {
	if err := k.device.SetPIN(k.ctx, emulatorPIN); err != nil {
		t.Fatalf("setPIN: %v", err)
	}

	k.pin = emulatorPIN

	if !k.info(t).Options[protocol.OptionClientPIN] {
		t.Fatal("clientPin is still false after setPIN")
	}

	retries, _, err := k.device.GetPINRetries(k.ctx)
	if err != nil {
		t.Fatalf("getPINRetries: %v", err)
	}

	if retries == 0 {
		t.Fatal("no PIN retries left on a fresh PIN")
	}
}

// registration describes one makeCredential request. The zero algorithm is
// ES256 and the zero user is "emulator-user".
type registration struct {
	rpID         string
	user         credential.PublicKeyCredentialUserEntity
	algorithm    cose.Algorithm
	discoverable bool
	extensions   *webauthn.CreateAuthenticationExtensionsClientInputs
}

func (k *emulatorKey) register(t *testing.T, request registration) protocol.AuthenticatorMakeCredentialResponse {
	t.Helper()

	if request.user.ID == nil {
		request.user = credential.PublicKeyCredentialUserEntity{ID: []byte("emulator-user"), Name: "emulator"}
	}

	if request.algorithm == 0 {
		request.algorithm = cose.AlgorithmES256
	}

	var options map[protocol.Option]bool
	if request.discoverable {
		options = map[protocol.Option]bool{protocol.OptionResidentKeys: true}
	}

	created, err := k.device.MakeCredential(
		k.ctx,
		k.token(t, protocol.PermissionMakeCredential, request.rpID),
		[]byte(`{"type":"webauthn.create"}`),
		credential.PublicKeyCredentialRpEntity{ID: request.rpID, Name: "Emulator"},
		request.user,
		[]credential.PublicKeyCredentialParameters{{
			Type:      credential.PublicKeyCredentialTypePublicKey,
			Algorithm: request.algorithm,
		}},
		nil,
		request.extensions,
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

	if created.ExtensionOutputs == nil {
		t.Fatal("makeCredential returned no extension outputs")
	}

	return created
}

// signIn describes one getAssertion request for a credential made by register.
// A discoverable request sends no allow list. permission is added to the
// getAssertion permission of the token.
type signIn struct {
	rpID         string
	credential   protocol.AuthenticatorMakeCredentialResponse
	discoverable bool
	extensions   *webauthn.GetAuthenticationExtensionsClientInputs
	permission   protocol.Permission
}

// signIn asserts the credential and verifies the signature with the public
// key returned at registration.
func (k *emulatorKey) signIn(t *testing.T, request signIn) protocol.AuthenticatorGetAssertionResponse {
	t.Helper()

	attested := request.credential.AuthData.AttestedCredentialData

	publicKey, err := attested.CredentialPublicKey.PublicKey()
	if err != nil {
		t.Fatalf("credential public key: %v", err)
	}

	algorithm, err := attested.CredentialPublicKey.Algorithm()
	if err != nil {
		t.Fatalf("credential algorithm: %v", err)
	}

	var allowList []credential.PublicKeyCredentialDescriptor
	if !request.discoverable {
		allowList = []credential.PublicKeyCredentialDescriptor{descriptor(request.credential)}
	}

	clientData := []byte(`{"type":"webauthn.get"}`)
	token := k.token(t, protocol.PermissionGetAssertion|request.permission, request.rpID)

	var assertions []protocol.AuthenticatorGetAssertionResponse

	for assertion, err := range k.device.GetAssertion(k.ctx, token, request.rpID, clientData, allowList, request.extensions, nil) {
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

	if assertion.ExtensionOutputs == nil {
		t.Fatal("getAssertion returned no extension outputs")
	}

	clientDataHash := sha256.Sum256(clientData)
	message := append(slices.Clone(assertion.AuthDataRaw), clientDataHash[:]...)

	if err := cose.VerifySignature(publicKey, algorithm, message, assertion.Signature); err != nil {
		t.Fatalf("assertion signature: %v", err)
	}

	return assertion
}

func descriptor(created protocol.AuthenticatorMakeCredentialResponse) credential.PublicKeyCredentialDescriptor {
	return credential.PublicKeyCredentialDescriptor{
		Type: credential.PublicKeyCredentialTypePublicKey,
		ID:   created.AuthData.AttestedCredentialData.CredentialID,
	}
}
