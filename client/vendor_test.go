package client

import (
	"bytes"
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/telesma-app/ctap/crypto"
	"github.com/telesma-app/ctap/diagnostic"
	"github.com/telesma-app/ctap/internal/testhid"
	"github.com/telesma-app/ctap/options"
	"github.com/telesma-app/ctap/protocol"
	ctaptransport "github.com/telesma-app/ctap/transport"
)

func TestVendorCommandPreservesBytes(t *testing.T) {
	for _, request := range [][]byte{nil, {0xa1, 0x18, 0x01, 0x05}} { // the map key is not minimally encoded
		want := []byte{0xa1, 0x01, 0x02}
		fake := testhid.NewCBORDevice(t, testCID, want)

		got, err := newTestClient(t, fake).VendorCommand(t.Context(), 0x42, request)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if !bytes.Equal(got, want) {
			t.Errorf("response = %x, want %x", got, want)
		}

		command, sent := fake.FirstCTAPPayload(t)
		if command != 0x42 || !bytes.Equal(sent, request) {
			t.Errorf("sent %#x %x, want 0x42 %x", byte(command), sent, request)
		}
	}
}

func TestVendorCommandRange(t *testing.T) {
	for command, vendor := range map[protocol.Command]bool{
		protocol.AuthenticatorReset: false, 0x3f: false, 0x40: true, 0xbf: true, 0xc0: false,
	} {
		fake := testhid.NewCBORDevice(t, testCID, nil)

		_, err := newTestClient(t, fake).VendorCommand(t.Context(), command, nil)
		if vendor && err != nil {
			t.Errorf("%#x: unexpected error: %v", byte(command), err)
		}

		if !vendor && (!errors.Is(err, ErrNotVendorCommand) || len(fake.Writes()) != 0) {
			t.Errorf("%#x: error = %v, wrote %d bytes; want rejection before I/O", byte(command), err, len(fake.Writes()))
		}
	}
}

func TestVendorCommandReturnsStatus(t *testing.T) {
	fake := testhid.New(t, testhid.CBORStatus(testCID, ctaptransport.CTAP2_ERR_NOT_ALLOWED))

	_, err := newTestClient(t, fake).VendorCommand(t.Context(), 0x42, nil)

	ctapErr, ok := errors.AsType[*ctaptransport.CTAPError](err)
	if !ok || ctapErr.StatusCode != ctaptransport.CTAP2_ERR_NOT_ALLOWED {
		t.Fatalf("got error %v, want CTAP2_ERR_NOT_ALLOWED", err)
	}
}

func TestVendorCommandIsNotShownAsPrototype(t *testing.T) {
	const denied = ctaptransport.CTAP2_ERR_NOT_ALLOWED

	for name, tc := range map[string]struct {
		vendor bool
		want   string
	}{
		"vendor":    {true, "vendor command 0x41 failed"},
		"prototype": {false, "PrototypeAuthenticatorCredentialManagement failed"},
	} {
		t.Run(name, func(t *testing.T) {
			var event diagnostic.Exchange

			fake := testhid.New(t, testhid.CBORStatus(testCID, denied))

			cl, err := NewClient(
				options.WithTransport(testhid.Transport{Device: fake, CID: testCID}),
				options.WithDiagnosticSink(func(_ context.Context, e diagnostic.Exchange) { event = e }),
			)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if tc.vendor {
				request := encodeCBOR(t, map[uint64]any{1: 5, 4: []byte("auth-param")})
				_, err = cl.VendorCommand(t.Context(), 0x41, request)
			} else {
				_, err = cl.GetCredsMetadata(t.Context(), true, protocol.PinUvAuthProtocolTwo, pinUvAuthToken())
			}

			if want := tc.want + " (" + denied.String() + ")"; err == nil || err.Error() != want {
				t.Errorf("error = %v, want %s", err, want)
			}

			if named := strings.Contains(event.Request.Notation, "/subCommand/"); named == tc.vendor {
				t.Errorf("prototype field names = %v, want %v:\n%s", named, !tc.vendor, event.Request.Notation)
			}

			if redacted := len(event.Request.RedactedFields) != 0; redacted == tc.vendor {
				t.Errorf("redacted = %v, want %v", redacted, !tc.vendor)
			}
		})
	}
}

func TestVendorPrototypeConfigAuthenticatesSentParams(t *testing.T) {
	const id = protocol.VendorCommandID(math.MaxUint64)

	token := pinUvAuthToken()
	fake := testhid.NewCBORDevice(t, testCID, nil)

	err := newTestClient(t, fake).VendorPrototypeConfig(
		t.Context(), protocol.PinUvAuthProtocolTwo, token, id, map[uint64]any{2: []byte{0xaa}, 4: []string{}},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	command, sent := fake.FirstCTAPPayload(t)
	if command != protocol.AuthenticatorConfig {
		t.Errorf("command = %#x, want authenticatorConfig", byte(command))
	}

	var request struct {
		SubCommand uint64          `cbor:"1,keyasint"`
		Params     cbor.RawMessage `cbor:"2,keyasint"`
		Protocol   uint64          `cbor:"3,keyasint"`
		Param      []byte          `cbor:"4,keyasint"`
	}
	if err := cbor.Unmarshal(sent, &request); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if request.SubCommand != 0xff || request.Protocol != 2 {
		t.Errorf("subcommand = %#x, protocol = %d; want 0xff, 2", request.SubCommand, request.Protocol)
	}

	wantParams := slices.Concat(
		[]byte{0xa3, 0x01, 0x1b}, bytes.Repeat([]byte{0xff}, 8), []byte{0x02, 0x41, 0xaa, 0x04, 0x80},
	)
	if !bytes.Equal(request.Params, wantParams) {
		t.Errorf("params = %x, want %x", []byte(request.Params), wantParams)
	}

	want := crypto.Authenticate(protocol.PinUvAuthProtocolTwo, token,
		slices.Concat(bytes.Repeat([]byte{0xff}, 32), []byte{0x0d, 0xff}, wantParams))
	if !bytes.Equal(request.Param, want) {
		t.Errorf("pinUvAuthParam = %x, want %x", request.Param, want)
	}
}

func TestVendorPrototypeConfigRejectsReservedParam(t *testing.T) {
	fake := testhid.NewCBORDevice(t, testCID)

	err := newTestClient(t, fake).VendorPrototypeConfig(t.Context(), 0, nil, 7, map[uint64]any{1: 8})
	if !errors.Is(err, ErrReservedVendorParam) || len(fake.Writes()) != 0 {
		t.Fatalf("error = %v, wrote %d bytes; want ErrReservedVendorParam before I/O", err, len(fake.Writes()))
	}
}
