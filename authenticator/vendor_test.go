package authenticator

import (
	"bytes"
	"errors"
	"testing"

	"github.com/telesma-app/ctap/client"
	"github.com/telesma-app/ctap/internal/testhid"
	"github.com/telesma-app/ctap/protocol"
	ctaptransport "github.com/telesma-app/ctap/transport"
)

func vendorConfigInfo() protocol.AuthenticatorGetInfoResponse {
	return protocol.AuthenticatorGetInfoResponse{
		Versions:                      protocol.Versions{protocol.FIDO_2_3},
		Options:                       map[protocol.Option]bool{protocol.OptionAuthenticatorConfig: true},
		PinUvAuthProtocols:            []protocol.PinUvAuthProtocol{protocol.PinUvAuthProtocolTwo},
		VendorPrototypeConfigCommands: []protocol.VendorCommandID{}, // present but empty is valid
		AuthenticatorConfigCommands:   []protocol.ConfigSubCommand{protocol.ConfigSubCommandVendorPrototype},
	}
}

func TestDeviceVendorCommandInvalidatesInfoOnSuccess(t *testing.T) {
	want := []byte{0xa1, 0x01, 0x02}
	fake := testhid.New(t,
		testhid.CBORStatus(testCID, ctaptransport.CTAP2_ERR_NOT_ALLOWED),
		testhid.CBOROK(testCID, want),
	)
	d := newTestDevice(t, fake, vendorConfigInfo())

	if _, err := d.VendorCommand(t.Context(), 0x42, nil); err == nil {
		t.Fatal("got nil, want a CTAP error")
	}

	if _, valid := d.GetInfoCached(); !valid {
		t.Error("a rejected command invalidated the cached info")
	}

	got, err := d.VendorCommand(t.Context(), 0x42, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !bytes.Equal(got, want) {
		t.Errorf("response = %x, want %x", got, want)
	}

	if _, valid := d.GetInfoCached(); valid {
		t.Error("a successful command kept the cached info")
	}
}

func TestDeviceVendorPrototypeConfig(t *testing.T) {
	for _, tc := range []struct {
		name   string
		update func(*protocol.AuthenticatorGetInfoResponse)
		token  []byte
		want   error
	}{
		{name: "unlisted id without protection"},
		{name: "authorized", token: make([]byte, 32), update: func(info *protocol.AuthenticatorGetInfoResponse) {
			info.Options[protocol.OptionClientPIN] = true
		}},
		{name: "token required", want: ErrPinUvAuthTokenRequired, update: func(info *protocol.AuthenticatorGetInfoResponse) {
			info.Options[protocol.OptionClientPIN] = true
		}},
		{name: "no authnrCfg", want: ErrNotSupported, update: func(info *protocol.AuthenticatorGetInfoResponse) {
			delete(info.Options, protocol.OptionAuthenticatorConfig)
		}},
		{name: "subcommand not listed", want: ErrNotSupported, update: func(info *protocol.AuthenticatorGetInfoResponse) {
			info.AuthenticatorConfigCommands = nil
		}},
		{name: "no vendorPrototypeConfigCommands", want: ErrNotSupported, update: func(info *protocol.AuthenticatorGetInfoResponse) {
			info.Versions = protocol.Versions{protocol.FIDO_2_1}
			info.VendorPrototypeConfigCommands = nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info := vendorConfigInfo()
			if tc.update != nil {
				tc.update(&info)
			}

			fake := testhid.NewCBORDevice(t, testCID, nil)
			d := newTestDevice(t, fake, info)

			err := d.VendorPrototypeConfig(t.Context(), tc.token, 7, map[uint64]any{2: true})
			if !errors.Is(err, tc.want) {
				t.Fatalf("got error %v, want %v", err, tc.want)
			}

			if tc.want != nil {
				assertNoAuthenticatorIO(t, fake)
				return
			}

			_, request := fake.FirstCTAPRequestMap(t)
			if _, ok := request[4]; ok != (tc.token != nil) {
				t.Errorf("pinUvAuthParam present = %v, want %v", ok, tc.token != nil)
			}

			if _, valid := d.GetInfoCached(); valid {
				t.Error("a successful command kept the cached info")
			}
		})
	}
}

func TestDeviceVendorCommandRejectsPrototypes(t *testing.T) {
	for version, rejected := range map[protocol.Version]bool{protocol.FIDO_2_1: false, protocol.FIDO_2_1_PRE: true} {
		for _, command := range []protocol.Command{0x40, 0x41} {
			info := vendorConfigInfo()
			info.Versions = protocol.Versions{protocol.FIDO_2_0, version}
			fake := testhid.NewCBORDevice(t, testCID, nil)

			_, err := newTestDevice(t, fake, info).VendorCommand(t.Context(), command, nil)
			if !rejected && err != nil {
				t.Errorf("%s, %#x: unexpected error: %v", version, byte(command), err)
			}

			if rejected {
				if !errors.Is(err, client.ErrNotVendorCommand) {
					t.Errorf("%s, %#x: error = %v, want ErrNotVendorCommand", version, byte(command), err)
				}

				assertNoAuthenticatorIO(t, fake)
			}
		}
	}
}
