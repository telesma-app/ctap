package client

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/fxamacker/cbor/v2"
	"github.com/telesma-app/ctap/crypto"
	pinvalidation "github.com/telesma-app/ctap/internal/pin"
	"github.com/telesma-app/ctap/protocol"
)

var (
	// ErrNotVendorCommand means the command is outside 0x40-0xBF.
	ErrNotVendorCommand = errors.New("client: not a vendor command")
	// ErrReservedVendorParam means params used key 1, which holds the command ID.
	ErrReservedVendorParam = errors.New("client: vendorPrototype parameter key 1 is reserved")
)

// VendorCommand sends a command from the vendor range 0x40-0xBF and returns the
// response data. request is sent unchanged. Diagnostics do not redact it.
func (cl *Client) VendorCommand(ctx context.Context, command protocol.Command, request []byte) ([]byte, error) {
	if !command.IsVendor() {
		return nil, fmt.Errorf("%w: 0x%02x", ErrNotVendorCommand, byte(command))
	}

	response, err := cl.send(ctx, slices.Concat([]byte{byte(command)}, request), true)
	if err != nil {
		return nil, err
	}

	return response.Data, nil
}

// VendorPrototypeConfig sends the vendorPrototype authenticatorConfig subcommand.
// Key 1 of params is reserved for id.
func (cl *Client) VendorPrototypeConfig(
	ctx context.Context,
	pinUvAuthProtocol protocol.PinUvAuthProtocol,
	pinUvAuthToken []byte,
	id protocol.VendorCommandID,
	params map[uint64]any,
) error {
	if _, ok := params[1]; ok {
		return ErrReservedVendorParam
	}

	subCommandParams := map[uint64]any{1: id}
	maps.Copy(subCommandParams, params)

	bSubCommandParams, err := cl.encMode.Marshal(subCommandParams)
	if err != nil {
		return err
	}

	req := &protocol.AuthenticatorConfigRequest{
		SubCommand:       protocol.ConfigSubCommandVendorPrototype,
		SubCommandParams: cbor.RawMessage(bSubCommandParams),
	}

	if pinUvAuthToken != nil {
		if err := pinvalidation.ValidateUvAuthToken(pinUvAuthProtocol, pinUvAuthToken); err != nil {
			return err
		}

		padding := make([]byte, 32)
		for i := range padding {
			padding[i] = 0xff
		}

		req.PinUvAuthProtocol = pinUvAuthProtocol
		req.PinUvAuthParam = crypto.Authenticate(
			pinUvAuthProtocol,
			pinUvAuthToken,
			slices.Concat(
				padding,
				[]byte{byte(protocol.AuthenticatorConfig), byte(protocol.ConfigSubCommandVendorPrototype)},
				bSubCommandParams,
			),
		)
	}

	b, err := cl.encMode.Marshal(req)
	if err != nil {
		return err
	}

	_, err = cl.exchange(ctx, slices.Concat([]byte{byte(protocol.AuthenticatorConfig)}, b))

	return err
}
