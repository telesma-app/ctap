package authenticator

import (
	"errors"
	"testing"

	"github.com/telesma-app/ctap/cose"
	"github.com/telesma-app/ctap/credential"
	"github.com/telesma-app/ctap/internal/testhid"
	"github.com/telesma-app/ctap/protocol"
)

func TestCredentialCountInList(t *testing.T) {
	list := []credential.PublicKeyCredentialDescriptor{
		{Type: credential.PublicKeyCredentialTypePublicKey, ID: []byte("a")},
		{Type: credential.PublicKeyCredentialTypePublicKey, ID: []byte("b")},
	}

	operations := []struct {
		name     string
		response func(t *testing.T) any
		run      func(d *Device) error
	}{
		{
			name: "MakeCredential",
			response: func(t *testing.T) any {
				t.Helper()

				return map[int]any{1: "none", 2: minimalMakeCredentialAuthData(t), 3: map[string]any{}}
			},
			run: func(d *Device) error {
				_, err := d.MakeCredential(
					testContext,
					nil,
					[]byte("client-data"),
					credential.PublicKeyCredentialRpEntity{ID: "example.com"},
					credential.PublicKeyCredentialUserEntity{ID: []byte("user")},
					[]credential.PublicKeyCredentialParameters{{
						Type:      credential.PublicKeyCredentialTypePublicKey,
						Algorithm: cose.AlgorithmES256,
					}},
					list,
					nil,
					nil,
					0,
					nil,
				)

				return err
			},
		},
		{
			name: "GetAssertion",
			response: func(*testing.T) any {
				return &protocol.AuthenticatorGetAssertionResponse{AuthDataRaw: minimalAuthData(), Signature: []byte{1}}
			},
			run: func(d *Device) error {
				for _, err := range d.GetAssertion(testContext, nil, "example.com", []byte("client-data"), list, nil, nil) {
					if err != nil {
						return err
					}
				}

				return nil
			},
		},
	}

	for _, operation := range operations {
		for _, test := range []struct {
			name  string
			limit uint
			want  error
		}{
			{name: "no reported limit"},
			{name: "list at the limit", limit: 2},
			{name: "list over the limit", limit: 1, want: ErrCredentialListTooLong},
		} {
			t.Run(operation.name+"/"+test.name, func(t *testing.T) {
				var responses []testhid.Response
				if test.want == nil {
					responses = append(responses, testhid.CBOROK(testCID, encodeCBOR(t, operation.response(t))))
				}

				fake := testhid.New(t, responses...)
				d := newTestDevice(t, fake, protocol.AuthenticatorGetInfoResponse{MaxCredentialCountInList: test.limit})

				if err := operation.run(d); !errors.Is(err, test.want) {
					t.Fatalf("error = %v, want %v", err, test.want)
				}

				if got := len(fake.Requests(t)); got != len(responses) {
					t.Fatalf("requests = %d, want %d", got, len(responses))
				}
			})
		}
	}
}
