package main

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/telesma-app/ctap/cose"
	"github.com/telesma-app/ctap/credential"
	"github.com/telesma-app/ctap/protocol"
	"github.com/telesma-app/pcsc"
)

func TestReport(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		algorithms []cose.Algorithm
		state      state
		want       string
	}{
		{"only weak", []cose.Algorithm{cose.AlgorithmES256, cose.AlgorithmEdDSA}, stateBad, "BAD"},
		{"no list", nil, stateBad, "did not report"},
		{"rsa does not help", []cose.Algorithm{cose.AlgorithmES256, cose.AlgorithmRS256}, stateBad, "Other classical  RS256"},
		{"unknown does not help", []cose.Algorithm{cose.AlgorithmES256, -12345}, stateBad, "COSE -12345"},
		{"p384", []cose.Algorithm{cose.AlgorithmES256, cose.AlgorithmES384}, stateTolerable, "TOLERABLE"},
		{"p521", []cose.Algorithm{cose.AlgorithmES512}, stateTolerable, "▰▰▱"},
		{"post-quantum", []cose.Algorithm{cose.AlgorithmES384, algorithmMLDSA65}, stateGood, "ML-DSA-65"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			var info protocol.AuthenticatorGetInfoResponse
			for _, algorithm := range test.algorithms {
				info.Algorithms = append(info.Algorithms, credential.PublicKeyCredentialParameters{Algorithm: algorithm})
			}

			var out strings.Builder
			if got := report(&out, "Key", info, nil); got != test.state {
				t.Errorf("state = %v, want %v", got, test.state)
			}
			if !strings.Contains(out.String(), test.want) {
				t.Errorf("report lacks %q:\n%s", test.want, out.String())
			}
		})
	}
}

func TestDescribeProblem(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		want string
	}{
		{"applet blocked by Windows", fmt.Errorf("iso7816: select FIDO applet: %w", pcsc.ErrNoAccess), "Reader: access denied by the operating system"},
		{"HID blocked", fmt.Errorf("open: %w", fs.ErrPermission), "Reader: access denied by the operating system"},
		{"card in use", pcsc.ErrSharingViolation, "Reader: the card reader is locked by another program"},
		{"card without FIDO", errors.New("iso7816: select FIDO applet: SW=6a82"), ""},
		{"other", errors.New("boom"), "Reader: boom"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, relevant := describeProblem("Reader", test.err)
			if got != test.want || relevant != (test.want != "") {
				t.Errorf("describeProblem = %q, %v, want %q", got, relevant, test.want)
			}
		})
	}
}
