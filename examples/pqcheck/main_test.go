package main

import (
	"strings"
	"testing"

	"github.com/telesma-app/ctap/cose"
	"github.com/telesma-app/ctap/credential"
	"github.com/telesma-app/ctap/protocol"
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
