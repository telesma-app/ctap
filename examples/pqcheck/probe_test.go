package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/telesma-app/ctap/cose"
	"github.com/telesma-app/ctap/credential"
	"github.com/telesma-app/ctap/protocol"
	"github.com/telesma-app/ctap/transport"
)

func TestClassifyProbe(t *testing.T) {
	t.Parallel()

	status := func(code transport.StatusCode) error {
		return fmt.Errorf("wrapped: %w", &transport.CTAPError{StatusCode: code})
	}

	tests := []struct {
		name string
		err  error
		want probeOutcome
	}{
		{"credential created", nil, probeSupported},
		{"rejected", status(transport.CTAP2_ERR_UNSUPPORTED_ALGORITHM), probeUnsupported},
		{"pin required", status(transport.CTAP2_ERR_PUAT_REQUIRED), probeSupported},
		{"cancelled", status(transport.CTAP2_ERR_KEEPALIVE_CANCEL), probeUnknown},
		{"timed out", context.DeadlineExceeded, probeUnknown},
		{"timed out on a busy channel", fmt.Errorf("retry: %w", context.DeadlineExceeded), probeUnknown},
		{"malformed request", status(transport.CTAP2_ERR_INVALID_CBOR), probeUnknown},
		{"transport failure", errors.New("read failed"), probeUnknown},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := classifyProbe(test.err); got != test.want {
				t.Errorf("classifyProbe() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestProbeCandidates(t *testing.T) {
	t.Parallel()

	info := protocol.AuthenticatorGetInfoResponse{
		Algorithms: []credential.PublicKeyCredentialParameters{{Algorithm: cose.AlgorithmES256}},
	}

	candidates := probeCandidates(info)
	if len(candidates) != len(algorithms)-1 {
		t.Errorf("got %d candidates, want %d", len(candidates), len(algorithms)-1)
	}
	if algorithms[candidates[0]].class != classPostQuantum {
		t.Errorf("first candidate = %d, want a post-quantum algorithm", candidates[0])
	}
	for _, candidate := range candidates {
		if candidate == cose.AlgorithmES256 {
			t.Error("advertised ES256 must not be probed")
		}
	}
}

func TestReportCountsHiddenAlgorithms(t *testing.T) {
	t.Parallel()

	info := protocol.AuthenticatorGetInfoResponse{
		Algorithms: []credential.PublicKeyCredentialParameters{{Algorithm: cose.AlgorithmES256}},
	}

	tests := []struct {
		name   string
		probed probeResult
		state  state
		want   string
	}{
		{"hidden post-quantum", probeResult{hidden: []cose.Algorithm{algorithmMLDSA65}}, stateGood, "ML-DSA-65 (hidden)"},
		{"hidden p384", probeResult{hidden: []cose.Algorithm{cose.AlgorithmES384}}, stateTolerable, "1 hidden algorithm(s) found."},
		{"nothing hidden", probeResult{}, stateBad, "nothing beyond"},
		{"unclear is not support", probeResult{unclear: []cose.Algorithm{algorithmMLDSA65}}, stateBad, "No clear answer for ML-DSA-65"},
		{"cannot be probed", probeResult{inconclusive: true}, stateBad, "inconclusive"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			var out strings.Builder
			if got := report(&out, "Key", info, &test.probed); got != test.state {
				t.Errorf("state = %v, want %v", got, test.state)
			}
			if !strings.Contains(out.String(), test.want) {
				t.Errorf("report lacks %q:\n%s", test.want, out.String())
			}
		})
	}
}
