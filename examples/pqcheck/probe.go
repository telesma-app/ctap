package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/telesma-app/ctap/client"
	"github.com/telesma-app/ctap/cose"
	"github.com/telesma-app/ctap/credential"
	"github.com/telesma-app/ctap/protocol"
	"github.com/telesma-app/ctap/transport"
)

// probeTimeout bounds one probe. A key that supports the algorithm may start
// waiting for a touch; the request is cancelled when the timeout expires.
const probeTimeout = 700 * time.Millisecond

// algorithmControl is a private-use COSE value no key implements. A key that
// does not reject it with UNSUPPORTED_ALGORITHM checks something else first,
// which makes every other probe answer meaningless.
const algorithmControl cose.Algorithm = -70001

type probeOutcome int

const (
	probeUnknown     probeOutcome = iota // the answer says nothing about the algorithm
	probeUnsupported                     // the key rejected the algorithm
	probeSupported                       // the key accepted the algorithm and moved on
)

// probeResult is what probing one key found beyond its advertised list.
type probeResult struct {
	hidden       []cose.Algorithm // supported but not advertised
	inconclusive bool             // the key cannot be probed this way
}

// acceptedStatuses are the errors a key returns only after it has accepted
// the requested algorithm and gone on to user verification or presence.
var acceptedStatuses = []transport.StatusCode{
	transport.CTAP2_ERR_PUAT_REQUIRED,
	transport.CTAP2_ERR_PIN_NOT_SET,
	transport.CTAP2_ERR_PIN_AUTH_INVALID,
	transport.CTAP2_ERR_PIN_AUTH_BLOCKED,
	transport.CTAP2_ERR_PIN_BLOCKED,
	transport.CTAP2_ERR_UV_BLOCKED,
	transport.CTAP2_ERR_UV_INVALID,
	transport.CTAP2_ERR_UP_REQUIRED,
	transport.CTAP2_ERR_OPERATION_DENIED,
	transport.CTAP2_ERR_KEEPALIVE_CANCEL,
	transport.CTAP2_ERR_USER_ACTION_TIMEOUT,
	transport.CTAP2_ERR_ACTION_TIMEOUT,
}

// classifyProbe interprets the result of a MakeCredential request that named
// a single algorithm.
func classifyProbe(err error) probeOutcome {
	if err == nil {
		// The key created a non-discoverable credential.
		return probeSupported
	}

	if ctapErr, ok := errors.AsType[*transport.CTAPError](err); ok {
		switch {
		case ctapErr.StatusCode == transport.CTAP2_ERR_UNSUPPORTED_ALGORITHM:
			return probeUnsupported
		case slices.Contains(acceptedStatuses, ctapErr.StatusCode):
			return probeSupported
		default:
			return probeUnknown
		}
	}

	// The key was still waiting for a touch when the probe gave up.
	if errors.Is(err, context.DeadlineExceeded) {
		return probeSupported
	}

	return probeUnknown
}

// probeAlgorithm asks the key to create a non-discoverable credential with
// one algorithm and no user verification.
func probeAlgorithm(ctx context.Context, ctap *client.Client, algorithm cose.Algorithm) probeOutcome {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	clientDataHash := sha256.Sum256([]byte("pqcheck probe"))
	_, err := ctap.MakeCredential(
		ctx,
		0,
		nil,
		clientDataHash[:],
		credential.PublicKeyCredentialRpEntity{ID: "pqcheck.invalid", Name: "pqcheck"},
		credential.PublicKeyCredentialUserEntity{ID: []byte("pqcheck"), Name: "pqcheck"},
		[]credential.PublicKeyCredentialParameters{{
			Type:      credential.PublicKeyCredentialTypePublicKey,
			Algorithm: algorithm,
		}},
		nil,
		nil,
		nil,
		0,
		nil,
	)

	return classifyProbe(err)
}

// probe looks for algorithms the key supports without advertising them.
func probe(ctx context.Context, ctap *client.Client, info protocol.AuthenticatorGetInfoResponse) probeResult {
	if probeAlgorithm(ctx, ctap, algorithmControl) != probeUnsupported {
		return probeResult{inconclusive: true}
	}

	var result probeResult
	for _, algorithm := range probeCandidates(info) {
		switch probeAlgorithm(ctx, ctap, algorithm) {
		case probeSupported:
			result.hidden = append(result.hidden, algorithm)
		case probeUnknown:
			result.inconclusive = true
		case probeUnsupported:
		}
	}

	return result
}

// probeCandidates lists the known algorithms the key does not advertise, the
// most interesting class first.
func probeCandidates(info protocol.AuthenticatorGetInfoResponse) []cose.Algorithm {
	candidates := slices.DeleteFunc(slices.Collect(maps.Keys(algorithms)), func(algorithm cose.Algorithm) bool {
		return slices.ContainsFunc(info.Algorithms, func(parameters credential.PublicKeyCredentialParameters) bool {
			return parameters.Algorithm == algorithm
		})
	})
	slices.SortFunc(candidates, func(a, b cose.Algorithm) int {
		return cmp.Or(cmp.Compare(algorithms[b].class, algorithms[a].class), cmp.Compare(b, a))
	})

	return candidates
}
