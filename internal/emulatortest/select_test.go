package emulatortest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"iter"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	ctapauthenticator "github.com/telesma-app/ctap/authenticator"
	ctaphidbackend "github.com/telesma-app/ctap/backend/hid"
	"github.com/telesma-app/ctap/protocol"
	ctaptransport "github.com/telesma-app/ctap/transport"
)

// promptTimeout is well below the 30 seconds the key itself waits for a touch,
// so a prompt that is gone in time was canceled and did not expire.
const promptTimeout = 10 * time.Second

// selectKey is a running emulated key that waits for a touch.
type selectKey struct {
	name string
	hid  string
}

// TestEmulatorSelect runs Select against several keys at once and answers
// their touch requests with rsk-emu. CTAP_EMULATOR_SELECT has one line per key:
// its name and HID node.
func TestEmulatorSelect(t *testing.T) {
	keys := selectKeys(t)

	t.Run("returns the touched key", func(t *testing.T) {
		selection := startSelection(t, keys)
		keys[1].answer(t, "touch")
		selection.wantSelected(t, 1)
	})

	t.Run("goes on after a refusal", func(t *testing.T) {
		selection := startSelection(t, keys)
		keys[0].answer(t, "deny")
		keys[0].waitPrompt(t, false)
		keys[2].answer(t, "touch")
		selection.wantSelected(t, 2)
	})

	t.Run("returns a touched key without CTAP 2.1", func(t *testing.T) {
		selection := startSelection(t, keys, 1)
		keys[1].answer(t, "touch")
		selection.wantSelected(t, 1)
	})

	t.Run("fails when every key refuses", func(t *testing.T) {
		selection := startSelection(t, keys)

		for _, key := range keys {
			key.answer(t, "deny")
		}

		selection.wantError(t, ctaptransport.CTAP2_ERR_OPERATION_DENIED)
	})

	t.Run("cancels every key with the context", func(t *testing.T) {
		selection := startSelection(t, keys)
		selection.cancel()
		selection.wantError(t, context.Canceled)
	})

	// Runs last: the unplugged key does not come back.
	t.Run("survives an unplugged key", func(t *testing.T) {
		selection := startSelection(t, keys)
		keys[0].answer(t, "disconnect")
		selection.keys = keys[1:]
		keys[1].answer(t, "touch")
		selection.wantSelected(t, 1)
	})
}

func selectKeys(t *testing.T) []selectKey {
	t.Helper()

	value := os.Getenv("CTAP_EMULATOR_SELECT")
	if value == "" {
		t.Skip("set CTAP_EMULATOR_SELECT to the names and HID nodes of three emulated keys")
	}

	var keys []selectKey

	for line := range strings.Lines(value) {
		if fields := strings.Fields(line); len(fields) == 2 {
			keys = append(keys, selectKey{name: fields[0], hid: fields[1]})
		}
	}

	if len(keys) < 3 {
		t.Fatalf("CTAP_EMULATOR_SELECT names %d keys, want at least 3", len(keys))
	}

	return keys
}

// answer runs one rsk-emu command on the key: touch, deny or disconnect.
func (k selectKey) answer(t *testing.T, command string) {
	t.Helper()
	k.emulator(t, command)
}

func (k selectKey) emulator(t *testing.T, command string) []byte {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	var stderr bytes.Buffer

	cmd := exec.CommandContext(ctx, "rsk-emu", command, k.name, "--json")
	cmd.Stderr = &stderr

	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("rsk-emu %s %s: %v\n%s", command, k.name, err, stderr.Bytes())
	}

	return output
}

// waitPrompt waits until the key asks for a touch, or stops asking.
func (k selectKey) waitPrompt(t *testing.T, want bool) {
	t.Helper()

	for deadline := time.Now().Add(promptTimeout); ; time.Sleep(50 * time.Millisecond) {
		var prompt *struct {
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal(k.emulator(t, "prompt"), &prompt); err != nil {
			t.Fatalf("decode the prompt of %s: %v", k.name, err)
		}

		if (prompt != nil) == want {
			return
		}

		if time.Now().After(deadline) {
			t.Fatalf("%s asks for a touch: %t, want %t", k.name, !want, want)
		}
	}
}

type selectionResult struct {
	device *ctapauthenticator.Device
	err    error
}

// pendingSelection is a Select call in progress.
type pendingSelection struct {
	keys       []selectKey // the keys still attached
	transports []*trackedTransport
	cancel     context.CancelFunc
	done       chan selectionResult
}

// startSelection returns once every key asks for a touch. The keys at the legacy
// indexes act as CTAP 2.0 keys.
func startSelection(t *testing.T, keys []selectKey, legacy ...int) *pendingSelection {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)

	selection := &pendingSelection{keys: keys, cancel: cancel, done: make(chan selectionResult, 1)}

	for index, key := range keys {
		transport, err := ctaphidbackend.Open(ctx, key.hid)
		if err != nil {
			t.Fatalf("open %s: %v", key.name, err)
		}

		tracked := &trackedTransport{Device: transport, legacy: slices.Contains(legacy, index)}
		selection.transports = append(selection.transports, tracked)

		t.Cleanup(func() { _ = tracked.Close() })
	}

	go func() {
		device, err := ctapauthenticator.Select(ctx, selection.enumerate)
		selection.done <- selectionResult{device: device, err: err}
	}()

	for _, key := range keys {
		key.waitPrompt(t, true)
	}

	return selection
}

// enumerate yields only the emulated keys, never another attached authenticator.
func (s *pendingSelection) enumerate(context.Context) iter.Seq2[ctaptransport.Device, error] {
	return func(yield func(ctaptransport.Device, error) bool) {
		for _, transport := range s.transports {
			if !yield(transport, nil) {
				return
			}
		}
	}
}

func (s *pendingSelection) wait(t *testing.T) selectionResult {
	t.Helper()

	select {
	case result := <-s.done:
		return result
	case <-time.After(promptTimeout):
		t.Fatal("Select did not return")
		return selectionResult{}
	}
}

// wantSelected checks that Select returned the key at index in working order
// and released the others.
func (s *pendingSelection) wantSelected(t *testing.T, index int) {
	t.Helper()

	result := s.wait(t)
	if result.err != nil {
		t.Fatalf("select: %v", result.err)
	}

	s.checkReleased(t, index)

	if _, err := result.device.GetInfo(t.Context()); err != nil {
		t.Errorf("getInfo on the selected key: %v", err)
	}

	if err := result.device.Close(); err != nil {
		t.Errorf("close the selected key: %v", err)
	}
}

func (s *pendingSelection) wantError(t *testing.T, want error) {
	t.Helper()

	result := s.wait(t)
	if result.device != nil {
		t.Error("select returned a device")
	}

	if !errors.Is(result.err, want) {
		t.Errorf("select returned %v, want %v", result.err, want)
	}

	s.checkReleased(t, -1)
}

// checkReleased checks that every transport except the selected one is closed
// and that no key still asks for a touch.
func (s *pendingSelection) checkReleased(t *testing.T, selected int) {
	t.Helper()

	for index, transport := range s.transports {
		if got, want := transport.closed.Load(), index != selected; got != want {
			t.Errorf("transport %d is closed: %t, want %t", index, got, want)
		}
	}

	for _, key := range s.keys {
		key.waitPrompt(t, false)
	}
}

type trackedTransport struct {
	ctaptransport.Device

	legacy bool
	closed atomic.Bool
}

// CBOR makes a legacy key look like CTAP 2.0: the firmware always reports later
// versions too, and no profile changes that.
func (t *trackedTransport) CBOR(ctx context.Context, request []byte) (ctaptransport.CBORResponse, error) {
	command := protocol.Command(request[0])

	if t.legacy && command == protocol.AuthenticatorSelection {
		return ctaptransport.CBORResponse{}, &ctaptransport.CTAPError{
			Command:    command,
			StatusCode: ctaptransport.CTAP1_ERR_INVALID_COMMAND,
		}
	}

	response, err := t.Device.CBOR(ctx, request)
	if err != nil || !t.legacy || command != protocol.AuthenticatorGetInfo {
		return response, err
	}

	response.Data, err = cbor.Marshal(protocol.AuthenticatorGetInfoResponse{
		Versions: protocol.Versions{protocol.FIDO_2_0},
	})

	return response, err
}

func (t *trackedTransport) Close() error {
	if t.closed.Swap(true) {
		return nil
	}

	return t.Device.Close()
}
