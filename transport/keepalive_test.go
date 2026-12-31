package transport

import (
	"context"
	"slices"
	"testing"
)

func TestKeepaliveNotifierWithoutHandlerIsCallable(t *testing.T) {
	KeepaliveNotifier(t.Context())(KeepaliveUPNeeded)
}

func TestKeepaliveNotifierStopsAfterCancellation(t *testing.T) {
	var statuses []KeepaliveStatus

	ctx, cancel := context.WithCancel(t.Context())
	notify := KeepaliveNotifier(WithKeepaliveHandler(ctx, func(status KeepaliveStatus) {
		statuses = append(statuses, status)
	}))

	notify(KeepaliveProcessing)
	cancel()
	notify(KeepaliveUPNeeded)

	if want := []KeepaliveStatus{KeepaliveProcessing}; !slices.Equal(statuses, want) {
		t.Errorf("got %v, want %v", statuses, want)
	}
}
