package transport

import "context"

// KeepaliveStatus is the state an authenticator reports while a command is pending.
type KeepaliveStatus byte

const (
	KeepaliveProcessing KeepaliveStatus = 1
	KeepaliveUPNeeded   KeepaliveStatus = 2 // waiting for user presence
)

func (s KeepaliveStatus) String() string {
	switch s {
	case KeepaliveProcessing:
		return "processing"
	case KeepaliveUPNeeded:
		return "user presence needed"
	default:
		return "unknown keepalive status"
	}
}

type keepaliveHandlerKey struct{}

// WithKeepaliveHandler makes transports report keepalive status changes of
// commands started with the returned context. handler must not block or call
// the transport, and is not called after ctx is done.
func WithKeepaliveHandler(ctx context.Context, handler func(KeepaliveStatus)) context.Context {
	return context.WithValue(ctx, keepaliveHandlerKey{}, handler)
}

// KeepaliveNotifier returns a non-nil function that a transport calls with
// each keepalive status of one command.
func KeepaliveNotifier(ctx context.Context) func(KeepaliveStatus) {
	handler, _ := ctx.Value(keepaliveHandlerKey{}).(func(KeepaliveStatus))
	if handler == nil {
		return func(KeepaliveStatus) {}
	}

	var last KeepaliveStatus

	return func(status KeepaliveStatus) {
		if status == last || ctx.Err() != nil {
			return
		}

		last = status
		handler(status)
	}
}
