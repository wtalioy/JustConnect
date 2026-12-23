package bridge

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/wtalioy/JustConnect/corelib"
	"github.com/wtalioy/JustConnect/corelib/internal/mihomo"
	"github.com/wtalioy/JustConnect/corelib/internal/networkstate"
	"github.com/wtalioy/JustConnect/corelib/internal/networkstate/model"
)

// A disappearing interface or changing route table can invalidate a single macOS
// read. Retry the entire view, never combining data from different attempts.
func readNetwork(ctx context.Context, active *Session, read func() (model.Snapshot, error)) (model.Snapshot, Status) {
	delays := [...]time.Duration{50 * time.Millisecond, 150 * time.Millisecond}
	for attempt := 0; ; attempt++ {
		snapshot, err := read()
		if ctx.Err() != nil {
			return model.Snapshot{}, Cancelled
		}
		if err == nil {
			if attempt > 0 {
				active.snapshotObservation(ctx, "succeeded", "")
			}
			return snapshot, OK
		}
		failure, ok := errors.AsType[*model.ReadError](err)
		if !ok || active == nil {
			return model.Snapshot{}, Internal
		}
		active.snapshotObservation(ctx, "failed", fmt.Sprintf("attempt=%d source=%s", attempt+1, failure))
		if errors.Is(err, os.ErrPermission) {
			return model.Snapshot{}, PermissionDenied
		}
		if attempt == len(delays) {
			return model.Snapshot{}, NetworkFailure
		}
		select {
		case <-ctx.Done():
			return model.Snapshot{}, Cancelled
		case <-time.After(delays[attempt]):
		}
	}
}

func (s *Session) snapshotObservation(ctx context.Context, result, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx == ctx && s.accepting() {
		s.pushObservation("network_snapshot", result, detail)
	}
}

func (e *Engine) NetworkSnapshot() (model.Snapshot, Status) {
	e.mu.Lock()
	active := e.active
	e.mu.Unlock()
	var protocol *corelib.Session
	lifecycle := context.Background()
	if active != nil {
		active.mu.Lock()
		protocol, lifecycle = active.protocol, active.ctx
		active.mu.Unlock()
	}
	snapshot, status := readNetwork(lifecycle, active, networkstate.Read)
	if status != OK {
		return model.Snapshot{}, status
	}
	ctx, cancel := context.WithTimeout(lifecycle, 5*time.Second)
	defer cancel()
	var err error
	var observation mihomo.ControllerNetwork
	if active != nil {
		if protocol != nil {
			observation, err = protocol.ObserveNetwork(ctx)
		} else {
			err = net.ErrClosed
		}
	}
	if active == nil || errors.Is(err, net.ErrClosed) {
		controller, discoveryErr := mihomo.Discover(ctx, "")
		if discoveryErr == nil && controller != nil {
			defer controller.Close()
			observation, err = controller.ObserveNetwork(ctx)
		}
	}
	// Unconfirmed local controllers never remove original-network protection.
	if err != nil || observation.Device == "" || (snapshot.OS != "windows" && !observation.NetworkAdmin) {
		return snapshot, OK
	}
	snapshot.ProxyTunnel = networkstate.ObserveProxyTunnel(snapshot, observation.Device)
	return snapshot, OK
}
