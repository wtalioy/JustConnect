package bridge

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"testing"
	"testing/synctest"

	"github.com/wtalioy/JustConnect/corelib/internal/networkstate/model"
)

func TestNetworkSnapshotRetriesOnlyFreshNativeReads(t *testing.T) {
	transient := &model.ReadError{Stage: "interface_addresses", Err: fmt.Errorf("private-password: %w", syscall.EINTR)}
	for _, tc := range []struct {
		name            string
		err             error
		failures, calls int
		status          Status
	}{
		{"steady", nil, 0, 1, OK},
		{"interface disappeared", transient, 1, 2, OK},
		{"route table changed", &model.ReadError{Stage: "routes_parse"}, 2, 3, OK},
		{"persistent", transient, 4, 3, NetworkFailure},
		{"permission", &model.ReadError{Stage: "routes_fetch", Err: syscall.EACCES}, 1, 1, PermissionDenied},
		{"internal", errors.New("private-password"), 1, 1, Internal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				engine := New(func(ctx context.Context, _ Config, s *Session) Status { <-ctx.Done(); return Cancelled })
				handle := create(t, engine)
				if _, status := engine.Start(handle, []byte(configJSON)); status != OK {
					t.Fatal(status)
				}
				read(t, engine, handle)
				session := engine.lookup(handle)
				calls := 0
				view, status := readNetwork(session.ctx, session, func() (model.Snapshot, error) {
					calls++
					if calls <= tc.failures {
						return model.Snapshot{OS: "partial"}, tc.err
					}
					return model.Snapshot{OS: "fresh"}, nil
				})
				if status != tc.status || calls != tc.calls || (status == OK && view.OS != "fresh") || (status != OK && view.OS != "") {
					t.Fatal(status, calls, view)
				}
				if failure, ok := tc.err.(*model.ReadError); ok {
					ev := read(t, engine, handle)
					want := fmt.Sprintf("attempt=%d source=%s", min(tc.failures, calls), failure.Stage)
					if code, ok := errors.AsType[syscall.Errno](tc.err); ok {
						want += fmt.Sprintf(" errno=%d", code)
					}
					if ev.Stage != "network_snapshot" || ev.Result != "failed" || ev.Message != want {
						t.Fatal(ev)
					}
					if status == OK && read(t, engine, handle).Result != "succeeded" {
						t.Fatal("missing recovery after a transient native failure")
					}
				}
				if _, _, next := engine.Read(handle, MaxOutput, 0); next != Timeout {
					t.Fatal("unexpected event", next)
				}
				if engine.Stop(handle, 1000) != OK {
					t.Fatal("stop blocked")
				}
			})
		})
	}
}

func TestStopCancelsNetworkSnapshotBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		session := &Session{ctx: ctx, running: true}
		done := make(chan Status, 1)
		calls := 0
		go func() {
			_, status := readNetwork(ctx, session, func() (model.Snapshot, error) {
				calls++
				return model.Snapshot{}, &model.ReadError{Stage: "routes_fetch"}
			})
			done <- status
		}()
		synctest.Wait()
		cancel()
		if status := <-done; status != Cancelled || calls != 1 {
			t.Fatal(status, calls)
		}
	})
}
