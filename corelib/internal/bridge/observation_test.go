package bridge

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestObservationQueueKeepsLastFailureLatestStateAndTerminal(t *testing.T) {
	produced := make(chan struct{})
	e := New(func(ctx context.Context, _ Config, s *Session) Status {
		for i := 0; i < 1000; i++ {
			if s.Observe("renewal", "failed", context.DeadlineExceeded) != OK {
				return Internal
			}
		}
		if s.Observe("renewal", "running", nil) != OK || s.Observe("renewal", "succeeded", nil) != OK ||
			s.Observe("traffic", "unavailable", &net.DNSError{IsTimeout: true}) != OK ||
			s.Observe("traffic", "unavailable", nil) != OK || s.Observe("traffic", "disabled", nil) != OK || s.Observe("private-url", "succeeded", nil) != InvalidArgument {
			return Internal
		}
		if s.Observe("tunnel", "failed", fmt.Errorf("private-url: %w", &net.DNSError{Name: "private-name", IsNotFound: true})) != OK {
			return Internal
		}
		close(produced)
		<-ctx.Done()
		return Cancelled
	})
	h := create(t, e)
	if _, status := e.Start(h, []byte(configJSON)); status != OK {
		t.Fatal(status)
	}
	select {
	case <-produced:
	case <-time.After(time.Second):
		t.Fatal("observation producer blocked")
	}
	if ev := read(t, e, h); ev.State != "starting" {
		t.Fatal(ev)
	}
	if failure := read(t, e, h); failure.Type != "observation" || failure.Stage != "renewal" ||
		failure.Result != "failed" || failure.Message != "deadline_exceeded" {
		t.Fatal("rapid recovery erased pending failure", failure)
	}
	ev := read(t, e, h)
	if ev.Type != "observation" || ev.Stage != "renewal" || ev.Result != "succeeded" || ev.Message != "" {
		t.Fatal(ev)
	}
	if _, err := time.Parse(time.RFC3339Nano, ev.ObservedAt); err != nil {
		t.Fatal(err)
	}
	if ev := read(t, e, h); ev.Stage != "traffic" || ev.Result != "unavailable" || ev.Message != "dns_timeout" {
		t.Fatal("lost traffic probe error", ev)
	}
	if ev := read(t, e, h); ev.Stage != "traffic" || ev.Result != "disabled" {
		t.Fatal(ev)
	}
	if ev := read(t, e, h); ev.Stage != "tunnel" || ev.Result != "failed" || ev.Message != "dns_not_found" {
		t.Fatal(ev)
	}
	if _, _, status := e.Read(h, MaxOutput, 0); status != Timeout {
		t.Fatal("unbounded observations", status)
	}
	if e.Stop(h, 1000) != OK {
		t.Fatal("stop blocked")
	}
	if ev := read(t, e, h); ev.Type != "terminal" {
		t.Fatal(ev)
	}
	if e.lookup(h).Observe("renewal", "succeeded", nil) != Cancelled {
		t.Fatal("late maintenance accepted")
	}
}
