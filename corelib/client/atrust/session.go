package atrust

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/wtalioy/JustConnect/corelib/client/atrust/auth"
)

func (c *Client) sessionSID() (string, error) {
	c.sessionMu.RLock()
	defer c.sessionMu.RUnlock()
	return c.SID, c.sessionErr
}

func (c *Client) setSessionSID(sid string, err error) {
	c.sessionMu.Lock()
	c.SID, c.sessionErr = sid, err
	c.sessionMu.Unlock()
}

func (c *Client) startSessionRefresh(refresh func(context.Context) (auth.LoginResult, error), data auth.ClientAuthData, save func([]byte) error, interval time.Duration, maintain func(context.Context)) {
	c.refreshDone = make(chan struct{})
	c.startWorker(func() {
		defer close(c.refreshDone)
		timer := time.NewTimer(interval)
		defer timer.Stop()
		for {
			select {
			case <-c.lifecycleCtx.Done():
				return
			case <-timer.C:
			}
			c.report("renewal", "running", nil)
			snapshot, err := refresh(c.lifecycleCtx)
			if c.lifecycleCtx.Err() != nil {
				return
			}
			if errors.Is(err, auth.ErrSessionInvalid) {
				c.report("renewal", "required", err)
				c.fail("session_renewal", err)
				return
			}
			if err != nil {
				c.report("renewal", "failed", err)
				if c.diagnostic != nil {
					c.diagnostic("keepalive_retry")
				}
				if maintain != nil {
					maintain(c.lifecycleCtx)
				}
				timer.Reset(min(interval, time.Minute))
				continue
			}
			c.setSessionSID(snapshot.SID, nil)
			c.report("renewal", "succeeded", nil)

			data.Cookies = snapshot.Cookies
			if save != nil {
				encoded, err := json.Marshal(data)
				if err == nil {
					err = save(encoded)
				}
				if err != nil && c.diagnostic != nil {
					c.diagnostic("persistence_failed")
				}
			}
			if maintain != nil {
				maintain(c.lifecycleCtx)
			}
			timer.Reset(interval)
		}
	})
}

// Errors reports the first terminal failure. Close cancels and joins the workers.
func (c *Client) Errors() <-chan error { return c.failures }

type operationFailure struct {
	error
	stage string
}

func (e *operationFailure) Unwrap() error { return e.error }

// FailureStage returns only a local operation and optional retry count.
func FailureStage(err error) string {
	if failure, ok := errors.AsType[*operationFailure](err); ok {
		return failure.stage
	}
	return ""
}

func (c *Client) fail(stage string, err error) {
	c.failureOnce.Do(func() {
		if errors.Is(err, auth.ErrSessionInvalid) {
			c.report("authentication", "required", err)
		}
		c.setSessionSID("", err)
		c.failures <- &operationFailure{err, stage}
		c.lifecycleCancel()
		if errors.Is(err, auth.ErrSessionInvalid) && c.invalidateClientData != nil {
			c.invalidateClientData()
		}
	})
}

func (c *Client) startWorker(work func()) {
	c.workers.Add(1)
	go func() {
		defer c.workers.Done()
		defer func() {
			if recover() != nil {
				c.fail("worker_panicked", errors.New("aTrust worker panicked"))
			}
		}()
		work()
	}()
}

func (c *Client) report(stage, result string, cause error) {
	if c.observe != nil {
		c.observe(stage, result, cause)
	}
}
