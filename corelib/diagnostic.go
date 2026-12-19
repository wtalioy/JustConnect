package corelib

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"

	"github.com/wtalioy/JustConnect/corelib/client/atrust/auth"
)

type sessionError struct {
	stage string
	err   error
}

func (e *sessionError) Unwrap() error { return e.err }
func (e *sessionError) Error() string {
	if e.err == nil {
		return e.stage
	}
	return e.stage + ": " + e.err.Error()
}

// FailureDiagnostic never formats the original error, which may contain credentials or a URL.
func FailureDiagnostic(err error) string {
	var failure *sessionError
	if errors.As(err, &failure) {
		if detail := failureDetail(failure.err); detail != "" {
			return failure.stage + " " + detail
		}
		return failure.stage
	}
	return failureDetail(err)
}

func failureDetail(err error) string {
	if detail := auth.GatewayDiagnostic(err); detail != "" {
		return detail
	}
	var lookup *net.DNSError
	var socket *net.OpError
	var errno syscall.Errno
	var syntax *json.SyntaxError
	var field *json.UnmarshalTypeError
	switch {
	case errors.As(err, &lookup):
		switch {
		case lookup.IsTimeout:
			return "dns_timeout"
		case lookup.IsNotFound:
			return "dns_not_found"
		case lookup.IsTemporary:
			return "dns_temporary_failure"
		}
		return "dns_failed"
	case errors.As(err, &errno):
		op := "socket"
		if errors.As(err, &socket) {
			switch socket.Op {
			case "read", "write", "listen", "dial", "accept":
				op = socket.Op
			}
		}
		return fmt.Sprintf("%s errno=%d", op, errno)
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline_exceeded"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "unexpected_eof"
	case errors.Is(err, io.EOF):
		return "peer_closed"
	case errors.Is(err, net.ErrClosed):
		return "socket_closed"
	case errors.As(err, &syntax):
		return fmt.Sprintf("invalid_json offset=%d", syntax.Offset)
	case errors.As(err, &field):
		return fmt.Sprintf("unexpected_json_type offset=%d", field.Offset)
	}
	return ""
}
