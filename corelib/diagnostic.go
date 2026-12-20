package corelib

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"

	"github.com/wtalioy/JustConnect/corelib/client/atrust"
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
	if err == nil {
		return ""
	}
	var stage string
	if failure, ok := errors.AsType[*sessionError](err); ok {
		stage, err = failure.stage, failure.err
	} else {
		stage = atrust.FailureStage(err)
	}
	return strings.TrimSpace(stage + " " + failureDetail(err))
}

func failureDetail(err error) string {
	if detail := auth.GatewayDiagnostic(err); detail != "" {
		return detail
	}
	if failure, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return certificateDiagnostic(failure.Err)
	}
	var lookup *net.DNSError
	var socket *net.OpError
	var errno syscall.Errno
	var syntax *json.SyntaxError
	var field *json.UnmarshalTypeError
	var network net.Error
	switch {
	case errors.As(err, &socket) && socket.Net == "tun" && (socket.Op == "read" || socket.Op == "write"):
		return strings.TrimSpace("tun_" + socket.Op + " " + failureDetail(socket.Err))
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
		if socket != nil {
			switch socket.Op {
			case "read", "write", "listen", "dial", "accept":
				op = socket.Op
			}
		}
		return fmt.Sprintf("%s errno=%d", op, errno)
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline_exceeded"
	case errors.As(err, &network) && network.Timeout():
		return "network_timeout"
	case errors.Is(err, io.ErrShortWrite):
		return "short_write"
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

func certificateDiagnostic(err error) string {
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	switch {
	case errors.As(err, &authority):
		return "tls_unknown_authority"
	case errors.As(err, &hostname):
		return "tls_hostname_mismatch"
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return "tls_certificate_time_invalid"
	default:
		return "tls_certificate_invalid"
	}
}
