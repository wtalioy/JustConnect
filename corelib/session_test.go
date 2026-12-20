package corelib

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"testing"

	"github.com/wtalioy/JustConnect/corelib/client/atrust"
)

func TestSessionPanicDoesNotExposeCredentials(t *testing.T) {
	options := Options{Setup: atrust.SetupOptions{ServerAddress: "127.0.0.1", ServerPort: 443},
		Client: atrust.ClientOptions{Diagnostic: func(string) { panic("private credentials") }}}
	err := NewSession(options).Run(context.Background(), Observer{})
	if err == nil || err.Error() != "core_session_panicked" {
		t.Fatalf("panic error = %v", err)
	}
}

func TestFailureDiagnosticKeepsOnlyLocalStagesAndNumericContext(t *testing.T) {
	for _, test := range []struct {
		err  error
		want string
	}{
		{&net.DNSError{IsNotFound: true, Name: "private-name"}, "dns_not_found"},
		{&net.DNSError{IsTimeout: true, Server: "private-server"}, "dns_timeout"},
		{&net.OpError{Op: "dial", Err: syscall.Errno(42)}, "dial errno=42"},
		{&net.OpError{Net: "tun", Op: "write", Err: io.ErrShortWrite}, "tun_write short_write"},
		{&net.OpError{Net: "tun", Op: "read", Err: syscall.Errno(42)}, "tun_read socket errno=42"},
		{&net.OpError{Net: "tun", Op: "private-op", Err: syscall.Errno(42)}, "socket errno=42"},
		{&json.UnmarshalTypeError{Field: "private-field", Offset: 123}, "unexpected_json_type offset=123"},
		{errors.New("private-response"), ""},
	} {
		if got := FailureDiagnostic(fmt.Errorf("private-url: %w", test.err)); got != test.want {
			t.Errorf("diagnostic = %q, want %q", got, test.want)
		}
	}
}
