package atrust

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/wtalioy/JustConnect/corelib/underlay"
)

type failingTLSUnderlay struct{ err error }

func (d failingTLSUnderlay) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, d.err
}

func (failingTLSUnderlay) ExcludeIP(net.IP) {}

func BenchmarkTunnelTLSDialFailure(b *testing.B) {
	failure := errors.New("underlay unavailable")
	c := NewClient(ClientOptions{UnderlayDialer: failingTLSUnderlay{failure}})
	defer c.Close()
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := c.dialTunnelTLS(ctx, "tcp", "192.0.2.2:443"); err != failure {
			b.Fatal(err)
		}
	}
}

func TestDialTLSContextUsesCallerKeyLogWriter(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()

	dialer, err := underlay.New(underlay.Options{AutoDetect: false})
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Close()
	var keyLog bytes.Buffer
	base := server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	base.KeyLogWriter = &keyLog
	c := NewClient(ClientOptions{UnderlayDialer: dialer, TLSConfig: base})
	defer c.Close()
	if !c.tunnelTLSPolicy.SessionTicketsDisabled || c.nodeTLSPolicy.SessionTicketsDisabled || base.SessionTicketsDisabled {
		t.Fatal("only the tunnel transport should disable tickets")
	}
	conn, err := c.dialTunnelTLS(t.Context(), "tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if base.ServerName != "" || c.tunnelTLSPolicy.ServerName != "" {
		t.Fatal("dial mutated a shared TLS server name")
	}
	if !strings.Contains(keyLog.String(), "CLIENT_") {
		t.Fatalf("key log does not contain client secrets: %q", keyLog.String())
	}
}

func TestTLSShutdownBoundsUnreadPeersAndStillJoinsTunnels(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	for _, layer3 := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			var notices []string
			c := NewClient(ClientOptions{Diagnostic: func(code string) { notices = append(notices, code) }})
			c.tcpConns = make(map[*tcpTunnelConn]struct{})
			c.l3Tunnel = &L3Tunnel{client: c, conns: make(map[string]*l3TunnelConn)}
			for _, name := range []string{"first", "second", "third"} {
				local, remote := net.Pipe()
				defer remote.Close()
				gateway := tls.Server(remote, &tls.Config{Certificates: server.TLS.Certificates, SessionTicketsDisabled: true})
				conn := tls.Client(local, &tls.Config{InsecureSkipVerify: true})
				ready := make(chan error, 1)
				go func() { ready <- gateway.Handshake() }()
				if err := conn.Handshake(); err != nil {
					t.Fatal(err)
				}
				if err := <-ready; err != nil {
					t.Fatal(err)
				}
				if layer3 {
					c.l3Tunnel.conns[name] = &l3TunnelConn{tlsConn: conn, closeCh: make(chan struct{})}
				} else {
					c.tcpConns[&tcpTunnelConn{tlsConn: conn, owner: c}] = struct{}{}
				}
			}
			started := time.Now()
			c.Close()
			c.Close()
			want := "tcp_close_timeout"
			if layer3 {
				want = "l3_close_timeout"
			}
			if elapsed := time.Since(started); elapsed >= 3*time.Second || len(notices) != 1 || notices[0] != want ||
				len(c.tcpConns) != 0 || len(c.l3Tunnel.conns) != 0 {
				t.Fatal("tunnel cleanup", layer3, elapsed, notices)
			}
		})
	}
}
