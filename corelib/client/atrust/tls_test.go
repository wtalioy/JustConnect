package atrust

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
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

func unreadTLSPeer(t *testing.T, certs []tls.Certificate) *tls.Conn {
	t.Helper()
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = remote.Close() })
	gateway := tls.Server(remote, &tls.Config{Certificates: certs, SessionTicketsDisabled: true})
	conn := tls.Client(local, &tls.Config{InsecureSkipVerify: true})
	ready := make(chan error, 1)
	go func() { ready <- gateway.Handshake() }()
	if err := conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestTunnelHandshakeCancellationDoesNotWaitForUnreadPeer(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	synctest.Test(t, func(t *testing.T) {
		for _, blocked := range []bool{true, false} {
			conn := unreadTLSPeer(t, server.TLS.Certificates)
			ctx, cancel := context.WithCancel(t.Context())
			start := time.Now()
			err := tunnelHandshake(ctx, conn, time.Time{}, func() error {
				if !blocked {
					cancel()
					return nil
				}
				time.AfterFunc(time.Millisecond, cancel)
				_, err := conn.Read(make([]byte, 1))
				return err
			})
			if !errors.Is(err, context.Canceled) || time.Since(start) >= time.Second {
				t.Fatal("cancelled handshake", blocked, err, time.Since(start))
			}
			if err := conn.SetDeadline(time.Now()); err == nil {
				t.Fatal("cancelled handshake retained the transport")
			}
		}
	})
}

func TestTLSShutdownBoundsUnreadPeersAndStillJoinsTunnels(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	for _, mode := range []string{"tcp", "l3", "retired", "failed"} {
		synctest.Test(t, func(t *testing.T) {
			var notices []string
			c := NewClient(ClientOptions{Diagnostic: func(code string) { notices = append(notices, code) }})
			c.tcpConns = make(map[*tcpTunnelConn]struct{})
			c.l3Tunnel = &L3Tunnel{client: c, conns: make(map[string]*l3TunnelConn)}
			for _, name := range []string{"first", "second", "third"} {
				conn := unreadTLSPeer(t, server.TLS.Certificates)
				if mode != "tcp" {
					c.l3Tunnel.conns[name] = &l3TunnelConn{tlsConn: conn, closeCh: make(chan struct{})}
				} else {
					c.tcpConns[&tcpTunnelConn{tlsConn: conn, owner: c}] = struct{}{}
				}
			}
			started := time.Now()
			want := []string{"l3_close_timeout"}
			switch mode {
			case "tcp":
				want = []string{"tcp_close_timeout"}
			case "retired":
				want = []string{"l3_retire_timeout"}
				c.startWorker(func() { c.l3Tunnel.evictStaleConns(map[string]string{"main": "new:443"}, "main") })
			case "failed":
				want = nil
				for name, conn := range c.l3Tunnel.conns {
					c.l3Tunnel.evictConn(name, conn, net.ErrClosed)
				}
			}
			c.Close()
			c.Close()
			if elapsed := time.Since(started); elapsed >= 3*time.Second || !slices.Equal(notices, want) ||
				len(c.tcpConns) != 0 || len(c.l3Tunnel.conns) != 0 {
				t.Fatal("tunnel cleanup", mode, elapsed, notices)
			}
		})
	}
}
