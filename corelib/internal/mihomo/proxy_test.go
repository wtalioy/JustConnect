package mihomo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/things-go/go-socks5/statute"
	"github.com/wtalioy/JustConnect/corelib/internal/testmihomo"
)

// A timer callback can lag behind the absolute deadline, especially under race instrumentation.
type pendingDeadline struct {
	context.Context
	at time.Time
}

func (c pendingDeadline) Deadline() (time.Time, bool) { return c.at, true }

func TestProxyPreservesDeadlineBeforeTimerDelivery(t *testing.T) {
	p := &Proxy{address: netip.MustParseAddrPort("192.0.2.1:1080")}
	for _, test := range []struct {
		name  string
		after time.Duration
		want  error
	}{{"elapsed", -time.Second, context.DeadlineExceeded}, {"future", time.Hour, ErrUnavailable}} {
		t.Run(test.name, func(t *testing.T) {
			ctx := pendingDeadline{Context: t.Context(), at: time.Now().Add(test.after)}
			conn, err := p.DialContext(ctx, "tcp", "198.51.100.1:443")
			if conn != nil || !errors.Is(err, test.want) {
				t.Fatalf("deadline classification: connection=%v error=%v, want %v", conn, err, test.want)
			}
		})
	}
}

func proxyEchoTargets(t *testing.T, host string) (tcp, udp string) {
	t.Helper()
	stream, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	packet, err := net.ListenPacket("udp", net.JoinHostPort(host, "0"))
	if err != nil {
		stream.Close()
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	workers.Add(2)
	go func() {
		defer workers.Done()
		for {
			conn, err := stream.Accept()
			if err != nil {
				return
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	go func() {
		defer workers.Done()
		buf := make([]byte, 65535)
		for {
			n, peer, err := packet.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = packet.WriteTo(buf[:n], peer)
		}
	}()
	t.Cleanup(func() { stream.Close(); packet.Close(); workers.Wait() })
	return stream.Addr().String(), packet.LocalAddr().String()
}

func updateOwnedProxy(t *testing.T, c *Client, fixture *testmihomo.Fixture, method, path string, fields map[string]any) {
	t.Helper()
	payload, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(t.Context(), method, "http://"+fixture.Address+path, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+fixture.Secret)
	request.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatal("owned config update failed", response.StatusCode)
	}
}

func TestOfficialProxyUsesActualListenersAndSelectedMode(t *testing.T) {
	if os.Getenv("JC_TEST_MIHOMO_BINARY") == "" {
		t.Skip("set JC_TEST_MIHOMO_BINARY for official proxy integration")
	}
	tcp, udp := proxyEchoTargets(t, "127.0.0.1")
	tcp6, udp6 := proxyEchoTargets(t, "::1")
	for _, kind := range []string{"socks-port", "mixed-port"} {
		t.Run(kind, func(t *testing.T) {
			port := testmihomo.ProxyPort(t)
			fixture := testmihomo.StartConfiguredBinary(t, originalControllerDNS(t), true, map[string]any{
				kind: port, "mode": "rule",
				"tun":          map[string]any{"enable": false, "route-exclude-address": []string{"192.0.2.128/25", "2001:db8::/48"}},
				"hosts":        map[string]string{"owned.upstream.test": "127.0.0.1"},
				"rules":        []string{"DOMAIN,owned.upstream.test,DIRECT", "IP-CIDR,127.0.0.1/32,DIRECT,no-resolve", "IP-CIDR6,::1/128,DIRECT,no-resolve", "MATCH,REJECT"},
				"proxy-groups": []any{map[string]any{"name": "GLOBAL", "type": "select", "proxies": []string{"REJECT", "DIRECT"}}},
			})
			c, err := Inspect(t.Context(), ownedProcess(t, fixture.PID))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			upstream, err := c.Proxy(t.Context())
			if err != nil || int(upstream.address.Port()) != port {
				t.Fatal("actual proxy listener was not discovered", err)
			}
			probeTCP := func(proxy *Proxy) error {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				conn, err := proxy.DialContext(ctx, "tcp", tcp)
				if err != nil {
					return err
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(time.Second))
				if _, err := conn.Write([]byte("ready")); err != nil {
					return err
				}
				var reply [5]byte
				if _, err := io.ReadFull(conn, reply[:]); err != nil {
					return err
				}
				if string(reply[:]) != "ready" {
					return errors.New("owned traffic readiness payload changed")
				}
				return nil
			}
			fixture.WaitReady(t, func() error { return probeTCP(upstream) })
			for _, mode := range []string{"rule", "global", "direct", "rule"} {
				if mode == "global" {
					updateOwnedProxy(t, c, fixture, http.MethodPut, "/proxies/GLOBAL", map[string]any{"name": "REJECT"})
				}
				updateOwnedProxy(t, c, fixture, http.MethodPatch, "/configs", map[string]any{"mode": mode})
				state, err := c.ReadState(t.Context())
				if err != nil || state.Mode != mode || state.TunEnabled || len(state.RouteExcludes) != 2 ||
					!slices.Contains(state.RouteExcludes, netip.MustParsePrefix("192.0.2.128/25")) ||
					!slices.Contains(state.RouteExcludes, netip.MustParsePrefix("2001:db8::/48")) {
					t.Fatal("runtime state lost the live mode or existing exclusions", state, err)
				}
				for _, network := range []string{"tcp", "udp"} {
					for _, host := range []string{"127.0.0.1", "owned.upstream.test", "::1"} {
						address := tcp
						if network == "udp" {
							address = udp
						}
						if host == "::1" {
							address = tcp6
							if network == "udp" {
								address = udp6
							}
						}
						_, port, _ := net.SplitHostPort(address)
						address = net.JoinHostPort(host, port)
						ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
						deadline, _ := ctx.Deadline()
						conn, err := upstream.DialContext(ctx, network, address)
						cancel()
						if err != nil {
							if mode == "global" {
								continue
							}
							t.Fatalf("%s/%s/%s did not use the owned upstream: %v", mode, network, address, err)
						}
						// SOCKS success can precede upstream dialing. Share its budget with the echo.
						if mode == "global" {
							deadline = time.Now().Add(time.Second)
						}
						if err := conn.SetDeadline(deadline); err != nil {
							conn.Close()
							t.Fatal(err)
						}
						payloads := [][]byte{[]byte("owned " + network + " exit"), bytes.Repeat([]byte("x"), 16384)}
						if network == "udp" {
							packet, err := statute.NewDatagram(address, nil)
							if err != nil {
								t.Fatal(err)
							}
							if n, err := conn.Write(payloads[1]); n != 0 || !errors.Is(err, io.ErrShortBuffer) {
								t.Fatal("oversized UDP was allowed to be silently truncated by upstream", n, err)
							}
							payloads[1] = bytes.Repeat([]byte("x"), conn.(*proxyUDP).limit-len(packet.Header()))
							payloads = append(payloads, []byte{})
						}
						for _, payload := range payloads {
							n, writeErr := conn.Write(payload)
							buffer := make([]byte, max(1, len(payload)))
							var readErr error
							var received int
							if writeErr == nil {
								if network == "tcp" {
									received, readErr = io.ReadFull(conn, buffer[:len(payload)])
								} else {
									received, readErr = conn.Read(buffer)
								}
							}
							if mode == "global" {
								if readErr == nil && writeErr == nil {
									t.Errorf("%s/%s from %s: GLOBAL REJECT unexpectedly returned %d bytes", network, address, conn.LocalAddr(), received)
								}
								break
							}
							if writeErr != nil || readErr != nil || n != len(payload) || !bytes.Equal(buffer[:received], payload) {
								conn.Close()
								t.Fatalf("%s/%s/%s payload lost: wrote=%d read=%d write=%v read=%v", mode, network, address, n, received, writeErr, readErr)
							}
						}
						if network == "udp" {
							// Keep source ports distinct while Mihomo can retain earlier UDP flows.
							defer conn.Close()
						} else {
							conn.Close()
						}
					}
				}
			}
			newPort := testmihomo.ProxyPort(t)
			updateOwnedProxy(t, c, fixture, http.MethodPatch, "/configs", map[string]any{kind: newPort})
			var changed *Proxy
			fixture.WaitReady(t, func() error {
				var err error
				changed, err = c.Proxy(t.Context())
				if err != nil {
					return err
				}
				return probeTCP(changed)
			})
			if int(changed.address.Port()) != newPort {
				t.Fatal("controller client retained an obsolete listener port")
			}
			if conn, err := upstream.DialContext(t.Context(), "tcp", tcp); !errors.Is(err, ErrUnavailable) {
				if conn != nil {
					conn.Close()
				}
				t.Fatal("retired proxy listener was reused", err)
			}
			upstream = changed
			// The same port cannot be used through a recycled native process identity.
			upstream.process.Started++
			if conn, err := upstream.DialContext(t.Context(), "tcp", tcp); !errors.Is(err, ErrUnavailable) {
				if conn != nil {
					conn.Close()
				}
				t.Fatal("reused process identity acquired proxy authority", err)
			}
			upstream.process.Started--
			conn, err := upstream.DialContext(t.Context(), "udp", udp)
			if err != nil {
				t.Fatal(err)
			}
			conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			process, err := os.FindProcess(fixture.PID)
			if err != nil {
				t.Fatal(err)
			}
			if err := process.Kill(); err != nil {
				t.Fatal(err)
			}
			_, err = conn.Read(make([]byte, 1))
			conn.Close()
			if err == nil {
				t.Fatal("UDP association outlived its control connection")
			}
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				t.Fatal("controller exit did not interrupt blocked UDP read")
			}
		})
	}
}

func TestProxyRejectsUnownedAndDisabledListeners(t *testing.T) {
	foreign, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	fixture := testmihomo.Start(t, testmihomo.Options{Transport: "ipc", SOCKSPort: foreign.Addr().(*net.TCPAddr).Port})
	c, err := Inspect(t.Context(), ownedProcess(t, fixture.PID))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Proxy(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("advertised foreign port produced a proxy", err)
	}
	// A listener's open port alone is insufficient evidence of controller ownership.
	p := &Proxy{process: c.endpoint.process, address: netip.MustParseAddrPort(foreign.Addr().String())}
	for _, network := range []string{"tcp", "udp"} {
		if conn, err := p.DialContext(t.Context(), network, "127.0.0.1:443"); !errors.Is(err, ErrUnavailable) {
			if conn != nil {
				conn.Close()
			}
			t.Fatal("foreign listener received proxy authority", err)
		}
	}
	// An owned port with the wrong protocol must still be cancellable during negotiation.
	p.address = netip.MustParseAddrPort(fixture.Address)
	for _, timeout := range []time.Duration{time.Nanosecond, time.Millisecond, 50 * time.Millisecond} {
		t.Run(timeout.String(), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()
			if conn, err := p.DialContext(ctx, "udp", "127.0.0.1:443"); !errors.Is(err, context.DeadlineExceeded) {
				if conn != nil {
					conn.Close()
				}
				t.Fatal("proxy negotiation lost deadline cancellation", err)
			}
		})
	}
}
