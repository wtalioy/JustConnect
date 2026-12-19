package atrust

import (
	"context"
	"crypto/tls"
	"io"
	"time"

	"github.com/wtalioy/JustConnect/corelib/client"
)

func tlsConfig(config *tls.Config) *tls.Config {
	if config == nil {
		config = &tls.Config{}
	} else {
		config = config.Clone()
	}
	return config
}

func (c *Client) dialTunnelTLS(ctx context.Context, network, address string) (*tls.Conn, error) {
	return client.DialTLSContext(ctx, c.underlayDialer.DialContext, network, address, c.tunnelTLSPolicy)
}

// A peer that stops reading can block tls.Close on close_notify for five seconds
// per socket. Give the entire group one grace period on session shutdown.
func closeTunnels[T io.Closer](connections []T, transport func(T) *tls.Conn) bool {
	if len(connections) == 0 {
		return false
	}
	done := make(chan struct{})
	timer := time.AfterFunc(time.Second, func() {
		defer close(done)
		for _, conn := range connections {
			if secure := transport(conn); secure != nil {
				_ = secure.NetConn().Close()
			}
		}
	})
	for _, conn := range connections {
		_ = conn.Close()
	}
	if timer.Stop() {
		return false
	}
	<-done
	return true
}
