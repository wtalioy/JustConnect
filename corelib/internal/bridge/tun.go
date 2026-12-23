package bridge

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"
)

// AttachTUN takes ownership only after binding the device to the ready generation.
func (e *Engine) AttachTUN(handle, generation uint64, device io.ReadWriteCloser, mtu uint32, publishDNS bool) Status {
	if generation == 0 || device == nil {
		return InvalidArgument
	}
	s, status := e.lockRequest(handle, generation)
	if status != OK {
		return status
	}
	defer s.mu.Unlock()
	if status := s.captureReady(); status != OK {
		return status
	}
	var publish func(context.Context, []netip.Addr, bool) error
	if publishDNS {
		publish = func(ctx context.Context, addresses []netip.Addr, exclude bool) error {
			status := s.publishDNSRoutes(ctx, generation, addresses, exclude, 5*time.Second)
			if status != OK {
				return errors.New(status.Message())
			}
			return nil
		}
	}
	if err := s.protocol.AttachTUN(device, mtu, publish); err != nil {
		if errors.Is(err, net.ErrClosed) {
			return StaleRequest
		}
		return InvalidArgument
	}
	return OK
}
