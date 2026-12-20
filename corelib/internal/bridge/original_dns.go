package bridge

import (
	"errors"
	"net"

	"github.com/wtalioy/JustConnect/corelib/resolve"
	"github.com/wtalioy/JustConnect/corelib/service"
)

func compileOriginalDNS(routes []resolve.OriginalDNSRoute) (*resolve.OriginalDNS, error) {
	for _, route := range routes {
		if len(route.Interface) > MaxInterfaceName {
			return nil, errors.New("original DNS interface exceeds its input bound")
		}
	}
	return resolve.NewOriginalDNS(routes)
}

// PrepareOriginalDNS seals native sources before attachment; an attached device can
// refresh the upstreams of its existing supplemental fallback scopes.
func (e *Engine) PrepareOriginalDNS(handle uint64, input []byte) (uint64, Status) {
	var request struct {
		SchemaVersion    int                        `json:"schema_version"`
		Generation       uint64                     `json:"generation,string"`
		Sources          []resolve.OriginalDNSRoute `json:"sources"`
		ReplaceFallbacks bool                       `json:"replace_fallbacks,omitempty"`
	}
	if !decode(input, &request) || request.SchemaVersion != ABIVersion || request.Generation == 0 || len(request.Sources) == 0 {
		return 0, InvalidArgument
	}
	original, err := compileOriginalDNS(request.Sources)
	if err != nil {
		return 0, InvalidArgument
	}
	s, status := e.lockRequest(handle, request.Generation)
	if status != OK {
		return 0, status
	}
	defer s.mu.Unlock()
	if status := s.captureReady(); status != OK {
		return 0, status
	}
	if s.policy == nil {
		return 0, InvalidArgument
	}
	if request.ReplaceFallbacks {
		err = s.protocol.ReplaceSupplementalFallbacks(original)
	} else {
		err = s.protocol.PrepareOriginalDNS(original)
	}
	if err != nil {
		if errors.Is(err, service.ErrOriginalDNSSealed) {
			return 0, Busy
		}
		if errors.Is(err, net.ErrClosed) {
			return 0, Cancelled
		}
		return 0, NetworkFailure
	}
	return s.generation, OK
}
