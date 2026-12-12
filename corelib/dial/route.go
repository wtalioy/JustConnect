package dial

import (
	"context"
	"net/netip"

	"github.com/wtalioy/JustConnect/corelib/policy"
	"github.com/wtalioy/JustConnect/corelib/resolve"
)

// RouteInfo describes one rule match, never reachability. Do not return the requested name,
// its addresses, other grants or any origin information to the caller.
type RouteInfo struct {
	Grant      string `json:"grant"`
	DNS        string `json:"dns"`
	Protection string `json:"protection"`
	Record     string `json:"record,omitempty"`
}

func (d *Dialer) DescribeRoute(host, protocol string, port int, snapshot *policy.ProtectionPolicy) RouteInfo {
	info := RouteInfo{Grant: "unknown", DNS: "literal", Protection: "none"}
	address, err := netip.ParseAddr(host)
	literal := err == nil
	if !literal {
		if d.resolver == nil {
			info.DNS = "unavailable"
			return info
		}
		if snapshot != nil {
			if allowed, protected := snapshot.CampusNameAllowed(host); protected {
				if allowed {
					info.Protection = "campus"
				} else {
					info.Protection = "original"
				}
			}
		}
		name := d.resolver.DescribeName(host, d.alwaysUseVPN || info.Protection == "campus")
		if _, ok := matchDomainResourceForTunnel(name.Resources, protocol, port); ok {
			info.Grant = "domain"
		} else if len(name.Resources) > 0 {
			info.Grant = "other_port"
		}
		if info.Protection == "original" {
			info.DNS = "original"
			return info
		}
		info.DNS, info.Record, address = name.DNS, name.Record, name.Address
		if !address.IsValid() {
			return info
		}
	}
	address = address.Unmap()
	if address == d.OriginalAuthentication.Address && (literal || host == d.OriginalAuthentication.Name) {
		info.Protection = "sign_in"
		return info
	}
	if snapshot != nil && info.Protection != "campus" {
		if allowed, scope := snapshot.CampusAllowed(address); !allowed {
			info.Protection = "original"
		} else if scope.IsValid() {
			info.Protection = "campus"
		}
	}
	if !address.Is4() {
		info.Grant = "ipv6"
		return info
	}
	if !d.alwaysUseVPN && d.resolver != nil {
		ctx := context.WithValue(context.Background(), resolve.ContextKeyProtectionPolicy, snapshot)
		if original, err := d.resolver.OriginalDNSProtectedIP(ctx, address); original || err != nil {
			info.Protection = "original"
		}
		if literal {
			for _, bindings := range d.resolver.CampusResourcesForIP(ctx, address) {
				if _, ok := matchDomainResourceForTunnel(bindings, protocol, port); ok {
					info.Grant = "binding"
					return info
				}
			}
		}
	}
	if info.Grant == "domain" {
		return info
	}
	ip := address.AsSlice()
	if d.HasIPGrant(ip, protocol, port) {
		info.Grant = "ip"
		if !d.alwaysUseVPN && !address.IsPrivate() && d.resourceIndex != d.scopedIndex {
			if _, scoped := d.scopedIndex.Match(ip, protocol, port); !scoped {
				info.Grant = "broad"
			}
		}
	} else if info.Grant != "other_port" {
		info.Grant = "none"
	}
	return info
}
