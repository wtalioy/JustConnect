package corelib

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/wtalioy/JustConnect/corelib/client"
	"github.com/wtalioy/JustConnect/corelib/dial"
	"github.com/wtalioy/JustConnect/corelib/internal/ipresource"
	"github.com/wtalioy/JustConnect/corelib/policy"
	"github.com/wtalioy/JustConnect/corelib/resolve"
)

func appendProxyExportTargets(scoped []client.IPResource, dialer *dial.Dialer, targets []netip.AddrPort, status map[string]string) []client.IPResource {
	if len(targets) == 0 {
		return scoped
	}
	exported := append([]client.IPResource(nil), scoped...)
	index := ipresource.New(scoped)
	for _, target := range targets {
		address, port := target.Addr(), int(target.Port())
		ip := address.AsSlice()
		_, covered := index.Match(ip, "tcp", port)
		switch {
		case address == dialer.OriginalAuthentication.Address:
			status[target.String()] = "sign_in"
		case !dialer.HasIPGrant(ip, "tcp", port):
			status[target.String()] = "unauthorized"
		case covered:
			status[target.String()] = "covered"
		default:
			status[target.String()] = "included"
			exported = append(exported, client.IPResource{IPMin: ip, IPMax: ip, Protocol: "tcp", PortMin: port, PortMax: port})
		}
	}
	return exported
}

// A DNS override identifies an address, but the IP grants still decide which ports can use it.
func proxyExportDomainDNS(ctx context.Context, resolver *resolve.Resolver, ips []client.IPResource, authenticationAddress netip.Addr, status map[string]string) client.DomainResources {
	var aliases []string
	for name := range resolver.DomainDNS {
		if resolver.HasDomainGrant(name) {
			status[name] = "covered"
		} else {
			// Also covers names still waiting for a worker when the deadline expires.
			status[name] = "dns_unavailable"
			aliases = append(aliases, name)
		}
	}
	if len(aliases) == 0 {
		return nil
	}
	exported := make(client.DomainResources)
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	names := make(chan string)
	var workers sync.WaitGroup
	var mu sync.Mutex
	for range min(len(aliases), 8) {
		workers.Go(func() {
			for name := range names {
				permissions, reason := resolveExportPermissions(ctx, resolver, name, ips, authenticationAddress)
				mu.Lock()
				status[name] = reason
				if len(permissions) != 0 {
					exported[name] = permissions
				}
				mu.Unlock()
			}
		})
	}
send:
	for _, name := range aliases {
		select {
		case names <- name:
		case <-ctx.Done():
			break send
		}
	}
	close(names)
	workers.Wait()
	return exported
}

func resolveExportPermissions(ctx context.Context, resolver *resolve.Resolver, name string, ips []client.IPResource, authenticationAddress netip.Addr) ([]client.DomainResource, string) {
	resolved, ip, err := resolver.ResolveCampus(ctx, name, true)
	if errors.Is(err, policy.ErrProtectedTarget) {
		return nil, "protected"
	}
	if err != nil {
		return nil, "dns_unavailable"
	}
	if resolved.Value(resolve.ContextKeyDomainResource) != nil {
		return nil, "covered"
	}
	if ip.Equal(authenticationAddress.AsSlice()) {
		return nil, "sign_in"
	}
	number, ok := ipresource.IPv4Uint32(ip)
	if !ok {
		return nil, "dns_unavailable"
	}
	var permissions []client.DomainResource
	for _, grant := range ips {
		first, firstOK := ipresource.IPv4Uint32(grant.IPMin)
		last, lastOK := ipresource.IPv4Uint32(grant.IPMax)
		if firstOK && lastOK && first <= number && number <= last {
			permissions = append(permissions, client.DomainResource{Protocol: grant.Protocol, PortMin: grant.PortMin, PortMax: grant.PortMax})
		}
	}
	if len(permissions) == 0 {
		return nil, "unauthorized"
	}
	return permissions, "included"
}
