package resolve

import (
	"net/netip"
	"strings"

	"github.com/wtalioy/JustConnect/corelib/client"
)

type domainResourceEntry struct {
	domain    string
	resources []client.DomainResource
}

type domainResourceIndex map[string]*domainResourceEntry

func (r *Resolver) HasDomainGrant(host string) bool {
	return r.domainIndex.Contains(normalizeHostname(host))
}

func newDomainResourceIndex(resources client.DomainResources) domainResourceIndex {
	index := make(domainResourceIndex, len(resources))
	entries := make([]domainResourceEntry, len(resources))
	rules := make([]client.DomainResource, resources.RuleCount())
	for domain, domainResources := range resources {
		normalized := normalizeHostname(domain)
		if strings.HasPrefix(normalized, "*.") {
			normalized = normalized[1:]
		}
		if normalized == "" {
			continue
		}
		if entry := index[normalized]; entry != nil {
			entry.resources = append(entry.resources, domainResources...)
			continue
		}
		entry := &entries[len(index)]
		entry.domain = domain
		// Limit capacity so merging equivalent domains cannot overwrite a neighboring grant.
		if n := copy(rules, domainResources); n != 0 {
			entry.resources = rules[:n:n]
			rules = rules[n:]
		}
		index[normalized] = entry
	}
	return index
}

func (i domainResourceIndex) Match(host string) (string, []client.DomainResource, bool) {
	if len(i) == 0 {
		return "", nil, false
	}
	var local [4]*domainResourceEntry
	matches := local[:0]
	total := 0
	for entry := range i.matchingEntries(host) {
		matches = append(matches, entry)
		total += len(entry.resources)
	}
	if len(matches) == 0 {
		return "", nil, false
	}
	if len(matches) == 1 {
		return matches[0].domain, matches[0].resources, true
	}
	resources := make([]client.DomainResource, 0, total)
	for _, entry := range matches {
		resources = append(resources, entry.resources...)
	}
	return matches[0].domain, resources, true
}

func (i domainResourceIndex) Contains(host string) bool {
	for range i.matchingEntries(host) {
		return true
	}
	return false
}

func (i domainResourceIndex) matchingEntries(host string) func(func(*domainResourceEntry) bool) {
	return func(yield func(*domainResourceEntry) bool) {
		if len(i) == 0 {
			return
		}
		for host != "" {
			if entry := i[host]; entry != nil && !yield(entry) {
				return
			}
			// Include both sides of each label separator for ordinary and wildcard rules.
			if host[0] == '.' {
				host = host[1:]
			} else if dot := strings.IndexByte(host, '.'); dot >= 0 {
				host = host[dot:]
			} else {
				return
			}
		}
	}
}

type NameRoute struct {
	Resources   []client.DomainResource
	DNS, Record string
	Address     netip.Addr
}

// DescribeName only reads published records and live campus answers. In particular it
// neither selects a round-robin address nor starts a lookup for an override.
func (r *Resolver) DescribeName(host string, campusOnly bool) NameRoute {
	_, resources, matched := r.domainIndex.Match(host)
	result := NameRoute{Resources: resources, DNS: "unknown"}
	server, override := r.DomainDNS[host]
	switch {
	case override && server != "":
		result.DNS = "override"
	case !override && len(r.dnsResource[host]) != 0:
		result.DNS = "static"
	case override || matched || campusOnly:
		if !r.campusDNS.IsValid() || (!override && !r.useRemoteDNS) {
			result.DNS = "unavailable"
		} else if override {
			result.DNS = "gateway_rule"
		} else {
			result.DNS = "gateway"
		}
	}
	if ip, ok := r.getDNSCache(host, true); ok {
		result.Address, _ = netip.AddrFromSlice(ip)
		result.Record = "cache"
	} else if result.DNS == "static" {
		if ips := r.dnsResource[host]; len(ips) == 1 {
			result.Address, _ = netip.AddrFromSlice(ips[0])
			result.Record = "published"
		} else {
			result.Record = "multiple"
		}
	} else if matched {
		// System DNS answers live in the TUN binding table, separate from the proxy cache.
		result.Address, result.Record = r.boundAddress(host)
	}
	return result
}
