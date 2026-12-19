package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// NameRule describes a native namespace, not a server grant or a DNS server.
type NameRule struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// ValidDNSName accepts canonical namespace labels, including service labels but not IP literals.
func ValidDNSName(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	// IPv6 literals already fail the label checks.
	if name[0] >= '0' && name[0] <= '9' {
		if _, err := netip.ParseAddr(name); err == nil {
			return false
		}
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// DNSName holds a normalized query. Its zero value matches no namespace.
type DNSName struct{ host string }

func ParseDNSName(host string) DNSName {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if !ValidDNSName(host) {
		return DNSName{}
	}
	return DNSName{host}
}

func (name DNSName) Matches(r NameRule) bool {
	host := name.host
	if host == "" {
		return false
	}
	switch r.Kind {
	case "suffix":
		boundary := len(host) - len(r.Value) - 1
		return host == r.Value || (boundary >= 0 && host[boundary] == '.' && strings.HasSuffix(host, r.Value))
	case "exact":
		return host == r.Value
	case "prefix":
		return strings.HasPrefix(host, r.Value)
	case "single_label":
		return !strings.Contains(host, ".")
	}
	return false
}

func (r NameRule) Validate() error {
	switch r.Kind {
	case "suffix", "exact":
		if !ValidDNSName(r.Value) {
			return fmt.Errorf("invalid name rule")
		}
	case "prefix":
		if !ValidDNSName(r.Value) || strings.Contains(r.Value, ".") {
			return fmt.Errorf("invalid name prefix")
		}
	case "single_label":
		if r.Value != "" {
			return fmt.Errorf("invalid single-label rule")
		}
	default:
		return fmt.Errorf("unknown name rule")
	}
	return nil
}

func (p *ProtectionPolicy) setNames(names []NameRule, campus []string) error {
	if len(names) > 4096 || len(campus) > 4096 {
		return fmt.Errorf("too many name protection entries")
	}
	for i, r := range names {
		if err := r.Validate(); err != nil {
			return fmt.Errorf("%w at index %d", err, i)
		}
	}
	p.names = slices.Clone(names)
	p.campusNames = make(map[string]struct{}, len(campus))
	for i, name := range campus {
		if !ValidDNSName(name) {
			return fmt.Errorf("invalid campus name at index %d", i)
		}
		if _, protected := p.CampusNameAllowed(name); !protected {
			return fmt.Errorf("campus name outside protected namespaces at index %d", i)
		}
		p.campusNames[name] = struct{}{}
	}
	return nil
}

// CampusNameAllowed reports preference; exact campus exceptions still need server authorization.
func (p ProtectionPolicy) CampusNameAllowed(host string) (allowed, protected bool) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if !ValidDNSName(host) {
		if _, err := netip.ParseAddr(host); err == nil {
			return true, false
		}
		// Non-ASCII and malformed names must not bypass an installed namespace policy.
		return false, len(p.names) != 0
	}
	name := DNSName{host}
	for _, rule := range p.names {
		if name.Matches(rule) {
			_, chosen := p.campusNames[host]
			return chosen, true
		}
	}
	return true, false
}
