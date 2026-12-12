package bridge

import (
	"context"
	"encoding/json"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/wtalioy/JustConnect/corelib"
	"github.com/wtalioy/JustConnect/corelib/client"
	"github.com/wtalioy/JustConnect/corelib/dial"
	"github.com/wtalioy/JustConnect/corelib/policy"
	"github.com/wtalioy/JustConnect/corelib/service"
)

type resourcePermission struct {
	Protocol string `json:"protocol"`
	PortMin  int    `json:"port_min"`
	PortMax  int    `json:"port_max"`
}

type ipResource struct {
	IPMin string `json:"ip_min"`
	IPMax string `json:"ip_max"`
	resourcePermission
}

type resourceSnapshot struct {
	IPs                           []ipResource                    `json:"ip_resources"`
	PrivateIPRanges               [][2]netip.Addr                 `json:"private_ip_ranges,omitempty"`
	Domains                       map[string][]resourcePermission `json:"domain_resources"`
	DomainDNSPermissions          map[string][]resourcePermission `json:"domain_dns_permissions,omitempty"`
	ProxyExportStatus             map[string]string               `json:"proxy_export_status,omitempty"`
	DNSRecords                    map[string][]string             `json:"dns_records"`
	CampusDNS                     string                          `json:"campus_dns"`
	CampusDNSEnabled              bool                            `json:"campus_dns_enabled"`
	DomainDNSNames                []string                        `json:"domain_dns_names,omitempty"`
	UnderlayInterface             string                          `json:"underlay_interface"`
	OriginalAuthenticationAddress string                          `json:"original_authentication_address,omitempty"`
	Listeners                     service.ListenerAddresses       `json:"listeners"`
	ActiveTUNAddresses            []string                        `json:"active_tun_addresses,omitempty"`
	OriginalDNSRecords            map[string][]string             `json:"original_dns_records,omitempty"`
	OriginalDNSListeners          map[string]string               `json:"original_dns_listeners,omitempty"`
}

type resourcesEnvelope struct {
	SchemaVersion int              `json:"schema_version"`
	Generation    uint64           `json:"generation,string"`
	Resources     resourceSnapshot `json:"resources"`
}

type resourceActivity struct {
	active    []string
	campus    map[string][]string
	original  map[string][]string
	listeners map[string]string
}

func (a resourceActivity) equal(b resourceActivity) bool {
	return slices.Equal(a.active, b.active) &&
		maps.EqualFunc(a.campus, b.campus, slices.Equal[[]string]) &&
		maps.EqualFunc(a.original, b.original, slices.Equal[[]string]) &&
		maps.Equal(a.listeners, b.listeners)
}

type publishedResources struct {
	// Rules are immutable. Only the last encoded view is retained.
	base            resourcesEnvelope
	activity        resourceActivity
	data            []byte
	loadProxyExport func(context.Context) (client.DomainResources, map[string]string)
	describeRoute   func(string, string, int, *policy.ProtectionPolicy) dial.RouteInfo
}

func encodeResources(snapshot resourcesEnvelope) ([]byte, Status) {
	data, err := json.Marshal(snapshot)
	if err != nil {
		return nil, Internal
	}
	if len(data) > MaxOutput {
		return nil, Limit
	}
	return data, OK
}

func copyPermissions(destination map[string][]resourcePermission, source client.DomainResources) {
	for domain, rows := range source {
		permissions := make([]resourcePermission, len(rows))
		for i, row := range rows {
			permissions[i] = resourcePermission{row.Protocol, row.PortMin, row.PortMax}
		}
		destination[domain] = permissions
	}
}

func (s *Session) setResources(resources corelib.Resources) Status {
	s.mu.Lock()
	generation := s.generation
	if !s.running || s.stopping {
		s.mu.Unlock()
		return Cancelled
	}
	s.mu.Unlock()
	snapshot := resourceSnapshot{
		IPs:               make([]ipResource, len(resources.IPs)),
		PrivateIPRanges:   slices.Clone(resources.PrivateIPRanges),
		Domains:           make(map[string][]resourcePermission, len(resources.Domains)),
		DNSRecords:        make(map[string][]string, len(resources.DNSRecords)),
		CampusDNS:         resources.CampusDNS,
		CampusDNSEnabled:  resources.CampusDNSEnabled,
		DomainDNSNames:    slices.Clone(resources.DomainDNSNames),
		UnderlayInterface: resources.UnderlayInterface,
		Listeners:         resources.Listeners,
	}
	if resources.OriginalAuthenticationAddress.IsValid() {
		snapshot.OriginalAuthenticationAddress = resources.OriginalAuthenticationAddress.String()
	}
	for i, row := range resources.IPs {
		snapshot.IPs[i] = ipResource{row.IPMin.String(), row.IPMax.String(), resourcePermission{row.Protocol, row.PortMin, row.PortMax}}
	}
	copyPermissions(snapshot.Domains, resources.Domains)
	for domain, addresses := range resources.DNSRecords {
		values := make([]string, len(addresses))
		for i, address := range addresses {
			values[i] = address.String()
		}
		snapshot.DNSRecords[domain] = values
	}
	base := resourcesEnvelope{ABIVersion, generation, snapshot}
	data, status := encodeResources(base)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running || s.stopping || s.generation != generation {
		return Cancelled
	}
	s.resourcesStatus = status
	s.resources = nil
	if status == OK {
		s.resources = &publishedResources{base: base, data: data, loadProxyExport: resources.LoadProxyExport, describeRoute: resources.DescribeRoute}
	}
	return status
}

// The caller holds s.mu.
func (s *Session) resourceState(generation uint64) Status {
	if s.destroyed {
		return InvalidHandle
	}
	if !s.running || s.stopping || s.generation != generation {
		return StaleRequest
	}
	if !s.resourceOperation {
		return Unsupported
	}
	return s.resourcesStatus
}

// DescribeRoute must not invoke loadProxyExport: exporting can start DNS lookups.
func (e *Engine) DescribeRoute(handle uint64, input []byte) ([]byte, Status) {
	var request struct {
		SchemaVersion int    `json:"schema_version"`
		Generation    uint64 `json:"generation,string"`
		Host          string `json:"host"`
		Protocol      string `json:"protocol"`
		Port          uint16 `json:"port"`
	}
	if !decode(input, &request) || request.SchemaVersion != ABIVersion || request.Generation == 0 ||
		request.Port == 0 || (request.Protocol != "tcp" && request.Protocol != "udp") {
		return nil, InvalidArgument
	}
	host := strings.TrimSuffix(request.Host, ".")
	if !validHost(host) {
		return nil, InvalidArgument
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" || host != request.Host {
			return nil, InvalidArgument
		}
	} else if strings.Trim(host, ".0123456789") == "" {
		return nil, InvalidArgument
	}
	s := e.lookup(handle)
	if s == nil {
		return nil, InvalidHandle
	}
	s.mu.Lock()
	if status := s.resourceState(request.Generation); status != OK {
		s.mu.Unlock()
		return nil, status
	}
	published, protection := s.resources, s.policy
	s.mu.Unlock()
	if published.describeRoute == nil {
		return nil, Unsupported
	}
	info := published.describeRoute(strings.ToLower(host), request.Protocol, int(request.Port), protection)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resourceState(request.Generation) != OK || s.resources != published || s.policy != protection {
		return nil, StaleRequest
	}
	data, err := json.Marshal(struct {
		SchemaVersion int    `json:"schema_version"`
		Generation    uint64 `json:"generation,string"`
		dial.RouteInfo
	}{ABIVersion, request.Generation, info})
	if err != nil || len(data) > MaxOutput {
		return nil, Internal
	}
	return data, OK
}

// CopyResources reports the required size without touching a short destination.
func (e *Engine) CopyResources(handle, generation uint64, dst []byte) (int, Status) {
	if generation == 0 {
		return 0, InvalidArgument
	}
	s := e.lookup(handle)
	if s == nil {
		return 0, InvalidHandle
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if status := s.resourceState(generation); status != OK {
		return 0, status
	}
	published := s.resources
	if published.loadProxyExport != nil {
		// A DNS lookup can read the current protection policy and must allow Stop to cancel it.
		ctx := s.ctx
		permissions, results := func() (client.DomainResources, map[string]string) {
			s.mu.Unlock()
			defer s.mu.Lock()
			return published.loadProxyExport(ctx)
		}()
		if s.destroyed || s.stopping || s.resources != published {
			return 0, StaleRequest
		}
		if len(permissions) == 0 && len(results) == 0 {
			return copySnapshot(dst, published.data)
		}
		view := published.base
		view.Resources.ProxyExportStatus = results
		view.Resources.DomainDNSPermissions = make(map[string][]resourcePermission, len(permissions))
		copyPermissions(view.Resources.DomainDNSPermissions, permissions)
		data, status := encodeResources(view)
		if status != OK {
			return 0, status
		}
		return copySnapshot(dst, data)
	}
	var activity resourceActivity
	if s.captureOperation && s.protocol != nil {
		// A publication hold ends only after its DNS binding exists; read the hold side first.
		activity = resourceActivity{
			active:    s.protocol.ActiveTUNAddresses(),
			campus:    s.protocol.CampusDNSRecords(),
			original:  s.protocol.OriginalDNSRecords(),
			listeners: s.protocol.OriginalDNSListeners(),
		}
	}
	data, status := published.snapshot(activity)
	if status != OK {
		return 0, status
	}
	return copySnapshot(dst, data)
}

func copySnapshot(dst, data []byte) (int, Status) {
	if len(dst) < len(data) {
		return len(data), BufferTooSmall
	}
	return copy(dst, data), OK
}

func (r *publishedResources) snapshot(activity resourceActivity) ([]byte, Status) {
	if r.activity.equal(activity) {
		return r.data, OK
	}
	view := r.base
	view.Resources.ActiveTUNAddresses = activity.active
	view.Resources.OriginalDNSRecords = activity.original
	view.Resources.OriginalDNSListeners = activity.listeners
	if len(activity.campus) != 0 {
		view.Resources.DNSRecords = maps.Clone(view.Resources.DNSRecords)
		for host, addresses := range activity.campus {
			merged := slices.Clone(view.Resources.DNSRecords[host])
			for _, address := range addresses {
				if !slices.Contains(merged, address) {
					merged = append(merged, address)
				}
			}
			slices.Sort(merged)
			view.Resources.DNSRecords[host] = merged
		}
	}
	data, status := encodeResources(view)
	if status != OK {
		return nil, status
	}
	r.data, r.activity = data, activity
	return data, OK
}
