package corelib

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/wtalioy/JustConnect/corelib/client"
	"github.com/wtalioy/JustConnect/corelib/client/atrust"
	"github.com/wtalioy/JustConnect/corelib/client/atrust/auth"
	"github.com/wtalioy/JustConnect/corelib/dial"
	"github.com/wtalioy/JustConnect/corelib/policy"
	"github.com/wtalioy/JustConnect/corelib/resolve"
	"github.com/wtalioy/JustConnect/corelib/service"
	"github.com/wtalioy/JustConnect/corelib/stack/gvisor"
	"github.com/wtalioy/JustConnect/corelib/underlay"
)

const DefaultDNSCacheTTL uint64 = 60
const DefaultSessionRefreshInterval = 5 * time.Minute
const DefaultNodeRefreshInterval = 5 * time.Minute

var ErrLocalProxyListen = errors.New("local SOCKS5 listener unavailable")
var ErrLocalHTTPListen = errors.New("local HTTP listener unavailable")

type Options struct {
	Client             atrust.ClientOptions
	Setup              atrust.SetupOptions
	Underlay           underlay.Options
	SOCKS              string
	HTTP               string
	SecondaryDNS       string
	DNSCacheTTL        uint64
	DisableRemoteDNS   bool
	DomainDNS          map[string]string
	KeepAliveMode      string
	KeepAliveURL       string
	QueryAuthMethods   bool
	LocalProxy         bool
	ProxyExportTargets []netip.AddrPort
	ProtectionPolicy   func() *policy.ProtectionPolicy
	OriginalDNS        *resolve.OriginalDNS
}

type Observer struct {
	Ready       func() error
	AuthMethods func([]auth.AuthInfo) error
	Resources   func(Resources)
}

// Resources borrows the session's parsed data read-only for the observer call.
type Resources struct {
	IPs                           []client.IPResource
	PrivateIPRanges               [][2]netip.Addr
	Domains                       client.DomainResources
	LoadProxyExport               func(context.Context) (client.DomainResources, map[string]string)
	DescribeRoute                 func(string, string, int, *policy.ProtectionPolicy) dial.RouteInfo
	DNSRecords                    map[string][]net.IP
	CampusDNS                     string
	CampusDNSEnabled              bool
	DomainDNSNames                []string
	UnderlayInterface             string
	OriginalAuthenticationAddress netip.Addr
	Listeners                     service.ListenerAddresses
}

// Session owns one protocol invocation; the ABI serializes starts and joins Run on stop.
// An injected dialer remains owned by its caller, as in atrust.ClientOptions.
type Session struct {
	options   Options
	listeners atomic.Pointer[service.Listeners]
	upstream  atomic.Pointer[sessionUpstream]
}

// AttachTUN takes device ownership only on success; Run closes it before returning.
func (s *Session) AttachTUN(device io.ReadWriteCloser, mtu uint32, publishDNSRoutes func(context.Context, []netip.Addr, bool) error) error {
	if listeners := s.listeners.Load(); listeners != nil {
		return listeners.AttachTUN(device, mtu, publishDNSRoutes)
	}
	return net.ErrClosed
}

func (s *Session) CampusDNSRecords() map[string][]string {
	if listeners := s.listeners.Load(); listeners != nil {
		return listeners.CampusDNSRecords()
	}
	return nil
}

func (s *Session) OriginalDNSRecords() map[string][]string {
	if listeners := s.listeners.Load(); listeners != nil {
		return listeners.OriginalDNSRecords()
	}
	return nil
}

func (s *Session) CanCaptureDNS(addresses []netip.Addr, current *policy.ProtectionPolicy) bool {
	listeners := s.listeners.Load()
	return listeners != nil && listeners.CanCaptureDNS(addresses, current)
}

func (s *Session) PrepareOriginalDNS(sources *resolve.OriginalDNS) error {
	if listeners := s.listeners.Load(); listeners != nil {
		return listeners.PrepareOriginalDNS(sources)
	}
	return net.ErrClosed
}

func (s *Session) ReplaceSupplementalFallbacks(sources *resolve.OriginalDNS) error {
	if listeners := s.listeners.Load(); listeners != nil {
		return listeners.ReplaceSupplementalFallbacks(sources)
	}
	return net.ErrClosed
}

func (s *Session) OriginalDNSListeners() map[string]string {
	if listeners := s.listeners.Load(); listeners != nil {
		return listeners.OriginalDNSListeners()
	}
	return nil
}

func (s *Session) ActiveTUNAddresses() []string {
	if listeners := s.listeners.Load(); listeners != nil {
		return listeners.ActiveTUNAddresses()
	}
	return nil
}

func NewSession(options Options) *Session {
	options.Setup.ClientData = bytes.Clone(options.Setup.ClientData)
	return &Session{options: options}
}

func (s *Session) Run(parent context.Context, observer Observer) (err error) {
	defer func() {
		if recover() != nil {
			err = &sessionError{stage: "core_session_panicked"}
		}
	}()
	ctx, cancel := context.WithCancel(parent)
	var ownedUnderlay *underlay.Dialer
	var vpn *atrust.Client
	var network *gvisor.Stack
	var resolver *resolve.Resolver
	var listeners *service.Listeners
	closing := func(step string, release func()) {
		defer release()
		if report := s.options.Client.Diagnostic; report != nil {
			report(step)
		}
	}
	// Stop transport before joining listeners. Each owner must release even if another panics.
	defer func() {
		if ownedUnderlay != nil {
			defer closing("closing_underlay", ownedUnderlay.Close)
		}
		if resolver != nil {
			defer closing("closing_resolver", resolver.Close)
		}
		if network != nil {
			defer closing("closing_stack", network.Close)
		}
		if listeners != nil {
			defer closing("closing_listeners", listeners.Close)
		}
		if vpn != nil {
			defer closing("closing_transport", vpn.Close)
		}
		cancel()
	}()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	options := s.options
	if options.Setup.ServerAddress == "" || options.Setup.ServerPort < 1 || options.Setup.ServerPort > 65535 || options.Setup.SessionRefreshInterval < 0 || options.Setup.BestNodesRefreshInterval < 0 || options.DNSCacheTTL > uint64((1<<63-1)/int64(time.Second)) {
		return errors.New("invalid_session_options")
	}
	if err := ValidateKeepAlive(options.KeepAliveMode, options.KeepAliveURL); err != nil {
		return err
	}
	var reservedSOCKS, reservedHTTP net.Listener
	if options.LocalProxy && !options.QueryAuthMethods {
		reservedSOCKS, err = service.ListenLoopback(ctx, options.SOCKS)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrLocalProxyListen, err)
		}
		defer func() {
			if reservedSOCKS != nil {
				_ = reservedSOCKS.Close()
			}
		}()
		if options.HTTP != "" {
			reservedHTTP, err = service.ListenLoopback(ctx, options.HTTP)
			if err != nil {
				return fmt.Errorf("%w: %w", ErrLocalHTTPListen, err)
			}
			defer func() {
				if reservedHTTP != nil {
					_ = reservedHTTP.Close()
				}
			}()
		}
	}
	clientOptions := options.Client
	if clientOptions.UnderlayDialer == nil {
		if options.Underlay.Diagnostic == nil {
			options.Underlay.Diagnostic = clientOptions.Diagnostic
		}
		ownedUnderlay, err = underlay.New(options.Underlay)
		if err != nil {
			return &sessionError{"underlay_failed", err}
		}
		clientOptions.UnderlayDialer = ownedUnderlay
	}
	vpn = atrust.NewClient(clientOptions)
	if options.QueryAuthMethods {
		methods, queryErr := vpn.GetAuthInfoList(ctx, options.Setup.ServerAddress, options.Setup.ServerPort)
		if queryErr != nil {
			return &sessionError{"auth_query_failed", queryErr}
		}
		if observer.AuthMethods != nil {
			return observer.AuthMethods(methods)
		}
		return nil
	}
	if clientOptions.Diagnostic != nil {
		if clientOptions.AllowUnverifiedNodes {
			clientOptions.Diagnostic("tls_node_verification_disabled")
		}
		clientOptions.Diagnostic("authentication_started")
	}
	if options.Setup.SessionRefreshInterval == 0 {
		options.Setup.SessionRefreshInterval = DefaultSessionRefreshInterval
	}
	if options.Setup.BestNodesRefreshInterval == 0 {
		options.Setup.BestNodesRefreshInterval = DefaultNodeRefreshInterval
	}
	trafficReady := make(chan struct{})
	var probe func(context.Context) (string, error)
	options.Setup.MaintainTraffic = func(ctx context.Context) {
		select {
		case <-ctx.Done():
			return
		case <-trafficReady:
		}
		result, err := probe(ctx)
		if ctx.Err() == nil && clientOptions.Observe != nil {
			clientOptions.Observe("traffic", result, err)
		}
	}
	if _, err = vpn.SetupContext(ctx, options.Setup); err != nil {
		return &sessionError{"setup_failed", err}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	network, err = gvisor.NewStack(vpn)
	if err != nil {
		return &sessionError{"stack_failed", err}
	}
	domains, err := vpn.DomainResources()
	if err != nil {
		return err
	}
	dnsResource, err := vpn.DNSResource()
	if err != nil {
		return err
	}
	ips, err := vpn.IPResources()
	if err != nil {
		return err
	}
	remoteDNS, _ := vpn.DNSServer()
	ttl := options.DNSCacheTTL
	if ttl == 0 {
		ttl = DefaultDNSCacheTTL
	}
	resolver = resolve.NewResolver(network, remoteDNS, options.SecondaryDNS, ttl, domains, dnsResource, !options.DisableRemoteDNS && remoteDNS != "")
	resolver.ProtectionPolicy = options.ProtectionPolicy
	resolver.OriginalDNS = options.OriginalDNS
	resolver.Diagnostic = clientOptions.Diagnostic

	dialer := dial.NewDialer(network, resolver, ips, options.LocalProxy)
	dialer.ProtectionPolicy = options.ProtectionPolicy
	dialer.OriginalAuthentication = originalAuthenticationOrigin(ctx, options.Setup.LoginMethod, clientOptions.TLSConfig, clientOptions.UnderlayDialer.DialContext)
	resolver.DomainDNS = options.DomainDNS
	resolver.DomainDNSDial = dialer.DialDomainDNS
	if ownedUnderlay != nil && !options.LocalProxy {
		upstream := &sessionUpstream{source: ownedUnderlay, gate: make(chan struct{}, 1)}
		dialer.Upstream = upstream.dialer
		s.upstream.Store(upstream)
		defer s.upstream.Store(nil)
	}
	if reservedSOCKS != nil {
		listeners, err = service.StartLocal(ctx, reservedSOCKS, reservedHTTP, dialer, clientOptions.Diagnostic)
		reservedSOCKS, reservedHTTP = nil, nil
	} else {
		listeners, err = service.NewListeners(ctx, options.SOCKS, options.HTTP, dialer, resolver)
	}
	if err != nil {
		return &sessionError{"listeners_failed", err}
	}
	s.listeners.Store(listeners)
	defer s.listeners.Store(nil)
	if observer.Resources != nil && options.LocalProxy {
		scoped, _ := dialer.CaptureIPResources()
		targetStatus := make(map[string]string, len(options.ProxyExportTargets))
		scoped = appendProxyExportTargets(scoped, dialer, options.ProxyExportTargets, targetStatus)
		observer.Resources(Resources{IPs: scoped, Domains: domains, DescribeRoute: dialer.DescribeRoute,
			LoadProxyExport: func(ctx context.Context) (client.DomainResources, map[string]string) {
				status := maps.Clone(targetStatus)
				permissions := proxyExportDomainDNS(ctx, resolver, ips, dialer.OriginalAuthentication.Address, status)
				return permissions, status
			},
			OriginalAuthenticationAddress: dialer.OriginalAuthentication.Address, Listeners: listeners.Addresses()})
	} else if observer.Resources != nil {
		var domainDNSNames []string
		for host := range options.DomainDNS {
			domainDNSNames = append(domainDNSNames, host)
		}
		slices.Sort(domainDNSNames)
		var interfaceName string
		if selected, ok := clientOptions.UnderlayDialer.(interface{ InterfaceName() string }); ok {
			interfaceName = selected.InterfaceName()
		}
		scopedIPs, privateRanges := dialer.CaptureIPResources()
		observer.Resources(Resources{IPs: scopedIPs, PrivateIPRanges: privateRanges, Domains: domains, DNSRecords: dnsResource, DescribeRoute: dialer.DescribeRoute,
			CampusDNS: remoteDNS, CampusDNSEnabled: !options.DisableRemoteDNS && remoteDNS != "", DomainDNSNames: domainDNSNames, UnderlayInterface: interfaceName,
			OriginalAuthenticationAddress: dialer.OriginalAuthentication.Address,
			Listeners:                     listeners.Addresses()})
	}
	var probeDNS net.IP
	if !options.DisableRemoteDNS && options.KeepAliveMode != "off" {
		probeDNS = authorizedDNS(remoteDNS, dialer)
	}
	campusProbe := dialer.CampusOnly()
	probe = func(ctx context.Context) (string, error) {
		return trafficProbe(ctx, options.KeepAliveMode, options.KeepAliveURL, probeDNS, campusProbe, resolver, clientOptions.TLSConfig)
	}
	close(trafficReady)
	if clientOptions.Observe != nil {
		result := "unknown"
		if options.KeepAliveMode == "off" {
			result = "disabled"
		} else if options.KeepAliveMode != "target" && probeDNS == nil {
			result = "unavailable"
		}
		clientOptions.Observe("traffic", result, nil)
	}
	select {
	case err = <-vpn.Errors():
		return err
	case err = <-network.Errors():
		return &sessionError{"stack_failed", err}
	case err = <-listeners.Errors():
		return &sessionError{"listeners_failed", err}
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	if clientOptions.Diagnostic != nil {
		clientOptions.Diagnostic("transport_connected")
	}
	if observer.Ready != nil {
		if err = observer.Ready(); err != nil {
			return err
		}
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err = <-vpn.Errors():
		return err
	case err = <-network.Errors():
		return &sessionError{"stack_failed", err}
	case err = <-listeners.Errors():
		return &sessionError{"listeners_failed", err}
	}
}
