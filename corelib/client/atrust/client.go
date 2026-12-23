package atrust

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wtalioy/JustConnect/corelib/client"
	"github.com/wtalioy/JustConnect/corelib/client/atrust/auth"
	"github.com/wtalioy/JustConnect/corelib/client/authchallenge"
	"github.com/wtalioy/JustConnect/corelib/internal/ipresource"
)

type SessionOptions struct {
	Username string
	SID      string
	DeviceID string
	SignKey  string
}

type ClientOptions struct {
	Session              SessionOptions
	UnderlayDialer       client.UnderlayDialer
	TLSConfig            *tls.Config
	AllowUnverifiedNodes bool
	Language             string
	Diagnostic           func(string)
	Observe              func(stage, result string, cause error)
}

type SetupOptions struct {
	AuthID                   string
	AuthSubType              string
	ServerAddress            string
	ServerPort               int
	LoginMethod              auth.LoginMethod
	TOTPSecret               string
	ClientData               []byte
	BestNodesRefreshInterval time.Duration
	ChallengeHandler         authchallenge.Handler
	SessionRefreshInterval   time.Duration
	SaveClientData           func([]byte) error
	ClientDataInvalidated    func()
	MaintainTraffic          func(context.Context)
}

type Client struct {
	Username     string
	SID          string
	DeviceID     string
	ConnectionID string
	SignKey      string

	setupMu      sync.Mutex
	setupStarted bool
	authSession  *auth.Session
	workers      sync.WaitGroup
	failures     chan error
	failureOnce  sync.Once
	language     string
	diagnostic   func(string)
	observe      func(string, string, error)
	sessionMu    sync.RWMutex
	sessionErr   error
	refreshDone  chan struct{}

	serverAddress   string
	ipResources     []client.IPResource
	resourceIndex   *ipresource.Index
	domainResources client.DomainResources

	dnsResource map[string][]net.IP
	dnsServer   string
	dnsServers  []string

	MajorNodeGroup   string
	NodeGroups       map[string]NodeGroup
	BestNodes        map[string]string
	BestNodesRWMutex sync.RWMutex

	ipMu sync.RWMutex
	ip   net.IP // Client IP

	ipUpdateMu      sync.RWMutex
	ipUpdateHandler func(net.IP) error

	l3Tunnel   *L3Tunnel
	l3TunnelMu sync.Mutex
	tcpMu      sync.Mutex
	tcpConns   map[*tcpTunnelConn]struct{}

	lifecycleCtx         context.Context
	lifecycleCancel      context.CancelFunc
	closeOnce            sync.Once
	underlayDialer       client.UnderlayDialer
	tlsPolicy            *tls.Config
	nodeTLSPolicy        *tls.Config
	tunnelTLSPolicy      *tls.Config
	tcpTunnelZeroRTT     bool
	invalidateClientData func()
}

func NewClient(options ClientOptions) *Client {
	lifecycleCtx, lifecycleCancel := context.WithCancel(context.Background())
	policy := tlsConfig(options.TLSConfig)
	nodePolicy := policy.Clone()
	nodePolicy.InsecureSkipVerify = policy.InsecureSkipVerify || options.AllowUnverifiedNodes
	tunnelPolicy := nodePolicy.Clone()
	tunnelPolicy.SessionTicketsDisabled = true
	return &Client{
		Username:        options.Session.Username,
		SID:             options.Session.SID,
		DeviceID:        options.Session.DeviceID,
		SignKey:         options.Session.SignKey,
		underlayDialer:  options.UnderlayDialer,
		tlsPolicy:       policy,
		nodeTLSPolicy:   nodePolicy,
		tunnelTLSPolicy: tunnelPolicy,
		language:        options.Language,
		diagnostic:      options.Diagnostic,
		observe:         options.Observe,
		failures:        make(chan error, 1),
		lifecycleCtx:    lifecycleCtx,
		lifecycleCancel: lifecycleCancel,
	}
}

func (c *Client) Close() {
	c.closeOnce.Do(func() {
		c.lifecycleCancel()
		c.setupMu.Lock()
		defer c.setupMu.Unlock()
		c.workers.Wait()
		c.tcpMu.Lock()
		connections := make([]*tcpTunnelConn, 0, len(c.tcpConns))
		for conn := range c.tcpConns {
			connections = append(connections, conn)
		}
		c.tcpMu.Unlock()
		timedOut := closeTunnels(connections, func(conn *tcpTunnelConn) *tls.Conn {
			secure, _ := conn.tlsConn.(*tls.Conn)
			return secure
		})
		if timedOut && c.diagnostic != nil {
			defer c.diagnostic("tcp_close_timeout")
		}
		if c.authSession != nil {
			c.authSession.Close()
		}
		c.l3TunnelMu.Lock()
		tunnel := c.l3Tunnel
		c.l3TunnelMu.Unlock()
		if tunnel != nil {
			tunnel.Close()
		}
	})
}

func (c *Client) IP() (net.IP, error) {
	c.ipMu.RLock()
	defer c.ipMu.RUnlock()
	if c.ip == nil {
		return nil, errors.New("IP not available")
	}

	return append(net.IP(nil), c.ip.To4()...), nil
}

func (c *Client) setIP(ip net.IP) {
	c.ipMu.Lock()
	c.ip = append(net.IP(nil), ip...)
	c.ipMu.Unlock()
}

func (c *Client) SetIPUpdateHandler(handler func(net.IP) error) {
	c.ipUpdateMu.Lock()
	c.ipUpdateHandler = handler
	c.ipUpdateMu.Unlock()
}

func (c *Client) applyIPUpdate(ip net.IP) error {
	c.ipUpdateMu.RLock()
	handler := c.ipUpdateHandler
	c.ipUpdateMu.RUnlock()
	if handler == nil {
		return errors.New("network stack does not support virtual IP updates")
	}
	return handler(append(net.IP(nil), ip...))
}

func (c *Client) IPResources() ([]client.IPResource, error) {
	if c.ipResources == nil {
		return nil, errors.New("IP resources not available")
	}

	return c.ipResources, nil
}

func (c *Client) DomainResources() (client.DomainResources, error) {
	if c.domainResources == nil {
		return nil, errors.New("domain resources not available")
	}

	return c.domainResources, nil
}

func (c *Client) DNSResource() (map[string][]net.IP, error) {
	if c.dnsResource == nil {
		return nil, errors.New("DNS resource not available")
	}

	return c.dnsResource, nil
}

func (c *Client) DNSServer() (string, error) {
	if c.dnsServer == "" {
		return "", errors.New("DNS server not available")
	}

	return c.dnsServer, nil
}

func (c *Client) DNSServers() ([]string, error) {
	if len(c.dnsServers) == 0 {
		return nil, errors.New("DNS servers not available")
	}
	return append([]string(nil), c.dnsServers...), nil
}

func randHex(n int) string {
	numBytes := (n + 1) / 2
	b := make([]byte, numBytes)
	_, _ = rand.Read(b)
	return strings.ToUpper(hex.EncodeToString(b)[:n])
}

func (c *Client) GetAuthInfoList(ctx context.Context, serverAddress string, serverPort int) ([]auth.AuthInfo, error) {
	if c.underlayDialer == nil {
		return nil, errors.New("underlay dialer is required")
	}
	queryCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.lifecycleCtx, cancel)
	defer func() { stop(); cancel() }()
	if c.lifecycleCtx.Err() != nil {
		cancel()
	}
	sess := auth.NewSessionContext(queryCtx, net.JoinHostPort(serverAddress, fmt.Sprint(serverPort)), c.tlsPolicy, c.underlayDialer.DialContext)
	defer sess.Close()
	sess.Language = c.language
	sess.Diagnostic = c.diagnostic
	return sess.GetAuthInfoList()
}

func (c *Client) CanUseTCPTunnel() bool {
	return true
}

func (c *Client) NewL3Conn() (io.ReadWriteCloser, error) {
	c.l3TunnelMu.Lock()
	tunnel := c.l3Tunnel
	c.l3TunnelMu.Unlock()
	if tunnel == nil {
		return nil, errors.New("L3 tunnel not initialized")
	}
	return tunnel.NewL3Conn()
}

func (c *Client) SetupContext(ctx context.Context, options SetupOptions) (_ []byte, err error) {
	c.setupMu.Lock()
	defer c.setupMu.Unlock()
	if c.lifecycleCtx.Err() != nil {
		return nil, context.Canceled
	}
	if c.setupStarted {
		return nil, errors.New("client setup already attempted")
	}
	c.setupStarted = true
	setupCtx, cancelSetup := context.WithCancel(ctx)
	defer cancelSetup()
	stopLifecycleCancellation := context.AfterFunc(c.lifecycleCtx, cancelSetup)
	defer stopLifecycleCancellation()
	if err := setupCtx.Err(); err != nil {
		return nil, err
	}
	if c.underlayDialer == nil {
		return nil, errors.New("underlay dialer is required")
	}
	c.serverAddress = options.ServerAddress
	stage := "manifest"
	defer func() {
		if c.diagnostic == nil || err == nil || errors.Is(err, context.Canceled) {
			return
		}
		var certificate *tls.CertificateVerificationError
		if errors.As(err, &certificate) {
			if stage == "manifest" || stage == "restore" {
				stage = "authentication"
			}
			c.diagnostic("tls_" + stage + "_failed")
		} else {
			c.diagnostic("setup_" + stage + "_failed")
		}
	}()

	authServerHost := net.JoinHostPort(options.ServerAddress, fmt.Sprint(options.ServerPort))
	expectedAccount := c.Username
	if expectedAccount == "" {
		switch method := options.LoginMethod.(type) {
		case auth.PasswordLogin:
			expectedAccount = method.Username
		case *auth.PasswordLogin:
			expectedAccount = method.Username
		}
	}
	clientAuthData, restore := cachedClientData(options.ClientData, cacheIdentity(options, authServerHost, expectedAccount))
	c.invalidateClientData = options.ClientDataInvalidated
	invalidated := false
	invalidate := func() {
		if !invalidated {
			invalidated = true
			if c.invalidateClientData != nil {
				c.invalidateClientData()
			}
		}
	}
	defer func() {
		if errors.Is(err, auth.ErrSessionInvalid) {
			invalidate()
		}
	}()
	if len(options.ClientData) != 0 && !restore {
		invalidate()
	}
	initialDeviceID := c.DeviceID

	sess := auth.NewSessionContext(setupCtx, authServerHost, c.tlsPolicy, c.underlayDialer.DialContext)
	c.authSession = sess
	sess.Diagnostic = c.diagnostic
	sess.Language = c.language
	success := false
	defer func() {
		if !success {
			sess.Close()
			if c.l3Tunnel != nil {
				c.l3Tunnel.Close()
			}
		}
	}()
	serverVersionInfo, manifestErr := sess.ServerVersionInfo()
	if err := setupCtx.Err(); err != nil {
		return nil, err
	}
	serverVersionInfo, err = resolveServerVersionInfo(clientAuthData.ServerVersionInfo, serverVersionInfo, manifestErr)
	if err != nil {
		return nil, err
	}
	if manifestErr != nil && c.diagnostic != nil {
		c.diagnostic("manifest_cached")
	}
	parsedServerVersion, err := auth.ParseServerVersionInfo(serverVersionInfo)
	if err != nil {
		return nil, err
	}
	clientAuthData.ServerVersionInfo, err = json.Marshal(parsedServerVersion)
	if err != nil {
		return nil, err
	}
	c.tcpTunnelZeroRTT = parsedServerVersion.TCPTunnelZeroRTT()

	var loginResult auth.LoginResult
	if restore {
		stage = "restore"
		c.report("restore", "running", nil)
		c.DeviceID = clientAuthData.DeviceID
		loginResult, err = sess.Login(nil, auth.LoginOptions{DeviceID: c.DeviceID, Cookies: clientAuthData.Cookies})
		if err == nil && loginResult.Username != expectedAccount {
			err = &operationFailure{auth.ErrSessionInvalid, "account_mismatch"}
		}
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				c.report("restore", "failed", err)
			}
			if !errors.Is(err, auth.ErrSessionInvalid) {
				return nil, err
			}
			invalidate()
			restore = false
			sess.Close()
			sess = auth.NewSessionContext(setupCtx, authServerHost, c.tlsPolicy, c.underlayDialer.DialContext)
			c.authSession = sess
			sess.Diagnostic, sess.Language = c.diagnostic, c.language
		}
	}
	if !restore {
		stage = "authentication"
		c.report("authentication", "running", nil)
		c.DeviceID = initialDeviceID
		if c.DeviceID == "" {
			c.DeviceID = strings.ToLower(randHex(32))
		}
		loginResult, err = sess.Login(options.LoginMethod, auth.LoginOptions{
			AuthID: options.AuthID, SubType: options.AuthSubType, DeviceID: c.DeviceID,
			TOTPSecret: options.TOTPSecret, ChallengeHandler: options.ChallengeHandler,
		})
		if err != nil {
			if errors.Is(err, auth.ErrSignInRejected) {
				c.report("authentication", "failed", err)
			}
			return nil, err
		}
	}
	c.ConnectionID = buildConnectionID(c.DeviceID)
	c.SignKey = randHex(64)
	c.Username = loginResult.Username
	clientAuthData.Identity = cacheIdentity(options, authServerHost, c.Username)
	clientAuthData.DeviceID = c.DeviceID
	var authData []byte
	publishAuthentication := func(snapshot auth.LoginResult) error {
		// Only the gateway cookies can change between login and resource discovery.
		if authData != nil && slices.Equal(clientAuthData.Cookies, snapshot.Cookies) {
			return nil
		}
		c.setSessionSID(snapshot.SID, nil)
		clientAuthData.Cookies = snapshot.Cookies
		data, err := json.Marshal(clientAuthData)
		if err != nil {
			return fmt.Errorf("failed to marshal client data: %w", err)
		}
		authData = data
		if options.SaveClientData != nil {
			if err := options.SaveClientData(authData); err != nil {
				return fmt.Errorf("failed to save client data: %w", err)
			}
		}
		return nil
	}
	if err := setupCtx.Err(); err != nil {
		return nil, err
	}
	if restore {
		c.report("restore", "succeeded", nil)
	} else {
		c.report("authentication", "succeeded", nil)
	}
	// Verified authentication survives resource or tunnel setup failures.
	if err := publishAuthentication(loginResult); err != nil {
		return nil, err
	}
	stage = "resources"
	resourceData, err := sess.ClientResource()
	if err != nil {
		return nil, err
	}
	if err := c.parseResource(resourceData); err != nil {
		return nil, err
	}
	// A successful resource response may replace cookies needed by the tunnels.
	snapshot, err := sess.Snapshot()
	if err != nil {
		return nil, err
	}
	if err := publishAuthentication(snapshot); err != nil {
		return nil, err
	}

	stage = "node_probe"
	c.BestNodes, err = getBestNodes(setupCtx, c.NodeGroups, c.underlayDialer.DialContext, c.nodeTLSPolicy)
	if err != nil {
		return nil, err
	}
	if err := setupCtx.Err(); err != nil {
		return nil, err
	}

	stage = "ip_tunnel"
	err = c.getIP(setupCtx)
	if err != nil {
		return nil, err
	}
	c.underlayDialer.ExcludeIP(c.ip)

	if err := setupCtx.Err(); err != nil {
		return nil, err
	}
	l3Tunnel, err := NewL3Tunnel(c)
	if err != nil {
		return nil, fmt.Errorf("failed to create L3 tunnel: %w", err)
	}
	c.l3TunnelMu.Lock()
	c.l3Tunnel = l3Tunnel
	c.l3TunnelMu.Unlock()
	sess.SetContext(c.lifecycleCtx)
	if options.SessionRefreshInterval > 0 {
		c.startSessionRefresh(sess.Refresh, clientAuthData, options.SaveClientData, options.SessionRefreshInterval, options.MaintainTraffic)
	}

	if options.BestNodesRefreshInterval > 0 {
		c.startWorker(func() { c.updateBestNodes(c.lifecycleCtx, options.BestNodesRefreshInterval) })
	}

	success = true
	return authData, nil
}

func resolveServerVersionInfo(cached, fetched []byte, fetchErr error) ([]byte, error) {
	if fetchErr == nil {
		return fetched, nil
	}
	if len(cached) == 0 {
		return nil, fmt.Errorf("failed to acquire aTrust server manifest: %w", fetchErr)
	}
	return cached, nil
}

func buildConnectionID(deviceID string) string {
	sum := md5.Sum([]byte(deviceID))
	return fmt.Sprintf("%X-%d", sum, time.Now().UnixMicro())
}
