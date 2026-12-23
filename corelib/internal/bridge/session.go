package bridge

import (
	"context"
	"encoding/json"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wtalioy/JustConnect/corelib"
	"github.com/wtalioy/JustConnect/corelib/policy"
)

// Runner returns only after its resources and goroutines have stopped.
type Runner func(context.Context, Config, *Session) Status

type Engine struct {
	mu      sync.Mutex
	next    uint64
	handles map[uint64]*Session
	active  *Session
	run     Runner
}

func New(run Runner) *Engine {
	if run == nil {
		// A transport-only engine has no protocol runner.
		run = func(context.Context, Config, *Session) Status { return Unsupported }
	}
	return &Engine{handles: make(map[uint64]*Session), run: run}
}

type event struct {
	SchemaVersion int                  `json:"schema_version"`
	Generation    uint64               `json:"generation,string"`
	Sequence      uint64               `json:"sequence,string"`
	Type          string               `json:"type"`
	State         string               `json:"state,omitempty"`
	Status        Status               `json:"status"`
	Message       string               `json:"message,omitempty"`
	Cleanup       []string             `json:"cleanup,omitempty"`
	Code          string               `json:"code,omitempty"`
	RequestID     uint64               `json:"request_id,omitempty,string"`
	Challenge     *Challenge           `json:"challenge,omitempty"`
	Methods       []AuthMethod         `json:"methods,omitempty"`
	Action        string               `json:"action,omitempty"`
	Cache         *AuthenticationCache `json:"cache,omitempty"`
	Stage         string               `json:"stage,omitempty"`
	Result        string               `json:"result,omitempty"`
	ObservedAt    string               `json:"observed_at,omitempty"`
	Exclude       bool                 `json:"exclude,omitempty"`
	Addresses     []string             `json:"addresses,omitempty"`
}

type AuthenticationCache struct {
	Account string `json:"account"`
	Data    []byte `json:"data"`
}

type queued struct {
	data           []byte
	request        uint64
	diagnostic     bool
	authentication bool
	failed         bool
	cacheAction    string
	stage          string
}

type pending struct {
	id        uint64
	ctx       context.Context
	challenge Challenge
	delivered bool
	response  chan Response
}

type Session struct {
	mu                sync.Mutex
	dnsRoutes         *pendingDNSRoutes
	dnsRouteGate      chan struct{}
	protocol          *corelib.Session
	generation        uint64
	sequence          uint64
	nextRequest       uint64
	running           bool
	ctx               context.Context
	unreadAuth        bool
	ready             bool
	destroying        bool
	destroyed         bool
	cancel            context.CancelFunc
	done              chan struct{}
	changed           chan struct{}
	readWake          chan struct{}
	queue             []queued
	diagnostics       int
	cleanup           []string
	cleanupStep       string
	failureDetail     string
	auth              *pending
	policy            *policy.ProtectionPolicy
	policyRevision    uint64
	captureOperation  bool
	resourceOperation bool
	coexistence       []byte
	resources         *publishedResources
	resourcesStatus   Status
}

// The run remains owned through cleanup, but cancellation closes admission immediately.
func (s *Session) accepting() bool { return s.running && s.ctx.Err() == nil }

// On success the caller owns s.mu until it finishes using this generation.
func (e *Engine) lockRequest(handle, generation uint64) (*Session, Status) {
	s := e.lookup(handle)
	if s == nil {
		return nil, InvalidHandle
	}
	s.mu.Lock()
	if s.destroyed {
		s.mu.Unlock()
		return nil, InvalidHandle
	}
	if !s.accepting() || s.generation != generation {
		s.mu.Unlock()
		return nil, StaleRequest
	}
	return s, OK
}

func (s *Session) captureReady() Status {
	if !s.captureOperation {
		return Unsupported
	}
	if !s.ready {
		return Busy
	}
	if s.protocol == nil {
		return Unsupported
	}
	return OK
}

func (s *Session) changes() <-chan struct{} {
	if s.changed == nil {
		s.changed = make(chan struct{})
	}
	return s.changed
}

func (s *Session) notify() {
	if s.changed != nil {
		close(s.changed)
		s.changed = nil
	}
}

// State, authentication, terminal and at most two cache events use reserved slots.
func (s *Session) push(e event) Status {
	s.sequence++
	e.SchemaVersion, e.Generation, e.Sequence = ABIVersion, s.generation, s.sequence
	data, err := json.Marshal(e)
	if err != nil || len(data) > MaxOutput {
		s.sequence--
		return Limit
	}
	s.queue = append(s.queue, queued{
		data: data, request: e.RequestID, diagnostic: e.Type == "diagnostic",
		authentication: e.Type == "authentication", cacheAction: e.Action,
		stage: e.Stage, failed: e.observationFailed(),
	})
	s.notify()
	return OK
}

func (e *Engine) Create(abi uint32) (uint64, Status) {
	if abi != ABIVersion {
		return 0, ABIMismatch
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.handles) >= MaxHandles || e.next == math.MaxUint64 {
		return 0, Limit
	}
	e.next++
	ctx, cancel := context.WithCancel(context.Background())
	e.handles[e.next] = &Session{ctx: ctx, cancel: cancel, dnsRouteGate: make(chan struct{}, 1)}
	return e.next, OK
}

func (e *Engine) lookup(handle uint64) *Session {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.handles[handle]
}

func (e *Engine) Start(handle uint64, input []byte) (uint64, Status) {
	config, status := ParseConfig(input)
	if status != OK {
		return 0, status
	}
	s := e.lookup(handle)
	if s == nil {
		return 0, InvalidHandle
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if s.destroyed {
		return 0, InvalidHandle
	}
	if e.active != nil || s.destroying || len(s.queue) != 0 {
		return 0, Busy
	}
	if s.generation == math.MaxUint64 {
		return 0, Limit
	}
	if s.ctx.Err() != nil {
		s.ctx, s.cancel = context.WithCancel(context.Background())
	}
	s.generation++
	s.sequence = 0
	s.running, s.ready = true, false
	s.done = make(chan struct{})
	s.readWake = make(chan struct{}, 1)
	s.auth = nil
	s.resourceOperation = config.Operation != "auth_methods"
	s.policy, s.policyRevision, s.captureOperation = config.initialPolicy, 0, s.resourceOperation && !config.LocalProxy
	s.resources, s.resourcesStatus = nil, Busy
	s.coexistence = nil
	s.cleanup = nil
	s.cleanupStep = ""
	s.failureDetail = ""
	s.push(event{Type: "state", State: "starting"})
	e.active = s
	go e.execute(s.ctx, config, s)
	return s.generation, OK
}

func (e *Engine) execute(ctx context.Context, config Config, s *Session) {
	status := Internal
	defer func() {
		// Panic values may contain credentials, so only a fixed error crosses the ABI.
		if recover() != nil {
			status = Internal
			s.failureDetail = "core_runner_panicked"
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		e.mu.Lock()
		defer e.mu.Unlock()
		if ctx.Err() != nil && status != Internal {
			status = Cancelled
		}
		switch status {
		case OK, Timeout, Unsupported, Cancelled, Limit, Internal, AuthMethodChanged, TLSTrust, TLSProtocol, NetworkFailure, AuthUnsupported, CredentialsRequired, SessionInvalid, PermissionDenied, LocalProxyListen, LocalHTTPListen:
		default:
			status = Internal
		}
		s.auth = nil
		s.cancel()
		s.running = false
		s.resources = nil
		message := status.Message()
		if status != Cancelled && status != OK && s.failureDetail != "" {
			message += " (" + s.failureDetail + ")"
		}
		s.push(event{Type: "terminal", Status: status, Message: message, Cleanup: s.cleanup})
		e.active = nil
		close(s.done)
	}()
	status = e.run(ctx, config, s)
}

func (s *Session) Ready() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.accepting() {
		return Cancelled
	}
	if s.ready || s.auth != nil || s.unreadAuth {
		return Busy
	}
	if s.sequence >= math.MaxUint64-1 {
		return Limit
	}
	s.ready = true
	s.push(event{Type: "state", State: "ready"})
	return OK
}

func (s *Session) SaveAuthenticationCache(account string, data []byte) Status {
	if account == "" || len(account) > MaxUsername || len(data) == 0 || len(data) > MaxAuthCache {
		return Limit
	}
	return s.cacheEvent(event{Type: "authentication_cache", Action: "save", Cache: &AuthenticationCache{Account: account, Data: data}})
}

func (s *Session) InvalidateAuthenticationCache() Status {
	return s.cacheEvent(event{Type: "authentication_cache", Action: "invalidate"})
}

func (s *Session) cacheEvent(e event) Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.accepting() {
		return Cancelled
	}
	if s.sequence >= math.MaxUint64-1 {
		return Limit
	}
	// A rejected session discards pending old saves; later saves follow invalidation.
	s.queue = slices.DeleteFunc(s.queue, func(item queued) bool {
		return item.cacheAction == "save" || (item.cacheAction == "invalidate" && e.Action == "invalidate")
	})
	return s.push(e)
}

func (e *event) observationFailed() bool {
	return e.Result == "failed" || (e.Result == "unavailable" && e.Message != "")
}

// Observe keeps at most the last unread failure and the latest state per stage.
// A fast reconnect must not erase its cause before the host reads it.
func (s *Session) Observe(stage, result string, cause error) Status {
	switch stage {
	case "authentication", "restore", "renewal", "traffic", "nodes", "tunnel":
	default:
		return InvalidArgument
	}
	switch result {
	case "running", "succeeded", "failed", "required", "disabled", "unavailable", "unknown":
	default:
		return InvalidArgument
	}
	detail := corelib.FailureDiagnostic(cause)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.accepting() {
		return Cancelled
	}
	return s.pushObservation(stage, result, detail)
}

func (s *Session) pushObservation(stage, result, detail string) Status {
	if s.sequence >= math.MaxUint64-1 {
		return Limit
	}
	e := event{Type: "observation", Stage: stage, Result: result, Message: detail, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	s.queue = slices.DeleteFunc(s.queue, func(item queued) bool {
		return item.stage == stage && (!item.failed || e.observationFailed())
	})
	return s.push(e)
}

// Diagnostic accepts stable codes, never arbitrary server responses or credentials.
func (s *Session) Diagnostic(code string) Status {
	switch code {
	case "tcp_close_timeout", "l3_close_timeout", "l3_retire_timeout", "closing_transport", "closing_listeners",
		"closing_stack", "closing_resolver", "closing_underlay":
		// Cleanup progress and warnings must survive cancellation and a full event queue.
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.running {
			return Cancelled
		}
		if strings.HasPrefix(code, "closing_") {
			s.cleanupStep = code
		} else if !slices.Contains(s.cleanup, code) {
			s.cleanup = append(s.cleanup, code)
		}
		return OK
	case "local_controller_real_dns", "local_controller_unavailable", "local_controller_ambiguous",
		"socks_dns_failed", "socks_destination_denied", "socks_tunnel_node_unreachable", "socks_campus_dial_failed",
		"http_dns_failed", "http_destination_denied", "http_tunnel_node_unreachable", "http_dial_failed",
		"tcp_tunnel_domain_denied", "tcp_tunnel_ip_denied", "tcp_tunnel_domain_denied_default_node", "tcp_tunnel_ip_denied_default_node",
		"campus_dns_unreachable", "campus_dns_unconfigured", "l3_dns_destination_unauthorized",
		"transport_connected", "authentication_started", "keepalive_retry", "anti_mitm_failed", "persistence_failed", "manifest_cached", "auth_detail_unavailable",
		"setup_manifest_failed", "setup_restore_failed", "setup_authentication_failed",
		"setup_resources_failed", "setup_node_probe_failed", "setup_ip_tunnel_failed",
		"tls_authentication_failed", "tls_resources_failed", "tls_node_probe_failed", "tls_ip_tunnel_failed",
		"tls_unknown_authority", "tls_hostname_mismatch", "tls_certificate_time_invalid", "tls_certificate_invalid",
		"tls_peer_chain_leaf_only", "tls_peer_self_signed", "tls_node_verification_disabled":
	default:
		return InvalidArgument
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.accepting() {
		return Cancelled
	}
	if s.diagnostics >= MaxDiagnostics || s.sequence >= math.MaxUint64-1 {
		return Limit
	}
	s.diagnostics++
	s.push(event{Type: "diagnostic", Code: code})
	return OK
}

func (s *Session) Authenticate(ctx context.Context, challenge Challenge) (Response, Status) {
	return s.authenticate(ctx, challenge, time.Duration(MaxAuthWaitMS)*time.Millisecond)
}

func (s *Session) authenticate(ctx context.Context, challenge Challenge, wait time.Duration) (Response, Status) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	if ctx.Err() == context.DeadlineExceeded {
		return Response{}, Timeout
	}
	if ctx.Err() != nil {
		return Response{}, Cancelled
	}
	if !challenge.valid() {
		return Response{}, InvalidArgument
	}
	s.mu.Lock()
	if !s.accepting() {
		s.mu.Unlock()
		return Response{}, Cancelled
	}
	if s.auth != nil || s.unreadAuth {
		s.mu.Unlock()
		return Response{}, Busy
	}
	if s.nextRequest == math.MaxUint64 || s.sequence >= math.MaxUint64-1 {
		s.mu.Unlock()
		return Response{}, Limit
	}
	s.nextRequest++
	p := &pending{id: s.nextRequest, ctx: ctx, challenge: challenge, response: make(chan Response, 1)}
	// The serialized event owns the image; no caller slice is retained.
	s.push(event{Type: "authentication", RequestID: p.id, Challenge: &challenge})
	p.challenge.Image = nil
	s.auth, s.unreadAuth = p, true
	stopped := s.ctx.Done()
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.auth == p {
			s.auth = nil
		}
		s.mu.Unlock()
	}()
	var response Response
	select {
	case response = <-p.response:
	case <-ctx.Done():
	case <-stopped:
	}
	select {
	case <-stopped:
		return Response{}, Cancelled
	default:
	}
	if ctx.Err() == context.DeadlineExceeded {
		return Response{}, Timeout
	}
	if ctx.Err() != nil || response.Action == "cancel" {
		return Response{}, Cancelled
	}
	return response, OK
}

func (e *Engine) Respond(handle uint64, input []byte) Status {
	var response Response
	if !decode(input, &response) || response.SchemaVersion != ABIVersion {
		return InvalidArgument
	}
	s := e.lookup(handle)
	if s == nil {
		return InvalidHandle
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.destroyed {
		return InvalidHandle
	}
	p := s.auth
	if !s.accepting() || p == nil || p.ctx.Err() != nil || !p.delivered ||
		response.Generation != s.generation || response.RequestID != p.id {
		return StaleRequest
	}
	if !response.valid(p.challenge) {
		return InvalidArgument
	}
	s.auth = nil
	p.response <- response
	return OK
}

// WakeRead must not wait behind a snapshot or device handoff holding s.mu.
func (e *Engine) WakeRead(handle uint64) Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.handles[handle]
	if s == nil {
		return InvalidHandle
	}
	if s != e.active {
		return StaleRequest
	}
	select {
	case s.readWake <- struct{}{}:
	default:
	}
	return OK
}

func (e *Engine) Read(handle uint64, capacity uint32, waitMS uint32) ([]byte, uint32, Status) {
	if capacity > MaxOutput || waitMS > MaxWaitMS {
		return nil, 0, InvalidArgument
	}
	s := e.lookup(handle)
	if s == nil {
		return nil, 0, InvalidHandle
	}
	var timeout <-chan time.Time
	for {
		s.mu.Lock()
		if s.destroyed {
			s.mu.Unlock()
			return nil, 0, InvalidHandle
		}
		if len(s.queue) != 0 {
			item := s.queue[0]
			length := uint32(len(item.data))
			if capacity < length {
				s.mu.Unlock()
				return nil, length, BufferTooSmall
			}
			s.queue[0] = queued{}
			if len(s.queue) == 1 {
				s.queue = s.queue[:0]
			} else {
				s.queue = s.queue[1:]
			}
			if item.diagnostic {
				s.diagnostics--
			}
			if s.dnsRoutes != nil && item.request == s.dnsRoutes.id {
				s.dnsRoutes.delivered = true
			}
			if item.authentication {
				s.unreadAuth = false
			}
			if s.auth != nil && item.request == s.auth.id {
				s.auth.delivered = true
			}
			s.mu.Unlock()
			return item.data, length, OK
		}
		if s.ctx.Err() != nil {
			status := End
			if s.running {
				status = Cancelled
			}
			s.mu.Unlock()
			return nil, 0, status
		}
		if waitMS == 0 {
			s.mu.Unlock()
			return nil, 0, Timeout
		}
		changed, wake, stopped := s.changes(), s.readWake, s.ctx.Done()
		s.mu.Unlock()
		if timeout == nil {
			timeout = time.After(time.Duration(waitMS) * time.Millisecond)
		}
		select {
		case <-changed:
		case <-stopped:
		case <-wake:
			waitMS = 0 // Check queued events and terminal state before returning timeout.
		case <-timeout:
			return nil, 0, Timeout
		}
	}
}

func (e *Engine) stop(handle uint64, waitMS uint32, destroy bool) Status {
	if waitMS > MaxWaitMS {
		return InvalidArgument
	}
	e.mu.Lock()
	s := e.handles[handle]
	if s == nil {
		known := handle != 0 && handle <= e.next
		e.mu.Unlock()
		if destroy && known {
			return OK
		}
		return InvalidHandle
	}
	// The GUI must be able to cancel while a device or snapshot holds s.mu.
	// Start and completion change the generation under both locks (session first).
	if destroy {
		s.destroying = true
	}
	done := s.done
	if !destroy || done != nil {
		s.cancel()
	}
	e.mu.Unlock()
	if done != nil {
		select {
		case <-done:
		default:
			if waitMS == 0 {
				return Timeout
			}
			select {
			case <-done:
			case <-time.After(time.Duration(waitMS) * time.Millisecond):
				return Timeout
			}
		}
	}
	if destroy {
		s.mu.Lock()
		defer s.mu.Unlock()
		e.mu.Lock()
		defer e.mu.Unlock()
		s.destroyed = true
		s.cancel()
		s.queue, s.auth = nil, nil
		delete(e.handles, handle)
	}
	return OK
}

// CleanupStep is sampled from the UI thread while the regular reader waits for shutdown.
func (e *Engine) CleanupStep(handle uint64) (string, Status) {
	if !e.mu.TryLock() {
		return "", Busy
	}
	defer e.mu.Unlock()
	s := e.handles[handle]
	if s == nil {
		return "", InvalidHandle
	}
	if s != e.active {
		return "", OK
	}
	if !s.mu.TryLock() {
		return "", Busy
	}
	defer s.mu.Unlock()
	return s.cleanupStep, OK
}

func (e *Engine) Stop(handle uint64, waitMS uint32) Status    { return e.stop(handle, waitMS, false) }
func (e *Engine) Destroy(handle uint64, waitMS uint32) Status { return e.stop(handle, waitMS, true) }

func (s *Session) AuthMethods(methods []AuthMethod) Status {
	if len(methods) > MaxAuthMethods {
		return Limit
	}
	for _, m := range methods {
		if len(m.AuthID) > MaxDomain || len(m.SubType) > MaxDomain || len(m.Type) > MaxDomain || len(m.Domain) > MaxDomain || len(m.Name) > MaxAuthMethodName || len(m.LoginURL) > MaxURL {
			return Limit
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.accepting() {
		return Cancelled
	}
	if s.ready || s.auth != nil || s.sequence >= math.MaxUint64-1 {
		return Busy
	}
	status := s.push(event{Type: "auth_methods", Methods: methods})
	if status == OK {
		s.ready = true
	}
	return status
}
