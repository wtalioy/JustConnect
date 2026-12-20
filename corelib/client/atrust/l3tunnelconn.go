package atrust

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wtalioy/JustConnect/corelib/client/atrust/auth"
	"github.com/wtalioy/JustConnect/corelib/internal/zctcpip"
)

const (
	l3Version        = 0x05
	cmdAuthReq       = 0x13
	cmdAuthResp      = 0x93
	cmdDataReq       = 0x14
	cmdDataResp      = 0x94
	cmdHeartbeatReq  = 0x15
	cmdHeartbeatResp = 0x95
	cmdSecondVipResp = 0x96

	defaultHeartbeatInterval  = 5 * time.Second
	defaultHeartbeatMissLimit = 3
	defaultAuthTimeout        = 5 * time.Second
	defaultAuthRetryWait      = 10 * time.Second
	defaultAuthMaxAttempts    = 3
	defaultAuthBatchSize      = 64
	authImmediateRetryStatus  = 0x84
	authRetryStatusMin        = 0x85
	authRetryStatusMax        = 0x87
)

var errL3TunnelAuthTimeout = errors.New("l3-tunnel auth timeout")

type dataFrame struct {
	payload []byte
}

var dataFramePool = sync.Pool{
	New: func() any {
		return &dataFrame{payload: make([]byte, 0, 2048)}
	},
}

type clientInfo struct {
	language     string
	onError      func(string, error)
	sid          string
	sidProvider  func() (string, error)
	deviceID     string
	connectionID string
	username     string
}

func (info clientInfo) currentSID() (string, error) {
	if info.sidProvider != nil {
		return info.sidProvider()
	}
	return info.sid, nil
}

type l3TunnelConn struct {
	addr               string
	tlsConn            *tls.Conn
	reader             *bufio.Reader
	writeMu            sync.Mutex
	incoming           chan *inboundFrame
	workers            sync.WaitGroup
	closeOnce          sync.Once
	closeCause         error
	closeCh            chan struct{}
	conntrackMgr       *conntrackMgr
	signKey            []byte
	info               clientInfo
	onVIP              func([]net.IP)
	heartbeatInterval  time.Duration
	heartbeatMissLimit int32
	heartbeatHasWrite  uint32
	writeFrameHook     func([]byte) error
	readHeader         [3]byte
	partial            *inboundFrame
}

type authIP struct {
	Atype    int    `json:"atype"`
	Protocol int    `json:"protocol"`
	DestAddr string `json:"destAddr"`
	DestPort uint16 `json:"destPort"`
	SrcAddr  string `json:"srcAddr"`
	SrcPort  uint16 `json:"srcPort"`
}

type authRequestIP struct {
	Sid           string    `json:"sid"`
	AppID         string    `json:"appId"`
	ProcHash      string    `json:"procHash,omitempty"`
	AppToken      string    `json:"appToken,omitempty"`
	URL           string    `json:"url"`
	DeviceID      string    `json:"deviceId"`
	ConnectionID  string    `json:"connectionId"`
	RCAppliedInfo int       `json:"rcAppliedInfo"`
	Lang          string    `json:"lang"`
	Env           *trustEnv `json:"env,omitempty"`
	ConntrackHash uint64    `json:"conntrackHash"`
	IP            authIP    `json:"ip"`
	Domain        string    `json:"domain,omitempty"`
	XRequestSig   string    `json:"xRequestSig"`
}

type authResponseIP struct {
	Code    int64              `json:"code"`
	Message string             `json:"message"`
	Data    authResponseIPData `json:"data"`
}

type authResponseIPData struct {
	VipType       string `json:"vipType,omitempty"`
	Vip6Type      string `json:"vip6Type,omitempty"`
	Vip4Type      string `json:"vip4Type,omitempty"`
	ConntrackHash uint64 `json:"conntrackHash"`
	ConnectToken  string `json:"connectToken,omitempty"`
	IP            authIP `json:"ip"`
}

type authRequestSID struct {
	Sid string `json:"sid"`
}

type authResponseSID struct {
	Code    int64  `json:"code"`
	Message string `json:"message"`
	Data    struct {
		DeviceID string `json:"deviceId"`
	} `json:"data"`
}

type packetMeta struct {
	atype   int
	proto   int
	srcIP   netip.Addr
	dstIP   netip.Addr
	srcPort uint16
	dstPort uint16
	key     conntrackKey
}

type inboundFrame struct {
	cmd     byte
	status  byte
	payload []byte
}

var inboundFrames = sync.Pool{New: func() any { return new(inboundFrame) }}

// A queued packet has one owner until it is copied out or dropped.
func (f *inboundFrame) release() {
	if cap(f.payload) <= maxPooledDataPayload {
		f.payload = f.payload[:0]
		inboundFrames.Put(f)
	}
}

func newL3TunnelConn(ctx context.Context, dialTLS func(context.Context, string, string) (*tls.Conn, error), addr string, info clientInfo, signKeyHex string, conntrackMgr *conntrackMgr, onVIP func([]net.IP)) (*l3TunnelConn, error) {
	tlsConn, err := dialTLS(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}

	signKey, err := hex.DecodeString(signKeyHex)
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("invalid sign key: %w", err)
	}

	c := &l3TunnelConn{
		addr:               addr,
		tlsConn:            tlsConn,
		reader:             bufio.NewReader(tlsConn),
		incoming:           make(chan *inboundFrame, 128),
		closeCh:            make(chan struct{}),
		conntrackMgr:       conntrackMgr,
		signKey:            signKey,
		info:               info,
		onVIP:              onVIP,
		heartbeatInterval:  defaultHeartbeatInterval,
		heartbeatMissLimit: defaultHeartbeatMissLimit,
	}
	if err := c.withContextDeadline(ctx, c.authTunnel); err != nil {
		_ = c.Close()
		return nil, err
	}

	c.startWorker(c.authLoop)
	c.startWorker(c.readLoop)
	c.startWorker(c.heartbeatLoop)
	return c, nil
}

func (c *l3TunnelConn) withContextDeadline(ctx context.Context, operation func() error) error {
	stopCancel := context.AfterFunc(ctx, func() { _ = c.tlsConn.Close() })
	defer stopCancel()
	deadline, ok := ctx.Deadline()
	if !ok {
		err := operation()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if err := c.tlsConn.SetDeadline(deadline); err != nil {
		return err
	}
	operationErr := operation()
	if ctx.Err() != nil {
		operationErr = ctx.Err()
	}
	clearErr := c.tlsConn.SetDeadline(time.Time{})
	if operationErr != nil {
		return operationErr
	}
	return clearErr
}

func (c *l3TunnelConn) Close() error { return c.closeWithCause(nil) }

func (c *l3TunnelConn) closeWithCause(cause error) error {
	var err error
	c.closeOnce.Do(func() {
		c.closeCause = cause
		close(c.closeCh)
		if c.tlsConn == nil {
			return
		}
		if cause != nil {
			// A failed tunnel may already be detached from the shutdown timer.
			err = c.tlsConn.NetConn().Close()
		} else {
			err = c.tlsConn.Close()
		}
	})
	return err
}

func (c *l3TunnelConn) readLoop() {
	for {
		fr, err := c.readFrame()
		if err != nil {
			_ = c.closeWithCause(err)
			return
		}
		switch fr.cmd {
		case cmdDataResp:
			var onePacket [1]*inboundFrame
			packets, err := c.splitIncomingIPPackets(fr, onePacket[:0])
			if err != nil {
				_ = c.closeWithCause(&operationFailure{err, "l3_invalid_packet"})
				return
			}
			for _, pkt := range packets {
				c.refreshIncomingConntrack(pkt.payload)
				if !c.deliverIncoming(pkt) {
					return
				}
			}
		case cmdAuthResp:
			c.handleAuthResp(fr.status, fr.payload)
		case cmdSecondVipResp:
			c.handleSecondVipResp(fr.status, fr.payload)
		case cmdHeartbeatResp:
			atomic.StoreUint32(&c.heartbeatHasWrite, 0)
		}
	}
}

func (c *l3TunnelConn) refreshIncomingConntrack(packet []byte) {
	meta, err := buildPacketMeta(packet)
	if err != nil {
		return
	}
	meta.srcIP, meta.dstIP = meta.dstIP, meta.srcIP
	meta.srcPort, meta.dstPort = meta.dstPort, meta.srcPort
	c.conntrackMgr.observePacket(makeConntrackKey(meta), packet, true)
}

func (c *l3TunnelConn) deliverIncoming(packet *inboundFrame) bool {
	select {
	case <-c.closeCh:
		packet.release()
		return false
	default:
	}
	select {
	case c.incoming <- packet:
		return true
	case <-c.closeCh:
		packet.release()
		return false
	default:
		packet.release()
		return true
	}
}

func (c *l3TunnelConn) heartbeatLoop() {
	interval := c.heartbeatInterval
	if interval <= 0 {
		interval = defaultHeartbeatInterval
	}
	missLimit := c.heartbeatMissLimit
	if missLimit <= 0 {
		missLimit = defaultHeartbeatMissLimit
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			c.conntrackMgr.removeExpired()
			if atomic.SwapUint32(&c.heartbeatHasWrite, 0) != 0 {
				continue
			}
			if !c.sendHeartbeat(interval * time.Duration(missLimit)) {
				return
			}
		case <-c.closeCh:
			return
		}
	}
}

func (c *l3TunnelConn) sendHeartbeat(timeout time.Duration) bool {
	// Bound the write and its mutex wait without adding a timer to every data packet.
	deadline := time.AfterFunc(timeout, func() { _ = c.closeWithCause(&operationFailure{context.DeadlineExceeded, "l3_heartbeat"}) })
	defer deadline.Stop()
	if err := c.writeFrame([]byte{l3Version, cmdHeartbeatReq, 0x00, 0x00}); err != nil {
		_ = c.closeWithCause(&operationFailure{err, "l3_heartbeat"})
		return false
	}
	return true
}

func (c *l3TunnelConn) readFrame() (*inboundFrame, error) {
	header := c.readHeader[:2]
	if _, err := io.ReadFull(c.reader, header); err != nil {
		return nil, &operationFailure{err, "l3_read_header"}
	}
	if header[0] != l3Version {
		return nil, invalidFrameHeader("version", header[0])
	}

	cmd := header[1]
	size := 2
	switch cmd {
	case cmdAuthResp, cmdSecondVipResp:
		size = 3
	case cmdDataResp, cmdHeartbeatResp:
	default:
		return nil, invalidFrameHeader("command", cmd)
	}
	if _, err := io.ReadFull(c.reader, c.readHeader[:size]); err != nil {
		return nil, &operationFailure{err, "l3_read_header"}
	}
	var status byte
	if size == 3 {
		status = c.readHeader[0]
	}
	length := int(binary.BigEndian.Uint16(c.readHeader[size-2 : size]))
	var f *inboundFrame
	if cmd == cmdDataResp {
		f, c.partial = c.partial, nil
		if f == nil {
			f = inboundFrames.Get().(*inboundFrame)
		}
	} else {
		f = new(inboundFrame)
	}
	f.cmd, f.status = cmd, status
	offset := len(f.payload)
	f.payload = slices.Grow(f.payload, length)[:offset+length]
	if _, err := io.ReadFull(c.reader, f.payload[offset:]); err != nil {
		if cmd == cmdDataResp {
			f.release()
		}
		return nil, &operationFailure{err, "l3_read_payload"}
	}
	return f, nil
}

func invalidFrameHeader(field string, value byte) error {
	detail := fmt.Sprintf("unexpected L3 tunnel %s 0x%02x", field, value)
	return &operationFailure{errors.New(detail), detail}
}

func (c *l3TunnelConn) WritePacket(meta packetMeta, appID, nodeGroupID string, pkt []byte) error {
	ct := c.conntrackMgr.getOrCreate(meta.key, appID, nodeGroupID)
	c.conntrackMgr.observePacket(meta.key, pkt, false)
	ct.sendMu.Lock()
	defer ct.sendMu.Unlock()

	token, authErr, authenticated := c.conntrackMgr.authResult(ct)
	if authenticated {
		if authErr != nil {
			return authErr
		}
		return c.writeAuthenticatedPacket(token, pkt)
	}

	_, err := c.conntrackMgr.cachePacket(ct, meta, pkt)
	if errors.Is(err, errPendingPacketCacheFull) {

		return nil
	}
	if err != nil {
		return err
	}
	c.conntrackMgr.notifyAuth()
	return nil
}

func (c *l3TunnelConn) writeAuthenticatedPacket(token string, pkt []byte) error {
	if len(token) > 0xFF {
		return fmt.Errorf("l3-tunnel connect token too long: %d", len(token))
	}
	frame := getDataPayload(token, pkt)
	defer putDataPayload(frame)
	payload := frame.payload

	return c.writeFrame(payload)
}

func (c *l3TunnelConn) authLoop() {
	manager := c.conntrackMgr
	// A replacement tunnel shares these flows and can already be waiting.
	defer manager.notifyAuth()
	timer := time.NewTimer(0)
	defer timer.Stop()
	next := timer.C
	for {
		select {
		case <-manager.authWake:
		case <-next:
		case <-c.closeCh:
			return
		}
		select {
		case <-c.closeCh:
			return
		default:
		}
		manager.expireAuth(time.Now(), errL3TunnelAuthTimeout)
		if !c.dispatchPendingAuth() {
			return
		}
		timer.Stop()
		next = nil
		if deadline := manager.authCheck(); !deadline.IsZero() {
			timer.Reset(time.Until(deadline))
			next = timer.C
		}
	}
}

func (c *l3TunnelConn) dispatchPendingAuth() bool {
	for {
		jobs, more := c.conntrackMgr.nextAuthBatch(defaultAuthBatchSize)
		for _, job := range jobs {
			if err := c.sendAuthRequest(job.conntrack, job.meta); err != nil {
				c.conntrackMgr.markAuth(job.conntrack.authID, "", err)
				_ = c.closeWithCause(&operationFailure{err, "l3_auth_write"})
				return false
			}
			c.conntrackMgr.markAuthSent(job.conntrack.authID, time.Now().Add(defaultAuthTimeout))
		}
		if !more {
			return true
		}
	}
}

func (c *l3TunnelConn) sendAuthRequest(ct *conntrack, meta packetMeta) error {
	req, err := buildAuthRequest(c.info, c.signKey, meta, ct)
	if err != nil {
		return err
	}

	payload := make([]byte, 0, 4+len(req))
	payload = append(payload, l3Version, cmdAuthReq)
	lenBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(lenBytes, uint16(len(req)))
	payload = append(payload, lenBytes...)
	payload = append(payload, req...)
	return c.writeFrame(payload)
}

func (c *l3TunnelConn) handleAuthResp(status byte, payload []byte) {
	var resp authResponseIP
	if err := json.Unmarshal(payload, &resp); err != nil {
		c.markAuthErrorFromPayload(payload, err)
		return
	}
	if err := auth.TunnelAuthError(int(resp.Code)); errors.Is(err, auth.ErrSessionInvalid) {
		c.report("l3_auth", err)
		_ = c.Close()
		return
	}
	var ct *conntrack
	if resp.Data.ConntrackHash == 0 {
		ct = c.conntrackMgr.getByAuthResponseIP(resp.Data.IP)
	} else {
		ct = c.conntrackMgr.getByID(resp.Data.ConntrackHash)
	}
	if ct == nil {
		c.markAuthErrorFromPayload(payload, fmt.Errorf("missing conntrack hash"))
		return
	}
	authID := ct.authID
	if status != 0 {
		if status == authImmediateRetryStatus {
			c.scheduleAuthRetry(authID, 0)
			return
		}
		if isRetryableAuthResponse(status, resp) {
			c.scheduleAuthRetry(authID, defaultAuthRetryWait)
			return
		}
		c.completeAuthentication(authID, "", fmt.Errorf("auth status %d: %s", status, resp.Message))
		return
	}

	token := resp.Data.ConnectToken

	c.completeAuthentication(authID, token, nil)
}

func isRetryableAuthResponse(status byte, resp authResponseIP) bool {
	return status >= authRetryStatusMin && status <= authRetryStatusMax
}

func (c *l3TunnelConn) scheduleAuthRetry(authID uint64, delay time.Duration) {
	if c.conntrackMgr.retryAuth(authID, delay) {

		c.conntrackMgr.notifyAuth()
	}
}

func (c *l3TunnelConn) handleSecondVipResp(status byte, payload []byte) {
	if status != 0 {

		return
	}
	ips := extractVIPs(payload)
	if len(ips) == 0 {
		return
	}
	if c.onVIP != nil {
		c.onVIP(ips)
	}
}

func (c *l3TunnelConn) markAuthErrorFromPayload(payload []byte, err error) {
	var resp authResponseIP
	if json.Unmarshal(payload, &resp) == nil && resp.Data.ConntrackHash != 0 {
		c.completeAuthentication(resp.Data.ConntrackHash, "", err)
	}
}

func (c *l3TunnelConn) completeAuthentication(authID uint64, token string, authErr error) {
	ct := c.conntrackMgr.getByID(authID)
	if ct == nil {
		return
	}
	ct.sendMu.Lock()
	defer ct.sendMu.Unlock()
	_, packets := c.conntrackMgr.completeAuth(authID, token, authErr)
	if authErr != nil {
		return
	}
	for _, packet := range packets {
		if err := c.writeAuthenticatedPacket(token, packet); err != nil {
			_ = c.closeWithCause(&operationFailure{err, "l3_pending_write"})
			return
		}
	}
}

func (c *l3TunnelConn) writeFrame(data []byte) error {
	if c.writeFrameHook != nil {
		err := c.writeFrameHook(data)
		if err == nil {
			atomic.StoreUint32(&c.heartbeatHasWrite, 1)
		}
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	n, err := c.tlsConn.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	if err == nil {
		atomic.StoreUint32(&c.heartbeatHasWrite, 1)
	}
	return err
}

func (c *l3TunnelConn) writeRaw(data []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	_, err := c.tlsConn.Write(data)
	return err
}

var l3TrustEnv = func() trustEnv {
	platform := strings.Title(runtime.GOOS)
	if runtime.GOOS == "darwin" {
		platform = "macOS"
	}
	return newTrustEnv("zju-connect", "/usr/bin/zju-connect", platform)
}()

func buildAuthRequest(info clientInfo, signKey []byte, meta packetMeta, ct *conntrack) ([]byte, error) {
	sid, err := info.currentSID()
	if err != nil {
		return nil, err
	}
	destAddr := meta.dstIP.Unmap().String()

	req := authRequestIP{
		Sid:           sid,
		AppID:         ct.appID,
		URL:           fmt.Sprintf("%s:%s:%d", protoName(meta.proto), destAddr, meta.dstPort),
		DeviceID:      info.deviceID,
		ConnectionID:  info.connectionID,
		Env:           &l3TrustEnv,
		ConntrackHash: ct.authID,
		Lang:          protocolLanguage(info.language),
		IP: authIP{
			Atype:    authIPType(meta.atype),
			Protocol: meta.proto,
			DestAddr: destAddr,
			DestPort: meta.dstPort,
			SrcAddr:  meta.srcIP.Unmap().String(),
			SrcPort:  meta.srcPort,
		},
		ProcHash:    l3TrustEnv.Application.Runtime.Process.Fingerprint,
		XRequestSig: "",
	}

	unsigned, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	sig := calcXRequestSig(signKey, unsigned)
	req.XRequestSig = sig
	return json.Marshal(req)
}

func getDataPayload(token string, packet []byte) *dataFrame {
	frame := dataFramePool.Get().(*dataFrame)
	payload := frame.payload[:0]
	required := 8 + len(token) + len(packet)
	if cap(payload) < required {
		payload = make([]byte, 0, required)
	}
	payload = append(payload, l3Version, cmdDataReq, byte(len(token)))
	payload = append(payload, token...)
	payload = append(payload, 0x00, 0x00, 0x01, 0x00, 0x00)
	binary.BigEndian.PutUint16(payload[len(payload)-2:], uint16(len(packet)))
	payload = append(payload, packet...)
	frame.payload = payload
	return frame
}

func putDataPayload(frame *dataFrame) {
	// Avoid retaining unexpectedly large packets in the process-wide pool.
	if cap(frame.payload) > maxPooledDataPayload {
		return
	}
	frame.payload = frame.payload[:0]
	dataFramePool.Put(frame)
}

const maxPooledDataPayload = 4096

func (c *l3TunnelConn) splitIncomingIPPackets(fr *inboundFrame, packets []*inboundFrame) ([]*inboundFrame, error) {
	stream := fr.payload
scan:
	for len(stream) > 0 {
		var packetLen int
		switch stream[0] >> 4 {
		case zctcpip.IPv4Version:
			if len(stream) < 4 {
				break scan
			}
			headerLen := int(stream[0]&0x0f) * 4
			packetLen = int(binary.BigEndian.Uint16(stream[2:4]))
			if headerLen < 20 || packetLen < headerLen {
				return nil, fmt.Errorf("invalid IPv4 packet length %d with header length %d", packetLen, headerLen)
			}
		case 6:
			if len(stream) < 6 {
				break scan
			}
			packetLen = 40 + int(binary.BigEndian.Uint16(stream[4:6]))
		default:
			return nil, fmt.Errorf("unexpected IP version %d", stream[0]>>4)
		}
		if len(stream) < packetLen {
			break scan
		}
		// Only a lone packet can own this frame without copying.
		if packetLen == len(fr.payload) {
			return append(packets, fr), nil
		}
		packet := inboundFrames.Get().(*inboundFrame)
		packet.payload = append(packet.payload, stream[:packetLen]...)
		packets = append(packets, packet)
		stream = stream[packetLen:]
	}
	if len(stream) == 0 {
		fr.release()
	} else {
		// Keep the unfinished packet in the same buffer across control frames.
		fr.payload = fr.payload[:copy(fr.payload, stream)]
		c.partial = fr
	}
	return packets, nil
}

func (c *l3TunnelConn) authTunnel() error {
	sid, err := c.info.currentSID()
	if err != nil {
		return err
	}
	req, err := json.Marshal(authRequestSID{Sid: sid})
	if err != nil {
		return err
	}

	packet := wrapAuthReqData(req, 1)
	if err := c.writeRaw(packet); err != nil {
		return err
	}

	method := make([]byte, 2)
	if _, err := io.ReadFull(c.reader, method); err != nil {
		return err
	}

	if method[0] != l3Version || method[1] != 0xD0 {
		return fmt.Errorf("l3-tunnel unexpected auth method resp: %02x %02x", method[0], method[1])
	}

	header := make([]byte, 4)
	if _, err := io.ReadFull(c.reader, header); err != nil {
		return err
	}

	if header[0] != 0x53 {
		return fmt.Errorf("l3-tunnel unexpected auth resp version: 0x%02x", header[0])
	}
	status := header[1]
	length := int(binary.BigEndian.Uint16(header[2:4]))
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(c.reader, payload); err != nil {
			return err
		}
	}

	if len(payload) > 0 {
		if err := parseIPAuthResponse(payload); err != nil {
			return err
		}
	}
	if status != 0 {
		return fmt.Errorf("l3-tunnel tunnel auth status %d", status)
	}

	vipHeader := make([]byte, 4)
	if _, err := io.ReadFull(c.reader, vipHeader); err != nil {
		return err
	}

	dataLen, err := parseInitialVIPHeader(vipHeader)
	if err != nil {
		return err
	}
	vipData := make([]byte, dataLen)
	if _, err := io.ReadFull(c.reader, vipData); err != nil {
		return err
	}

	ips := parseVirtualIPData(vipData)
	if len(ips) > 0 && c.onVIP != nil {
		c.onVIP(ips)
	}
	return nil
}

func wrapAuthReqData(payload []byte, addrType byte) []byte {
	header := make([]byte, 4+len(payload))
	header[0] = 0x53
	header[1] = 0x00
	binary.BigEndian.PutUint16(header[2:4], uint16(len(payload)))
	copy(header[4:], payload)

	buf := make([]byte, 0, 3+len(header)+10)
	buf = append(buf, l3Version, 0x01, 0xD0)
	buf = append(buf, header...)
	buf = append(buf, 0x05, 0x04, 0x00, addrType, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	return buf
}

func parseInitialVIPHeader(header []byte) (int, error) {
	if len(header) != 4 {
		return 0, fmt.Errorf("l3-tunnel invalid vip header length %d", len(header))
	}
	if header[0] != l3Version {
		return 0, fmt.Errorf("l3-tunnel unexpected vip version: %02x", header[0])
	}
	if header[1] != 0 {
		return 0, fmt.Errorf("l3-tunnel vip status %d", header[1])
	}
	switch header[3] {
	case 1:
		return 6, nil
	case 4:
		return 18, nil
	case 5:
		return 22, nil
	default:
		return 0, fmt.Errorf("l3-tunnel unsupported vip address type %d", header[3])
	}
}

func parseVirtualIPData(data []byte) []net.IP {
	var ips []net.IP
	switch len(data) {
	case 6:
		ips = append(ips, net.IPv4(data[0], data[1], data[2], data[3]))
	case 18:
		ips = append(ips, net.IP(data[:16]))
	case 22:
		ips = append(ips, net.IPv4(data[0], data[1], data[2], data[3]))
		ips = append(ips, net.IP(data[4:20]))
	}
	return ips
}

func extractVIPs(payload []byte) []net.IP {
	type virtualIPs struct {
		VIP      string `json:"vip"`
		VIP6     string `json:"vip6"`
		VIPType  any    `json:"vip_type"`
		VIP6Type any    `json:"vip6_type"`
	}
	var resp struct {
		virtualIPs
		Data virtualIPs `json:"data"`
	}
	if err := json.Unmarshal(payload, &resp); err != nil {
		return nil
	}
	values := resp.virtualIPs
	if values.VIP == "" && values.VIP6 == "" {
		values = resp.Data
	}
	ips := make([]net.IP, 0, 2)
	if ip := net.ParseIP(values.VIP); ip != nil && ip.To4() != nil {
		ips = append(ips, ip.To4())
	}
	if ip := net.ParseIP(values.VIP6); ip != nil && ip.To4() == nil {
		ips = append(ips, ip.To16())
	}
	return ips
}

func protoName(proto int) string {
	switch proto {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1:
		return "icmp"
	case 58:
		return "icmp6"
	default:
		return "ip"
	}
}

func authIPType(atype int) int {
	switch atype {
	case 6:
		return 0x86DD
	default:
		return 0x0800
	}
}

func protocolLanguage(language string) string {
	if language == "" {
		return auth.Language
	}
	return language
}

func (c *Client) requestLanguage() string { return protocolLanguage(c.language) }

func (c *l3TunnelConn) report(stage string, err error) {
	if c.info.onError != nil {
		c.info.onError(stage, err)
	}
}

func (c *l3TunnelConn) startWorker(work func()) {
	c.workers.Add(1)
	go func() {
		defer c.workers.Done()
		defer func() {
			if recover() != nil {
				c.report("l3_worker_panicked", errors.New("L3 worker panicked"))
				_ = c.Close()
			}
		}()
		work()
	}()
}

func (c *l3TunnelConn) Wait() { c.workers.Wait() }
