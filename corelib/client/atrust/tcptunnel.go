package atrust

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wtalioy/JustConnect/corelib/client"
	"github.com/wtalioy/JustConnect/corelib/client/atrust/auth"
	"github.com/wtalioy/JustConnect/corelib/resolve"
)

type tcpTunnelConn struct {
	tlsConn     net.Conn
	reader      *bufio.Reader
	readMu      sync.Mutex
	writeMu     sync.Mutex
	readHeader  [4]byte
	readBuf     []byte
	readPending int
	writeBuf    []byte
	reuse       bool
	raw         bool

	owner          *Client
	closeOnce      sync.Once
	closeErr       error
	closeWriteOnce sync.Once
	closeWriteErr  error
}

const tcpTunnelHandshakeTimeout = 18 * time.Second

func tcpTunnelHandshakeDeadline(ctx context.Context, now time.Time) time.Time {
	deadline := now.Add(tcpTunnelHandshakeTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		return ctxDeadline
	}
	return deadline
}

func readTCPProtocolResponse(reader *bufio.Reader) ([]byte, error) {
	lengthBytes := make([]byte, 2)
	if _, err := io.ReadFull(reader, lengthBytes); err != nil {
		return nil, err
	}
	data := make([]byte, binary.BigEndian.Uint16(lengthBytes))
	if _, err := io.ReadFull(reader, data); err != nil {
		return nil, err
	}
	return data, nil
}

type tcpTunnelAuthResponse struct {
	Code    int64  `json:"code"`
	Message string `json:"message"`
}

var (
	tcpBrowserTrustEnv = newTrustEnv("google-chrome-stable", "/usr/bin/google-chrome-stable", auth.ClientPlatform)
	tcpSSHTrustEnv     = newTrustEnv("ssh", "/usr/bin/ssh", auth.ClientPlatform)
)

type tcpTunnelAuthRequest struct {
	SID           string   `json:"sid"`
	AppID         string   `json:"appId"`
	URL           string   `json:"url"`
	DeviceID      string   `json:"deviceId"`
	ConnectionID  string   `json:"connectionId"`
	ProcHash      string   `json:"procHash"`
	UserName      string   `json:"userName"`
	RCAppliedInfo int      `json:"rcAppliedInfo"`
	Lang          string   `json:"lang"`
	DestAddr      string   `json:"destAddr"`
	DestIP        string   `json:"destIP,omitempty"`
	Env           trustEnv `json:"env"`
	XRequestSig   string   `json:"xRequestSig"`
}

func marshalTCPTunnelAuthRequest(request tcpTunnelAuthRequest, signKey []byte) ([]byte, error) {
	unsigned, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal tcp tunnel auth request: %w", err)
	}
	request.XRequestSig = calcXRequestSig(signKey, unsigned)
	signed, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal signed tcp tunnel auth request: %w", err)
	}
	return signed, nil
}

func writeTCPTunnelHandshakeMessage(writer io.Writer, data []byte) error {
	n, err := writer.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func writeTCPTunnelRequest(writer io.Writer, auth []byte, host string, port int, zeroRTT bool) error {
	if len(auth) > 0xFFFF {
		return fmt.Errorf("tcp tunnel auth request too large: %d bytes", len(auth))
	}
	header := [...]byte{0x05, 0x01, 0x81, 0x53, 0x03}
	destinationCapacity := 6 + max(net.IPv6len, 1+len(host))
	message := make([]byte, 0, len(header)+2+len(auth)+destinationCapacity)
	message = append(message, header[:]...)
	message = binary.BigEndian.AppendUint16(message, uint16(len(auth)))
	message = append(message, auth...)
	message = appendTCPTunnelDestination(message, host, port, zeroRTT)
	if err := writeTCPTunnelHandshakeMessage(writer, message); err != nil {
		return fmt.Errorf("failed to send tcp tunnel handshake: %w", err)
	}
	return nil
}

func appendTCPTunnelDestination(msg []byte, host string, port int, zeroRTT bool) []byte {
	rsv := byte(0)
	if zeroRTT {
		rsv = 1
	}
	msg = append(msg, 0x05, 0x01, rsv)
	if ip := net.ParseIP(host); ip != nil {
		if ipv4 := ip.To4(); ipv4 != nil {
			msg = append(msg, 0x01)
			msg = append(msg, ipv4...)
		} else {
			msg = append(msg, 0x04)
			msg = append(msg, ip.To16()...)
		}
	} else {
		msg = append(msg, 0x03, byte(len(host)))
		msg = append(msg, host...)
	}
	return binary.BigEndian.AppendUint16(msg, uint16(port))
}

func parseTCPTunnelAuthResponse(data []byte) error {
	var response tcpTunnelAuthResponse
	if err := json.Unmarshal(data, &response); err != nil {
		return fmt.Errorf("failed to parse tcp tunnel auth response: %w", err)
	}
	if response.Code != 0 {
		if response.Code == 10000004 || response.Code == 75500002 {
			return auth.ErrSessionInvalid
		}
		return fmt.Errorf("tcp tunnel authentication failed (code %d): %s", response.Code, response.Message)
	}
	return nil
}

func readSOCKS5ConnectReply(reader *bufio.Reader) (status byte, reuse bool, err error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(reader, header); err != nil {
		return 0, false, fmt.Errorf("failed to read tcp tunnel connect reply: %w", err)
	}
	if header[0] != 0x05 {
		return 0, false, fmt.Errorf("unexpected tcp tunnel connect version: 0x%02X", header[0])
	}
	if header[1] != 0x00 {
		return header[1], false, nil
	}
	var addressLength int
	switch header[3] {
	case 0x01:
		addressLength = net.IPv4len
	case 0x04:
		addressLength = net.IPv6len
	default:
		return 0, false, fmt.Errorf("unexpected tcp tunnel bind address type: 0x%02X", header[3])
	}
	if _, err := reader.Discard(addressLength + 2); err != nil {
		return 0, false, fmt.Errorf("failed to read tcp tunnel bind address: %w", err)
	}
	return 0, header[2] == 0x01, nil
}

func waitForTCPConnectReply(ctx context.Context, conn net.Conn, reader *bufio.Reader) (reuse bool, err error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}

	cancelDone := make(chan struct{})
	stopCancel := context.AfterFunc(ctx, func() {
		defer close(cancelDone)
		_ = conn.Close()
	})
	defer func() {
		if !stopCancel() {
			<-cancelDone
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = ctxErr
		}
	}()

	serverHello := make([]byte, 2)
	if _, err := io.ReadFull(reader, serverHello); err != nil {
		return false, fmt.Errorf("failed to read tcp tunnel server hello: %w", err)
	}

	if serverHello[0] != 0x05 || serverHello[1] != 0x81 {
		return false, fmt.Errorf("unexpected tcp tunnel server hello: %02X %02X", serverHello[0], serverHello[1])
	}

	authHeader := make([]byte, 2)
	if _, err := io.ReadFull(reader, authHeader); err != nil {
		return false, fmt.Errorf("failed to read tcp tunnel auth response: %w", err)
	}
	if authHeader[0] != 0x53 || authHeader[1] != 0x00 {
		return false, fmt.Errorf("unexpected tcp tunnel auth response: %02X %02X", authHeader[0], authHeader[1])
	}
	response, err := readTCPProtocolResponse(reader)
	if err != nil {
		return false, fmt.Errorf("failed to read tcp tunnel protocol response: %w", err)
	}

	if err := parseTCPTunnelAuthResponse(response); err != nil {
		return false, err
	}

	status, reuse, err := readSOCKS5ConnectReply(reader)
	if err != nil {
		return false, err
	}

	switch status {
	case 0x00:
		return reuse, nil
	case 0x01:
		return false, fmt.Errorf("tcp tunnel server failure")
	case 0x02:
		return false, client.ErrTCPTunnelDenied
	case 0x03:
		return false, fmt.Errorf("network is unreachable")
	case 0x04:
		return false, fmt.Errorf("host is unreachable")
	case 0x05:
		return false, fmt.Errorf("connection refused")
	case 0x06:
		return false, fmt.Errorf("tcp tunnel TTL expired")
	case 0x07:
		return false, fmt.Errorf("tcp tunnel command not supported")
	case 0x08:
		return false, fmt.Errorf("tcp tunnel address type not supported")
	default:
		return false, fmt.Errorf("tcp tunnel connect failed with status 0x%02X", status)
	}
}

func (c *tcpTunnelConn) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(b) == 0 {
		return 0, nil
	}
	if c.raw {
		return c.reader.Read(b)
	}
	if c.readPending > 0 {
		n := copy(b, c.readBuf[len(c.readBuf)-c.readPending:])
		c.readPending -= n
		return n, nil
	}

	for {
		header := c.readHeader[:]
		if _, err := io.ReadFull(c.reader, header); err != nil {
			return 0, err
		}
		switch {
		case header[0] == 0x01 && header[1] == 0x00:
			length := int(binary.BigEndian.Uint16(header[2:]))
			if length == 0 {
				continue
			}
			n := min(length, len(b))
			if _, err := io.ReadFull(c.reader, b[:n]); err != nil {
				return 0, err
			}
			// Retain only the overflow, but publish nothing until the frame is complete.
			if rest := length - n; rest > 0 {
				if cap(c.readBuf) < rest {
					c.readBuf = make([]byte, rest)
				}
				c.readBuf = c.readBuf[:rest]
				if _, err := io.ReadFull(c.reader, c.readBuf); err != nil {
					if err == io.EOF {
						err = io.ErrUnexpectedEOF
					}
					return 0, err
				}
				c.readPending = rest
			}
			return n, nil
		case header[0] == 0x01 && header[1] == 0x01:
			return 0, io.EOF
		default:
			return 0, fmt.Errorf("unexpected TCP tunnel data frame header: % x", header)
		}
	}
}

func (c *tcpTunnelConn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if len(b) == 0 {
		return 0, nil
	}
	if c.raw {
		n, err := c.tlsConn.Write(b)
		if err == nil && n != len(b) {
			err = io.ErrShortWrite
		}
		return n, err
	}

	written := 0
	for written < len(b) {
		chunkSize := min(len(b)-written, 0xFFFF)
		chunk := b[written : written+chunkSize]
		if cap(c.writeBuf) < 4+chunkSize {
			c.writeBuf = make([]byte, 4+chunkSize)
		}
		frame := c.writeBuf[:4+chunkSize]
		frame[0], frame[1] = 0x01, 0x00
		binary.BigEndian.PutUint16(frame[2:4], uint16(chunkSize))
		copy(frame[4:], chunk)
		if err := writeTCPTunnelHandshakeMessage(c.tlsConn, frame); err != nil {

			return written, err
		}
		written += chunkSize
	}

	return written, nil
}

func (c *tcpTunnelConn) Close() error {
	c.closeOnce.Do(func() {
		// Full close must interrupt an in-flight write; protocol half-close is explicit.
		c.closeErr = c.tlsConn.Close()
		if c.owner != nil {
			c.owner.tcpMu.Lock()
			delete(c.owner.tcpConns, c)
			c.owner.tcpMu.Unlock()
		}
	})
	return c.closeErr
}

func (c *tcpTunnelConn) CloseRead() error {
	if conn, ok := c.tlsConn.(interface{ CloseRead() error }); ok {
		return conn.CloseRead()
	}
	return nil
}

func (c *tcpTunnelConn) CloseWrite() error {
	c.closeWriteOnce.Do(func() {
		c.writeMu.Lock()
		defer c.writeMu.Unlock()
		if c.reuse {
			c.closeWriteErr = writeTCPTunnelHandshakeMessage(c.tlsConn, []byte{0x01, 0x01, 0x00, 0x00})
			return
		}
		if conn, ok := c.tlsConn.(interface{ CloseWrite() error }); ok {
			c.closeWriteErr = conn.CloseWrite()
		}
	})
	return c.closeWriteErr
}

func (c *tcpTunnelConn) LocalAddr() net.Addr {
	return c.tlsConn.LocalAddr()
}

func (c *tcpTunnelConn) RemoteAddr() net.Addr {
	return c.tlsConn.RemoteAddr()
}

func (c *tcpTunnelConn) SetDeadline(t time.Time) error {
	return c.tlsConn.SetDeadline(t)
}

func (c *tcpTunnelConn) SetReadDeadline(t time.Time) error {
	return c.tlsConn.SetReadDeadline(t)
}

func (c *tcpTunnelConn) SetWriteDeadline(t time.Time) error {
	return c.tlsConn.SetWriteDeadline(t)
}

func calcXRequestSig(key []byte, data []byte) string {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	sum := h.Sum(nil)
	return strings.ToUpper(hex.EncodeToString(sum))
}

func tcpTunnelAuthDestinations(realDstHost string, port int, domain string, addrPretend bool) (destAddr, destIP string) {
	destAddr = net.JoinHostPort(realDstHost, strconv.Itoa(port))
	if !addrPretend && domain != "" {
		destAddr = net.JoinHostPort(domain, strconv.Itoa(port))
		destIP = realDstHost
	}
	return destAddr, destIP
}

func tcpTunnelRealDstHost(addr *net.TCPAddr, domain string, addrPretend bool) string {
	if addrPretend && domain != "" {
		return domain
	}
	return addr.IP.String()
}

func (c *Client) DialTCP(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopLifecycle := context.AfterFunc(c.lifecycleCtx, cancel)
	defer stopLifecycle()
	if c.lifecycleCtx.Err() != nil {
		return nil, context.Canceled
	}
	sid, err := c.sessionSID()
	if err != nil {
		return nil, err
	}
	appID := ""
	nodeGroupID := ""
	domain := ""
	addrPretend := true
	if resource, ok := ctx.Value(resolve.ContextKeyDomainResource).(client.DomainResource); ok {
		if resource.EnableTCPPrefL3 {
			return nil, fmt.Errorf("host:%s port:%d prefers L3 tunnel: %w", addr.IP, addr.Port, client.ErrResourceNotFound)
		}
		appID = resource.AppID
		nodeGroupID = resource.NodeGroupID
		if res := ctx.Value(resolve.ContextKeyResolveHost); res != nil {
			domain = res.(string)
		}
		addrPretend = resource.AddrPretend
	}
	domainGrant := appID != ""
	if appID == "" {
		resource, ok := ctx.Value(resolve.ContextKeyIPResource).(client.IPResource)
		if !ok {
			// DNS transport can dial the fixed gateway endpoint without passing through the dialer.
			resource, ok = c.resourceIndex.MatchTCPTunnel(addr.IP, addr.Port)
		}
		if ok {
			if resource.EnableTCPPrefL3 {
				return nil, client.ErrResourceNotFound
			}
			appID = resource.AppID
			nodeGroupID = resource.NodeGroupID
			domain = resource.AuthDomain
			addrPretend = false
		}
	}
	if appID == "" {
		return nil, fmt.Errorf("host:%s port:%d is not resource: %w", addr.IP, addr.Port, client.ErrResourceNotFound)
	}

	c.BestNodesRWMutex.RLock()
	nodeAddr := c.BestNodes[nodeGroupID]
	defaultNode := nodeAddr == "" && nodeGroupID != c.MajorNodeGroup
	if nodeAddr == "" {
		nodeAddr = c.BestNodes[c.MajorNodeGroup]
	}
	c.BestNodesRWMutex.RUnlock()
	if nodeAddr == "" {
		return nil, fmt.Errorf("no available aTrust node for group %q: %w", nodeGroupID, client.ErrTCPNodeConnect)
	}
	conn, err := c.dialTunnelTLS(ctx, "tcp", nodeAddr)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", client.ErrTCPNodeConnect, err)
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()
	if err := conn.SetDeadline(tcpTunnelHandshakeDeadline(ctx, time.Now())); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("failed to set tcp tunnel handshake timeout: %w", err)
	}
	env := &tcpBrowserTrustEnv
	if addr.Port == 22 {
		env = &tcpSSHTrustEnv
	}

	realDstHost := tcpTunnelRealDstHost(addr, domain, addrPretend)
	destAddr, destIP := tcpTunnelAuthDestinations(realDstHost, addr.Port, domain, addrPretend)

	signKeyBytes, err := hex.DecodeString(c.SignKey)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("invalid sign key: %w", err)
	}
	authRequest := tcpTunnelAuthRequest{
		SID:          sid,
		AppID:        appID,
		URL:          "tcp://" + destAddr,
		DeviceID:     c.DeviceID,
		ConnectionID: c.ConnectionID,
		ProcHash:     env.Application.Runtime.Process.Fingerprint,
		Env:          *env,
		UserName:     c.Username,
		Lang:         c.requestLanguage(),
		DestAddr:     destAddr,
		DestIP:       destIP,
		XRequestSig:  "",
	}
	msgBytes, err := marshalTCPTunnelAuthRequest(authRequest, signKeyBytes)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := writeTCPTunnelRequest(conn, msgBytes, realDstHost, addr.Port, c.tcpTunnelZeroRTT); err != nil {
		_ = conn.Close()
		return nil, err
	}

	tunnelConn := &tcpTunnelConn{
		tlsConn: conn,
		reader:  bufio.NewReader(conn),
		raw:     !c.tcpTunnelZeroRTT,
	}
	reuse, waitErr := waitForTCPConnectReply(ctx, conn, tunnelConn.reader)
	clearDeadlineErr := conn.SetDeadline(time.Time{})
	if waitErr != nil {
		if errors.Is(waitErr, auth.ErrSessionInvalid) {
			c.fail(waitErr)
		}
		if ctx.Err() != nil {
			waitErr = ctx.Err()
		}
		if c.diagnostic != nil && errors.Is(waitErr, client.ErrTCPTunnelDenied) {
			code := "tcp_tunnel_ip_denied"
			if domainGrant {
				code = "tcp_tunnel_domain_denied"
			}
			if defaultNode {
				code += "_default_node"
			}
			c.diagnostic(code)
		}
		_ = conn.Close()
		return nil, waitErr
	}
	if clearDeadlineErr != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("failed to clear tcp tunnel handshake timeout: %w", clearDeadlineErr)
	}
	tunnelConn.reuse = c.tcpTunnelZeroRTT && reuse
	c.tcpMu.Lock()
	if c.lifecycleCtx.Err() != nil {
		c.tcpMu.Unlock()
		_ = tunnelConn.Close()
		return nil, context.Canceled
	}
	if c.tcpConns == nil {
		c.tcpConns = make(map[*tcpTunnelConn]struct{})
	}
	tunnelConn.owner = c
	c.tcpConns[tunnelConn] = struct{}{}
	c.tcpMu.Unlock()
	return tunnelConn, nil
}
