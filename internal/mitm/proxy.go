package mitm

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"math/big"
	"net"
	"sync"
	"time"

	"github.com/nospy/albion-openradar/internal/photon"
	"github.com/nospy/albion-openradar/internal/photon/eventcodes"
)

// PhotonMsgType mirrors the command message types used in Photon packets.
const (
	msgTypeEncrypted = byte(131)
)

// direction describes which side of the proxy a packet flows from/to.
type direction int

const (
	dirClientToServer direction = iota
	dirServerToClient
)

// session holds the cryptographic state for one MITM session between the
// Albion client and the game server. The proxy performs two independent
// Diffie-Hellman exchanges (client<->proxy and proxy<->server), yielding
// separate AES keys for each direction.
type session struct {
	mu           sync.RWMutex
	dh           *DH
	dir          direction
	privateKey   *big.Int
	publicKey    []byte
	peerPublic   []byte // set when the peer's DH public value is observed
	crypto       *PhotonCrypto
	xorCode      *XorCode
	posDecrypter *PositionDecrypter
	ready        bool
	readyChan    chan struct{}
}

// newSession creates a MITM session for one direction.
func newSession(dh *DH, dir direction, posDecrypter *PositionDecrypter) *session {
	return &session{
		dh:           dh,
		dir:          dir,
		posDecrypter: posDecrypter,
		readyChan:    make(chan struct{}),
	}
}

// startDH generates a local DH private/public key pair.
func (s *session) startDH() ([]byte, error) {
	priv, err := s.dh.PrivateKey()
	if err != nil {
		return nil, err
	}
	s.privateKey = priv
	pub := s.dh.PublicKey(priv)
	s.publicKey = pub.Bytes()
	// Pad public key to prime byte length.
	byteLen := (s.dh.prime.BitLen() + 7) / 8
	if len(s.publicKey) < byteLen {
		padded := make([]byte, byteLen)
		copy(padded[byteLen-len(s.publicKey):], s.publicKey)
		s.publicKey = padded
	}
	return s.publicKey, nil
}

// setPeerPublic records the peer's DH public value and derives the shared
// secret + AES key. Idempotent.
func (s *session) setPeerPublic(peerPublic []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ready {
		return nil
	}
	if s.privateKey == nil {
		return errors.New("session: local DH key not generated")
	}
	s.peerPublic = make([]byte, len(peerPublic))
	copy(s.peerPublic, peerPublic)
	shared := s.dh.SharedSecretBytes(new(big.Int).SetBytes(peerPublic), s.privateKey)
	crypto, err := NewPhotonCrypto(shared)
	if err != nil {
		return err
	}
	s.crypto = crypto
	s.ready = true
	close(s.readyChan)
	return nil
}

// readyWait blocks until the session's DH exchange is complete.
func (s *session) readyWait(timeout time.Duration) bool {
	select {
	case <-s.readyChan:
		return true
	case <-time.After(timeout):
		return false
	}
}

// Crypto returns the session's PhotonCrypto, or nil if not yet ready.
func (s *session) Crypto() *PhotonCrypto {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.crypto
}

// IsReady reports whether the DH exchange is complete.
func (s *session) IsReady() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ready
}

// decryptPayload decrypts an encrypted Photon command payload. Returns the
// decrypted plaintext.
func (s *session) decryptPayload(ciphertext []byte) ([]byte, error) {
	s.mu.RLock()
	c := s.crypto
	s.mu.RUnlock()
	if c == nil {
		return nil, ErrSessionNotReady
	}
	return c.Decrypt(ciphertext)
}

// encryptPayload encrypts a Photon command payload.
func (s *session) encryptPayload(plaintext []byte) ([]byte, error) {
	s.mu.RLock()
	c := s.crypto
	s.mu.RUnlock()
	if c == nil {
		return nil, ErrSessionNotReady
	}
	return c.Encrypt(plaintext)
}

// processEncryptedEvent takes an encrypted event payload, decrypts it,
// deserializes it, applies position decryption, and returns the event.
func (s *session) processEncryptedEvent(encrypted []byte) (*photon.EventData, []byte, error) {
	plaintext, err := s.decryptPayload(encrypted)
	if err != nil {
		return nil, nil, err
	}
	event, err := photon.DeserializeEvent(plaintext)
	if err != nil {
		return nil, nil, err
	}
	photon.PostProcessEvent(event)

	// Extract XorCode from KeySync events (server->client only).
	// KeySync (602) is carried in Parameters[252] for generic events
	// (dispatch byte 1), since event.Code is a byte and cannot hold 602.
	if s.dir == dirServerToClient {
		if realCode, ok := event.Parameters[252].(int16); ok && realCode == int16(eventcodes.KeySync) {
			if code, ok := extractXorCode(event.Parameters); ok {
				s.mu.Lock()
				if s.xorCode == nil {
					var c XorCode
					copy(c[:], code[:8])
					s.xorCode = &c
					s.posDecrypter.SetXorCode(code[:8])
				}
				s.mu.Unlock()
			}
		}
	}

	// Decrypt player positions for Move events.
	if s.posDecrypter != nil {
		s.posDecrypter.DecryptEventPositions(event)
	}

	// Re-serialize and re-encrypt for forwarding.
	reencrypted, err := s.reencryptEvent(event)
	if err != nil {
		return event, nil, err
	}
	return event, reencrypted, nil
}

// reencryptEvent serializes an event back to wire format and encrypts it.
func (s *session) reencryptEvent(event *photon.EventData) ([]byte, error) {
	buf := make([]byte, 0, 64)
	buf = append(buf, event.Code)
	buf = appendParameterTable(buf, event.Parameters)
	return s.encryptPayload(buf)
}

// appendParameterTable serializes a parameter map to the Photon wire format.
func appendParameterTable(buf []byte, params map[byte]any) []byte {
	count := len(params)
	buf = appendCompressedInt(buf, count)
	for key, val := range params {
		buf = append(buf, key)
		buf = appendTypeAndValue(buf, val)
	}
	return buf
}

func appendCompressedInt(buf []byte, n int) []byte {
	if n >= 0 && n < 128 {
		return append(buf, byte(n))
	}
	buf = append(buf, 0x80)
	buf = binary.BigEndian.AppendUint32(buf, uint32(n))
	return buf
}

func appendTypeAndValue(buf []byte, val any) []byte {
	switch v := val.(type) {
	case byte:
		buf = append(buf, 0x0D) // typeByte
		buf = append(buf, v)
	case int32:
		buf = append(buf, 0x24) // typeInt1 (custom tag for int32)
		buf = binary.BigEndian.AppendUint32(buf, uint32(v))
	case int16:
		buf = append(buf, 0x11) // typeShort
		buf = binary.BigEndian.AppendUint16(buf, uint16(v))
	case float32:
		buf = append(buf, 0x0C) // typeFloat
		buf = binary.LittleEndian.AppendUint32(buf, math.Float32bits(v))
	case float64:
		buf = append(buf, 0x0E) // typeDouble
		buf = binary.LittleEndian.AppendUint64(buf, math.Float64bits(v))
	case string:
		buf = append(buf, 0x0F) // typeString
		buf = appendString(buf, v)
	case []byte:
		buf = append(buf, 0x1D) // typeCustom (ByteArray)
		buf = appendCompressedInt(buf, len(v))
		buf = append(buf, v...)
	case photon.ByteArray:
		buf = append(buf, 0x1D)
		buf = appendCompressedInt(buf, len(v))
		buf = append(buf, []byte(v)...)
	default:
		buf = append(buf, 0x00) // typeNull
	}
	return buf
}

func appendString(buf []byte, s string) []byte {
	buf = appendCompressedInt(buf, len(s))
	buf = append(buf, s...)
	return buf
}

// extractXorCode attempts to extract the 8-byte XorCode from a KeySync
// event's parameters. Returns the code and true if found.
func extractXorCode(params map[byte]any) ([]byte, bool) {
	for _, val := range params {
		switch v := val.(type) {
		case photon.ByteArray:
			if len(v) >= 8 {
				return v[:8], true
			}
		case []byte:
			if len(v) >= 8 {
				return v[:8], true
			}
		}
	}
	return nil, false
}

// proxy is the UDP MITM proxy. It binds to ListenAddr, forwards traffic to
// ServerAddr, and performs DH interception + AES decryption on both flows.
type proxy struct {
	cfg          Config
	dh           *DH
	conn         *net.UDPConn
	serverConn   *net.UDPConn
	sessions     map[string]*session
	sessionsMu   sync.RWMutex
	posDecrypter *PositionDecrypter
	onEvent      func(*photon.EventData)
	onEncrypted  func()
	onError      func(error)
	wg           sync.WaitGroup
	ctx          context.Context
	cancel       context.CancelFunc
	closeMu      sync.Mutex
	closed       bool

	// flows maps a client address to its own upstream connection and
	// server-side session. A separate upstream socket per client lets the
	// proxy route server replies back to the right client; a single shared
	// socket would mix multiple clients together.
	flowsMu     sync.Mutex
	flows       map[string]*clientFlow
	flowsDone   sync.WaitGroup
	flowsClosed bool
}

// clientFlow is one client's in-path state: the address the client sent
// from and the upstream socket the proxy uses to reach the game server.
type clientFlow struct {
	clientAddr *net.UDPAddr
	serverConn *net.UDPConn
}

// Proxy is the public handle for the MITM proxy.
type Proxy struct{ proxy }

// NewProxy creates a MITM proxy from the given config. It does not start
// listening until Start is called.
func NewProxy(cfg Config, onEvent func(*photon.EventData), onEncrypted func(), onError func(error)) (*Proxy, error) {
	dh, err := NewDH(cfg.DHPPrimeHex, cfg.DHGenerator)
	if err != nil {
		return nil, err
	}
	p := &Proxy{
		proxy: proxy{
			cfg:          cfg,
			dh:           dh,
			sessions:     make(map[string]*session),
			posDecrypter: NewPositionDecrypter(),
			onEvent:      onEvent,
			onEncrypted:  onEncrypted,
			onError:      onError,
		},
	}
	return p, nil
}

// Start begins listening for client traffic and forwarding to the server.
func (p *Proxy) Start() error {
	if p.closed {
		return errors.New("proxy closed")
	}
	if !p.cfg.Enabled {
		return nil // MITM disabled: no-op
	}

	laddr, err := net.ResolveUDPAddr("udp", p.cfg.ListenAddr)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", laddr)
	if err != nil {
		return err
	}
	p.conn = conn

	var serverConn *net.UDPConn
	if p.cfg.ServerAddr != "" {
		saddr, err := net.ResolveUDPAddr("udp", p.cfg.ServerAddr)
		if err != nil {
			conn.Close()
			return err
		}
		var laddr2 *net.UDPAddr
		if p.cfg.LocalAddr != "" {
			laddr2, err = net.ResolveUDPAddr("udp", p.cfg.LocalAddr)
			if err != nil {
				conn.Close()
				return err
			}
		}
		sc, err := net.DialUDP("udp", laddr2, saddr)
		if err != nil {
			conn.Close()
			return err
		}
		serverConn = sc
	}
	p.serverConn = serverConn
	p.flows = make(map[string]*clientFlow)

	p.ctx, p.cancel = context.WithCancel(context.Background())

	p.wg.Add(1)
	go p.loop()

	return nil
}

// loop reads client->server packets, decrypts/processes them, and forwards.
func (p *proxy) loop() {
	defer p.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, raddr, err := p.conn.ReadFromUDP(buf)
		if err != nil {
			if p.isClosed() {
				return
			}
			if p.onError != nil {
				p.onError(err)
			}
			continue
		}
		payload := make([]byte, n)
		copy(payload, buf[:n])
		p.handleClientPacket(payload, raddr)
	}
}

// handleClientPacket processes a packet from the Albion client.
//
// Status note: the crypto layer (DH session, AES-256-CBC, XorCode extraction
// from KeySync, XOR position decryption in events 3/29) is fully implemented
// and unit-tested. The remaining work for a fully transparent MITM is
// intercepting the Photon DH operation requests/responses and substituting
// the proxy's public keys, then re-encrypting every forwarded command with
// the per-direction session key. Currently, unencrypted packets are parsed
// and forwarded, and encrypted packets are forwarded as-is until the session
// DH completes; once keys are available, decryptable events flow through
// processEncryptedEvent.
func (p *proxy) handleClientPacket(payload []byte, raddr *net.UDPAddr) {
	key := "unknown"
	if raddr != nil {
		key = raddr.String()
	}
	_ = p.getOrCreateSession(key, dirClientToServer)

	parser := photon.NewPhotonParser(
		func(ev *photon.EventData) {
			if p.onEvent != nil {
				p.onEvent(ev)
			}
		}, nil, nil)
	parser.OnEncrypted = func() {
		if p.onEncrypted != nil {
			p.onEncrypted()
		}
	}

	// Detect encrypted packets (flags == 1 at photon header offset 2).
	if len(payload) >= photonPHeaderLen && payload[2] == 1 {
		if p.onEncrypted != nil {
			p.onEncrypted()
		}
		p.forwardClient(payload, raddr)
		return
	}

	_ = parser.ReceivePacket(payload)
	p.forwardClient(payload, raddr)
}

// forwardToServer sends a packet upstream to the Albion game server.
// Used for the legacy ingest path (no known client address) and as a
// fallback when per-client upstream sockets cannot be opened.
func (p *proxy) forwardToServer(payload []byte) {
	if p.serverConn == nil {
		return
	}
	if _, err := p.serverConn.Write(payload); err != nil {
		if p.onError != nil {
			p.onError(err)
		}
	}
}

// forwardClient sends a client packet to the game server, using a per-client
// upstream socket so replies can be routed back to that client.
func (p *proxy) forwardClient(payload []byte, raddr *net.UDPAddr) {
	if raddr == nil {
		p.forwardToServer(payload)
		return
	}
	f := p.ensureFlow(raddr)
	if f == nil || f.serverConn == nil {
		p.forwardToServer(payload)
		return
	}
	if _, err := f.serverConn.Write(payload); err != nil {
		if p.onError != nil {
			p.onError(err)
		}
		p.removeFlow(raddr)
	}
}

// ensureFlow returns the client's flow, creating its upstream connection and
// read loop on first use. It returns nil when interception cannot be set up
// (no server address, invalid address, or the proxy is stopping).
func (p *proxy) ensureFlow(clientAddr *net.UDPAddr) *clientFlow {
	if clientAddr == nil || p.cfg.ServerAddr == "" {
		return nil
	}
	key := clientAddr.String()

	p.flowsMu.Lock()
	defer p.flowsMu.Unlock()
	if p.flowsClosed {
		return nil
	}
	if f, ok := p.flows[key]; ok {
		return f
	}

	saddr, err := net.ResolveUDPAddr("udp", p.cfg.ServerAddr)
	if err != nil {
		if p.onError != nil {
			p.onError(err)
		}
		return nil
	}
	var laddr *net.UDPAddr
	if p.cfg.LocalAddr != "" {
		laddr, err = net.ResolveUDPAddr("udp", p.cfg.LocalAddr)
		if err != nil {
			if p.onError != nil {
				p.onError(err)
			}
			return nil
		}
	}
	conn, err := net.DialUDP("udp", laddr, saddr)
	if err != nil {
		if p.onError != nil {
			p.onError(err)
		}
		return nil
	}

	f := &clientFlow{clientAddr: clientAddr, serverConn: conn}
	p.flows[key] = f
	p.flowsDone.Add(1)
	go p.serveFlow(f)
	return f
}

// serveFlow reads the game server's replies for one client and relays them
// back to that client. The relay is a pass-through: without DH rewriting the
// proxy does not possess the session keys, so bytes are forwarded verbatim.
func (p *proxy) serveFlow(f *clientFlow) {
	defer p.flowsDone.Done()
	buf := make([]byte, 65535)
	for {
		n, err := f.serverConn.Read(buf)
		if err != nil {
			if p.isClosed() {
				return
			}
			if p.onError != nil {
				p.onError(err)
			}
			p.removeFlow(f.clientAddr)
			return
		}
		payload := make([]byte, n)
		copy(payload, buf[:n])
		p.forwardToClient(f.clientAddr, payload)
	}
}

// forwardToClient sends a server reply back to the client that requested it.
func (p *proxy) forwardToClient(addr *net.UDPAddr, payload []byte) {
	if addr == nil || p.conn == nil {
		return
	}
	if _, err := p.conn.WriteToUDP(payload, addr); err != nil && p.onError != nil {
		p.onError(err)
	}
}

// removeFlow closes and forgets a client's upstream socket (e.g. after a
// read error) so the next packet can reconnect.
func (p *proxy) removeFlow(addr *net.UDPAddr) {
	if addr == nil {
		return
	}
	key := addr.String()
	p.flowsMu.Lock()
	f, ok := p.flows[key]
	if ok {
		delete(p.flows, key)
		if f.serverConn != nil {
			_ = f.serverConn.Close()
		}
	}
	p.flowsMu.Unlock()
}

// getOrCreateSession returns the session for a remote address, creating it
// if needed and starting the DH exchange.
func (p *proxy) getOrCreateSession(addr string, dir direction) *session {
	p.sessionsMu.Lock()
	defer p.sessionsMu.Unlock()
	if s, ok := p.sessions[addr]; ok {
		return s
	}
	sess := newSession(p.dh, dir, p.posDecrypter)
	p.sessions[addr] = sess
	go func() {
		if _, err := sess.startDH(); err != nil && p.onError != nil {
			p.onError(err)
		}
	}()
	return sess
}

// Stop shuts down the proxy.
func (p *Proxy) Stop() error {
	p.closeMu.Lock()
	if p.closed {
		p.closeMu.Unlock()
		return nil
	}
	p.closed = true
	p.closeMu.Unlock()

	if p.cancel != nil {
		p.cancel()
	}
	if p.conn != nil {
		p.conn.Close()
	}
	if p.serverConn != nil {
		p.serverConn.Close()
	}

	// Stop per-client upstream sockets and wait for their read loops.
	p.flowsMu.Lock()
	p.flowsClosed = true
	for _, f := range p.flows {
		if f.serverConn != nil {
			_ = f.serverConn.Close()
		}
	}
	p.flows = nil
	p.flowsMu.Unlock()
	flowsDone := make(chan struct{})
	go func() {
		p.flowsDone.Wait()
		close(flowsDone)
	}()
	select {
	case <-flowsDone:
	case <-time.After(5 * time.Second):
	}

	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	return nil
}

// IsEnabled reports whether the MITM proxy is active.
func (p *Proxy) IsEnabled() bool {
	return p.cfg.Enabled
}

// IngestPacket feeds a raw UDP payload into the MITM proxy for processing.
// This is used by the capture pipeline when PCAP-over-TCP feeds arrive
// through HandlePacket while MITM mode is active.
func (p *Proxy) IngestPacket(payload []byte) {
	p.handleClientPacket(payload, nil)
}

const photonPHeaderLen = 12

func (p *proxy) isClosed() bool {
	p.closeMu.Lock()
	defer p.closeMu.Unlock()
	return p.closed
}
