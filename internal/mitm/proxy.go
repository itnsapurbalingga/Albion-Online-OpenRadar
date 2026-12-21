package mitm

import (
	"bytes"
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

// Photon command message types (mirrors unexported constants in the photon
// package so this package can inspect unencrypted commands without importing
// internals).
const (
	msgTypeRequest     = byte(2)
	msgTypeResponse    = byte(3)
	msgTypeResponseAlt = byte(7)
	msgTypeEvent       = byte(4)
	msgTypeEncrypted   = byte(131)
)

// Direction describes which side of the proxy a packet flows from/to.
type Direction int

const (
	// DirClientToServer is traffic from the Albion client to the game server.
	DirClientToServer Direction = iota
	// DirServerToClient is traffic from the game server to the Albion client.
	DirServerToClient
)

// sessionKey uniquely identifies a session by client address and Direction.
type sessionKey struct {
	addr string
	dir  Direction
}

// session holds the cryptographic state for one MITM session between the
// Albion client and the game server. The proxy performs two independent
// Diffie-Hellman exchanges (client<->proxy and proxy<->server), yielding
// separate AES keys for each Direction.
//
// For a given Direction, the proxy derives two keys:
//   - decryptCrypto: derived from the peer's public key + our private key,
//     used to decrypt traffic arriving from the peer.
//   - encryptCrypto: derived from the remote side's public key + our private
//     key, used to encrypt traffic forwarded toward the remote side.
//
// Both keys are required before the session is "ready" to decrypt/re-encrypt
// packets.
type session struct {
	mu            sync.RWMutex
	dh            *DH
	dir           Direction
	privateKey    *big.Int
	publicKey     []byte
	peerPublic    []byte // peer's DH public value (observed from the wire)
	remotePublic  []byte // remote side's DH public value (observed from the wire)
	decryptCrypto *PhotonCrypto
	encryptCrypto *PhotonCrypto
	xorCode       *XorCode
	posDecrypter  *PositionDecrypter
	ready         bool
	readyChan     chan struct{}
}

// newSession creates a MITM session for one Direction.
func newSession(dh *DH, dir Direction, posDecrypter *PositionDecrypter) *session {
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

// setPeerPublic records the peer's DH public value and derives the decrypt
// AES key (shared = peerPublic^privateKey). Idempotent.
func (s *session) setPeerPublic(peerPublic []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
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
	s.decryptCrypto = crypto
	s.maybeReady()
	return nil
}

// setRemotePublic records the remote side's DH public value and derives the
// encrypt AES key (shared = remotePublic^privateKey). Idempotent.
func (s *session) setRemotePublic(remotePublic []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.privateKey == nil {
		return errors.New("session: local DH key not generated")
	}
	s.remotePublic = make([]byte, len(remotePublic))
	copy(s.remotePublic, remotePublic)
	shared := s.dh.SharedSecretBytes(new(big.Int).SetBytes(remotePublic), s.privateKey)
	crypto, err := NewPhotonCrypto(shared)
	if err != nil {
		return err
	}
	s.encryptCrypto = crypto
	s.maybeReady()
	return nil
}

// maybeReady marks the session ready once both decrypt and encrypt keys are
// available. Idempotent.
func (s *session) maybeReady() {
	if s.decryptCrypto != nil && s.encryptCrypto != nil && !s.ready {
		s.ready = true
		close(s.readyChan)
	}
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

// Crypto returns the session's decrypt PhotonCrypto, or nil if not yet ready.
func (s *session) Crypto() *PhotonCrypto {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.decryptCrypto
}

// EncryptCrypto returns the session's encrypt PhotonCrypto, or nil if not yet
// ready.
func (s *session) EncryptCrypto() *PhotonCrypto {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.encryptCrypto
}

// IsReady reports whether both DH keys are established.
func (s *session) IsReady() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ready
}

// decryptPayload decrypts an encrypted Photon command payload. Returns the
// decrypted plaintext.
func (s *session) decryptPayload(ciphertext []byte) ([]byte, error) {
	s.mu.RLock()
	c := s.decryptCrypto
	s.mu.RUnlock()
	if c == nil {
		return nil, ErrSessionNotReady
	}
	return c.Decrypt(ciphertext)
}

// encryptPayload encrypts a Photon command payload.
func (s *session) encryptPayload(plaintext []byte) ([]byte, error) {
	s.mu.RLock()
	c := s.encryptCrypto
	s.mu.RUnlock()
	if c == nil {
		return nil, ErrSessionNotReady
	}
	return c.Encrypt(plaintext)
}

// processEncryptedEvent takes an encrypted event payload, decrypts it,
// deserializes it, applies position decryption, and returns the event along
// with the re-encrypted payload ready for forwarding.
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
	if s.dir == DirServerToClient {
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

	// Re-encrypt the ORIGINAL plaintext for forwarding. Do NOT re-serialize
	// the modified event: DecryptEventPositions injects Parameters[4]/[5]
	// (posX/posY) into the event, and sending the Albion client an event it
	// does not expect causes a disconnect/reconnect. The decrypted event
	// (with positions) is broadcast via onEvent for the radar WebSocket; the
	// game client receives the original event bytes, re-encrypted with the
	// proxy-client session key.
	reencrypted, err := s.encryptPayload(plaintext)
	if err != nil {
		return event, nil, err
	}
	return event, reencrypted, nil
}

// processEncryptedEventForCapture decrypts an encrypted event, extracts the
// XorCode from KeySync events (server->client), decrypts player positions, and
// returns the event WITHOUT re-encrypting. It is used by passive capture
// ingestion (IngestCapturePacket) where the decrypted event is broadcast but
// the packet is not forwarded upstream, so the encrypt key is not required.
func (s *session) processEncryptedEventForCapture(encrypted []byte) (*photon.EventData, error) {
	plaintext, err := s.decryptPayload(encrypted)
	if err != nil {
		return nil, err
	}
	event, err := photon.DeserializeEvent(plaintext)
	if err != nil {
		return nil, err
	}
	photon.PostProcessEvent(event)

	// Extract XorCode from KeySync events (server->client only).
	// KeySync (602) is carried in Parameters[252] for generic events
	// (dispatch byte 1), since event.Code is a byte and cannot hold 602.
	if s.dir == DirServerToClient {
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
	return event, nil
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
	// LEB128 varint encoding, matching the Photon wire format consumed by
	// readCompressedUint32/readCount in the photon deserializer.
	for n >= 128 {
		buf = append(buf, byte(n&0x7f|0x80))
		n >>= 7
	}
	buf = append(buf, byte(n))
	return buf
}

func appendTypeAndValue(buf []byte, val any) []byte {
	switch v := val.(type) {
	case byte:
		buf = append(buf, 3) // photon.typeByte
		buf = append(buf, v)
	case int32:
		buf = append(buf, 15) // photon.typeLong1 (4-byte signed int)
		buf = binary.BigEndian.AppendUint32(buf, uint32(v))
	case int16:
		buf = append(buf, 4) // photon.typeShort
		buf = binary.BigEndian.AppendUint16(buf, uint16(v))
	case float32:
		buf = append(buf, 5) // photon.typeFloat
		buf = binary.LittleEndian.AppendUint32(buf, math.Float32bits(v))
	case float64:
		buf = append(buf, 6) // photon.typeDouble
		buf = binary.LittleEndian.AppendUint64(buf, math.Float64bits(v))
	case string:
		buf = append(buf, 7) // photon.typeString
		buf = appendString(buf, v)
	case []byte:
		buf = append(buf, 19)      // photon.typeCustom
		buf = append(buf, byte(0)) // custom type ID
		buf = appendCompressedInt(buf, len(v))
		buf = append(buf, v...)
	case photon.ByteArray:
		buf = append(buf, 19)      // photon.typeCustom
		buf = append(buf, byte(0)) // custom type ID
		buf = appendCompressedInt(buf, len(v))
		buf = append(buf, []byte(v)...)
	default:
		buf = append(buf, 8) // photon.typeNull
	}
	return buf
}

func appendString(buf []byte, s string) []byte {
	buf = appendCompressedInt(buf, len(s))
	buf = append(buf, s...)
	return buf
}

// extractXorCode extracts the 8-byte XorCode from a KeySync event's
// parameters. XorCode is carried in KeySync events (code 602) via
// Parameters[252] (event.Code is a byte and cannot hold 602); the XorCode
// itself is at Parameters[2]. Returns the code and true if found.
func extractXorCode(params map[byte]any) ([]byte, bool) {
	realCode, ok := params[252].(int16)
	if !ok || realCode != int16(eventcodes.KeySync) {
		return nil, false
	}
	code, ok := params[2].(photon.ByteArray)
	if !ok || len(code) < 8 {
		code2, ok2 := params[2].([]byte)
		if !ok2 || len(code2) < 8 {
			return nil, false
		}
		code = photon.ByteArray(code2)
	}
	return code[:8], true
}

// findByteArrayParam scans a parameter map for a ByteArray value of exactly
// the given size. It returns the raw bytes of the first match, or nil. This
// is used to locate Diffie-Hellman public keys in deserialized Photon
// operations during DH interception.
func findByteArrayParam(params map[byte]any, size int) []byte {
	for _, v := range params {
		switch ba := v.(type) {
		case photon.ByteArray:
			if len(ba) == size {
				return []byte(ba)
			}
		case []byte:
			if len(ba) == size {
				return ba
			}
		}
	}
	return nil
}

// proxy is the UDP MITM proxy. It binds to ListenAddr, forwards traffic to
// ServerAddr, and performs DH interception + AES decryption on both flows.
type proxy struct {
	cfg          Config
	dh           *DH
	conn         *net.UDPConn
	serverConn   *net.UDPConn
	sessions     map[sessionKey]*session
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
			sessions:     make(map[sessionKey]*session),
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
// Encrypted packets (photon header flags == 1) are decrypted, processed
// (XorCode extraction, position decryption), and re-encrypted for forwarding
// once the session's DH exchange is complete. Before DH completes they are
// forwarded verbatim so the handshake can proceed.
//
// Unencrypted packets are scanned for Diffie-Hellman public keys; when a
// peer's public key is observed it is substituted with the proxy's own public
// key and the peer's key is recorded so the session keys can be derived.
func (p *proxy) handleClientPacket(payload []byte, raddr *net.UDPAddr) {
	key := "unknown"
	if raddr != nil {
		key = raddr.String()
	}

	// Detect encrypted packets (flags == 1 at photon header offset 2).
	if len(payload) >= photonPHeaderLen && payload[2] == 1 {
		p.handleEncrypted(payload, key, DirClientToServer, raddr)
		return
	}

	// Unencrypted packet: intercept DH keys, parse for event passthrough,
	// then forward (possibly with substituted public key).
	payload = p.interceptDHKeys(payload, key, DirClientToServer)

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

	_ = parser.ReceivePacket(payload)
	p.forwardClient(payload, raddr)
}

// handleEncrypted processes an encrypted packet for a given Direction. When
// the session is ready it decrypts, processes (position decryption), and
// re-encrypts the payload; otherwise it falls back to forwarding verbatim.
func (p *proxy) handleEncrypted(payload []byte, key string, dir Direction, raddr *net.UDPAddr) {
	sess := p.getOrCreateSessionDir(key, dir)

	if p.onEncrypted != nil {
		p.onEncrypted()
	}

	if !sess.IsReady() {
		// DH not complete yet: forward verbatim so the handshake proceeds.
		p.forwardClient(payload, raddr)
		return
	}

	// The 12-byte Photon header is plaintext; only the command payload after
	// it is AES-encrypted. Strip the header before decryption so the session
	// receives raw ciphertext, then prepend it back to the re-encrypted
	// payload so the client gets a well-formed packet.
	ciphertext, ok := extractEncryptedPayload(payload)
	if !ok {
		if p.onError != nil {
			p.onError(errors.New("handleEncrypted: malformed encrypted packet"))
		}
		p.forwardClient(payload, raddr)
		return
	}

	event, reencrypted, err := sess.processEncryptedEvent(ciphertext)
	if err != nil {
		if p.onError != nil {
			p.onError(err)
		}
		// Fall back to forwarding verbatim on any processing failure.
		p.forwardClient(payload, raddr)
		return
	}

	if p.onEvent != nil && event != nil {
		p.onEvent(event)
	}

	if reencrypted != nil {
		// Rebuild the full Photon packet: original plaintext header +
		// re-encrypted original event bytes. The re-encrypted payload is the
		// unmodified event (no injected position parameters), so the Albion
		// client receives an event it expects and does not disconnect.
		full := make([]byte, 0, photonPHeaderLen+len(reencrypted))
		full = append(full, payload[:photonPHeaderLen]...)
		full = append(full, reencrypted...)
		p.forwardClient(full, raddr)
	} else {
		p.forwardClient(payload, raddr)
	}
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
// back to that client. Encrypted packets are decrypted, processed (position
// decryption), and re-encrypted once the session's DH exchange is complete;
// before that they are forwarded verbatim. Unencrypted packets are scanned
// for DH public keys.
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

		key := f.clientAddr.String()

		// Detect encrypted packets (flags == 1 at photon header offset 2).
		if len(payload) >= photonPHeaderLen && payload[2] == 1 {
			p.handleEncrypted(payload, key, DirServerToClient, f.clientAddr)
			continue
		}

		// Unencrypted packet: intercept DH keys, then forward.
		payload = p.interceptDHKeys(payload, key, DirServerToClient)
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

// oppositeDir returns the reverse Direction.
func oppositeDir(dir Direction) Direction {
	if dir == DirClientToServer {
		return DirServerToClient
	}
	return DirClientToServer
}

// getOrCreateSessionDir returns the session for a remote address and
// Direction, creating it if needed and starting the DH exchange
// synchronously so the public key is immediately available.
//
// Both Directions share one DH key pair. The Albion client and server each
// establish a shared secret with the proxy using the same proxy public key;
// if the two Directions used independent keys, the client and server would
// encrypt with mismatched keys, the proxy could not decrypt either direction,
// and the game connection would break (the client reconnects, producing a
// packet flood).
func (p *proxy) getOrCreateSessionDir(addr string, dir Direction) *session {
	p.sessionsMu.Lock()
	defer p.sessionsMu.Unlock()
	k := sessionKey{addr: addr, dir: dir}
	if s, ok := p.sessions[k]; ok {
		return s
	}
	sess := newSession(p.dh, dir, p.posDecrypter)
	p.sessions[k] = sess
	// Reuse the opposite Direction's key pair when one exists so both sides
	// of the proxy share a single DH key; otherwise generate a fresh pair.
	if opp, ok := p.sessions[sessionKey{addr: addr, dir: oppositeDir(dir)}]; ok && opp.privateKey != nil {
		sess.privateKey = new(big.Int).Set(opp.privateKey)
		sess.publicKey = append([]byte{}, opp.publicKey...)
	} else if _, err := sess.startDH(); err != nil {
		if p.onError != nil {
			p.onError(err)
		}
	}
	return sess
}

// interceptDHKeys scans an unencrypted Photon packet for Diffie-Hellman
// public keys. When a peer's public key (a ByteArray parameter of prime
// byte length) is observed in an operation request or response, it is:
//  1. Recorded on the session so the AES decrypt key can be derived.
//  2. Substituted with the proxy's own public key in the raw payload bytes
//     so the remote side establishes a key with the proxy instead.
//
// The (possibly modified) payload is returned.
func (p *proxy) interceptDHKeys(payload []byte, addr string, dir Direction) []byte {
	if len(payload) < photonPHeaderLen {
		return payload
	}
	if payload[2] == 1 {
		return payload // encrypted: nothing to intercept
	}

	primeByteLen := (p.dh.prime.BitLen() + 7) / 8

	sess := p.getOrCreateSessionDir(addr, dir)

	// Determine the opposite Direction so we can cross-update the paired
	// session (each Direction needs both peers' public keys).
	var oppDir Direction
	if dir == DirClientToServer {
		oppDir = DirServerToClient
	} else {
		oppDir = DirClientToServer
	}
	oppSess := p.getOrCreateSessionDir(addr, oppDir)

	// Parse the photon header and walk the commands, looking for ByteArray
	// parameters of prime byte length that represent DH public keys.
	offset := 2 // skip peerId
	offset++    // flags
	if offset+1 > len(payload) {
		return payload
	}
	commandCount := int(payload[offset])
	offset++
	offset += 8 // skip timestamp + challenge

	var replaced bool

	for i := 0; i < commandCount; i++ {
		if offset+12 > len(payload) {
			break
		}
		offset += 4 // skip cmdType, channelId, commandFlags, reserved
		cmdLen := int(binary.BigEndian.Uint32(payload[offset:]))
		offset += 4
		offset += 4  // skip reliableSequenceNumber
		cmdLen -= 12 // commandHeaderLength

		if cmdLen < 2 || offset+cmdLen > len(payload) {
			break
		}

		offset++ // signalByte
		if offset >= len(payload) {
			break
		}
		msgType := payload[offset]
		offset++
		cmdLen -= 2

		dataEnd := offset + cmdLen

		// Only unencrypted requests/responses carry DH public keys.
		if msgType == msgTypeRequest || msgType == msgTypeResponse || msgType == msgTypeResponseAlt {
			data := payload[offset:dataEnd]
			peerPub := p.findDHPublicKey(data, msgType, primeByteLen)
			if peerPub != nil && !replaced {
				// Record the peer's public key on this session (decrypt key).
				if err := sess.setPeerPublic(peerPub); err != nil {
					if p.onError != nil {
						p.onError(err)
					}
				}
				// Record the same bytes as the remote key on the opposite
				// session (encrypt key).
				if err := oppSess.setRemotePublic(peerPub); err != nil {
					if p.onError != nil {
						p.onError(err)
					}
				}

				// Substitute the proxy's public key for the peer's key in
				// the raw payload. Both keys are padded to primeByteLen, so
				// the byte count matches.
				ourPub := sess.publicKey
				if len(ourPub) == len(peerPub) {
					idx := bytes.Index(payload, peerPub)
					if idx >= 0 {
						copy(payload[idx:idx+len(ourPub)], ourPub)
						replaced = true
					}
				}
			}
		}

		offset = dataEnd
	}

	return payload
}

// findDHPublicKey scans the data payload of an unencrypted Photon operation
// (request or response) and returns the first ByteArray parameter of exactly
// primeByteLen size, which is treated as a Diffie-Hellman public key. The
// msgType determines whether the payload starts with an operation code
// (request) or an operation code + return code (response).
func (p *proxy) findDHPublicKey(data []byte, msgType byte, primeByteLen int) []byte {
	if len(data) < 1 {
		return nil
	}
	buf := bytes.NewBuffer(data)

	// Skip operation code.
	if _, err := buf.ReadByte(); err != nil {
		return nil
	}

	// Responses carry a 2-byte return code after the op code.
	if msgType == msgTypeResponse || msgType == msgTypeResponseAlt {
		if buf.Len() < 2 {
			return nil
		}
		buf.Next(2)
		// Responses may carry a debug message before the parameter table.
		// Attempt to read and skip it; if it isn't a string we ignore it.
		if buf.Len() > 0 {
			tc, err := buf.ReadByte()
			if err == nil {
				skipDeserializedValue(buf, tc)
			}
		}
	}

	// Read parameter table count.
	if buf.Len() < 1 {
		return nil
	}
	count := int(readCompressedUint32(buf))

	for i := 0; i < count && buf.Len() > 0; i++ {
		if buf.Len() < 2 {
			break
		}
		_, err := buf.ReadByte() // parameter key
		if err != nil {
			break
		}
		tc, err := buf.ReadByte() // parameter type
		if err != nil {
			break
		}

		if tc == 0x13 {
			// ByteArray / custom type: [customTypeID byte] + compressed int length + raw bytes.
			// typeCustom carries an extra custom-type-id byte before the size.
			if buf.Len() < 1 {
				break
			}
			buf.Next(1) // skip custom type ID
			if buf.Len() < 1 {
				break
			}
			// Read compressed int length.
			ln := readCompressedUint32(buf)
			if int(ln) == primeByteLen && buf.Len() >= int(ln) {
				ba := make([]byte, ln)
				if _, err := buf.Read(ba); err == nil {
					return ba
				}
			}
			// Skip the bytes regardless.
			if int(ln) <= buf.Len() {
				buf.Next(int(ln))
			}
		} else {
			skipDeserializedValue(buf, tc)
		}
	}

	return nil
}

// skipDeserializedValue advances buf past a single serialized value of the
// given type code, mirroring photon.deserialize's wire format. It is
// best-effort: on truncation it stops without error.
func skipDeserializedValue(buf *bytes.Buffer, tc byte) {
	switch tc {
	case 0: // typeUnknown / typeNull
		return
	case 2: // typeBoolean
		buf.Next(1)
	case 3: // typeByte
		buf.Next(1)
	case 4: // typeShort
		buf.Next(2)
	case 5: // typeFloat
		buf.Next(4)
	case 6: // typeDouble
		buf.Next(8)
	case 7: // typeString
		n := readCompressedUint32(buf)
		if int(n) <= buf.Len() {
			buf.Next(int(n))
		}
	case 9: // typeCompressedInt
		readCompressedUint32(buf)
	case 10: // typeCompressedLong
		readCompressedUint64(buf)
	case 11: // typeInt1
		buf.Next(1)
	case 12: // typeInt1Neg
		buf.Next(1)
	case 13: // typeInt2
		buf.Next(2)
	case 14: // typeInt2Neg
		buf.Next(2)
	case 15: // typeLong1
		buf.Next(1)
	case 16: // typeLong1Neg
		buf.Next(1)
	case 17: // typeLong2
		buf.Next(4)
	case 18: // typeLong2Neg
		buf.Next(4)
	case 19: // typeCustom (ByteArray): [customTypeID byte] + compressed int length + raw bytes
		if buf.Len() < 1 {
			return
		}
		buf.Next(1) // skip custom type ID
		n := readCompressedUint32(buf)
		if int(n) <= buf.Len() {
			buf.Next(int(n))
		}
	case 20: // typeDictionary
		skipHashtable(buf)
	case 21: // typeHashtable
		skipHashtable(buf)
	case 23: // typeObjectArray
		skipArray(buf)
	default:
		if tc&0x80 != 0 { // typeArray bit
			elem := tc &^ 0x80
			n := readCompressedUint32(buf)
			for i := uint32(0); i < n && buf.Len() > 0; i++ {
				skipDeserializedValue(buf, elem)
			}
		}
	}
}

func skipHashtable(buf *bytes.Buffer) {
	if buf.Len() < 2 {
		return
	}
	buf.Next(2) // keyTC + valTC
	n := readCompressedUint32(buf)
	for i := uint32(0); i < n && buf.Len() > 0; i++ {
		if buf.Len() < 1 {
			return
		}
		kt, _ := buf.ReadByte()
		skipDeserializedValue(buf, kt)
		if buf.Len() < 1 {
			return
		}
		vt, _ := buf.ReadByte()
		skipDeserializedValue(buf, vt)
	}
}

func skipArray(buf *bytes.Buffer) {
	n := readCompressedUint32(buf)
	if buf.Len() < 1 {
		return
	}
	tc, _ := buf.ReadByte()
	for i := uint32(0); i < n && buf.Len() > 0; i++ {
		skipDeserializedValue(buf, tc)
	}
}

// readCompressedUint64 reads a variable-length uint64 (7 bits per byte).
func readCompressedUint64(buf *bytes.Buffer) uint64 {
	var value uint64
	shift := uint(0)
	for {
		b, err := buf.ReadByte()
		if err != nil {
			return 0
		}
		value |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return value
		}
		shift += 7
		if shift >= 70 {
			return 0
		}
	}
}

// readCompressedUint32 reads a variable-length uint32 (7 bits per byte).
func readCompressedUint32(buf *bytes.Buffer) uint32 {
	var value uint32
	shift := uint(0)
	for {
		b, err := buf.ReadByte()
		if err != nil {
			return 0
		}
		value |= uint32(b&0x7f) << shift
		if b&0x80 == 0 {
			return value
		}
		shift += 7
		if shift >= 35 {
			return 0
		}
	}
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

// IngestCapturePacket feeds a captured UDP payload into the MITM proxy for
// AES decryption and player-position extraction. Unlike the in-path loop, this
// does not forward anything upstream: it is intended for passive capture
// pipelines (libpcap or PCAP-over-TCP from PCAPdroid) that want decrypted
// player positions without routing the Albion client through the proxy.
//
// Encrypted packets are decrypted, positions are decrypted via the XorCode,
// and the resulting event is emitted through onEvent (-> WebSocket broadcast).
// Unencrypted packets are scanned for Diffie-Hellman public keys to advance
// the session state, but their events are left to the passive parser to avoid
// double-broadcasting.
func (p *Proxy) IngestCapturePacket(payload []byte, dir Direction) {
	key := "capture"
	if len(payload) >= photonPHeaderLen && payload[2] == 1 {
		p.ingestEncrypted(payload, key, dir)
		return
	}
	// Unencrypted: intercept DH keys only; passive parser emits events.
	p.interceptDHKeys(payload, key, dir)
}

func (p *proxy) ingestEncrypted(payload []byte, key string, dir Direction) {
	sess := p.getOrCreateSessionDir(key, dir)
	if p.onEncrypted != nil {
		p.onEncrypted()
	}
	if !sess.IsReady() {
		// DH exchange not complete yet: cannot decrypt. Drop silently;
		// future packets will retry once keys are established.
		return
	}
	// The UDP datagram is a full Photon packet (12-byte header with flags==1)
	// followed by the AES ciphertext that decryptPayload/processEncryptedEvent
	// expects. Strip the header so the session receives raw ciphertext.
	ciphertext, ok := extractEncryptedPayload(payload)
	if !ok {
		return
	}
	// Passive capture only needs decryption (and position extraction); it does
	// not re-encrypt for forwarding. Accept a session that has a decrypt key
	// even if the encrypt key (opposite-direction) is not yet established.
	if sess.Crypto() == nil {
		return
	}
	event, err := sess.processEncryptedEventForCapture(ciphertext)
	if err != nil {
		if p.onError != nil {
			p.onError(err)
		}
		return
	}
	if p.onEvent != nil && event != nil {
		p.onEvent(event)
	}
}

// extractEncryptedPayload returns the AES ciphertext portion of a fully
// encrypted Photon packet (Photon header flags == 1). The 12-byte header
// (peerId, flags, commandCount, timestamp+challenge) precedes the ciphertext
// that PhotonCrypto.Decrypt and processEncryptedEvent expect.
func extractEncryptedPayload(payload []byte) ([]byte, bool) {
	if len(payload) < photonPHeaderLen || payload[2] != 1 {
		return nil, false
	}
	return payload[photonPHeaderLen:], true
}

const photonPHeaderLen = 12

func (p *proxy) isClosed() bool {
	p.closeMu.Lock()
	defer p.closeMu.Unlock()
	return p.closed
}
