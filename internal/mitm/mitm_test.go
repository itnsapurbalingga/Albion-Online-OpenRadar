package mitm

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/big"
	"testing"

	"github.com/nospy/albion-openradar/internal/photon"
	"github.com/nospy/albion-openradar/internal/photon/eventcodes"
	"github.com/stretchr/testify/require"
)

func TestDH_PrivateKeyInRange(t *testing.T) {
	dh, err := NewDH(DefaultConfig().DHPPrimeHex, DefaultConfig().DHGenerator)
	require.NoError(t, err)

	priv, err := dh.PrivateKey()
	require.NoError(t, err)
	require.GreaterOrEqual(t, priv.Cmp(big.NewInt(1)), 0)
	pMinus2 := new(big.Int).Sub(dh.prime, big.NewInt(2))
	require.LessOrEqual(t, priv.Cmp(pMinus2), 0)
}

func TestDH_PublicKey(t *testing.T) {
	dh, err := NewDH(DefaultConfig().DHPPrimeHex, DefaultConfig().DHGenerator)
	require.NoError(t, err)

	priv, err := dh.PrivateKey()
	require.NoError(t, err)
	pub := dh.PublicKey(priv)
	require.NotNil(t, pub)
	require.Greater(t, pub.Sign(), 0)
}

func TestDH_SharedSecretMatch(t *testing.T) {
	dh, err := NewDH(DefaultConfig().DHPPrimeHex, DefaultConfig().DHGenerator)
	require.NoError(t, err)

	// Alice
	aPriv, _ := dh.PrivateKey()
	aPub := dh.PublicKey(aPriv)

	// Bob
	bPriv, _ := dh.PrivateKey()
	bPub := dh.PublicKey(bPriv)

	// Shared secrets must match
	aSecret := dh.SharedSecret(bPub, aPriv)
	bSecret := dh.SharedSecret(aPub, bPriv)
	require.Equal(t, aSecret, bSecret)

	// Shared secret bytes must be same length and content
	aBytes := dh.SharedSecretBytes(bPub, aPriv)
	bBytes := dh.SharedSecretBytes(aPub, bPriv)
	require.Equal(t, aBytes, bBytes)
}

func TestPhotonCrypto_EncryptDecryptRoundTrip(t *testing.T) {
	dh, err := NewDH(DefaultConfig().DHPPrimeHex, DefaultConfig().DHGenerator)
	require.NoError(t, err)

	priv, _ := dh.PrivateKey()
	pub := dh.PublicKey(priv)
	shared := dh.SharedSecretBytes(pub, priv)

	crypto, err := NewPhotonCrypto(shared)
	require.NoError(t, err)

	plaintext := []byte("hello photon encrypted payload")
	ciphertext, err := crypto.Encrypt(plaintext)
	require.NoError(t, err)
	require.NotEqual(t, plaintext, ciphertext)

	decrypted, err := crypto.Decrypt(ciphertext)
	require.NoError(t, err)
	require.Equal(t, plaintext, decrypted)
}

func TestPhotonCrypto_DecryptInvalidPadding(t *testing.T) {
	dh, err := NewDH(DefaultConfig().DHPPrimeHex, DefaultConfig().DHGenerator)
	require.NoError(t, err)

	priv, _ := dh.PrivateKey()
	pub := dh.PublicKey(priv)
	shared := dh.SharedSecretBytes(pub, priv)

	crypto, err := NewPhotonCrypto(shared)
	require.NoError(t, err)

	// Wrong length (not multiple of block size)
	_, err = crypto.Decrypt([]byte{0x01, 0x02, 0x03})
	require.Error(t, err)
}

func TestPositionDecrypter_SetXorCode(t *testing.T) {
	p := NewPositionDecrypter()
	require.Nil(t, p.XorCode())

	err := p.SetXorCode([]byte{1, 2, 3})
	require.Error(t, err) // too short

	err = p.SetXorCode([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	require.NoError(t, err)
	require.NotNil(t, p.XorCode())
	require.Equal(t, byte(1), p.XorCode()[0])
	require.Equal(t, byte(8), p.XorCode()[7])
}

func TestPositionDecrypter_DecryptMovePosition(t *testing.T) {
	p := NewPositionDecrypter()
	xorCode := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	require.NoError(t, p.SetXorCode(xorCode))

	// Build a mode=3 move blob with X=100.0f, Y=200.0f at offsets 9-12, 13-16
	xBits := math.Float32bits(100.0)
	yBits := math.Float32bits(200.0)

	raw := make(photon.ByteArray, 30)
	raw[0] = 3 // mode
	encX := make([]byte, 4)
	encY := make([]byte, 4)
	binary.LittleEndian.PutUint32(encX, xBits)
	binary.LittleEndian.PutUint32(encY, yBits)
	for i := range 4 {
		raw[9+i] = encX[i] ^ xorCode[i]
		raw[13+i] = encY[i] ^ xorCode[i+4]
	}

	x, y, ok := p.DecryptMovePosition(raw)
	require.True(t, ok)
	require.Equal(t, float32(100.0), x)
	require.Equal(t, float32(200.0), y)
}

func TestPositionDecrypter_DecryptMovePosition_Mode4(t *testing.T) {
	p := NewPositionDecrypter()
	xorCode := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	require.NoError(t, p.SetXorCode(xorCode))

	// Mode 4 (22 bytes) has no positions
	raw := make(photon.ByteArray, 22)
	raw[0] = 4 // mode

	_, _, ok := p.DecryptMovePosition(raw)
	require.False(t, ok)
}

func TestPositionDecrypter_DecryptMovePosition_NoXorCode(t *testing.T) {
	p := NewPositionDecrypter()
	raw := make(photon.ByteArray, 30)
	raw[0] = 3

	_, _, ok := p.DecryptMovePosition(raw)
	require.False(t, ok)
}

func TestPositionDecrypter_DecryptEventPositions(t *testing.T) {
	p := NewPositionDecrypter()
	xorCode := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	require.NoError(t, p.SetXorCode(xorCode))

	xBits := math.Float32bits(42.5)
	yBits := math.Float32bits(-17.25)

	raw := make(photon.ByteArray, 30)
	raw[0] = 3 // mode
	encX := make([]byte, 4)
	encY := make([]byte, 4)
	binary.LittleEndian.PutUint32(encX, xBits)
	binary.LittleEndian.PutUint32(encY, yBits)
	for i := range 4 {
		raw[9+i] = encX[i] ^ xorCode[i]
		raw[13+i] = encY[i] ^ xorCode[i+4]
	}

	event := &photon.EventData{
		Code:       eventcodes.Move,
		Parameters: map[byte]any{1: raw},
	}
	p.DecryptEventPositions(event)

	x, okX := event.Parameters[4].(float32)
	y, okY := event.Parameters[5].(float32)
	require.True(t, okX)
	require.True(t, okY)
	require.Equal(t, float32(42.5), x)
	require.Equal(t, float32(-17.25), y)
}

func TestPositionDecrypter_DecryptEventPositions_NewCharacter(t *testing.T) {
	p := NewPositionDecrypter()
	xorCode := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	require.NoError(t, p.SetXorCode(xorCode))

	// NewCharacter spawn events carry the XOR-encrypted position as a
	// ByteArray param (slot 5 here), two floats at offsets 0 (X) and 4 (Y).
	xBits := math.Float32bits(77.75)
	yBits := math.Float32bits(-33.25)
	raw := make(photon.ByteArray, 8)
	binary.LittleEndian.PutUint32(raw[0:4], xBits)
	binary.LittleEndian.PutUint32(raw[4:8], yBits)
	for i := range 4 {
		raw[i] ^= xorCode[i]
		raw[4+i] ^= xorCode[4+i]
	}

	event := &photon.EventData{
		Code: eventcodes.NewCharacter,
		Parameters: map[byte]any{
			0: int32(12345),
			5: raw,
		},
	}
	p.DecryptEventPositions(event)

	x, okX := event.Parameters[4].(float32)
	y, okY := event.Parameters[5].(float32)
	require.True(t, okX)
	require.True(t, okY)
	require.InDelta(t, float64(77.75), float64(x), 0.001)
	require.InDelta(t, float64(-33.25), float64(y), 0.001)
}

func TestExtractXorCode_FromKeySync(t *testing.T) {
	params := map[byte]any{
		252: int16(eventcodes.KeySync),
		2:   photon.ByteArray{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04},
	}
	code, ok := extractXorCode(params)
	require.True(t, ok)
	require.Equal(t, []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04}, code)
}

func TestExtractXorCode_NotFound(t *testing.T) {
	params := map[byte]any{
		1: "not a byte array",
		2: int32(42),
	}
	_, ok := extractXorCode(params)
	require.False(t, ok)
}

func TestProcessEncryptedEvent_DecryptsPlayerPositions(t *testing.T) {
	dh, err := NewDH(DefaultConfig().DHPPrimeHex, DefaultConfig().DHGenerator)
	require.NoError(t, err)

	// Proxy generates its own DH key pair.
	sess := newSession(dh, DirServerToClient, NewPositionDecrypter())
	_, _ = sess.startDH()

	// Peer (game server) generates its own DH key pair.
	peerPriv, _ := dh.PrivateKey()
	peerPub := dh.PublicKey(peerPriv)

	// Both sides derive the same shared secret.
	shared := dh.SharedSecretBytes(peerPub, sess.privateKey)
	crypto, err := NewPhotonCrypto(shared)
	require.NoError(t, err)

	// Establish both decrypt and encrypt keys on the session.
	require.NoError(t, sess.setPeerPublic(peerPub.Bytes()))
	require.NoError(t, sess.setRemotePublic(peerPub.Bytes()))
	require.True(t, sess.IsReady())

	// Install the XorCode (as would be extracted from a KeySync event).
	xorCode := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	require.NoError(t, sess.posDecrypter.SetXorCode(xorCode))

	// Build a Move event with XOR-encrypted positions at offsets 9-12 (X) and 13-16 (Y).
	xBits := math.Float32bits(100.0)
	yBits := math.Float32bits(200.0)
	raw := make(photon.ByteArray, 30)
	raw[0] = 3 // mode
	encX := make([]byte, 4)
	encY := make([]byte, 4)
	binary.LittleEndian.PutUint32(encX, xBits)
	binary.LittleEndian.PutUint32(encY, yBits)
	for i := range 4 {
		raw[9+i] = encX[i] ^ xorCode[i]
		raw[13+i] = encY[i] ^ xorCode[i+4]
	}

	event := &photon.EventData{
		Code:       eventcodes.Move,
		Parameters: map[byte]any{1: raw},
	}

	// Serialize event to wire format: code + parameter table.
	buf := make([]byte, 0, 64)
	buf = append(buf, event.Code)
	buf = appendParameterTable(buf, event.Parameters)

	// Encrypt with the session's decrypt key.
	encrypted, err := crypto.Encrypt(buf)
	require.NoError(t, err)
	require.NotEqual(t, buf, encrypted)

	// Process: decrypt, extract positions, re-encrypt.
	decryptedEvent, reencrypted, err := sess.processEncryptedEvent(encrypted)
	require.NoError(t, err)
	require.NotNil(t, decryptedEvent)
	require.NotNil(t, reencrypted)

	// Verify positions were decrypted into Parameters[4] and [5].
	x, okX := decryptedEvent.Parameters[4].(float32)
	y, okY := decryptedEvent.Parameters[5].(float32)
	require.True(t, okX)
	require.True(t, okY)
	require.InDelta(t, float64(100.0), float64(x), 0.001)
	require.InDelta(t, float64(200.0), float64(y), 0.001)

	// Verify re-encrypted payload decrypts back to the ORIGINAL event
	// (without injected position parameters). The forwarded packet must not
	// carry injected Parameters[4]/[5], or the Albion client would disconnect.
	decryptedAgain, err := crypto.Decrypt(reencrypted)
	require.NoError(t, err)
	eventAgain, err := photon.DeserializeEvent(decryptedAgain)
	require.NoError(t, err)
	_, hasX := eventAgain.Parameters[4].(float32)
	_, hasY := eventAgain.Parameters[5].(float32)
	require.False(t, hasX, "forwarded event must not carry injected posX")
	require.False(t, hasY, "forwarded event must not carry injected posY")
	rawAgain, ok := eventAgain.Parameters[1].(photon.ByteArray)
	require.True(t, ok)
	require.Equal(t, byte(3), rawAgain[0]) // mode unchanged
}

func TestProcessEncryptedEvent_NotReady_ForwardUnchanged(t *testing.T) {
	dh, err := NewDH(DefaultConfig().DHPPrimeHex, DefaultConfig().DHGenerator)
	require.NoError(t, err)

	// Session with no peer key: not ready.
	sess := newSession(dh, DirClientToServer, NewPositionDecrypter())
	_, _ = sess.startDH()
	require.False(t, sess.IsReady())

	// Any ciphertext should fail processing (decrypt key missing).
	_, _, err = sess.processEncryptedEvent([]byte{0x01, 0x02, 0x03, 0x04})
	require.Error(t, err)
}

func TestSession_DerivesSeparateEncryptDecryptKeys(t *testing.T) {
	dh, err := NewDH(DefaultConfig().DHPPrimeHex, DefaultConfig().DHGenerator)
	require.NoError(t, err)

	sess := newSession(dh, DirClientToServer, NewPositionDecrypter())
	_, _ = sess.startDH()

	// Two different peers yield two different shared secrets.
	peerAPriv, _ := dh.PrivateKey()
	peerAPub := dh.PublicKey(peerAPriv)

	peerBPriv, _ := dh.PrivateKey()
	peerBPub := dh.PublicKey(peerBPriv)

	require.NoError(t, sess.setPeerPublic(peerAPub.Bytes()))
	require.NoError(t, sess.setRemotePublic(peerBPub.Bytes()))
	require.True(t, sess.IsReady())

	// Decrypt key (from peerA) must differ from encrypt key (from peerB).
	require.NotEqual(t, sess.Crypto().key, sess.EncryptCrypto().key)
}

// buildTestPhotonPacket constructs a minimal unencrypted Photon packet
// containing a single reliable command whose operation data carries a
// ByteArray parameter of primeByteLen bytes (simulating a DH public key).
func buildTestPhotonPacket(paramKey byte, paramType byte, paramData []byte) []byte {
	// Parameter table: count + [key, type, count, data]*
	paramTable := make([]byte, 0, 4+len(paramData))
	paramTable = append(paramTable, byte(1)) // count
	paramTable = append(paramTable, paramKey)
	paramTable = append(paramTable, paramType)
	paramTable = append(paramTable, byte(0)) // custom type ID (typeCustom wire format)
	paramTable = appendCompressedInt(paramTable, len(paramData))
	paramTable = append(paramTable, paramData...)

	// Operation data: opCode + parameter table.
	opData := make([]byte, 0, 1+len(paramTable))
	opData = append(opData, byte(17)) // opCode (arbitrary)
	opData = append(opData, paramTable...)

	// Command payload: signalByte + msgType + opData.
	cmdPayload := make([]byte, 0, 2+len(opData))
	cmdPayload = append(cmdPayload, byte(0)) // signalByte
	cmdPayload = append(cmdPayload, byte(2)) // msgType = request
	cmdPayload = append(cmdPayload, opData...)

	// Command header: cmdType(4 bytes) + cmdLen(4) + seq(4).
	cmdHeader := make([]byte, 12)
	cmdHeader[0] = byte(6) // cmdSendReliable
	binary.BigEndian.PutUint32(cmdHeader[4:], uint32(12+len(cmdPayload)))

	// Photon header: peerId(2) + flags(1) + commandCount(1) + timestamp+challenge(8).
	photonHeader := make([]byte, 12)
	photonHeader[2] = byte(0) // flags = unencrypted
	photonHeader[3] = byte(1) // commandCount = 1

	packet := make([]byte, 0, len(photonHeader)+len(cmdHeader)+len(cmdPayload))
	packet = append(packet, photonHeader...)
	packet = append(packet, cmdHeader...)
	packet = append(packet, cmdPayload...)
	return packet
}

func TestInterceptDHKeys_SubstitutesProxyPublicKey(t *testing.T) {
	dh, err := NewDH(DefaultConfig().DHPPrimeHex, DefaultConfig().DHGenerator)
	require.NoError(t, err)
	primeByteLen := (dh.prime.BitLen() + 7) / 8

	// Peer's DH public key (what the client would send).
	peerPriv, _ := dh.PrivateKey()
	peerPub := dh.PublicKey(peerPriv)
	peerPubBytes := peerPub.Bytes()
	// Pad to prime byte length as the proxy would.
	if len(peerPubBytes) < primeByteLen {
		padded := make([]byte, primeByteLen)
		copy(padded[primeByteLen-len(peerPubBytes):], peerPubBytes)
		peerPubBytes = padded
	}

	// Build a packet carrying the peer's DH public key.
	payload := buildTestPhotonPacket(byte(1), byte(0x13), peerPubBytes)
	payloadCopy := make([]byte, len(payload))
	copy(payloadCopy, payload)

	// Create a proxy and intercept.
	p := &proxy{
		dh:           dh,
		sessions:     make(map[sessionKey]*session),
		posDecrypter: NewPositionDecrypter(),
	}
	modified := p.interceptDHKeys(payloadCopy, "127.0.0.1:12345", DirClientToServer)

	// The payload must have been modified: peer's key replaced with proxy's key.
	require.NotEqual(t, payload, modified)

	// The proxy's public key should now appear in the modified payload.
	sess := p.getOrCreateSessionDir("127.0.0.1:12345", DirClientToServer)
	idx := bytes.Index(modified, sess.publicKey)
	require.GreaterOrEqual(t, idx, 0, "proxy public key not found in modified payload")

	// The session should have a decrypt key derived from the peer's public key.
	require.NotNil(t, sess.Crypto())

	// The opposite session should have an encrypt key derived from the same bytes.
	oppSess := p.getOrCreateSessionDir("127.0.0.1:12345", DirServerToClient)
	require.NotNil(t, oppSess.EncryptCrypto())
}

func TestInterceptDHKeys_NoDHKey_Passthrough(t *testing.T) {
	dh, err := NewDH(DefaultConfig().DHPPrimeHex, DefaultConfig().DHGenerator)
	require.NoError(t, err)

	// A packet with no ByteArray parameter of prime byte length.
	payload := buildTestPhotonPacket(byte(1), byte(0x0D), []byte{0x01, 0x02, 0x03})

	p := &proxy{
		dh:           dh,
		sessions:     make(map[sessionKey]*session),
		posDecrypter: NewPositionDecrypter(),
	}
	modified := p.interceptDHKeys(payload, "127.0.0.1:12345", DirClientToServer)

	// No DH key found: payload should be unchanged.
	require.Equal(t, payload, modified)
}

func TestFindByteArrayParam(t *testing.T) {
	size := 16
	params := map[byte]any{
		1: "not a byte array",
		2: photon.ByteArray(make([]byte, size)),
		3: int32(42),
	}

	found := findByteArrayParam(params, size)
	require.NotNil(t, found)
	require.Len(t, found, size)

	// Wrong size: not found.
	require.Nil(t, findByteArrayParam(params, 8))
}

// TestSessionsShareDHKeyAcrossDirections verifies that both Direction
// sessions for the same remote address share a single DH key pair, regardless
// of which direction is created first. Independent keys per direction cause the
// client and server to encrypt with mismatched shared secrets, which breaks
// decryption on both sides and tears down the game connection (reconnect /
// packet flood).
func TestSessionsShareDHKeyAcrossDirections(t *testing.T) {
	t.Run("client-first", func(t *testing.T) {
		assertSharedDHKeyAcrossDirections(t, DirClientToServer, DirServerToClient)
	})
	t.Run("server-first", func(t *testing.T) {
		assertSharedDHKeyAcrossDirections(t, DirServerToClient, DirClientToServer)
	})
}

// assertSharedDHKeyAcrossDirections creates both Direction sessions for one
// remote address in the given order and checks they share one DH key pair.
func assertSharedDHKeyAcrossDirections(t *testing.T, first, second Direction) {
	t.Helper()

	dh, err := NewDH(DefaultConfig().DHPPrimeHex, DefaultConfig().DHGenerator)
	require.NoError(t, err)

	p := &proxy{
		dh:           dh,
		sessions:     make(map[sessionKey]*session),
		posDecrypter: NewPositionDecrypter(),
	}

	addr := "127.0.0.1:12345"
	firstSess := p.getOrCreateSessionDir(addr, first)
	secondSess := p.getOrCreateSessionDir(addr, second)

	require.NotNil(t, firstSess.privateKey, "first session must generate a DH key pair")
	require.NotNil(t, secondSess.privateKey, "second session must reuse the DH key pair")
	require.Equal(t, firstSess.privateKey, secondSess.privateKey, "both directions must share one DH private key")
	require.Equal(t, firstSess.publicKey, secondSess.publicKey, "both directions must share one DH public key")
}

// TestCrossDirectionDecrypt verifies that, with a shared DH key, each
// Direction's session can decrypt traffic encrypted by the peer using the
// peer-proxy shared secret (the real MITM handshake both ways).
func TestCrossDirectionDecrypt(t *testing.T) {
	dh, err := NewDH(DefaultConfig().DHPPrimeHex, DefaultConfig().DHGenerator)
	require.NoError(t, err)

	p := &proxy{
		dh:           dh,
		sessions:     make(map[sessionKey]*session),
		posDecrypter: NewPositionDecrypter(),
	}
	addr := "127.0.0.1:12345"

	c2s := p.getOrCreateSessionDir(addr, DirClientToServer)
	s2c := p.getOrCreateSessionDir(addr, DirServerToClient)
	require.Equal(t, c2s.privateKey, s2c.privateKey)
	proxyPub := c2s.publicKey

	// Simulate the full MITM handshake both ways (as interceptDHKeys does):
	// client's public key observed on client->server, server's on server->client.
	clientPriv, err := dh.PrivateKey()
	require.NoError(t, err)
	clientPub := dh.PublicKey(clientPriv)
	serverPriv, err := dh.PrivateKey()
	require.NoError(t, err)
	serverPub := dh.PublicKey(serverPriv)

	// Client->server interception: c2s gets decrypt key from clientPub, s2c gets
	// encrypt key from the same bytes.
	require.NoError(t, c2s.setPeerPublic(clientPub.Bytes()))
	require.NoError(t, s2c.setRemotePublic(clientPub.Bytes()))
	// Server->client interception: s2c gets decrypt key from serverPub, c2s gets
	// encrypt key from the same bytes.
	require.NoError(t, s2c.setPeerPublic(serverPub.Bytes()))
	require.NoError(t, c2s.setRemotePublic(serverPub.Bytes()))

	// Both sessions must now be ready (decrypt + encrypt keys established).
	require.True(t, c2s.IsReady())
	require.True(t, s2c.IsReady())

	// --- Client encrypts client->server with the client-proxy shared secret. ---
	clientShared := dh.SharedSecretBytes(new(big.Int).SetBytes(proxyPub), clientPriv)
	clientCrypto, err := NewPhotonCrypto(clientShared)
	require.NoError(t, err)
	clientPayload := []byte("client move event")
	clientCiphertext, err := clientCrypto.Encrypt(clientPayload)
	require.NoError(t, err)

	decrypted, err := c2s.decryptPayload(clientCiphertext)
	require.NoError(t, err)
	require.Equal(t, clientPayload, decrypted)

	// --- Server encrypts server->client with the server-proxy shared secret. ---
	serverShared := dh.SharedSecretBytes(new(big.Int).SetBytes(proxyPub), serverPriv)
	serverCrypto, err := NewPhotonCrypto(serverShared)
	require.NoError(t, err)
	serverPayload := []byte("server position event")
	serverCiphertext, err := serverCrypto.Encrypt(serverPayload)
	require.NoError(t, err)

	decrypted, err = s2c.decryptPayload(serverCiphertext)
	require.NoError(t, err)
	require.Equal(t, serverPayload, decrypted)
}
