package mitm

import (
	"math"
	"testing"

	"github.com/nospy/albion-openradar/internal/photon"
	"github.com/nospy/albion-openradar/internal/photon/eventcodes"
	"github.com/stretchr/testify/require"
)

// buildEncryptedMovePacket wraps an encrypted Move event in a full Photon
// packet (12-byte header with flags==1) followed by the AES ciphertext, which
// is what IngestCapturePacket expects from the capture pipeline.
func buildEncryptedMovePacket(t *testing.T, crypto *PhotonCrypto, xorCode []byte, x, y float32) []byte {
	t.Helper()

	// Compute ciphertext of the serialized, XOR-encrypted Move event.
	raw := make(photon.ByteArray, 30)
	raw[0] = 3 // mode
	xBits := math.Float32bits(x)
	yBits := math.Float32bits(y)
	encX := make([]byte, 4)
	encY := make([]byte, 4)
	for i := range 4 {
		encX[i] = byte(xBits>>(i*8)) ^ xorCode[i]
		encY[i] = byte(yBits>>(i*8)) ^ xorCode[i+4]
	}
	for i := range 4 {
		raw[9+i] = encX[i]
		raw[13+i] = encY[i]
	}

	event := &photon.EventData{
		Code:       eventcodes.Move,
		Parameters: map[byte]any{1: raw},
	}
	buf := make([]byte, 0, 64)
	buf = append(buf, event.Code)
	buf = appendParameterTable(buf, event.Parameters)

	ciphertext, err := crypto.Encrypt(buf)
	require.NoError(t, err)

	// Build the 12-byte Photon header: peerId (2), flags=1 (1),
	// commandCount (1), timestamp+challenge (8).
	header := make([]byte, photonPHeaderLen)
	header[2] = 1 // flags: fully encrypted
	return append(header, ciphertext...)
}

// TestIngestCapturePacket_DecryptsMovePositions verifies that a captured
// server->client encrypted Move packet fed through IngestCapturePacket is
// decrypted, has its player position extracted into Parameters[4]/[5], and is
// emitted through onEvent without any upstream forwarding (passive capture).
func TestIngestCapturePacket_DecryptsMovePositions(t *testing.T) {
	dh, err := NewDH(DefaultConfig().DHPPrimeHex, DefaultConfig().DHGenerator)
	require.NoError(t, err)

	var captured []*photon.EventData
	p, err := NewProxy(
		DefaultConfig(),
		func(ev *photon.EventData) { captured = append(captured, ev) },
		nil,
		nil,
	)
	require.NoError(t, err)
	require.NotNil(t, p)

	// Establish the server->client session for the "capture" key the ingestion
	// path uses, with both DH halves so the session becomes ready.
	sess := p.getOrCreateSessionDir("capture", DirServerToClient)
	_, _ = sess.startDH()
	peerPriv, _ := dh.PrivateKey()
	peerPub := dh.PublicKey(peerPriv)
	require.NoError(t, sess.setPeerPublic(peerPub.Bytes()))
	require.NoError(t, sess.setRemotePublic(peerPub.Bytes()))
	require.True(t, sess.IsReady())

	// Install the XorCode (as would be extracted from a KeySync event).
	xorCode := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	require.NoError(t, sess.posDecrypter.SetXorCode(xorCode))

	// Build and encrypt a Move event with known positions (wrapped in a full
	// Photon packet with flags==1, as captured on the wire).
	encrypted := buildEncryptedMovePacket(t, sess.Crypto(), xorCode, 123.5, -67.25)
	require.NotNil(t, encrypted)

	// Ingest as a captured server->client packet.
	p.IngestCapturePacket(encrypted, DirServerToClient)

	require.Len(t, captured, 1, "expected one decrypted event via onEvent")
	ev := captured[0]
	require.Equal(t, uint8(eventcodes.Move), ev.Code)

	x, okX := ev.Parameters[4].(float32)
	y, okY := ev.Parameters[5].(float32)
	require.True(t, okX, "Parameters[4] should hold decrypted X")
	require.True(t, okY, "Parameters[5] should hold decrypted Y")
	require.InDelta(t, 123.5, float64(x), 0.001)
	require.InDelta(t, -67.25, float64(y), 0.001)
}

// TestIngestCapturePacket_NotReadySkips verifies that an encrypted packet
// ingested before the DH exchange completes is dropped (cannot decrypt) and
// does not emit an event.
func TestIngestCapturePacket_NotReadySkips(t *testing.T) {
	captured := 0
	p, err := NewProxy(
		DefaultConfig(),
		func(ev *photon.EventData) { captured++ },
		nil,
		nil,
	)
	require.NoError(t, err)

	// Session not ready: no peer public key.
	sess := p.getOrCreateSessionDir("capture", DirServerToClient)
	_, _ = sess.startDH()
	require.False(t, sess.IsReady())

	// Garbage ciphertext should be silently dropped, not emitted.
	p.IngestCapturePacket([]byte{0x01, 0x02, 0x03, 0x04, 0x05}, DirServerToClient)
	require.Equal(t, 0, captured, "not-ready session should not emit events")
}

// TestIngestCapturePacket_UnencryptedOnlyInterceptsDH verifies that unencrypted
// packets do NOT emit events through the passive capture path (the passive
// parser is responsible for those), but do advance DH interception so the
// session becomes ready for subsequent encrypted packets.
func TestIngestCapturePacket_UnencryptedOnlyInterceptsDH(t *testing.T) {
	dh, err := NewDH(DefaultConfig().DHPPrimeHex, DefaultConfig().DHGenerator)
	require.NoError(t, err)

	captured := 0
	p, err := NewProxy(
		DefaultConfig(),
		func(ev *photon.EventData) { captured++ },
		nil,
		nil,
	)
	require.NoError(t, err)

	// Build an unencrypted packet carrying a DH public key for the server->client
	// direction, so interception establishes the decrypt key.
	peerPriv, _ := dh.PrivateKey()
	peerPub := dh.PublicKey(peerPriv)
	payload := buildTestPhotonPacket(0x13, 0x13, peerPub.Bytes())

	p.IngestCapturePacket(payload, DirServerToClient)

	// No events emitted for the unencrypted packet.
	require.Equal(t, 0, captured, "unencrypted packet should not emit events via capture path")

	// But the session should now have a decrypt key (peer public key recorded) so a
	// subsequent encrypted packet can be decrypted.
	sess := p.getOrCreateSessionDir("capture", DirServerToClient)
	require.NotNil(t, sess.Crypto(), "DH interception should provide a decrypt key")
}
