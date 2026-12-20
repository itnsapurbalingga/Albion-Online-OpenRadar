package mitm

import (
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

func TestExtractXorCode_FromKeySync(t *testing.T) {
	params := map[byte]any{
		1: photon.ByteArray{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04, 0x05},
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
