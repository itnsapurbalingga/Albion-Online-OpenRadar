package mitm

import (
	"encoding/binary"
	"errors"
	"math"

	"github.com/nospy/albion-openradar/internal/photon"
	"github.com/nospy/albion-openradar/internal/photon/eventcodes"
)

// XorCode is the 8-byte XOR pad transmitted via EventCodes.KeySync (602),
// itself wrapped by Photon's AES layer. It is used to decrypt player
// positions in events 3 (Move) and 29 (NewCharacter).
type XorCode [8]byte

// ErrXorCodeNotSet is returned when position decryption is attempted before
// the XorCode has been extracted from a KeySync event.
var ErrXorCodeNotSet = errors.New("xor code not set")

// PositionDecrypter decrypts XOR-encrypted player positions once the XorCode
// is known. It is safe for concurrent use after SetXorCode.
type PositionDecrypter struct {
	xorCode *XorCode
}

// NewPositionDecrypter creates a PositionDecrypter with no XorCode set.
func NewPositionDecrypter() *PositionDecrypter {
	return &PositionDecrypter{}
}

// SetXorCode installs the 8-byte XorCode extracted from a KeySync event.
func (p *PositionDecrypter) SetXorCode(code []byte) error {
	if len(code) < 8 {
		return ErrInvalidXorCode
	}
	var c XorCode
	copy(c[:], code[:8])
	p.xorCode = &c
	return nil
}

// XorCode returns the currently installed XorCode, or nil if none is set.
func (p *PositionDecrypter) XorCode() *XorCode {
	return p.xorCode
}

// DecryptFloat decrypts a 4-byte XOR-encrypted float32 using 4 bytes of the
// XorCode starting at keyOffset, following the DEATHEYE Cryptonite
// DecryptFloat pattern:
//
//	decrypted[i] = encrypted[i] ^ xorCode[keyOffset+i]
//	return BitConverter.ToSingle(decrypted, 0)
//
// For Move events, X uses keyOffset=0 and Y uses keyOffset=4.
func (p *PositionDecrypter) DecryptFloat(encrypted []byte, dataOffset, keyOffset int) (float32, error) {
	if p.xorCode == nil {
		return 0, ErrXorCodeNotSet
	}
	if len(encrypted) < dataOffset+4 {
		return 0, ErrEncryptedTooShort
	}
	if keyOffset+4 > 8 {
		return 0, ErrInvalidXorCode
	}
	var decrypted [4]byte
	for i := range 4 {
		decrypted[i] = encrypted[dataOffset+i] ^ p.xorCode[keyOffset+i]
	}
	return math.Float32frombits(binary.LittleEndian.Uint32(decrypted[:])), nil
}

// DecryptMovePosition decrypts the X/Y position from a Move event (code 3).
//
// The Move event payload is params[1] as a ByteArray. For mode=3 (30-byte
// blob), positions are at offsets 9-12 (X) and 13-16 (Y). Both floats are
// XOR-encrypted with the XorCode. Mode 4 (22-byte blob) has no positions.
func (p *PositionDecrypter) DecryptMovePosition(raw photon.ByteArray) (x, y float32, ok bool) {
	if p.xorCode == nil {
		return 0, 0, false
	}
	if len(raw) < 17 || raw[0] != 3 {
		return 0, 0, false
	}
	x, err := p.DecryptFloat(raw, 9, 0) // X uses xorCode[0:4]
	if err != nil {
		return 0, 0, false
	}
	y, err = p.DecryptFloat(raw, 13, 4) // Y uses xorCode[4:8]
	if err != nil {
		return 0, 0, false
	}
	if !isFiniteFloat32(x) || !isFiniteFloat32(y) {
		return 0, 0, false
	}
	return x, y, true
}

// DecryptNewCharacterPosition attempts to decrypt a player's position from a
// NewCharacter event (code 29). Player spawn events carry position data in
// ByteArray params that are XOR-encrypted with the XorCode. This tries the
// common parameter slots observed in live captures (params[5..7, 16, 17]).
func (p *PositionDecrypter) DecryptNewCharacterPosition(params map[byte]any) (x, y float32, ok bool) {
	if p.xorCode == nil {
		return 0, 0, false
	}
	// Candidate param slots that may carry XOR-encoded position ByteArrays.
	candidates := []byte{5, 6, 7, 16, 17}
	for _, slot := range candidates {
		raw, ok := params[slot].(photon.ByteArray)
		if !ok || len(raw) < 8 {
			continue
		}
		// Try offsets 0 and 4 for X/Y (two consecutive floats in the blob).
		fx, err := p.DecryptFloat(raw, 0, 0) // X uses xorCode[0:4]
		if err != nil {
			continue
		}
		fy, err := p.DecryptFloat(raw, 4, 4) // Y uses xorCode[4:8]
		if err != nil {
			continue
		}
		if isFiniteFloat32(fx) && isFiniteFloat32(fy) {
			return fx, fy, true
		}
	}
	return 0, 0, false
}

// isFiniteFloat32 reports whether f is a normal, finite float32.
func isFiniteFloat32(f float32) bool {
	f64 := float64(f)
	return !math.IsNaN(f64) && !math.IsInf(f64, 0)
}

// ErrInvalidXorCode is returned when the XorCode is shorter than 8 bytes.
var ErrInvalidXorCode = errors.New("xor code must be at least 8 bytes")

// ErrEncryptedTooShort is returned when an encrypted float is too short.
var ErrEncryptedTooShort = errors.New("encrypted float too short")

// DecryptEventPositions processes a deserialized Photon event and injects
// decrypted player positions into event.Parameters[4] (posX) and [5] (posY)
// for Move events (code 3) and NewCharacter spawn events (code 29), when
// the XorCode is known. For non-player move events (mobs/resources) the
// positions are already plaintext and are left untouched.
//
// This mirrors photon.PostProcessEvent but operates on already-decrypted
// events coming through the MITM proxy.
func (p *PositionDecrypter) DecryptEventPositions(event *photon.EventData) {
	if event == nil || p.xorCode == nil {
		return
	}
	switch event.Code {
	case eventcodes.Move:
		raw, ok := event.Parameters[1].(photon.ByteArray)
		if !ok || len(raw) < 17 || raw[0] != 3 {
			return
		}
		x, y, ok := p.DecryptMovePosition(raw)
		if !ok {
			return
		}
		event.Parameters[4] = x
		event.Parameters[5] = y
	case eventcodes.NewCharacter:
		x, y, ok := p.DecryptNewCharacterPosition(event.Parameters)
		if !ok {
			return
		}
		event.Parameters[4] = x
		event.Parameters[5] = y
	}
}
