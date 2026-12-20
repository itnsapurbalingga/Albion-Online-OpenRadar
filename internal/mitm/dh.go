package mitm

import (
	"crypto/rand"
	"math/big"
)

// DH performs a Diffie-Hellman key exchange using the Oakley 768-bit prime.
//
// The Albion client and server use Oakley 768-bit with generator 22 for the
// Photon key exchange. The shared secret is then hashed with SHA-256 to
// derive the AES session key (see crypto.go).
type DH struct {
	prime *big.Int
	gen   *big.Int
}

// NewDH creates a Diffie-Hellman context from the configured prime and
// generator.
func NewDH(primeHex string, generator int) (*DH, error) {
	prime, ok := new(big.Int).SetString(primeHex, 16)
	if !ok {
		return nil, ErrInvalidDHPrime
	}
	return &DH{
		prime: prime,
		gen:   big.NewInt(int64(generator)),
	}, nil
}

// PrivateKey generates a random DH private key in [1, prime-2].
func (dh *DH) PrivateKey() (*big.Int, error) {
	// privateKey in [1, p-2]
	one := big.NewInt(1)
	pMinus2 := new(big.Int).Sub(dh.prime, big.NewInt(2))
	for {
		k, err := rand.Int(rand.Reader, pMinus2)
		if err != nil {
			return nil, err
		}
		k.Add(k, one)
		if k.Cmp(one) >= 0 && k.Cmp(pMinus2) <= 0 {
			return k, nil
		}
	}
}

// PublicKey computes the DH public value g^private mod prime.
func (dh *DH) PublicKey(private *big.Int) *big.Int {
	return new(big.Int).Exp(dh.gen, private, dh.prime)
}

// SharedSecret computes the DH shared secret from the peer's public value
// and our private key: peerPublic^private mod prime.
func (dh *DH) SharedSecret(peerPublic, private *big.Int) *big.Int {
	return new(big.Int).Exp(peerPublic, private, dh.prime)
}

// SharedSecretBytes returns the shared secret as a big-endian byte slice,
// padded to the prime's byte length.
func (dh *DH) SharedSecretBytes(peerPublic, private *big.Int) []byte {
	secret := dh.SharedSecret(peerPublic, private)
	// Pad to prime byte length (big-endian).
	byteLen := (dh.prime.BitLen() + 7) / 8
	buf := make([]byte, byteLen)
	secret.FillBytes(buf)
	return buf
}

// ErrInvalidDHPrime is returned when the DH prime cannot be parsed.
var ErrInvalidDHPrime = newError("invalid DH prime")

type errorString struct{ msg string }

func (e *errorString) Error() string { return e.msg }

func newError(msg string) error { return &errorString{msg: msg} }
