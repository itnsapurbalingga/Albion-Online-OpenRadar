package mitm

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/nospy/albion-openradar/internal/photon"
)

// PhotonCrypto wraps AES-256-CBC encryption/decryption for Photon traffic.
//
// Layer 1 encryption: AES-256-CBC with IV = 16 null bytes and key =
// SHA256(Diffie-Hellman shared secret). Both client->server and
// server->client traffic use their own session keys derived from independent
// DH exchanges performed by the MITM proxy.
type PhotonCrypto struct {
	key []byte // 32-byte AES key derived from SHA256(DH shared secret)
}

// NewPhotonCrypto derives a PhotonCrypto from a DH shared secret.
// The AES key is SHA256(sharedSecret), IV is 16 null bytes.
func NewPhotonCrypto(sharedSecret []byte) (*PhotonCrypto, error) {
	sum := sha256.Sum256(sharedSecret)
	return &PhotonCrypto{key: sum[:]}, nil
}

// Encrypt encrypts a Photon command payload with AES-256-CBC (IV = 16 null
// bytes, PKCS7 padding).
func (c *PhotonCrypto) Encrypt(plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return nil, err
	}
	padded := pkcs7Pad(plaintext, aes.BlockSize)
	ciphertext := make([]byte, len(padded))
	iv := make([]byte, aes.BlockSize) // 16 null bytes
	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext, padded)
	return ciphertext, nil
}

// Decrypt decrypts a Photon command payload with AES-256-CBC (IV = 16 null
// bytes, PKCS7 padding).
func (c *PhotonCrypto) Decrypt(ciphertext []byte) ([]byte, error) {
	if len(ciphertext)%aes.BlockSize != 0 {
		return nil, errors.New("ciphertext is not a multiple of AES block size")
	}
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return nil, err
	}
	plaintext := make([]byte, len(ciphertext))
	iv := make([]byte, aes.BlockSize) // 16 null bytes
	mode := cipher.NewCBCDecrypter(block, iv)
	mode.CryptBlocks(plaintext, ciphertext)
	return pkcs7Unpad(plaintext)
}

// DecryptEventPayload decrypts an encrypted Photon event payload and
// deserializes it into an *photon.EventData. Returns the original event on
// success, or an error if decryption/deserialization fails.
func (c *PhotonCrypto) DecryptEventPayload(encrypted []byte) (*photon.EventData, error) {
	decrypted, err := c.Decrypt(encrypted)
	if err != nil {
		return nil, err
	}
	return photon.DeserializeEvent(decrypted)
}

// ErrDecryptFailed is returned when a payload cannot be decrypted.
var ErrDecryptFailed = errors.New("decrypt failed")

// ErrSessionNotReady is returned when crypto is used before DH completes.
var ErrSessionNotReady = errors.New("session not ready")

// pkcs7Pad applies PKCS7 padding to data to fill blockSize.
func pkcs7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	padText := bytesRepeat(byte(padding), padding)
	return append(data, padText...)
}

// pkcs7Unpad removes PKCS7 padding from data.
func pkcs7Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, ErrDecryptFailed
	}
	padding := data[len(data)-1]
	if padding == 0 || padding > aes.BlockSize {
		return nil, ErrDecryptFailed
	}
	n := len(data)
	for i := n - int(padding); i < n; i++ {
		if data[i] != padding {
			return nil, ErrDecryptFailed
		}
	}
	return data[:n-int(padding)], nil
}

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// Ensure PhotonCrypto satisfies compile-time checks.
var _ = fmt.Sprintf("%v", photon.EventData{})
