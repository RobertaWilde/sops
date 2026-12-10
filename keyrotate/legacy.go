package keyrotate

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"io"
)

// LegacyDecryptor adapts the previous generation's encrypted layout so files
// written before versioned metadata existed stay readable during a rotation.
// Implementations may bridge to an existing format such as SOPS ENC[...] or a
// KMS-wrapped data key.
type LegacyDecryptor interface {
	DecryptLegacy(blob []byte) (plaintext []byte, keyVersion string, err error)
}

// sealRawAESGCM is the baseline "existing implementation" transform:
// nonce(12) followed by AES-256-GCM sealed data, with no version metadata.
func sealRawAESGCM(key []byte, plaintext []byte) ([]byte, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, rejectWrap(CodeInvalidKey, err, "create AES cipher")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, rejectWrap(CodeInternal, err, "create GCM")
	}
	nonce := make([]byte, gcmNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, rejectWrap(CodeInternal, err, "generate nonce")
	}
	sealed := gcm.Seal(nil, nonce, plaintext, nil)
	output := make([]byte, 0, len(nonce)+len(sealed))
	output = append(output, nonce...)
	output = append(output, sealed...)
	return output, nil
}

// openRawAESGCM reverses sealRawAESGCM.
func openRawAESGCM(key []byte, blob []byte) ([]byte, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	if len(blob) < gcmNonceSize+16 {
		return nil, reject(CodeLegacyDecrypt, "legacy blob too short: %d bytes", len(blob))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, rejectWrap(CodeInvalidKey, err, "create AES cipher")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, rejectWrap(CodeInternal, err, "create GCM")
	}
	plaintext, err := gcm.Open(nil, blob[:gcmNonceSize], blob[gcmNonceSize:], nil)
	if err != nil {
		return nil, rejectWrap(CodeLegacyDecrypt, err, "legacy AES-GCM authentication failed")
	}
	return plaintext, nil
}

// RawAESGCMCodec is the built-in LegacyDecryptor for the raw nonce||ciphertext
// layout produced by the pre-rotation implementation.
type RawAESGCMCodec struct {
	keyVersion string
	key        []byte
}

// NewRawAESGCMCodec builds a legacy decoder bound to version keyVersion.
func NewRawAESGCMCodec(keyVersion string, key []byte) (*RawAESGCMCodec, error) {
	if err := ValidateVersion(keyVersion); err != nil {
		return nil, err
	}
	if err := validateKey(key); err != nil {
		return nil, err
	}
	return &RawAESGCMCodec{keyVersion: keyVersion, key: append([]byte(nil), key...)}, nil
}

// Seal encrypts with the legacy layout.
func (c *RawAESGCMCodec) Seal(plaintext []byte) ([]byte, error) {
	return sealRawAESGCM(c.key, plaintext)
}

// Open decrypts a legacy blob.
func (c *RawAESGCMCodec) Open(blob []byte) ([]byte, error) {
	return openRawAESGCM(c.key, blob)
}

// DecryptLegacy implements LegacyDecryptor.
func (c *RawAESGCMCodec) DecryptLegacy(blob []byte) ([]byte, string, error) {
	plaintext, err := c.Open(blob)
	if err != nil {
		return nil, "", err
	}
	return plaintext, c.keyVersion, nil
}
