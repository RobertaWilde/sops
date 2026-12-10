package keyrotate

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"io"
)

// Wire format v1 (all multi-byte integers big-endian):
//
//	MAGIC "KR1" (3 bytes) | FORMAT_VERSION (1 byte = 1) | HEADER_LEN (2 bytes)
//	| HEADER_JSON | NONCE (12 bytes) | SEALED (ciphertext + GCM tag)
//
// The prefix through HEADER_JSON is the authenticated additional data, so any
// tampering with the declared key version or algorithm breaks GCM auth.
const (
	envelopeFormatVersion byte = 1
	envelopeFormatName         = "keyrotate.enc/v1"
	algAES256GCM               = "AES-256-GCM"
	gcmNonceSize               = 12
	envelopeMinOverhead        = 6 + 0 + gcmNonceSize + 16
)

var envelopeMagic = [3]byte{'K', 'R', '1'}

type envelopeHeader struct {
	Format string `json:"format"`
	Kid    string `json:"kid"`
	Alg    string `json:"alg"`
}

type parsedEnvelope struct {
	header       envelopeHeader
	headerPrefix []byte
	nonce        []byte
	sealed       []byte
}

func encodeHeader(header envelopeHeader) ([]byte, error) {
	raw, err := json.Marshal(header)
	if err != nil {
		return nil, rejectWrap(CodeInternal, err, "encode envelope header")
	}
	if len(raw) > MaxHeaderLength {
		return nil, reject(CodeMalformedEnvelope, "envelope header is %d bytes, limit %d", len(raw), MaxHeaderLength)
	}
	prefix := make([]byte, 0, 6+len(raw))
	prefix = append(prefix, envelopeMagic[:]...)
	prefix = append(prefix, envelopeFormatVersion)
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(len(raw)))
	prefix = append(prefix, length[:]...)
	prefix = append(prefix, raw...)
	return prefix, nil
}

// parseEnvelope performs only bounded, allocation-safe framing checks. It never
// panics on malformed or hostile input.
func parseEnvelope(blob []byte) (*parsedEnvelope, error) {
	if len(blob) < 6 {
		return nil, reject(CodeMalformedEnvelope, "envelope too short: %d bytes", len(blob))
	}
	if blob[0] != envelopeMagic[0] || blob[1] != envelopeMagic[1] || blob[2] != envelopeMagic[2] {
		return nil, ErrNotEnvelope
	}
	if version := blob[3]; version != envelopeFormatVersion {
		return nil, reject(CodeUnsupportedFormat, "envelope format version %d is not supported", version)
	}
	headerLength := int(binary.BigEndian.Uint16(blob[4:6]))
	if headerLength == 0 || headerLength > MaxHeaderLength {
		return nil, reject(CodeMalformedEnvelope, "invalid header length %d", headerLength)
	}
	headerEnd := 6 + headerLength
	if len(blob) < headerEnd+gcmNonceSize+16 {
		return nil, reject(CodeMalformedEnvelope,
			"envelope truncated: need at least %d bytes, have %d",
			headerEnd+gcmNonceSize+16, len(blob))
	}
	var header envelopeHeader
	if err := json.Unmarshal(blob[6:headerEnd], &header); err != nil {
		return nil, rejectWrap(CodeMalformedEnvelope, err, "invalid envelope header JSON")
	}
	if header.Format != envelopeFormatName {
		return nil, reject(CodeUnsupportedFormat, "unexpected envelope format %q", header.Format)
	}
	if header.Alg != algAES256GCM {
		return nil, reject(CodeUnsupportedFormat, "unsupported envelope algorithm %q", header.Alg)
	}
	if header.Kid == "" {
		return nil, reject(CodeMissingMetadata, "envelope header is missing the key version (kid)")
	}
	if err := ValidateVersion(header.Kid); err != nil {
		return nil, &Error{Code: CodeUnknownKeyVersion, KeyVersion: header.Kid,
			Message: "declared key version fails identifier validation"}
	}
	nonceStart := headerEnd
	sealedStart := nonceStart + gcmNonceSize
	return &parsedEnvelope{
		header:       header,
		headerPrefix: append([]byte(nil), blob[:headerEnd]...),
		nonce:        blob[nonceStart:sealedStart],
		sealed:       blob[sealedStart:],
	}, nil
}

// SealEnvelope encrypts plaintext with key and returns a versioned envelope.
// aad, when non-empty, is bound to the ciphertext and must be supplied to
// OpenEnvelope for successful decryption.
func SealEnvelope(plaintext []byte, keyVersion string, key []byte, aad []byte) ([]byte, error) {
	if err := ValidateVersion(keyVersion); err != nil {
		return nil, err
	}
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
	prefix, err := encodeHeader(envelopeHeader{
		Format: envelopeFormatName,
		Kid:    keyVersion,
		Alg:    algAES256GCM,
	})
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcmNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, rejectWrap(CodeInternal, err, "generate GCM nonce")
	}
	authData := make([]byte, 0, len(prefix)+len(aad))
	authData = append(authData, prefix...)
	authData = append(authData, aad...)
	sealed := gcm.Seal(nil, nonce, plaintext, authData)
	output := make([]byte, 0, len(prefix)+len(nonce)+len(sealed))
	output = append(output, prefix...)
	output = append(output, nonce...)
	output = append(output, sealed...)
	return output, nil
}

// OpenEnvelope parses the envelope, resolves the declared version in ring and
// authenticates the ciphertext. It returns the plaintext and the declared
// key version. Unknown versions are rejected before any cryptographic use.
func OpenEnvelope(blob []byte, ring *KeyRing, aad []byte) ([]byte, string, error) {
	parsed, err := parseEnvelope(blob)
	if err != nil {
		return nil, "", err
	}
	key, ok := ring.Key(parsed.header.Kid)
	if !ok {
		return nil, parsed.header.Kid, &Error{
			Code:       CodeUnknownKeyVersion,
			KeyVersion: parsed.header.Kid,
			Message:    "no key registered for the declared key version",
		}
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, parsed.header.Kid, rejectWrap(CodeInvalidKey, err, "create AES cipher")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, parsed.header.Kid, rejectWrap(CodeInternal, err, "create GCM")
	}
	authData := make([]byte, 0, len(parsed.headerPrefix)+len(aad))
	authData = append(authData, parsed.headerPrefix...)
	authData = append(authData, aad...)
	plaintext, err := gcm.Open(nil, parsed.nonce, parsed.sealed, authData)
	if err != nil {
		return nil, parsed.header.Kid, &Error{
			Code:       CodeAuthenticationFailed,
			KeyVersion: parsed.header.Kid,
			Err:        err,
			Message:    "GCM authentication failed: wrong key or tampered envelope",
		}
	}
	return plaintext, parsed.header.Kid, nil
}

// InspectEnvelope reads only the self-describing header and returns the
// declared key version. It is used by startup coverage preflight.
func InspectEnvelope(blob []byte) (keyVersion string, format string, err error) {
	parsed, err := parseEnvelope(blob)
	if err != nil {
		return "", "", err
	}
	return parsed.header.Kid, parsed.header.Format, nil
}
