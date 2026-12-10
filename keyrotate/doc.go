// Package keyrotate provides a versioned key-rotation dual-write component
// that a configuration service can call directly at startup and during
// rotation.
//
// The incident it addresses: a rotation re-encrypts only part of a config
// file set with the new key, so nodes holding different key generations see a
// mixed old/new file set and fail to start. The package solves this with:
//
//   - A self-describing authenticated envelope (KR1 framing + AES-256-GCM)
//     carrying the declared key version, so every file is resolved to the
//     key that protects it instead of guessing a key order.
//   - A concurrency-safe KeyRing that keeps every registered generation
//     available for decryption while a single Active version is used for
//     writes. Forward rotation and rollback only move the active pointer.
//   - A legacy decoder bridge for metadata-free files produced by the
//     previous implementation.
//   - A bounded LRU dual-write state store with a hard entry cap, optional
//     atomic JSON journal and cross-process flock serialization.
//   - Typed rejection codes plus Metrics/Observer/slog events so forged
//     versions, missing metadata, tampering and lock timeouts are observable
//     without panicking the service.
//
// All Manager methods are safe for concurrent use. Files are replaced via
// same-directory temp file, fsync and atomic rename, so readers never observe
// a partially written config.
package keyrotate
