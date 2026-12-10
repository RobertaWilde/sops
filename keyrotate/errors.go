package keyrotate

import (
	"errors"
	"fmt"
)

// Code is a stable, machine-readable rejection reason. Callers and metrics
// pipelines should switch on these values instead of matching error text.
type Code string

const (
	CodeUnknownKeyVersion    Code = "unknown_key_version"
	CodeMissingMetadata      Code = "missing_metadata"
	CodeMalformedEnvelope    Code = "malformed_envelope"
	CodeUnsupportedFormat    Code = "unsupported_envelope_format"
	CodeAuthenticationFailed Code = "authentication_failed"
	CodeInvalidKey           Code = "invalid_key"
	CodeInvalidVersion       Code = "invalid_key_version"
	CodeFileIO               Code = "file_io_error"
	CodeLockTimeout          Code = "rotation_lock_timeout"
	CodeStateTooLarge        Code = "state_record_too_large"
	CodeLegacyDecrypt        Code = "legacy_decrypt_failed"
	CodeCanceled             Code = "canceled"
	CodeInternal             Code = "internal_error"
)

// ErrNotEnvelope signals that a blob does not use the keyrotate envelope.
// It is used internally to route blobs to the configured legacy decoder.
var ErrNotEnvelope = errors.New("keyrotate: not a keyrotate envelope")

// Error is the typed rejection returned by every component boundary.
// A non-nil *Error is always observable through Metrics/Observer events.
type Error struct {
	Code       Code
	Message    string
	Path       string
	KeyVersion string
	Err        error
}

func (e *Error) Error() string {
	msg := fmt.Sprintf("keyrotate: %s", e.Code)
	if e.KeyVersion != "" {
		msg += " key_version=" + e.KeyVersion
	}
	if e.Path != "" {
		msg += " path=" + e.Path
	}
	if e.Message != "" {
		msg += ": " + e.Message
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

// Unwrap exposes the underlying cause for errors.Is/errors.As.
func (e *Error) Unwrap() error { return e.Err }

func reject(code Code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

func rejectWrap(code Code, cause error, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...), Err: cause}
}

// RejectionCode returns the Code of the first *Error in err's chain, or "".
func RejectionCode(err error) Code {
	var ke *Error
	if errors.As(err, &ke) {
		return ke.Code
	}
	return ""
}

// IsRejection reports whether err is a typed component rejection.
func IsRejection(err error) bool { return RejectionCode(err) != "" }

// BatchError collects per-file failures from a batch operation. The successful
// plaintexts are still returned alongside it by DecryptAll.
type BatchError struct {
	Failures []FileResult
}

func (e *BatchError) Error() string {
	return fmt.Sprintf("keyrotate: %d file(s) failed", len(e.Failures))
}

// Unwrap returns every per-file error so errors.Is/As work across the batch.
func (e *BatchError) Unwrap() []error {
	errs := make([]error, 0, len(e.Failures))
	for i := range e.Failures {
		if e.Failures[i].Err != nil {
			errs = append(errs, e.Failures[i].Err)
		}
	}
	return errs
}
