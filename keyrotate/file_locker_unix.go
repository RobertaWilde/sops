//go:build unix

package keyrotate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// FileLocker coordinates rotation across processes/nodes on a shared
// filesystem using an advisory flock(2). The kernel releases the lock when a
// process exits or crashes, so stale locks cannot block rotation forever.
type FileLocker struct {
	path     string
	timeout  time.Duration
	interval time.Duration
}

// NewFileLocker creates a flock-based locker at path. A non-positive timeout
// defaults to 30 seconds.
func NewFileLocker(path string, timeout time.Duration) *FileLocker {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &FileLocker{path: path, timeout: timeout, interval: 20 * time.Millisecond}
}

// Lock implements Locker with non-blocking flock retries bounded by ctx/timeout.
func (l *FileLocker) Lock(ctx context.Context) (UnlockFunc, error) {
	if err := os.MkdirAll(filepath.Dir(l.path), 0o755); err != nil {
		return nil, rejectWrap(CodeFileIO, err, "create lock directory")
	}
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, rejectWrap(CodeFileIO, err, "open lock file %s", l.path)
	}
	deadline := time.Now().Add(l.timeout)
	for {
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
				_ = file.Close()
			}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			_ = file.Close()
			return nil, rejectWrap(CodeFileIO, err, "acquire flock on %s", l.path)
		}
		if err := ctx.Err(); err != nil {
			_ = file.Close()
			return nil, err
		}
		if !time.Now().Before(deadline) {
			_ = file.Close()
			return nil, reject(CodeLockTimeout, "timed out after %s waiting for rotation lock %s", l.timeout, l.path)
		}
		select {
		case <-ctx.Done():
			_ = file.Close()
			return nil, ctx.Err()
		case <-time.After(l.interval):
		}
	}
}
