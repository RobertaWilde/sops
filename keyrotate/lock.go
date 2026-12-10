package keyrotate

import "context"

// UnlockFunc releases a acquired Locker.
type UnlockFunc func()

// Locker serializes rotation batches. The default in-process locker protects
// goroutines within one service node; FileLocker coordinates multiple nodes
// sharing a filesystem. The config service may supply its own Redis/etcd backed
// implementation for deployments without a shared filesystem.
type Locker interface {
	Lock(ctx context.Context) (UnlockFunc, error)
}

// MutexLocker is an in-process mutual exclusion lock.
type MutexLocker struct {
	mu chan struct{}
}

// NewMutexLocker creates a MutexLocker.
func NewMutexLocker() *MutexLocker {
	return &MutexLocker{mu: make(chan struct{}, 1)}
}

// Lock implements Locker.
func (l *MutexLocker) Lock(ctx context.Context) (UnlockFunc, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case l.mu <- struct{}{}:
		return func() { <-l.mu }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
