package keyrotate

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestConcurrentDecryptSharedManager(t *testing.T) {
	fixture := newMixedFixture(t, 24)
	manager := fixture.manager()
	ctx := context.Background()

	const goroutines = 32
	const iterations = 25
	var wg sync.WaitGroup
	errCh := make(chan error, goroutines*iterations)

	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				path := fixture.paths[(g+i)%len(fixture.paths)]
				result, err := manager.DecryptFile(ctx, path)
				if err != nil {
					errCh <- fmt.Errorf("g=%d i=%d %s: %w", g, i, filepath.Base(path), err)
					return
				}
				if !bytes.Equal(result.Plaintext, fixture.content[path]) {
					errCh <- fmt.Errorf("g=%d i=%d content mismatch", g, i)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
	if snapshot := manager.Metrics(); snapshot.Counters[EventDecryptReject] != 0 {
		t.Fatalf("concurrent healthy decrypt produced rejections: %+v", snapshot.Rejections)
	}
}

func TestConcurrentKeyLifecycleAndDecrypt(t *testing.T) {
	fixture := newMixedFixture(t, 8)
	manager := fixture.manager()
	ctx := context.Background()

	var wg sync.WaitGroup
	errCh := make(chan error, 64)
	stop := make(chan struct{})

	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				path := fixture.paths[g%len(fixture.paths)]
				if _, err := manager.DecryptFile(ctx, path); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}

	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			version := fmt.Sprintf("peer-key-%d", g)
			key := make([]byte, 32)
			for i := range key {
				key[i] = byte(g*32 + i)
			}
			if err := manager.RegisterKey(version, key); err != nil {
				errCh <- err
				return
			}
			if err := manager.Ring().SetActive(testNewVersion); err != nil {
				errCh <- err
			}
			if err := manager.RollbackTo(testOldVersion); err != nil {
				errCh <- err
			}
			if err := manager.Activate(testNewVersion, "rotate"); err != nil {
				errCh <- err
			}
		}(g)
	}

	for i := 0; i < 200; i++ {
		path := fixture.paths[i%len(fixture.paths)]
		if _, err := manager.DecryptFile(ctx, path); err != nil {
			t.Fatalf("main decrypt: %v", err)
		}
	}
	close(stop)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

func TestConcurrentRotationMultipleManagersSharedDir(t *testing.T) {
	fixture := newOldOnlyFixture(t, 30)
	ctx := context.Background()
	stateFile := fixture.stateFile()
	lockFile := fixture.lockFile()

	const nodes = 8
	managers := make([]*Manager, 0, nodes)
	for node := 0; node < nodes; node++ {
		manager := fixture.manager(
			WithStateMaxEntries(16),
			WithStateFile(stateFile),
			WithFileLock(lockFile, 60*time.Second),
		)
		managers = append(managers, manager)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, nodes)
	start := make(chan struct{})
	for node, manager := range managers {
		wg.Add(1)
		go func(node int, manager *Manager) {
			defer wg.Done()
			<-start
			results := manager.RotateFiles(ctx, fixture.paths)
			for _, result := range results {
				if result.Err != nil {
					errCh <- fmt.Errorf("node %d %s: %w", node, filepath.Base(result.Path), result.Err)
					return
				}
			}
		}(node, manager)
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}

	// A fresh observer verifies the convergent end state.
	verifier := fixture.manager()
	for _, path := range fixture.paths {
		kid, _, err := InspectEnvelope(mustRead(t, path))
		if err != nil || kid != testNewVersion {
			t.Fatalf("concurrent rotation %s kid=%q err=%v", filepath.Base(path), kid, err)
		}
		result, err := verifier.DecryptFile(ctx, path)
		if err != nil {
			t.Fatalf("verify %s: %v", filepath.Base(path), err)
		}
		if !bytes.Equal(result.Plaintext, fixture.content[path]) {
			t.Fatalf("content mismatch %s", path)
		}
	}
	for _, manager := range managers {
		if manager.StateLen() > 16 {
			t.Fatalf("node state len %d exceeds cap 16", manager.StateLen())
		}
	}
}
