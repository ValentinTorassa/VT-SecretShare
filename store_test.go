package main

import (
	"context"
	"errors"
	"fmt"
	"github.com/redis/go-redis/v9"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Each test starts its own Redis on a Unix socket, with persistence disabled.
// No connection to the application's configured Redis instance is possible.
func testStore(t *testing.T) *Store {
	t.Helper()
	binary, err := exec.LookPath("redis-server")
	if err != nil {
		t.Fatal("redis-server is required for integration tests")
	}
	// Keep below macOS's 104-byte Unix socket path limit.
	socketDir, err := os.MkdirTemp("/tmp", "vtss-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	socket := filepath.Join(socketDir, "redis.sock")
	cmd := exec.Command(binary, "--port", "0", "--unixsocket", socket, "--unixsocketperm", "700", "--save", "", "--appendonly", "no")
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	store := newStoreWithOptions(&redis.Options{Network: "unix", Addr: socket, MaxRetries: -1})
	t.Cleanup(func() { _ = store.Close() })
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		if store.Ping(context.Background()) == nil {
			return store
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("isolated Redis did not become ready")
	return nil
}
func TestBurnRaceHasExactlyOneWinner(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.Save(ctx, "race", "opaque-ciphertext", "", time.Minute); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var winners atomic.Int32
	start := make(chan struct{})
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			value, err := s.Burn(ctx, "race", "")
			if err == nil {
				winners.Add(1)
				if value != "opaque-ciphertext" {
					t.Errorf("wrong ciphertext")
				}
			} else if !errors.Is(err, ErrNotFound) {
				t.Errorf("burn: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("winners=%d", winners.Load())
	}
}
func TestDuplicateSavePreservesOriginal(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.Save(ctx, "same", "original", "", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(ctx, "same", "replacement", "", time.Minute); !errors.Is(err, ErrExists) {
		t.Fatalf("%v", err)
	}
	value, err := s.Burn(ctx, "same", "")
	if err != nil || value != "original" {
		t.Fatalf("%q %v", value, err)
	}
}
func TestExpirationAndMetadata(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.Save(ctx, "expires", "opaque", "", 150*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TTL(ctx, "expires"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_, err := s.TTL(ctx, "expires")
		if errors.Is(err, ErrNotFound) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := s.Burn(ctx, "expires", ""); !errors.Is(err, ErrNotFound) {
		t.Fatal(fmt.Sprintf("expired burn: %v", err))
	}
}
func TestMetadataDoesNotBurn(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.Save(ctx, "meta", "opaque", "", time.Minute); err != nil {
		t.Fatal(err)
	}
	if ttl, err := s.TTL(ctx, "meta"); err != nil || ttl <= 0 {
		t.Fatalf("ttl=%v err=%v", ttl, err)
	}
	if value, err := s.Burn(ctx, "meta", ""); err != nil || value != "opaque" {
		t.Fatalf("%q %v", value, err)
	}
	if _, err := s.TTL(ctx, "meta"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

// A value saved with a verifier hash is only burned by a reveal that presents
// the matching hash; anything else leaves it in place.
func TestBurnChecksVerifierBeforeDeleting(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	good := verifierHash([]byte("0123456789abcdef0123456789abcdef"))
	bad := verifierHash([]byte("fedcba9876543210fedcba9876543210"))
	if err := s.Save(ctx, "guarded", "opaque", good, time.Minute); err != nil {
		t.Fatal(err)
	}
	for _, attempt := range []string{bad, ""} {
		if _, err := s.Burn(ctx, "guarded", attempt); !errors.Is(err, ErrWrongKey) {
			t.Fatalf("burn with %q: %v, want ErrWrongKey", attempt, err)
		}
		if _, err := s.TTL(ctx, "guarded"); err != nil {
			t.Fatalf("secret gone after wrong key %q: %v", attempt, err)
		}
	}
	value, err := s.Burn(ctx, "guarded", good)
	if err != nil || value != "opaque" {
		t.Fatalf("%q %v", value, err)
	}
	if _, err := s.Burn(ctx, "guarded", good); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second burn: %v", err)
	}
}

// Secrets stored before verifiers existed are plain ciphertext and keep the
// original behaviour: the first reveal burns them, whatever it presents.
func TestLegacyValueBurnsWithoutVerifier(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.rdb.Set(ctx, keyPrefix+"legacy", "b3BhcXVl", time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	value, err := s.Burn(ctx, "legacy", verifierHash([]byte("0123456789abcdef0123456789abcdef")))
	if err != nil || value != "b3BhcXVl" {
		t.Fatalf("%q %v", value, err)
	}
}

func TestGuardedBurnRaceHasExactlyOneWinner(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	good := verifierHash([]byte("0123456789abcdef0123456789abcdef"))
	if err := s.Save(ctx, "race-v", "opaque-ciphertext", good, time.Minute); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var winners atomic.Int32
	start := make(chan struct{})
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			value, err := s.Burn(ctx, "race-v", good)
			if err == nil {
				winners.Add(1)
				if value != "opaque-ciphertext" {
					t.Errorf("wrong ciphertext %q", value)
				}
			} else if !errors.Is(err, ErrNotFound) {
				t.Errorf("burn: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("winners=%d", winners.Load())
	}
}

func TestMalformedGuardedValueIsAnError(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.rdb.Set(ctx, keyPrefix+"broken", "v1:no-separator", time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Burn(ctx, "broken", ""); err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, ErrWrongKey) {
		t.Fatalf("got %v, want a storage error", err)
	}
}

// usedMemory is what the isolated Redis holds right now, as Save reads it.
func usedMemory(t *testing.T, s *Store) int64 {
	t.Helper()
	info, err := s.rdb.InfoMap(context.Background(), "memory").Result()
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.ParseInt(info["Memory"]["used_memory"], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// fill saves 128 KB secrets until the store says it is full, and returns their ids.
func fill(t *testing.T, s *Store, ttl time.Duration) []string {
	t.Helper()
	blob := strings.Repeat("a", 128*1024)
	var ids []string
	for i := range 100 {
		id := fmt.Sprintf("fill-%d", i)
		err := s.Save(context.Background(), id, blob, "", ttl)
		if errors.Is(err, ErrFull) {
			return ids
		}
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	t.Fatal("the store never filled up")
	return nil
}

func TestSaveRefusesOverTheTotalAndReadsFreeTheRoom(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	s.maxBytes = usedMemory(t, s) + 2<<20
	ids := fill(t, s, time.Minute)
	if len(ids) < 8 || len(ids) > 17 {
		t.Fatalf("%d secrets of 128 KB fit in about 2 MB", len(ids))
	}
	// Refusing stores nothing and touches nothing that is there.
	if err := s.Save(ctx, "late", strings.Repeat("a", 128*1024), "", time.Minute); !errors.Is(err, ErrFull) {
		t.Fatalf("over the total: %v", err)
	}
	if _, err := s.TTL(ctx, "late"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a refused secret is there: %v", err)
	}
	for _, id := range ids {
		if value, err := s.Burn(ctx, id, ""); err != nil || len(value) != 128*1024 {
			t.Fatalf("%s: %d bytes, %v", id, len(value), err)
		}
	}
	if again := fill(t, s, time.Minute); len(again) < len(ids)-1 {
		t.Fatalf("%d fit at first, %d after opening them all", len(ids), len(again))
	}
}

func TestExpiredSecretsFreeTheRoom(t *testing.T) {
	s := testStore(t)
	s.maxBytes = usedMemory(t, s) + 2<<20
	first := fill(t, s, 700*time.Millisecond)
	// Nobody reads them: Redis drops them on its own.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if n, err := s.rdb.DBSize(context.Background()).Result(); err == nil && n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the secrets did not expire")
		}
	}
	if again := fill(t, s, time.Minute); len(again) < len(first)-1 {
		t.Fatalf("%d fit at first, %d after the first ones expired", len(first), len(again))
	}
}

func TestSavesAtOnceStopAtTheTotal(t *testing.T) {
	s := testStore(t)
	s.maxBytes = usedMemory(t, s) + 2<<20
	blob := strings.Repeat("a", 128*1024)
	var stored atomic.Int32
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := s.Save(context.Background(), fmt.Sprintf("p-%d", i), blob, "", time.Minute)
			if err == nil {
				stored.Add(1)
			} else if !errors.Is(err, ErrFull) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := stored.Load(); n > 17 {
		t.Fatalf("%d secrets of 128 KB were stored in about 2 MB", n)
	}
}

func TestNoTotalMeansNoLimit(t *testing.T) {
	s := testStore(t)
	for _, limit := range []int64{0, -1} {
		s.maxBytes = limit
		if err := s.Save(context.Background(), fmt.Sprintf("free%d", limit), "opaque", "", time.Minute); err != nil {
			t.Fatalf("maxBytes %d: %v", limit, err)
		}
	}
}
