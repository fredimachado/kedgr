package credstore_test

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/credstore"
	"kedgr/internal/credstore/credtest"
)

func TestBoundedGivesUpWhenTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	block := make(chan struct{})
	m := credtest.NewMemory()
	m.Block = block
	m.OnCall = cancel
	s := credstore.Bounded(ctx, m, time.Hour)
	key := credstore.Key{URL: "http://10.0.0.5:7710", Project: "todo", Environment: "dev", Variable: "KEDGR_TODO_DEV_TOKEN"}
	err := s.Set(key, "secret")
	if !errors.Is(err, credstore.ErrGivenUp) || !errors.Is(err, credstore.ErrUnavailable) {
		t.Fatalf("Set: %v", err)
	}
	t.Cleanup(func() {
		close(block)
		m.Wait()
	})
}

func TestBoundedGivesUpAfterTheWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const wait = 30 * time.Millisecond
		block := make(chan struct{})
		started := make(chan struct{})
		m := credtest.NewMemory()
		m.Block = block
		// OnCall runs after inflight is counted, so Wait cannot return before the blocked call exists.
		m.OnCall = func() { close(started) }
		s := credstore.Bounded(context.Background(), m, wait)
		key := credstore.Key{URL: "http://10.0.0.5:7710", Project: "todo", Environment: "dev", Variable: "KEDGR_TODO_DEV_TOKEN"}
		errc := make(chan error, 1)
		begin := time.Now()
		go func() { errc <- s.Set(key, "secret") }()
		<-started
		// Release before assertions so a failing check reports itself instead of a bubble deadlock.
		defer func() {
			close(block)
			m.Wait()
		}()
		err := <-errc
		if !errors.Is(err, credstore.ErrGivenUp) || !errors.Is(err, credstore.ErrUnavailable) {
			t.Fatalf("Set: %v", err)
		}
		if elapsed := time.Since(begin); elapsed != wait {
			t.Fatalf("Set gave up after %v, want %v", elapsed, wait)
		}
	})
}

func TestBoundedPassesAnAnswerThrough(t *testing.T) {
	m := credtest.NewMemory()
	s := credstore.Bounded(context.Background(), m, time.Hour)
	key := credstore.Key{URL: "http://10.0.0.5:7710", Project: "todo", Environment: "dev", Variable: "KEDGR_TODO_DEV_TOKEN"}
	if err := s.Set(key, "secret"); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(key)
	if err != nil || got != "secret" {
		t.Fatalf("Get = %q, %v", got, err)
	}
	removed, err := s.Delete(key)
	if err != nil || !removed {
		t.Fatalf("Delete = %v, %v", removed, err)
	}
	if s.Name() != m.Name() {
		t.Fatalf("Name = %q, want %q", s.Name(), m.Name())
	}
}

func TestBoundedSkipsTheStoreWhenTheContextIsAlreadyDone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		m := credtest.NewMemory()
		s := credstore.Bounded(ctx, m, time.Hour)
		key := credstore.Key{URL: "http://10.0.0.5:7710", Project: "todo", Environment: "dev", Variable: "KEDGR_TODO_DEV_TOKEN"}
		if _, err := s.Get(key); !errors.Is(err, credstore.ErrGivenUp) {
			t.Fatalf("Get: %v", err)
		}
		synctest.Wait()
		if err := s.Set(key, "secret"); !errors.Is(err, credstore.ErrGivenUp) {
			t.Fatalf("Set: %v", err)
		}
		synctest.Wait()
		if _, err := s.Delete(key); !errors.Is(err, credstore.ErrGivenUp) {
			t.Fatalf("Delete: %v", err)
		}
		synctest.Wait()
		if m.Calls() != 0 {
			t.Fatalf("Calls = %d, want 0", m.Calls())
		}
	})
}
