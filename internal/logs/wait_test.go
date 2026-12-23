package logs

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/synctest"
)

// gatedSource holds the container "held" in one call, at, until release is closed, whatever its context does. The
// container "other" waits until "held" got there and then answers what other says.
type gatedSource struct {
	at             string
	other          func() (io.ReadCloser, error)
	there, release chan struct{}
}

func (s gatedSource) Open(_ context.Context, id string, _ OpenOptions) (io.ReadCloser, bool, error) {
	if id == "other" {
		<-s.there
		r, err := s.other()
		return r, true, err
	}
	if s.at == "Open" {
		close(s.there)
		<-s.release
		return nil, false, errors.New("late answer")
	}
	return &gatedStream{gatedSource: s, closing: make(chan struct{})}, true, nil
}

// gatedStream ends its Read when its first Close begins, unless the source holds Read.
type gatedStream struct {
	gatedSource
	closing chan struct{}
}

func (s *gatedStream) Read([]byte) (int, error) {
	close(s.there)
	if s.at == "Read" {
		<-s.release
	} else {
		<-s.closing
	}
	return 0, io.EOF
}

// Close holds only the first call: the one that unblocks the reader, whose own Close then returns at once.
func (s *gatedStream) Close() error {
	select {
	case <-s.closing:
		return nil
	default:
	}
	close(s.closing)
	if s.at == "Close" {
		<-s.release
	}
	return nil
}

// Tail and Follow own what they start: they return only after every canceled reader, and the goroutine that closes its
// stream, has ended. The error is still the one that made them stop.
func TestReadersEndBeforeTheCallReturns(t *testing.T) {
	line := func() (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("2026-01-01T00:00:01Z hi\n")), nil
	}
	refused := errors.New("refused")
	tail := func(ctx context.Context, s Source, ids []Identity) error {
		_, err := Tail(ctx, s, ids, Options{Tail: 1})
		return err
	}
	follow := func(ctx context.Context, s Source, ids []Identity) error {
		return Follow(ctx, s, ids, Options{Tail: 1}, func(Record) error { return refused })
	}
	for _, tc := range []struct {
		name  string
		call  func(context.Context, Source, []Identity) error
		other func() (io.ReadCloser, error)
		want  error
	}{
		{"Tail/another source fails", tail, func() (io.ReadCloser, error) { return nil, refused }, refused},
		{"Tail/canceled", tail, nil, context.Canceled},
		{"Follow/another source fails", follow, func() (io.ReadCloser, error) { return nil, refused }, refused},
		{"Follow/canceled", follow, nil, context.Canceled},
		{"Follow/emit fails", follow, line, refused},
	} {
		for _, at := range []string{"Open", "Read", "Close"} {
			t.Run(tc.name+"/held in "+at, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					s := gatedSource{at: at, other: tc.other, there: make(chan struct{}), release: make(chan struct{})}
					ids := []Identity{{ContainerID: "held"}}
					if tc.other != nil {
						ids = append(ids, Identity{ContainerID: "other"})
					}
					done := make(chan error, 1)
					go func() { done <- tc.call(ctx, s, ids) }()
					<-s.there
					if tc.other == nil {
						cancel()
					}
					synctest.Wait()
					select {
					case err := <-done:
						t.Errorf("returned %v while its canceled reader still runs", err)
						done <- err
					default:
					}
					close(s.release)
					if err := <-done; !errors.Is(err, tc.want) {
						t.Errorf("error %v, want %v", err, tc.want)
					}
				})
			})
		}
	}
}
