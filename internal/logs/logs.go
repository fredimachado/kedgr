// Package logs reads bounded Docker container log streams.
package logs

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const TruncationMarker = " …[truncated]"

const (
	MaxSources    = 64
	MaxTail       = 1000
	MaxFrameBytes = 1 << 20
	MaxLineBytes  = 256 << 10
	MaxTailBytes  = 8 << 20
)

type Identity struct {
	Role        string `json:"role"`
	Replica     string `json:"replica"`
	ContainerID string `json:"container_id"`
}
type Record = Row[time.Time]

// Row shares the log wire fields across timestamp representations.
type Row[Timestamp time.Time | string] struct {
	Identity
	Timestamp Timestamp `json:"timestamp"`
	Stream    string    `json:"stream"`
	Message   string    `json:"message"`
	Truncated bool      `json:"-"`
	// First marks the first line read of each stream. A tail counts the pieces Docker splits a long line into, so that line
	// can be the rest of a longer one, and nothing in it says so.
	First bool `json:"-"`
}
type OpenOptions struct {
	Tail   int
	Since  time.Time
	Follow bool
}
type Options struct {
	Tail  int
	Since time.Time
	Grep  *regexp.Regexp
}

// Source opens the log stream of a container. Tail and Follow wait for every call they make, so Open returns soon after its
// context ends, and Close ends a Read that waits.
type Source interface {
	Open(context.Context, string, OpenOptions) (io.ReadCloser, bool, error)
}

func validate(ids []Identity, opts Options) error {
	if len(ids) > MaxSources {
		return fmt.Errorf("too many log sources (max %d)", MaxSources)
	}
	if opts.Tail < 0 || opts.Tail > MaxTail {
		return fmt.Errorf("tail must be between 0 and %d", MaxTail)
	}
	for _, id := range ids {
		if id.ContainerID == "" {
			return errors.New("empty container ID")
		}
	}
	return nil
}

// Tail reads each source's requested tail and returns a bounded chronological merge.
func Tail(ctx context.Context, source Source, ids []Identity, opts Options) ([]Record, error) {
	var out []Record
	size := 2
	err := readAll(ctx, source, ids, opts, false, func(r Record) error {
		encoded, err := json.Marshal(r)
		if err != nil {
			return err
		}
		size += len(encoded) + 1
		if size > MaxTailBytes {
			return errors.New("log tail exceeds response limit")
		}
		out = append(out, r)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Timestamp.Before(out[j].Timestamp) })
	return out, nil
}

// Follow delivers records as they arrive. The callback is called serially.
func Follow(ctx context.Context, source Source, ids []Identity, opts Options, emit func(Record) error) error {
	return readAll(ctx, source, ids, opts, true, emit)
}

type result struct {
	record Record
	err    error
	done   bool
}

func readAll(ctx context.Context, source Source, ids []Identity, opts Options, follow bool, emit func(Record) error) error {
	if err := validate(ids, opts); err != nil {
		return err
	}
	if source == nil || emit == nil {
		return errors.New("missing log source or callback")
	}
	ctx, cancel := context.WithCancel(ctx)
	// Every goroutine started here ends before the call returns: the deferred calls cancel them, then wait.
	var readers sync.WaitGroup
	defer readers.Wait()
	defer cancel()
	ch := make(chan result)
	for _, id := range ids {
		readers.Go(func() {
			send := func(v result) bool {
				select {
				case ch <- v:
					return true
				case <-ctx.Done():
					return false
				}
			}
			stream, tty, err := source.Open(ctx, id.ContainerID, OpenOptions{Tail: opts.Tail, Since: opts.Since, Follow: follow})
			if err != nil {
				send(result{err: fmt.Errorf("logs for %s: %w", id.ContainerID, err), done: true})
				return
			}
			if stream == nil {
				send(result{err: fmt.Errorf("logs for %s: empty stream", id.ContainerID), done: true})
				return
			}
			closed := make(chan struct{})
			readers.Go(func() {
				select {
				case <-ctx.Done():
					stream.Close() //nolint:errcheck // Cancellation closes the stream only to unblock the reader.
				case <-closed:
				}
			})
			err = decode(stream, tty, id, opts, func(r Record) error {
				if !send(result{record: r}) {
					return ctx.Err()
				}
				return nil
			})
			close(closed)
			stream.Close() //nolint:errcheck // The read result already determines whether log collection succeeded.
			if err != nil {
				err = fmt.Errorf("logs for %s: %w", id.ContainerID, err)
			}
			send(result{err: err, done: true})
		})
	}
	for remaining := len(ids); remaining > 0; {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case v := <-ch:
			if v.done {
				remaining--
				if v.err != nil {
					return v.err
				}
			} else if err := emit(v.record); err != nil {
				return err
			}
		}
	}
	return nil
}

type pendingLine struct {
	prefix    []byte
	truncated bool
}

func decode(r io.Reader, tty bool, id Identity, opts Options, emit func(Record) error) error {
	pending := map[byte]*pendingLine{1: {}, 2: {}}
	started := map[byte]bool{}
	consume := func(stream byte, data []byte) error {
		p := pending[stream]
		for len(data) > 0 {
			i := bytes.IndexByte(data, '\n')
			if i < 0 {
				i = len(data)
			}
			keep := min(i, MaxLineBytes-len(p.prefix))
			p.prefix = append(p.prefix, data[:keep]...)
			p.truncated = p.truncated || keep < i
			if i == len(data) {
				break
			}
			line := string(p.prefix)
			truncated := p.truncated
			*p = pendingLine{}
			first := !started[stream]
			started[stream] = true
			data = data[i+1:]
			at := strings.IndexByte(line, ' ')
			if at < 0 {
				return errors.New("log line missing timestamp")
			}
			ts, err := time.Parse(time.RFC3339Nano, line[:at])
			if err != nil {
				return fmt.Errorf("invalid log timestamp: %w", err)
			}
			msg := line[at+1:]
			if tty {
				// The raw stream repeats the line's timestamp before each piece Docker split the line into. The application cannot
				// have written it, because Docker takes the time, to the nanosecond, after the line. A piece has no fixed length:
				// json-file writes the three bytes of U+FFFD for each byte of a character that it cut.
				msg = strings.ReplaceAll(msg, line[:at+1], "")
			}
			if truncated {
				msg += TruncationMarker
			}
			if (!opts.Since.IsZero() && ts.Before(opts.Since)) || (opts.Grep != nil && !opts.Grep.MatchString(msg)) {
				continue
			}
			name := "stdout"
			if stream == 2 {
				name = "stderr"
			}
			if err := emit(Record{Identity: id, Timestamp: ts, Stream: name, Message: msg, Truncated: truncated, First: first}); err != nil {
				return err
			}
		}
		return nil
	}
	br := bufio.NewReader(r)
	if tty {
		buf := make([]byte, 32<<10)
		for {
			n, err := br.Read(buf)
			if n > 0 {
				if e := consume(1, buf[:n]); e != nil {
					return e
				}
			}
			if err != nil {
				if err != io.EOF {
					return err
				}
				break
			}
		}
	} else {
		h := make([]byte, 8)
		for {
			_, err := io.ReadFull(br, h)
			if err == io.EOF {
				break
			}
			if err != nil {
				return fmt.Errorf("truncated log frame header: %w", err)
			}
			if (h[0] != 1 && h[0] != 2 && h[0] != 3) || h[1] != 0 || h[2] != 0 || h[3] != 0 {
				return errors.New("invalid log frame header")
			}
			n := binary.BigEndian.Uint32(h[4:])
			if n > MaxFrameBytes {
				return errors.New("log frame exceeds limit")
			}
			data, err := io.ReadAll(io.LimitReader(br, int64(n)))
			if err != nil {
				return fmt.Errorf("truncated log frame: %w", err)
			}
			if len(data) != int(n) {
				return fmt.Errorf("truncated log frame: %w", io.ErrUnexpectedEOF)
			}
			if h[0] == 3 {
				const origin = "Docker daemon error: "
				message := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
				truncated := len(message) > MaxLineBytes-len(origin)
				if truncated {
					message = message[:MaxLineBytes-len(origin)] + TruncationMarker
				}
				message = origin + message
				ts := time.Now().UTC()
				if (!opts.Since.IsZero() && ts.Before(opts.Since)) || (opts.Grep != nil && !opts.Grep.MatchString(message)) {
					return nil
				}
				return emit(Record{Identity: id, Timestamp: ts, Stream: "stderr", Message: message, Truncated: truncated})
			}
			p := pending[h[0]]
			if at := bytes.IndexByte(p.prefix, ' '); at >= 0 && bytes.HasPrefix(data, p.prefix[:at+1]) {
				data = data[at+1:]
			}
			if err = consume(h[0], data); err != nil {
				return err
			}
		}
	}
	for _, stream := range []byte{1, 2} {
		if len(pending[stream].prefix) > 0 {
			if err := consume(stream, []byte{'\n'}); err != nil {
				return err
			}
		}
	}
	return nil
}
