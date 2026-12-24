package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Event is one thing Docker reported through GET /events.
type Event struct {
	// Type is the kind of object: "container" or "service". The hub also uses "kedgr" for its own resync event.
	Type string
	// Action is what happened, such as "die", "oom", "health_status", "update" or "remove".
	Action string
	// Detail is what Docker adds after the action, such as "healthy" for "health_status: healthy". It is empty otherwise.
	Detail string
	// ID is the ID of the object.
	ID string
	// Attributes are Docker's attributes of the event: for a container its name, image, labels and, for a die, the exit code.
	Attributes map[string]string
	Time       time.Time
}

// EventFilter says which events Docker is asked to send. An empty list asks for all.
type EventFilter struct{ Types, Actions []string }

// EventStream is one open connection to Docker's event feed. Next waits for the next event and fails when the connection
// ends. Close ends it. Next is called by one goroutine at a time; Close may be called from any.
type EventStream interface {
	Next() (Event, error)
	Close() error
}

// Events opens Docker's event feed. since, when set, asks Docker to replay the events from that time first. It returns once
// Docker has accepted the request, which a registered server's node must do within remoteHeaderTimeout. The stream has no
// timeout of its own: it lasts until ctx ends, Close is called, or the connection drops.
func (e *daemon) Events(ctx context.Context, since time.Time, f EventFilter) (EventStream, error) {
	filters := map[string][]string{}
	if len(f.Types) > 0 {
		filters["type"] = f.Types
	}
	if len(f.Actions) > 0 {
		filters["event"] = f.Actions
	}
	return e.openEvents(ctx, since, time.Time{}, filters)
}

// LastContainerExitCode looks for the last die event of this container within the given history window.
func (e *daemon) LastContainerExitCode(ctx context.Context, id string, since, until time.Time) (int, bool, error) {
	if id == "" || since.IsZero() || until.IsZero() || until.Before(since) {
		return 0, false, fmt.Errorf("invalid container event history window")
	}
	st, err := e.openEvents(ctx, since, until, map[string][]string{"type": {"container"}, "event": {"die"}, "container": {id}})
	if err != nil {
		return 0, false, err
	}
	defer st.Close() //nolint:errcheck // The event reads determine the history result.
	var last Event
	for {
		ev, err := st.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, false, err
		}
		if ev.Type == "container" && ev.Action == "die" && ev.ID == id &&
			!ev.Time.Before(since) && !ev.Time.After(until) && !ev.Time.Before(last.Time) {
			last = ev
		}
	}
	code, err := strconv.Atoi(last.Attributes["exitCode"])
	if err != nil || code < -999 || code > 999 {
		return 0, false, nil
	}
	return code, true, nil
}

func (e *client) openEvents(ctx context.Context, since, until time.Time, filters map[string][]string) (EventStream, error) {
	q := url.Values{}
	if !since.IsZero() {
		q.Set("since", fmt.Sprintf("%d.%09d", since.Unix(), since.Nanosecond()))
	}
	if !until.IsZero() {
		q.Set("until", fmt.Sprintf("%d.%09d", until.Unix(), until.Nanosecond()))
	}
	if len(filters) > 0 {
		b, err := json.Marshal(filters)
		if err != nil {
			return nil, err
		}
		q.Set("filters", string(b))
	}
	path := "http://docker/v1.44/events"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, "GET", path, nil)
	if err != nil {
		return nil, err
	}
	client := e.http
	live := until.IsZero()
	if live {
		client = e.streaming()
	}
	resp, err := doDocker(client, req)
	if err != nil {
		if live && e.noAnswer(ctx, err) {
			return nil, &remoteError{message: errNoAnswer.Error(), cause: errNoAnswer}
		}
		return nil, e.transportError(ctx, err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close() //nolint:errcheck // The HTTP status determines the refusal.
		return nil, &StatusError{Code: resp.StatusCode}
	}
	return &eventStream{body: resp.Body, dec: json.NewDecoder(resp.Body), parseError: func(err error) error {
		return e.parseError(ctx, err)
	}}, nil
}

// eventStream decodes Docker's event feed. parseError is the client's parseError for the feed's request.
type eventStream struct {
	body       io.ReadCloser
	dec        *json.Decoder
	parseError func(error) error
}

func (s *eventStream) Close() error { return s.body.Close() }

func (s *eventStream) Next() (Event, error) {
	var raw struct {
		Type, Action string
		Actor        struct {
			ID         string
			Attributes map[string]string
		}
		TimeNano int64 `json:"timeNano"`
		Time     int64 `json:"time"`
	}
	if err := s.dec.Decode(&raw); err != nil {
		return Event{}, s.parseError(err)
	}
	ev := Event{Type: raw.Type, ID: raw.Actor.ID, Attributes: raw.Actor.Attributes}
	ev.Action, ev.Detail, _ = strings.Cut(raw.Action, ": ")
	if raw.TimeNano != 0 {
		ev.Time = time.Unix(0, raw.TimeNano)
	} else {
		ev.Time = time.Unix(raw.Time, 0)
	}
	return ev, nil
}
