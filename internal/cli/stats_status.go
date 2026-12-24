package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
)

// replicaNow is the clock of the uptime that stats and describe print. Tests replace it.
var replicaNow = time.Now

// containerStatus adds each container's uptime, health and restarts to the text form of a current stats sample. It
// reads the app inventory once for each sample that lists a container.
type containerStatus struct {
	apps   func(context.Context) ([]api.App, error) // GET apps
	errout io.Writer
	failed bool // the last read failed and its note is printed
}

// newContainerStatus reads the app inventory from the same URL prefix as u (a stats request), with newReadClient("ps", false).
func newContainerStatus(u *url.URL, token string, errout io.Writer) *containerStatus {
	appsURL := *u
	appsURL.Path = strings.TrimSuffix(appsURL.Path, "stats") + "apps"
	appsURL.RawQuery = ""
	appsURL.Fragment = ""
	client := newReadClient("ps", false)
	return &containerStatus{
		errout: errout,
		apps: func(ctx context.Context) ([]api.App, error) {
			resp, err := agentclient.Send(ctx, client, "GET", appsURL.String(), token, nil)
			if err != nil {
				return nil, err
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
			if err != nil {
				return nil, err
			}
			if resp.StatusCode != http.StatusOK {
				return nil, fmt.Errorf("status %d", resp.StatusCode)
			}
			return agentclient.DecodeApps(body)
		},
	}
}

// decorate adds the three values to every container of sample, the decoded JSON of one stats sample. A nil receiver,
// a sample that is not an object, and a sample whose containers is not an array holding an object, change nothing and
// read nothing.
func (s *containerStatus) decorate(ctx context.Context, sample any) {
	if s == nil {
		return
	}
	obj, ok := sample.(map[string]any)
	if !ok {
		return
	}
	list, ok := obj[api.JSONField[api.StatsSample]("Containers")].([]any)
	if !ok {
		return
	}
	var containers []map[string]any
	for _, item := range list {
		if c, ok := item.(map[string]any); ok {
			containers = append(containers, c)
		}
	}
	if len(containers) == 0 {
		return
	}
	idKey := api.JSONField[api.StatsContainer]("ID")
	healthKey := api.JSONField[api.Replica]("Health")
	apps, err := s.apps(ctx)
	if err != nil {
		dashes := api.NoContainerCells()
		for _, c := range containers {
			c["uptime"] = dashes.Uptime
			c[healthKey] = dashes.Health
			c["restarts"] = dashes.Restarts
		}
		if !s.failed && ctx.Err() == nil {
			s.failed = true
			const note = `note: the app inventory could not be read; uptime, health and restarts show "-"`
			fmt.Fprintln(s.errout, styleFor(s.errout, true).paint(toneInfo, "note:")+strings.TrimPrefix(note, "note:"))
		}
		return
	}
	s.failed = false
	idx := api.IndexReplicas(apps)
	now := replicaNow()
	for _, c := range containers {
		id, _ := c[idKey].(string)
		cells := api.NoContainerCells()
		if cr, ok := idx.Container(id); ok {
			cells = cr.Cells(now)
		}
		c["uptime"] = cells.Uptime
		c[healthKey] = cells.Health
		c["restarts"] = cells.Restarts
	}
}

// describeReplicas readies each replica of app, the decoded JSON of a describe answer, for text: it adds the uptime of its
// container at now, and shows its task restarts as one value, or not at all when there are none. A value of another shape
// is left as it is.
func describeReplicas(app any, now time.Time) {
	obj, ok := app.(map[string]any)
	if !ok {
		return
	}
	roles, ok := obj[api.JSONField[api.App]("Roles")].([]any)
	if !ok {
		return
	}
	replicasKey := api.JSONField[api.Role]("Replicas")
	startedAtKey := api.JSONField[api.Replica]("StartedAt")
	taskRestartsKey := api.JSONField[api.Replica]("TaskRestarts")
	for _, roleItem := range roles {
		role, ok := roleItem.(map[string]any)
		if !ok {
			continue
		}
		replicas, ok := role[replicasKey].([]any)
		if !ok {
			continue
		}
		for _, repItem := range replicas {
			rep, ok := repItem.(map[string]any)
			if !ok {
				continue
			}
			if n, ok := taskRestarts(rep[taskRestartsKey]); ok {
				if n.Count > 0 {
					rep[taskRestartsKey] = n.String()
				} else {
					delete(rep, taskRestartsKey)
				}
			}
			raw, ok := rep[startedAtKey].(string)
			if !ok || raw == "" {
				continue
			}
			t, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				continue
			}
			if d, ok := (api.Replica{StartedAt: &t}).Uptime(now); ok {
				rep["uptime"] = api.HumanAge(d)
			}
		}
	}
}

// taskRestarts decodes v, a replica's decoded task restarts. ok is false when v is not one.
func taskRestarts(v any) (n api.TaskRestarts, ok bool) {
	if _, object := v.(map[string]any); !object {
		return n, false
	}
	b, err := json.Marshal(v)
	return n, err == nil && json.Unmarshal(b, &n) == nil
}
