package node

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/nodeproto"
	"kedgr/internal/scope"
)

// composeLabel is the label Compose puts on every object of a project.
const composeLabel = "com.docker.compose.project"

var (
	kedgrLabels   = map[string]string{scope.LabelProject: "shop", scope.LabelEnvironment: "prod"}
	idWeb         = strings.Repeat("a1", 32)
	idForeign     = strings.Repeat("b2", 32)
	idCompose     = strings.Repeat("c3", 32)
	idComposeCaps = strings.Repeat("c4", 32)
	idComposeFile = strings.Repeat("c5", 32)
	idExecWeb     = strings.Repeat("d4", 32)
	idExecForeign = strings.Repeat("e5", 32)
	idExecGone    = strings.Repeat("f6", 32)
)

// scopedDocker is a fake Docker holding Kedgr's objects, foreign ones and Compose-labelled ones.
func scopedDocker(t *testing.T) *fakeDocker {
	t.Helper()
	d := newFakeDocker(t)
	d.addContainer(idWeb, kedgrLabels, "web.1.abc", idWeb[:12])
	d.addContainer(idForeign, nil, "foreign")
	d.addContainer(idCompose, map[string]string{composeLabel: "shop"}, "compose-web-1")
	d.addContainer(idComposeCaps, map[string]string{composeLabel: "Shop"}, "compose-caps")
	d.addContainer(idComposeFile, map[string]string{composeLabel: "filed"}, "compose-file")
	d.addExec(idExecWeb, idWeb, idExecWeb[:12])
	d.addExec(idExecForeign, idForeign)
	d.addExec(idExecGone, strings.Repeat("0f", 32))
	d.addVolume("data", kedgrLabels)
	d.addVolume("plain", nil)
	d.addVolume("compose_data", map[string]string{composeLabel: "shop"})
	d.addBroken("broken")
	return d
}

// uris answers the method and request URI of each request Docker received.
func uris(got []recorded) []string {
	out := make([]string, 0, len(got))
	for _, r := range got {
		out = append(out, r.Method+" "+r.URI)
	}
	return out
}

// expect serves one authorized request and checks its status, its fault when it is a refusal, and every request Docker
// received for it.
func expect(t *testing.T, h http.Handler, d *fakeDocker, method, target string, body []byte, status int, f nodeproto.Fault, docker ...string) *httptest.ResponseRecorder {
	t.Helper()
	d.reset()
	w := serveBody(h, method, target, authorized(), body)
	if w.Code != status {
		t.Errorf("%s %s: %d %s, want %d", method, target, w.Code, w.Body, status)
	} else if f != "" && fault(t, w) != f {
		t.Errorf("%s %s: fault %s, want %s", method, target, w.Body, f)
	}
	if got := uris(d.requests()); !slices.Equal(got, docker) {
		t.Errorf("%s %s: Docker received %q, want %q", method, target, got, docker)
	}
	return w
}

func TestNodeRefusesForeignContainers(t *testing.T) {
	d := scopedDocker(t)
	root := t.TempDir()
	h := newTestHandlerAt(t, d.dial, fakeHost{}, root)
	const forbidden = http.StatusForbidden

	// Not Kedgr's: answered 403 scope after the inspects, and never forwarded.
	inspectForeign := "GET /v1.44/containers/foreign/json"
	expect(t, h, d, "GET", "/v1.44/containers/foreign/json", nil, forbidden, nodeproto.FaultScope, inspectForeign)
	expect(t, h, d, "POST", "/v1.44/containers/foreign/stop?t=10", nil, forbidden, nodeproto.FaultScope, inspectForeign)
	expect(t, h, d, "DELETE", "/v1.44/containers/foreign?force=1", nil, forbidden, nodeproto.FaultScope, inspectForeign)
	expect(t, h, d, "POST", "/v1.44/containers/foreign/exec", []byte(`{"Cmd":["sh"]}`), forbidden, nodeproto.FaultScope, inspectForeign)
	expect(t, h, d, "POST", "/v1.44/exec/"+idExecForeign+"/start", []byte(`{}`), forbidden, nodeproto.FaultScope,
		"GET /v1.44/exec/"+idExecForeign+"/json", "GET /v1.44/containers/"+idForeign+"/json")
	expect(t, h, d, "GET", "/v1.44/exec/"+idExecForeign+"/json", nil, forbidden, nodeproto.FaultScope,
		"GET /v1.44/exec/"+idExecForeign+"/json", "GET /v1.44/containers/"+idForeign+"/json")
	expect(t, h, d, "GET", "/v1.44/volumes/plain", nil, forbidden, nodeproto.FaultScope, "GET /v1.44/volumes/plain")
	expect(t, h, d, "DELETE", "/v1.44/volumes/plain", nil, forbidden, nodeproto.FaultScope, "GET /v1.44/volumes/plain")
	// Docker failing the inspect, or answering what the node cannot read, shows nothing about the object: the node answers
	// 502 docker, never 403 scope, which says that the object is not Kedgr's.
	const badGateway = http.StatusBadGateway
	expect(t, h, d, "POST", "/v1.44/containers/broken/stop", nil, badGateway, nodeproto.FaultDocker, "GET /v1.44/containers/broken/json")
	d.addMalformed("containers/cut")
	expect(t, h, d, "GET", "/v1.44/containers/cut/json", nil, badGateway, nodeproto.FaultDocker, "GET /v1.44/containers/cut/json")
	d.addMalformed("exec/cut")
	expect(t, h, d, "POST", "/v1.44/exec/cut/start", []byte(`{}`), badGateway, nodeproto.FaultDocker, "GET /v1.44/exec/cut/json")
	d.addMalformed("volumes/cut")
	expect(t, h, d, "DELETE", "/v1.44/volumes/cut", nil, badGateway, nodeproto.FaultDocker, "GET /v1.44/volumes/cut")
	cutMount := `{"Labels":{"kedgr.project":"shop","kedgr.environment":"prod"},"HostConfig":{"Mounts":[{"Type":"volume","Source":"cut"}]}}`
	expect(t, h, d, "POST", "/v1.44/containers/create", []byte(cutMount), badGateway, nodeproto.FaultDocker, "GET /v1.44/volumes/cut")
	cutVolume := `{"Name":"cut","Labels":{"kedgr.project":"shop","kedgr.environment":"prod"}}`
	expect(t, h, d, "POST", "/v1.44/volumes/create", []byte(cutVolume), badGateway, nodeproto.FaultDocker, "GET /v1.44/volumes/cut")

	// Kedgr's by its labels: forwarded after the inspects.
	expect(t, h, d, "POST", "/v1.44/containers/web.1.abc/stop?t=10", nil, http.StatusOK, "",
		"GET /v1.44/containers/web.1.abc/json", "POST /v1.44/containers/"+idWeb+"/stop?t=10")
	expect(t, h, d, "POST", "/v1.44/exec/"+idExecWeb+"/start", []byte(`{}`), http.StatusOK, "",
		"GET /v1.44/exec/"+idExecWeb+"/json", "GET /v1.44/containers/"+idWeb+"/json", "POST /v1.44/exec/"+idExecWeb+"/start")
	expect(t, h, d, "DELETE", "/v1.44/volumes/data", nil, http.StatusOK, "", "GET /v1.44/volumes/data", "DELETE /v1.44/volumes/data")

	// A Compose-labelled object is Kedgr's only while its project's directory under the Compose root is committed: it
	// holds the commit marker, which the node writes once up exits 0 there (4d review r2 F4).
	stopCompose := "/v1.44/containers/compose-web-1/stop"
	inspectCompose := "GET /v1.44/containers/compose-web-1/json"
	expect(t, h, d, "POST", stopCompose, nil, forbidden, nodeproto.FaultScope, inspectCompose)
	expect(t, h, d, "GET", "/v1.44/volumes/compose_data", nil, forbidden, nodeproto.FaultScope, "GET /v1.44/volumes/compose_data")
	if err := os.Mkdir(filepath.Join(root, "shop"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "filed"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// A candidate directory an up has not committed makes nothing Kedgr's, nor does a marker that is not a regular file.
	expect(t, h, d, "POST", stopCompose, nil, forbidden, nodeproto.FaultScope, inspectCompose)
	if err := os.Mkdir(filepath.Join(root, "shop", nodeproto.ComposeCommitMarker), 0o700); err != nil {
		t.Fatal(err)
	}
	expect(t, h, d, "POST", stopCompose, nil, forbidden, nodeproto.FaultScope, inspectCompose)
	if err := os.Remove(filepath.Join(root, "shop", nodeproto.ComposeCommitMarker)); err != nil {
		t.Fatal(err)
	}
	if err := commit(filepath.Join(root, "shop")); err != nil {
		t.Fatal(err)
	}
	expect(t, h, d, "POST", stopCompose, nil, http.StatusOK, "", inspectCompose, "POST /v1.44/containers/"+idCompose+"/stop")
	expect(t, h, d, "GET", "/v1.44/volumes/compose_data", nil, http.StatusOK, "", "GET /v1.44/volumes/compose_data", "GET /v1.44/volumes/compose_data")
	// A project name Compose would refuse, even one that names the directory on a file system that ignores case, and a
	// project whose path is a file, are not Kedgr's.
	expect(t, h, d, "POST", "/v1.44/containers/compose-caps/stop", nil, forbidden, nodeproto.FaultScope, "GET /v1.44/containers/compose-caps/json")
	expect(t, h, d, "POST", "/v1.44/containers/compose-file/stop", nil, forbidden, nodeproto.FaultScope, "GET /v1.44/containers/compose-file/json")
	if err := os.RemoveAll(filepath.Join(root, "shop")); err != nil {
		t.Fatal(err)
	}
	expect(t, h, d, "POST", stopCompose, nil, forbidden, nodeproto.FaultScope, inspectCompose)

	// Docker's 404 reaches the caller as Docker answered it, so VolumeExists and the inspects see what they would see
	// in-process.
	w := expect(t, h, d, "GET", "/v1.44/containers/absent/json", nil, http.StatusNotFound, "", "GET /v1.44/containers/absent/json")
	if w.Body.String() != `{"message":"No such container: absent"}` {
		t.Errorf("absent container: %s", w.Body)
	}
	w = expect(t, h, d, "GET", "/v1.44/volumes/absent", nil, http.StatusNotFound, "", "GET /v1.44/volumes/absent")
	if w.Body.String() != `{"message":"get absent: no such volume"}` {
		t.Errorf("absent volume: %s", w.Body)
	}
	expect(t, h, d, "POST", "/v1.44/exec/"+idExecGone+"/start", []byte(`{}`), http.StatusNotFound, "",
		"GET /v1.44/exec/"+idExecGone+"/json", "GET /v1.44/containers/"+strings.Repeat("0f", 32)+"/json")
}

// TestNodeRefusesASymlinkedComposeDirectory checks that a project's entry under the Compose root counts only when it is a
// directory itself: a symlink there, even to a directory, does not make the project's objects Kedgr's.
func TestNodeRefusesASymlinkedComposeDirectory(t *testing.T) {
	d := scopedDocker(t)
	root := t.TempDir()
	h := newTestHandlerAt(t, d.dial, fakeHost{}, root)
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "shop")); err != nil {
		t.Skipf("this system cannot create a symlink: %v", err)
	}
	expect(t, h, d, "POST", "/v1.44/containers/compose-web-1/stop", nil, http.StatusForbidden, nodeproto.FaultScope, "GET /v1.44/containers/compose-web-1/json")
	expect(t, h, d, "GET", "/v1.44/volumes/compose_data", nil, http.StatusForbidden, nodeproto.FaultScope, "GET /v1.44/volumes/compose_data")
}

// TestNodeRefusesACreateOfAForeignVolume checks a named volume create against the volume of that name: Docker answers a
// create of an existing name with that volume, unchanged, so a create would hand back a volume that is not Kedgr's.
func TestNodeRefusesACreateOfAForeignVolume(t *testing.T) {
	d := scopedDocker(t)
	h := newTestHandler(t, d.dial, fakeHost{})
	labels := `"Labels":{"kedgr.project":"shop","kedgr.environment":"prod"}`
	const create = "/v1.44/volumes/create"
	expect(t, h, d, "POST", create, []byte(`{"Name":"plain",`+labels+`}`), http.StatusForbidden, nodeproto.FaultScope, "GET /v1.44/volumes/plain")
	expect(t, h, d, "POST", create, []byte(`{"Name":"compose_data",`+labels+`}`), http.StatusForbidden, nodeproto.FaultScope, "GET /v1.44/volumes/compose_data")
	expect(t, h, d, "POST", create, []byte(`{"Name":"bad name",`+labels+`}`), http.StatusForbidden, nodeproto.FaultScope)
	// Kedgr's own volume, an absent name and an anonymous volume reach Docker's create.
	expect(t, h, d, "POST", create, []byte(`{"Name":"data",`+labels+`}`), http.StatusCreated, "", "GET /v1.44/volumes/data", "POST "+create)
	expect(t, h, d, "POST", create, []byte(`{"Name":"fresh",`+labels+`}`), http.StatusCreated, "", "GET /v1.44/volumes/fresh", "POST "+create)
	expect(t, h, d, "POST", create, []byte(`{`+labels+`}`), http.StatusCreated, "", "POST "+create)
}

// TestNodeRefusesClusterAndMisnamedVolumes checks that only the local volume of exactly the requested name counts: on a
// Swarm manager the inspect can answer a cluster volume, and an answer can name a volume that differs from the request.
func TestNodeRefusesClusterAndMisnamedVolumes(t *testing.T) {
	d := scopedDocker(t)
	d.addVolumeAnswer("clustered", "clustered", kedgrLabels, true)
	d.addVolumeAnswer("Data", "data", kedgrLabels, false)
	h := newTestHandler(t, d.dial, fakeHost{})
	labels := `"Labels":{"kedgr.project":"shop","kedgr.environment":"prod"}`
	for _, name := range []string{"clustered", "Data"} {
		inspect := "GET /v1.44/volumes/" + name
		expect(t, h, d, "GET", "/v1.44/volumes/"+name, nil, http.StatusForbidden, nodeproto.FaultScope, inspect)
		expect(t, h, d, "DELETE", "/v1.44/volumes/"+name, nil, http.StatusForbidden, nodeproto.FaultScope, inspect)
		mount := `{"Image":"app",` + labels + `,"HostConfig":{"Mounts":[{"Type":"volume","Source":"` + name + `","Target":"/data"}]}}`
		expect(t, h, d, "POST", "/v1.44/containers/create", []byte(mount), http.StatusForbidden, nodeproto.FaultScope, inspect)
		expect(t, h, d, "POST", "/v1.44/volumes/create", []byte(`{"Name":"`+name+`",`+labels+`}`), http.StatusForbidden, nodeproto.FaultScope, inspect)
	}
}

// TestNodeRefusesAClusterVolumeCreate checks that a volume create never makes a Swarm cluster volume. Docker makes one when
// the decoded ClusterVolumeSpec pointer is set: any object, the empty one included, in any key case; a later null clears it.
func TestNodeRefusesAClusterVolumeCreate(t *testing.T) {
	d := scopedDocker(t)
	h := newTestHandler(t, d.dial, fakeHost{})
	labels := `"Labels":{"kedgr.project":"shop","kedgr.environment":"prod"}`
	const create = "/v1.44/volumes/create"
	for _, body := range []string{
		`{` + labels + `,"ClusterVolumeSpec":{"Group":"g","AccessMode":{"Scope":"single"}}}`,
		`{"Name":"fresh",` + labels + `,"ClusterVolumeSpec":{}}`,
		`{` + labels + `,"clustervolumespec":{}}`,
		`{` + labels + `,"ClusterVolumeSpec":null,"ClusterVolumeSpec":{}}`,
	} {
		expect(t, h, d, "POST", create, []byte(body), http.StatusForbidden, nodeproto.FaultScope)
	}
	// null leaves the pointer unset, in Docker as in the node.
	for _, body := range []string{
		`{` + labels + `,"ClusterVolumeSpec":null}`,
		`{` + labels + `,"ClusterVolumeSpec":{},"ClusterVolumeSpec":null}`,
	} {
		expect(t, h, d, "POST", create, []byte(body), http.StatusCreated, "", "POST "+create)
	}
}

// TestNodeAllowsOnlyTheInstalledBinarysBind checks the one bind mount a create may carry: the server's own kedgr, read-only,
// over the helper image's executable. A create that differs from it in any one way is refused before Docker sees it.
func TestNodeAllowsOnlyTheInstalledBinarysBind(t *testing.T) {
	d := scopedDocker(t)
	h := newTestHandler(t, d.dial, fakeHost{})
	const create = "/v1.44/containers/create"
	body := func(hostConfig string) []byte {
		return []byte(`{"Image":"kedgr-helper:0123456789ab","Labels":{"kedgr.project":"shop","kedgr.environment":"prod"},"HostConfig":` + hostConfig + `}`)
	}
	const (
		volume = `{"Type":"volume","Source":"data","Target":"/source","ReadOnly":true}`
		binary = `{"Type":"bind","Source":"/usr/local/bin/kedgr","Target":"/kedgr","ReadOnly":true}`
	)
	accepted := body(`{"Mounts":[` + volume + `,` + binary + `]}`)
	expect(t, h, d, "POST", create, accepted, http.StatusOK, "", "GET /v1.44/volumes/data", "POST "+create)
	if got := d.requests(); len(got) != 2 || !bytes.Equal(got[1].Body, accepted) {
		t.Errorf("Docker received %+v", got)
	}
	// Docker mounts nothing: the null drops the whole earlier HostConfig.
	expect(t, h, d, "POST", create, body(`{"Mounts":[{"Type":"bind","Source":"/","Target":"/host"}]},"HostConfig":null`), http.StatusOK, "", "POST "+create)

	for name, hostConfig := range map[string]string{
		"another source":                     `{"Mounts":[{"Type":"bind","Source":"/etc/shadow","Target":"/kedgr","ReadOnly":true}]}`,
		"no source":                          `{"Mounts":[{"Type":"bind","Target":"/kedgr","ReadOnly":true}]}`,
		"a source that cleans to the binary": `{"Mounts":[{"Type":"bind","Source":"/usr/local/bin/../bin/kedgr","Target":"/kedgr","ReadOnly":true}]}`,
		"a source with a trailing slash":     `{"Mounts":[{"Type":"bind","Source":"/usr/local/bin/kedgr/","Target":"/kedgr","ReadOnly":true}]}`,
		"another target":                     `{"Mounts":[{"Type":"bind","Source":"/usr/local/bin/kedgr","Target":"/source","ReadOnly":true}]}`,
		"no target":                          `{"Mounts":[{"Type":"bind","Source":"/usr/local/bin/kedgr","ReadOnly":true}]}`,
		"a target that cleans to /kedgr":     `{"Mounts":[{"Type":"bind","Source":"/usr/local/bin/kedgr","Target":"//kedgr","ReadOnly":true}]}`,
		"writable":                           `{"Mounts":[{"Type":"bind","Source":"/usr/local/bin/kedgr","Target":"/kedgr","ReadOnly":false}]}`,
		"no ReadOnly":                        `{"Mounts":[{"Type":"bind","Source":"/usr/local/bin/kedgr","Target":"/kedgr"}]}`,
		"a later key makes it writable":      `{"Mounts":[{"Type":"bind","Source":"/usr/local/bin/kedgr","Target":"/kedgr","ReadOnly":true,"readonly":false}]}`,
		"bind options":                       `{"Mounts":[{"Type":"bind","Source":"/usr/local/bin/kedgr","Target":"/kedgr","ReadOnly":true,"BindOptions":{"Propagation":"shared"}}]}`,
		"empty bind options":                 `{"Mounts":[{"Type":"bind","Source":"/usr/local/bin/kedgr","Target":"/kedgr","ReadOnly":true,"BindOptions":{}}]}`,
		// Docker decodes the second list over the first one's elements, so the options stay.
		"bind options of an earlier list": `{"Mounts":[{"BindOptions":{"Propagation":"shared"}}],"Mounts":[` + binary + `]}`,
		// Docker drops the first HostConfig at the null, so the last mount is writable.
		"read-only before a null HostConfig": `{"Mounts":[` + binary + `]},"HostConfig":null,"HostConfig":{"Mounts":[{"Type":"bind","Source":"/usr/local/bin/kedgr","Target":"/kedgr"}]}`,
		"a second one":                       `{"Mounts":[` + binary + `,` + binary + `]}`,
		"another bind after it":              `{"Mounts":[` + binary + `,{"Type":"bind","Source":"/","Target":"/host","ReadOnly":true}]}`,
		"the type in another case":           `{"Mounts":[{"Type":"Bind","Source":"/usr/local/bin/kedgr","Target":"/kedgr","ReadOnly":true}]}`,
		"no type":                            `{"Mounts":[{"Source":"/usr/local/bin/kedgr","Target":"/kedgr","ReadOnly":true}]}`,
		"in Binds":                           `{"Binds":["/usr/local/bin/kedgr:/kedgr:ro"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			expect(t, h, d, "POST", create, body(hostConfig), http.StatusForbidden, nodeproto.FaultScope)
		})
	}
}

func TestNodeForwardsTheCheckedID(t *testing.T) {
	d := scopedDocker(t)
	h := newTestHandler(t, d.dial, fakeHost{})
	expect(t, h, d, "POST", "/v1.44/containers/web.1.abc/stop?t=10", nil, http.StatusOK, "",
		"GET /v1.44/containers/web.1.abc/json", "POST /v1.44/containers/"+idWeb+"/stop?t=10")
	expect(t, h, d, "GET", "/v1.44/containers/"+idWeb[:12]+"/logs?stdout=1&tail=10", nil, http.StatusOK, "",
		"GET /v1.44/containers/"+idWeb[:12]+"/json", "GET /v1.44/containers/"+idWeb+"/logs?stdout=1&tail=10")
	expect(t, h, d, "POST", "/v1.44/exec/"+idExecWeb[:12]+"/resize?h=40&w=120", nil, http.StatusOK, "",
		"GET /v1.44/exec/"+idExecWeb[:12]+"/json", "GET /v1.44/containers/"+idWeb+"/json", "POST /v1.44/exec/"+idExecWeb+"/resize?h=40&w=120")
}

func TestNodeRefusesForeignCreates(t *testing.T) {
	d := scopedDocker(t)
	h := newTestHandler(t, d.dial, fakeHost{})
	const create = "/v1.44/containers/create?name=web.1.abc"
	labels := `"Labels":{"kedgr.project":"shop","kedgr.environment":"prod"}`
	for name, c := range map[string]struct {
		body   string
		docker []string
	}{
		"no labels":                       {`{"Image":"app"}`, nil},
		"empty labels":                    {`{"Image":"app","Labels":{}}`, nil},
		"only a project":                  {`{"Image":"app","Labels":{"kedgr.project":"shop"}}`, nil},
		"binds in a lowercase HostConfig": {`{"Image":"app",` + labels + `,"hostconfig":{"binds":["/:/host"]}}`, nil},
		"a second Labels object with a bad project": {`{"Image":"app",` + labels + `,"Labels":{"kedgr.project":"Bad Name"}}`, nil},
		"binds":                                  {`{"Image":"app",` + labels + `,"HostConfig":{"Binds":["/:/host"]}}`, nil},
		"a repeated HostConfig":                  {`{"Image":"app",` + labels + `,"HostConfig":{"Binds":[]},"HostConfig":{"Binds":["/:/host"]}}`, nil},
		"a bind mount":                           {`{"Image":"app",` + labels + `,"HostConfig":{"Mounts":[{"Type":"bind","Source":"/","Target":"/host"}]}}`, nil},
		"a bind mount named like a Kedgr volume": {`{"Image":"app",` + labels + `,"HostConfig":{"Mounts":[{"Type":"bind","Source":"data","Target":"/data"}]}}`, nil},
		"a tmpfs mount":                          {`{"Image":"app",` + labels + `,"HostConfig":{"Mounts":[{"Type":"tmpfs","Target":"/tmp"}]}}`, nil},
		"volumes from":                           {`{"Image":"app",` + labels + `,"HostConfig":{"VolumesFrom":["foreign"]}}`, nil},
		"an anonymous volume":                    {`{"Image":"app",` + labels + `,"HostConfig":{"Mounts":[{"Type":"volume","Target":"/data"}]}}`, nil},
		"an unlabelled volume":                   {`{"Image":"app",` + labels + `,"HostConfig":{"Mounts":[{"Type":"volume","Source":"plain","Target":"/data"}]}}`, []string{"GET /v1.44/volumes/plain"}},
		"an absent volume":                       {`{"Image":"app",` + labels + `,"HostConfig":{"Mounts":[{"Type":"volume","Source":"absent","Target":"/data"}]}}`, []string{"GET /v1.44/volumes/absent"}},
		"a second, foreign volume": {`{"Image":"app",` + labels + `,"HostConfig":{"Mounts":[{"Type":"volume","Source":"data","Target":"/data"},{"Type":"volume","Source":"plain","Target":"/old"}]}}`,
			[]string{"GET /v1.44/volumes/data", "GET /v1.44/volumes/plain"}},
	} {
		d.reset()
		w := serveBody(h, "POST", create, authorized(), []byte(c.body))
		if w.Code != http.StatusForbidden || fault(t, w) != nodeproto.FaultScope {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
		if got := uris(d.requests()); !slices.Equal(got, c.docker) {
			t.Errorf("%s: Docker received %q, want %q", name, got, c.docker)
		}
	}
	expect(t, h, d, "POST", "/v1.44/volumes/create", []byte(`{"Name":"data2"}`), http.StatusForbidden, nodeproto.FaultScope)
	expect(t, h, d, "POST", "/v1.44/volumes/create", []byte(`{"Name":"data2","Labels":{}}`), http.StatusForbidden, nodeproto.FaultScope)
	expect(t, h, d, "POST", create, []byte(`{"Labels":`), http.StatusBadRequest, nodeproto.FaultBody)

	// Kedgr's labels and a Kedgr volume: Docker receives the same bytes, fields the node does not check included.
	accepted := []byte(`{ "Image" : "app", "Env":["A=1"], ` + labels + `,` + "\n" +
		`"HostConfig":{"Mounts":[{"Type":"volume","Source":"data","Target":"/data","ReadOnly":true}],"RestartPolicy":{"Name":"no"}}}`)
	expect(t, h, d, "POST", create, accepted, http.StatusOK, "", "GET /v1.44/volumes/data", "POST "+create)
	if got := d.requests(); len(got) != 2 {
		t.Errorf("container create: Docker received %+v", got)
	} else if !bytes.Equal(got[1].Body, accepted) {
		t.Errorf("container create: Docker received the body %q", got[1].Body)
	}
	volume := []byte(`{"Name":"data2",` + labels + `,"Driver":"local"}`)
	expect(t, h, d, "POST", "/v1.44/volumes/create", volume, http.StatusCreated, "", "GET /v1.44/volumes/data2", "POST /v1.44/volumes/create")
	if got := d.requests(); len(got) != 2 || !bytes.Equal(got[1].Body, volume) {
		t.Errorf("volume create: Docker received %+v", got)
	}

	// Docker decodes these bodies with encoding/json too: two Labels objects merge into one map, and a key matches its field
	// in any case. The node checks the merged map, as Docker applies it.
	merged := []byte(`{"Image":"app","Labels":{"kedgr.project":"shop"},"Labels":{"kedgr.environment":"prod"}}`)
	expect(t, h, d, "POST", create, merged, http.StatusOK, "", "POST "+create)
	lower := []byte(`{"Image":"app","labels":{"kedgr.project":"shop","kedgr.environment":"prod"}}`)
	expect(t, h, d, "POST", create, lower, http.StatusOK, "", "POST "+create)

	// The body may be 1 MiB, padded here with whitespace after the object; one byte more answers 400 body.
	full := append(append([]byte(nil), volume...), bytes.Repeat([]byte(" "), 1<<20-len(volume))...)
	expect(t, h, d, "POST", "/v1.44/volumes/create", full, http.StatusCreated, "", "GET /v1.44/volumes/data2", "POST /v1.44/volumes/create")
	expect(t, h, d, "POST", "/v1.44/volumes/create", append(full, ' '), http.StatusBadRequest, nodeproto.FaultBody)
}
