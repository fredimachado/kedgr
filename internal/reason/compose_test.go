package reason

import (
	"strings"
	"testing"
)

func TestComposeReasonOperands(t *testing.T) {
	t.Run("port and build constructors", func(t *testing.T) {
		if r := ComposeBuild("worker-1"); r.Code() != ComposeBuildRefused || r.Text() != "service worker-1 builds an image; Compose apps deploy images only" || !r.Actionable() {
			t.Fatalf("ComposeBuild = %+v", r)
		}
		for _, bad := range []string{"", "-bad", "bad name", "bad\x1b", strings.Repeat("a", 129)} {
			if r := ComposeBuild(bad); r != Fixed(ComposePlanFailed) {
				t.Fatalf("ComposeBuild(%q) = %+v, want ComposePlanFailed", bad, r)
			}
		}

		for _, port := range []string{"80", "8080", "8000-8010", "65535"} {
			r := ComposePort("database", port)
			want := "service database publishes port " + port + " on all interfaces; bind it to a private address"
			if r.Code() != ComposePublicPort || r.Text() != want || r.Advice() != "bind it to a private address" {
				t.Fatalf("ComposePort(database, %q) = %+v, want %q", port, r, want)
			}
		}
		for _, badPort := range []string{"", "http", "80:80", "123456", "8000-123456", "8000-", "-8000", "80\n", "8000-8001-8002"} {
			if r := ComposePort("database", badPort); r != Fixed(ComposePlanFailed) {
				t.Fatalf("ComposePort(database, %q) = %+v, want ComposePlanFailed", badPort, r)
			}
		}
		if r := ComposePort("bad service", "8080"); r != Fixed(ComposePlanFailed) {
			t.Fatalf("ComposePort(bad service) = %+v, want ComposePlanFailed", r)
		}
	})

	t.Run("bind, volume device, existing device, and volume config constructors", func(t *testing.T) {
		if r := ComposeBindInRoot("binder"); r.Code() != ComposeBindRoot || r.Text() != "service binder binds a path inside the server's Compose directory; use a named volume or a path outside it" {
			t.Fatalf("ComposeBindInRoot = %+v", r)
		}
		if r := ComposeBindInRoot("bad\nname"); r != Fixed(ComposePlanFailed) {
			t.Fatalf("ComposeBindInRoot(control) = %+v", r)
		}

		// Compose YAML volume keys allow leading _, . or - up to 128 bytes.
		for _, key := range []string{"data", "_data", ".data", "-data", strings.Repeat("v", 128)} {
			if r := ComposeVolumeBindInRoot(key); r.Code() != ComposeVolumeBindRoot || r.Text() != "volume "+key+" binds a path inside the server's Compose directory; use a named volume or a path outside it" {
				t.Fatalf("ComposeVolumeBindInRoot(%q) = %+v", key, r)
			}
			if r := ComposeVolumeConfigChanged(key); r.Code() != ComposeVolumeConfig || r.Text() != "volume "+key+" keeps its existing configuration: Compose does not change an existing volume, and recreating it would lose its data; restore its driver, options and labels in the file, or give the volume a new name" {
				t.Fatalf("ComposeVolumeConfigChanged(%q) = %+v", key, r)
			}
		}
		for _, badKey := range []string{"", "bad key", "bad\x00key", "a/b", strings.Repeat("v", 129)} {
			if r := ComposeVolumeBindInRoot(badKey); r != Fixed(ComposePlanFailed) {
				t.Fatalf("ComposeVolumeBindInRoot(%q) = %+v", badKey, r)
			}
			if r := ComposeVolumeConfigChanged(badKey); r != Fixed(ComposePlanFailed) {
				t.Fatalf("ComposeVolumeConfigChanged(%q) = %+v", badKey, r)
			}
		}

		// Existing Docker volumes follow dockername.Valid (cannot start with - or contain spaces).
		if r := ComposeExistingVolumeBindInRoot("shop-test-db_data"); r.Code() != ComposeExistingVolumeBindRoot || r.Text() != "volume shop-test-db_data binds a path inside the server's Compose directory, which the next deploy replaces; move its data out of that directory and remove the volume first" {
			t.Fatalf("ComposeExistingVolumeBindInRoot = %+v", r)
		}
		for _, badVol := range []string{"", "-bad", ".bad", "bad name", strings.Repeat("v", 129)} {
			if r := ComposeExistingVolumeBindInRoot(badVol); r != Fixed(ComposePlanFailed) {
				t.Fatalf("ComposeExistingVolumeBindInRoot(%q) = %+v", badVol, r)
			}
		}
	})

	t.Run("host-access constructors and safePath control-character fallback", func(t *testing.T) {
		const suffix = "; deploy it with an admin token"
		simple := []struct {
			name string
			fn   func(string) Reason
			code Code
			body string
		}{
			{"privileged", ComposePrivileged, ComposeHostPrivileged, "runs privileged"},
			{"network", ComposeHostNetwork, ComposeHostNet, "uses the host network namespace"},
			{"pid", ComposeHostPID, ComposeHostPid, "uses the host pid namespace"},
			{"ipc", ComposeHostIPC, ComposeHostIpc, "uses the host ipc namespace"},
			{"uts", ComposeHostUTS, ComposeHostUts, "uses the host uts namespace"},
			{"user", ComposeHostUser, ComposeHostUserNS, "uses the host user namespace"},
			{"cgroup", ComposeHostCgroup, ComposeHostCgroupNS, "uses the host cgroup namespace"},
			{"cap_add", ComposeCapAdd, ComposeHostCapabilities, "adds capabilities"},
			{"devices", ComposeHostDevices, ComposeHostDeviceMap, "maps host devices"},
			{"security_opt", ComposeRelaxedSecurity, ComposeHostSecurityOpt, "relaxes security options"},
			{"env_file", ComposeEnvFile, ComposeHostEnvFile, "reads an env_file from the host"},
		}
		for _, tc := range simple {
			r := tc.fn("web")
			want := "service web " + tc.body + suffix
			if r.Code() != tc.code || r.Text() != want || r.Advice() != "deploy it with an admin token" {
				t.Fatalf("%s(web) = %+v, want code=%q text=%q", tc.name, r, tc.code, want)
			}
			if bad := tc.fn("bad service"); bad != Fixed(ComposePlanFailed) {
				t.Fatalf("%s(bad service) = %+v, want ComposePlanFailed", tc.name, bad)
			}
		}

		if r := ComposeHostAccessVolume("nfs_data"); r.Code() != ComposeHostVolume || r.Text() != "volume nfs_data uses a host-access driver"+suffix {
			t.Fatalf("ComposeHostAccessVolume = %+v", r)
		}
		if bad := ComposeHostAccessVolume("-bad"); bad != Fixed(ComposePlanFailed) {
			t.Fatalf("ComposeHostAccessVolume(-bad) = %+v", bad)
		}

		if r := ComposeHostPath("web", "/var/run/docker.sock"); r.Code() != ComposeHostBindPath || r.Text() != "service web mounts host path /var/run/docker.sock"+suffix {
			t.Fatalf("ComposeHostPath = %+v", r)
		}
		for _, unsafePath := range []string{"", "/etc/\x1b[31msecret", "/etc/\nsecret", "/etc/\tsecret", "/" + strings.Repeat("a", 200)} {
			r := ComposeHostPath("web", unsafePath)
			want := "service web mounts host path (path not shown)" + suffix
			if r.Code() != ComposeHostBindPath || r.Text() != want {
				t.Fatalf("ComposeHostPath(web, %q) = %+v, want %q", unsafePath, r, want)
			}
		}
		if bad := ComposeHostPath("bad service", "/tmp"); bad != Fixed(ComposePlanFailed) {
			t.Fatalf("ComposeHostPath(bad service) = %+v", bad)
		}

		if r := ComposeSharesContainer("web", "data-store"); r.Code() != ComposeHostSharedContainer || r.Text() != "service web shares container data-store"+suffix {
			t.Fatalf("ComposeSharesContainer = %+v", r)
		}
		if r := ComposeSharesContainer("web", "bad\x07ctr"); r.Code() != ComposeHostSharedContainer || r.Text() != "service web shares container (path not shown)"+suffix {
			t.Fatalf("ComposeSharesContainer(control) = %+v", r)
		}
		if bad := ComposeSharesContainer("bad service", "data-store"); bad != Fixed(ComposePlanFailed) {
			t.Fatalf("ComposeSharesContainer(bad service) = %+v", bad)
		}

		if r := ComposeHostSecretFile("web", "tok"); r.Code() != ComposeHostSecret || r.Text() != "service web reads a host file through secret tok"+suffix {
			t.Fatalf("ComposeHostSecretFile = %+v", r)
		}
		if bad := ComposeHostSecretFile("web", "bad secret"); bad != Fixed(ComposePlanFailed) {
			t.Fatalf("ComposeHostSecretFile(bad) = %+v", bad)
		}
		if r := ComposeHostConfigFile("web", "cfg"); r.Code() != ComposeHostConfig || r.Text() != "service web reads a host file through config cfg"+suffix {
			t.Fatalf("ComposeHostConfigFile = %+v", r)
		}
		if bad := ComposeHostConfigFile("web", "bad\ncfg"); bad != Fixed(ComposePlanFailed) {
			t.Fatalf("ComposeHostConfigFile(bad) = %+v", bad)
		}
	})

	t.Run("stateful constructors and boundaries", func(t *testing.T) {
		if r := StatefulRecreate("db", "database"); r.Code() != ComposeStatefulRecreate || r.Text() != "stateful app db would recreate database; deploy with --allow-recreate and an admin token" {
			t.Fatalf("StatefulRecreate = %+v", r)
		}
		if r := StatefulRemove("db", "retired"); r.Code() != ComposeStatefulRemove || r.Text() != "stateful app db would remove retired; deploy with --allow-recreate and an admin token" {
			t.Fatalf("StatefulRemove = %+v", r)
		}
		if bad := StatefulRecreate("BAD", "database"); bad != Fixed(ComposePlanFailed) {
			t.Fatalf("StatefulRecreate(BAD) = %+v", bad)
		}
		if bad := StatefulRemove("db", "bad service"); bad != Fixed(ComposePlanFailed) {
			t.Fatalf("StatefulRemove(bad service) = %+v", bad)
		}

		if r := StatefulScaleDown("db", "sidecar", 2, 1); r.Code() != ComposeStatefulScaleDown || r.Text() != "stateful app db would scale sidecar down from 2 to 1 containers; deploy with --allow-recreate and an admin token" {
			t.Fatalf("StatefulScaleDown = %+v", r)
		}
		for _, tc := range []struct{ from, to int }{{1, 1}, {1, 2}, {2, -1}, {1000000, 1}} {
			if bad := StatefulScaleDown("db", "sidecar", tc.from, tc.to); bad != Fixed(ComposePlanFailed) {
				t.Fatalf("StatefulScaleDown(%d,%d) = %+v, want ComposePlanFailed", tc.from, tc.to, bad)
			}
		}

		if r := StatefulRemovalNeedsFlag("db"); r.Code() != ComposeStatefulRemoveFlag || r.Text() != "removing stateful app db needs --allow-recreate" {
			t.Fatalf("StatefulRemovalNeedsFlag = %+v", r)
		}
		if bad := StatefulRemovalNeedsFlag("BAD APP"); bad != Fixed(OperationFailed) {
			t.Fatalf("StatefulRemovalNeedsFlag(BAD APP) = %+v", bad)
		}

		if r := StatefulStayCompose("db"); r.Code() != DeployStatefulStayCompose || !strings.Contains(r.Text(), "must stay a stateful Compose app") {
			t.Fatalf("StatefulStayCompose = %+v", r)
		}
		if r := StatefulKeepProject("db"); r.Code() != DeployStatefulKeepProject || !strings.Contains(r.Text(), "must keep its Compose project") {
			t.Fatalf("StatefulKeepProject = %+v", r)
		}
	})
}
