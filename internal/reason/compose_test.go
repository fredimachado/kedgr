package reason

import (
	"strconv"
	"strings"
	"testing"
)

func TestComposeReasonOperands(t *testing.T) {
	leadingKeys := []string{"_x", "-x", ".x"}

	t.Run("port and build constructors", func(t *testing.T) {
		for _, svc := range []string{"worker-1", "a.b-c_1", strings.Repeat("s", 128)} {
			if r := ComposeBuild(svc); r.Code() != ComposeBuildRefused || r.Text() != "service "+svc+" builds an image; Compose apps deploy images only" || !r.Actionable() {
				t.Fatalf("ComposeBuild(%q) = %+v", svc, r)
			}
		}
		for _, bad := range append([]string{"", "bad name", "bad\x1b", "a/b", strings.Repeat("a", 129)}, leadingKeys...) {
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
		for _, badSvc := range append([]string{"bad service"}, leadingKeys...) {
			if r := ComposePort(badSvc, "8080"); r != Fixed(ComposePlanFailed) {
				t.Fatalf("ComposePort(%q, 8080) = %+v, want ComposePlanFailed", badSvc, r)
			}
		}
		if r := ComposePort("database", ""); r.Code() != ComposePublicPort || r.Text() != "service database publishes port (not shown) on all interfaces; bind it to a private address" {
			t.Fatalf("ComposePort of a hidden port = %+v", r)
		}
		for _, badPort := range []string{"http", "80:80", "123456", "8000-123456", "8000-", "-8000", "80\n", "8000-8001-8002"} {
			if r := ComposePort("database", badPort); r != Fixed(ComposePlanFailed) {
				t.Fatalf("ComposePort(database, %q) = %+v, want ComposePlanFailed", badPort, r)
			}
		}
	})

	t.Run("bind, volume device, existing device, and volume config constructors", func(t *testing.T) {
		if r := ComposeBindInRoot("binder"); r.Code() != ComposeBindRoot || r.Text() != "service binder binds a path inside the server's Compose directory; use a named volume or a path outside it" {
			t.Fatalf("ComposeBindInRoot(binder) = %+v", r)
		}
		for _, badSvc := range append([]string{"", "bad\nname"}, leadingKeys...) {
			if r := ComposeBindInRoot(badSvc); r != Fixed(ComposePlanFailed) {
				t.Fatalf("ComposeBindInRoot(%q) = %+v, want ComposePlanFailed", badSvc, r)
			}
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

		// Existing Docker volumes follow dockername.Valid (cannot start with -, ., or _).
		if r := ComposeExistingVolumeBindInRoot("shop-test-db_data", ""); r.Code() != ComposeExistingVolumeBindRoot || r.Text() != "volume shop-test-db_data binds a path inside the server's Compose directory, which the next deploy replaces; move its data out of that directory and remove the volume first" {
			t.Fatalf("ComposeExistingVolumeBindInRoot = %+v", r)
		}
		for key, shown := range map[string]string{"": "(name not shown)", "data": "data (name not shown)"} {
			if r := ComposeExistingVolumeBindInRoot("", key); r.Code() != ComposeExistingVolumeBindRoot || !strings.HasPrefix(r.Text(), "volume "+shown+" binds ") {
				t.Fatalf("ComposeExistingVolumeBindInRoot of a hidden name with key %q = %+v", key, r)
			}
		}
		for _, badVol := range []string{"-bad", ".bad", "_bad", "bad name", strings.Repeat("v", 129)} {
			if r := ComposeExistingVolumeBindInRoot(badVol, ""); r != Fixed(ComposePlanFailed) {
				t.Fatalf("ComposeExistingVolumeBindInRoot(%q) = %+v", badVol, r)
			}
		}
	})

	t.Run("foreign files name the project directory", func(t *testing.T) {
		for dir, shown := range map[string]string{"/srv/compose/shop-test-db": "/srv/compose/shop-test-db", "/srv/café": "(path not shown)", "/" + strings.Repeat("d", 200): "(path not shown)"} {
			r := ComposeForeignFiles(dir)
			if want := "project directory " + shown + " holds files Kedgr did not write; move them out, then deploy again"; r.Code() != ComposeForeignDir || r.Text() != want || r.Advice() != "move them out, then deploy again" {
				t.Fatalf("ComposeForeignFiles(%q) = %+v", dir, r)
			}
		}
		if r := ComposeForeignFiles("/" + strings.Repeat("d", 199)); RecordOf(r, r).IsZero() {
			t.Fatal("the longest shown path makes a reason that cannot be stored")
		}
	})

	t.Run("host-access constructors and safeHostDisplay boundaries", func(t *testing.T) {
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
			for _, badSvc := range append([]string{"bad service"}, leadingKeys...) {
				if bad := tc.fn(badSvc); bad != Fixed(ComposePlanFailed) {
					t.Fatalf("%s(%q) = %+v, want ComposePlanFailed", tc.name, badSvc, bad)
				}
			}
		}

		for _, key := range append([]string{"nfs_data"}, leadingKeys...) {
			if r := ComposeHostAccessVolume(key); r.Code() != ComposeHostVolume || r.Text() != "volume "+key+" uses a host-access driver"+suffix {
				t.Fatalf("ComposeHostAccessVolume(%q) = %+v", key, r)
			}
		}
		for _, badKey := range []string{"", "bad key", "a/b", "bad\nkey", strings.Repeat("v", 129)} {
			if bad := ComposeHostAccessVolume(badKey); bad != Fixed(ComposePlanFailed) {
				t.Fatalf("ComposeHostAccessVolume(%q) = %+v", badKey, bad)
			}
		}

		maxSafe := strings.Repeat("a", 200)
		if r := ComposeHostPath("web", "/var/run/docker.sock"); r.Code() != ComposeHostBindPath || r.Text() != "service web mounts host path /var/run/docker.sock"+suffix {
			t.Fatalf("ComposeHostPath(web) = %+v", r)
		}
		if r := ComposeHostPath("web", maxSafe); r.Code() != ComposeHostBindPath || r.Text() != "service web mounts host path "+maxSafe+suffix {
			t.Fatalf("ComposeHostPath(200) = %+v", r)
		}
		for _, unsafePath := range []string{"", "/x\ny", "/tab\there", "/é", "/etc/\x1b[31msecret", "/\x7f", strings.Repeat("a", 201)} {
			r := ComposeHostPath("web", unsafePath)
			want := "service web mounts host path (path not shown)" + suffix
			if r.Code() != ComposeHostBindPath || r.Text() != want {
				t.Fatalf("ComposeHostPath(web, %q) = %+v, want %q", unsafePath, r, want)
			}
		}
		for _, badSvc := range append([]string{"bad service"}, leadingKeys...) {
			if bad := ComposeHostPath(badSvc, "/tmp"); bad != Fixed(ComposePlanFailed) {
				t.Fatalf("ComposeHostPath(%q) = %+v, want ComposePlanFailed", badSvc, bad)
			}
		}

		if r := ComposeSharesContainer("web", "data-store"); r.Code() != ComposeHostSharedContainer || r.Text() != "service web shares container data-store"+suffix {
			t.Fatalf("ComposeSharesContainer(web) = %+v", r)
		}
		if r := ComposeSharesContainer("web", maxSafe); r.Code() != ComposeHostSharedContainer || r.Text() != "service web shares container "+maxSafe+suffix {
			t.Fatalf("ComposeSharesContainer(200) = %+v", r)
		}
		for _, unsafeCtr := range []string{"", "bad\x07ctr", "bad\nctr", "bad\tctr", "badé", strings.Repeat("c", 201)} {
			if r := ComposeSharesContainer("web", unsafeCtr); r.Code() != ComposeHostSharedContainer || r.Text() != "service web shares container (path not shown)"+suffix {
				t.Fatalf("ComposeSharesContainer(%q) = %+v", unsafeCtr, r)
			}
		}
		for _, badSvc := range append([]string{"bad service"}, leadingKeys...) {
			if bad := ComposeSharesContainer(badSvc, "data-store"); bad != Fixed(ComposePlanFailed) {
				t.Fatalf("ComposeSharesContainer(%q) = %+v, want ComposePlanFailed", badSvc, bad)
			}
		}

		for _, key := range append([]string{"tok"}, leadingKeys...) {
			if r := ComposeHostSecretFile("web", key); r.Code() != ComposeHostSecret || r.Text() != "service web reads a host file through secret "+key+suffix {
				t.Fatalf("ComposeHostSecretFile(web, %q) = %+v", key, r)
			}
		}
		for _, badSvc := range leadingKeys {
			if bad := ComposeHostSecretFile(badSvc, "tok"); bad != Fixed(ComposePlanFailed) {
				t.Fatalf("ComposeHostSecretFile(%q, tok) = %+v, want ComposePlanFailed", badSvc, bad)
			}
		}
		if bad := ComposeHostSecretFile("web", "bad secret"); bad != Fixed(ComposePlanFailed) {
			t.Fatalf("ComposeHostSecretFile(bad) = %+v", bad)
		}
		for _, key := range append([]string{"cfg"}, leadingKeys...) {
			if r := ComposeHostConfigFile("web", key); r.Code() != ComposeHostConfig || r.Text() != "service web reads a host file through config "+key+suffix {
				t.Fatalf("ComposeHostConfigFile(web, %q) = %+v", key, r)
			}
		}
		for _, badSvc := range leadingKeys {
			if bad := ComposeHostConfigFile(badSvc, "cfg"); bad != Fixed(ComposePlanFailed) {
				t.Fatalf("ComposeHostConfigFile(%q, cfg) = %+v, want ComposePlanFailed", badSvc, bad)
			}
		}
		if bad := ComposeHostConfigFile("web", "bad\ncfg"); bad != Fixed(ComposePlanFailed) {
			t.Fatalf("ComposeHostConfigFile(bad) = %+v", bad)
		}
	})

	t.Run("stateful constructors and boundaries", func(t *testing.T) {
		if r := StatefulRecreate("db", "database"); r.Code() != ComposeStatefulRecreate || r.Text() != "stateful app db would recreate database; deploy with --allow-recreate and an admin token" {
			t.Fatalf("StatefulRecreate = %+v", r)
		}
		if r := StatefulRemove("db", "database"); r.Code() != ComposeStatefulRemove || r.Text() != "stateful app db would remove database; deploy with --allow-recreate and an admin token" {
			t.Fatalf("StatefulRemove = %+v", r)
		}
		if r := StatefulScaleDown("db", "database", 2, 1); r.Code() != ComposeStatefulScaleDown || r.Text() != "stateful app db would scale database down from 2 to 1 containers; deploy with --allow-recreate and an admin token" {
			t.Fatalf("StatefulScaleDown = %+v", r)
		}
		for _, badSvc := range append([]string{"bad service"}, leadingKeys...) {
			if bad := StatefulRecreate("db", badSvc); bad != Fixed(ComposePlanFailed) {
				t.Fatalf("StatefulRecreate(db, %q) = %+v, want ComposePlanFailed", badSvc, bad)
			}
			if bad := StatefulRemove("db", badSvc); bad != Fixed(ComposePlanFailed) {
				t.Fatalf("StatefulRemove(db, %q) = %+v, want ComposePlanFailed", badSvc, bad)
			}
			if bad := StatefulScaleDown("db", badSvc, 2, 1); bad != Fixed(ComposePlanFailed) {
				t.Fatalf("StatefulScaleDown(db, %q) = %+v, want ComposePlanFailed", badSvc, bad)
			}
		}
		if bad := StatefulRecreate("BAD", "database"); bad != Fixed(ComposePlanFailed) {
			t.Fatalf("StatefulRecreate(BAD) = %+v", bad)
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

	t.Run("runtime and readiness constructors", func(t *testing.T) {
		for _, svc := range []string{"worker", "a.b-c_1", strings.Repeat("s", 128)} {
			for _, code := range []int{-1, 0, 1, 137, 255} {
				r := ComposeServiceExited(svc, code)
				want := "service " + svc + " exited with code " + strconv.Itoa(code)
				if r.Code() != ComposeServiceExit || r.Text() != want || !r.Actionable() {
					t.Fatalf("ComposeServiceExited(%q, %d) = %+v, want %q", svc, code, r, want)
				}
			}
			if r := ComposeServiceRestarted(svc); r.Code() != ComposeServiceRestart || r.Text() != "service "+svc+" restarted (last exit code unavailable)" || !r.Actionable() {
				t.Fatalf("ComposeServiceRestarted(%q) = %+v", svc, r)
			}
			if r := ComposeServiceUnhealthy(svc); r.Code() != ComposeServiceUnhealthyCode || r.Text() != "service "+svc+" is unhealthy" || !r.Actionable() {
				t.Fatalf("ComposeServiceUnhealthy(%q) = %+v", svc, r)
			}
			for _, sec := range []int64{0, 1, 120, 999999} {
				r := ComposeServiceNotReady(svc, sec)
				want := "service " + svc + " not ready after " + strconv.FormatInt(sec, 10) + "s"
				if r.Code() != ComposeServiceTimeout || r.Text() != want || !r.Actionable() {
					t.Fatalf("ComposeServiceNotReady(%q, %d) = %+v, want %q", svc, sec, r, want)
				}
			}
		}
		for _, badCode := range []int{-2, -100, 256, 1000} {
			if r := ComposeServiceExited("worker", badCode); r != Fixed(ComposeUpFailed) {
				t.Fatalf("ComposeServiceExited(worker, %d) = %+v, want ComposeUpFailed", badCode, r)
			}
		}
		for _, badSec := range []int64{-1, 1000000} {
			if r := ComposeServiceNotReady("worker", badSec); r != Fixed(ComposeUpFailed) {
				t.Fatalf("ComposeServiceNotReady(worker, %d) = %+v, want ComposeUpFailed", badSec, r)
			}
		}
		for _, badSvc := range append([]string{"", "bad service", "bad\nname", "bad\x1bname", strings.Repeat("s", 129)}, leadingKeys...) {
			if r := ComposeServiceExited(badSvc, 1); r != Fixed(ComposeUpFailed) {
				t.Fatalf("ComposeServiceExited(%q, 1) = %+v, want ComposeUpFailed", badSvc, r)
			}
			if r := ComposeServiceRestarted(badSvc); r != Fixed(ComposeUpFailed) {
				t.Fatalf("ComposeServiceRestarted(%q) = %+v, want ComposeUpFailed", badSvc, r)
			}
			if r := ComposeServiceUnhealthy(badSvc); r != Fixed(ComposeUpFailed) {
				t.Fatalf("ComposeServiceUnhealthy(%q) = %+v, want ComposeUpFailed", badSvc, r)
			}
			if r := ComposeServiceNotReady(badSvc, 10); r != Fixed(ComposeUpFailed) {
				t.Fatalf("ComposeServiceNotReady(%q, 10) = %+v, want ComposeUpFailed", badSvc, r)
			}
		}
	})

	t.Run("adoption difference, claims, invalid names, shared project, and no-running-container", func(t *testing.T) {
		if r := ComposeAdoptionServiceChange("database"); r.Code() != ComposeAdoptServiceChange || r.Text() != "adoption would change service database; align the manifest first" || r.Advice() != "align the manifest first" {
			t.Fatalf("ComposeAdoptionServiceChange(database) = %+v", r)
		}
		for _, badSvc := range append([]string{"", "bad service"}, leadingKeys...) {
			if bad := ComposeAdoptionServiceChange(badSvc); bad != Fixed(ComposePlanFailed) {
				t.Fatalf("ComposeAdoptionServiceChange(%q) = %+v, want ComposePlanFailed", badSvc, bad)
			}
		}

		if r := ComposeAdoptionVolumeChange("shop-test-db_data", "data"); r.Code() != ComposeAdoptVolumeChange || r.Text() != "adoption would change volume shop-test-db_data; align the manifest first" || r.Advice() != "align the manifest first" {
			t.Fatalf("ComposeAdoptionVolumeChange = %+v", r)
		}
		if r := ComposeAdoptionVolumeChange("", "data"); r.Code() != ComposeAdoptVolumeChange || r.Text() != "adoption would change volume data (name not shown); align the manifest first" {
			t.Fatalf("ComposeAdoptionVolumeChange of a hidden name = %+v", r)
		}
		if r := ComposeAdoptionVolumeChange("", ""); r != Fixed(ComposePlanFailed) {
			t.Fatalf("ComposeAdoptionVolumeChange without a name or a key = %+v", r)
		}
		for _, badVol := range []string{"-bad", "bad name", strings.Repeat("v", 129)} {
			if bad := ComposeAdoptionVolumeChange(badVol, "data"); bad != Fixed(ComposePlanFailed) {
				t.Fatalf("ComposeAdoptionVolumeChange(%q) = %+v", badVol, bad)
			}
		}

		for _, label := range []string{"project", "volumes.data", "volumes._data", "networks.env", "networks.-net", "services.web.network_mode", "services._worker.network_mode"} {
			r := ComposeClaimConflict(label)
			want := "Compose " + label + " name is taken by another project or environment on this server"
			if r.Code() != ComposeClaimTaken || r.Text() != want || !r.Actionable() {
				t.Fatalf("ComposeClaimConflict(%q) = %+v, want %q", label, r, want)
			}
		}
		// A resolved Docker name must never be accepted where a sanitized label belongs.
		for _, badLabel := range []string{"", "shop-test-db_data", "my_network", "volumes.", "volumes.bad key", "services.web", "services.web.other", "containers.web"} {
			if bad := ComposeClaimConflict(badLabel); bad != Fixed(ComposePlanFailed) {
				t.Fatalf("ComposeClaimConflict(%q) = %+v, want ComposePlanFailed", badLabel, bad)
			}
		}

		if r := ComposeInvalidProjectName(); r.Code() != ComposeInvalidName || r.Text() != "Compose project name is not a valid Docker name of at most 128 characters" {
			t.Fatalf("ComposeInvalidProjectName = %+v", r)
		}
		for _, key := range append([]string{"backend"}, leadingKeys...) {
			if r := ComposeInvalidVolumeName(key); r.Code() != ComposeInvalidName || r.Text() != "Compose volumes."+key+" name is not a valid Docker name of at most 128 characters" {
				t.Fatalf("ComposeInvalidVolumeName(%q) = %+v", key, r)
			}
			if r := ComposeInvalidNetworkName(key); r.Code() != ComposeInvalidName || r.Text() != "Compose networks."+key+" name is not a valid Docker name of at most 128 characters" {
				t.Fatalf("ComposeInvalidNetworkName(%q) = %+v", key, r)
			}
		}
		if bad := ComposeInvalidVolumeName("bad/key"); bad != Fixed(ComposeConfigInvalid) {
			t.Fatalf("ComposeInvalidVolumeName(bad) = %+v", bad)
		}
		if bad := ComposeInvalidNetworkName("bad key"); bad != Fixed(ComposeConfigInvalid) {
			t.Fatalf("ComposeInvalidNetworkName(bad) = %+v", bad)
		}

		if r := ComposeProjectShared("demo-prod-alpha", "alpha", "beta"); r.Code() != ComposeSharedProject || r.Text() != "Compose project demo-prod-alpha is shared by apps alpha and beta" {
			t.Fatalf("ComposeProjectShared = %+v", r)
		}
		if bad := ComposeProjectShared("BAD", "alpha", "beta"); bad != Fixed(ComposePlanFailed) {
			t.Fatalf("ComposeProjectShared(BAD) = %+v", bad)
		}
		if bad := ComposeProjectShared("shared", "BAD", "beta"); bad != Fixed(ComposePlanFailed) {
			t.Fatalf("ComposeProjectShared(BAD app) = %+v", bad)
		}

		if r := ComposeNoRunningContainer("db", ""); r.Code() != ComposeNoContainer || r.Text() != "no running container for db" {
			t.Fatalf("ComposeNoRunningContainer(db) = %+v", r)
		}
		if r := ComposeNoRunningContainer("db", "postgres"); r.Code() != ComposeNoContainer || r.Text() != "no running container for db/postgres" {
			t.Fatalf("ComposeNoRunningContainer(db, postgres) = %+v", r)
		}
		if bad := ComposeNoRunningContainer("BAD", "web"); bad != Fixed(OperationFailed) {
			t.Fatalf("ComposeNoRunningContainer(BAD) = %+v", bad)
		}
		for _, badSvc := range append([]string{"bad service"}, leadingKeys...) {
			if bad := ComposeNoRunningContainer("db", badSvc); bad != Fixed(OperationFailed) {
				t.Fatalf("ComposeNoRunningContainer(db, %q) = %+v, want OperationFailed", badSvc, bad)
			}
		}
	})
}
