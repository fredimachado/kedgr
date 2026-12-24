package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/monitor"
)

const (
	vmstatFile = "proc/vmstat"
	alarmFile  = "sys/class/hwmon/hwmon1/in0_lcrit_alarm"
)

// vmstat is /proc/vmstat of a host whose kernel has killed kills processes for memory since boot.
func vmstat(kills int) string {
	return fmt.Sprintf("nr_free_pages 81423\noom_kill_disable 7\noom_kill %d\ndrop_pagecache 0\n", kills)
}

// liveFiles is a host file system whose files a test changes while the agent reads them. It counts what is opened.
type liveFiles struct {
	mu     sync.Mutex
	files  fstest.MapFS
	denied string
	opened int
}

// piFiles is a Raspberry Pi: the CPU sensor, the firmware's voltage sensor with a clear alarm, and no kill since boot.
func piFiles() *liveFiles {
	f := &liveFiles{files: fstest.MapFS{}}
	f.set("sys/class/hwmon/hwmon0/name", "cpu_thermal\n")
	f.set("sys/class/hwmon/hwmon1/name", "rpi_volt\n")
	f.set(alarmFile, "0\n")
	f.set(vmstatFile, vmstat(0))
	return f
}

func (f *liveFiles) Open(name string) (fs.File, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opened++
	if name == f.denied {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return f.files.Open(name)
}

func (f *liveFiles) set(name, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files[name] = &fstest.MapFile{Data: []byte(body)}
}

func (f *liveFiles) remove(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.files, name)
}

func (f *liveFiles) deny(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.denied = name
}

func (f *liveFiles) opens() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.opened
}

func faultNames(f *hostFaults, fsys fs.FS) string {
	var names []string
	for _, check := range f.checks(fsys) {
		names = append(names, check.Name())
	}
	return strings.Join(names, " ")
}

func TestOOMKillsWarnForAnHourAfterTheLastKill(t *testing.T) {
	start := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	const quiet = "ok: no new out-of-memory kill"
	warning := func(kills int, last string) string {
		return fmt.Sprintf("warning: processes killed because the server or a container ran out of memory: %d, last seen at 2026-12-25T%sZ. Run journalctl -k on the server to see which.", kills, last)
	}
	type step struct {
		minute int
		vmstat string
		want   string
	}
	for _, tc := range []struct {
		name  string
		steps []step
	}{
		{"kills before the first read are the baseline", []step{{0, vmstat(4), quiet}, {1, vmstat(4), quiet}}},
		{"one kill", []step{
			{0, vmstat(4), quiet},
			{1, vmstat(5), warning(1, "10:01:00")},
			{2, vmstat(5), warning(1, "10:01:00")},
			{60, vmstat(5), warning(1, "10:01:00")},
			{61, vmstat(5), quiet},
		}},
		{"a second kill extends the hour", []step{
			{0, vmstat(4), quiet},
			{1, vmstat(5), warning(1, "10:01:00")},
			{31, vmstat(7), warning(3, "10:31:00")},
			{61, vmstat(7), warning(3, "10:31:00")},
			{90, vmstat(7), warning(3, "10:31:00")},
			{91, vmstat(7), quiet},
		}},
		{"a later warning counts from its own start", []step{
			{0, vmstat(0), quiet},
			{1, vmstat(3), warning(3, "10:01:00")},
			{61, vmstat(3), quiet},
			{70, vmstat(4), warning(1, "11:10:00")},
		}},
		{"a reboot resets the counter", []step{
			{0, vmstat(9), quiet},
			{1, vmstat(2), quiet},
			{2, vmstat(3), warning(1, "10:02:00")},
		}},
		{"a counter that cannot be parsed", []step{
			{0, "oom_kill many\n", "unknown: unavailable"},
			{1, "oom_kill\n", "unknown: unavailable"},
			{2, vmstat(4), quiet},
			{3, "oom_kill -1\n", "unknown: unavailable"},
			{4, vmstat(5), warning(1, "10:04:00")},
			{5, "oom_kill many\n", warning(1, "10:04:00")},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			faults := &hostFaults{}
			for _, s := range tc.steps {
				fsys := fstest.MapFS{vmstatFile: {Data: []byte(s.vmstat)}}
				res := faults.oomKills(fsys, start.Add(time.Duration(s.minute)*time.Minute))
				if got := res.State + ": " + res.Detail; got != s.want {
					t.Errorf("minute %d: %q, want %q", s.minute, got, s.want)
				}
			}
		})
	}
}

func TestOOMKillBeforeTheFirstCheckRunWarns(t *testing.T) {
	files := piFiles()
	files.set(vmstatFile, vmstat(4))
	faults := newHostFaults(files)
	files.set(vmstatFile, vmstat(5))
	res := faults.checks(files)[0].Run(t.Context())
	if res.State != monitor.Warning || !strings.Contains(res.Detail, "ran out of memory: 1, ") {
		t.Errorf("first run after a kill: %+v, want a warning about 1 kill", res)
	}
}

func TestOOMKillsThatCannotBeReadAreUnknown(t *testing.T) {
	files := piFiles()
	files.deny(vmstatFile)
	faults := newHostFaults(files)
	if got := faultNames(faults, files); got != "oom_kills undervoltage" {
		t.Errorf("checks = %q, want oom_kills to stay", got)
	}
	if res := faults.oomKills(files, time.Now()); res.State != monitor.Unknown || res.Detail != "unavailable" {
		t.Errorf("unreadable counter: %+v", res)
	}
}

func TestHostFaultChecksNeedTheirSource(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"no source", nil, ""},
		{"a kernel without the counter", map[string]string{vmstatFile: "nr_free_pages 81423\noom_kill_disable 7\n"}, ""},
		{"a counter that is malformed", map[string]string{vmstatFile: "oom_kill many\n"}, "oom_kills"},
		{"a server without the voltage sensor", map[string]string{
			vmstatFile:                               vmstat(0),
			"sys/class/hwmon/hwmon0/name":            "coretemp\n",
			"sys/class/hwmon/hwmon0/in0_lcrit_alarm": "1\n",
		}, "oom_kills"},
		{"a voltage sensor without the alarm", map[string]string{"sys/class/hwmon/hwmon0/name": "rpi_volt\n"}, ""},
		{"a Raspberry Pi", map[string]string{vmstatFile: vmstat(0), "sys/class/hwmon/hwmon1/name": "rpi_volt\n", alarmFile: "0\n"}, "oom_kills undervoltage"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setHostFiles(t, tc.files)
			if got := faultNames(newHostFaults(hostFiles), hostFiles); got != tc.want {
				t.Errorf("checks = %q, want %q", got, tc.want)
			}
			if got := faultNames(nil, hostFiles); got != "" {
				t.Errorf("checks without the agent's faults = %q, want none", got)
			}
		})
	}
}

// The kernel links each entry of /sys/class/hwmon to its device's folder.
func TestUndervoltageFindsTheLinkedSensor(t *testing.T) {
	root := t.TempDir()
	class := filepath.Join(root, "sys", "class", "hwmon")
	if err := os.MkdirAll(class, 0o700); err != nil {
		t.Fatal(err)
	}
	for i, files := range []map[string]string{{"name": "cpu_thermal\n"}, {"name": "rpi_volt\n", "in0_lcrit_alarm": "1\n"}} {
		entry := fmt.Sprintf("hwmon%d", i)
		device := filepath.Join(root, "sys", "devices", "platform", "sensor"+entry, "hwmon", entry)
		if err := os.MkdirAll(device, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, body := range files {
			if err := os.WriteFile(filepath.Join(device, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		target := filepath.Join("..", "..", "devices", "platform", "sensor"+entry, "hwmon", entry)
		if err := os.Symlink(target, filepath.Join(class, entry)); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}
	faults := newHostFaults(os.DirFS(root))
	if faults.alarm != alarmFile {
		t.Errorf("alarm = %q, want %q", faults.alarm, alarmFile)
	}
	if res := faults.undervoltage(time.Now()); res.State != monitor.Warning {
		t.Errorf("a set alarm at the agent's start: %+v", res)
	}
}

func TestUndervoltageWarnsForAnHourAfterTheLastAlarm(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		files := piFiles()
		faults := newHostFaults(files)
		ctx, cancel := context.WithCancel(t.Context())
		ended := make(chan struct{})
		go func() { defer close(ended); faults.watchVoltage(ctx, files, faults.alarm) }()
		defer func() { cancel(); <-ended }()
		// The test reads half a second after each poll.
		<-time.After(500 * time.Millisecond)
		expect := func(when, state, detail string) {
			t.Helper()
			if res := faults.undervoltage(time.Now()); res.State != state || res.Detail != detail {
				t.Errorf("%s: %+v, want %s %q", when, res, state, detail)
			}
		}
		const low = "the supply voltage dropped too low within the last hour. The usual cause is a weak power supply or a poor USB cable."
		pulse := func() {
			files.set(alarmFile, "1\n")
			<-time.After(time.Second)
			files.set(alarmFile, "0\n")
		}
		expect("clear", monitor.OK, "no under-voltage seen")
		pulse()
		expect("alarm set", monitor.Warning, low)
		<-time.After(30 * time.Minute)
		expect("half an hour later", monitor.Warning, low)
		pulse()
		<-time.After(59 * time.Minute)
		expect("59 minutes after the second alarm", monitor.Warning, low)
		<-time.After(time.Minute)
		expect("an hour after the second alarm", monitor.OK, "no under-voltage seen")

		files.set(alarmFile, "low\n")
		<-time.After(time.Second)
		expect("malformed alarm", monitor.Unknown, "unavailable")
		files.set(alarmFile, "0\n")
		<-time.After(time.Second)
		expect("readable again", monitor.OK, "no under-voltage seen")
		files.remove(alarmFile)
		<-time.After(time.Second)
		expect("vanished alarm", monitor.Unknown, "unavailable")
	})
}

// Seconds can pass between opening the cluster and starting the watcher, so it must not wait for its first tick.
func TestVoltageWatcherReadsAtItsStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		files := piFiles()
		faults := newHostFaults(files)
		files.set(alarmFile, "1\n")
		ctx, cancel := context.WithCancel(t.Context())
		ended := make(chan struct{})
		go func() { defer close(ended); faults.watchVoltage(ctx, files, faults.alarm) }()
		defer func() { cancel(); <-ended }()
		<-time.After(500 * time.Millisecond)
		files.set(alarmFile, "0\n")
		<-time.After(time.Second)
		if res := faults.undervoltage(time.Now()); res.State != monitor.Warning {
			t.Errorf("an alarm that ended half a second after the start: %+v, want a warning", res)
		}
	})
}

func TestVoltageWatcherEndsWithItsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		files := piFiles()
		faults := newHostFaults(files)
		before := files.opens()
		ctx, cancel := context.WithCancel(t.Context())
		ended := make(chan struct{})
		go func() { defer close(ended); faults.watchVoltage(ctx, files, faults.alarm) }()
		<-time.After(10*time.Second + 500*time.Millisecond)
		if got := files.opens() - before; got != 11 {
			t.Errorf("read the alarm %d times, want once at the start and 10 times in 10 seconds", got)
		}
		cancel()
		synctest.Wait()
		select {
		case <-ended:
		default:
			t.Fatal("the watcher outlives its context")
		}
	})
}

func TestClusterMonitorKeepsHostFaults(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, f, _, _ := clusterRouteFile(t)
		files := piFiles()
		setHostFS(t, files)
		c := openCutoverCluster(t, Shared{}, f, nil)
		defer c.Close()
		c.Start(t.Context())
		expect := func(when, state string) {
			t.Helper()
			synctest.Wait()
			for _, name := range []string{"oom_kills", "undervoltage"} {
				if row := cutoverCheck(t, c, name); row.State != state {
					t.Errorf("%s: %+v, want %s", when, row, state)
				}
			}
		}
		expect("at the start", monitor.OK)
		<-time.After(10*time.Second + 500*time.Millisecond)
		files.set(vmstatFile, vmstat(1))
		files.set(alarmFile, "1\n")
		<-time.After(time.Second)
		files.set(alarmFile, "0\n")
		<-time.After(time.Minute)
		expect("a minute after the faults", monitor.Warning)
		<-time.After(50 * time.Minute)
		expect("50 minutes later", monitor.Warning)
		<-time.After(15 * time.Minute)
		expect("after a quiet hour", monitor.OK)
	})
}

func TestClusterReadsNoVoltageWithoutTheSensor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, f, _, _ := clusterRouteFile(t)
		files := piFiles()
		files.set("sys/class/hwmon/hwmon1/name", "nvme\n")
		setHostFS(t, files)
		c := openCutoverCluster(t, Shared{}, f, nil)
		defer c.Close()
		c.Start(t.Context())
		synctest.Wait()
		// The monitor reads nothing between its runs, which are a minute apart.
		before := files.opens()
		<-time.After(30 * time.Second)
		synctest.Wait()
		if got := files.opens() - before; got != 0 {
			t.Errorf("opened %d files in 30 seconds, want none", got)
		}
	})
}

func TestDoctorSharesHostFaultsWithTheMonitor(t *testing.T) {
	files := piFiles()
	setHostFS(t, files)
	sh, f, ids, readers := clusterRouteFile(t)
	h := openClusterRouteHost(t, sh, f)
	doctor := func(i int) (oom, voltage api.Check) {
		t.Helper()
		w := serve(h, "GET", ids[i].APIPath()+"doctor", readers[i], "")
		var body struct{ Checks []api.Check }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil {
			t.Fatalf("doctor for %s: %d %s", ids[i], w.Code, w.Body.String())
		}
		oom, found := findCheck(body.Checks, "oom_kills")
		voltage, foundVoltage := findCheck(body.Checks, "undervoltage")
		if !found || !foundVoltage || oom.Critical || voltage.Critical {
			t.Fatalf("doctor for %s: oom_kills %+v found %t, undervoltage %+v found %t", ids[i], oom, found, voltage, foundVoltage)
		}
		return oom, voltage
	}
	monitored := func() monitor.Result {
		t.Helper()
		for _, check := range h.cluster.faults.checks(files) {
			if check.Name() == "oom_kills" {
				return check.Run(t.Context())
			}
		}
		t.Fatal("the monitor has no oom_kills check")
		return monitor.Result{}
	}
	if res := monitored(); res.State != monitor.OK {
		t.Fatalf("baseline: %+v", res)
	}
	if oom, voltage := doctor(0); !oom.OK || !voltage.OK {
		t.Errorf("quiet doctor: %+v %+v", oom, voltage)
	}
	files.set(vmstatFile, vmstat(2))
	first, _ := doctor(0)
	second, _ := doctor(1)
	res := monitored()
	if first.OK || first != second || res.State != monitor.Warning || res.Detail != first.Detail || !strings.Contains(res.Detail, "ran out of memory: 2, ") {
		t.Errorf("after two kills: doctors %+v and %+v, monitor %+v", first, second, res)
	}
}
