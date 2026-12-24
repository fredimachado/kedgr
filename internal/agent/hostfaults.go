package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"kedgr/internal/monitor"
)

const (
	// hostFaultInterval is how often the monitor runs the checks of hostFaults.
	hostFaultInterval = time.Minute
	// hostFaultQuiet is how long a check warns after its last fault.
	hostFaultQuiet = time.Hour
	// voltagePoll is shorter than the 2 seconds for which the kernel driver shows an under-voltage, so no reading is missed.
	voltagePoll = time.Second
)

// hostFaults remembers the host faults that a single read can miss or that a quiet read would clear. The monitor and the
// doctor share it, so both show the same faults. A nil value has no checks.
type hostFaults struct {
	// alarm is the path of the under-voltage alarm, empty on a host without the sensor. It never changes.
	alarm string

	mu       sync.Mutex
	oomRead  bool      // oomCount holds a reading
	oomCount uint64    // the kernel's counter at the last reading
	kills    uint64    // kills since the current or latest warning began
	lastKill time.Time // when a reading showed the latest kills

	alarmRead      bool // the last reading of the alarm succeeded
	lastLowVoltage time.Time
}

// newHostFaults looks for the voltage sensor in fsys and takes the first reading of its alarm and of the kernel's counter of
// kills. Kills are counted from that reading, so one that comes before the first run of the check still warns.
func newHostFaults(fsys fs.FS) *hostFaults {
	f := &hostFaults{alarm: voltageAlarm(fsys)}
	f.oomKills(fsys, time.Now())
	if f.alarm != "" {
		f.readVoltage(fsys, f.alarm)
	}
	return f
}

// checks returns the check of each fault that the host can report.
func (f *hostFaults) checks(fsys fs.FS) []monitor.Check {
	if f == nil {
		return nil
	}
	var out []monitor.Check
	if _, err := readOOMKills(fsys); !errors.Is(err, fs.ErrNotExist) {
		out = append(out, monitor.NewFunc("oom_kills", hostFaultInterval, 1, func(context.Context) monitor.Result {
			return f.oomKills(fsys, time.Now())
		}))
	}
	if f.alarm != "" {
		out = append(out, monitor.NewFunc("undervoltage", hostFaultInterval, 1, func(context.Context) monitor.Result {
			return f.undervoltage(time.Now())
		}))
	}
	return out
}

// oomKills reads the kernel's counter and reports the kills that it added since the agent's first reading. A counter below
// the last reading started again with the host, so it is the new baseline.
func (f *hostFaults) oomKills(fsys fs.FS, now time.Time) monitor.Result {
	f.mu.Lock()
	defer f.mu.Unlock()
	// Reading under the lock keeps the readings in order. An older one stored last would look like a reboot.
	count, err := readOOMKills(fsys)
	if err == nil {
		if f.oomRead && count > f.oomCount {
			if !recentFault(f.lastKill, now) {
				f.kills = 0
			}
			f.kills += count - f.oomCount
			f.lastKill = now
		}
		f.oomRead, f.oomCount = true, count
	}
	switch {
	case recentFault(f.lastKill, now):
		return monitor.Result{State: monitor.Warning, Detail: fmt.Sprintf("processes killed because the server or a container ran out of memory: %d, last seen at %s. Run journalctl -k on the server to see which.",
			f.kills, f.lastKill.UTC().Format(time.RFC3339))}
	case err != nil:
		return monitor.Result{State: monitor.Unknown, Detail: "unavailable"}
	}
	return monitor.Result{State: monitor.OK, Detail: "no new out-of-memory kill"}
}

// undervoltage reports what the readings of the alarm found.
func (f *hostFaults) undervoltage(now time.Time) monitor.Result {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case recentFault(f.lastLowVoltage, now):
		return monitor.Result{State: monitor.Warning, Detail: "the supply voltage dropped too low within the last hour. The usual cause is a weak power supply or a poor USB cable."}
	case !f.alarmRead:
		return monitor.Result{State: monitor.Unknown, Detail: "unavailable"}
	}
	return monitor.Result{State: monitor.OK, Detail: "no under-voltage seen"}
}

// watchVoltage reads the alarm at path at once and then every voltagePoll until ctx is done.
func (f *hostFaults) watchVoltage(ctx context.Context, fsys fs.FS, path string) {
	ticker := time.NewTicker(voltagePoll)
	defer ticker.Stop()
	for {
		f.readVoltage(fsys, path)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (f *hostFaults) readVoltage(fsys fs.FS, path string) {
	b, err := fs.ReadFile(fsys, path)
	alarm := string(bytes.TrimSpace(b))
	f.mu.Lock()
	defer f.mu.Unlock()
	f.alarmRead = err == nil && (alarm == "0" || alarm == "1")
	if f.alarmRead && alarm == "1" {
		f.lastLowVoltage = time.Now()
	}
}

// recentFault reports whether a fault last seen at still makes its check warn at now. A zero time is no fault.
func recentFault(at, now time.Time) bool {
	return !at.IsZero() && now.Sub(at) < hostFaultQuiet
}

// readOOMKills returns how many processes the kernel has killed for memory since boot, those over a container's own limit
// included. The error is fs.ErrNotExist on a host whose kernel does not count them.
func readOOMKills(fsys fs.FS) (uint64, error) {
	b, err := fs.ReadFile(fsys, "proc/vmstat")
	if err != nil {
		return 0, err
	}
	for line := range strings.Lines(string(b)) {
		if name, value, _ := strings.Cut(strings.TrimSpace(line), " "); name == "oom_kill" {
			return strconv.ParseUint(value, 10, 64)
		}
	}
	return 0, fs.ErrNotExist
}

// voltageAlarm returns the path of the under-voltage alarm of the Raspberry Pi firmware's sensor, or "" on a host without it.
func voltageAlarm(fsys fs.FS) string {
	// The entries of /sys/class/hwmon are symbolic links, which Glob follows.
	names, _ := fs.Glob(fsys, "sys/class/hwmon/hwmon*/name") //nolint:errcheck // Only a malformed pattern is an error.
	for _, name := range names {
		b, err := fs.ReadFile(fsys, name)
		if err != nil || string(bytes.TrimSpace(b)) != "rpi_volt" {
			continue
		}
		alarm := path.Join(path.Dir(name), "in0_lcrit_alarm")
		if _, err := fs.Stat(fsys, alarm); !errors.Is(err, fs.ErrNotExist) {
			return alarm
		}
	}
	return ""
}
