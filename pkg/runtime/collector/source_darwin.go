//go:build darwin

package collector

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// DefaultSource returns the macOS ps-backed process source.
func DefaultSource() ProcessSource { return psSource{} }

type psSource struct{}

func (psSource) Snapshot() ([]ProcessInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ps", "-axo", "pid=,ppid=,uid=,command=").Output()
	if err != nil {
		return nil, err
	}
	var procs []ProcessInfo
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		pid, err1 := strconv.Atoi(fields[0])
		ppid, err2 := strconv.Atoi(fields[1])
		uid, err3 := strconv.Atoi(fields[2])
		if err1 != nil || err2 != nil || err3 != nil || pid <= 0 {
			continue
		}
		cmdline := strings.Join(fields[3:], " ")
		procs = append(procs, ProcessInfo{
			PID:     pid,
			PPID:    ppid,
			UID:     uid,
			Cmdline: cmdline,
			Exe:     fields[3],
		})
	}
	return procs, nil
}
