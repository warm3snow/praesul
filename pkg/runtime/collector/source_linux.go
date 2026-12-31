//go:build linux

package collector

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// DefaultSource returns the Linux procfs-backed process source.
func DefaultSource() ProcessSource { return procfsSource{} }

type procfsSource struct{}

func (procfsSource) Snapshot() ([]ProcessInfo, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("read /proc: %w", err)
	}
	out := make([]ProcessInfo, 0, 256)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		info, ok := readProc(pid)
		if ok {
			out = append(out, info)
		}
	}
	return out, nil
}

func readProc(pid int) (ProcessInfo, bool) {
	base := filepath.Join("/proc", strconv.Itoa(pid))
	info := ProcessInfo{PID: pid}

	stat, err := os.ReadFile(filepath.Join(base, "stat"))
	if err != nil {
		return info, false
	}
	s := string(stat)
	closeIdx := strings.LastIndexByte(s, ')')
	if closeIdx < 0 || closeIdx+2 >= len(s) {
		return info, false
	}
	fields := strings.Fields(s[closeIdx+2:])
	if len(fields) < 2 {
		return info, false
	}
	info.PPID, _ = strconv.Atoi(fields[1])

	if b, err := os.ReadFile(filepath.Join(base, "cmdline")); err == nil {
		info.Cmdline = strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " "))
	}
	if exe, err := os.Readlink(filepath.Join(base, "exe")); err == nil {
		info.Exe = exe
	}
	if b, err := os.ReadFile(filepath.Join(base, "status")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "Uid:") {
				if fs := strings.Fields(line); len(fs) >= 2 {
					info.UID, _ = strconv.Atoi(fs[1])
				}
				break
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(base, "cgroup")); err == nil {
		if line, _, ok := strings.Cut(string(b), "\n"); ok {
			info.Cgroup = strings.TrimSpace(line)
		} else {
			info.Cgroup = strings.TrimSpace(string(b))
		}
	}
	if info.Cmdline == "" {
		info.Cmdline = info.Exe
	}
	return info, info.Cmdline != ""
}
