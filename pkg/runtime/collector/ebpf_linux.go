//go:build linux

package collector

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/warm3snow/praesul/pkg/model"
)

//go:embed ebpf/praesul.bpf.o
var bpfObject []byte

const bpfEventSize = 296

// EBPFCollector observes exec, file open/write, connect and process exit
// events via Linux tracepoints and a BPF ring buffer. It requires root or
// CAP_BPF/CAP_PERFMON; on macOS use the process collector instead.
type EBPFCollector struct {
	Host string
}

// NewEBPFCollector checks that the embedded BPF object is available.
func NewEBPFCollector() (*EBPFCollector, error) {
	if len(bpfObject) == 0 {
		return nil, errors.New("embedded eBPF object is empty; build pkg/runtime/collector/ebpf/praesul.bpf.o")
	}
	return &EBPFCollector{}, nil
}

func (c *EBPFCollector) Name() string { return "ebpf" }

// Start loads the BPF object, attaches tracepoints and reads the ring buffer
// until the context is canceled.
func (c *EBPFCollector) Start(ctx context.Context, emit EventFunc) error {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfObject))
	if err != nil {
		return fmt.Errorf("load eBPF spec: %w", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("load eBPF collection: %w", err)
	}
	defer coll.Close()

	attachments := []struct{ category, name, prog string }{
		{"syscalls", "sys_enter_execve", "trace_execve"},
		{"syscalls", "sys_enter_openat", "trace_openat"},
		{"syscalls", "sys_enter_connect", "trace_connect"},
		{"sched", "sched_process_exit", "trace_exit"},
	}
	var links []link.Link
	defer func() {
		for _, l := range links {
			_ = l.Close()
		}
	}()
	for _, a := range attachments {
		prog, ok := coll.Programs[a.prog]
		if !ok {
			return fmt.Errorf("eBPF program %q not found", a.prog)
		}
		l, err := link.Tracepoint(a.category, a.name, prog, nil)
		if err != nil {
			return fmt.Errorf("attach %s/%s: %w", a.category, a.name, err)
		}
		links = append(links, l)
	}

	rd, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		return fmt.Errorf("open ringbuf: %w", err)
	}
	defer rd.Close()
	go func() {
		<-ctx.Done()
		_ = rd.Close()
	}()

	// bpf_ktime_get_ns() uses CLOCK_MONOTONIC; convert to wall-clock time.
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return fmt.Errorf("clock_gettime: %w", err)
	}
	mono := time.Duration(ts.Sec)*time.Second + time.Duration(ts.Nsec)
	wallBase := time.Now().UTC().Add(-mono)

	host := c.Host
	if host == "" {
		host, _ = os.Hostname()
	}
	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		if ev, ok := decodeBPFEvent(rec.RawSample, wallBase, host); ok && emit != nil {
			emit(ev)
		}
	}
}

func decodeBPFEvent(raw []byte, wallBase time.Time, host string) (model.Event, bool) {
	if len(raw) < bpfEventSize {
		return model.Event{}, false
	}
	tsNs := binary.LittleEndian.Uint64(raw[0:8])
	pid := int(binary.LittleEndian.Uint32(raw[8:12]))
	uid := int(binary.LittleEndian.Uint32(raw[12:16]))
	kind := binary.LittleEndian.Uint16(raw[16:18])
	op := binary.LittleEndian.Uint16(raw[18:20])
	family := raw[20]
	port := binary.BigEndian.Uint16(raw[22:24])
	addr := raw[24:40]
	target := cString(raw[40:bpfEventSize])

	ev := model.Event{
		ID:        model.NewID("evt"),
		Host:      host,
		Timestamp: wallBase.Add(time.Duration(tsNs)),
		PID:       pid,
		Data:      map[string]any{"uid": uid},
	}

	switch kind {
	case 1: // EV_EXEC
		ev.Kind = "proc.exec"
		if info, ok := readProc(pid); ok {
			ev.PPID = info.PPID
			if info.Cmdline != "" {
				ev.Data["cmdline"] = info.Cmdline
			}
			if info.Exe != "" {
				ev.Data["exe"] = info.Exe
			}
		}
		if _, ok := ev.Data["cmdline"]; !ok {
			ev.Data["cmdline"] = target
		}
		if _, ok := ev.Data["exe"]; !ok {
			ev.Data["exe"] = target
		}
	case 2: // EV_FILE
		if target == "" || isNoisePath(target, op == 1) {
			return ev, false
		}
		if op == 1 {
			ev.Kind = "file.write"
			ev.Data["op"] = "write"
		} else {
			ev.Kind = "file.open"
			ev.Data["op"] = "read"
		}
		ev.Data["path"] = target
		if info, ok := readProc(pid); ok {
			ev.PPID = info.PPID
		}
	case 3: // EV_NET
		ip := formatAddr(family, addr)
		if ip == "" {
			return ev, false
		}
		ev.Kind = "net.connect"
		ev.Data["remote"] = net.JoinHostPort(ip, strconv.Itoa(int(port)))
		ev.Data["ip"] = ip
		ev.Data["port"] = int(port)
	case 4: // EV_EXIT
		ev.Kind = "proc.exit"
		ev.Data["comm"] = target
		if info, ok := readProc(pid); ok {
			ev.PPID = info.PPID
		}
	default:
		return ev, false
	}
	return ev, true
}

func formatAddr(family uint8, addr []byte) string {
	switch family {
	case 2: // AF_INET
		if len(addr) < 4 {
			return ""
		}
		return net.IPv4(addr[0], addr[1], addr[2], addr[3]).String()
	case 10: // AF_INET6
		if len(addr) < 16 {
			return ""
		}
		return net.IP(addr[:16]).String()
	}
	return ""
}

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return strings.TrimSpace(string(b))
}

func isNoisePath(p string, write bool) bool {
	if write {
		return false
	}
	for _, prefix := range []string{
		"/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/", "/usr/share/locale/",
		"/usr/share/zoneinfo/", "/sys/", "/dev/", "/proc/self/",
	} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	switch p {
	case "/etc/ld.so.cache", "/etc/hosts", "/etc/resolv.conf", "/etc/localtime":
		return true
	}
	return false
}
