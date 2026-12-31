package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/warm3snow/praesul/pkg/model"
)

// Spool is a bounded, disk-backed FIFO queue of event batches used when the
// core ingest endpoint is unreachable.
type Spool struct {
	mu       sync.Mutex
	dir      string
	maxFiles int
	seq      uint64
}

type spoolBatch struct {
	ID        string        `json:"id"`
	CreatedAt time.Time     `json:"created_at"`
	Events    []model.Event `json:"events"`
}

// NewSpool creates a spool directory and returns a bounded FIFO spool.
func NewSpool(dir string, maxFiles int) (*Spool, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("spool directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create spool dir: %w", err)
	}
	if maxFiles <= 0 {
		maxFiles = 1000
	}
	return &Spool{dir: dir, maxFiles: maxFiles}, nil
}

// Dir returns the spool directory.
func (s *Spool) Dir() string { return s.dir }

// Enqueue atomically appends a batch and trims the oldest files if the spool
// exceeds its configured capacity.
func (s *Spool) Enqueue(events []model.Event) error {
	if len(events) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b := spoolBatch{ID: model.NewID("batch"), CreatedAt: time.Now().UTC(), Events: events}
	data, err := json.Marshal(b)
	if err != nil {
		return fmt.Errorf("encode spool batch: %w", err)
	}
	s.seq++
	name := fmt.Sprintf("%020d-%08d-%s.json", time.Now().UnixNano(), s.seq, b.ID)
	tmp := filepath.Join(s.dir, "."+name+".tmp")
	final := filepath.Join(s.dir, name)
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write spool batch: %w", err)
	}
	if err := os.Rename(tmp, final); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit spool batch: %w", err)
	}
	s.trimLocked()
	return nil
}

// Pending returns the number of queued batches.
func (s *Spool) Pending() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	files, _ := s.listLocked()
	return len(files)
}

// Replay delivers queued batches in FIFO order. A batch is removed only after
// deliver returns nil; the first failure stops the replay so ordering is kept.
func (s *Spool) Replay(ctx context.Context, deliver func([]model.Event) error) error {
	if deliver == nil {
		return errors.New("deliver func is required")
	}
	s.mu.Lock()
	files, err := s.listLocked()
	s.mu.Unlock()
	if err != nil {
		return err
	}
	for _, name := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		path := filepath.Join(s.dir, name)
		s.mu.Lock()
		data, err := os.ReadFile(path)
		s.mu.Unlock()
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("read spool batch: %w", err)
		}
		var b spoolBatch
		if err := json.Unmarshal(data, &b); err != nil {
			// A corrupt batch would block replay forever; drop it.
			_ = os.Remove(path)
			continue
		}
		if err := deliver(b.Events); err != nil {
			return err
		}
		s.mu.Lock()
		_ = os.Remove(path)
		s.mu.Unlock()
	}
	return nil
}

func (s *Spool) listLocked() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		files = append(files, name)
	}
	sort.Strings(files)
	return files, nil
}

func (s *Spool) trimLocked() {
	files, err := s.listLocked()
	if err != nil || len(files) <= s.maxFiles {
		return
	}
	for _, name := range files[:len(files)-s.maxFiles] {
		_ = os.Remove(filepath.Join(s.dir, name))
	}
}
