// Package evidence builds a per-session hash-chained audit trail for runtime
// events so exported packages are tamper-evident.
package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/warm3snow/praesul/pkg/model"
)

// HashEvent returns the canonical SHA-256 of an event's content.
func HashEvent(ev model.Event) string {
	payload := map[string]any{
		"id":        ev.ID,
		"session":   ev.SessionID,
		"agent":     ev.AgentID,
		"host":      ev.Host,
		"kind":      ev.Kind,
		"timestamp": ev.Timestamp.UTC().Format(time.RFC3339Nano),
		"pid":       ev.PID,
		"ppid":      ev.PPID,
		"root_pid":  ev.RootPID,
		"data":      ev.Data,
	}
	sum := sha256.Sum256([]byte(model.CanonicalJSON(payload)))
	return hex.EncodeToString(sum[:])
}

func recordHash(prev, eventID, kind string, ts time.Time, dataHash string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s|%s", prev, eventID, kind, ts.UTC().Format(time.RFC3339Nano), dataHash)))
	return hex.EncodeToString(sum[:])
}

// Append adds an event record to a package and updates the root hash.
func Append(pkg *model.EvidencePackage, ev model.Event) {
	if pkg.SessionID == "" {
		pkg.SessionID = ev.SessionID
	}
	if pkg.AgentID == "" {
		pkg.AgentID = ev.AgentID
	}
	if pkg.Host == "" {
		pkg.Host = ev.Host
	}
	ts := ev.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	prev := pkg.RootHash
	dataHash := HashEvent(ev)
	rec := model.EvidenceRecord{
		Index:     len(pkg.Records),
		EventID:   ev.ID,
		Kind:      ev.Kind,
		Timestamp: ts,
		DataHash:  dataHash,
		PrevHash:  prev,
		Hash:      recordHash(prev, ev.ID, ev.Kind, ts, dataHash),
	}
	pkg.Records = append(pkg.Records, rec)
	pkg.RootHash = rec.Hash
	pkg.GeneratedAt = time.Now().UTC()
}

// Verify checks the internal consistency of a package's hash chain.
func Verify(pkg model.EvidencePackage) error {
	prev := ""
	for i, rec := range pkg.Records {
		if rec.Index != i {
			return fmt.Errorf("record %d has index %d", i, rec.Index)
		}
		if rec.PrevHash != prev {
			return fmt.Errorf("record %d prev_hash mismatch", i)
		}
		want := recordHash(prev, rec.EventID, rec.Kind, rec.Timestamp, rec.DataHash)
		if rec.Hash != want {
			return fmt.Errorf("record %d hash mismatch", i)
		}
		prev = rec.Hash
	}
	if pkg.RootHash != prev {
		return errors.New("root hash mismatch")
	}
	return nil
}
