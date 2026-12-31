package evidence

import (
	"testing"
	"time"

	"github.com/warm3snow/praesul/pkg/model"
)

func TestAppendAndVerify(t *testing.T) {
	pkg := &model.EvidencePackage{}
	now := time.Now().UTC()
	for i, kind := range []string{"proc.exec", "file.open", "net.connect"} {
		Append(pkg, model.Event{
			ID:        model.NewID("evt"),
			SessionID: "sess_1",
			Host:      "host-1",
			Kind:      kind,
			Timestamp: now.Add(time.Duration(i) * time.Second),
			PID:       100 + i,
			Data:      map[string]any{"path": "/tmp/x", "i": i},
		})
	}
	if len(pkg.Records) != 3 {
		t.Fatalf("expected 3 records, got %d", len(pkg.Records))
	}
	if err := Verify(*pkg); err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	// Tampering with a record must break verification.
	tampered := *pkg
	tampered.Records = append([]model.EvidenceRecord(nil), pkg.Records...)
	tampered.Records[1].DataHash = "deadbeef"
	if err := Verify(tampered); err == nil {
		t.Fatal("expected verification failure for tampered record")
	}
	// A mismatched root hash must break verification.
	badRoot := *pkg
	badRoot.RootHash = "deadbeef"
	if err := Verify(badRoot); err == nil {
		t.Fatal("expected verification failure for mismatched root hash")
	}
}
