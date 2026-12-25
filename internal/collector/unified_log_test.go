package collector

import (
	"fmt"
	"testing"
	"time"
)

func TestParseUnifiedLogArrayPreservesAndNormalizesFields(t *testing.T) {
	input := `[{"timestamp":"2026-12-25T10:00:00Z","eventMessage":"blocked login","eventType":"error","process":"sshd","processID":123,"sender":"com.apple.sshd","subsystem":"com.apple.sshd","category":"auth","userID":501,"privateField":"kept"}]`
	records, err := parseUnifiedLog([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("got %d records, want 1", len(records))
	}
	r := records[0]
	for key, want := range map[string]string{"source": "macos-unified-log", "message": "blocked login", "level": "error", "provider": "com.apple.sshd", "pid": "123", "process": "sshd", "user": "501", "subsystem": "com.apple.sshd", "category": "auth"} {
		if got := fmt.Sprint(r[key]); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	raw, ok := r["raw_unified_log"].(map[string]any)
	if !ok || raw["privateField"] != "kept" {
		t.Fatalf("raw source fields were not preserved: %#v", r["raw_unified_log"])
	}
}

func TestParseUnifiedLogSupportsObjectAndWrapper(t *testing.T) {
	for _, input := range []string{`{"eventMessage":"one"}`, `{"events":[{"eventMessage":"one"},{"eventMessage":"two"}]}`} {
		records, err := parseUnifiedLog([]byte(input))
		if err != nil {
			t.Fatal(err)
		}
		if len(records) == 0 {
			t.Fatalf("no records parsed from %s", input)
		}
	}
}

func TestParseUnifiedLogRejectsMalformedAndOversizedInput(t *testing.T) {
	if _, err := parseUnifiedLog([]byte(`{"events":[`)); err == nil {
		t.Fatal("expected malformed JSON error")
	}
	if _, err := parseUnifiedLog(make([]byte, maxUnifiedLogOutputBytes+1)); err == nil {
		t.Fatal("expected output limit error")
	}
}

func TestUnifiedLogDurationUsesCompactUnits(t *testing.T) {
	for duration, want := range map[time.Duration]string{time.Hour: "1h", 90 * time.Minute: "90m", 30 * time.Second: "30s", time.Millisecond: "1s"} {
		if got := unifiedLogDuration(duration); got != want {
			t.Errorf("unifiedLogDuration(%s) = %q, want %q", duration, got, want)
		}
	}
}
