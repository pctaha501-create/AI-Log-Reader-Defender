package ingest

import (
	"io"
	"strings"
	"testing"
	"time"
)

func TestJSONLBOMAndBlankLines(t *testing.T) {
	e, err := ReadJSONL(strings.NewReader("\uFEFF\n{\"timestamp\":\"2026-01-01T00:00:00Z\",\"message\":\"ok\",\"custom\":\"kept\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(e) != 1 || e[0].Message != "ok" || e[0].Raw["custom"] != "kept" {
		t.Fatalf("unexpected events: %#v", e)
	}
}
func TestJSONLReportsLineNumber(t *testing.T) {
	_, err := ReadJSONL(strings.NewReader("{}\nnot-json\n"))
	if err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("expected line 2 error, got %v", err)
	}
}
func TestJSONLRejectsNonObjectRecords(t *testing.T) {
	for _, s := range []string{"[]\n", "null\n", "42\n"} {
		if _, err := ReadJSONL(strings.NewReader(s)); err == nil {
			t.Errorf("expected error for %q", s)
		}
	}
}
func TestJournaldMicroseconds(t *testing.T) {
	e, err := ReadJSONL(strings.NewReader("{\"__REALTIME_TIMESTAMP\":1767225600000000,\"MESSAGE\":\"journal\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if !e[0].Timestamp.Equal(want) {
		t.Fatalf("got %s want %s", e[0].Timestamp, want)
	}
}

// generatedWhitespaceReader avoids allocating a second 64 MiB string in the
// test while exercising the total-input bound.
type generatedWhitespaceReader struct{ remaining int }

func (r *generatedWhitespaceReader) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	n := len(p)
	if n > r.remaining {
		n = r.remaining
	}
	for i := 0; i < n; i++ {
		p[i] = '\n'
	}
	r.remaining -= n
	return n, nil
}

func TestReadJSONLRejectsOversizedInput(t *testing.T) {
	reader := &generatedWhitespaceReader{remaining: maxJSONLInputBytes + 1}
	if _, err := ReadJSONL(reader); err == nil {
		t.Fatal("expected JSONL size limit error")
	}
}

func TestJSONLNormalizesCaseAndSeparators(t *testing.T) {
	events, err := ReadJSONL(strings.NewReader(`{"EventID":"4625","Computer":"host-1","Message":"login failed","SourceIP":"198.51.100.4"}` + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].EventID != "4625" || events[0].Host != "host-1" || events[0].Message != "login failed" || events[0].SourceIP != "198.51.100.4" {
		t.Fatalf("case-insensitive aliases were not normalized: %#v", events)
	}
}
