package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pctaha501-create/AI-Log-Reader-Defender/internal/model"
)

func writeEvents(t *testing.T, path string, events []model.Event) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(f)
	for _, event := range events {
		if err := enc.Encode(event); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestDashboardServesOverviewAndAllDataPages(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	writeEvents(t, path, []model.Event{{Timestamp: time.Now().UTC(), Host: "host-a", EventID: "test-1", Level: "error", Message: "malware detected", User: "analyst", SourceIP: "192.0.2.10", Raw: map[string]any{"pid": "42", "ppid": "1", "exe": "/tmp/sample", "destination_ip": "198.51.100.8", "destination_port": "443", "protocol": "tcp"}}})
	s, err := NewServer(path, time.Hour, "", "127.0.0.1:0", "test")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := s.Handler()
	root := httptest.NewRecorder()
	h.ServeHTTP(root, httptest.NewRequest(http.MethodGet, "/", nil))
	if root.Code != http.StatusOK || !strings.Contains(root.Body.String(), "SECURITY OPERATIONS CENTER") {
		t.Fatalf("dashboard page unavailable: %d", root.Code)
	}
	for _, endpoint := range []string{"/api/health", "/api/status", "/api/events", "/api/findings", "/api/processes", "/api/network"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, endpoint, nil))
		if w.Code != http.StatusOK {
			t.Errorf("%s returned %d: %s", endpoint, w.Code, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	var status Status
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status.EventCount != 1 || status.FindingsCount == 0 || status.Version != "test" {
		t.Fatalf("unexpected dashboard status: %#v", status)
	}
}

func TestRemoteDashboardRequiresBearerToken(t *testing.T) {
	if err := ValidateAddress("0.0.0.0:8080", ""); err == nil {
		t.Fatal("expected remote bind without token to be rejected")
	}
	if err := ValidateAddress("0.0.0.0:8080", "0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "events.jsonl")
	writeEvents(t, path, nil)
	s, err := NewServer(path, time.Hour, "0123456789abcdef", "0.0.0.0:8080", "test")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated API returned %d", w.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Header.Set("Authorization", "Bearer 0123456789abcdef")
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("authenticated API returned %d", w.Code)
	}
}

func TestDashboardRefreshLoadsAppendedEvents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	writeEvents(t, path, []model.Event{{EventID: "one", Message: "first"}})
	s, err := NewServer(path, time.Hour, "", "127.0.0.1:0", "test")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	writeEvents(t, path, []model.Event{{EventID: "one", Message: "first"}, {EventID: "two", Message: "second"}})
	s.refreshSnapshot()
	if got := s.data.status.EventCount; got != 2 {
		t.Fatalf("refresh loaded %d events, want 2", got)
	}
}

func TestValidateAddressAllowsLoopbackWithoutToken(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:8080", "localhost:8080", "[::1]:8080"} {
		if err := ValidateAddress(addr, ""); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
}

func TestBuildRowsRecognizesProcessNameAliases(t *testing.T) {
	processes, _ := buildRows([]model.Event{{Raw: map[string]any{"process_name": "/usr/bin/curl", "parent_process_name": "/usr/bin/bash"}}})
	if len(processes) != 1 || processes[0].Image != "/usr/bin/curl" || processes[0].Parent != "/usr/bin/bash" {
		t.Fatalf("process aliases missing from dashboard rows: %#v", processes)
	}
}

func TestDashboardEmptyCollectionsReturnArrays(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	writeEvents(t, path, nil)
	s, err := NewServer(path, time.Hour, "", "127.0.0.1:0", "test")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	for _, endpoint := range []string{"/api/processes", "/api/network"} {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, endpoint, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("%s returned %d: %s", endpoint, w.Code, w.Body.String())
		}
		var response struct {
			Items []json.RawMessage `json:"items"`
			Total int               `json:"total"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
			t.Fatalf("decode %s response: %v", endpoint, err)
		}
		if response.Items == nil || len(response.Items) != 0 || response.Total != 0 {
			t.Fatalf("%s should return an empty array and zero total; got %#v", endpoint, response)
		}
	}
}
