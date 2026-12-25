package dashboard

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pctaha501-create/AI-Log-Reader-Defender/internal/analysis"
	"github.com/pctaha501-create/AI-Log-Reader-Defender/internal/ingest"
	"github.com/pctaha501-create/AI-Log-Reader-Defender/internal/model"
)

//go:embed web/*
var webFiles embed.FS

const maxPageSize = 250

type Status struct {
	Version        string         `json:"version"`
	Host           string         `json:"host"`
	Platform       string         `json:"platform"`
	InputPath      string         `json:"input_path"`
	StartedAt      time.Time      `json:"started_at"`
	LastUpdated    time.Time      `json:"last_updated"`
	UptimeSeconds  int64          `json:"uptime_seconds"`
	EventCount     int            `json:"event_count"`
	FindingsCount  int            `json:"findings_count"`
	SeverityCounts map[string]int `json:"severity_counts"`
	NetworkLink    bool           `json:"network_link"`
	OfflineMode    bool           `json:"offline_mode"`
	RefreshSeconds float64        `json:"refresh_seconds"`
	Error          string         `json:"error,omitempty"`
}

type ProcessRow struct {
	Timestamp time.Time `json:"timestamp"`
	Host      string    `json:"host"`
	PID       string    `json:"pid"`
	ParentPID string    `json:"parent_pid"`
	Image     string    `json:"image"`
	Parent    string    `json:"parent"`
	Command   string    `json:"command"`
	User      string    `json:"user"`
	EventID   string    `json:"event_id"`
}

type NetworkRow struct {
	Timestamp  time.Time `json:"timestamp"`
	Host       string    `json:"host"`
	SourceIP   string    `json:"source_ip"`
	SourcePort string    `json:"source_port"`
	DestIP     string    `json:"destination_ip"`
	DestPort   string    `json:"destination_port"`
	Protocol   string    `json:"protocol"`
	Action     string    `json:"action"`
	EventID    string    `json:"event_id"`
	Message    string    `json:"message"`
}

type snapshot struct {
	status    Status
	events    []model.Event
	findings  []model.Finding
	processes []ProcessRow
	network   []NetworkRow
	modTime   time.Time
	fileSize  int64
}

type Server struct {
	input   string
	refresh time.Duration
	token   string
	version string
	started time.Time
	mu      sync.RWMutex
	data    snapshot
	stop    chan struct{}
	once    sync.Once
}

// NewServer creates a local dashboard. Non-loopback listeners require a token
// of at least 16 characters; no telemetry or remote service is used.
func NewServer(input string, refresh time.Duration, token, addr, version string) (*Server, error) {
	if refresh < 250*time.Millisecond {
		refresh = time.Second
	}
	if refresh > time.Minute {
		refresh = time.Minute
	}
	token = strings.TrimSpace(token)
	if err := ValidateAddress(addr, token); err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	s := &Server{input: input, refresh: refresh, token: token, version: version, started: time.Now().UTC(), stop: make(chan struct{})}
	s.data.status = Status{Version: version, Host: host, Platform: runtimePlatform(), InputPath: input, StartedAt: s.started, OfflineMode: true, RefreshSeconds: refresh.Seconds(), SeverityCounts: map[string]int{}}
	s.refreshSnapshot()
	go s.refreshLoop()
	return s, nil
}

func ValidateAddress(addr, token string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid dashboard address %q: %w", addr, err)
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	loopback := strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())
	if !loopback && len(strings.TrimSpace(token)) < 16 {
		return fmt.Errorf("non-loopback dashboard binds require --token with at least 16 characters")
	}
	return nil
}

func (s *Server) Close() { s.once.Do(func() { close(s.stop) }) }

func (s *Server) refreshLoop() {
	ticker := time.NewTicker(s.refresh)
	defer ticker.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-ticker.C:
			s.refreshSnapshot()
		}
	}
}

func (s *Server) refreshSnapshot() {
	info, err := os.Stat(s.input)
	if err != nil {
		s.mu.Lock()
		s.data.status.Error = err.Error()
		s.mu.Unlock()
		return
	}
	s.mu.RLock()
	unchanged := info.ModTime().Equal(s.data.modTime) && info.Size() == s.data.fileSize && !s.data.lastUpdated().IsZero() && s.data.status.Error == ""
	s.mu.RUnlock()
	if unchanged {
		return
	}
	f, err := os.Open(s.input)
	if err != nil {
		s.mu.Lock()
		s.data.status.Error = err.Error()
		s.mu.Unlock()
		return
	}
	events, readErr := ingest.Read(f, "auto")
	closeErr := f.Close()
	if readErr == nil {
		readErr = closeErr
	}
	if readErr != nil {
		s.mu.Lock()
		s.data.status.Error = readErr.Error()
		s.mu.Unlock()
		return
	}
	report := analysis.Analyze(events)
	processes, network := buildRows(events)
	severity := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}
	for _, finding := range report.Findings {
		severity[strings.ToLower(finding.Severity)]++
	}
	now := time.Now().UTC()
	s.mu.Lock()
	s.data.events, s.data.findings, s.data.processes, s.data.network = events, report.Findings, processes, network
	s.data.modTime, s.data.fileSize = info.ModTime(), info.Size()
	s.data.status.EventCount, s.data.status.FindingsCount = len(events), len(report.Findings)
	s.data.status.SeverityCounts, s.data.status.LastUpdated = severity, now
	s.data.status.UptimeSeconds = int64(time.Since(s.started).Seconds())
	s.data.status.NetworkLink, s.data.status.Error = hasNetworkLink(), ""
	s.mu.Unlock()
}

func (d snapshot) lastUpdated() time.Time { return d.status.LastUpdated }

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.serveStatic)
	mux.HandleFunc("/api/health", s.apiHealth)
	mux.HandleFunc("/api/status", s.apiStatus)
	mux.HandleFunc("/api/events", s.apiEvents)
	mux.HandleFunc("/api/findings", s.apiFindings)
	mux.HandleFunc("/api/processes", s.apiProcesses)
	mux.HandleFunc("/api/network", s.apiNetwork)
	return s.securityHeaders(s.auth(mux))
}

func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.token != "" && strings.HasPrefix(r.URL.Path, "/api/") {
			got := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
				writeError(w, http.StatusUnauthorized, "authorization required")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) serveStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/")
	if name == "" {
		name = "index.html"
	}
	if strings.Contains(name, "..") {
		http.NotFound(w, r)
		return
	}
	content, err := fs.ReadFile(webFiles, "web/"+name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if strings.HasSuffix(name, ".css") {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	} else if strings.HasSuffix(name, ".js") {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	}
	_, _ = w.Write(content)
}

func (s *Server) apiHealth(w http.ResponseWriter, r *http.Request) {
	if !getOnly(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "offline": true})
}
func (s *Server) apiStatus(w http.ResponseWriter, r *http.Request) {
	if !getOnly(w, r) {
		return
	}
	s.mu.RLock()
	status := s.data.status
	status.UptimeSeconds = int64(time.Since(s.started).Seconds())
	s.mu.RUnlock()
	status.NetworkLink = hasNetworkLink()
	writeJSON(w, http.StatusOK, status)
}
func (s *Server) apiEvents(w http.ResponseWriter, r *http.Request) {
	if !getOnly(w, r) {
		return
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	limit, offset := page(r)
	s.mu.RLock()
	all := s.data.events
	result := make([]model.Event, 0)
	for i := len(all) - 1; i >= 0; i-- {
		e := all[i]
		if q != "" && !strings.Contains(strings.ToLower(e.Message+" "+e.Host+" "+e.User+" "+e.EventID+" "+e.Source+" "+e.Provider), q) {
			continue
		}
		if offset > 0 {
			offset--
			continue
		}
		if len(result) >= limit {
			break
		}
		result = append(result, e)
	}
	total := 0
	for _, event := range all {
		if q == "" || strings.Contains(strings.ToLower(event.Message+" "+event.Host+" "+event.User+" "+event.EventID+" "+event.Source+" "+event.Provider), q) {
			total++
		}
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"items": result, "total": total})
}
func (s *Server) apiFindings(w http.ResponseWriter, r *http.Request) {
	if !getOnly(w, r) {
		return
	}
	severity := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("severity")))
	limit, offset := page(r)
	s.mu.RLock()
	all := s.data.findings
	result := make([]model.Finding, 0)
	for _, f := range all {
		if severity != "" && severity != "all" && strings.ToLower(f.Severity) != severity {
			continue
		}
		if offset > 0 {
			offset--
			continue
		}
		if len(result) >= limit {
			break
		}
		result = append(result, f)
	}
	total := 0
	for _, finding := range all {
		if severity == "" || severity == "all" || strings.EqualFold(finding.Severity, severity) {
			total++
		}
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"items": result, "total": total})
}
func (s *Server) apiProcesses(w http.ResponseWriter, r *http.Request) {
	if !getOnly(w, r) {
		return
	}
	limit, offset := page(r)
	s.mu.RLock()
	rows := append([]ProcessRow(nil), s.data.processes...)
	s.mu.RUnlock()
	total := len(rows)
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rows[offset:end], "total": total})
}
func (s *Server) apiNetwork(w http.ResponseWriter, r *http.Request) {
	if !getOnly(w, r) {
		return
	}
	limit, offset := page(r)
	s.mu.RLock()
	rows := append([]NetworkRow(nil), s.data.network...)
	s.mu.RUnlock()
	total := len(rows)
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rows[offset:end], "total": total})
}

func getOnly(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "GET only")
		return false
	}
	return true
}
func page(r *http.Request) (int, int) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if limit < 1 {
		limit = 100
	}
	if limit > maxPageSize {
		limit = maxPageSize
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func buildRows(events []model.Event) ([]ProcessRow, []NetworkRow) {
	processes := make([]ProcessRow, 0)
	network := make([]NetworkRow, 0)
	for _, e := range events {
		pid := rawString(e.Raw, "pid", "process_id", "ProcessId", "ProcessID")
		image := rawString(e.Raw, "image", "exe", "Image", "NewProcessName", "process_name", "processname", "process")
		if pid != "" || image != "" {
			processes = append(processes, ProcessRow{Timestamp: e.Timestamp, Host: e.Host, PID: pid, ParentPID: rawString(e.Raw, "ppid", "parent_process_id", "ParentProcessId"), Image: image, Parent: rawString(e.Raw, "parentimage", "parent_process", "ParentProcessName", "parent_process_name", "parentprocessname"), Command: rawString(e.Raw, "command_line", "CommandLine", "cmdline"), User: e.User, EventID: e.EventID})
		}
		src := firstNonEmpty(e.SourceIP, rawString(e.Raw, "source_ip", "src_ip", "SourceAddress", "src"))
		dst := rawString(e.Raw, "destination_ip", "dst_ip", "DestAddress", "dst", "destinationip")
		if src != "" || dst != "" {
			network = append(network, NetworkRow{Timestamp: e.Timestamp, Host: e.Host, SourceIP: src, SourcePort: rawString(e.Raw, "source_port", "src_port", "SourcePort", "spt"), DestIP: dst, DestPort: rawString(e.Raw, "destination_port", "dst_port", "DestPort", "dpt"), Protocol: rawString(e.Raw, "protocol", "proto", "Protocol"), Action: rawString(e.Raw, "action", "Action", "disposition"), EventID: e.EventID, Message: e.Message})
		}
	}
	sort.SliceStable(processes, func(i, j int) bool { return processes[i].Timestamp.After(processes[j].Timestamp) })
	sort.SliceStable(network, func(i, j int) bool { return network[i].Timestamp.After(network[j].Timestamp) })
	return processes, network
}
func rawString(raw map[string]any, names ...string) string {
	for _, name := range names {
		for key, value := range raw {
			if strings.EqualFold(key, name) && value != nil && strings.TrimSpace(fmt.Sprint(value)) != "" {
				return fmt.Sprint(value)
			}
		}
	}
	return ""
}
func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
func hasNetworkLink() bool {
	interfaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, _ := iface.Addrs()
		for _, addr := range addresses {
			ip, _, _ := net.ParseCIDR(addr.String())
			if ip != nil && !ip.IsLoopback() {
				return true
			}
		}
	}
	return false
}
