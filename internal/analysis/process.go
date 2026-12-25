package analysis

import (
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pctaha501-create/AI-Log-Reader-Defender/internal/model"
)

const processNetworkWindow = 2 * time.Minute
const processParentWindow = 10 * time.Minute

type processRecord struct {
	index         int
	at            time.Time
	host          string
	pid           string
	parentPID     string
	image         string
	parentImage   string
	command       string
	parentCommand string
}

func analyzeProcesses(events []model.Event) []model.Finding {
	records := make([]processRecord, 0)
	for i, event := range events {
		if !isProcessCreation(event) {
			continue
		}
		r := processRecord{
			index: i, at: event.Timestamp, host: strings.ToLower(strings.TrimSpace(event.Host)),
			pid:           processField(event, "processid", "process_id", "newprocessid", "pid"),
			parentPID:     processField(event, "parentprocessid", "parent_process_id", "creatorprocessid", "ppid"),
			image:         processField(event, "newprocessname", "image", "processname", "process_path", "executable", "process", "exe"),
			parentImage:   processField(event, "parentprocessname", "parentimage", "creatorprocessname", "parent_process", "parent_exe"),
			command:       processField(event, "commandline", "processcommandline", "process_command_line", "cmdline", "command_line"),
			parentCommand: processField(event, "parentcommandline", "parent_command_line", "parentprocesscommandline", "creatorcommandline"),
		}
		if r.image != "" {
			records = append(records, r)
		}
	}

	// Reconstruct missing parent image names from earlier process-creation
	// records on the same known host. Never join by PID alone across hosts.
	byHostPID := make(map[string][]int)
	for i, record := range records {
		if record.host != "" && record.pid != "" {
			key := processIdentityKey(record.host, record.pid)
			byHostPID[key] = append(byHostPID[key], i)
		}
	}
	for i := range records {
		r := &records[i]
		if r.parentImage != "" || r.host == "" || r.parentPID == "" || r.at.IsZero() {
			continue
		}
		var best *processRecord
		for _, candidateIndex := range byHostPID[processIdentityKey(r.host, r.parentPID)] {
			candidate := &records[candidateIndex]
			if candidate.index == r.index || candidate.at.IsZero() || candidate.at.After(r.at) || r.at.Sub(candidate.at) > processParentWindow {
				continue
			}
			if best == nil || candidate.at.After(best.at) {
				best = candidate
			}
		}
		if best != nil {
			r.parentImage = best.image
		}
	}

	// Index network events once; this avoids an O(processes × events) scan on
	// large host exports while retaining strict host/PID/time correlation.
	networkByPID := make(map[string][]int)
	for i, event := range events {
		if !isProcessNetworkEvent(event) {
			continue
		}
		pid := processField(event, "processid", "process_id", "pid", "application_process_id")
		host := strings.ToLower(strings.TrimSpace(event.Host))
		if pid != "" && host != "" {
			networkByPID[processIdentityKey(host, pid)] = append(networkByPID[processIdentityKey(host, pid)], i)
		}
	}

	findings := make([]model.Finding, 0)
	for _, r := range records {
		parent, child := processBaseName(r.parentImage), processBaseName(r.image)
		if !suspiciousParentChild(parent, child) && !suspiciousLinuxDownload(parent, child, r.command, r.parentCommand) {
			continue
		}
		indexes := []int{r.index}
		evidence := []string{fmt.Sprintf("parent=%s; child=%s; pid=%s; parent_pid=%s; command=%s", r.parentImage, r.image, r.pid, r.parentPID, clip(r.command))}
		if r.pid != "" && r.host != "" && !r.at.IsZero() {
			for _, j := range networkByPID[processIdentityKey(r.host, r.pid)] {
				event := events[j]
				if j == r.index || event.Timestamp.IsZero() || event.Timestamp.Before(r.at) || event.Timestamp.Sub(r.at) > processNetworkWindow {
					continue
				}
				indexes = append(indexes, j)
				evidence = append(evidence, "related network event: "+eventEvidence(event))
			}
		}
		description := fmt.Sprintf("%s launched %s. This parent-child relationship is commonly abused for script or proxy execution; verify the user, command line, executable path, signature, and process ancestry.", r.parentImage, r.image)
		if len(indexes) > 1 {
			description += " A network connection event with the same process ID and host was also observed within two minutes; this is correlated evidence, not proof that the connection was malicious."
		}
		findings = append(findings, finding("process.suspicious-parent-child", "high", "Suspicious parent-child process execution", description, indexes, evidence))
	}
	return findings
}

func processIdentityKey(host, pid string) string {
	return strings.ToLower(strings.TrimSpace(host)) + "|" + canonicalPID(pid)
}

func suspiciousLinuxDownload(parent, child, command, parentCommand string) bool {
	shells := map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "fish": true}
	downloader := map[string]bool{"curl": true, "wget": true, "nc": true, "ncat": true, "socat": true}
	if !shells[parent] || !downloader[child] {
		return false
	}
	command = strings.ToLower(command)
	combined := command + " " + strings.ToLower(parentCommand)
	return containsAny(command, "http://", "https://") && containsAny(combined, "| sh", "|sh", "| bash", "|bash", "/dev/tcp/", "--output /tmp", "-o /tmp", "--output /var/tmp", "-o /var/tmp")
}

func isProcessCreation(e model.Event) bool {
	id := strings.TrimSpace(e.EventID)
	if id == "1" {
		return isSysmonEvent(e)
	}
	if id == "4688" || strings.EqualFold(id, "EXECVE") || strings.EqualFold(id, "SYSCALL") {
		return true
	}
	if hasAuditRecordType(e.Raw, "EXECVE") {
		return true
	}
	s := strings.ToLower(e.Source + " " + e.Provider + " " + e.Message)
	return containsAny(s, "process creation", "process started", "audit execve")
}

func isSysmonEvent(e model.Event) bool {
	return strings.Contains(strings.ToLower(e.Provider+" "+e.Source), "sysmon")
}

func hasAuditRecordType(raw map[string]any, wanted string) bool {
	value := raw["audit_record_types"]
	switch types := value.(type) {
	case []string:
		for _, kind := range types {
			if strings.EqualFold(kind, wanted) {
				return true
			}
		}
	case []any:
		for _, kind := range types {
			if strings.EqualFold(fmt.Sprint(kind), wanted) {
				return true
			}
		}
	case string:
		return strings.Contains(strings.ToUpper(types), strings.ToUpper(wanted))
	}
	return false
}

func processField(e model.Event, names ...string) string {
	keys := make([]string, 0, len(e.Raw))
	for key := range e.Raw {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, name := range names {
		wanted := normalizeProcessKey(name)
		for _, key := range keys {
			value := e.Raw[key]
			if value == nil || normalizeProcessKey(key) != wanted {
				continue
			}
			v := strings.TrimSpace(fmt.Sprint(value))
			if v != "" && v != "<nil>" {
				return v
			}
		}
	}
	return ""
}

func normalizeProcessKey(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func processBaseName(path string) string {
	path = strings.Trim(strings.TrimSpace(path), "\"")
	name := strings.ToLower(filepath.Base(strings.ReplaceAll(path, "\\", "/")))
	return strings.TrimSuffix(name, ".exe")
}

func suspiciousParentChild(parent, child string) bool {
	office := map[string]bool{"winword": true, "excel": true, "powerpnt": true, "outlook": true, "onenote": true, "visio": true}
	browsers := map[string]bool{"chrome": true, "msedge": true, "firefox": true, "brave": true, "opera": true}
	scriptChildren := map[string]bool{"powershell": true, "pwsh": true, "cmd": true, "wscript": true, "cscript": true, "mshta": true}
	lolbinChildren := map[string]bool{"rundll32": true, "regsvr32": true, "mshta": true, "certutil": true, "bitsadmin": true}
	if office[parent] && scriptChildren[child] {
		return true
	}
	if browsers[parent] && (child == "powershell" || child == "pwsh" || child == "wscript" || child == "mshta") {
		return true
	}
	return (parent == "powershell" || parent == "pwsh" || parent == "cmd" || parent == "wscript" || parent == "cscript") && lolbinChildren[child]
}

func isProcessNetworkEvent(e model.Event) bool {
	id := strings.TrimSpace(e.EventID)
	if id == "3" {
		return isSysmonEvent(e)
	}
	if id == "5156" {
		return strings.Contains(strings.ToLower(e.Provider+" "+e.Source), "security-auditing") || strings.EqualFold(e.Source, "Security")
	}
	s := strings.ToLower(e.Source + " " + e.Provider + " " + e.Message)
	return containsAny(s, "network connection", "firewall allowed", "connection permitted")
}

func sameProcessHost(a, b string) bool {
	b = strings.ToLower(strings.TrimSpace(b))
	if a == "" || b == "" || a == "unknown" || b == "unknown" || a == "-" || b == "-" {
		return false
	}
	return a == b
}

func canonicalPID(pid string) string {
	pid = strings.TrimSpace(strings.ToLower(pid))
	if pid == "" {
		return ""
	}
	base, value := 10, pid
	if strings.HasPrefix(value, "0x") {
		base, value = 16, value[2:]
	}
	if n, err := strconv.ParseUint(value, base, 64); err == nil {
		return strconv.FormatUint(n, 10)
	}
	return pid
}
