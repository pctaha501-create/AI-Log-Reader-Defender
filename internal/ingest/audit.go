package ingest

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pctaha501-create/AI-Log-Reader-Defender/internal/model"
)

type linuxAuditRecord struct {
	kind      string
	serial    string
	timestamp time.Time
	fields    map[string]string
	line      string
}

type linuxAuditEvent struct {
	serial    string
	timestamp time.Time
	fields    map[string]string
	records   []string
	types     []string
	paths     []string
}

func readLinuxAudit(r io.Reader) ([]model.Event, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	groups := make(map[string]*linuxAuditEvent)
	order := make([]string, 0)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		record, err := parseLinuxAuditRecord(line)
		if err != nil {
			return nil, fmt.Errorf("linux audit line %d: %w", lineNo, err)
		}
		// Audit serials can restart after a reboot; include the record timestamp
		// in the grouping key so separate boots cannot be merged accidentally.
		groupKey := record.serial + "@" + record.timestamp.Format(time.RFC3339Nano)
		group := groups[groupKey]
		if group == nil {
			group = &linuxAuditEvent{serial: record.serial, timestamp: record.timestamp, fields: make(map[string]string)}
			groups[groupKey] = group
			order = append(order, groupKey)
		}
		if group.timestamp.IsZero() {
			group.timestamp = record.timestamp
		}
		group.records = append(group.records, record.line)
		group.types = append(group.types, record.kind)
		for key, value := range record.fields {
			group.fields[key] = value
			if record.kind == "PATH" && key == "name" && value != "" {
				group.paths = append(group.paths, value)
			}
			group.fields[record.kind+"_"+key] = value
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read linux audit: %w", err)
	}

	events := make([]model.Event, 0, len(order))
	for _, serial := range order {
		group := groups[serial]
		raw := map[string]any{
			"source": "linux-audit", "audit_serial": group.serial,
			"audit_records": group.records, "audit_record_types": group.types,
			"audit_fields": group.fields,
		}
		for key, value := range group.fields {
			raw[key] = value
		}
		if len(group.paths) > 0 {
			raw["audit_paths"] = group.paths
		}
		args := make([]string, 0)
		for i := 0; ; i++ {
			value, ok := group.fields["a"+strconv.Itoa(i)]
			if !ok {
				break
			}
			args = append(args, value)
		}
		if len(args) > 0 {
			raw["command_line"] = strings.Join(args, " ")
		}
		if title := group.fields["proctitle"]; title != "" {
			raw["proctitle"] = title
			if len(args) == 0 {
				if decoded, err := hex.DecodeString(title); err == nil {
					raw["command_line"] = strings.TrimSpace(strings.ReplaceAll(string(decoded), "\x00", " "))
				}
			}
		}
		if pid := group.fields["pid"]; pid != "" {
			raw["process_id"] = pid
			if exe := group.fields["exe"]; exe != "" {
				raw["image"] = exe
			}
		}
		if ppid := group.fields["ppid"]; ppid != "" {
			raw["parent_process_id"] = ppid
		}

		messageParts := make([]string, 0, 3)
		if exe := group.fields["exe"]; exe != "" {
			messageParts = append(messageParts, exe)
		} else if comm := group.fields["comm"]; comm != "" {
			messageParts = append(messageParts, comm)
		}
		if syscall := group.fields["syscall"]; syscall != "" {
			messageParts = append(messageParts, "syscall="+syscall)
		}
		if success := group.fields["success"]; success != "" {
			messageParts = append(messageParts, "success="+success)
		}
		if len(messageParts) == 0 {
			messageParts = append(messageParts, "Linux audit "+strings.Join(group.types, ","))
		}

		user := group.fields["auid"]
		if user == "" || user == "4294967295" || user == "unset" {
			user = group.fields["uid"]
		}
		event := model.Event{
			Timestamp: group.timestamp, Source: "linux-audit", EventID: "audit:" + group.serial,
			Provider: "linux-audit", Message: strings.Join(messageParts, " "),
			User: user, Raw: raw,
		}
		if addr := group.fields["addr"]; addr != "" {
			event.SourceIP = addr
		}
		if host := group.fields["hostname"]; host != "" {
			event.Host = host
		}
		events = append(events, event)
	}
	return events, nil
}

func parseLinuxAuditRecord(line string) (linuxAuditRecord, error) {
	fields := parseKeyValues(line)
	kind := fields["type"]
	msg := fields["msg"]
	if kind == "" || !strings.HasPrefix(msg, "audit(") {
		return linuxAuditRecord{}, fmt.Errorf("malformed audit record header")
	}
	close := strings.IndexByte(msg, ')')
	if close < 0 {
		return linuxAuditRecord{}, fmt.Errorf("malformed audit timestamp")
	}
	parts := strings.SplitN(msg[len("audit("):close], ":", 2)
	if len(parts) != 2 || parts[1] == "" {
		return linuxAuditRecord{}, fmt.Errorf("missing audit serial")
	}
	epoch, err := strconv.ParseFloat(parts[0], 64)
	if err != nil || math.IsNaN(epoch) || math.IsInf(epoch, 0) || epoch < -62135596800 || epoch > 253402300799 {
		return linuxAuditRecord{}, fmt.Errorf("invalid audit timestamp")
	}
	if _, err := strconv.ParseUint(parts[1], 10, 64); err != nil {
		return linuxAuditRecord{}, fmt.Errorf("invalid audit serial: %w", err)
	}
	whole := math.Floor(epoch)
	sec := int64(whole)
	nsec := int64(math.Round((epoch - whole) * 1e9))
	if nsec >= 1e9 {
		sec++
		nsec = 0
	}
	ts := time.Unix(sec, nsec).UTC()
	if ts.IsZero() {
		return linuxAuditRecord{}, fmt.Errorf("invalid audit timestamp")
	}
	return linuxAuditRecord{kind: kind, serial: parts[1], timestamp: ts, fields: fields, line: line}, nil
}

// linuxAuditSerials is kept small and deterministic for tests and diagnostics.
func linuxAuditSerials(events []model.Event) []string {
	out := make([]string, 0, len(events))
	for _, event := range events {
		if serial, ok := event.Raw["audit_serial"].(string); ok {
			out = append(out, serial)
		}
	}
	sort.Strings(out)
	return out
}
