//go:build linux

package collector

import (
	"testing"
	"time"
)

func TestLinuxCollectorHasBoundedJournalQuery(t *testing.T) {
	if maxJournalRecords < 1 || maxJournalRecords > 100000 {
		t.Fatalf("unsafe journal record limit: %d", maxJournalRecords)
	}
	if journalCommandTimeout <= 0 || journalCommandTimeout > time.Minute {
		t.Fatalf("unexpected journal timeout: %s", journalCommandTimeout)
	}
}

func TestLinuxCollectorCoversCommonSecurityAndServiceLogs(t *testing.T) {
	required := []string{"/var/log/auth.log", "/var/log/secure", "/var/log/audit/audit.log", "/var/log/ufw.log", "/var/log/fail2ban.log", "/var/log/nginx/access.log"}
	seen := make(map[string]bool, len(linuxLogPaths))
	for _, path := range linuxLogPaths {
		seen[path] = true
	}
	for _, path := range required {
		if !seen[path] {
			t.Errorf("missing expected Linux log source %s", path)
		}
	}
}

func TestAuditCollectorGroupsMultiRecordSerials(t *testing.T) {
	lines := []string{
		`type=SYSCALL msg=audit(1735689600.125:41): syscall=59 success=yes pid=120 ppid=100 auid=1000 uid=1000 comm="id" exe="/usr/bin/id"`,
		`type=EXECVE msg=audit(1735689600.125:41): argc=2 a0="id" a1="-u"`,
		`type=PATH msg=audit(1735689600.125:41): item=0 name="/usr/bin/id"`,
		`type=SYSCALL msg=audit(1735689601.500:42): syscall=2 success=yes pid=121 ppid=100 uid=1000 comm="cat" exe="/usr/bin/cat"`,
	}
	records, ok := auditRecordsFromLines(lines, "test-host")
	if !ok {
		t.Fatal("expected valid audit records to be assembled")
	}
	if len(records) != 2 {
		t.Fatalf("got %d grouped records, want 2", len(records))
	}
	if records[0]["audit_serial"] != "41" || records[0]["command_line"] != "id -u" {
		t.Fatalf("first grouped event lost audit data: %#v", records[0])
	}
	if records[0]["host"] != "test-host" {
		t.Fatalf("missing local host identity: %#v", records[0])
	}
	if records[1]["audit_serial"] != "42" {
		t.Fatalf("second audit serial lost: %#v", records[1])
	}
}

func TestLinuxLogFileReadLimitIsBounded(t *testing.T) {
	if maxLogFileBytes < 1<<20 || maxLogFileBytes > 128<<20 {
		t.Fatalf("unexpected per-file memory bound: %d", maxLogFileBytes)
	}
}
