package ingest

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestReadLinuxAuditGroupsRecordsBySerial(t *testing.T) {
	input := strings.Join([]string{
		"type=SYSCALL msg=audit(1735689600.125:41): arch=c000003e syscall=59 success=yes exit=0 a0=\"/usr/bin/id\" pid=120 ppid=100 auid=1000 uid=1000 comm=\"id\" exe=\"/usr/bin/id\"",
		"type=EXECVE msg=audit(1735689600.125:41): argc=2 a0=\"id\" a1=\"-u\"",
		"type=CWD msg=audit(1735689600.125:41): cwd=\"/home/user\"",
		"type=PATH msg=audit(1735689600.125:41): item=0 name=\"/usr/bin/id\" inode=123",
		"type=SYSCALL msg=audit(1735689601.500:42): arch=c000003e syscall=2 success=yes exit=3 pid=121 ppid=100 uid=1000 comm=\"cat\" exe=\"/usr/bin/cat\"",
	}, "\n")
	events, err := Read(strings.NewReader(input), "auto")
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2", len(events))
	}
	first := events[0]
	if first.EventID != "audit:41" || first.Source != "linux-audit" {
		t.Fatalf("unexpected identity: %#v", first)
	}
	if first.User != "1000" || first.Message != "/usr/bin/id syscall=59 success=yes" {
		t.Fatalf("unexpected normalized fields: %#v", first)
	}
	if first.Timestamp.UTC() != time.Unix(1735689600, 125000000).UTC() {
		t.Fatalf("unexpected timestamp: %s", first.Timestamp)
	}
	if first.Raw["ppid"] != "100" || first.Raw["pid"] != "120" {
		t.Fatalf("process fields missing: %#v", first.Raw)
	}
	if first.Raw["command_line"] != "id -u" {
		t.Fatalf("EXECVE args were not reconstructed: %#v", first.Raw["command_line"])
	}
	if got := first.Raw["audit_record_types"]; !reflect.DeepEqual(got, []string{"SYSCALL", "EXECVE", "CWD", "PATH"}) {
		t.Fatalf("record types: %#v", got)
	}
	if got := first.Raw["audit_paths"]; !reflect.DeepEqual(got, []string{"/usr/bin/id"}) {
		t.Fatalf("paths: %#v", got)
	}
	if events[1].EventID != "audit:42" {
		t.Fatalf("different serials were merged: %#v", events)
	}
}

func TestParseLinuxAuditRejectsMalformedRecord(t *testing.T) {
	if _, err := Read(strings.NewReader("type=SYSCALL msg=audit(bad): pid=1"), "auto"); err == nil {
		t.Fatal("expected malformed audit record error")
	}
}

func TestReadLinuxAuditPreservesQuotedValues(t *testing.T) {
	input := "type=SYSCALL msg=audit(1735689600.000:9): comm=\"my process\" exe=\"/tmp/my app\" auid=1001"
	events, err := Read(strings.NewReader(input), "auto")
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Raw["comm"] != "my process" || events[0].Raw["exe"] != "/tmp/my app" {
		t.Fatalf("quoted audit values not preserved: %#v", events)
	}
}

func TestReadLinuxAuditDoesNotMergeReusedSerialAcrossTimestamps(t *testing.T) {
	input := strings.Join([]string{
		`type=SYSCALL msg=audit(1735689600.000:7): pid=10 uid=1000 comm="first" exe="/bin/first"`,
		`type=SYSCALL msg=audit(1735689601.000:7): pid=20 uid=1000 comm="second" exe="/bin/second"`,
	}, "\n")
	events, err := Read(strings.NewReader(input), "auto")
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("same serial across different timestamps merged: got %d events", len(events))
	}
}

func TestReadLinuxAuditDecodesProctitleWhenExecveArgsAreAbsent(t *testing.T) {
	input := `type=PROCTITLE msg=audit(1735689600.000:8): proctitle=2F62696E2F7368002D63006563686F206F6B`
	events, err := Read(strings.NewReader(input), "auto")
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Raw["command_line"] != "/bin/sh -c echo ok" {
		t.Fatalf("unexpected proctitle decode: %#v", events)
	}
}
