//go:build darwin

package collector

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

const unifiedLogCommandTimeout = 45 * time.Second
const maxUnifiedLogStderrBytes = 1 << 20

type boundedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.Len() {
		return 0, fmt.Errorf("command output exceeded %d-byte safety limit", b.limit)
	}
	return b.Buffer.Write(p)
}

func Platform() string { return "macos" }

// Collect reads the local Apple Unified Log without uploading or modifying it.
func Collect(w io.Writer, since time.Duration) (int, error) {
	if since <= 0 {
		return 0, fmt.Errorf("look-back duration must be positive")
	}
	ctx, cancel := context.WithTimeout(context.Background(), unifiedLogCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/log", "show", "--style", "json", "--last", unifiedLogDuration(since), "--info")
	stdout := &boundedBuffer{limit: maxUnifiedLogOutputBytes}
	stderr := &boundedBuffer{limit: maxUnifiedLogStderrBytes}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return 0, fmt.Errorf("macOS unified log query timed out after %s", unifiedLogCommandTimeout)
		}
		return 0, fmt.Errorf("macOS unified log query failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	records, err := parseUnifiedLog(stdout.Bytes())
	if err != nil {
		return 0, err
	}
	host, _ := os.Hostname()
	for _, record := range records {
		if strings.TrimSpace(fmt.Sprint(record["host"])) == "" {
			record["host"] = host
		}
	}
	return writeRecords(w, records)
}
