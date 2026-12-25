package collector

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

const maxUnifiedLogOutputBytes = 64 << 20

// parseUnifiedLog converts macOS `log show --style json` output into the
// repository's normalized JSONL record shape while retaining every source field.
func parseUnifiedLog(data []byte) ([]Record, error) {
	if len(data) > maxUnifiedLogOutputBytes {
		return nil, fmt.Errorf("macOS unified log output exceeds %d MiB", maxUnifiedLogOutputBytes>>20)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return []Record{}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("decode macOS unified log JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("unexpected trailing JSON value in macOS unified log output")
		}
		return nil, fmt.Errorf("trailing macOS unified log data: %w", err)
	}

	var items []any
	switch root := value.(type) {
	case []any:
		items = root
	case map[string]any:
		for _, key := range []string{"events", "records", "logs", "data"} {
			if nested, ok := root[key].([]any); ok {
				items = nested
				break
			}
		}
		if items == nil {
			items = []any{root}
		}
	default:
		return nil, fmt.Errorf("macOS unified log JSON must contain an object or array")
	}

	records := make([]Record, 0, len(items))
	for index, item := range items {
		fields, ok := item.(map[string]any)
		if !ok {
			if item == nil {
				continue
			}
			return nil, fmt.Errorf("macOS unified log entry %d is not an object", index+1)
		}
		record := Record{
			"source":          "macos-unified-log",
			"raw_unified_log": fields,
		}
		copyAlias := func(target string, names ...string) {
			for _, name := range names {
				if v, exists := fields[name]; exists && v != nil && strings.TrimSpace(fmt.Sprint(v)) != "" {
					record[target] = v
					return
				}
			}
		}
		copyAlias("timestamp", "timestamp", "date")
		copyAlias("message", "eventMessage", "message", "composedMessage")
		copyAlias("level", "eventType", "messageType")
		copyAlias("provider", "sender", "subsystem", "process")
		copyAlias("host", "host", "hostname")
		copyAlias("event_id", "activityIdentifier", "eventID")
		copyAlias("pid", "processID", "processId")
		copyAlias("process", "processImagePath", "process")
		copyAlias("image", "processImagePath")
		copyAlias("user", "userID", "userId")
		copyAlias("subsystem", "subsystem")
		copyAlias("category", "category")
		copyAlias("sender_image", "senderImagePath")
		records = append(records, record)
	}
	return records, nil
}

// unifiedLogDuration emits the compact interval syntax accepted by macOS `log show`.
func unifiedLogDuration(d time.Duration) string {
	if d <= 0 {
		return "1s"
	}
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", d/time.Hour)
	}
	if d%time.Minute == 0 {
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	seconds := int64(d / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	return fmt.Sprintf("%ds", seconds)
}
