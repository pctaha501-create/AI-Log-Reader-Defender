package ingest

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"strings"

	"github.com/pctaha501-create/AI-Log-Reader-Defender/internal/model"
)

var jsonRecordKeys = []string{"events", "records", "logs", "items", "results", "data"}

func readStructuredJSON(data []byte) ([]model.Event, bool, error) {
	var document any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&document); err != nil {
		return nil, false, nil
	}
	records := jsonRecords(document)
	if len(records) == 0 {
		return nil, false, nil
	}
	events := make([]model.Event, 0, len(records))
	for i, record := range records {
		object, ok := record.(map[string]any)
		if !ok {
			raw := map[string]any{"source": "json-structured", "message": fmt.Sprint(record), "raw_record": record, "record_index": i}
			events = append(events, normalize(raw))
			continue
		}
		raw := map[string]any{"source": "json-structured", "raw_record": object}
		flattenJSON(raw, "", object)
		applyCommonAliases(raw)
		events = append(events, normalize(raw))
	}
	return events, true, nil
}

func jsonRecords(value any) []any {
	switch v := value.(type) {
	case []any:
		return v
	case map[string]any:
		for _, key := range jsonRecordKeys {
			if child, ok := v[key]; ok {
				if records := jsonRecords(child); len(records) > 0 {
					return records
				}
			}
		}
		return []any{v}
	default:
		return nil
	}
}

func flattenJSON(dst map[string]any, prefix string, value any) {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			name := strings.ToLower(strings.TrimSpace(key))
			if name == "" {
				continue
			}
			path := name
			if prefix != "" {
				path = prefix + "." + name
			}
			flattenJSON(dst, path, child)
			if _, exists := dst[name]; !exists {
				if scalar, ok := scalarValue(child); ok {
					dst[name] = scalar
				}
			}
		}
	case []any:
		if prefix != "" {
			encoded, _ := json.Marshal(v)
			if _, exists := dst[prefix]; !exists {
				dst[prefix] = string(encoded)
			}
		}
	default:
		if prefix != "" {
			if scalar, ok := scalarValue(v); ok {
				dst[prefix] = scalar
			}
		}
	}
}

func scalarValue(v any) (any, bool) {
	switch v.(type) {
	case nil, map[string]any, []any:
		return nil, false
	default:
		return v, true
	}
}

// applyCommonAliases maps common vendor-neutral schemas (ECS, OpenTelemetry,
// Windows Event XML/JSON and common SIEM fields) onto the internal event model.
// Original keys remain untouched so source-specific evidence is not lost.
func applyCommonAliases(raw map[string]any) {
	aliases := map[string][]string{
		"timestamp":      {"@timestamp", "timestamp", "time", "event.created", "event.start", "event.ingested", "winlog.time_created", "timecreated.systemtime", "system.timecreated.systemtime", "systemtime", "timecreated", "date", "datetime", "event_time", "eventtime", "generated", "created_at", "occurred_at"},
		"event_id":       {"event.id", "event.code", "winlog.event_id", "system.eventid", "eventid", "event_code", "eventcode", "signature_id", "signatureid", "logid"},
		"provider":       {"winlog.provider_name", "event.provider", "system.provider.name", "provider.name", "providername", "source_name", "sourcename", "service", "application"},
		"host":           {"host.name", "observer.name", "system.computer", "computer", "hostname", "device_name", "devicename", "observername"},
		"user":           {"user.name", "user.target.name", "user.effective.name", "winlog.user.name", "username", "account_name", "accountname", "subjectusername", "targetusername", "principal"},
		"source_ip":      {"source.ip", "client.ip", "src.ip", "src_ip", "srcip", "sourceip", "remoteaddress", "client_ip", "clientip", "ipaddress"},
		"destination_ip": {"destination.ip", "server.ip", "dst.ip", "dst_ip", "dstip", "destinationip", "remote_ip", "server_ip"},
		"message":        {"event.original", "event.message", "renderinginfo.message", "eventmessage", "rendereddescription", "description", "msg", "message_text", "event_description"},
		"level":          {"log.level", "event.severity", "winlog.level", "severity", "priority", "log_level", "loglevel", "levelname"},
		// Keep actor and target identities separate. A single generic user field
		// is not sufficient for audit events where the initiator modifies another account.
		"actor_user":          {"user.name", "user.effective.name", "user.domain", "winlog.event_data.subjectusername", "subjectusername", "subject_user", "actor.name", "actor.user.name", "initiated_by", "initiator"},
		"target_user":         {"user.target.name", "winlog.event_data.targetusername", "targetusername", "target_user", "targetaccountname", "membername", "object_user"},
		"process_id":          {"process.pid", "process.entity_id", "processid", "newprocessid", "pid", "process_id"},
		"parent_process_id":   {"process.parent.pid", "parentprocessid", "creatorprocessid", "ppid", "parent_process_id"},
		"process_name":        {"process.name", "process.executable", "process.image", "newprocessname", "image", "executable", "processname"},
		"parent_process_name": {"process.parent.name", "process.parent.executable", "process.parent.image", "parentprocessname", "parentimage", "creatorprocessname"},
		"command_line":        {"process.command_line", "process.args", "commandline", "processcommandline", "cmdline"},
		"source_port":         {"source.port", "client.port", "src.port", "srcport", "src_port", "sourceport", "spt"},
		"destination_port":    {"destination.port", "server.port", "dst.port", "dstport", "dst_port", "destinationport", "dport", "dpt"},
		"protocol":            {"network.transport", "network.protocol", "protocol", "proto"},
		"action":              {"event.action", "event.type", "rule.name", "action", "act", "disposition"},
		"outcome":             {"event.outcome", "event.result", "outcome", "result", "status"},
		"resource":            {"cloud.resource.name", "resource.name", "resource_id", "resourceid", "objectname", "object_name", "targetresource"},
	}
	for target, keys := range aliases {
		if strings.TrimSpace(str(raw[target])) != "" {
			continue
		}
		for _, key := range keys {
			if value := raw[key]; value != nil && strings.TrimSpace(str(value)) != "" {
				raw[target] = value
				break
			}
		}
	}
}

type xmlLogNode struct {
	Name     string
	Attrs    map[string]string
	Text     string
	Children []xmlLogNode
}

func readStructuredXML(data []byte) ([]model.Event, bool, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var root xmlLogNode
	for {
		token, err := dec.Token()
		if err == io.EOF {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, fmt.Errorf("parse XML log: %w", err)
		}
		if start, ok := token.(xml.StartElement); ok {
			root, err = decodeXMLNode(dec, start)
			if err != nil {
				return nil, false, fmt.Errorf("parse XML log: %w", err)
			}
			break
		}
	}
	for {
		token, trailingErr := dec.Token()
		if trailingErr == io.EOF {
			break
		}
		if trailingErr != nil {
			return nil, false, fmt.Errorf("parse XML log after root: %w", trailingErr)
		}
		switch value := token.(type) {
		case xml.StartElement:
			return nil, false, fmt.Errorf("parse XML log: multiple root elements")
		case xml.CharData:
			if strings.TrimSpace(string(value)) != "" {
				return nil, false, fmt.Errorf("parse XML log: unexpected content after root element")
			}
		}
	}
	records := collectXMLRecords(root)
	if len(records) == 0 {
		records = []xmlLogNode{root}
	}
	events := make([]model.Event, 0, len(records))
	for i, record := range records {
		raw := map[string]any{"source": "xml-structured", "record_index": i, "raw_xml_element": record.Name}
		flattenXML(raw, "", record)
		applyCommonAliases(raw)
		events = append(events, normalize(raw))
	}
	return events, true, nil
}

func decodeXMLNode(dec *xml.Decoder, start xml.StartElement) (xmlLogNode, error) {
	node := xmlLogNode{Name: start.Name.Local, Attrs: map[string]string{}}
	for _, attr := range start.Attr {
		node.Attrs[strings.ToLower(attr.Name.Local)] = attr.Value
	}
	if strings.EqualFold(node.Name, "Data") && node.Attrs["name"] != "" {
		node.Name = node.Attrs["name"]
	}
	if strings.EqualFold(node.Name, "Provider") && node.Attrs["name"] != "" {
		node.Attrs["provider"] = node.Attrs["name"]
	}
	for {
		token, err := dec.Token()
		if err != nil {
			return node, err
		}
		switch value := token.(type) {
		case xml.StartElement:
			child, err := decodeXMLNode(dec, value)
			if err != nil {
				return node, err
			}
			node.Children = append(node.Children, child)
		case xml.CharData:
			node.Text += string(value)
		case xml.EndElement:
			return node, nil
		}
	}
}

func collectXMLRecords(node xmlLogNode) []xmlLogNode {
	switch strings.ToLower(node.Name) {
	case "event", "record", "entry", "log", "auditrecord", "securityevent":
		return []xmlLogNode{node}
	}
	var records []xmlLogNode
	for _, child := range node.Children {
		records = append(records, collectXMLRecords(child)...)
	}
	if len(records) > 0 {
		return records
	}
	if len(node.Children) > 0 {
		return node.Children
	}
	return []xmlLogNode{node}
}

func flattenXML(dst map[string]any, prefix string, node xmlLogNode) {
	path := strings.ToLower(node.Name)
	if prefix != "" {
		path = prefix + "." + path
	}
	for key, value := range node.Attrs {
		name := path + "." + key
		dst[name] = value
		if _, exists := dst[key]; !exists {
			dst[key] = value
		}
	}
	text := strings.TrimSpace(node.Text)
	if text != "" {
		dst[path] = text
		if _, exists := dst[strings.ToLower(node.Name)]; !exists {
			dst[strings.ToLower(node.Name)] = text
		}
	}
	for _, child := range node.Children {
		flattenXML(dst, path, child)
	}
}
