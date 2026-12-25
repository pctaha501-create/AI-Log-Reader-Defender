package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/pctaha501-create/AI-Log-Reader-Defender/internal/analysis"
	"github.com/pctaha501-create/AI-Log-Reader-Defender/internal/collector"
	"github.com/pctaha501-create/AI-Log-Reader-Defender/internal/dashboard"
	"github.com/pctaha501-create/AI-Log-Reader-Defender/internal/ingest"
)

const version = "0.7.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version":
		fmt.Printf("AI Log Reader & Defender %s (%s)\n", version, collector.Platform())
	case "analyze":
		runAnalyze(os.Args[2:])
	case "train":
		runTrain(os.Args[2:])
	case "collect":
		runCollect(os.Args[2:])
	case "listen":
		runListen(os.Args[2:])
	case "dashboard":
		runDashboard(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "AI Log Reader & Defender")
	fmt.Fprintln(os.Stderr, "Usage: ald <version|analyze|train|collect|listen|dashboard>")
	fmt.Fprintln(os.Stderr, "  analyze --input events.log [--format auto] [--baseline baseline.json] [--json]")
	fmt.Fprintln(os.Stderr, "  train --input trusted-events.log --output baseline.json [--format auto]")
	fmt.Fprintln(os.Stderr, "  collect --since 1h --out events.jsonl")
	fmt.Fprintln(os.Stderr, "  listen --addr 0.0.0.0:5514 --protocol udp --format syslog --allow 192.0.2.10,192.0.2.0/24 --out network.jsonl")
	fmt.Fprintln(os.Stderr, "  dashboard --input events.jsonl --addr 127.0.0.1:8080 [--refresh 1s] [--token <secret-for-remote-access>]")
}

func runAnalyze(args []string) {
	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	input := fs.String("input", "", "input log file (required)")
	format := fs.String("format", "auto", "input format: auto, jsonl, syslog, cef, leef, csv, or text")
	baselinePath := fs.String("baseline", "", "optional local behavioral baseline JSON")
	asJSON := fs.Bool("json", false, "print machine-readable JSON")
	_ = fs.Parse(args)
	if *input == "" {
		fmt.Fprintln(os.Stderr, "--input is required")
		os.Exit(2)
	}
	f, err := os.Open(*input)
	if err != nil {
		fatal(err)
	}
	defer f.Close()
	events, err := ingest.Read(f, *format)
	if err != nil {
		fatal(err)
	}
	var report = analysis.Analyze(events)
	if *baselinePath != "" {
		bf, err := os.Open(*baselinePath)
		if err != nil {
			fatal(err)
		}
		baseline, loadErr := analysis.LoadBaseline(bf)
		closeErr := bf.Close()
		if loadErr != nil {
			fatal(loadErr)
		}
		if closeErr != nil {
			fatal(closeErr)
		}
		report, err = analysis.AnalyzeWithBaseline(events, baseline)
		if err != nil {
			fatal(err)
		}
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fatal(err)
		}
		return
	}
	fmt.Printf("Analyzed %d events; %d findings\n", report.EventCount, len(report.Findings))
	if report.AIAnalysis != "" {
		fmt.Printf("\nOffline intelligence summary:\n%s\n", report.AIAnalysis)
	}
	for _, finding := range report.Findings {
		fmt.Printf("[%s] %s — %s\n  %s\n", finding.Severity, finding.RuleID, finding.Title, finding.Description)
		for _, evidence := range finding.Evidence {
			fmt.Printf("  evidence: %s\n", evidence)
		}
	}
}

func runTrain(args []string) {
	fs := flag.NewFlagSet("train", flag.ExitOnError)
	input := fs.String("input", "", "trusted historical log file (required)")
	output := fs.String("output", "baseline.json", "output baseline JSON file")
	format := fs.String("format", "auto", "input format: auto, jsonl, syslog, cef, leef, csv, or text")
	_ = fs.Parse(args)
	if *input == "" {
		fmt.Fprintln(os.Stderr, "--input is required")
		os.Exit(2)
	}
	in, err := os.Open(*input)
	if err != nil {
		fatal(err)
	}
	events, readErr := ingest.Read(in, *format)
	closeErr := in.Close()
	if readErr != nil {
		fatal(readErr)
	}
	if closeErr != nil {
		fatal(closeErr)
	}
	if len(events) == 0 {
		fatal(fmt.Errorf("no events found in training input"))
	}
	baseline := analysis.TrainBaseline(events)
	out, err := os.OpenFile(*output, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		fatal(err)
	}
	saveErr := analysis.SaveBaseline(out, baseline)
	closeErr = out.Close()
	if saveErr != nil {
		fatal(saveErr)
	}
	if closeErr != nil {
		fatal(closeErr)
	}
	fmt.Printf("Learned a local behavioral baseline from %d events and %d log sources; saved to %s\n", baseline.EventCount, len(baseline.ProviderCounts), *output)
	fmt.Println("Train only with representative logs from a known-good environment. Baseline novelty is a triage signal, not proof of an attack.")
}

func runCollect(args []string) {
	fs := flag.NewFlagSet("collect", flag.ExitOnError)
	since := fs.String("since", "1h", "look-back duration, for example 30m or 2h")
	out := fs.String("out", "events.jsonl", "output JSONL file")
	_ = fs.Parse(args)
	d, err := time.ParseDuration(*since)
	if err != nil || d <= 0 {
		fatal(fmt.Errorf("invalid --since duration: %q", *since))
	}
	count, err := collectAtomically(*out, d)
	if err != nil {
		fatal(err)
	}
	fmt.Printf("Collected %d records from %s into %s\n", count, collector.Platform(), *out)
}

// collectAtomically never truncates the previous output when collection fails.
func collectAtomically(path string, since time.Duration) (int, error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ald-collect-*.tmp")
	if err != nil {
		return 0, err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		cleanup()
		return 0, err
	}
	count, collectErr := collector.Collect(tmp, since)
	if collectErr == nil {
		collectErr = tmp.Sync()
	}
	closeErr := tmp.Close()
	if collectErr != nil {
		cleanup()
		return 0, collectErr
	}
	if closeErr != nil {
		cleanup()
		return 0, closeErr
	}

	// Windows does not replace an existing destination with os.Rename. Move
	// the old file aside first and restore it if installing the new file fails.
	backup := ""
	if _, statErr := os.Stat(path); statErr == nil {
		b, createErr := os.CreateTemp(dir, ".ald-collect-backup-*")
		if createErr != nil {
			cleanup()
			return 0, createErr
		}
		backup = b.Name()
		if closeErr := b.Close(); closeErr != nil {
			_ = os.Remove(backup)
			cleanup()
			return 0, closeErr
		}
		if removeErr := os.Remove(backup); removeErr != nil {
			cleanup()
			return 0, removeErr
		}
		if renameErr := os.Rename(path, backup); renameErr != nil {
			cleanup()
			return 0, renameErr
		}
	} else if !os.IsNotExist(statErr) {
		cleanup()
		return 0, statErr
	}
	if err := os.Rename(tmpName, path); err != nil {
		if backup != "" {
			_ = os.Rename(backup, path)
		}
		cleanup()
		return 0, err
	}
	if backup != "" {
		_ = os.Remove(backup)
	}
	return count, nil
}

func runListen(args []string) {
	fs := flag.NewFlagSet("listen", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:5514", "LAN address and port to listen on")
	protocol := fs.String("protocol", "udp", "transport: udp or tcp")
	format := fs.String("format", "syslog", "message format: syslog, cef, or leef")
	out := fs.String("out", "network-events.jsonl", "append received events to this JSONL file")
	allow := fs.String("allow", "", "optional comma-separated sender IPs/CIDRs; unmatched senders are dropped")
	_ = fs.Parse(args)
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		fatal(err)
	}
	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	fmt.Printf("Listening for %s/%s on %s; writing local events to %s (Ctrl+C to stop)\n", *protocol, *format, *addr, *out)
	var senders []string
	if strings.TrimSpace(*allow) != "" {
		senders = strings.Split(*allow, ",")
	}
	listenErr := collector.ListenNetworkWithAllowlist(ctx, f, *addr, *protocol, *format, senders, os.Stderr)
	closeErr := f.Close()
	if listenErr != nil {
		fatal(listenErr)
	}
	if closeErr != nil {
		fatal(closeErr)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func runDashboard(args []string) {
	fs := flag.NewFlagSet("dashboard", flag.ExitOnError)
	input := fs.String("input", "events.jsonl", "local log file to monitor")
	addr := fs.String("addr", "127.0.0.1:8080", "dashboard listen address (non-loopback requires --token)")
	refresh := fs.Duration("refresh", time.Second, "file refresh interval (250ms to 1m)")
	token := fs.String("token", "", "bearer token required for non-loopback access (minimum 16 characters)")
	_ = fs.Parse(args)
	dash, err := dashboard.NewServer(*input, *refresh, *token, *addr, version)
	if err != nil {
		fatal(err)
	}
	defer dash.Close()
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		fatal(err)
	}
	server := &http.Server{Handler: dash.Handler(), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	fmt.Printf("AI Log Reader & Defender dashboard: http://%s/\n", listener.Addr().String())
	if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
		fatal(err)
	}
}
