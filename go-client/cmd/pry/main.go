package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/example/pry/go-client/pkg/engine"
	"github.com/example/pry/go-client/pkg/llm"
	reversepkg "github.com/example/pry/go-client/pkg/reverse"
	reportpkg "github.com/example/pry/go-client/pkg/report"
	"github.com/example/pry/go-client/pkg/sandbox"
	"github.com/example/pry/go-client/pkg/workbench"
)

func main() {
	proto := flag.String("protocol", "http2", "protocol name")
	version := flag.String("version", "0.9", "protocol version")
	maxPayload := flag.Uint("max-payload", 1024, "max payload bytes")
	interactionsFile := flag.String("interactions", "", "path to interactions JSON")
	samplesFile := flag.String("samples", "", "path to sandbox samples JSON")
	llmEndpoint := flag.String("llm", "", "optional LLM endpoint for naming new categories")
	featuresPath := flag.String("features", "", "path to the feature store JSON file")
	reverseFile := flag.String("reverse", "", "path to a binary to feed the reverse pipeline")
	reportPath := flag.String("report", "", "write a red-team Markdown report to this path")
	batchDir := flag.String("batch", "", "directory of interactions JSON files to scan in one pass")
	rulesDir := flag.String("rules", "rules", "path to the threat-intel rules directory (ATT&CK + C2 behavior)")
	modelsDir := flag.String("models", "models", "path to the protocol model directory (RFC state machines)")
	modelSamplesDir := flag.String("model-samples", "examples/model_scans", "directory of per-protocol anomaly interaction sets (auto-loaded by the workbench when a model is selected)")
	binsDir := flag.String("bins", "examples/bins", "directory of real binary samples the Virtual Lab tray auto-loads")
	usersPath := flag.String("users", "users.json", "path to the operator account store (workbench registration / login)")
	port := flag.String("port", "5678", "local workbench port (loopback)")
	serve := flag.Bool("serve", false, "start the Pry engine then open the local workbench")
	demo := flag.Bool("demo", false, "run the one-shot built-in demo scan and exit (legacy double-click behavior)")
	flag.Parse()

	hasWork := *reverseFile != "" || *batchDir != "" || *samplesFile != "" || *interactionsFile != "" || *reportPath != ""

	if *serve || (!hasWork && !*demo) {
		runServe(*proto, *version, *maxPayload, *llmEndpoint, resolveNearbyDir(*featuresPath), resolveNearbyDir(*rulesDir), resolveNearbyDir(*modelsDir), resolveNearbyDir(*modelSamplesDir), resolveNearbyDir(*binsDir), *usersPath, *port)
		return
	}

	if *reverseFile != "" {
		runReverse(*reverseFile, *featuresPath)
		return
	}

	if *batchDir != "" {
		runBatch(*proto, *version, *maxPayload, *batchDir, *reportPath)
		return
	}

	if *samplesFile != "" {
		runSandbox(*proto, *version, *maxPayload, *samplesFile, *llmEndpoint)
		return
	}

	interactions, err := loadInteractions(*interactionsFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}

	report, err := engine.RunScan(*proto, *version, uint32(*maxPayload), interactions)
	if err != nil {
		fmt.Fprintln(os.Stderr, "engine:", err)
		os.Exit(1)
	}

	out, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "marshal:", err)
		os.Exit(1)
	}

	if *llmEndpoint != "" && report.TriggeredCount > 0 {
		summary, err := llm.Summarize(*llmEndpoint, report)
		if err == nil && summary != "" {
			fmt.Fprintln(os.Stderr, "llm summary:", summary)
		}
	}

	if *reportPath != "" {
		if err := exportReport(*reportPath, *proto, report, nil, nil); err != nil {
			fmt.Fprintln(os.Stderr, "report:", err)
			os.Exit(1)
		}
	}

	os.Stdout.Write(out)
	os.Stdout.WriteString("\n")
}

func loadInteractions(path string) ([]engine.Interaction, error) {
	if path == "" {
		return sampleInteractions(), nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []engine.Interaction
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func runSandbox(protocol, version string, maxPayload uint, samplesFile, llmEndpoint string) {
	raw, err := os.ReadFile(samplesFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "samples:", err)
		os.Exit(1)
	}
	var samples []sandbox.Sample
	if err := json.Unmarshal(raw, &samples); err != nil {
		fmt.Fprintln(os.Stderr, "samples parse:", err)
		os.Exit(1)
	}
	report, err := sandbox.Run(protocol, version, uint32(maxPayload), sandbox.StrictPolicy(), sandbox.DefaultDeception(), samples)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sandbox:", err)
		os.Exit(1)
	}
	out, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "marshal:", err)
		os.Exit(1)
	}
	if llmEndpoint != "" {
		fmt.Fprintf(os.Stderr, "sandbox: %d probes evaded, anomaly classes: %v\n", report.ProbesEvaded, report.AnomalySummary)
	}
	os.Stdout.Write(out)
	os.Stdout.WriteString("\n")
}

func optionalDir(p string) string {
	if p == "" {
		return ""
	}
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return ""
}

func runServe(protocol, version string, maxPayload uint, llmEndpoint, featuresPath, rulesDir, modelsDir, modelSamplesDir, binsDir, usersPath, port string) {
	warmup, err := engine.RunScan(protocol, version, uint32(maxPayload), sampleInteractions())
	if err != nil {
		fmt.Fprintln(os.Stderr, "engine warmup failed, aborting workbench:", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "engine ready: %d interactions, %d triggered\n", warmup.Tested, warmup.TriggeredCount)

	srv := &workbench.Server{
		Protocol:        protocol,
		Version:         version,
		MaxPayload:      uint32(maxPayload),
		FeaturePath:     optionalDir(featuresPath),
		RulesDir:        optionalDir(rulesDir),
		ModelsDir:       optionalDir(modelsDir),
		ModelSamplesDir: optionalDir(modelSamplesDir),
		BinsDir:         optionalDir(binsDir),
		UsersPath:       usersPath,
		Port:            port,
	}
	url, err := srv.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "workbench:", err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "workbench listening at", url)
	select {}
}

func resolveNearbyDir(p string) string {
	if p == "" {
		return ""
	}
	if filepath.IsAbs(p) {
		return p
	}
	if _, err := os.Stat(p); err == nil {
		return p
	}
	if exe, err := os.Executable(); err == nil {
		alt := filepath.Join(filepath.Dir(exe), p)
		if _, err := os.Stat(alt); err == nil {
			return alt
		}
		alt2 := filepath.Join(filepath.Dir(filepath.Dir(exe)), p)
		if _, err := os.Stat(alt2); err == nil {
			return alt2
		}
	}
	return p
}

func runReverse(binPath, featuresPath string) {
	raw, err := os.ReadFile(binPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "reverse:", err)
		os.Exit(1)
	}
	report, err := reversepkg.FromBytes(raw)
	if err != nil {
		fmt.Fprintln(os.Stderr, "reverse:", err)
		os.Exit(1)
	}
	out, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "marshal:", err)
		os.Exit(1)
	}
	os.Stdout.Write(out)
	os.Stdout.WriteString("\n")

	if len(report.UnknownFeatures) > 0 {
		fmt.Fprintf(os.Stderr, "reverse: %d unknown features captured\n", len(report.UnknownFeatures))
		if featuresPath != "" {
			store := reversepkg.LoadStore(featuresPath)
			added, err := store.Archive(string(out), binPath, featuresPath)
			if err != nil {
				fmt.Fprintln(os.Stderr, "feature archive:", err)
			} else {
				fmt.Fprintf(os.Stderr, "feature archive: stored %d new features\n", len(added))
			}
		}
	}
}

func runBatch(protocol, version string, maxPayload uint, dir, reportPath string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "batch:", err)
		os.Exit(1)
	}
	type batchResult struct {
		Source string
		Report *engine.Report
	}
	var results []batchResult
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var interactions []engine.Interaction
		if err := json.Unmarshal(raw, &interactions); err != nil {
			fmt.Fprintf(os.Stderr, "batch skip %s: %v\n", e.Name(), err)
			continue
		}
		rep, err := engine.RunScan(protocol, version, uint32(maxPayload), interactions)
		if err != nil {
			fmt.Fprintf(os.Stderr, "batch skip %s: %v\n", e.Name(), err)
			continue
		}
		results = append(results, batchResult{e.Name(), rep})
		fmt.Fprintf(os.Stderr, "batch %s: tested %d, triggered %d\n", e.Name(), rep.Tested, rep.TriggeredCount)
	}
	if reportPath != "" && len(results) > 0 {
		var sb strings.Builder
		sb.WriteString("# Pry Batch Scan Report\n\n")
		sb.WriteString(fmt.Sprintf("- Protocol: %s\n- Files scanned: %d\n\n", protocol, len(results)))
		for _, r := range results {
			sb.WriteString(fmt.Sprintf("## %s\n\n", r.Source))
			sb.WriteString(fmt.Sprintf("- Tested: %d · Triggered: %d\n\n", r.Report.Tested, r.Report.TriggeredCount))
			for _, t := range r.Report.Triggered {
				sb.WriteString(fmt.Sprintf("### Interaction %d\n", t.InteractionID))
				for _, f := range t.Findings {
					for _, a := range f.Anomalies {
						sb.WriteString(fmt.Sprintf("- step %d · %s · %s · %s\n", a.StepIndex, a.Class, a.Severity, a.Detail))
					}
				}
				sb.WriteString("\n")
			}
		}
		sb.WriteString("---\n*Generated by Pry.*\n")
		if err := os.WriteFile(reportPath, []byte(sb.String()), 0644); err != nil {
			fmt.Fprintln(os.Stderr, "report write:", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "batch report written to %s\n", reportPath)
	}
	if len(results) == 0 {
		fmt.Fprintln(os.Stderr, "batch: no valid interaction files found in", dir)
	}
}

func exportReport(path, protocol string, scan *engine.Report, sbx *sandbox.Report, rev *reversepkg.Report) error {
	bundle := &reportpkg.Bundle{
		Protocol:  protocol,
		Scan:      scan,
		Sandbox:   sbx,
		Reverse:   rev,
		Generated: time.Now(),
	}
	return os.WriteFile(path, []byte(bundle.Markdown()), 0644)
}

func sampleInteractions() []engine.Interaction {
	seed := []engine.Interaction{{
		ID: 1,
		Steps: []engine.Step{{
			Actor: "client", RefID: 10, Payload: "GET /",
		}, {
			Actor: "server", RefID: 11,
		}, {
			Actor: "client", RefID: 12,
		}},
	}}
	bad := []engine.Interaction{
		{ID: 2, Steps: []engine.Step{{Actor: "client", RefID: 99}}},
	}
	oversized := []engine.Interaction{
		{ID: 3, Steps: []engine.Step{{Actor: "client", RefID: 10, Payload: strings.Repeat("x", 4096)}}},
	}
	return append(seed, append(bad, oversized...)...)
}
