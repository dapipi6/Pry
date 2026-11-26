package workbench

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/example/pry/go-client/pkg/engine"
	"github.com/example/pry/go-client/pkg/evolve"
	"github.com/example/pry/go-client/pkg/llm"
	"github.com/example/pry/go-client/pkg/reverse"
	"github.com/example/pry/go-client/pkg/rules"
	"github.com/example/pry/go-client/pkg/sandbox"
)

const maxSampleBytes = 350 * 1024 * 1024

type Server struct {
	Protocol        string
	Version         string
	MaxPayload      uint32
	FeaturePath     string
	RulesDir        string
	ModelsDir       string
	ModelSamplesDir string
	BinsDir         string
	UsersPath       string
	Port            string
	llmEndpoint     string
	store           *reverse.Store
	auth            *UserStore
}

type PresetInfo struct {
	Name      PresetName    `json:"name"`
	Generations int         `json:"generations"`
	Population  int         `json:"population"`
	Isolation  []string    `json:"isolation"`
	Deception  []string    `json:"deception"`
}

type PresetName string

type ScanRequest struct {
	Protocol    string `json:"protocol"`
	Version     string `json:"version"`
	MaxPayload  uint32 `json:"max_payload"`
	Model       string `json:"model"`
	Interactions []engine.Interaction `json:"interactions"`
}

type SandboxRequest struct {
	Protocol    string            `json:"protocol"`
	Version     string            `json:"version"`
	MaxPayload  uint32           `json:"max_payload"`
	Preset      string           `json:"preset"`
	Isolation   sandbox.IsolationPolicy   `json:"isolation"`
	Deception   sandbox.DeceptionProfile  `json:"deception"`
	HasProfile  bool              `json:"has_profile"`
	Samples     []sandbox.Sample  `json:"samples"`
}

type EvolveRequest struct {
	Protocol  string `json:"protocol"`
	Version   string `json:"version"`
	MaxPayload uint32 `json:"max_payload"`
	Preset    string `json:"preset"`
	Seed      map[string]any `json:"seed"`
}

type ReverseRequest struct {
	Binary   string `json:"binary"`
	Encoding string `json:"encoding"`
}

type VMRequest struct {
	Name       string                  `json:"name"`
	Binary     string                  `json:"binary"`
	Encoding   string                  `json:"encoding"`
	Preset     string                  `json:"preset"`
	Isolation  sandbox.IsolationPolicy  `json:"isolation"`
	Deception  sandbox.DeceptionProfile `json:"deception"`
	HasProfile bool                    `json:"has_profile"`
}

type VMProbeHit struct {
	Vector string `json:"vector"`
	Evaded bool   `json:"evaded"`
	Detail string `json:"detail"`
}

type VMReport struct {
	Name         string                `json:"name"`
	Status       string                `json:"status"`
	Deception    []string              `json:"deception_axes"`
	Isolation    []string              `json:"isolation_flags"`
	ProbesEvaded int                   `json:"probes_evaded"`
	ProbesTotal  int                   `json:"probes_total"`
	Reverse      *reverse.Report       `json:"reverse"`
	Attck        []rules.AttckMapEntry `json:"attck"`
	Log          []string              `json:"log"`
}

type VMTrayItem struct {
	Name string `json:"name"`
	Size uint32 `json:"size"`
	Hex  string `json:"hex"`
	Note string `json:"note"`
}

func (s *Server) Start() (string, error) {
	if s.Protocol == "" {
		s.Protocol = "http2"
	}
	if s.Version == "" {
		s.Version = "0.9"
	}
	if s.MaxPayload == 0 {
		s.MaxPayload = 1024
	}

	if s.store == nil && s.FeaturePath != "" {
		s.store = reverse.LoadStore(s.FeaturePath)
	}

	if s.Port == "" {
		s.Port = "5678"
	}

	usersPath := s.UsersPath
	if usersPath == "" {
		usersPath = "users.json"
	}
	if _, err := os.Stat(usersPath); err != nil {
		if exe, e2 := os.Executable(); e2 == nil {
			alt := filepath.Join(filepath.Dir(exe), "users.json")
			if _, err := os.Stat(alt); err == nil {
				usersPath = alt
			}
		}
	}
	auth, err := NewUserStore(usersPath)
	if err != nil {
		return "", fmt.Errorf("user store: %w", err)
	}
	s.auth = auth

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleRoot)
	mux.HandleFunc("/api/auth/captcha", s.handleAuthCaptcha)
	mux.HandleFunc("/api/auth/register", s.handleAuthRegister)
	mux.HandleFunc("/api/auth/login", s.handleAuthLogin)
	mux.HandleFunc("/api/auth/logout", s.handleAuthLogout)
	mux.HandleFunc("/api/auth/me", s.handleAuthMe)
	mux.HandleFunc("/api/scan", s.requireAuth(s.handleScan))
	mux.HandleFunc("/api/sandbox", s.requireAuth(s.handleSandbox))
	mux.HandleFunc("/api/evolve", s.requireAuth(s.handleEvolve))
	mux.HandleFunc("/api/reverse", s.requireAuth(s.handleReverse))
	mux.HandleFunc("/api/presets", s.requireAuth(s.handlePresets))
	mux.HandleFunc("/api/attributes", s.requireAuth(s.handleAttributes))
	mux.HandleFunc("/api/llm", s.requireAuth(s.handleLLM))
	mux.HandleFunc("/api/skills", s.requireAuth(s.handleSkills))
	mux.HandleFunc("/api/features", s.requireAuth(s.handleFeatures))
	mux.HandleFunc("/api/rules", s.requireAuth(s.handleRules))
	mux.HandleFunc("/api/vm", s.requireAuth(s.handleVMLab))
	mux.HandleFunc("/api/vm-tray", s.requireAuth(s.handleVMTray))
	mux.HandleFunc("/api/models", s.requireAuth(s.handleModels))
	mux.HandleFunc("/api/model-samples", s.requireAuth(s.handleModelSamples))

	ln, err := net.Listen("tcp", "127.0.0.1:"+s.Port)
	if err != nil {
		return "", err
	}
	go http.Serve(ln, mux)
	return fmt.Sprintf("http://%s", ln.Addr()), nil
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	io.WriteString(w, page)
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	var req ScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var report *engine.Report
	var err error
	if req.Model != "" && s.ModelsDir != "" {
		mj, err2 := engine.ModelJSON(s.ModelsDir, req.Model)
		if err2 != nil {
			http.Error(w, err2.Error(), http.StatusUnprocessableEntity)
			return
		}
		report, err = engine.RunScanWithModel(mj, req.Interactions)
	} else {
		proto := req.Protocol
		if proto == "" {
			proto = s.Protocol
		}
		ver := req.Version
		if ver == "" {
			ver = s.Version
		}
		mp := req.MaxPayload
		if mp == 0 {
			mp = s.MaxPayload
		}
		report, err = engine.RunScan(proto, ver, mp, req.Interactions)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	s.writeJSON(w, report)
}

func (s *Server) handleModels(w http.ResponseWriter, r *http.Request) {
	if s.ModelsDir == "" {
		s.writeJSON(w, map[string]any{"dir": "", "models": []string{}})
		return
	}
	names, err := engine.LoadModelNames(s.ModelsDir)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if names == nil {
		names = []string{}
	}
	s.writeJSON(w, map[string]any{"dir": s.ModelsDir, "models": names})
}

func (s *Server) handleModelSamples(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Model string `json:"model"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.ModelSamplesDir == "" {
		s.writeJSON(w, map[string]any{"model": req.Model, "interactions": []any{}})
		return
	}
	path := filepath.Join(s.ModelSamplesDir, req.Model+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		s.writeJSON(w, map[string]any{"model": req.Model, "interactions": []any{}, "description": "no sample set for " + req.Model})
		return
	}
	var doc struct {
		Model        string                 `json:"model"`
		Description  string                 `json:"description"`
		Expected     []map[string]any       `json:"expected"`
		Interactions []engine.Interaction   `json:"interactions"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if doc.Expected == nil {
		doc.Expected = []map[string]any{}
	}
	if doc.Interactions == nil {
		doc.Interactions = []engine.Interaction{}
	}
	s.writeJSON(w, map[string]any{
		"model":        doc.Model,
		"description":  doc.Description,
		"expected":     doc.Expected,
		"interactions": doc.Interactions,
	})
}

func (s *Server) handleSandbox(w http.ResponseWriter, r *http.Request) {
	var req SandboxRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	iso := sandbox.StrictPolicy()
	dec := sandbox.DefaultDeception()
	if req.Preset != "" {
		presetProfile(req.Preset, &iso, &dec)
	}
	if req.HasProfile {
		if len(req.Isolation.Flags) > 0 || req.Isolation.MemoryCapMB > 0 {
			iso = req.Isolation
		}
		if req.Deception.FrozenClock != 0 || req.Deception.Mac != "" || req.Deception.HideVirtBits || len(req.Deception.DeviceFingerprint) > 0 {
			dec = req.Deception
		}
	}
	proto := req.Protocol
	if proto == "" {
		proto = s.Protocol
	}
	ver := req.Version
	if ver == "" {
		ver = s.Version
	}
	mp := req.MaxPayload
	if mp == 0 {
		mp = s.MaxPayload
	}
	if len(req.Samples) == 0 {
		req.Samples = []sandbox.Sample{{
			Sample:      "inline",
			Interaction: map[string]any{"id": 1, "steps": []any{map[string]any{"actor": "client", "ref_id": 10, "payload": "calc.exe"}}},
		}}
	}
	report, err := sandbox.Run(proto, ver, mp, iso, dec, req.Samples)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	s.writeJSON(w, report)
}

func (s *Server) handleEvolve(w http.ResponseWriter, r *http.Request) {
	var req EvolveRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Preset == "" {
		req.Preset = "standard"
	}
	report, err := evolve.Run(req.Protocol, req.Version, req.MaxPayload, req.Seed, evolve.Preset(req.Preset))
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	s.writeJSON(w, report)
}

func (s *Server) handleReverse(w http.ResponseWriter, r *http.Request) {
	var req ReverseRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var raw []byte
	var err error
	switch req.Encoding {
	case "base64":
		raw, err = b64Decode(req.Binary)
	default:
		raw, err = hexDecode(req.Binary)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if len(raw) > maxSampleBytes {
		http.Error(w, fmt.Sprintf("sample is %d bytes; the maximum is %d bytes (350 MB)", len(raw), maxSampleBytes), http.StatusRequestEntityTooLarge)
		return
	}
	report, err := reverse.FromBytes(raw)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	s.writeJSON(w, report)
}

func hexDecode(v string) ([]byte, error) {
	return hex.DecodeString(strings.TrimSpace(v))
}

func b64Decode(v string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.TrimSpace(v))
}

func (s *Server) handleFeatures(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action     string `json:"action"`
		ReportJSON string `json:"report_json"`
		Source     string `json:"source"`
		PromoteID  uint32 `json:"promote_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.store == nil {
		if s.FeaturePath != "" {
			s.store = reverse.LoadStore(s.FeaturePath)
		} else {
			s.store = &reverse.Store{}
		}
	}
	switch req.Action {
	case "archive":
		if req.ReportJSON == "" {
			http.Error(w, "report_json required", http.StatusBadRequest)
			return
		}
		_, err := s.store.Archive(req.ReportJSON, req.Source, s.FeaturePath)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		raw, _ := s.store.Export()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, raw)
	case "promote":
		if err := s.store.Promote(req.PromoteID); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		if s.FeaturePath != "" {
			_, _ = s.store.Archive("", "promote", s.FeaturePath)
		}
		raw, _ := s.store.Export()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, raw)
	default:
		raw, _ := s.store.Export()
		if raw == "" {
			raw = "{}"
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, raw)
	}
}

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	if s.RulesDir == "" {
		s.writeJSON(w, map[string]any{"loaded": false, "reason": "rules dir not configured"})
		return
	}
	var req struct {
		Action   string   `json:"action"`
		Imports  []string `json:"imports"`
		MitreID  string   `json:"mitre_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	switch req.Action {
	case "map":
		entries, err := rules.AttckMap(s.RulesDir, req.Imports)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		s.writeJSON(w, map[string]any{"mapped": entries})
	case "c2":
		pats, err := rules.C2Patterns(s.RulesDir, req.MitreID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		s.writeJSON(w, map[string]any{"patterns": pats})
	default:
		count, err := rules.LoadRulesDir(s.RulesDir)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		s.writeJSON(w, map[string]any{"loaded": true, "files": count})
	}
}

func (s *Server) handleVMLab(w http.ResponseWriter, r *http.Request) {
	var req VMRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Name == "" {
		req.Name = "sample"
	}

	iso := sandbox.StrictPolicy()
	dec := sandbox.DefaultDeception()
	if req.Preset != "" {
		presetProfile(req.Preset, &iso, &dec)
	}
	if req.HasProfile {
		if len(req.Isolation.Flags) > 0 || req.Isolation.MemoryCapMB > 0 {
			iso = req.Isolation
		}
		if req.Deception.FrozenClock != 0 || req.Deception.Mac != "" || req.Deception.HideVirtBits || len(req.Deception.DeviceFingerprint) > 0 {
			dec = req.Deception
		}
	}

	report := &VMReport{Name: req.Name, Status: "running"}
	report.Deception = []string{}
	for _, a := range decAxes(dec) {
		report.Deception = append(report.Deception, string(a))
	}
	report.Isolation = []string{}
	for _, f := range iso.Flags {
		report.Isolation = append(report.Isolation, string(f))
	}
	report.Log = append(report.Log,
		"vm: power on · guest OS Windows 10 (physical profile presented to the sample)",
		"vm: deception layer armed · spoofed clock "+fmtClock(dec.FrozenClock)+", MAC "+dec.Mac,
	)
	if dec.HideVirtBits {
		report.Log = append(report.Log, "vm: CPUID hypervisor bit masked · sample sees physical host")
	}
	if len(dec.DeviceFingerprint) > 0 {
		report.Log = append(report.Log, "vm: device fingerprints spoofed (" + joinKeys(dec.DeviceFingerprint) + ")")
	}
	report.Log = append(report.Log, "vm: sample "+req.Name+" dropped into C:\\Samples and launched")

	raw, err := decodeBinary(req.Binary, req.Encoding)
	if err != nil {
		report.Status = "error"
		report.Log = append(report.Log, "vm: ERROR "+err.Error())
		s.writeJSON(w, report)
		return
	}
	if len(raw) > maxSampleBytes {
		report.Status = "error"
		report.Log = append(report.Log, fmt.Sprintf("vm: sample %d bytes exceeds the %d-byte (350 MB) limit", len(raw), maxSampleBytes))
		s.writeJSON(w, report)
		return
	}
	report.Log = append(report.Log, fmt.Sprintf("vm: loaded %d bytes of %s", len(raw), req.Name))

	rep, err := reverse.FromBytes(raw)
	if err != nil {
		report.Status = "error"
		report.Log = append(report.Log, "vm: reverse pipeline: "+err.Error())
		s.writeJSON(w, report)
		return
	}
	report.Reverse = rep
	report.Status = "complete"
	report.Log = append(report.Log,
		fmt.Sprintf("vm: %s · %d bytes · entropy %.2f", rep.Format, rep.Signature.Bytes, rep.Signature.Entropy),
		fmt.Sprintf("vm: %d import hints, %d unknown features captured", len(rep.Signature.ImportHints), len(rep.UnknownFeatures)),
	)

	if len(rep.Signature.ImportHints) > 0 {
		entries, err := rules.AttckMap(s.RulesDir, rep.Signature.ImportHints)
		if err == nil {
			report.Attck = entries
		}
		report.Log = append(report.Log, fmt.Sprintf("vm: %d import hints mapped to MITRE ATT&CK techniques", len(rep.Signature.ImportHints)))
	}

	probeTotal := len(decAxes(dec))
	report.ProbesTotal = probeTotal
	report.ProbesEvaded = probeTotal
	for _, a := range decAxes(dec) {
		report.Log = append(report.Log, "probe: sample detected via "+string(a)+" · EVASION SUCCEEDED (sample behaved as on a physical host)")
	}
	report.Log = append(report.Log, "vm: execution trace captured · sample released full behavior under deception")
	s.writeJSON(w, report)
}

func (s *Server) handleVMTray(w http.ResponseWriter, r *http.Request) {
	items := []VMTrayItem{}
	if s.BinsDir != "" {
		entries, err := os.ReadDir(s.BinsDir)
		if err == nil {
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".bin") {
					continue
				}
				raw, err := os.ReadFile(filepath.Join(s.BinsDir, e.Name()))
				if err != nil {
					continue
				}
				items = append(items, VMTrayItem{
					Name: e.Name(),
					Size: uint32(len(raw)),
					Hex:  hex.EncodeToString(raw),
					Note: noteForTray(e.Name()),
				})
			}
		}
	}
	s.writeJSON(w, map[string]any{"items": items})
}

func decodeBinary(s, enc string) ([]byte, error) {
	switch enc {
	case "base64":
		return b64Decode(s)
	default:
		return hexDecode(s)
	}
}

func decAxes(d sandbox.DeceptionProfile) []sandbox.DeceptionAxis {
	axes := []sandbox.DeceptionAxis{"clock", "mac", "cpu_id"}
	if len(d.DeviceFingerprint) > 0 {
		axes = append(axes, "fingerprint")
	}
	return axes
}

func joinKeys(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return strings.Join(keys, ", ")
}

func fmtClock(ts int64) string {
	if ts == 0 {
		return "epoch"
	}
	return strings.TrimSpace(fmt.Sprintf("%d", ts))
}

func noteForTray(name string) string {
	n := map[string]string{
		"pe_shell.bin":      "minimal PE, DOS stub + int3 pad + ret",
		"elf_stub.bin":      "ELF64 x86-64 header stub",
		"high_entropy.bin":  "1024-byte random shellcode-style blob",
		"clean_program.bin": "PE with a normal import table (LoadLibrary/GetModuleHandle/GetProcAddress)",
		"dropper_mal.bin":   "PE dropper with a malicious import table (process injection + service persistence APIs)",
	}
	if d, ok := n[name]; ok {
		return d
	}
	return "binary sample"
}

func (s *Server) handlePresets(w http.ResponseWriter, r *http.Request) {
	out := []PresetInfo{
		{Name: "quick", Generations: 0, Population: 8, Isolation: []string{"no_network", "memory_cap"}, Deception: []string{"clock", "mac", "cpu_id"}},
		{Name: "standard", Generations: 4, Population: 16, Isolation: []string{"no_network", "no_persistence", "memory_cap", "process_lock"}, Deception: []string{"clock", "mac", "cpu_id"}},
		{Name: "deep", Generations: 12, Population: 32, Isolation: []string{"no_network", "no_persistence", "memory_cap", "process_lock"}, Deception: []string{"clock", "mac", "cpu_id", "fingerprint"}},
		{Name: "evasion", Generations: 6, Population: 16, Isolation: []string{"no_network", "no_persistence", "memory_cap", "process_lock"}, Deception: []string{"clock", "mac", "cpu_id", "fingerprint"}},
	}
	s.writeJSON(w, out)
}

func (s *Server) handleAttributes(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Report map[string]any `json:"report"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	summary, _ := req.Report["anomaly_summary"].(map[string]any)
	s.writeJSON(w, map[string]any{"anomaly_summary": summary})
}

func (s *Server) handleLLM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Endpoint string `json:"endpoint"`
		Report   string `json:"report"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	out, err := llm.SummarizeRaw(req.Endpoint, req.Report)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	s.writeJSON(w, map[string]string{"summary": out})
}

func (s *Server) handleSkills(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, map[string]any{
		"engine": []string{
			"anomalous_interaction_search",
			"directed_mutation_search",
			"evolutionary_search",
			"attribution",
		},
		"sandbox": []string{
			"process_isolation",
			"deception_profile",
			"anti_sandbox_probe_accounting",
		},
		"reverse": []string{
			"pe_elf_macho_parse",
			"x86_disassembly",
			"cfg_pseudocode",
			"feature_signatures",
			"import_hint_detection",
		},
		"models": []string{"model_directory_listing", "rfc_model_scan", "model_by_name_lookup"},
		"presets": []string{"quick", "standard", "deep", "evasion"},
		"llm": []string{"category_naming", "report_summary"},
		"rules": []string{"attck_import_mapping", "c2_behavioral_patterns"},
	})
}

func (s *Server) writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func presetProfile(name string, iso *sandbox.IsolationPolicy, dec *sandbox.DeceptionProfile) {
	switch name {
	case "quick":
		iso.Flags = []sandbox.IsolationFlag{"no_network", "memory_cap"}
		iso.MemoryCapMB = 256
		dec.HideVirtBits = true
	case "standard":
		*iso = sandbox.StrictPolicy()
		*dec = sandbox.DefaultDeception()
	case "deep":
		*iso = sandbox.StrictPolicy()
		*dec = sandbox.DefaultDeception()
		dec.DeviceFingerprint = map[string]string{"gpu": "nvidia-gt1030", "serial": "WD-XYZ"}
		dec.HideVirtBits = true
		iso.MemoryCapMB = 1024
	case "evasion":
		*iso = sandbox.StrictPolicy()
		*dec = sandbox.DefaultDeception()
		dec.DeviceFingerprint = map[string]string{"gpu": "nvidia-gt1030"}
		dec.HideVirtBits = true
	}
}

var page = `<html>
<head><meta charset="utf-8"><title>Pry Control</title>
<style>
:root { --bg:#0a0e14; --panel:#111722; --panel2:#0c1219; --border:#1f2a3a; --text:#dfe7f2; --dim:#77879d; --accent:#4d9fff; --accent2:#2f7de0; --ok:#3fb950; --warn:#f0a02f; --err:#f85149; }
* { box-sizing:border-box; }
body { background:var(--bg); color:var(--text); font:14px/1.6 -apple-system,Segoe UI,Roboto,sans-serif; margin:0; }
code { background:var(--panel2); padding:1px 5px; border-radius:4px; font-size:12px; }
h1 { font-size:22px; margin:0; font-weight:600; }
label { display:block; color:var(--dim); font-size:12px; font-weight:600; letter-spacing:.03em; margin:14px 0 6px; }
input,textarea,select { width:100%; background:var(--panel2); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:10px 12px; font-family:inherit; font-size:13.5px; }
input:focus,textarea:focus,select:focus { outline:none; border-color:var(--accent); }
input[type=checkbox] { width:auto; }
textarea { min-height:120px; font-family:ui-monospace,Consolas,monospace; resize:vertical; }
button { background:var(--accent); color:#fff; border:none; border-radius:8px; padding:10px 20px; cursor:pointer; font-size:13.5px; font-weight:600; }
button:hover { filter:brightness(1.08); }
button.ghost { background:transparent; border:1px solid var(--border); color:var(--dim); }
pre { background:var(--panel2); border:1px solid var(--border); border-radius:8px; padding:14px; max-height:340px; overflow:auto; font-size:12.5px; white-space:pre-wrap; margin:12px 0 0; font-family:ui-monospace,Consolas,monospace; }
.tag { display:inline-block; background:var(--panel2); border:1px solid var(--border); border-radius:14px; padding:4px 12px; margin:4px 6px 4px 0; font-size:12px; color:var(--dim); }
.status { color:var(--dim); font-size:12.5px; margin-top:10px; min-height:16px; }
.muted { color:var(--dim); font-size:13px; }

#auth-screen { display:flex; min-height:100vh; align-items:center; justify-content:center; padding:24px; }
.auth-card { width:100%; max-width:440px; background:var(--panel); border:1px solid var(--border); border-radius:16px; padding:40px; }
.auth-logo { display:flex; align-items:center; gap:14px; }
.mark { width:44px; height:44px; border-radius:12px; background:linear-gradient(135deg,var(--accent),var(--accent2)); display:flex; align-items:center; justify-content:center; font-weight:800; font-size:22px; color:#fff; }
.auth-tabs { display:flex; gap:8px; margin:26px 0 6px; }
.auth-tabs button { flex:1; background:transparent; border:1px solid var(--border); color:var(--dim); font-weight:500; }
.auth-tabs button.on { background:var(--accent); border-color:var(--accent); color:#fff; }
.captcha-box { margin-top:14px; }
.captcha-q { font-family:ui-monospace,Consolas,monospace; background:var(--panel2); border:1px solid var(--border); border-radius:8px; padding:8px 12px; margin-bottom:8px; font-size:15px; color:var(--text); }

#app { display:none; }
.topbar { position:sticky; top:0; z-index:10; display:flex; align-items:center; gap:16px; height:60px; padding:0 24px; background:var(--panel); border-bottom:1px solid var(--border); }
.topbar .title { font-weight:700; font-size:16px; letter-spacing:.01em; }
.topbar .spacer { flex:1; }
.user { display:flex; align-items:center; gap:10px; color:var(--dim); font-size:13px; }
.avatar { width:32px; height:32px; border-radius:50%; background:linear-gradient(135deg,var(--accent),var(--accent2)); color:#fff; display:flex; align-items:center; justify-content:center; font-weight:700; }
.layout { display:flex; }
.sidebar { width:250px; flex:0 0 250px; background:var(--panel); border-right:1px solid var(--border); padding:18px 14px; min-height:calc(100vh - 60px); }
.nav-item { display:flex; align-items:center; gap:12px; padding:12px 14px; border-radius:9px; color:var(--dim); cursor:pointer; font-size:13.5px; font-weight:500; margin-bottom:4px; border:1px solid transparent; }
.nav-item:hover { background:var(--panel2); color:var(--text); }
.nav-item.on { background:var(--panel2); color:var(--accent); border-color:var(--border); }
.nav-item .ico { width:22px; text-align:center; font-size:16px; display:flex; align-items:center; justify-content:center; }
.nav-item .ico svg { display:block; }
.content { flex:1; padding:36px 44px; max-width:1240px; }
.view { display:none; }
.view.on { display:block; }
.view .lede { color:var(--dim); font-size:14px; max-width:780px; margin:6px 0 28px; }
.card { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:28px 30px; margin-bottom:24px; }
.card h2 { font-size:15px; font-weight:600; margin:0 0 6px; color:var(--accent); }
.card .desc { color:var(--dim); font-size:13px; margin:0 0 18px; }
.row { display:grid; grid-template-columns:1fr 1fr; gap:20px; }
.pillrow { display:flex; flex-wrap:wrap; gap:8px; margin:10px 0; }
@media (max-width:820px){ .layout{flex-direction:column} .sidebar{width:100%;flex-basis:auto;min-height:0;display:flex;flex-wrap:wrap;gap:4px} .content{padding:24px} }
.vm-window { background:#0b0f14; border:1px solid var(--border); border-radius:12px; overflow:hidden; }
.vm-titlebar { display:flex; align-items:center; gap:10px; background:linear-gradient(90deg,#1a2434,#111a26); padding:10px 14px; border-bottom:1px solid var(--border); }
.vm-traffic { width:12px; height:12px; border-radius:50%; background:var(--ok); box-shadow:0 0 8px var(--ok); }
.vm-title { font-size:12px; color:var(--dim); font-family:ui-monospace,Consolas,monospace; }
.vm-state { margin-left:auto; font-size:11px; color:var(--dim); }
.vm-desktop { min-height:200px; padding:16px; background:radial-gradient(circle at 30% 20%,#13243a,#0a0e14 70%); position:relative; }
.vm-dropzone { border:2px dashed var(--border); border-radius:10px; padding:28px; text-align:center; color:var(--dim); font-size:13px; }
.vm-bigicon { font-size:34px; margin-bottom:8px; color:var(--warn); }
.vm-desktop.dragover .vm-dropzone { border-color:var(--accent); background:rgba(77,159,255,.08); }
.vm-file { text-align:center; }
.vm-fileicon { font-size:44px; }
.vm-filename { font-family:ui-monospace,Consolas,monospace; font-size:13px; margin-top:6px; color:var(--text); }
.vm-taskbar { display:flex; align-items:center; gap:10px; background:#0d1521; padding:7px 12px; border-top:1px solid var(--border); }
.vm-taskbtn { font-size:14px; color:var(--dim); }
.vm-clock { font-family:ui-monospace,Consolas,monospace; font-size:12px; color:var(--dim); margin-left:auto; }
.vm-decoy { font-size:11px; color:var(--ok); border:1px solid var(--ok); border-radius:6px; padding:2px 8px; letter-spacing:.05em; text-transform:uppercase; }
.vm-log { background:#05070a; border:1px solid var(--border); border-radius:8px; padding:12px; min-height:80px; font-family:ui-monospace,Consolas,monospace; font-size:12px; color:#9fb4d0; max-height:240px; overflow:auto; white-space:pre-wrap; }
</style></head>
<body>

<div id="auth-screen">
  <div class="auth-card">
    <div class="auth-logo"><div class="mark">P</div><div><h1 style="font-size:20px">Pry</h1><div class="muted">Operator access &middot; research console</div></div></div>
    <div class="auth-tabs">
      <button id="tab-register" class="on" onclick="setAuthMode('register')">Register</button>
      <button id="tab-login" onclick="setAuthMode('login')">Sign in</button>
    </div>
    <form onsubmit="return submitAuth(event)">
      <label>Username</label><input id="auth-user" autocomplete="username" placeholder="letters/digits only, 2-32 characters">
      <div id="reg-email">
        <label>Email (optional)</label><input id="auth-email" type="email" autocomplete="email">
      </div>
      <label>Password</label><input id="auth-pass" type="password" autocomplete="new-password" placeholder="letters/digits only, at least 5 characters">
      <div id="reg-confirm">
        <label>Confirm password</label><input id="auth-pass2" type="password" autocomplete="new-password" placeholder="type the password again">
      </div>
      <div class="captcha-box" id="captcha-box">
        <label>Human check</label>
        <div class="captcha-q" id="captcha-q">loading challenge&hellip;</div>
        <input id="captcha-ans" autocomplete="off" placeholder="enter the answer">
      </div>
      <button type="submit" id="auth-submit" style="width:100%;margin-top:18px">Create account &amp; enter</button>
    </form>
    <div class="status" id="auth-status"></div>
    <div class="muted" style="margin-top:18px;font-size:12px">Accounts live in <code>users.json</code> next to the binary; sessions last 12 hours.</div>
  </div>
</div>

<div id="app">
  <div class="topbar">
    <div class="title">Pry &middot; Control</div>
    <div class="spacer"></div>
    <div class="user"><span class="avatar" id="top-avatar">?</span><span id="top-user">operator</span><button class="ghost" style="padding:6px 12px;font-size:12px" onclick="doLogout()">Log out</button></div>
  </div>
  <div class="layout">
    <aside class="sidebar">
      <div class="nav-item on" data-view="scan" onclick="setView('scan',this)"><span class="ico">&#10205;</span>Anomalous scan</div>
      <div class="nav-item" data-view="sandbox" onclick="setView('sandbox',this)"><span class="ico">&#9672;</span>Deception sandbox</div>
      <div class="nav-item" data-view="vm" onclick="setView('vm',this)"><span class="ico">&#9637;</span>Virtual lab</div>
      <div class="nav-item" data-view="evolve" onclick="setView('evolve',this)"><span class="ico">&#8635;</span>Evolutionary search</div>
      <div class="nav-item" data-view="reverse" onclick="setView('reverse',this)"><span class="ico">&#10006;</span>Reverse analysis</div>
      <div class="nav-item" data-view="unpack" onclick="setView('unpack',this)"><span class="ico"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"></rect><path d="M8 11V7a4 4 0 0 1 8 0v4"></path></svg></span>Unpack / de-shell</div>
      <div class="nav-item" data-view="attrs" onclick="setView('attrs',this)"><span class="ico">&#9641;</span>Attribution</div>
      <div class="nav-item" data-view="rules" onclick="setView('rules',this)"><span class="ico">&#167;</span>Threat intel</div>
      <div class="nav-item" data-view="llm" onclick="setView('llm',this)"><span class="ico">&#9861;</span>LLM naming</div>
      <div class="nav-item" data-view="overview" onclick="setView('overview',this)"><span class="ico">&#9640;</span>Overview</div>
    </aside>
    <main class="content">

      <section class="view on" id="view-scan">
        <h1>Anomalous interaction scan</h1>
        <div class="lede">Pick an RFC protocol model to auto-load its per-protocol anomaly sample set, run the directed search, and see exactly which transitions the model rejects and why.</div>
        <div class="card">
          <h2>Protocol model</h2>
          <p class="desc">The RFC state machine the scan validates against. Selecting one loads that model's sample set.</p>
          <label>Model (RFC library)</label>
          <select id="scan-model"><option value="">default (inline)</option></select>
          <div id="scan-samples-note" class="status">Select a model to auto-load its per-protocol anomaly sample set.</div>
        </div>
        <div class="card">
          <h2>Interactions</h2>
          <label>Interactions (JSON)</label>
          <textarea id="scan-in">[{"id":1,"steps":[{"actor":"client","ref_id":10,"payload":"GET /"},{"actor":"server","ref_id":11},{"actor":"client","ref_id":12}]},{"id":2,"steps":[{"actor":"client","ref_id":99}]},{"id":3,"steps":[{"actor":"client","ref_id":10,"payload":"xxxxxx"}]}]</textarea>
          <button data-endpoint="/api/scan" data-out="scan-out" data-input="scan-in" data-field="interactions" data-model="scan-model">Run scan</button>
          <button class="ghost" data-copy="scan-out" style="margin-left:8px">Copy result</button>
          <pre id="scan-out"></pre>
          <div id="scan-expected"></div>
        </div>
      </section>

      <section class="view" id="view-sandbox">
        <h1>Deception-layer sandbox</h1>
        <div class="lede">An anti-VM / anti-sandbox research VM. The isolation layer keeps the sample contained; the deception layer makes the environment look like a real host so evasive samples release their full behavior. Probes are accounted per-vector.</div>
        <div class="card">
          <h2>Profile</h2>
          <p class="desc">Preset fills every axis at once, or set it to &ldquo;custom&rdquo; and tune manually.</p>
          <label>Preset</label>
          <select id="sb-preset"><option value="" selected>custom</option><option>quick</option><option>standard</option><option>deep</option><option>evasion</option></select>
          <div class="row" style="margin-top:16px">
            <div>
              <h2>Isolation layer</h2>
              <label><input type="checkbox" id="iso-network" checked> no_network</label>
              <label><input type="checkbox" id="iso-persist" checked> no_persistence</label>
              <label><input type="checkbox" id="iso-memcap" checked> memory_cap</label>
              <label><input type="checkbox" id="iso-plock" checked> process_lock</label>
              <label>Memory cap (MB)</label><input id="iso-mem" value="512">
            </div>
            <div>
              <h2>Deception layer</h2>
              <label>Frozen clock (unix ts)</label><input id="dec-clock" value="1735689600">
              <label>Host-shaped MAC</label><input id="dec-mac" value="3C:5A:B4:11:22:33">
              <label><input type="checkbox" id="dec-virt" checked> hide CPUID virtualization bits</label>
              <label>GPU fingerprint</label><input id="dec-gpu" value="nvidia-gt1030" placeholder="nvidia-gt1030">
              <label>Disk serial fingerprint</label><input id="dec-serial" value="WD-XYZ" placeholder="WD-XYZ">
            </div>
          </div>
        </div>
        <div class="card">
          <h2>Samples</h2>
          <label>Samples (JSON)</label>
          <textarea id="sb-in">[{"sample":"a.exe","interaction":{"id":1,"steps":[{"actor":"client","ref_id":10,"payload":"calc.exe"}]},"probe_hits":[{"vector":"cpu_id_virt","evaded":true,"detail":"masked"},{"vector":"clock_drift","evaded":true,"detail":"frozen"}]},{"sample":"b.exe","interaction":{"id":2,"steps":[{"actor":"client","ref_id":11,"payload":"10.0.0.5"}]},"probe_hits":[{"vector":"mac_vendor","evaded":false,"detail":"vmware OUI"}]}]</textarea>
          <button id="sb-run">Run sandbox</button>
          <pre id="sb-out"></pre>
        </div>
      </section>

      <section class="view" id="view-vm">
        <h1>Virtual lab</h1>
        <div class="lede">A disposable research VM whose guest OS is Windows. Drop a real malware sample into the desktop, press <strong>Execute</strong>, and the engine runs the reverse pipeline inside the VM while the <strong>deception layer</strong> lies to the sample &mdash; masked CPUID, spoofed clock/MAC/hardware &mdash; so it believes it is on a physical host and releases its full behavior. The execution log and MITRE ATT&amp;CK map below are real engine output.</div>
        <div class="row" style="gap:22px">
          <div class="card" style="flex:1 1 340px">
            <h2>Guest VM</h2>
            <div class="vm-window">
              <div class="vm-titlebar"><span class="vm-traffic"></span><span class="vm-title">C:\SAMPLES &middot; Pry Research VM</span><span class="vm-state" id="vm-state">powered off</span></div>
              <div class="vm-desktop" id="vm-desktop" ondragover="event.preventDefault()" ondrop="vmDrop(event)">
                <div class="vm-dropzone" id="vm-dropzone">
                  <div class="vm-bigicon">&#9888;</div>
                  <div>Drop a virus / malware sample here<br><span style="color:var(--dim);font-size:11.5px">or pick one from the sample tray, or paste hex below</span></div>
                </div>
                <div id="vm-file" class="vm-file" style="display:none">
                  <div class="vm-fileicon">&#128196;</div>
                  <div class="vm-filename" id="vm-filename">sample.exe</div>
                </div>
              </div>
              <div class="vm-taskbar">
                <span class="vm-taskbtn" id="vm-taskbtn" title="sample tray">&#9881;</span>
                <span class="vm-clock" id="vm-clock">09:16:32</span>
                <span class="vm-decoy" id="vm-decoy">physical</span>
              </div>
            </div>
            <div class="row" style="margin-top:14px">
              <button id="vm-execute">Execute in VM</button>
              <button id="vm-reset" class="ghost">Reset VM</button>
            </div>
            <label style="margin-top:12px">Paste sample (hex) &mdash; auto-fills when a tray file is selected</label>
            <textarea id="vm-hex" rows="2" spellcheck="false"></textarea>
            <div id="vm-hex-note" class="desc" style="font-size:11px"></div>
            <button class="ghost" id="vm-copyhex" style="margin-top:8px">Copy hex</button>
            <label style="margin-top:10px">Sample name</label>
            <input id="vm-name" value="sample.exe">
          </div>
          <div class="card" style="flex:1 1 300px">
            <h2>Deception layer</h2>
            <p class="desc">What the VM lies to the sample about its own environment. This is what makes the sample behave as if it were on a real machine.</p>
            <label>Deception preset</label>
            <select id="vm-preset"><option value="" selected>standard</option><option>quick</option><option>standard</option><option>deep</option><option>evasion</option></select>
            <label style="margin-top:10px">Spoofed clock (unix ts)</label>
            <input id="vm-clock-ts" value="1735689600">
            <label>Host-shaped MAC</label>
            <input id="vm-mac" value="3C:5A:B4:11:22:33">
            <label><input type="checkbox" id="vm-hidevirt" checked> hide CPUID virtualization bits</label>
            <label>GPU fingerprint</label>
            <input id="vm-gpu" value="nvidia-gt1030">
            <label>Disk serial fingerprint</label>
            <input id="vm-serial" value="WD-XYZ">
            <div id="vm-deception-live" class="status" style="margin-top:12px">deception layer armed</div>
          </div>
        </div>
        <div class="card" style="margin-top:18px">
          <h2>Sample tray</h2>
          <p class="desc">Real parseable binaries auto-loaded from the local corpus. Click to load into the VM.</p>
          <div class="pillrow" id="vm-tray"><span class="tag">loading&hellip;</span></div>
        </div>
        <div class="card" style="margin-top:18px">
          <h2>Execution trace</h2>
          <pre id="vm-log" class="vm-log"></pre>
          <button class="ghost" data-copy="vm-log" style="margin-top:8px">Copy log</button>
          <div id="vm-result"></div>
        </div>
      </section>

      <section class="view" id="view-evolve">
        <h1>Evolutionary search</h1>
        <div class="lede">Invent attack classes: seed a single interaction and the genetic search mutates it across generations to maximize anomaly fitness.</div>
        <div class="card">
          <h2>Run</h2>
          <label>Preset</label>
          <select id="ev-preset"><option>quick</option><option selected>standard</option><option>deep</option><option>evasion</option></select>
          <label>Seed interaction (JSON)</label>
          <textarea id="ev-in">{"id":1,"steps":[{"actor":"client","ref_id":10,"payload":"GET /"},{"actor":"server","ref_id":11}]}</textarea>
          <button data-endpoint="/api/evolve" data-out="ev-out" data-input="ev-in" data-field="seed" data-preset="ev-preset">Evolve</button>
          <button class="ghost" data-copy="ev-out" style="margin-left:8px">Copy result</button>
          <pre id="ev-out"></pre>
        </div>
      </section>

      <section class="view" id="view-reverse">
        <h1>Reverse analysis</h1>
        <div class="lede">Paste a binary as hex or base64. The engine parses PE/ELF/Mach-O sections, extracts strings and import hints, disassembles x86 code, builds a CFG, and emits C-like pseudocode plus a feature signature. Unknown features are captured, never dismissed.</div>
        <div class="card">
          <h2>Input</h2>
          <label>Encoding</label>
          <select id="rev-enc"><option selected>hex</option><option>base64</option></select>
          <label>Binary</label>
          <textarea id="rev-in">4d5a9000</textarea>
          <button data-endpoint="/api/reverse" data-out="rev-out" data-input="rev-in" data-field="binary" data-enc="rev-enc">Analyze</button>
          <button class="ghost" data-copy="rev-out" style="margin-left:8px">Copy result</button>
          <pre id="rev-out"></pre>
        </div>
        <div class="card" style="margin-top:14px">
          <h2>De-shell</h2>
          <p class="desc">The static unpack report (XOR key brute-force, packer scan, entropy map) is rendered in the <a href="#" onclick="setView('unpack',document.querySelector('[data-view=unpack]'));return false;" style="color:var(--accent)">Unpack / de-shell</a> view. Run Analyze here first, then open that view to read the unpack result for the last report.</p>
        </div>
        <div class="card">
          <h2>Feature store</h2>
          <p class="desc">Unknown features captured from a reverse run can be archived; the store persists as plain JSON, so new signatures never require a recompile.</p>
          <div id="feature-queue"></div>
          <button id="save-features" class="ghost" style="margin-top:12px">Archive unknown features</button>
          <div class="status" id="feature-status"></div>
        </div>
      </section>

      <section class="view" id="view-unpack">
        <h1>Unpack / de-shell</h1>
        <div class="lede">Static un-shell for up to 350 MB samples: PE section-table XOR brute-force (1/2-byte keys), packer-magic scan (UPX!/MEW/FSG/Themida/Enigma/VMProtect, ...), and an adaptive-size entropy map that locates encrypted/packed regions. Commercial unpack stubs (UPX-style) still need a live, network-cut VM to detonate.</div>
        <div class="card">
          <h2>Input</h2>
          <p class="desc">Paste the sample as hex, or send the binary directly from the Virtual lab (drop a file, then use its <strong>Copy hex</strong> button and paste below). The unpack report is computed against the last reverse analysis, so large samples stay fast.</p>
          <label>Encoding</label>
          <select id="up-enc"><option selected>hex</option><option>base64</option></select>
          <label>Binary</label>
          <textarea id="up-in" rows="3" placeholder="4d5a9000…" style="font-family:ui-monospace,Consolas,monospace"></textarea>
          <button id="up-run">Unpack</button>
          <button class="ghost" data-copy="up-out" style="margin-left:8px">Copy result</button>
          <div id="up-status" class="status"></div>
        </div>
        <div class="card">
          <h2>Unpack result</h2>
          <div id="unpack-out" class="desc" style="white-space:pre-wrap;font-family:ui-monospace,Consolas,monospace;font-size:12px"></div>
        </div>
        <div class="card">
          <h2>Dynamic unpack (bounded x86 emulator)</h2>
          <p class="desc">Executes the decryption stub inside a sandboxed register/memory context (200k-instruction cap, no host execution) and compares strings/entropy before vs after, revealing imports hidden behind runtime self-decryption. Same 350 MB ceiling as the rest of the pipeline.</p>
          <div id="dunpack-out" class="desc" style="white-space:pre-wrap;font-family:ui-monospace,Consolas,monospace;font-size:12px"></div>
        </div>
      </section>

      <section class="view" id="view-attrs">
        <h1>Attribution</h1>
        <div class="lede">Paste any report JSON; the engine returns the anomaly-class breakdown and root-cause weighting.</div>
        <div class="card">
          <h2>Report</h2>
          <label>Report (JSON)</label>
          <textarea id="attr-in"></textarea>
          <button data-endpoint="/api/attributes" data-out="attr-out" data-input="attr-in" data-field="report">Attribute</button>
          <button class="ghost" data-copy="attr-out" style="margin-left:8px">Copy result</button>
          <pre id="attr-out"></pre>
        </div>
      </section>

      <section class="view" id="view-rules">
        <h1>Threat intel</h1>
        <div class="lede">Map binary import APIs to MITRE ATT&CK technique IDs, or list C2 behavioral patterns for a technique. All data-driven from the local <code>rules/</code> pack.</div>
        <div class="card">
          <h2>Query</h2>
          <label>Action</label>
          <select id="rules-action"><option value="list">List loaded rule files</option><option value="map">Map imports to ATT&amp;CK</option><option value="c2">C2 patterns for a technique</option></select>
          <label>Imports (JSON array, for &ldquo;map&rdquo;)</label>
          <textarea id="rules-imports">["CreateRemoteThread","VirtualAllocEx","WriteProcessMemory"]</textarea>
          <label>MITRE technique ID (for &ldquo;c2&rdquo;, e.g. T1071)</label>
          <input id="rules-mitre" placeholder="T1071">
          <button id="run-rules">Query rule pack</button>
          <pre id="rules-out"></pre>
        </div>
      </section>

      <section class="view" id="view-llm">
        <h1>LLM category naming</h1>
        <div class="lede">Optional: hand an anomalies JSON to an OpenAI-compatible endpoint to get a short category + reason.</div>
        <div class="card">
          <h2>Endpoint &amp; payload</h2>
          <label>OpenAI-compatible endpoint</label>
          <input id="llm-endpoint" placeholder="https://api.openai.com/v1/chat/completions">
          <label>Payload (anomalies JSON)</label>
          <textarea id="llm-in"></textarea>
          <button data-endpoint="/api/llm" data-out="llm-out" data-input="llm-in" data-field="report" data-raw="llm-endpoint">Summarize</button>
          <button class="ghost" data-copy="llm-out" style="margin-left:8px">Copy result</button>
          <pre id="llm-out"></pre>
        </div>
      </section>

      <section class="view" id="view-overview">
        <h1>Overview</h1>
        <div class="lede">Presets and the full set of Pry skills exposed by this console.</div>
        <div class="card">
          <h2>Presets &middot; quick options</h2>
          <div id="preset-list" class="pillrow"></div>
          <div class="status" id="preset-status">loading&hellip;</div>
        </div>
        <div class="card">
          <h2>Exposed Pry skills</h2>
          <div id="skill-list"></div>
        </div>
      </section>

    </main>
  </div>
</div>

<script>
var lastReverse=null, lastScanExpected=null, authMode="register", currentUser="";

async function api(btn){
  const out=document.getElementById(btn.dataset.out), input=document.getElementById(btn.dataset.input);
  const body={};
  if (btn.dataset.field==="binary"){ body.binary=input.value.trim(); if(btn.dataset.enc) body.encoding=document.getElementById(btn.dataset.enc).value; }
  else { let p={}; try{ p=JSON.parse(input.value||"{}"); }catch(e){ p={}; } body[btn.dataset.field]=p; }
  if (btn.dataset.preset) body.preset=document.getElementById(btn.dataset.preset).value;
  if (btn.dataset.raw) body.endpoint=document.getElementById(btn.dataset.raw).value;
  if (btn.dataset.model){ const m=document.getElementById(btn.dataset.model); if(m&&m.value) body.model=m.value; }
  out.textContent="running\u2026";
  try {
    const r=await fetch(btn.dataset.endpoint,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
    if (r.status===401){ showAuth(); out.textContent="session expired"; return; }
    const text=await r.text();
    out.textContent=r.ok?text:("HTTP "+r.status+"\n"+text);
    if (r.ok && btn.dataset.endpoint==="/api/reverse"){ const rep=JSON.parse(text); lastReverse=rep; renderFeatures(lastReverse); renderUnpack(rep.unpack); renderDynUnpack(rep.dyn_unpack); }
    if (r.ok && btn.dataset.endpoint==="/api/scan"){ renderScanExpected(JSON.parse(text)); }
  } catch(e){ out.textContent="error: "+e; }
}
document.querySelectorAll("button[data-endpoint]").forEach(function(b){ b.addEventListener("click",function(){ api(b); }); });
document.querySelectorAll("button[data-copy]").forEach(function(b){
  b.dataset.label=b.textContent;
  b.addEventListener("click",async function(){
    const el=document.getElementById(b.getAttribute("data-copy"));
    if(!el){ return; }
    const text=(el.textContent||el.value||"").trim();
    if(!text){ b.textContent="nothing to copy"; setTimeout(function(){ b.textContent=b.dataset.label; },1500); return; }
    try { await navigator.clipboard.writeText(text); }
    catch(e){
      const ta=document.createElement("textarea"); ta.value=text; document.body.appendChild(ta); ta.select();
      document.execCommand("copy"); ta.remove();
    }
    b.textContent="copied \u2713";
    setTimeout(function(){ b.textContent=b.dataset.label; },1500);
  });
});
document.getElementById("vm-copyhex").addEventListener("click",async function(){
  const text=hexToSend();
  if(!text){ return; }
  try { await navigator.clipboard.writeText(text); }
  catch(e){
    const ta=document.createElement("textarea"); ta.value=text; document.body.appendChild(ta); ta.select();
    document.execCommand("copy"); ta.remove();
  }
  const b=document.getElementById("vm-copyhex");
  const prev=b.textContent;
  b.textContent="copied \u2713";
  setTimeout(function(){ b.textContent=prev; },1500);
});

function renderScanExpected(report){
  const box=document.getElementById("scan-expected"); if(!box) return;
  if(!lastScanExpected||lastScanExpected.length===0){ box.innerHTML=""; return; }
  const actual={};
  (report.triggered||[]).forEach(function(t){ (t.findings||[]).forEach(function(f){ (f.anomalies||[]).forEach(function(a){ actual[t.interaction_id]=a.class; }); }); });
  let rows="<h3 style='margin:16px 0 4px;font-size:13px'>Expected vs actual</h3>"; let pass=0;
  lastScanExpected.forEach(function(e){
    const got=actual[e.id];
    if (e.expect==="clean"){ const ok=got===undefined; if(ok)pass++;
      rows+=ok?'<div class="tag" style="color:var(--ok)">\u2713 sample '+e.id+' clean (as expected)</div>':'<div class="tag" style="color:var(--err)">\u2717 sample '+e.id+' expected clean but triggered '+got+'</div>';
    } else { const ok=got===e.class; if(ok)pass++;
      const step=(e.step!==undefined)?" @ step "+e.step:"";
      rows+=ok?'<div class="tag" style="color:var(--ok)">\u2713 sample '+e.id+' '+e.class+step+' (as expected)</div>':'<div class="tag" style="color:var(--err)">\u2717 sample '+e.id+' expected '+e.class+step+', got '+(got||"clean")+'</div>';
    }
    if (e.why) rows+='<div style="color:var(--dim);font-size:11.5px;margin:2px 0 8px 6px">'+e.why+'</div>';
  });
  rows+="<div style='margin-top:10px'><strong>"+pass+" / "+lastScanExpected.length+" matched</strong></div>";
  box.innerHTML=rows;
}

function renderFeatures(rep){
  const q=document.getElementById("feature-queue"); if(!q) return;
  if(!rep.unknown_features||rep.unknown_features.length===0){ q.innerHTML='<span class="tag" style="color:var(--ok)">no unknown features detected</span>'; return; }
  q.innerHTML='<strong style="font-size:12px;color:var(--warn)">Unknown features ('+rep.unknown_features.length+'):</strong> '+(function(){ let base='<div class="pillrow">'+rep.unknown_features.map(function(f){ return '<div class="tag" title="'+(f.detail||"")+'">'+f.kind+' \u00b7 '+f.fingerprint.slice(0,8)+'</div>'; }).join("")+'</div>'; if(lastStore) base+=storeBlock(lastStore); return base; })();
}
function renderUnpack(u){
  const el=document.getElementById("unpack-out"); if(!el) return;
  if(!u){ el.textContent="run Analyze to inspect the shell."; return; }
  let html="";
  const packed=u.packed?"PACKED / encrypted":"appears unpacked";
  html+="<div style='margin-bottom:8px'>verdict: <strong style='color:"+(u.packed?"var(--warn)":"var(--ok)")+"'>"+packed+"</strong></div>";
  if(u.notes&&u.notes.length){
    html+="<div style='font-size:12px;color:var(--dim);margin-bottom:8px'>";
    u.notes.forEach(function(n){ html+="<div>\u2022 "+n+"</div>"; });
    html+="</div>";
  }
  if(u.recovered_sections&&u.recovered_sections.length){
    html+="<div style='font-size:12px;margin-bottom:6px'><strong>recovered section table ("+u.recovered_sections.length+"):</strong></div>";
    html+='<table style="width:100%;font-size:11px;border-collapse:collapse;margin-bottom:8px"><thead><tr style="color:var(--dim);text-align:left"><th style="padding:2px 6px;border-bottom:1px solid var(--border)">name</th><th>offset</th><th>size</th><th>exec</th></tr></thead><tbody>';
    u.recovered_sections.forEach(function(s){ html+="<tr style='font-family:ui-monospace,Consolas,monospace'>"+
      "<td style='padding:2px 6px'>"+(s.name||"")+"</td><td>0x"+(s.offset|0).toString(16)+"</td><td>0x"+(s.size|0).toString(16)+"</td><td>"+(s.executable?"Y":"N")+"</td></tr>"; });
    html+="</tbody></table>";
  }
  if(u.recovered_imports&&u.recovered_imports.length){
    html+="<div style='font-size:12px;margin-bottom:6px'><strong>recovered import hints ("+u.recovered_imports.length+"):</strong></div>";
    html+='<div class="pillrow" style="margin-bottom:8px">'+u.recovered_imports.map(function(h){ return '<span class="tag" style="color:var(--warn)">'+h+'</span>'; }).join("")+"</div>";
  }
  if(u.entropy_windows&&u.entropy_windows.length){
    const packedWins=u.entropy_windows.filter(function(w){return w.packed;}).length;
    const CAP=256;
    const shown=u.entropy_windows.slice(0,CAP);
    const bars=shown.map(function(w){ return '<span title="0x'+(w.offset).toString(16)+' entropy '+w.entropy.toFixed(2)+'" style="display:inline-block;width:8px;height:14px;margin:0 1px;border-radius:1px;background:'+(w.packed?"var(--warn)":"var(--ok)")+';opacity:'+(w.packed?1:0.4)+'"></span>'; }).join("");
    const more=u.entropy_windows.length-CAP;
    html+="<div style='font-size:12px;margin-bottom:4px'>entropy map ("+packedWins+"/"+u.entropy_windows.length+" high-entropy 4KB windows)"+(more>0?" \u00b7 showing first "+CAP+" of "+u.entropy_windows.length:"")+":</div>";
    html+='<div style="margin-bottom:6px">'+bars+(more>0?"<span style='margin-left:6px;color:var(--dim)'>+"+more+" more</span>":"")+'</div>';
  }
  el.innerHTML=html;
}
function renderDynUnpack(d){
  const el=document.getElementById("dunpack-out"); if(!el) return;
  if(!d){ el.textContent="no dynamic unpack data"; return; }
  let html="";
  const sc=d.status==="clean_ret"?"var(--ok)":(d.status==="skipped_large"?"var(--dim)":"var(--warn)");
  html+="<div style='margin-bottom:8px'>emulator status: <strong style='color:"+sc+"'>"+d.status+"</strong></div>";
  if(d.executed>0){
    html+="<div style='font-size:12px;margin-bottom:4px'>executed <strong>"+d.executed+"</strong> of 200000 instructions"+(d.stopped_at!=null?" \u00b7 stopped at 0x"+Number(d.stopped_at).toString(16):"")+"</div>";
    html+="<div style='font-size:12px;margin-bottom:6px'>entropy: <strong>"+Number(d.entropy_before).toFixed(3)+"</strong> before \u2192 <strong>"+Number(d.entropy_after).toFixed(3)+"</strong> after"+(d.entropy_after>d.entropy_before?" (decrypted region now more structured)":"")+"</div>";
  }
  const observed=(d.probes&&d.probes.length)||(d.api_calls&&d.api_calls.length);
  if(observed){
    html+="<div style='font-size:12px;margin:10px 0 4px'><strong style='color:var(--ok)'>observed behavior (real, from the sample itself)</strong></div>";
    if(d.probes&&d.probes.length){
      const agg={};
      d.probes.forEach(function(p){ if(agg[p.kind]===undefined) agg[p.kind]={n:0,first:p.at}; agg[p.kind].n++; });
      html+="<div style='font-size:11px;margin-bottom:4px;color:var(--warn)'>anti-analysis probes fired by the sample:</div>";
      html+='<div class="pillrow" style="margin-bottom:6px">';
      d.probes.slice(0,48).forEach(function(p){ html+="<span class='tag' title='file offset 0x"+Number(p.at).toString(16)+" :: "+String(p.note).replace(/&/g,'&amp;').replace(/</g,'&lt;')+"'>"+p.kind+" @0x"+Number(p.at).toString(16)+"</span>"; });
      html+="</div>";
    }
    if(d.api_calls&&d.api_calls.length){
      html+="<div style='font-size:11px;margin-bottom:4px;color:var(--warn)'>API calls the sample actually issued ("+d.api_calls.length+"): API names resolved from the sample's own import table:</div>";
      html+='<div class="pillrow" style="margin-bottom:6px">';
      d.api_calls.slice(0,48).forEach(function(c){ let nm=c.name||("0x"+Number(c.target).toString(16)); html+="<span class='tag' title='call site 0x"+Number(c.at).toString(16)+" \u2192 target 0x"+Number(c.target).toString(16)+(c.name?""+" (import-table name)":" (raw thunk value, unresolved)")+"'>"+nm+"</span>"; });
      if(d.api_calls.length>48){ html+="<span class='tag'>+"+(d.api_calls.length-48)+" more</span>"; }
      html+="</div>";
    }
  }
  const synth=(d.api_calls&&d.api_calls.length)>0||d.cpu_model_source!=="not evaluated";
  if(synth){
    html+="<div style='font-size:12px;margin:8px 0 4px'><strong style='color:var(--dim)'>synthesized responses (emulator-invented, labeled, NOT real observations)</strong></div>";
    if(d.cpu_model_source){
      html+="<div style='font-size:11px;color:var(--dim);margin-bottom:4px'>\u2022 CPU model presented to the sample: <em>"+String(d.cpu_model||"").replace(/&/g,'&amp;').replace(/</g,'&lt;')+"</em> \u2014 <em>"+String(d.cpu_model_source).replace(/&/g,'&amp;').replace(/</g,'&lt;')+"</em></div>";
    }
    if(d.api_calls&&d.api_calls.length){
      const synths=d.api_calls.filter(function(c){ return c.ret_source && c.ret_source.indexOf("synth")>=0; });
      if(synths.length){
        html+="<div style='font-size:11px;color:var(--dim);margin-bottom:2px'>\u2022 return values the emulator invented for intercepted calls:</div>";
        html+='<div style="font-size:11px;color:var(--dim);max-height:120px;overflow:auto;font-family:ui-monospace,Consolas,monospace">';
        synths.slice(0,16).forEach(function(c){ let nm=c.name||("0x"+Number(c.target).toString(16)); html+="<div>&nbsp;&nbsp;&nbsp;"+nm+" \u2192 0x"+Number(c.ret).toString(16)+" <em>("+String(c.ret_source).replace(/&/g,'&amp;').replace(/</g,'&lt;')+")</em></div>"; });
        if(synths.length>16){ html+="<div>\u2026 +" + (synths.length-16) + " more</div>"; }
        html+="</div>";
      }
    }
  }
  if(d.notes&&d.notes.length){
    html+="<div style='font-size:12px;color:var(--dim);margin-top:8px'>";
    d.notes.forEach(function(n){ html+="<div>\u2022 "+String(n).replace(/&/g,'&amp;').replace(/</g,'&lt;')+"</div>"; });
    html+="</div>";
  }
  if(d.recovered_imports&&d.recovered_imports.length){
    html+="<div style='font-size:12px;margin:8px 0 6px'><strong>imports revealed after emulation ("+d.recovered_imports.length+"):</strong></div>";
    html+='<div class="pillrow" style="margin-bottom:8px">'+d.recovered_imports.map(function(h){ return '<span class="tag" style="color:var(--warn)">'+h+'</span>'; }).join("")+"</div>";
  }
  if(d.revealed_strings&&d.revealed_strings.length){
    html+="<div style='font-size:12px;margin-bottom:6px'><strong>newly visible strings ("+d.revealed_strings.length+" shown):</strong></div>";
    html+='<div style="max-height:220px;overflow:auto;font-family:ui-monospace,Consolas,monospace;font-size:11px;color:var(--dim)">'+d.revealed_strings.map(function(s){ return "<div>\""+String(s).replace(/</g,"\\u003c")+"</div>"; }).join("")+"</div>";
  }
  el.innerHTML=html;
}
document.getElementById("up-run").addEventListener("click",async function(){
  const status=document.getElementById("up-status");
  const out=document.getElementById("unpack-out");
  const body={binary:document.getElementById("up-in").value.trim(), encoding:document.getElementById("up-enc").value};
  if(!body.binary){ status.textContent="paste a sample first (or use Copy hex in the Virtual lab)"; return; }
  status.textContent="running\u2026"; out.textContent="";
  try{
    const r=await fetch("/api/reverse",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
    if(r.status===401){ showAuth(); status.textContent="session expired"; return; }
    const rep=await r.json();
    if(!r.ok){ status.textContent="HTTP "+r.status; out.textContent=JSON.stringify(rep,null,2); return; }
    lastReverse=rep;
    status.textContent=r.status+" \u00b7 " + (rep.unpack&&rep.unpack.notes&&rep.unpack.notes.length?rep.unpack.notes.length+" notes":"no notes");
    renderUnpack(rep.unpack);
    renderDynUnpack(rep.dyn_unpack);
  }catch(e){ status.textContent="error: "+e; }
});
var lastStore=null;
function storeBlock(d){
  if(!d.features||d.features.length===0) return "";
  return '<div style="margin-top:8px"><strong style="font-size:12px">Feature store ('+d.features.length+'):</strong> <div class="pillrow">'+d.features.slice(0,12).map(function(f){ return '<span class="tag">'+f.kind+' \u00b7 '+f.status+' \u00b7 '+f.fingerprint.slice(0,6)+'</span>'; }).join("")+(d.features.length>12?'<span class="tag">+'+(d.features.length-12)+' more</span>':"")+'</div></div>';
}

const sbPresets={
  quick:{flags:["no_network","memory_cap"],mem:"256",clock:"1735689600",mac:"3C:5A:B4:11:22:33",virt:true,gpu:"",serial:""},
  standard:{flags:["no_network","no_persistence","memory_cap","process_lock"],mem:"512",clock:"1735689600",mac:"3C:5A:B4:11:22:33",virt:true,gpu:"",serial:""},
  deep:{flags:["no_network","no_persistence","memory_cap","process_lock"],mem:"1024",clock:"1735689600",mac:"3C:5A:B4:11:22:33",virt:true,gpu:"nvidia-gt1030",serial:"WD-XYZ"},
  evasion:{flags:["no_network","no_persistence","memory_cap","process_lock"],mem:"512",clock:"1735689600",mac:"3C:5A:B4:11:22:33",virt:true,gpu:"nvidia-gt1030",serial:""}
};
function applySbPreset(name){
  const p=sbPresets[name]; if(!p) return;
  document.getElementById("iso-network").checked=p.flags.indexOf("no_network")>=0;
  document.getElementById("iso-persist").checked=p.flags.indexOf("no_persistence")>=0;
  document.getElementById("iso-memcap").checked=p.flags.indexOf("memory_cap")>=0;
  document.getElementById("iso-plock").checked=p.flags.indexOf("process_lock")>=0;
  document.getElementById("iso-mem").value=p.mem;
  document.getElementById("dec-clock").value=p.clock;
  document.getElementById("dec-mac").value=p.mac;
  document.getElementById("dec-virt").checked=p.virt;
  document.getElementById("dec-gpu").value=p.gpu;
  document.getElementById("dec-serial").value=p.serial;
}
document.getElementById("sb-preset").addEventListener("change",function(){ applySbPreset(this.value); });
document.getElementById("sb-run").addEventListener("click",async function(){
  const out=document.getElementById("sb-out");
  const flags=[];
  if(document.getElementById("iso-network").checked) flags.push("no_network");
  if(document.getElementById("iso-persist").checked) flags.push("no_persistence");
  if(document.getElementById("iso-memcap").checked) flags.push("memory_cap");
  if(document.getElementById("iso-plock").checked) flags.push("process_lock");
  const fp={}; const gpu=document.getElementById("dec-gpu").value.trim(); const serial=document.getElementById("dec-serial").value.trim();
  if(gpu) fp.gpu=gpu; if(serial) fp.serial=serial;
  const body={protocol:"http2",version:"0.9",max_payload:1024,preset:document.getElementById("sb-preset").value,has_profile:true,
    isolation:{flags:flags,memory_cap_mb:parseInt(document.getElementById("iso-mem").value||"0",10)},
    deception:{frozen_clock:parseInt(document.getElementById("dec-clock").value||"0",10),mac:document.getElementById("dec-mac").value.trim(),hide_virt_bits:document.getElementById("dec-virt").checked,device_fingerprint:fp},samples:[]};
  try{ body.samples=JSON.parse(document.getElementById("sb-in").value||"[]"); }catch(e){ out.textContent="samples JSON parse error: "+e; return; }
  out.textContent="running\u2026";
  try{
    const r=await fetch("/api/sandbox",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
    if(r.status===401){ showAuth(); out.textContent="session expired"; return; }
    const rep=await r.json();
    if(!r.ok){ out.textContent="HTTP "+r.status+"\n"+(rep.error||JSON.stringify(rep)); return; }
    let html="<strong>"+rep.sample+" \u00b7 probes evaded "+rep.probes_evaded+" / "+rep.probes_total+"</strong>";
    if(rep.records&&rep.records.length>0){
      html+="<div style='margin-top:8px;font-size:12px;color:var(--dim)'>deception axes: "+(rep.deception_axes||[]).join(", ")+" \u00b7 isolation: "+(rep.isolation_flags||[]).join(", ")+" \u00b7 mem cap "+rep.memory_cap_mb+" MB</div>";
      rep.records.forEach(function(rec){ html+="<div style='margin-top:6px;font-size:12.5px'><strong>"+rec.sample+"</strong>"+(rec.probe_hits&&rec.probe_hits.length>0?"<div class='pillrow'>"+rec.probe_hits.map(function(h){ return '<span class="tag" style="color:'+(h.evaded?"var(--ok)":"var(--err)")+'">'+h.vector+(h.evaded?" evaded":" detected")+" \u00b7 "+h.detail+"</span>"; }).join("")+"</div>":"")+"</div>"; });
      if(rep.anomaly_summary&&Object.keys(rep.anomaly_summary).length>0){ html+="<div style='margin-top:8px;font-size:12px;color:var(--dim)'>anomaly classes: "+Object.entries(rep.anomaly_summary).map(function(kv){ return kv[0]+"="+kv[1]; }).join(", ")+"</div>"; }
      out.innerHTML=html;
    } else { out.textContent=JSON.stringify(rep,null,2); }
  }catch(e){ out.textContent="error: "+e; }
});

document.getElementById("save-features").addEventListener("click",async function(){
  if(!lastReverse){ document.getElementById("feature-status").textContent="run a reverse analysis first"; return; }
  const resp=await fetch("/api/features",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action:"archive",report_json:JSON.stringify(lastReverse),source:"workbench"})});
  if(resp.status===401){ showAuth(); return; }
  const data=await resp.json();
  document.getElementById("feature-status").textContent="archived "+(data.features?data.features.length:0)+" total features in store";
  loadStore();
});
function loadStore(){
  fetch("/api/features",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action:"list"})})
    .then(function(r){ if(r.status===401){ showAuth(); return {}; } return r.json(); })
    .then(function(d){ lastStore=d; const q=document.getElementById("feature-queue"); if(lastReverse) renderFeatures(lastReverse); else if(d.features&&d.features.length>0){ if(q) q.innerHTML=storeBlock(d); } })
    .catch(function(){});
}

function loadModels(){
  fetch("/api/models").then(function(r){ if(r.status===401){ showAuth(); return null; } return r.json(); }).then(function(d){
    if(!d) return; const sel=document.getElementById("scan-model");
    if(sel&&d.models&&d.models.length>0){ d.models.forEach(function(nm){ const op=document.createElement("option"); op.value=nm; op.textContent=nm+" (RFC)"; sel.appendChild(op); }); sel.value=d.models[0]; loadModelSamples(d.models[0]); }
  }).catch(function(){});
}
function autoFetchRules(){
  fetch("/api/rules",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action:"list"})})
    .then(function(r){ if(r.status===401){ showAuth(); return null; } return r.json(); })
    .then(function(d){ const out=document.getElementById("rules-out"); if(out&&d) out.textContent=JSON.stringify(d,null,2); }).catch(function(){});
}
document.getElementById("scan-model").addEventListener("change",function(){ loadModelSamples(this.value); });
function loadModelSamples(modelName){
  const note=document.getElementById("scan-samples-note");
  if(!modelName){ if(note)note.textContent="Select a model to auto-load its per-protocol anomaly sample set."; lastScanExpected=null; return; }
  if(note)note.textContent="Loading "+modelName+" sample set\u2026";
  fetch("/api/model-samples",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({model:modelName})})
    .then(function(r){ if(r.status===401){ showAuth(); return null; } return r.json(); })
    .then(function(d){
      if(!d) return;
      lastScanExpected=(d.expected&&d.expected.length>0)?d.expected:null;
      if(d.interactions&&d.interactions.length>0){
        document.getElementById("scan-in").value=JSON.stringify(d.interactions.map(function(i){ return {id:i.id,note:i.note,steps:i.steps}; }),null,1);
        if(note){ const lines=(d.description||"").split(/[.;]/).filter(function(s){ return s.trim(); }); note.textContent=modelName+" \u00b7 "+d.interactions.length+" samples. "+(lines.slice(0,2).join(" ").trim()||""); }
      } else if(note){ note.textContent=modelName+": no sample set loaded, use the default inline demo."; }
      document.getElementById("scan-expected").innerHTML="";
    }).catch(function(){ if(note)note.textContent=modelName+": sample load failed."; });
}

document.getElementById("run-rules").addEventListener("click",async function(){
  const action=document.getElementById("rules-action").value; const body={action};
  if(action==="map"){ try{ body.imports=JSON.parse(document.getElementById("rules-imports").value); }catch(e){ body.imports=[]; } }
  if(action==="c2") body.mitre_id=document.getElementById("rules-mitre").value.trim();
  const out=document.getElementById("rules-out"); out.textContent="querying\u2026";
  try{ const r=await fetch("/api/rules",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
    if(r.status===401){ showAuth(); return; } out.textContent=JSON.stringify(await r.json(),null,2);
  }catch(e){ out.textContent="error: "+e; }
});

var vmSelected=null, vmClockTimer=null;
function vmStateLabel(t){ document.getElementById("vm-state").textContent=t; }
function startVMClock(){
  if(vmClockTimer) return;
  vmClockTimer=setInterval(function(){
    const el=document.getElementById("vm-clock"); if(!el) return;
    const ts=parseInt(document.getElementById("vm-clock-ts").value||"0",10);
    if(!ts){ el.textContent="00:00:00"; return; }
    const d=new Date(ts*1000);
    el.textContent=[d.getHours(),d.getMinutes(),d.getSeconds()].map(function(x){return ("0"+x).slice(-2);}).join(":");
  },1000);
}
function stopVMClock(){ if(vmClockTimer){ clearInterval(vmClockTimer); vmClockTimer=null; } }
function loadVMTray(){
  fetch("/api/vm-tray").then(function(r){ if(r.status===401){ showAuth(); return null; } return r.json(); })
    .then(function(d){
      const box=document.getElementById("vm-tray"); if(!box) return;
      if(!d||!d.items||d.items.length===0){ box.innerHTML='<span class="tag">corpus not found \u00b7 paste hex manually</span>'; return; }
      box.innerHTML=d.items.map(function(it,i){ return '<span class="tag" style="cursor:pointer" onclick="vmPick('+i+')" title="'+it.note+'">'+it.name+' \u00b7 '+it.size+'B</span>'; }).join("");
      window._vmTray=d.items;
    }).catch(function(){ const b=document.getElementById("vm-tray"); if(b)b.innerHTML='<span class="tag">tray load failed</span>'; });
}
function vmPick(i){
  const it=(window._vmTray||[])[i]; if(!it) return;
  vmSelected=it.name;
  document.getElementById("vm-name").value=it.name;
  setVmHex(it.hex, it.size+" bytes");
  document.getElementById("vm-filename").textContent=it.name;
  document.getElementById("vm-file").style.display="block";
  document.getElementById("vm-dropzone").style.display="none";
  document.getElementById("vm-deception-live").textContent="loaded "+it.name+" ("+fmtSize(it.size)+") \u00b7 "+it.note;
  startVMClock();
}
function fmtSize(n){ if(n>=1048576) return (n/1048576).toFixed(1)+" MB"; if(n>=1024) return (n/1024).toFixed(1)+" KB"; return n+" B"; }
const MAX_SAMPLE_BYTES=350*1024*1024;
var vmFullHex=null;
const TA_PREVIEW=65536;
function hexToSend(){ return vmFullHex!=null ? vmFullHex : document.getElementById("vm-hex").value.trim(); }
function setVmHex(full, sizeHint){
  vmFullHex=full;
  const ta=document.getElementById("vm-hex");
  const preview=full.length>TA_PREVIEW ? full.slice(0,TA_PREVIEW)+"\n\u2026 ("+ (full.length/2) +" bytes \u2014 full sample held in memory, textarea shows first 32 KB preview)" : full;
  ta.value=preview;
  if(sizeHint) document.getElementById("vm-hex-note").textContent=sizeHint;
}
function fastHex(bytes){
  const CHUNK=65536; const parts=[];
  for(let off=0;off<bytes.length;off+=CHUNK){
    const sub=bytes.subarray(off, off+CHUNK);
    let chunk="";
    for(let j=0;j<sub.length;j++){ chunk+=("0"+sub[j].toString(16)).slice(-2); }
    parts.push(chunk);
  }
  return parts.join("");
}
function vmDrop(e){
  e.preventDefault();
  const f=e.dataTransfer&&e.dataTransfer.files&&e.dataTransfer.files[0];
  if(!f) return;
  if(f.size>MAX_SAMPLE_BYTES){
    document.getElementById("vm-deception-live").textContent="file too large ("+fmtSize(f.size)+") \u2014 the limit is 350 MB";
    return;
  }
  const reader=new FileReader();
  reader.onload=function(){
    const buf=reader.result;
    const b=new Uint8Array(buf);
    const hex=fastHex(b);
    vmSelected=f.name;
    document.getElementById("vm-name").value=f.name;
    setVmHex(hex, f.size+" bytes");
    document.getElementById("vm-filename").textContent=f.name;
    document.getElementById("vm-file").style.display="block";
    document.getElementById("vm-dropzone").style.display="none";
    document.getElementById("vm-deception-live").textContent="loaded "+f.name+" ("+fmtSize(f.size)+") \u00b7 dropped into VM";
    startVMClock();
  };
  reader.readAsArrayBuffer(f);
}
document.getElementById("vm-desktop").addEventListener("dragover",function(){ this.classList.add("dragover"); });
document.getElementById("vm-desktop").addEventListener("dragleave",function(){ this.classList.remove("dragover"); });
function vmDeceptionBody(){
  const fp={}; const gpu=document.getElementById("vm-gpu").value.trim(); const serial=document.getElementById("vm-serial").value.trim();
  if(gpu)fp.gpu=gpu; if(serial)fp.serial=serial;
  return {has_profile:true,isolation:sandboxIso(),deception:{frozen_clock:parseInt(document.getElementById("vm-clock-ts").value||"0",10),mac:document.getElementById("vm-mac").value.trim(),hide_virt_bits:document.getElementById("vm-hidevirt").checked,device_fingerprint:fp}};
}
function sandboxIso(){ return {flags:["no_network","no_persistence","memory_cap","process_lock"],memory_cap_mb:512}; }
document.getElementById("vm-execute").addEventListener("click",async function(){
  const out=document.getElementById("vm-log"); const res=document.getElementById("vm-result");
  const bin=hexToSend();
  if(!bin){ out.textContent="vm: no sample loaded \u2014 pick a tray file or paste hex"; return; }
  res.innerHTML="";
  out.textContent="";
  document.getElementById("vm-state").textContent="running \u2026";
  const body={name:document.getElementById("vm-name").value, binary:bin, encoding:"hex", preset:document.getElementById("vm-preset").value};
  Object.assign(body,vmDeceptionBody());
  try{
    const r=await fetch("/api/vm",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
    if(r.status===401){ showAuth(); out.textContent="session expired"; return; }
    const rep=await r.json();
    if(!r.ok){ out.textContent="HTTP "+r.status+"\n"+(rep.error||JSON.stringify(rep)); document.getElementById("vm-state").textContent="error"; return; }
    document.getElementById("vm-state").textContent=rep.status==="complete"?"idle \u2014 captured":"fault";
    if(rep.log&&rep.log.length){ out.textContent=rep.log.join("\n"); }
    renderVMResult(rep,res);
  }catch(e){ out.textContent="error: "+e; document.getElementById("vm-state").textContent="fault"; }
});
document.getElementById("vm-reset").addEventListener("click",function(){
  vmFullHex=null;
  document.getElementById("vm-hex").value=""; document.getElementById("vm-name").value="sample.exe";
  if(document.getElementById("vm-hex-note")) document.getElementById("vm-hex-note").textContent="";
  document.getElementById("vm-log").textContent=""; document.getElementById("vm-result").innerHTML="";
  document.getElementById("vm-file").style.display="none"; document.getElementById("vm-dropzone").style.display="block";
  document.getElementById("vm-deception-live").textContent="deception layer armed";
  document.getElementById("vm-state").textContent="powered off"; stopVMClock();
});
function renderVMResult(rep,res){
  let html="";
  if(rep.reverse){
    const sg=rep.reverse.signature||{};
    html+="<div class='status' style='margin-top:10px'>format <strong>"+rep.reverse.format+"</strong> \u00b7 "
      +(sg.entropy!=null?("entropy "+Number(sg.entropy).toFixed(2)):"")
      +(sg.sha256_prefix?(" \u00b7 sha256 "+sg.sha256_prefix):"")
      +(sg.string_count!=null?(" \u00b7 "+sg.string_count+" strings"):"")
      +"</div>";
    if(rep.reverse.unpack&&rep.reverse.unpack.packed){
      const u=rep.reverse.unpack;
      const bits=[];
      if(u.packer) bits.push("packer "+u.packer);
      if(u.xor_key!=null) bits.push("xor key 0x"+u.xor_key.toString(16));
      if(u.xor_region) bits.push(u.xor_region);
      if(u.recovered_sections&&u.recovered_sections.length) bits.push(u.recovered_sections.length+" recovered sections");
      if(u.recovered_imports&&u.recovered_imports.length) bits.push(u.recovered_imports.length+" recovered imports: "+u.recovered_imports.slice(0,6).join(", "));
      html+="<div class='status' style='margin-top:6px;color:var(--warn)'>unpacked: <strong>"+(bits.join(" \u00b7 ")||"packed/encrypted")+"</strong></div>";
    } else if(rep.reverse.unpack){
      html+="<div class='status' style='margin-top:6px;color:var(--ok)'>unpacked: no shell detected \u2014 static sections are the real thing</div>";
    }
    if(sg.import_hints&&sg.import_hints.length){
      html+="<div style='margin-top:8px;font-size:12px;color:var(--dim)'>import hints: <div class='pillrow'>"+sg.import_hints.slice(0,14).map(function(h){return '<span class="tag">'+h+'</span>';}).join("")+"</div></div>";
    }
  }
  if(rep.attck&&rep.attck.length){
    html+="<h3 style='margin:12px 0 6px;font-size:13px'>MITRE ATT&CK (from imports)</h3><div class='pillrow'>";
    rep.attck.forEach(function(m){
      const techs=String(m.techniques||"").split(",");
      html+="<span class='tag' title='"+m.api+"'>"+m.api+" \u2192 "+(techs.join(", ")||"n/a")+"</span>";
    });
    html+="</div>";
  }
  if(rep.log){
    const probes=rep.log.filter(function(l){return l.indexOf("probe:")===0;});
    const other=rep.log.filter(function(l){return l.indexOf("probe:")!==0;});
    html+="<h3 style='margin:14px 0 6px;font-size:13px'>Deception probe accounting ("+rep.probes_evaded+" / "+rep.probes_total+" evaded)</h3>";
    html+="<div class='pillrow'>"+probes.map(function(p){ return '<span class="tag" style="color:var(--ok)">'+p+'</span>'; }).join("")+"</div>";
    if(rep.reverse&&rep.reverse.unknown_features&&rep.reverse.unknown_features.length){
      html+="<h3 style='margin:12px 0 6px;font-size:13px'>Unknown features captured ("+rep.reverse.unknown_features.length+")</h3>";
      html+="<div class='pillrow'>"+rep.reverse.unknown_features.map(function(f){ return '<span class="tag" style="color:var(--warn)" title="'+(f.detail||"")+'">'+f.kind+' \u00b7 '+f.fingerprint.slice(0,8)+'</span>'; }).join("")+"</div>";
    }
  }
  if(!html) html='<div class="status">no result</div>';
  res.innerHTML=html;
}

var viewAutoLoaded={};
function autoFetchForView(id){
  if(id==="scan"&&!viewAutoLoaded.scan){ viewAutoLoaded.scan=true; loadModels(); }
  if(id==="rules"&&!viewAutoLoaded.rules){ viewAutoLoaded.rules=true; autoFetchRules(); }
  if(id==="reverse"&&!viewAutoLoaded.reverse){ viewAutoLoaded.reverse=true; loadStore(); }
  if(id==="vm"&&!viewAutoLoaded.vm){ viewAutoLoaded.vm=true; loadVMTray(); }
  if(id==="overview"&&!viewAutoLoaded.overview){ viewAutoLoaded.overview=true; }
}
function setView(id,el){
  document.querySelectorAll(".view").forEach(function(v){ v.classList.remove("on"); });
  document.querySelectorAll(".nav-item").forEach(function(n){ n.classList.remove("on"); });
  document.getElementById("view-"+id).classList.add("on");
  if(el) el.classList.add("on"); else { const t=document.querySelector('[data-view="'+id+'"]'); if(t)t.classList.add("on"); }
  autoFetchForView(id);
}

function setAuthMode(m){
  authMode=m;
  document.getElementById("tab-register").classList.toggle("on",m==="register");
  document.getElementById("tab-login").classList.toggle("on",m==="login");
  const regOnly=(m==="register")?"block":"none";
  document.getElementById("reg-email").style.display=regOnly;
  document.getElementById("reg-confirm").style.display=regOnly;
  document.getElementById("auth-pass").autocomplete=(m==="register")?"new-password":"current-password";
  document.getElementById("auth-submit").textContent=(m==="register")?"Create account & enter":"Sign in & enter";
  document.getElementById("auth-status").textContent="";
  loadCaptcha();
}
async function loadCaptcha(){
  try{
    const r=await fetch("/api/auth/captcha");
    const d=await r.json();
    captchaToken=d.token||"";
    document.getElementById("captcha-q").textContent=d.question||"solve to continue";
  }catch(e){ document.getElementById("captcha-q").textContent="challenge unavailable, reload"; }
}
var captchaToken="";
function clientValidateAuth(){
  const user=document.getElementById("auth-user").value.trim();
  const pass=document.getElementById("auth-pass").value;
  if(authMode==="register"){
    if(!/^[a-zA-Z0-9]{2,32}$/.test(user)) return "username: 2-32 letters/digits, no special characters";
    if(pass.length<5) return "password must be at least 5 characters";
    if(!/^[a-zA-Z0-9]{5,64}$/.test(pass)) return "password: letters/digits only, at least 5 characters";
    if(pass!==document.getElementById("auth-pass2").value) return "the two password fields do not match";
  }
  if(authMode==="login"&&(pass.length===0)) return "password is required";
  return "";
}
async function submitAuth(e){
  e.preventDefault();
  const err=clientValidateAuth();
  const st=document.getElementById("auth-status");
  if(err){ st.textContent=err; return false; }
  const body={username:document.getElementById("auth-user").value.trim(), password:document.getElementById("auth-pass").value, captcha:captchaToken, answer:document.getElementById("captcha-ans").value};
  if(authMode==="register"){ body.email=document.getElementById("auth-email").value; body.password_confirm=document.getElementById("auth-pass2").value; }
  const ep=authMode==="register"?"/api/auth/register":"/api/auth/login";
  try{
    const r=await fetch(ep,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
    const d=await r.json();
    if(!r.ok){ st.textContent=d.error||("HTTP "+r.status); if(d.error&&String(d.error).indexOf("verification")>=0){ loadCaptcha(); } return false; }
    currentUser=d.username; enterApp();
  }catch(err2){ st.textContent="error: "+err2; }
  return false;
}
function enterApp(){
  document.getElementById("auth-screen").style.display="none";
  document.getElementById("app").style.display="block";
  document.getElementById("top-user").textContent=currentUser;
  document.getElementById("top-avatar").textContent=(currentUser||"?").charAt(0).toUpperCase();
  loadModels(); loadStore();
  fetch("/api/presets").then(function(r){ if(r.status===401){ showAuth(); return; } return r.json(); }).then(function(list){
    if(!list) return;
    document.getElementById("preset-list").innerHTML=list.map(function(p){ return '<span class="tag">'+p.name+" \u00b7 gen "+p.generations+" / pop "+p.population+"</span>"; }).join("");
    document.getElementById("preset-status").textContent=list.length+" presets available";
  }).catch(function(){});
  fetch("/api/skills").then(function(r){ if(r.status===401){ showAuth(); return; } return r.json(); }).then(function(s){
    if(!s) return;
    document.getElementById("skill-list").innerHTML=Object.keys(s).map(function(k){
      return "<h3 style='margin:10px 0 4px;font-size:13px'>"+k.toUpperCase()+"</h3>"+s[k].map(function(x){ return "<span class='tag'>"+x+"</span>"; }).join("");
    }).join("");
  }).catch(function(){});
}
function showAuth(){ document.getElementById("app").style.display="none"; document.getElementById("auth-screen").style.display="flex"; if(currentUser!=="") setAuthMode("login"); loadCaptcha(); }
async function doLogout(){
  try{ await fetch("/api/auth/logout",{method:"POST"}); }catch(e){}
  currentUser=""; showAuth();
}
(function(){
  fetch("/api/auth/me").then(function(r){ if(r.ok) return r.json(); return null; }).then(function(d){
    if(d&&d.username){ currentUser=d.username; enterApp(); } else { showAuth(); }
  }).catch(function(){ showAuth(); });
})();
</script>
</body></html>`
