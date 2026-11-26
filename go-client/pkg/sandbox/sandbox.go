package sandbox

import (
	"encoding/json"
	"fmt"

	"github.com/example/pry/go-client/pkg/bridge"
)

type IsolationFlag string

type IsolationPolicy struct {
	Flags        []IsolationFlag `json:"flags"`
	MemoryCapMB  uint32          `json:"memory_cap_mb"`
}

type DeceptionAxis string

type DeceptionProfile struct {
	FrozenClock        int64            `json:"frozen_clock"`
	Mac                string           `json:"mac"`
	HideVirtBits       bool             `json:"hide_virt_bits"`
	DeviceFingerprint  map[string]string `json:"device_fingerprint"`
}

type ProbeVector string

type ProbeHit struct {
	Vector ProbeVector `json:"vector"`
	Evaded  bool        `json:"evaded"`
	Detail  string      `json:"detail"`
}

type Sample struct {
	Sample        string         `json:"sample"`
	Interaction   map[string]any `json:"interaction"`
	ProbeHits     []ProbeHit     `json:"probe_hits"`
}

type Report struct {
	Sample         string       `json:"sample"`
	DeceptionAxes  []DeceptionAxis `json:"deception_axes"`
	IsolationFlags []IsolationFlag `json:"isolation_flags"`
	MemoryCapMB    uint32     `json:"memory_cap_mb"`
	Records        []Sample   `json:"records"`
	ProbesEvaded   int        `json:"probes_evaded"`
	ProbesTotal    int        `json:"probes_total"`
	Report         map[string]any `json:"report"`
	AnomalySummary map[string]uint32 `json:"anomaly_summary"`
}

func StrictPolicy() IsolationPolicy {
	return IsolationPolicy{
		Flags: []IsolationFlag{"no_network", "no_persistence", "memory_cap", "process_lock"},
		MemoryCapMB: 512,
	}
}

func DefaultDeception() DeceptionProfile {
	return DeceptionProfile{
		FrozenClock:       1735689600,
		Mac:               "3C:5A:B4:11:22:33",
		HideVirtBits:      true,
		DeviceFingerprint: map[string]string{},
	}
}

func Run(protocol, version string, maxPayload uint32, isolation IsolationPolicy, deception DeceptionProfile, samples []Sample) (*Report, error) {
	if protocol == "" {
		return nil, fmt.Errorf("protocol name is required")
	}
	if len(samples) == 0 {
		return nil, fmt.Errorf("at least one sample is required")
	}

	states, actions, rules := modelParts(protocol)
	statesJSON, err := json.Marshal(states)
	if err != nil {
		return nil, err
	}
	actionsJSON, err := json.Marshal(actions)
	if err != nil {
		return nil, err
	}
	rulesJSON, err := json.Marshal(rules)
	if err != nil {
		return nil, err
	}
	isolationJSON, err := json.Marshal(isolation)
	if err != nil {
		return nil, err
	}
	deceptionJSON, err := json.Marshal(deception)
	if err != nil {
		return nil, err
	}

	sess := bridge.NewSandbox(
		bridge.CString(protocol),
		bridge.CString(version),
		bridge.CString(string(statesJSON)),
		bridge.CString(string(actionsJSON)),
		bridge.CString(string(rulesJSON)),
		bridge.CString(string(isolationJSON)),
		bridge.CString(string(deceptionJSON)),
		maxPayload,
	)
	if sess == nil {
		return nil, fmt.Errorf("sandbox_new failed")
	}
	defer bridge.FreeSandbox(sess)

	samplesJSON, err := json.Marshal(samples)
	if err != nil {
		return nil, err
	}
	res := bridge.RunSandbox(sess, bridge.CString(string(samplesJSON)))
	if res.RC != 0 {
		if res.Payload != nil {
			bridge.FreeString(res.Payload)
		}
		return nil, fmt.Errorf("sandbox_run rc=%d", res.RC)
	}
	if res.Payload == nil {
		return &Report{}, nil
	}
	defer bridge.FreeString(res.Payload)
	raw := bridge.GoString(res.Payload)
	var out Report
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func modelParts(protocol string) ([]map[string]any, []map[string]any, []map[string]any) {
	states := []map[string]any{
		{"id": 0, "label": "idle", "terminal": false},
		{"id": 1, "label": "running", "terminal": true},
	}
	actions := []map[string]any{
		{"id": 10, "label": "exec", "fields": []string{"cmd"}},
		{"id": 11, "label": "net_probe", "fields": []string{"host"}},
	}
	rules := []map[string]any{
		{"from": 0, "to": 1, "trigger": 10, "actor": "client", "guard": nil},
		{"from": 0, "to": 1, "trigger": 11, "actor": "client", "guard": "sandbox_check"},
	}
	return states, actions, rules
}
