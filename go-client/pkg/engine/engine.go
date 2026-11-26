package engine

import (
	"encoding/json"
	"fmt"

	"github.com/example/pry/go-client/pkg/bridge"
)

type Role string

type Step struct {
	Actor   Role   `json:"actor"`
	Kind    string `json:"kind,omitempty"`
	RefID   uint32 `json:"ref_id"`
	Payload string `json:"payload,omitempty"`
}

type Interaction struct {
	ID    uint32 `json:"id"`
	Note  string `json:"note,omitempty"`
	Steps []Step `json:"steps"`
}

type Anomaly struct {
	StepIndex int    `json:"step_index"`
	Class     string `json:"class"`
	Severity  string `json:"severity"`
	Detail    string `json:"detail"`
}

type Finding struct {
	InteractionID uint32    `json:"interaction_id"`
	Anomalies     []Anomaly `json:"anomalies"`
}

type Trace struct {
	Protocol      string    `json:"protocol"`
	InteractionID uint32    `json:"interaction_id"`
	FinalState    *int      `json:"final_state"`
	Findings      []Finding `json:"findings"`
}

type Report struct {
	Tested          int     `json:"tested"`
	TotalCandidates int     `json:"total_candidates"`
	TriggeredCount  int     `json:"triggered_count"`
	Triggered       []Trace `json:"triggered"`
}

type ModelSpec struct {
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	States     []map[string]any `json:"states"`
	Actions    []map[string]any `json:"actions"`
	Rules      []map[string]any `json:"rules"`
	MaxPayload uint32         `json:"max_payload"`
}

func LoadModelNames(modelsDir string) ([]string, error) {
	if modelsDir == "" {
		return nil, nil
	}
	res := bridge.LoadModelDir(bridge.CString(modelsDir))
	if res.RC != 0 {
		if res.Payload != nil {
			bridge.FreeString(res.Payload)
		}
		return nil, fmt.Errorf("load_model_dir rc=%d", res.RC)
	}
	if res.Payload == nil {
		return nil, nil
	}
	defer bridge.FreeString(res.Payload)
	var names []string
	if err := json.Unmarshal([]byte(bridge.GoString(res.Payload)), &names); err != nil {
		return nil, err
	}
	return names, nil
}

func ModelJSON(modelsDir, name string) (string, error) {
	res := bridge.ModelByName(bridge.CString(modelsDir), bridge.CString(name))
	if res.RC != 0 {
		if res.Payload != nil {
			bridge.FreeString(res.Payload)
		}
		return "", fmt.Errorf("model_by_name rc=%d", res.RC)
	}
	if res.Payload == nil {
		return "", fmt.Errorf("model %q not found", name)
	}
	defer bridge.FreeString(res.Payload)
	return bridge.GoString(res.Payload), nil
}

func RunScanWithModel(modelJSON string, interactions []Interaction) (*Report, error) {
	if modelJSON == "" {
		return nil, fmt.Errorf("model json is required")
	}
	var spec ModelSpec
	if err := json.Unmarshal([]byte(modelJSON), &spec); err != nil {
		return nil, fmt.Errorf("model spec: %w", err)
	}
	if spec.Name == "" {
		return nil, fmt.Errorf("model spec: name is required")
	}
	if len(spec.States) == 0 || len(spec.Actions) == 0 {
		return nil, fmt.Errorf("model spec: empty states or actions")
	}
	if spec.MaxPayload == 0 {
		spec.MaxPayload = 65535
	}
	if len(interactions) == 0 {
		return nil, fmt.Errorf("at least one interaction is required")
	}

	statesJSON, err := json.Marshal(spec.States)
	if err != nil {
		return nil, err
	}
	actionsJSON, err := json.Marshal(spec.Actions)
	if err != nil {
		return nil, err
	}
	rulesJSON, err := json.Marshal(spec.Rules)
	if err != nil {
		return nil, err
	}

	model := bridge.NewModel(
		bridge.CString(spec.Name),
		bridge.CString(spec.Version),
		bridge.CString(string(statesJSON)),
		bridge.CString(string(actionsJSON)),
		bridge.CString(string(rulesJSON)),
		spec.MaxPayload,
	)
	if model == nil {
		return nil, fmt.Errorf("model_new failed")
	}
	defer bridge.FreeModel(model)

	interactionsJSON, err := json.Marshal(interactions)
	if err != nil {
		return nil, err
	}

	res := bridge.RunScan(model, bridge.CString(string(interactionsJSON)))
	if res.RC != 0 {
		if res.Payload != nil {
			bridge.FreeString(res.Payload)
		}
		return nil, fmt.Errorf("run_scan rc=%d", res.RC)
	}
	if res.Payload == nil {
		return &Report{}, nil
	}
	defer bridge.FreeString(res.Payload)

	raw := bridge.GoString(res.Payload)
	var report Report
	if err := json.Unmarshal([]byte(raw), &report); err != nil {
		return nil, err
	}
	return &report, nil
}

func RunScan(protocol, version string, maxPayload uint32, interactions []Interaction) (*Report, error) {
	if protocol == "" {
		return nil, fmt.Errorf("protocol name is required")
	}
	if len(interactions) == 0 {
		return nil, fmt.Errorf("at least one interaction is required")
	}

	states, actions, rules := defaultModel(protocol)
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

	model := bridge.NewModel(
		bridge.CString(protocol),
		bridge.CString(version),
		bridge.CString(string(statesJSON)),
		bridge.CString(string(actionsJSON)),
		bridge.CString(string(rulesJSON)),
		maxPayload,
	)
	if model == nil {
		return nil, fmt.Errorf("model_new failed")
	}
	defer bridge.FreeModel(model)

	interactionsJSON, err := json.Marshal(interactions)
	if err != nil {
		return nil, err
	}

	res := bridge.RunScan(model, bridge.CString(string(interactionsJSON)))
	if res.RC != 0 {
		if res.Payload != nil {
			bridge.FreeString(res.Payload)
		}
		return nil, fmt.Errorf("run_scan rc=%d", res.RC)
	}
	if res.Payload == nil {
		return &Report{}, nil
	}
	defer bridge.FreeString(res.Payload)

	raw := bridge.GoString(res.Payload)
	var report Report
	if err := json.Unmarshal([]byte(raw), &report); err != nil {
		return nil, err
	}
	return &report, nil
}

func defaultModel(protocol string) ([]map[string]any, []map[string]any, []map[string]any) {
	states := []map[string]any{
		{"id": 0, "label": "idle", "terminal": false},
		{"id": 1, "label": "sending", "terminal": false},
		{"id": 2, "label": "receiving", "terminal": false},
		{"id": 3, "label": "closed", "terminal": true},
	}
	actions := []map[string]any{
		{"id": 10, "label": "send_head", "fields": []string{"method", "path"}},
		{"id": 11, "label": "recv_res", "fields": []string{"status"}},
		{"id": 12, "label": "close", "fields": []string{}},
	}
	rules := []map[string]any{
		{"from": 0, "to": 1, "trigger": 10, "actor": "client", "guard": nil},
		{"from": 1, "to": 2, "trigger": 11, "actor": "server", "guard": nil},
		{"from": 2, "to": 3, "trigger": 12, "actor": "client", "guard": nil},
		{"from": 0, "to": 3, "trigger": 12, "actor": "client", "guard": "auth"},
	}
	return states, actions, rules
}
