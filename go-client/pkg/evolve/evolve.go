package evolve

import (
	"encoding/json"
	"fmt"

	"github.com/example/pry/go-client/pkg/bridge"
)

type Preset string

type Candidate struct {
	Mutation struct {
		Op         string `json:"op"`
		TargetStep uint32 `json:"target_step"`
	} `json:"mutation"`
	Fitness uint32 `json:"fitness"`
	Trigger bool   `json:"trigger"`
}

type Report struct {
	Generations uint32      `json:"generations"`
	Population  uint32      `json:"population"`
	Tested      uint32      `json:"tested"`
	Best        []Candidate `json:"best"`
}

func Quick() Preset { return "quick" }
func Standard() Preset { return "standard" }
func Deep() Preset { return "deep" }
func Evasion() Preset { return "evasion" }

func Run(protocol, version string, maxPayload uint32, seed map[string]any, preset Preset) (*Report, error) {
	if protocol == "" {
		return nil, fmt.Errorf("protocol name is required")
	}
	if preset == "" {
		return nil, fmt.Errorf("preset is required")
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
	seedJSON, err := json.Marshal(seed)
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

	res := bridge.Evolve(model, bridge.CString(string(seedJSON)), bridge.CString(string(preset)))
	if res.RC != 0 {
		if res.Payload != nil {
			bridge.FreeString(res.Payload)
		}
		return nil, fmt.Errorf("evolve rc=%d", res.RC)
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
	}
	return states, actions, rules
}
