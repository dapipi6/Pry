package rules

import (
	"encoding/json"
	"fmt"
	"unsafe"

	"github.com/example/pry/go-client/pkg/bridge"
)

type AttckTechnique struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Tactic      string   `json:"tactic"`
	APIs        []string `json:"apis"`
	Description string   `json:"description"`
}

type C2Pattern struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    string   `json:"severity"`
	Type        string   `json:"type"`
	Description string   `json:"description"`
	Threshold   float64  `json:"threshold"`
	Unit        string   `json:"unit"`
	MitreRefs   []string `json:"mitre_refs"`
}

type AttckMapEntry struct {
	API        string `json:"api"`
	Techniques string `json:"techniques"`
}

type BridgeError struct {
	RC int32
}

func (e *BridgeError) Error() string {
	return fmt.Sprintf("bridge error rc=%d", e.RC)
}

func LoadRulesDir(dir string) (int, error) {
	res := bridge.LoadRulesDir(bridge.CString(dir))
	if res.RC != 0 {
		return 0, finishErr(res)
	}
	defer bridge.FreeString(res.Payload)
	var count int
	if err := json.Unmarshal([]byte(bridge.GoString(res.Payload)), &count); err != nil {
		return 0, err
	}
	return count, nil
}

func AttckMap(dir string, imports []string) ([]AttckMapEntry, error) {
	payload, err := json.Marshal(imports)
	if err != nil {
		return nil, err
	}
	res := bridge.RuleAttckMap(bridge.CString(dir), bridge.CString(string(payload)))
	if res.RC != 0 {
		return nil, finishErr(res)
	}
	defer bridge.FreeString(res.Payload)
	var out []AttckMapEntry
	if err := json.Unmarshal([]byte(bridge.GoString(res.Payload)), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func C2Patterns(dir, mitreID string) ([]C2Pattern, error) {
	var mitrePtr unsafe.Pointer
	if mitreID != "" {
		mitrePtr = bridge.CString(mitreID)
	}
	res := bridge.RuleC2Patterns(bridge.CString(dir), mitrePtr)
	if res.RC != 0 {
		return nil, finishErr(res)
	}
	defer bridge.FreeString(res.Payload)
	var out []C2Pattern
	if err := json.Unmarshal([]byte(bridge.GoString(res.Payload)), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func finishErr(res bridge.Result) error {
	if res.Payload != nil {
		bridge.FreeString(res.Payload)
	}
	return &BridgeError{RC: res.RC}
}
