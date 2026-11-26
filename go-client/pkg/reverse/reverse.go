package reverse

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/example/pry/go-client/pkg/bridge"
)

type Report struct {
	Format           string           `json:"format"`
	Bytes            uint64           `json:"bytes"`
	Sections         []any            `json:"sections"`
	Strings          []any            `json:"strings"`
	Signature        Signature        `json:"signature"`
	Disassembly      []any            `json:"disassembly"`
	Blocks           []any            `json:"blocks"`
	Pseudocode       string           `json:"pseudocode"`
	UnknownFeatures  []UnknownFeature `json:"unknown_features"`
	Unpack           UnpackReport     `json:"unpack"`
	DynUnpack        DynUnpackReport  `json:"dyn_unpack"`
}

type EntropyWindow struct {
	Offset  uint64  `json:"offset"`
	Entropy float64 `json:"entropy"`
	Packed  bool    `json:"packed"`
}

type ProbeHit struct {
	Kind string `json:"kind"`
	At   uint64 `json:"at"`
	Note string `json:"note"`
}

type ApiCall struct {
	At        uint64  `json:"at"`
	Target    uint64  `json:"target"`
	Name      *string `json:"name"`
	Ret       uint64  `json:"ret"`
	RetSource string  `json:"ret_source"`
}

type DynUnpackReport struct {
	Status           string     `json:"status"`
	Entry            uint64     `json:"entry"`
	Executed         uint64     `json:"executed"`
	StoppedAt        *uint64    `json:"stopped_at"`
	UnsupportedInsn  *uint8     `json:"unsupported_insn"`
	ApproxCall       bool       `json:"approx_call"`
	EntropyBefore    float64    `json:"entropy_before"`
	EntropyAfter     float64    `json:"entropy_after"`
	RecoveredImports []string   `json:"recovered_imports"`
	RevealedStrings  []string   `json:"revealed_strings"`
	Probes           []ProbeHit `json:"probes"`
	ApiCalls         []ApiCall  `json:"api_calls"`
	CpuModel         string     `json:"cpu_model"`
	CpuModelSource   string     `json:"cpu_model_source"`
	Notes            []string   `json:"notes"`
}

type UnpackReport struct {
	Packed            bool             `json:"packed"`
	Packer            *string          `json:"packer"`
	XorKey            *uint8          `json:"xor_key"`
	XorRegion         *string         `json:"xor_region"`
	RecoveredSections []any           `json:"recovered_sections"`
	RecoveredImports  []string        `json:"recovered_imports"`
	EntropyWindows    []EntropyWindow `json:"entropy_windows"`
	Notes             []string        `json:"notes"`
}

type UnknownFeature struct {
	Kind        string `json:"kind"`
	Fingerprint string `json:"fingerprint"`
	Detail      string `json:"detail"`
	Offset      uint64 `json:"offset"`
}

type Signature struct {
	Format       string   `json:"format"`
	Sha256Prefix string   `json:"sha256_prefix"`
	StringCount  uint32   `json:"string_count"`
	ImportHints  []string `json:"import_hints"`
	Entropy      float64  `json:"entropy"`
	Bytes        uint64   `json:"bytes"`
}

func FromFile(path string) (*Report, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return FromBytes(raw)
}

func FromBytes(b []byte) (*Report, error) {
	hexStr := hex.EncodeToString(b)
	res := bridge.Reverse(bridge.CString(hexStr))
	if res.RC != 0 {
		if res.Payload != nil {
			bridge.FreeString(res.Payload)
		}
		return nil, fmt.Errorf("reverse rc=%d", res.RC)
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

func Describe(sig *Signature) string {
	if sig == nil {
		return ""
	}
	return strings.Join(sig.ImportHints, ", ")
}
