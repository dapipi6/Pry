package reverse

import (
	"encoding/json"
	"fmt"
	"unsafe"

	"github.com/example/pry/go-client/pkg/bridge"
)

type StoredFeature struct {
	ID          uint32 `json:"id"`
	Kind        string `json:"kind"`
	Fingerprint string `json:"fingerprint"`
	Detail      string `json:"detail"`
	Status      string `json:"status"`
	Source      string `json:"source"`
}

type FeatureMatch struct {
	Known    []uint32 `json:"known"`
	Archived []uint32 `json:"archived"`
	Novel    []uint32 `json:"novel"`
}

type Store struct {
	handle unsafe.Pointer
}

func LoadStore(path string) *Store {
	if path == "" {
		return &Store{}
	}
	h := bridge.FeatureLoad(bridge.CString(path))
	return &Store{handle: h}
}

func (s *Store) Free() {
	if s.handle == nil {
		return
	}
	bridge.FeatureFree(s.handle)
	s.handle = nil
}

func (s *Store) Archive(reportJSON, source, savePath string) ([]StoredFeature, error) {
	if s.handle == nil {
		return nil, fmt.Errorf("store is nil")
	}
	res := bridge.FeatureArchive(
		s.handle,
		bridge.CString(reportJSON),
		bridge.CString(source),
		bridge.CString(savePath),
	)
	if res.RC != 0 {
		if res.Payload != nil {
			bridge.FreeString(res.Payload)
		}
		return nil, fmt.Errorf("feature_archive rc=%d", res.RC)
	}
	if res.Payload == nil {
		return []StoredFeature{}, nil
	}
	defer bridge.FreeString(res.Payload)
	raw := bridge.GoString(res.Payload)
	var out []StoredFeature
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) Match(reportJSON string) (*FeatureMatch, error) {
	if s.handle == nil {
		return nil, fmt.Errorf("store is nil")
	}
	res := bridge.FeatureMatch(s.handle, bridge.CString(reportJSON))
	if res.RC != 0 {
		if res.Payload != nil {
			bridge.FreeString(res.Payload)
		}
		return nil, fmt.Errorf("feature_match rc=%d", res.RC)
	}
	if res.Payload == nil {
		return &FeatureMatch{}, nil
	}
	defer bridge.FreeString(res.Payload)
	raw := bridge.GoString(res.Payload)
	var out FeatureMatch
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) Promote(id uint32) error {
	if s.handle == nil {
		return fmt.Errorf("store is nil")
	}
	rc := bridge.FeaturePromote(s.handle, id)
	if rc != 0 {
		return fmt.Errorf("feature_promote id=%d rc=%d", id, rc)
	}
	return nil
}

func (s *Store) Export() (string, error) {
	if s.handle == nil {
		return "", fmt.Errorf("store is nil")
	}
	res := bridge.FeatureStoreJSON(s.handle)
	if res.RC != 0 {
		if res.Payload != nil {
			bridge.FreeString(res.Payload)
		}
		return "", fmt.Errorf("feature_store_json rc=%d", res.RC)
	}
	if res.Payload == nil {
		return "{}", nil
	}
	defer bridge.FreeString(res.Payload)
	return bridge.GoString(res.Payload), nil
}
