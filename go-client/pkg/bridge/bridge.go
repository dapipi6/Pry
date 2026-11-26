package bridge

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"unsafe"
)

type Result struct {
	RC      int32
	Payload unsafe.Pointer
}

var (
	dll     *syscall.DLL
	procs   map[string]*syscall.Proc
	loadErr error
	loadOnce sync.Once
)

var procNames = []string{
	"pry_bridge_model_new",
	"pry_bridge_model_free",
	"pry_bridge_run_scan_ex",
	"pry_bridge_free_string",
	"pry_bridge_sandbox_new",
	"pry_bridge_sandbox_free",
	"pry_bridge_sandbox_run_ex",
	"pry_bridge_evolve_ex",
	"pry_bridge_reverse_ex",
	"pry_bridge_feature_load",
	"pry_bridge_feature_free",
	"pry_bridge_feature_archive_ex",
	"pry_bridge_feature_match_ex",
	"pry_bridge_feature_promote",
	"pry_bridge_feature_save",
	"pry_bridge_feature_store_json_ex",
	"pry_bridge_load_model_dir_ex",
	"pry_bridge_model_by_name_ex",
	"pry_bridge_load_rules_dir_ex",
	"pry_bridge_rule_attck_map_ex",
	"pry_bridge_rule_c2_patterns_ex",
}

func load() error {
	loadOnce.Do(func() {
		name := "pry_bridge.dll"
		if exe, err := os.Executable(); err == nil {
			name = filepath.Join(filepath.Dir(exe), "pry_bridge.dll")
		}
		dll, loadErr = syscall.LoadDLL(name)
		if loadErr != nil {
			return
		}
		procs = make(map[string]*syscall.Proc, len(procNames))
		for _, n := range procNames {
			p, err := dll.FindProc(n)
			if err != nil {
				loadErr = fmt.Errorf("find %s: %w", n, err)
				return
			}
			procs[n] = p
		}
	})
	return loadErr
}

func proc(name string) *syscall.Proc {
	if err := load(); err != nil {
		return nil
	}
	return procs[name]
}

func CString(s string) unsafe.Pointer {
	b := make([]byte, len(s)+1)
	copy(b, s)
	return unsafe.Pointer(&b[0])
}

func GoString(p unsafe.Pointer) string {
	if p == nil {
		return ""
	}
	buf := (*[1 << 31]byte)(p)
	n := 0
	for buf[n] != 0 {
		n++
	}
	return string(buf[:n])
}

func FreeString(p unsafe.Pointer) {
	if p == nil {
		return
	}
	if f := proc("pry_bridge_free_string"); f != nil {
		f.Call(uintptr(p))
	}
}

func NewModel(
	name,
	version,
	statesJSON,
	actionsJSON,
	rulesJSON unsafe.Pointer,
	maxPayload uint32,
) unsafe.Pointer {
	f := proc("pry_bridge_model_new")
	if f == nil {
		return nil
	}
	if name == nil || version == nil || statesJSON == nil || actionsJSON == nil || rulesJSON == nil {
		return nil
	}
	r1, _, _ := f.Call(
		uintptr(name),
		uintptr(version),
		uintptr(statesJSON),
		uintptr(actionsJSON),
		uintptr(rulesJSON),
		uintptr(maxPayload),
	)
	return unsafe.Pointer(r1)
}

func FreeModel(p unsafe.Pointer) {
	if p == nil {
		return
	}
	if f := proc("pry_bridge_model_free"); f != nil {
		f.Call(uintptr(p))
	}
}

func callOut(name string, args ...uintptr) (Result, unsafe.Pointer) {
	f := proc(name)
	if f == nil {
		return Result{RC: -1}, nil
	}
	var out unsafe.Pointer
	full := append(args, uintptr(unsafe.Pointer(&out)))
	r1, _, _ := f.Call(full...)
	return Result{RC: int32(r1)}, out
}

func RunScan(model, interactionsJSON unsafe.Pointer) Result {
	if model == nil || interactionsJSON == nil {
		return Result{RC: -1}
	}
	r, out := callOut("pry_bridge_run_scan_ex", uintptr(model), uintptr(interactionsJSON))
	r.Payload = out
	return r
}

func NewSandbox(
	name,
	version,
	statesJSON,
	actionsJSON,
	rulesJSON,
	isolationJSON,
	deceptionJSON unsafe.Pointer,
	maxPayload uint32,
) unsafe.Pointer {
	f := proc("pry_bridge_sandbox_new")
	if f == nil {
		return nil
	}
	if name == nil || version == nil || statesJSON == nil || actionsJSON == nil ||
		rulesJSON == nil || isolationJSON == nil || deceptionJSON == nil {
		return nil
	}
	r1, _, _ := f.Call(
		uintptr(name),
		uintptr(version),
		uintptr(statesJSON),
		uintptr(actionsJSON),
		uintptr(rulesJSON),
		uintptr(maxPayload),
		uintptr(isolationJSON),
		uintptr(deceptionJSON),
	)
	return unsafe.Pointer(r1)
}

func FreeSandbox(p unsafe.Pointer) {
	if p == nil {
		return
	}
	if f := proc("pry_bridge_sandbox_free"); f != nil {
		f.Call(uintptr(p))
	}
}

func RunSandbox(session, samplesJSON unsafe.Pointer) Result {
	if session == nil || samplesJSON == nil {
		return Result{RC: -1}
	}
	r, out := callOut("pry_bridge_sandbox_run_ex", uintptr(session), uintptr(samplesJSON))
	r.Payload = out
	return r
}

func Evolve(model, seedJSON, preset unsafe.Pointer) Result {
	if model == nil || seedJSON == nil || preset == nil {
		return Result{RC: -1}
	}
	r, out := callOut("pry_bridge_evolve_ex", uintptr(model), uintptr(seedJSON), uintptr(preset))
	r.Payload = out
	return r
}

func Reverse(binHex unsafe.Pointer) Result {
	if binHex == nil {
		return Result{RC: -1}
	}
	r, out := callOut("pry_bridge_reverse_ex", uintptr(binHex))
	r.Payload = out
	return r
}

func FeatureLoad(path unsafe.Pointer) unsafe.Pointer {
	f := proc("pry_bridge_feature_load")
	if f == nil {
		return nil
	}
	if path == nil {
		return nil
	}
	r1, _, _ := f.Call(uintptr(path))
	return unsafe.Pointer(r1)
}

func FeatureFree(p unsafe.Pointer) {
	if p == nil {
		return
	}
	if f := proc("pry_bridge_feature_free"); f != nil {
		f.Call(uintptr(p))
	}
}

func FeatureArchive(store, reportJSON, source, savePath unsafe.Pointer) Result {
	if store == nil || reportJSON == nil || source == nil || savePath == nil {
		return Result{RC: -1}
	}
	r, out := callOut(
		"pry_bridge_feature_archive_ex",
		uintptr(store),
		uintptr(reportJSON),
		uintptr(source),
		uintptr(savePath),
	)
	r.Payload = out
	return r
}

func FeatureMatch(store, reportJSON unsafe.Pointer) Result {
	if store == nil || reportJSON == nil {
		return Result{RC: -1}
	}
	r, out := callOut("pry_bridge_feature_match_ex", uintptr(store), uintptr(reportJSON))
	r.Payload = out
	return r
}

func FeatureStoreJSON(store unsafe.Pointer) Result {
	if store == nil {
		return Result{RC: -1}
	}
	r, out := callOut("pry_bridge_feature_store_json_ex", uintptr(store))
	r.Payload = out
	return r
}

func FeaturePromote(store unsafe.Pointer, id uint32) int32 {
	if store == nil {
		return -1
	}
	f := proc("pry_bridge_feature_promote")
	if f == nil {
		return -1
	}
	r1, _, _ := f.Call(uintptr(store), uintptr(id))
	return int32(r1)
}

func FeatureSave(store, savePath unsafe.Pointer) int32 {
	if store == nil || savePath == nil {
		return -1
	}
	f := proc("pry_bridge_feature_save")
	if f == nil {
		return -1
	}
	r1, _, _ := f.Call(uintptr(store), uintptr(savePath))
	return int32(r1)
}

func LoadRulesDir(dir unsafe.Pointer) Result {
	if dir == nil {
		return Result{RC: -1}
	}
	r, out := callOut("pry_bridge_load_rules_dir_ex", uintptr(dir))
	r.Payload = out
	return r
}

func RuleAttckMap(dir, importsJSON unsafe.Pointer) Result {
	if dir == nil || importsJSON == nil {
		return Result{RC: -1}
	}
	r, out := callOut("pry_bridge_rule_attck_map_ex", uintptr(dir), uintptr(importsJSON))
	r.Payload = out
	return r
}

func RuleC2Patterns(dir, mitreID unsafe.Pointer) Result {
	if dir == nil {
		return Result{RC: -1}
	}
	var mitrePtr uintptr
	if mitreID != nil {
		mitrePtr = uintptr(mitreID)
	}
	r, out := callOut("pry_bridge_rule_c2_patterns_ex", uintptr(dir), mitrePtr)
	r.Payload = out
	return r
}

func LoadModelDir(dir unsafe.Pointer) Result {
	if dir == nil {
		return Result{RC: -1}
	}
	r, out := callOut("pry_bridge_load_model_dir_ex", uintptr(dir))
	r.Payload = out
	return r
}

func ModelByName(dir, name unsafe.Pointer) Result {
	if dir == nil || name == nil {
		return Result{RC: -1}
	}
	r, out := callOut("pry_bridge_model_by_name_ex", uintptr(dir), uintptr(name))
	r.Payload = out
	return r
}
