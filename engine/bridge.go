// Command bridge exposes a JSON-in/JSON-out C ABI over the UnfairPlay Go
// packages so the Swift front-end can statically link the recovery engine.
package main

/*
#include <stdlib.h>

typedef void (*ufp_progress_cb)(const char *line, void *ctx);

static void ufp_emit_progress(ufp_progress_cb cb, const char *line, void *ctx) {
	if (cb != NULL) {
		cb(line, ctx);
	}
}
*/
import "C"

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"unsafe"

	"github.com/DrWhax/unfairplay/pkg/fairplay"
	"github.com/DrWhax/unfairplay/pkg/setup"
)

const bridgeVersion = "vfp-engine/0.1.0 (unfairplay ff1743a2983a)"

func main() {}

//export ufp_bridge_version
func ufp_bridge_version() *C.char {
	return C.CString(bridgeVersion)
}

//export ufp_free
func ufp_free(value *C.char) {
	if value != nil {
		C.free(unsafe.Pointer(value))
	}
}

func cstr(value *C.char) string {
	if value == nil {
		return ""
	}
	return C.GoString(value)
}

func respond(value map[string]any) (out *C.char) {
	defer func() {
		if recovered := recover(); recovered != nil {
			payload := map[string]any{
				"ok":    false,
				"error": fmt.Sprintf("bridge panic: %v", recovered),
			}
			encoded, _ := json.Marshal(payload)
			out = C.CString(string(encoded))
		}
	}()
	encoded, err := json.Marshal(value)
	if err != nil {
		encoded, _ = json.Marshal(map[string]any{"ok": false, "error": err.Error()})
	}
	return C.CString(string(encoded))
}

func failure(err error) *C.char {
	if err == nil {
		err = fmt.Errorf("unknown error")
	}
	return respond(map[string]any{"ok": false, "error": err.Error()})
}

func success(key string, value any) (out *C.char) {
	defer func() {
		if recovered := recover(); recovered != nil {
			payload := map[string]any{
				"ok":    false,
				"error": fmt.Sprintf("bridge panic: %v\n%s", recovered, debug.Stack()),
			}
			encoded, _ := json.Marshal(payload)
			out = C.CString(string(encoded))
		}
	}()
	payload := map[string]any{"ok": true, key: value}
	encoded, err := json.Marshal(payload)
	if err != nil {
		encoded, _ = json.Marshal(map[string]any{"ok": false, "error": err.Error()})
	}
	return C.CString(string(encoded))
}

func progressReporter(cb C.ufp_progress_cb, ctx unsafe.Pointer) func(string) {
	if cb == nil {
		return nil
	}
	return func(line string) {
		cLine := C.CString(line)
		defer C.free(unsafe.Pointer(cLine))
		C.ufp_emit_progress(cb, cLine, ctx)
	}
}

// ufp_progress_probe exercises the C-to-Swift progress callback path.
//
//export ufp_progress_probe
func ufp_progress_probe(cb C.ufp_progress_cb, ctx unsafe.Pointer) {
	if cb == nil {
		return
	}
	line := C.CString("progress-probe-ok")
	defer C.free(unsafe.Pointer(line))
	C.ufp_emit_progress(cb, line, ctx)
}

//export ufp_call_doctor
func ufp_call_doctor(ipa *C.char, model *C.char) *C.char {
	report := fairplay.DoctorFairPlay("", cstr(ipa), cstr(model))
	return success("doctor", report)
}

func modelErrors(errorList []string, err error) []string {
	if err == nil {
		return errorList
	}
	return append(errorList, err.Error())
}

//export ufp_call_models
func ufp_call_models(modelPath *C.char) *C.char {
	path := cstr(modelPath)
	if path == "" {
		return failure(fmt.Errorf("model path is empty"))
	}
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return success("models", []fairplay.EnrollmentModelDiagnostic{})
		}
		return failure(err)
	}
	if !info.IsDir() {
		model, inspectErr := fairplay.InspectEnrollmentModel(path)
		if inspectErr != nil {
			return failure(inspectErr)
		}
		return success("models", []fairplay.EnrollmentModelDiagnostic{model})
	}
	if info.Mode().Perm()&0o077 != 0 {
		return failure(fmt.Errorf("模型目录权限必须是 700 或更严格: %s", path))
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return failure(err)
	}
	models := []fairplay.EnrollmentModelDiagnostic{}
	errs := []string{}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || !strings.EqualFold(filepath.Ext(entry.Name()), ".bin") {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		full := filepath.Join(path, name)
		model, inspectErr := fairplay.InspectEnrollmentModel(full)
		if inspectErr != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", name, inspectErr))
			continue
		}
		models = append(models, model)
	}
	payload := map[string]any{"ok": true, "models": models, "errors": errs}
	encoded, _ := json.Marshal(payload)
	return C.CString(string(encoded))
}

//export ufp_call_snapshot_info
func ufp_call_snapshot_info(path *C.char) *C.char {
	snapshot, err := fairplay.ReadEnrollmentSnapshot(cstr(path))
	if err != nil {
		return failure(err)
	}
	defer snapshot.Clear()
	return success("snapshot", map[string]any{
		"product_version": snapshot.ProductVersion,
		"build_version":   snapshot.BuildVersion,
		"sdb_bytes":       len(snapshot.SIDB),
	})
}

//export ufp_call_export
func ufp_call_export(output *C.char, systemState *C.char, sharedState *C.char, iomac *C.char, interfaceName *C.char, productVersion *C.char, buildVersion *C.char) *C.char {
	options := fairplay.EnrollmentExportOptions{
		SystemStatePath:   cstr(systemState),
		SharedStatePath:   cstr(sharedState),
		MACAddressPath:    cstr(iomac),
		HardwareInterface: cstr(interfaceName),
		ProductVersion:    cstr(productVersion),
		BuildVersion:      cstr(buildVersion),
	}
	if options.HardwareInterface == "" {
		options.HardwareInterface = "en0"
	}
	summary, err := setup.ExportEnrollment(context.Background(), options, cstr(output))
	if err != nil {
		return failure(err)
	}
	return success("export", summary)
}

//export ufp_call_setup
func ufp_call_setup(app *C.char, snapshot *C.char, ipa *C.char, modelDir *C.char, interfaceName *C.char, keepWork C.int, cb C.ufp_progress_cb, ctx unsafe.Pointer) *C.char {
	options := setup.Options{
		AppPath:           cstr(app),
		EnrollmentPath:    cstr(snapshot),
		IPAPath:           cstr(ipa),
		ModelDirectory:    cstr(modelDir),
		HardwareInterface: cstr(interfaceName),
		KeepWork:          keepWork != 0,
		Progress:          progressReporter(cb, ctx),
	}
	if options.HardwareInterface == "" {
		options.HardwareInterface = "en0"
	}
	result, err := setup.Run(context.Background(), options)
	if err != nil {
		return failure(err)
	}
	return success("setup", result.Summary)
}

//export ufp_call_decrypt
func ufp_call_decrypt(input *C.char, output *C.char, report *C.char, model *C.char, force C.int, strip C.int) *C.char {
	result, err := fairplay.DecryptIPA(fairplay.DecryptOptions{
		InputPath:        cstr(input),
		OutputPath:       cstr(output),
		ReportPath:       cstr(report),
		ModelPath:        cstr(model),
		Force:            force != 0,
		StripAccountData: strip != 0,
	})
	if err != nil {
		return failure(err)
	}
	summary := map[string]any{
		"output_path":                result.OutputPath,
		"output_sha256":              result.OutputSHA256,
		"report_path":                result.ReportPath,
		"encrypted_images":           result.EncryptedImages,
		"decrypted_pages":            result.DecryptedPages,
		"plaintext_verified":         result.PlaintextVerified,
		"logical_key_sha256":         result.LogicalKeySHA256,
		"logical_key_sha256_by_sinf": result.LogicalKeySHA256BySINF,
		"account_data_stripped":      result.AccountDataStripped,
		"removed_license_files":      result.RemovedLicenseFiles,
		"removed_metadata_fields":    result.RemovedMetadataFields,
	}
	return success("decrypt", summary)
}

//export ufp_call_prepare_macos
func ufp_call_prepare_macos(input *C.char, output *C.char, model *C.char, credential *C.char, force C.int) *C.char {
	result, err := fairplay.PrepareMacOSIPA(fairplay.MacOSPrepareOptions{
		InputPath:      cstr(input),
		OutputPath:     cstr(output),
		ModelPath:      cstr(model),
		CredentialPath: cstr(credential),
		Force:          force != 0,
	})
	if err != nil {
		return failure(err)
	}
	return success("prepare", result)
}

//export ufp_call_convert_decrypted
func ufp_call_convert_decrypted(input *C.char, output *C.char) *C.char {
	result, err := fairplay.ConvertDecryptedIPAToMacOS(context.Background(), fairplay.MacOSAppOptions{
		InputPath:  cstr(input),
		OutputPath: cstr(output),
	})
	if err != nil {
		return failure(err)
	}
	return success("convert", result)
}
