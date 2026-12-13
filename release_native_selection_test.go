//go:build linux || darwin

package productcapture_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestReleaseNativeArtifactSelection(t *testing.T) {
	data, err := os.ReadFile(".github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct{ Name, Run string }
		}
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}
	var run string
	for _, step := range workflow.Jobs["release"].Steps {
		if step.Name == "Verify capabilities (runtime truth-check)" {
			run = step.Run
		}
	}
	run = strings.ReplaceAll(run, `"${{ runner.temp }}/wfctl-bin/wfctl"`, `"$TEST_WFCTL"`)
	if run == "" || strings.Contains(run, "${{") {
		t.Fatal("missing or unsupported capability step")
	}
	findTool := func(name string) string {
		t.Helper()
		path, err := exec.LookPath(name)
		if err != nil {
			if os.Getenv("GITHUB_ACTIONS") == "true" {
				t.Fatalf("%s is required for the release selector fixture in GitHub Actions: %v", name, err)
			}
			t.Skipf("release selector fixture requires %s", name)
		}
		return path
	}
	bash, jq := findTool("bash"), findTool("jq")
	for _, name := range []string{"normal", "arm64", "zero", "duplicate", "missing-path", "missing-file", "unreadable", "nonexecutable", "wrong-plugin", "wrong-platform", "wrong-build"} {
		t.Run(name, func(t *testing.T) {
			if name == "unreadable" && os.Geteuid() == 0 {
				t.Skip("root bypasses ordinary Unix read permission checks")
			}
			work := t.TempDir()
			for _, dir := range []string{"bin", "dist"} {
				if err := os.Mkdir(filepath.Join(work, dir), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			write := func(path, content string, mode os.FileMode) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(work, path), []byte(content), mode); err != nil {
					t.Fatal(err)
				}
			}
			machine, arch := "x86_64", "amd64"
			if name == "arm64" {
				machine, arch = "aarch64", "arm64"
			}
			write("bin/uname", "#!/bin/sh\ncase \"$1\" in -s) echo Linux;; -m) echo "+machine+";; *) exit 1;; esac\n", 0o700)
			write("bin/wfctl", "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"$TEST_RECEIPT\"\n", 0o700)
			mode := os.FileMode(0o700)
			if name == "unreadable" {
				mode = 0
			}
			if name == "nonexecutable" {
				mode = 0o600
			}
			if name != "missing-file" {
				write("dist/plugin", "inert artifact\n", mode)
			}
			record := map[string]any{
				"type": "Binary", "internal_type": 4,
				"goos": "linux", "goarch": arch,
				"name": "workflow-plugin-product-capture", "path": "dist/plugin",
				"extra": map[string]string{"ID": "workflow-plugin-product-capture"},
			}
			if name == "missing-path" {
				delete(record, "path")
			}
			if name == "wrong-plugin" {
				record["name"] = "workflow-plugin-product-capture-helper"
			}
			if name == "wrong-platform" {
				record["goos"] = "darwin"
			}
			if name == "wrong-build" {
				record["extra"] = map[string]string{"ID": "other-build"}
			}
			records := []map[string]any{record}
			if name == "zero" {
				records = nil
			}
			if name == "duplicate" {
				records = append(records, record)
			}
			if records == nil {
				records = []map[string]any{}
			}
			encoded, err := json.Marshal(records)
			if err != nil {
				t.Fatal(err)
			}
			write("dist/artifacts.json", string(encoded), 0o600)
			receipt := filepath.Join(work, "receipt")
			cmd := exec.Command(bash, "-c", run)
			cmd.Dir = work
			cmd.Env = []string{
				"PATH=" + filepath.Join(work, "bin") + ":" + filepath.Dir(jq) + ":/usr/bin:/bin",
				"TEST_WFCTL=" + filepath.Join(work, "bin", "wfctl"),
				"TEST_RECEIPT=" + receipt,
			}
			output, runErr := cmd.CombinedOutput()
			got, receiptErr := os.ReadFile(receipt)
			if name == "normal" || name == "arm64" {
				if runErr != nil || receiptErr != nil || string(got) != "plugin verify-capabilities --binary dist/plugin .\n" {
					t.Fatalf("normal invocation failed: err=%v receiptErr=%v got=%q output=%s", runErr, receiptErr, got, output)
				}
			} else if runErr == nil || !os.IsNotExist(receiptErr) {
				t.Fatalf("invalid descriptor reached verifier: err=%v receiptErr=%v output=%s", runErr, receiptErr, output)
			}
		})
	}
}
