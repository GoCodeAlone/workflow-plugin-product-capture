//go:build linux || darwin

package productcapture_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestWfctlCompatibilityControlsChildGo(t *testing.T) {
	data, err := os.ReadFile(".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct{ Run string }
		}
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}
	steps := workflow.Jobs["wfctl-compatibility"].Steps
	if len(steps) != 3 {
		t.Fatal("missing compatibility run step")
	}
	run := steps[2].Run
	start := strings.Index(run, "go_bin_dir=")
	end := strings.Index(run, "version=$(jq")
	if start < 0 || end <= start {
		t.Fatal("missing preinstalled toolchain preflight")
	}
	preflight := run[start:end]
	probes := regexp.MustCompile(`(?s)if ! (timeout --kill-after=5s 60s env -i HOME=.*?); then`).FindAllStringSubmatch(run, -1)
	if len(probes) != 2 {
		t.Fatal("expected both scrubbed probe invocations")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatal(err)
	}
	// Synthetic values are consumed only by awk and the Go double.
	const matchingGo = "1.2.3"
	for _, goVersion := range []string{matchingGo, "1.2.4"} {
		for i, probe := range probes {
			t.Run(goVersion+"/"+[]string{"contract", "capabilities"}[i], func(t *testing.T) {
				work := t.TempDir()
				binDir := filepath.Join(work, "toolchain", "bin")
				for _, dir := range []string{"home", "tmp", "cache", "modules", "bin", "toolchain/bin"} {
					if err := os.MkdirAll(filepath.Join(work, dir), 0o700); err != nil {
						t.Fatal(err)
					}
				}
				write := func(name, content string, mode os.FileMode) {
					t.Helper()
					if err := os.WriteFile(filepath.Join(work, name), []byte(content), mode); err != nil {
						t.Fatal(err)
					}
				}
				write("go.mod", "module example.invalid/fixture\n\ngo "+goVersion+"\n", 0o600)
				write("toolchain/bin/go", "#!/bin/sh\nset -eu\n"+
					"test \"$#\" -eq 2\n"+
					"test \"$1\" = env\n"+
					"test \"$2\" = GOVERSION\n"+
					"test \"${GOTOOLCHAIN-}\" = local\n"+
					"printf 'go"+matchingGo+"\\n'\n", 0o700)
				write("bin/timeout", `#!/bin/sh
set -eu
base=$(dirname "$(dirname "$0")")
test "$#" -ge 3
test "$1" = --kill-after=5s
test "$2" = 60s
printf '%s %s\n' "$1" "$2" > "$base/timeout-receipt"
shift 2
exec "$@"
`, 0o700)
				write("tool", strings.ReplaceAll(`#!/bin/sh
set -eu
base=$(dirname "$0")
test "${GOTOOLCHAIN-}" = local
test "${GOFLAGS-}" = '-mod=readonly -modcacherw'
test "${GOCACHE-}" = "$base/cache"
test "${GOMODCACHE-}" = "$base/modules"
test "$(command -v go)" = "$base/toolchain/bin/go"
test "$(go env GOVERSION)" = goFIXTURE_GO
printf '%s\n' "$*" > "$base/receipt"
`, "FIXTURE_GO", matchingGo), 0o700)
				cmd := exec.Command(bash, "-eu", "-c", preflight+"\n"+probe[1])
				cmd.Dir = work
				cmd.Env = []string{
					"PATH=" + filepath.Join(work, "bin") + ":" + binDir + ":/usr/bin:/bin",
					"GOTOOLCHAIN=local",
					"work=" + work,
					"tool=" + filepath.Join(work, "tool"),
					"version=0.1.66",
				}
				output, runErr := cmd.CombinedOutput()
				receipt, receiptErr := os.ReadFile(filepath.Join(work, "receipt"))
				timeoutReceipt, timeoutErr := os.ReadFile(filepath.Join(work, "timeout-receipt"))
				if goVersion != matchingGo {
					if runErr == nil || !os.IsNotExist(receiptErr) || !os.IsNotExist(timeoutErr) {
						t.Fatalf("wrong toolchain reached probe: err=%v receiptErr=%v timeoutErr=%v output=%s", runErr, receiptErr, timeoutErr, output)
					}
					return
				}
				if runErr != nil || receiptErr != nil || timeoutErr != nil {
					t.Fatalf("controlled child failed: err=%v receiptErr=%v timeoutErr=%v output=%s", runErr, receiptErr, timeoutErr, output)
				}
				if string(timeoutReceipt) != "--kill-after=5s 60s\n" {
					t.Fatalf("changed timeout invocation: %q", timeoutReceipt)
				}
				want := "plugin validate-contract --for-publish --tag v0.1.66 .\n"
				if i == 1 {
					want = "plugin verify-capabilities --binary " + filepath.Join(work, "plugin") + " .\n"
				}
				if string(receipt) != want {
					t.Fatalf("changed probe invocation: got=%q want=%q", receipt, want)
				}
			})
		}
	}
}
