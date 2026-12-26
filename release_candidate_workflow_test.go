package productcapture_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func prospectiveReleaseCandidateSteps(t *testing.T) (string, string) {
	t.Helper()
	const path = ".github/workflows/release-candidate.yml"
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		On          map[string]any    `yaml:"on"`
		Permissions map[string]string `yaml:"permissions"`
		Jobs        map[string]struct {
			Runner  string            `yaml:"runs-on"`
			Timeout int               `yaml:"timeout-minutes"`
			Env     map[string]string `yaml:"env"`
			Steps   []struct {
				Uses string         `yaml:"uses"`
				Run  string         `yaml:"run"`
				With map[string]any `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}
	job, ok := workflow.Jobs["validate"]
	if !ok || len(workflow.Jobs) != 1 || len(workflow.On) != 1 || workflow.On["workflow_dispatch"] == nil || len(workflow.Permissions) != 1 || workflow.Permissions["contents"] != "read" || job.Runner != "ubuntu-latest" || job.Timeout != 12 || len(job.Steps) != 4 {
		t.Fatal("prospective candidate trigger, permissions, or hosted job changed")
	}
	if job.Env["CANDIDATE_REF"] != "${{ inputs.candidate_ref }}" || job.Env["CANDIDATE_TAG"] != "${{ inputs.candidate_tag }}" || job.Env["GOPRIVATE"] != "" || job.Env["GOPROXY"] != "https://proxy.golang.org" || job.Steps[1].With["persist-credentials"] != false || job.Steps[2].With["cache"] != false {
		t.Fatal("candidate identity, anonymous source, or pinned CLI installation changed")
	}
	// User input is comparison evidence, never checkout authority. Explicit
	// event-SHA checkout plus disabled cache avoids privileged untrusted source.
	if !strings.HasPrefix(job.Steps[1].Uses, "actions/checkout@") || len(job.Steps[1].With) != 2 || job.Steps[1].With["ref"] != "${{ github.sha }}" {
		t.Fatal("candidate checkout must select only trusted event SHA, never candidate_ref input")
	}
	if !strings.HasPrefix(job.Steps[2].Uses, "actions/setup-go@") || job.Steps[2].With["cache"] != false {
		t.Fatal("candidate setup must not enable cache")
	}

	for _, want := range []string{`test "$GITHUB_REF" = refs/heads/main`, `test "$CANDIDATE_REF" = "$GITHUB_SHA"`, `^[0-9a-f]{40}$`, `[[ "$CANDIDATE_TAG" =~ ^v`} {
		if !strings.Contains(job.Steps[0].Run, want) {
			t.Fatalf("missing required candidate input gate %q", want)
		}
	}
	for _, want := range []string{`test "$(git rev-parse HEAD)" = "$GITHUB_SHA"`, `test "$(git rev-parse HEAD)" = "$CANDIDATE_REF"`, `test "$(uname -s)" = Linux`, `test "$(uname -m)" = x86_64`, `--proto '=https' --proto-redir '=https'`, `--connect-timeout 10 --max-time 120 --max-filesize 160000000`, `https://github.com/GoCodeAlone/workflow/releases/download/v0.96.2/wfctl-linux-amd64`, `chmod 500 "$wfctl_bin"`, `ad4d84a3166be89f380428d7557ec8059a858a6c124ecf0cae474fec4ffda093`, `sha256sum -c -`, `WFCTL_NO_UPDATE_CHECK=1 "$wfctl_bin" version`, `= v0.96.2`, `go run ./cmd/release-prep --tag "$CANDIDATE_TAG"`, `go test ./internal/conformance -run '^TestCandidateReleaseMetadataAndDocumentation$' -count=1 -json`, `--arg name TestCandidateReleaseMetadataAndDocumentation`, `go test ./internal/provider -run '^TestLinuxProcessExecutableIsChromeRecognizesTranslatedChrome$' -count=1 -json`, `--arg pkg github.com/GoCodeAlone/workflow-plugin-product-capture/internal/provider`, `--arg name TestLinuxProcessExecutableIsChromeRecognizesTranslatedChrome`, `"$work/chrome-events.jsonl"`, `.Package == $pkg and .Test == $name`, `.Action == "pass"`, `.Action == "skip" or .Action == "fail"`, `WFCTL_NO_UPDATE_CHECK=1 "$wfctl_bin" plugin validate-contract --for-publish --tag "$CANDIDATE_TAG" .`, `test -z "$(git status --porcelain)"`, `Qualified prospective tag %s for exact commit %s`} {
		if !strings.Contains(job.Steps[3].Run, want) {
			t.Fatalf("missing pretag validation evidence %q", want)
		}
	}
	for _, step := range job.Steps {
		for _, forbidden := range []string{"${{", "--write", "docker", "repository-dispatch", "git push", "gh release", "secrets."} {
			if strings.Contains(step.Run, forbidden) {
				t.Fatalf("unexpected shell interpolation or publication authority %q", forbidden)
			}
		}
	}
	assertWorkflowUsesPinnedActions(t, path, string(data))
	run := job.Steps[3].Run
	hash := strings.Index(run, "sha256sum -c -")
	chmod := strings.Index(run, `chmod 500 "$wfctl_bin"`)
	version := strings.Index(run, `WFCTL_NO_UPDATE_CHECK=1 "$wfctl_bin" version`)
	if hash < 0 || chmod <= hash || version <= chmod {
		t.Fatal("the independently pinned checksum must precede executable mode and first execution")
	}
	return job.Steps[0].Run, run
}

func TestProspectiveReleaseCandidateIsReadOnlyAndExact(t *testing.T) {
	prospectiveReleaseCandidateSteps(t)
}

func TestProspectiveReleaseCandidateRejectsDownloadedImpostorBeforeExecution(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("exact hosted Linux amd64 release-candidate fixture")
	}
	_, run := prospectiveReleaseCandidateSteps(t)
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name, contents string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(bin, name), []byte(contents), 0700); err != nil {
			t.Fatal(err)
		}
	}
	// Simulate a downloaded executable advertising the *correct* version. It
	// must not get to print it or perform any side effect: the real sha256sum
	// must reject these bytes before chmod/first execution.
	write("curl", `#!/usr/bin/env bash
set -euo pipefail
while [[ $# -gt 0 ]]; do
  if [[ "$1" == -o ]]; then
    cat > "$2" <<'IMPOSTOR'
#!/usr/bin/env bash
printf 'ran' > "$EXECUTION_MARKER"
printf 'v0.96.2\n'
IMPOSTOR
    exit 0
  fi
  shift
done
exit 1
`)
	write("git", `#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == 'rev-parse HEAD' ]]
printf '%s\n' "$CANDIDATE_REF"
`)
	write("go", `#!/usr/bin/env bash
printf 'go ran' > "$EXECUTION_MARKER"
exit 99
`)
	marker := filepath.Join(root, "executed")
	cmd := exec.Command("bash", "-c", run)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "RUNNER_TEMP="+root,
		"CANDIDATE_REF="+strings.Repeat("a", 40), "GITHUB_SHA="+strings.Repeat("a", 40), "CANDIDATE_TAG=v0.2.0", "EXECUTION_MARKER="+marker)
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "FAILED") {
		t.Fatalf("expected real checksum refusal before execution: %v\n%s", err, out)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("unverified binary or Go validation executed: %v", err)
	}
}

func TestProspectiveReleaseCandidateInputMustMatchMainEventBeforeCheckout(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("bash workflow precheck fixture")
	}
	gate, _ := prospectiveReleaseCandidateSteps(t)
	exact := strings.Repeat("a", 40)
	for _, tc := range []struct {
		name, ref, sha, candidate, tag string
		want                           bool
	}{
		{"valid", "refs/heads/main", exact, exact, "v0.1.73", true},
		{"wrong ref", "refs/heads/feature", exact, exact, "v0.1.73", false},
		{"different candidate", "refs/heads/main", exact, strings.Repeat("b", 40), "v0.1.73", false},
		{"malformed candidate", "refs/heads/main", exact, "main", "v0.1.73", false},
		{"injection candidate", "refs/heads/main", exact, "$(echo injected)", "v0.1.73", false},
		{"invalid tag", "refs/heads/main", exact, exact, "latest", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Actual workflow shell with marker only after gate, no checkout/network.
			cmd := exec.Command("bash", "-c", gate+"\nprintf 'checkout-permitted\\n'\n")
			cmd.Env = append(os.Environ(), "GITHUB_REF="+tc.ref, "GITHUB_SHA="+tc.sha, "CANDIDATE_REF="+tc.candidate, "CANDIDATE_TAG="+tc.tag)
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.want || strings.Contains(string(out), "checkout-permitted") != tc.want {
				t.Fatalf("unexpected precheckout gate result: err=%v output=%s", err, out)
			}
		})
	}
}
