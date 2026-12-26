package productcapture_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const custodyRepo = "GoCodeAlone/workflow-plugin-product-capture"
const custodyTag = "v0.1.75"
const custodySHA = "0123456789abcdef0123456789abcdef01234567"

type releaseAssetCustody struct {
	Name   string `json:"name"`
	Size   int    `json:"size"`
	Digest string `json:"digest"`
}

type releaseCustodyWorkflowStep struct {
	Name string            `yaml:"name"`
	ID   string            `yaml:"id"`
	Run  string            `yaml:"run"`
	Env  map[string]string `yaml:"env"`
}

func releaseCustodySteps(t *testing.T) (string, string) {
	t.Helper()
	data, err := os.ReadFile(".github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Outputs map[string]string            `yaml:"outputs"`
			Steps   []releaseCustodyWorkflowStep `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}
	release := workflow.Jobs["release"]
	publish := workflow.Jobs["publish-release"]
	var capture, verify string
	captureIndex, capIndex, publishIndex, notifyIndex := -1, -1, -1, -1
	for i, step := range release.Steps {
		switch step.Name {
		case "Verify capabilities (runtime truth-check)":
			capIndex = i
		case "Capture exact generated release asset custody":
			captureIndex = i
			capture = step.Run
			if step.ID != "asset-custody" {
				t.Fatal("missing stable asset custody output identity")
			}
		}
	}
	for i, step := range publish.Steps {
		switch step.Name {
		case "Publish GitHub release":
			publishIndex = i
			verify = step.Run
			if step.Env["GH_TOKEN"] != "${{ github.token }}" || step.Env["EXPECTED_ASSET_CUSTODY"] != "${{ needs.release.outputs.asset_custody }}" {
				t.Fatal("wrong existing token or release job receipt binding")
			}
		case "Notify workflow-registry of new release":
			notifyIndex = i
		}
	}
	if capIndex < 0 || captureIndex <= capIndex || capture == "" || release.Outputs["asset_custody"] != "${{ steps.asset-custody.outputs.assets }}" {
		t.Fatal("generated artifact receipt must follow capability qualification")
	}
	if publishIndex < 0 || notifyIndex <= publishIndex || verify == "" {
		t.Fatal("exact draft custody, publication, and immutable final custody must gate notification")
	}
	return capture, verify
}

func custodyFixture(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("release custody shell fixtures qualify the Linux hosted release runner")
	}
	for _, name := range []string{"bash", "sha256sum"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Fatalf("required fixture tool %s missing", name)
		}
	}
	if _, err := exec.LookPath("jq"); err != nil {
		t.Fatal("required fixture jq missing")
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "dist"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeCustodyFixture(t *testing.T, dir string) []releaseAssetCustody {
	t.Helper()
	var assets []releaseAssetCustody
	var checks strings.Builder
	for _, osName := range []string{"darwin", "linux", "windows"} {
		for _, arch := range []string{"amd64", "arm64"} {
			name := "workflow-plugin-product-capture-" + osName + "-" + arch + ".tar.gz"
			data := []byte("synthetic archive for " + name + "\n")
			if err := os.WriteFile(filepath.Join(dir, "dist", name), data, 0600); err != nil {
				t.Fatal(err)
			}
			hash := fmt.Sprintf("%x", sha256.Sum256(data))
			fmt.Fprintf(&checks, "%s  %s\n", hash, name)
			assets = append(assets, releaseAssetCustody{name, len(data), "sha256:" + hash})
		}
	}
	data := []byte(checks.String())
	if err := os.WriteFile(filepath.Join(dir, "dist", "checksums.txt"), data, 0600); err != nil {
		t.Fatal(err)
	}
	return append([]releaseAssetCustody{{"checksums.txt", len(data), fmt.Sprintf("sha256:%x", sha256.Sum256(data))}}, assets...)
}

func runCustodyShell(t *testing.T, dir, script string, env ...string) ([]byte, error) {
	t.Helper()
	cmd := exec.Command("bash", "-c", script)
	cmd.Dir = dir
	cmd.Env = append([]string{"PATH=" + filepath.Join(dir, "bin") + ":" + os.Getenv("PATH"), "HOME=" + dir, "TMPDIR=" + dir, "LC_ALL=C", "GITHUB_REPOSITORY=" + custodyRepo, "GITHUB_REF_NAME=" + custodyTag, "GITHUB_SHA=" + custodySHA, "GITHUB_OUTPUT=" + filepath.Join(dir, "output")}, env...)
	return cmd.CombinedOutput()
}
func TestReleaseAssetCustodyGatesGeneratedBytes(t *testing.T) {
	capture, _ := releaseCustodySteps(t)
	for _, kind := range []string{"exact", "missing", "empty", "symlink", "wrong-checksum", "extra-checksum", "extra-no-final-newline", "duplicate-checksum", "path-checksum"} {
		t.Run(kind, func(t *testing.T) {
			dir := custodyFixture(t)
			want := writeCustodyFixture(t, dir)
			archive := filepath.Join(dir, "dist", want[1].Name)
			var err error
			switch kind {
			case "missing":
				err = os.Remove(archive)
			case "empty":
				err = os.WriteFile(archive, nil, 0600)
			case "symlink":
				err = os.Remove(archive)
				if err == nil {
					err = os.Symlink(filepath.Join(dir, "dist", want[2].Name), archive)
				}
			case "wrong-checksum":
				err = os.WriteFile(archive, []byte("changed"), 0600)
			case "extra-checksum", "extra-no-final-newline", "duplicate-checksum", "path-checksum":
				f, e := os.OpenFile(filepath.Join(dir, "dist", "checksums.txt"), os.O_APPEND|os.O_WRONLY, 0600)
				if e != nil {
					t.Fatal(e)
				}
				extra := "unexpected extra checksum\n"
				switch kind {
				case "extra-no-final-newline":
					extra = "unexpected extra checksum"
				case "duplicate-checksum":
					extra = strings.TrimPrefix(want[1].Digest, "sha256:") + "  " + want[1].Name + "\n"
				case "path-checksum":
					extra = strings.TrimPrefix(want[1].Digest, "sha256:") + "  ../unexpected-path"
				}
				_, err = f.WriteString(extra)
				_ = f.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			out, err := runCustodyShell(t, dir, capture)
			path := filepath.Join(dir, "output")
			if kind != "exact" {
				if err == nil {
					t.Fatalf("accepted %s: %s", kind, out)
				}
				if b, e := os.ReadFile(path); e == nil && len(b) != 0 {
					t.Fatal("refused input emitted receipt")
				}
				return
			}
			if err != nil {
				t.Fatalf("capture: %v %s", err, out)
			}
			raw, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			var got []releaseAssetCustody
			if err := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(string(raw), "assets="))), &got); err != nil {
				t.Fatal(err)
			}
			if len(got) != len(want) {
				t.Fatalf("got %v want %v", got, want)
			}
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("receipt mismatch %v / %v", got[i], want[i])
				}
			}
		})
	}
}

func TestReleaseAssetCustodyRejectsUnqualifiedPublicRelease(t *testing.T) {
	_, publish := releaseCustodySteps(t)
	var cases []string
	cases = append(cases, "exact", "patch-failure")
	for _, k := range []string{"wrong-tag", "wrong-commit", "unsigned-commit", "missing-asset", "extra-asset", "duplicate-asset", "wrong-digest", "wrong-size", "not-uploaded", "missing-digest", "prerelease", "missing-prerelease", "invalid-json", "multiple-json", "api-failure", "wrong-id"} {
		cases = append(cases, "pre-"+k, "post-"+k)
	}
	cases = append(cases, "pre-non-draft", "pre-missing-release", "pre-duplicate-tag", "pre-no-receipt", "pre-malformed-receipt", "pre-missing-receipt-asset", "post-draft", "post-mutable", "post-missing-immutable", "post-missing-published-at")
	for _, kind := range cases {
		t.Run(kind, func(t *testing.T) {
			dir := custodyFixture(t)
			want := writeCustodyFixture(t, dir)
			receipt, _ := json.Marshal(want)
			makeRelease := func(draft bool) map[string]any {
				assets := []map[string]any{}
				for _, a := range want {
					assets = append(assets, map[string]any{"name": a.Name, "size": a.Size, "digest": a.Digest, "state": "uploaded"})
				}
				r := map[string]any{"id": 12345, "tag_name": custodyTag, "draft": draft, "immutable": !draft, "prerelease": false, "assets": assets}
				if !draft {
					r["published_at"] = "2026-01-01T00:00:00Z"
				}
				return r
			}
			makeCommit := func() map[string]any {
				return map[string]any{"sha": custodySHA, "commit": map[string]any{"verification": map[string]any{"verified": true}}}
			}
			draft, published := makeRelease(true), makeRelease(false)
			preCommit, postCommit := makeCommit(), makeCommit()
			mutate := func(mode string, r, c map[string]any) {
				assets := r["assets"].([]map[string]any)
				switch mode {
				case "wrong-tag":
					r["tag_name"] = "v0.1.76"
				case "wrong-commit":
					c["sha"] = strings.Repeat("a", 40)
				case "unsigned-commit":
					c["commit"] = map[string]any{"verification": map[string]any{"verified": false}}
				case "missing-asset":
					r["assets"] = assets[:6]
				case "extra-asset":
					r["assets"] = append(assets, map[string]any{"name": "extra", "size": 1, "digest": "sha256:" + strings.Repeat("a", 64), "state": "uploaded"})
				case "duplicate-asset":
					assets[1] = assets[0]
				case "wrong-digest":
					assets[1]["digest"] = "sha256:" + strings.Repeat("b", 64)
				case "wrong-size":
					assets[1]["size"] = 1000
				case "not-uploaded":
					assets[1]["state"] = "new"
				case "missing-digest":
					delete(assets[1], "digest")
				case "prerelease":
					r["prerelease"] = true
				case "missing-prerelease":
					delete(r, "prerelease")
				case "wrong-id":
					if strings.HasPrefix(kind, "pre-") {
						r["id"] = 0
					} else {
						r["id"] = 67890
					}
				case "non-draft":
					r["draft"] = false
				case "draft":
					r["draft"] = true
				case "mutable":
					r["immutable"] = false
				case "missing-immutable":
					delete(r, "immutable")
				case "missing-published-at":
					delete(r, "published_at")
				}
			}
			if strings.HasPrefix(kind, "pre-") {
				mutate(strings.TrimPrefix(kind, "pre-"), draft, preCommit)
			}
			if strings.HasPrefix(kind, "post-") {
				mutate(strings.TrimPrefix(kind, "post-"), published, postCommit)
			}
			// Real --paginate --slurp response is a single JSON array of page arrays.
			listing := [][]map[string]any{{draft, {"id": 99, "tag_name": "v0.1.74", "draft": false}}}
			if kind == "pre-missing-release" {
				listing = [][]map[string]any{{{"id": 99, "tag_name": "v0.1.74"}}}
			}
			if kind == "pre-duplicate-tag" {
				listing = append(listing, []map[string]any{draft})
			}
			switch kind {
			case "pre-no-receipt":
				receipt = nil
			case "pre-malformed-receipt":
				receipt = []byte("not-json")
			case "pre-missing-receipt-asset":
				receipt, _ = json.Marshal(want[:6])
			}
			dr, _ := json.Marshal(listing)
			rel, _ := json.Marshal(published)
			pre, _ := json.Marshal(preCommit)
			post, _ := json.Marshal(postCommit)
			if kind == "pre-invalid-json" {
				dr = []byte("not-json")
			}
			if kind == "post-invalid-json" {
				rel = []byte("not-json")
			}
			if kind == "pre-multiple-json" {
				dr = append(append([]byte{}, dr...), append([]byte("\n"), dr...)...)
			}
			if kind == "post-multiple-json" {
				rel = append(append([]byte{}, rel...), append([]byte("\n"), rel...)...)
			}
			calls := filepath.Join(dir, "calls")
			stub := `#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == api && "$2" == --method ]]
case "$3:${@: -1}" in
  GET:repos/GoCodeAlone/workflow-plugin-product-capture/commits/v0.1.75)
    echo commit >> "$CALLS"
    if grep -Fxq patch "$CALLS"; then printf '%s\n' "$POST_COMMIT_JSON"; else printf '%s\n' "$PRE_COMMIT_JSON"; fi ;;
  'GET:repos/GoCodeAlone/workflow-plugin-product-capture/releases?per_page=100')
    echo draft >> "$CALLS"; [[ "$MODE" != pre-api-failure ]] || exit 9
    printf '%s\n' "$DRAFT_JSON" ;;
  PATCH:repos/GoCodeAlone/workflow-plugin-product-capture/releases/12345)
    [[ "$*" == 'api --method PATCH -F draft=false repos/GoCodeAlone/workflow-plugin-product-capture/releases/12345' ]]
    echo patch >> "$CALLS"; [[ "$MODE" != patch-failure ]] || exit 9 ;;
  GET:repos/GoCodeAlone/workflow-plugin-product-capture/releases/tags/v0.1.75)
    echo published >> "$CALLS"; [[ "$MODE" != post-api-failure ]] || exit 9
    printf '%s\n' "$RELEASE_JSON" ;;
  *) exit 97 ;;
esac
`
			if err := os.WriteFile(filepath.Join(dir, "bin", "gh"), []byte(stub), 0700); err != nil {
				t.Fatal(err)
			}
			out, err := runCustodyShell(t, dir, publish, "EXPECTED_ASSET_CUSTODY="+string(receipt), "DRAFT_JSON="+string(dr), "RELEASE_JSON="+string(rel), "PRE_COMMIT_JSON="+string(pre), "POST_COMMIT_JSON="+string(post), "CALLS="+calls, "MODE="+kind)
			if (kind == "exact") != (err == nil) {
				t.Fatalf("kind %s: %v %s", kind, err, out)
			}
			b, _ := os.ReadFile(calls)
			got := strings.Count(string(b), "patch\n")
			wantPatch := 0
			if kind == "exact" || kind == "patch-failure" || strings.HasPrefix(kind, "post-") {
				wantPatch = 1
			}
			if got != wantPatch {
				t.Fatalf("unexpected publish calls for %s: got %d want %d, log %q", kind, got, wantPatch, b)
			}
			if kind == "exact" && string(b) != "commit\ndraft\npatch\ncommit\npublished\n" {
				t.Fatalf("wrong release custody sequence %q", b)
			}
		})
	}
}

func TestReleaseCoordinatorPreTagRequiresActualImmutablePolicy(t *testing.T) {
	script, err := filepath.Abs("scripts/check-release-immutability.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"exact", "disabled", "missing-setting", "malformed-setting", "multiple-setting", "denied", "wrong-main", "unsigned-main", "existing-tag", "existing-release", "bad-sha", "bad-tag"} {
		t.Run(kind, func(t *testing.T) {
			dir := custodyFixture(t)
			settings := `{"enabled":true,"enforced_by_owner":false}`
			main := fmt.Sprintf(`{"sha":%q,"commit":{"verification":{"verified":true}}}`, custodySHA)
			refs := `[]`
			releases := `[[{"tag_name":"v0.1.74","draft":false}]]`
			sha, tag := custodySHA, custodyTag
			switch kind {
			case "disabled":
				settings = `{"enabled":false}`
			case "missing-setting":
				settings = `{}`
			case "malformed-setting":
				settings = `{"enabled":"true"}`
			case "multiple-setting":
				settings = `{"enabled":false} {"enabled":true}`
			case "wrong-main":
				main = fmt.Sprintf(`{"sha":%q,"commit":{"verification":{"verified":true}}}`, strings.Repeat("a", 40))
			case "unsigned-main":
				main = fmt.Sprintf(`{"sha":%q,"commit":{"verification":{"verified":false}}}`, custodySHA)
			case "existing-tag":
				refs = `[{"ref":"refs/tags/v0.1.75"}]`
			case "existing-release":
				releases = `[[{"tag_name":"v0.1.75","draft":true}]]`
			case "bad-sha":
				sha = "main"
			case "bad-tag":
				tag = "latest"
			}
			stub := `#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == api && "$2" == --method && "$3" == GET ]]
case "${@: -1}" in
  repos/GoCodeAlone/workflow-plugin-product-capture/immutable-releases) [[ "$MODE" != denied ]] || exit 9; printf '%s\n' "$SETTINGS_JSON" ;;
  repos/GoCodeAlone/workflow-plugin-product-capture/commits/main) printf '%s\n' "$MAIN_JSON" ;;
  repos/GoCodeAlone/workflow-plugin-product-capture/git/matching-refs/tags/v0.1.75) printf '%s\n' "$REFS_JSON" ;;
  'repos/GoCodeAlone/workflow-plugin-product-capture/releases?per_page=100') printf '%s\n' "$RELEASES_JSON" ;;
  *) exit 97 ;;
esac
`
			if err := os.WriteFile(filepath.Join(dir, "bin", "gh"), []byte(stub), 0700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", script, sha, tag)
			cmd.Dir = dir
			cmd.Env = []string{"PATH=" + filepath.Join(dir, "bin") + ":" + os.Getenv("PATH"), "HOME=" + dir, "TMPDIR=" + dir, "LC_ALL=C", "MODE=" + kind, "SETTINGS_JSON=" + settings, "MAIN_JSON=" + main, "REFS_JSON=" + refs, "RELEASES_JSON=" + releases}
			out, err := cmd.CombinedOutput()
			if (kind == "exact") != (err == nil) {
				t.Fatalf("%s: %v %s", kind, err, out)
			}
		})
	}
}
