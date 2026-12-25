package productcapture_test

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestWfctlCompatibilityIsNonpublishingAndPaired(t *testing.T) {
	data, err := os.ReadFile(".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Runner      string            `yaml:"runs-on"`
			Timeout     int               `yaml:"timeout-minutes"`
			Permissions map[string]string `yaml:"permissions"`
			Env         map[string]string `yaml:"env"`
			Steps       []struct {
				Uses string
				Run  string
				With map[string]any
			}
		}
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}
	job, ok := workflow.Jobs["wfctl-compatibility"]
	if !ok || job.Runner != "ubuntu-latest" || job.Timeout != 12 || len(job.Permissions) != 1 || job.Permissions["contents"] != "read" {
		t.Fatal("probe scope changed")
	}
	if len(job.Steps) != 3 || job.Steps[0].With["persist-credentials"] != false || job.Steps[1].With["cache"] != false {
		t.Fatal("probe checkout/cache contract changed")
	}
	if job.Env["GOPRIVATE"] != "" || job.Env["GONOSUMDB"] != "" || job.Env["GOPROXY"] != "https://proxy.golang.org" || job.Env["GOTOOLCHAIN"] != "local" {
		t.Fatal("probe requires anonymous pinned module resolution")
	}
	run := job.Steps[2].Run
	for _, want := range []string{
		"v0.74.6 e471470fbf82bcf9bb11de338b727b0c38b426c955f1740e0d6e88eca604436a",
		"v0.88.3 0294b30a8057aa50d4a57ebc65063b29a722b9027ed99a44f6f2353aece6df33",
		"v0.93.1 4832a5e4b00509561268ae1ec5867cc04671d530afb575c7dd4462d5238329ce",
		"v0.95.1 0cfe81a03163171e69791b9d52ef2836e274d9e0e713f9c476bd295b02834b1c",
		"CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly",
		"internal/plugin.Version=${version}", "sha256sum -c -",
		"plugin validate-contract --for-publish", "plugin verify-capabilities --binary \"$work/plugin\"",
		"env -i HOME=", "timeout --kill-after=5s 60s", "test \"$failed\" -eq 0",
		"trap 'rm -rf -- \"$work\"' EXIT",
	} {
		if !strings.Contains(run, want) {
			t.Fatalf("missing probe constraint %q", want)
		}
	}
	if strings.Count(run, "sha256sum -c \"$work/plugin.sha256\"") != 2 {
		t.Fatal("binary must be checked before and after each tool")
	}
	encoded, err := yaml.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"secrets.", "github.token", "upload-artifact", "goreleaser", "docker", "repository-dispatch", "git push", "gh release", "provider probe"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("unexpected probe authority: %s", forbidden)
		}
	}
}
