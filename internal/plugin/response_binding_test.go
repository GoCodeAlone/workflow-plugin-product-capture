package plugin

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	goplugin "github.com/GoCodeAlone/go-plugin"
	"github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
	"github.com/GoCodeAlone/workflow/config"
	"github.com/GoCodeAlone/workflow/plugin/external/contract"
	pb "github.com/GoCodeAlone/workflow/plugin/external/proto"
	sdk "github.com/GoCodeAlone/workflow/plugin/external/sdk"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/structpb"
	"gopkg.in/yaml.v3"
)

const sdkFixtureEnv = "PRODUCT_CAPTURE_BINDING_SDK_TEST_CHILD"

func TestMain(m *testing.M) {
	if os.Getenv(sdkFixtureEnv) == "1" {
		sdk.Serve(NewPlugin())
		return
	}
	os.Exit(m.Run())
}

func validBindingProof(task protocol.Task) protocol.ProofReceipt {
	leased := task
	leased.Status = protocol.TaskLeased
	proof := protocol.ProofReceipt{
		ID: "proof-1", TaskID: task.ID, OrgID: task.OrgID, PoolID: task.PoolID, PolicyID: task.PolicyID,
		InputHash: task.InputHash, TaskHash: protocol.CanonicalHash(leased), DependencyClosureHash: protocol.CanonicalHash(task.Workload),
		WorkerID: "worker-1", Executor: protocol.ExecutorRef{Provider: "product-capture-browser", Version: "v1.0.0", ExecutionSecurityTier: protocol.ExecutionSandboxedContainer, ProofTier: protocol.ProofArtifactHash, ImageDigest: "sha256:" + strings.Repeat("a", 64), RootFSDigest: "sha256:" + strings.Repeat("b", 64)},
		StartedAt: task.RequestedAt, FinishedAt: task.RequestedAt.Add(time.Second), ArtifactHash: "sha256:" + strings.Repeat("c", 64),
		Verifier:      protocol.VerifierResult{Provider: "artifact-hash", Status: protocol.VerificationAccepted},
		ResultPreview: map[string]any{"title": "synthetic scoped result", "requires_user_confirmation": false},
	}
	proof.AgentSignature = protocol.SoftwareAgentProofSignature(proof)
	return proof
}

type bindingCase struct {
	name              string
	mutateAck         func(*protocol.Task)
	normalizeAck      bool
	proofFromSnapshot bool
	mutateSnapshot    func(*protocol.Task)
	mutateProof       func(*protocol.ProofReceipt)
	ackFailure        string
	proofAttempt      string
	wantRefusal       bool
	allowMissingProof bool
	noProofRead       bool
}

func bindingCases() []bindingCase {
	return []bindingCase{
		{name: "valid"}, // Existing legacy receipt omits the optional attempt ID.
		{name: "valid-optional-attempt-id", proofAttempt: strings.Repeat("a", 64)},
		{name: "invalid-attempt-id", proofAttempt: "not-an-attempt", wantRefusal: true},
		{name: "invalid-ack-status", mutateAck: func(t *protocol.Task) { t.Status = "" }, wantRefusal: true, noProofRead: true},
		{name: "duplicate-ack-object", ackFailure: "duplicate", wantRefusal: true, noProofRead: true},
		{name: "redirect-ack-one-shot", ackFailure: "redirect", wantRefusal: true, noProofRead: true},
		{name: "advertised-length-ack-one-shot", ackFailure: "advertised-length", wantRefusal: true, noProofRead: true},
		{name: "unavailable-ack-one-shot", ackFailure: "unavailable", wantRefusal: true, noProofRead: true},
		{name: "valid-server-normalized-ack", normalizeAck: true},
		{name: "stale-ack-requested-at", mutateAck: func(t *protocol.Task) { t.RequestedAt = t.RequestedAt.Add(-time.Hour) }, wantRefusal: true, noProofRead: true},
		{name: "stale-ack-signature", mutateAck: func(t *protocol.Task) { t.Signature.Value = "old-signature" }, wantRefusal: true, noProofRead: true},
		{name: "stale-ack-labels", mutateAck: func(t *protocol.Task) { t.Labels = map[string]string{"owner": "old-owner"} }, wantRefusal: true, noProofRead: true},
		{name: "stale-ack-timeout", mutateAck: func(t *protocol.Task) { t.TimeoutSeconds++ }, wantRefusal: true, noProofRead: true},
		{name: "unexpected-ack-hardware-class", mutateAck: func(t *protocol.Task) { t.Requirements.HardwareClass = "old-hardware" }, wantRefusal: true, noProofRead: true},
		{name: "stale-snapshot-requested-at", mutateSnapshot: func(t *protocol.Task) { t.RequestedAt = t.RequestedAt.Add(-time.Hour) }, proofFromSnapshot: true, wantRefusal: true, noProofRead: true},
		{name: "stale-snapshot-signature", mutateSnapshot: func(t *protocol.Task) { t.Signature.Value = "old-signature" }, proofFromSnapshot: true, wantRefusal: true, noProofRead: true},
		{name: "stale-snapshot-labels", mutateSnapshot: func(t *protocol.Task) { t.Labels = map[string]string{"owner": "old-owner"} }, proofFromSnapshot: true, wantRefusal: true, noProofRead: true},
		{name: "stale-snapshot-timeout", mutateSnapshot: func(t *protocol.Task) { t.TimeoutSeconds++ }, proofFromSnapshot: true, wantRefusal: true, noProofRead: true},
		{name: "stale-snapshot-requirements", mutateSnapshot: func(t *protocol.Task) { t.Requirements.ExecutorProvider = "old-executor" }, proofFromSnapshot: true, wantRefusal: true, noProofRead: true},
		{name: "stale-snapshot-proof-policy", mutateSnapshot: func(t *protocol.Task) { t.ProofPolicy.Quorum = 2 }, proofFromSnapshot: true, wantRefusal: true, noProofRead: true},
		{name: "stale-snapshot-network-policy", mutateSnapshot: func(t *protocol.Task) { t.NetworkPolicy.Mode = protocol.NetworkModeDirect }, proofFromSnapshot: true, wantRefusal: true, noProofRead: true},
		{name: "stale-snapshot-p2p-policy", mutateSnapshot: func(t *protocol.Task) { t.P2PSessionPolicy = &protocol.P2PSessionPolicy{SessionID: "old-session"} }, proofFromSnapshot: true, wantRefusal: true, noProofRead: true},
		{name: "stale-snapshot-access-policy", mutateSnapshot: func(t *protocol.Task) { t.AccessPolicy.ArtifactVisibility = "private" }, proofFromSnapshot: true, wantRefusal: true, noProofRead: true},
		{name: "stale-snapshot-residue-policy", mutateSnapshot: func(t *protocol.Task) { t.ResiduePolicy.WipeOnFailure = true }, proofFromSnapshot: true, wantRefusal: true, noProofRead: true},
		{name: "stale-snapshot-resource-limits", mutateSnapshot: func(t *protocol.Task) { t.ResourceLimits.CPUPercent = 10 }, proofFromSnapshot: true, wantRefusal: true, noProofRead: true},
		{name: "valid-proof-optional-missing", allowMissingProof: true},
		{name: "foreign-ack-id", mutateAck: func(t *protocol.Task) { t.ID = "foreign-task" }, wantRefusal: true, noProofRead: true},
		{name: "foreign-ack-org", mutateAck: func(t *protocol.Task) { t.OrgID = "foreign-org" }, wantRefusal: true, noProofRead: true},
		{name: "foreign-snapshot-product", mutateSnapshot: func(t *protocol.Task) { t.ProductID = "foreign-product" }, wantRefusal: true, noProofRead: true},
		{name: "foreign-snapshot-protocol", mutateSnapshot: func(t *protocol.Task) { t.ProtocolVersion = "foreign-version" }, wantRefusal: true, noProofRead: true},
		{name: "rejected-proof", mutateProof: func(p *protocol.ProofReceipt) { p.Verifier.Status = protocol.VerificationRejected }, wantRefusal: true},
		{name: "missing-proof-signature", mutateProof: func(p *protocol.ProofReceipt) { p.AgentSignature = "" }, wantRefusal: true},
		{name: "foreign-snapshot-org", mutateSnapshot: func(t *protocol.Task) { t.OrgID = "foreign-org" }, wantRefusal: true, noProofRead: true},
		{name: "foreign-snapshot-pool", mutateSnapshot: func(t *protocol.Task) { t.PoolID = "foreign-pool" }, wantRefusal: true, noProofRead: true},
		{name: "foreign-snapshot-policy", mutateSnapshot: func(t *protocol.Task) { t.PolicyID = "foreign-policy" }, wantRefusal: true, noProofRead: true},
		{name: "foreign-snapshot-input", mutateSnapshot: func(t *protocol.Task) { t.InputHash = "sha256:" + strings.Repeat("f", 64) }, wantRefusal: true, noProofRead: true},
		{name: "missing-snapshot-input", mutateSnapshot: func(t *protocol.Task) { t.InputHash = "" }, wantRefusal: true, noProofRead: true},
		{name: "foreign-snapshot-workload", mutateSnapshot: func(t *protocol.Task) {
			t.Workload.Provider.Input = json.RawMessage(`{"url":"https://example.invalid/other"}`)
		}, wantRefusal: true, noProofRead: true},
		{name: "foreign-proof-org", mutateProof: func(p *protocol.ProofReceipt) { p.OrgID = "foreign-org" }, wantRefusal: true},
		{name: "foreign-proof-pool", mutateProof: func(p *protocol.ProofReceipt) { p.PoolID = "foreign-pool" }, wantRefusal: true},
		{name: "foreign-proof-policy", mutateProof: func(p *protocol.ProofReceipt) { p.PolicyID = "foreign-policy" }, wantRefusal: true},
		{name: "foreign-proof-input", mutateProof: func(p *protocol.ProofReceipt) { p.InputHash = "sha256:" + strings.Repeat("f", 64) }, wantRefusal: true},
		{name: "missing-proof-scope", mutateProof: func(p *protocol.ProofReceipt) { p.OrgID = "" }, wantRefusal: true},
		{name: "foreign-proof-task-hash", mutateProof: func(p *protocol.ProofReceipt) { p.TaskHash = "sha256:" + strings.Repeat("f", 64) }, wantRefusal: true},
		{name: "foreign-proof-closure-hash", mutateProof: func(p *protocol.ProofReceipt) { p.DependencyClosureHash = "sha256:" + strings.Repeat("f", 64) }, wantRefusal: true},
		{name: "accepted-proof-nonzero-exit", mutateProof: func(p *protocol.ProofReceipt) { p.ExitCode = 1 }, wantRefusal: true},
	}
}

type bindingReads struct {
	submits, snapshots, proofs, redirects int
}

func bindingFixture(t *testing.T, tc bindingCase) (map[string]any, func() bindingReads) {
	t.Helper()
	var mu sync.Mutex
	var submitted, canonical, observed protocol.Task
	var reads bindingReads
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/tasks":
			reads.submits++
			if err := json.NewDecoder(r.Body).Decode(&submitted); err != nil {
				t.Error(err)
				http.Error(w, "bad fixture", 400)
				return
			}
			ack := submitted
			if tc.normalizeAck {
				ack.Signature.Verified = true
				ack.Requirements.ExecutorProvider = "product-capture-browser"
				ack.Requirements.ExecutionSecurityTier = protocol.ExecutionSandboxedContainer
				ack.Requirements.ProofTier = protocol.ProofArtifactHash
				ack.ProofPolicy = protocol.ProofPolicy{Quorum: 1}
				ack.NetworkPolicy.Mode = protocol.NetworkModeDirect
			}
			if tc.mutateAck != nil {
				tc.mutateAck(&ack)
			}
			canonical = ack
			switch tc.ackFailure {
			case "redirect":
				// A 307 can replay the original request body. The redirect
				// target below is deliberately observable and never trusted.
				http.Redirect(w, r, "/redirect-target", http.StatusTemporaryRedirect)
				return
			case "unavailable":
				http.Error(w, "fixture unavailable", http.StatusServiceUnavailable)
				return
			case "duplicate":
				payload, err := json.Marshal(ack)
				if err != nil {
					t.Error(err)
					http.Error(w, "bad fixture", http.StatusInternalServerError)
					return
				}
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"task":` + string(payload) + `,"task":` + string(payload) + `}`))
				return
			case "advertised-length":
				// Advertise more than Core's default 32 MiB ceiling without
				// allocating or sending a large response in each parity case.
				// This checks the header preflight only; Core covers actual streamed bounds.
				w.Header().Set("Content-Length", "33554433")
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"task": ack})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/tasks":
			reads.snapshots++
			// Deeply detach mutable provider fields from the exact submitted task.
			payload, _ := json.Marshal(canonical)
			var snapshot protocol.Task
			if err := json.Unmarshal(payload, &snapshot); err != nil {
				t.Error(err)
				http.Error(w, "bad fixture", 500)
				return
			}
			snapshot.Status = protocol.TaskSucceeded
			if tc.mutateSnapshot != nil {
				tc.mutateSnapshot(&snapshot)
			}
			observed = snapshot
			_ = json.NewEncoder(w).Encode(map[string]any{"tasks": []protocol.Task{snapshot}, "stalls": []any{}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/proofs":
			reads.proofs++
			if tc.proofAttempt != "" && r.Header.Get("X-Workflow-Compute-Lease-Attempt-Binding") != "v1" {
				t.Error("attempt-aware proof read did not negotiate the wire version")
				http.Error(w, "bad fixture", http.StatusBadRequest)
				return
			}
			if tc.allowMissingProof {
				_ = json.NewEncoder(w).Encode(map[string]any{"proofs": []protocol.ProofReceipt{}})
				return
			}
			proofTask := canonical
			if tc.proofFromSnapshot {
				proofTask = observed
			}
			proof := validBindingProof(proofTask)
			if tc.mutateProof != nil {
				tc.mutateProof(&proof)
				if proof.AgentSignature != "" {
					proof.AgentSignature = protocol.SoftwareAgentProofSignature(proof)
				}
			}
			if tc.proofAttempt != "" {
				// Supply the optional ID on the wire. Decode it into the
				// dependency's receipt type before signing, so the upgraded
				// Core includes the field in the synthetic signature. This is
				// an observed receipt, not host-side attempt authority.
				payload, err := json.Marshal(proof)
				if err != nil {
					t.Error(err)
					return
				}
				var wire map[string]json.RawMessage
				if err := json.Unmarshal(payload, &wire); err != nil {
					t.Error(err)
					return
				}
				wire["lease_attempt_id"], _ = json.Marshal(tc.proofAttempt)
				payload, err = json.Marshal(wire)
				if err != nil {
					t.Error(err)
					return
				}
				if err := json.Unmarshal(payload, &proof); err != nil {
					t.Error(err)
					return
				}
				wire["agent_signature"], _ = json.Marshal(protocol.SoftwareAgentProofSignature(proof))
				_ = json.NewEncoder(w).Encode(map[string]any{"proofs": []map[string]json.RawMessage{wire}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"proofs": []protocol.ProofReceipt{proof}})
		case r.URL.Path == "/redirect-target":
			reads.redirects++
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"task": canonical})
		default:
			t.Errorf("unexpected fixture request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	cfg := productCaptureConfigMap(server.URL)
	if tc.allowMissingProof {
		cfg["require_proof"] = false
	}
	cfg["id"] = "shared-task-id"
	cfg["poll_interval"] = "1ms"
	cfg["wait_timeout"] = "100ms"
	return cfg, func() bindingReads { mu.Lock(); defer mu.Unlock(); return reads }
}

func requireBindingResult(t *testing.T, tc bindingCase, result *sdk.StepResult, reads bindingReads) {
	t.Helper()
	if reads.submits != 1 || reads.redirects != 0 {
		t.Fatalf("submission repeated or redirected: %+v", reads)
	}
	if (tc.ackFailure != "" || tc.mutateAck != nil) && (reads.snapshots != 0 || reads.proofs != 0) {
		t.Fatalf("unqualified acknowledgement caused downstream reads: %+v", reads)
	}
	if tc.wantRefusal {
		if !result.StopPipeline || result.Output["error"] == nil || result.Output["title"] != nil || result.Output["result_preview"] != nil {
			t.Fatalf("cross-scope or unqualified receipt accepted/exposed: %+v", result.Output)
		}
		if tc.ackFailure == "advertised-length" && result.Output["error"] != "JSON response exceeds configured byte limit" {
			t.Fatalf("advertised-length refusal must occur at Core's header preflight, not an unexpected EOF: %v", result.Output["error"])
		}
		if tc.noProofRead && reads.proofs != 0 {
			t.Fatalf("unbound task caused %d proof reads", reads.proofs)
		}
		return
	}
	if tc.allowMissingProof {
		if result.StopPipeline || result.Output["status"] != "succeeded" || result.Output["result_preview"] != nil || reads.proofs != 1 {
			t.Fatalf("optional proof behavior changed: %+v reads=%d", result.Output, reads.proofs)
		}
		return
	}
	if result.StopPipeline || result.Output["title"] != "synthetic scoped result" || result.Output["requires_user_confirmation"] != false || reads.proofs != 1 {
		t.Fatalf("valid bound receipt changed: %+v reads=%d", result.Output, reads.proofs)
	}
}

func TestProductCaptureRuntimeBindingGo(t *testing.T) {
	for _, tc := range bindingCases() {
		t.Run(tc.name, func(t *testing.T) {
			cfg, readCount := bindingFixture(t, tc)
			step, err := NewPlugin().(sdk.StepProvider).CreateStep("step.product_capture", "capture", cfg)
			if err != nil {
				t.Fatal(err)
			}
			result, err := step.Execute(t.Context(), nil, nil, nil, nil, runtimeSecrets())
			if err != nil {
				t.Fatal(err)
			}
			requireBindingResult(t, tc, result, readCount())
		})
	}
}

func parsedCaptureConfig(t *testing.T, cfg map[string]any) map[string]any {
	t.Helper()
	data, err := yaml.Marshal(map[string]any{"pipelines": map[string]any{"capture": map[string]any{"steps": []any{map[string]any{"name": "capture", "type": "step.product_capture", "config": cfg}}}}})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := config.LoadFromBytes(data)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Pipelines["capture"].(map[string]any)["steps"].([]any)[0].(map[string]any)["config"].(map[string]any)
}

func TestProductCaptureRuntimeBindingParsedYAMLGo(t *testing.T) {
	for _, tc := range bindingCases() {
		t.Run(tc.name, func(t *testing.T) {
			cfg, readCount := bindingFixture(t, tc)
			step, err := NewPlugin().(sdk.StepProvider).CreateStep("step.product_capture", "capture", parsedCaptureConfig(t, cfg))
			if err != nil {
				t.Fatal(err)
			}
			result, err := step.Execute(t.Context(), nil, nil, nil, nil, runtimeSecrets())
			if err != nil {
				t.Fatal(err)
			}
			requireBindingResult(t, tc, result, readCount())
		})
	}
}

func protoConfig(t *testing.T, raw map[string]any) *structpb.Struct {
	t.Helper()
	data, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	var canonical map[string]any
	if err := json.Unmarshal(data, &canonical); err != nil {
		t.Fatal(err)
	}
	value, err := structpb.NewStruct(canonical)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

// The test host only adapts the real go-plugin connection to the generated RPC
// client. It does not implement or mock SDK registration/execution. Avoid the
// full engine-side external adapter graph in this standalone provider test.
type bindingRPCClientPlugin struct{ goplugin.Plugin }

func (*bindingRPCClientPlugin) GRPCServer(*goplugin.GRPCBroker, *grpc.Server) error { return nil }
func (*bindingRPCClientPlugin) GRPCClient(_ context.Context, _ *goplugin.GRPCBroker, conn *grpc.ClientConn) (any, error) {
	return pb.NewPluginServiceClient(conn), nil
}

func sdkBindingClient(t *testing.T) pb.PluginServiceClient {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(executable)
	cmd.Env = []string{sdkFixtureEnv + "=1", "HOME=" + t.TempDir(), "TMPDIR=" + t.TempDir(), "PATH=/usr/bin:/bin"}
	client := goplugin.NewClient(&goplugin.ClientConfig{
		HandshakeConfig: contract.Handshake, Plugins: goplugin.PluginSet{"plugin": &bindingRPCClientPlugin{}},
		Cmd: cmd, AllowedProtocols: []goplugin.Protocol{goplugin.ProtocolGRPC}, AutoMTLS: true, StartTimeout: 10 * time.Second,
		Stderr: io.Discard, SyncStdout: io.Discard, SyncStderr: io.Discard,
	})
	t.Cleanup(client.Kill)
	rpc, err := client.Client()
	if err != nil {
		t.Fatal(err)
	}
	v, err := rpc.Dispense("plugin")
	if err != nil {
		t.Fatal(err)
	}
	return v.(pb.PluginServiceClient)
}

func TestProductCaptureRuntimeBindingParsedYAMLSDK(t *testing.T) {
	client := sdkBindingClient(t)
	for _, tc := range bindingCases() {
		t.Run(tc.name, func(t *testing.T) {
			cfg, readCount := bindingFixture(t, tc)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			parsed := protoConfig(t, parsedCaptureConfig(t, cfg))
			handle, err := client.CreateStep(ctx, &pb.CreateStepRequest{Type: "step.product_capture", Name: "capture", Config: parsed})
			if err != nil || handle.GetError() != "" || handle.GetHandleId() == "" {
				t.Fatalf("registered CreateStep failed: %v", err)
			}
			t.Cleanup(func() {
				cleanupCtx, stop := context.WithTimeout(context.Background(), time.Second)
				defer stop()
				_, _ = client.DestroyStep(cleanupCtx, &pb.HandleRequest{HandleId: handle.HandleId})
			})
			result, err := client.ExecuteStep(ctx, &pb.ExecuteStepRequest{HandleId: handle.HandleId, Config: protoConfig(t, runtimeSecrets())})
			if err != nil || result.GetError() != "" {
				t.Fatalf("registered ExecuteStep failed: %v", err)
			}
			requireBindingResult(t, tc, &sdk.StepResult{Output: result.Output.AsMap(), StopPipeline: result.StopPipeline}, readCount())
		})
	}
}
