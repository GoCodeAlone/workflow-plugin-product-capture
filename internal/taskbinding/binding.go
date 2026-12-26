// Package taskbinding checks Product Capture response custody against its request.
package taskbinding

import (
	"errors"

	"github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

// BindingHash binds the entire canonical task, excluding only lifecycle status
// and the server's signature-verification marker. The staging proof uses the
// same identity definition. This does not introduce an attempt generation.
func BindingHash(task protocol.Task) string {
	task.Status = ""
	task.Signature.Verified = false
	return protocol.CanonicalHash(task)
}

// ValidateAcknowledgement permits only product-policy defaults that the
// canonical Compute admission writer may fill when absent. In particular, an
// acknowledged task cannot change labels, timestamp, timeout, signature value,
// workload or other access/resource fields. Later snapshots must pin the
// resulting canonical acknowledgement with BindingHash, not normalize again.
func ValidateAcknowledgement(actual, expected protocol.Task) error {
	if expected.Requirements.ExecutorProvider == "" {
		expected.Requirements.ExecutorProvider = actual.Requirements.ExecutorProvider
	}
	if expected.Requirements.ExecutionSecurityTier == "" {
		expected.Requirements.ExecutionSecurityTier = actual.Requirements.ExecutionSecurityTier
	}
	if expected.Requirements.ProofTier == "" {
		expected.Requirements.ProofTier = actual.Requirements.ProofTier
	}
	if expected.ProofPolicy == (protocol.ProofPolicy{}) {
		expected.ProofPolicy = actual.ProofPolicy
	}
	if expected.NetworkPolicy.Mode == "" {
		expected.NetworkPolicy.Mode = actual.NetworkPolicy.Mode
	}
	if BindingHash(actual) != BindingHash(expected) || actual.Status != expected.Status {
		return errors.New("provider task acknowledgement does not match submitted task")
	}
	if err := actual.Validate(); err != nil {
		return errors.New("provider task acknowledgement is invalid")
	}
	return nil
}

// ValidateSnapshot rejects any drift from the admitted task's immutable
// binding before consulting proofs or exposing a terminal outcome.
func ValidateSnapshot(actual, acknowledged protocol.Task) error {
	if BindingHash(actual) != BindingHash(acknowledged) {
		return errors.New("provider task snapshot does not match acknowledged task")
	}
	return nil
}

// ValidateProofScope binds a receipt to the expected request and authoritative
// task snapshot. It does not independently authenticate the server or signature,
// and does not require a successful exit (diagnostic callers retain failure receipts).
func ValidateProofScope(proof protocol.ProofReceipt, terminal, expected protocol.Task) error {
	if proof.TaskID != expected.ID || proof.OrgID != expected.OrgID || proof.PoolID != expected.PoolID ||
		proof.PolicyID != expected.PolicyID || proof.InputHash != expected.InputHash {
		return errors.New("accepted proof identity does not match submitted task")
	}
	leased := terminal
	leased.Status = protocol.TaskLeased
	if proof.TaskHash != protocol.CanonicalHash(leased) {
		return errors.New("accepted proof task hash does not match leased task")
	}
	if proof.DependencyClosureHash != protocol.CanonicalHash(expected.Workload) {
		return errors.New("accepted proof dependency closure does not match submitted workload")
	}
	return nil
}
