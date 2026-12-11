package core

import (
	"errors"
	"fmt"
	"strings"

	"github.com/fswatch-agent/contracts"
)

// ValidateEvent enforces common Event model invariants before correlation and storage.
func ValidateEvent(ev contracts.Event) error {
	if strings.TrimSpace(ev.CurrentPath) == "" {
		return errors.New("event current_path must not be empty")
	}
	if !ev.Operation.IsValid() {
		return fmt.Errorf("invalid operation %q", ev.Operation)
	}
	switch ev.EventPhase {
	case contracts.PhaseAttempt, contracts.PhaseResult, contracts.PhaseReconciliation:
	default:
		return fmt.Errorf("invalid event_phase %q", ev.EventPhase)
	}
	if ev.AttemptTimestamp.IsZero() && ev.CollectionTimestamp.IsZero() {
		return errors.New("event requires attempt_timestamp or collection_timestamp")
	}
	return nil
}

// AssignSeverity assigns an objective baseline severity to an event using root criticality,
// operation sensitivity, and failure/denial outcome.
func AssignSeverity(ev contracts.Event, root contracts.ProtectedRootConfig) contracts.Severity {
	if ev.Outcome == contracts.OutcomeDenied || ev.Outcome == contracts.OutcomeFailed {
		if root.Criticality == contracts.SeverityCritical ||
			ev.Operation == contracts.OpACLChange ||
			ev.Operation == contracts.OpOwnerChange ||
			ev.Operation == contracts.OpPermissionChange ||
			ev.Operation == contracts.OpFileDelete ||
			ev.Operation == contracts.OpFileExecute {
			return contracts.SeverityCritical
		}
		return contracts.SeverityHigh
	}
	if ev.Outcome == contracts.OutcomeUnknown {
		return contracts.SeverityHigh
	}
	if ev.Operation == contracts.OpACLChange || ev.Operation == contracts.OpOwnerChange || ev.Operation == contracts.OpPermissionChange {
		return contracts.SeverityHigh
	}
	if root.Criticality != "" {
		return root.Criticality
	}
	return contracts.SeverityMedium
}
