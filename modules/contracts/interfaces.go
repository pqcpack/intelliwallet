package contracts

import (
	"context"
	"time"
)

// EventSource is the minimal stable contract that every OS monitoring module implements.
// Platform modules must never block native OS callbacks when delivering events into out.
type EventSource interface {
	Name() string
	Capabilities() PlatformCapabilities
	Start(ctx context.Context, roots []ProtectedRootConfig, out chan<- Event) error
	Stop(ctx context.Context) error
	Health() HealthStatus
}

// Reconciler is an optional capability interface for collectors that support supplementary
// history reconciliation (e.g. USN Journal on Windows, FSEvents on macOS, Audit log on Linux).
type Reconciler interface {
	Reconcile(ctx context.Context, since time.Time, roots []ProtectedRootConfig, out chan<- Event) (int, error)
}

// GapReporter is an optional capability interface for collectors that track native overflow/disconnect gaps.
type GapReporter interface {
	Gaps() []MonitoringGap
}

// DiagnosticProvider is an optional capability interface exposing platform-specific health telemetry.
type DiagnosticProvider interface {
	Diagnostics(ctx context.Context) map[string]any
}

// ServiceHost is an optional capability interface for OS service lifecycle integration
// (for example, Windows SCM service control dispatch) without leaking OS imports into main.go.
type ServiceHost interface {
	RunService(ctx context.Context, run func(context.Context) error) (handled bool, err error)
}

// DirectoryBrowser is the platform-independent filesystem discovery contract implemented
// independently by platform-linux, platform-windows, and platform-darwin.
// Implementations must return directories only and never expose file contents.
type DirectoryBrowser interface {
	Roots(ctx context.Context) ([]DirectoryEntry, error)
	List(ctx context.Context, dirPath string, search string, offset, limit int) ([]DirectoryEntry, int, error)
	ValidatePath(ctx context.Context, dirPath string) (DirectoryEntry, error)
}

// DynamicCapabilityProvider probes live OS kernel/privilege/artifact state rather than
// returning static assumptions.
type DynamicCapabilityProvider interface {
	DynamicCapabilities(ctx context.Context) PlatformCapabilities
}

// LiveReloader allows an active EventSource to apply updated monitoring roots safely.
type LiveReloader interface {
	ReloadRoots(ctx context.Context, roots []ProtectedRootConfig) error
}

// CollectorFactory builds the OS-appropriate EventSource from configuration.
type CollectorFactory func(cfg AgentConfig) (EventSource, error)

// BrowserFactory constructs the OS-appropriate DirectoryBrowser.
type BrowserFactory func() DirectoryBrowser
