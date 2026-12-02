package artex

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"

	"veritysec/internal/sandbox"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

const (
	ZoneControl   = "control"
	ZoneModel     = "model"
	ZoneExecution = "execution"
	ZoneEvidence  = "evidence"

	ContainerStatusCreating = "creating"
	ContainerStatusRunning  = "running"
	ContainerStatusStopped  = "stopped"
	ContainerStatusFailed   = "failed"
	ContainerStatusRemoved  = "removed"

	DefaultPidsLimit    = 2048
	DefaultMemory       = "512m"
	DefaultImage        = "veritysec/worker:latest"
	StartupGracePeriod  = 2 * time.Second
	StopTimeout         = 5 * time.Second
	MaxContainersPerEng = 4
)

var (
	ErrContainerNotFound   = errors.New("container not found")
	ErrContainerNotRunning = errors.New("container not running")
	ErrEngagementFull      = errors.New("max containers reached for engagement")
	ErrSandboxDisabled     = errors.New("sandbox execution disabled")
)

// ManagedContainer tracks a live sandbox container.
type ManagedContainer struct {
	ID              string     `json:"id"`
	ContainerName   string     `json:"container_name"`
	EngagementID    string     `json:"engagement_id"`
	Zone            string     `json:"zone"`
	Image           string     `json:"image"`
	Status          string     `json:"status"`
	NetworkMode     string     `json:"network_mode"`
	CreatedAt       time.Time  `json:"created_at"`
	StoppedAt       *time.Time `json:"stopped_at,omitempty"`
	ExitCode        int        `json:"exit_code,omitempty"`
	LastExecutionID string     `json:"last_execution_id,omitempty"`
}

// SandboxConfig controls the sandbox environment.
type SandboxConfig struct {
	Enabled       bool
	DefaultImage  string
	DefaultMemory string
	DefaultPids   int
	WorkRoot      string
	ToolsDir      string
	BridgeNetwork string
	AllowHostNet  bool
	AllowSysPtrace bool
	AllowNetAdmin  bool
}

// DefaultSandboxConfig returns a production-safe default configuration.
func DefaultSandboxConfig() SandboxConfig {
	return SandboxConfig{
		Enabled:       true,
		DefaultImage:  DefaultImage,
		DefaultMemory: DefaultMemory,
		DefaultPids:   DefaultPidsLimit,
		WorkRoot:      "/var/lib/veritysec/workspaces",
		BridgeNetwork: "veritysec-exec",
	}
}

// SandboxManager provisions and manages isolated Docker containers for
// tool execution. Each engagement gets its own set of containers, with
// security zones (execution, evidence) separated by network and
// capability boundaries.
type SandboxManager struct {
	config       SandboxConfig
	audit        *AuditLog
	policy       *ExecutionPolicy
	logger       *zap.Logger
	mu           sync.Mutex
	containers   map[string]*ManagedContainer
	byEngagement map[string][]string
}

func NewSandboxManager(config SandboxConfig, audit *AuditLog, policy *ExecutionPolicy, logger *zap.Logger) *SandboxManager {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &SandboxManager{
		config:       config,
		audit:        audit,
		policy:       policy,
		logger:       logger,
		containers:   make(map[string]*ManagedContainer),
		byEngagement: make(map[string][]string),
	}
}

// ProvisionRequest describes what sandbox to create.
type ProvisionRequest struct {
	EngagementID string
	Zone         string
	Image        string
	Memory       string
	CapAdd       []string
	NetworkMode  string
	WorkDir      string
}

// Provision creates a new sandboxed container for an engagement.
func (m *SandboxManager) Provision(ctx context.Context, req ProvisionRequest) (*ManagedContainer, error) {
	if !m.config.Enabled {
		return nil, ErrSandboxDisabled
	}

	m.mu.Lock()
	engContainers := m.byEngagement[req.EngagementID]
	if len(engContainers) >= MaxContainersPerEng {
		m.mu.Unlock()
		return nil, ErrEngagementFull
	}
	m.mu.Unlock()

	containerID := uuid.NewString()
	containerName := fmt.Sprintf("veritysec-exec-%s-%s", shortID(req.EngagementID), shortID(containerID))

	image := m.config.DefaultImage
	if req.Image != "" {
		image = req.Image
	}
	memory := m.config.DefaultMemory
	if req.Memory != "" {
		memory = req.Memory
	}
	networkMode := "bridge"
	if req.NetworkMode != "" {
		networkMode = req.NetworkMode
	}
	if networkMode == "host" && !m.config.AllowHostNet {
		return nil, fmt.Errorf("host networking not allowed by sandbox config")
	}

	zone := req.Zone
	if zone == "" {
		zone = ZoneExecution
	}

	capAdd := buildCapabilities(zone, m.config)
	capAdd = append(capAdd, req.CapAdd...)

	workDir := req.WorkDir
	if workDir == "" {
		workDir = fmt.Sprintf("%s/%s", m.config.WorkRoot, req.EngagementID)
	}

	opts := sandbox.Options{
		Image:         image,
		Network:       networkMode,
		BridgeNetwork: m.config.BridgeNetwork,
		Memory:        memory,
		PidsLimit:     m.config.DefaultPids,
		WorkDir:       workDir,
		CapAdd:        capAdd,
		Argv:          []string{"tail", "-f", "/dev/null"},
	}
	if m.config.ToolsDir != "" {
		opts.ToolsDir = m.config.ToolsDir
	}

	args, err := sandbox.BuildRunArgs(opts)
	if err != nil {
		return nil, fmt.Errorf("sandbox args: %w", err)
	}

	fullArgs := make([]string, 0, len(args)+4)
	fullArgs = append(fullArgs, "run", "--name", containerName, "-d")
	fullArgs = append(fullArgs, args[1:]...)

	mc := &ManagedContainer{
		ID:            containerID,
		ContainerName: containerName,
		EngagementID:  req.EngagementID,
		Zone:          zone,
		Image:         image,
		Status:        ContainerStatusCreating,
		NetworkMode:   networkMode,
		CreatedAt:     time.Now(),
	}

	m.mu.Lock()
	m.containers[containerID] = mc
	m.byEngagement[req.EngagementID] = append(m.byEngagement[req.EngagementID], containerID)
	m.mu.Unlock()

	cmd := exec.CommandContext(ctx, "docker", fullArgs...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		m.setStatus(containerID, ContainerStatusFailed)
		m.logger.Error("failed to provision sandbox",
			zap.String("container", containerName),
			zap.String("engagement", req.EngagementID),
			zap.Error(err),
			zap.String("output", string(output)))
		return nil, fmt.Errorf("docker run failed: %w: %s", err, string(output))
	}

	time.Sleep(StartupGracePeriod)
	if !m.isContainerRunning(containerName) {
		m.setStatus(containerID, ContainerStatusFailed)
		return nil, fmt.Errorf("container exited during startup grace period")
	}

	m.setStatus(containerID, ContainerStatusRunning)

	if m.audit != nil {
		m.audit.Record(&AuditEntry{
			EventType:    "sandbox_provision",
			Actor:        ActorSystem,
			EngagementID: req.EngagementID,
			Decision:     DecisionAllowed,
			Reason:       fmt.Sprintf("provisioned container %s in zone %s", containerName, zone),
			Metadata:     map[string]string{"image": image, "zone": zone, "network": networkMode},
		})
	}

	m.logger.Info("sandbox provisioned",
		zap.String("container", containerName),
		zap.String("engagement", req.EngagementID),
		zap.String("zone", zone))

	return mc, nil
}

// ExecRequest describes a command to run in a sandbox.
type ExecRequest struct {
	ContainerID string
	Command     []string
	WorkDir     string
	Env         []string
	Timeout     time.Duration
}

// ExecResult is the outcome of executing a command.
type ExecResult struct {
	ExitCode int
	Stdout   string
	Stderr   string
	Duration time.Duration
	TimedOut bool
}

// Exec runs a command in a managed sandbox container.
func (m *SandboxManager) Exec(ctx context.Context, req ExecRequest) (*ExecResult, error) {
	mc := m.getContainer(req.ContainerID)
	if mc == nil {
		return nil, ErrContainerNotFound
	}
	if mc.Status != ContainerStatusRunning {
		return nil, ErrContainerNotRunning
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Minute
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	script := "trap '' HUP; exec \"$@\""
	cmdArgs := []string{"exec"}
	if req.WorkDir != "" {
		cmdArgs = append(cmdArgs, "-w", req.WorkDir)
	}
	for _, env := range req.Env {
		cmdArgs = append(cmdArgs, "-e", env)
	}
	cmdArgs = append(cmdArgs, mc.ContainerName, "sh", "-c", script, "--")
	cmdArgs = append(cmdArgs, req.Command...)

	start := time.Now()
	cmd := exec.CommandContext(execCtx, "docker", cmdArgs...)

	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	duration := time.Since(start)

	result := &ExecResult{
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		Duration: duration,
	}

	if execCtx.Err() != nil {
		result.TimedOut = true
		result.ExitCode = -1
		return result, nil
	}

	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			result.ExitCode = exitErr.ExitCode()
		} else {
			return result, err
		}
	}

	m.mu.Lock()
	if c, ok := m.containers[req.ContainerID]; ok {
		c.LastExecutionID = uuid.NewString()
	}
	m.mu.Unlock()

	return result, nil
}

// Stop gracefully stops a managed container.
func (m *SandboxManager) Stop(ctx context.Context, containerID string) error {
	mc := m.getContainer(containerID)
	if mc == nil {
		return ErrContainerNotFound
	}
	if mc.Status != ContainerStatusRunning {
		return nil
	}

	stopCtx, cancel := context.WithTimeout(ctx, StopTimeout+5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(stopCtx, "docker", "stop", "-t",
		fmt.Sprintf("%d", int(StopTimeout.Seconds())), mc.ContainerName)
	if err := cmd.Run(); err != nil {
		m.logger.Warn("failed to stop container gracefully",
			zap.String("container", mc.ContainerName), zap.Error(err))
	}

	m.setStatus(containerID, ContainerStatusStopped)

	if m.audit != nil {
		m.audit.Record(&AuditEntry{
			EventType:    "sandbox_stop",
			Actor:        ActorSystem,
			EngagementID: mc.EngagementID,
			Decision:     DecisionAllowed,
			Reason:       fmt.Sprintf("stopped container %s", mc.ContainerName),
		})
	}

	return nil
}

// Remove force-removes a managed container and its volumes.
func (m *SandboxManager) Remove(ctx context.Context, containerID string) error {
	mc := m.getContainer(containerID)
	if mc == nil {
		return ErrContainerNotFound
	}

	if mc.Status == ContainerStatusRunning {
		_ = m.Stop(ctx, containerID)
	}

	rmCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(rmCtx, "docker", "rm", "-f", "-v", mc.ContainerName)
	if err := cmd.Run(); err != nil {
		m.logger.Warn("failed to remove container",
			zap.String("container", mc.ContainerName), zap.Error(err))
	}

	m.setStatus(containerID, ContainerStatusRemoved)

	if m.audit != nil {
		m.audit.Record(&AuditEntry{
			EventType:    "sandbox_remove",
			Actor:        ActorSystem,
			EngagementID: mc.EngagementID,
			Decision:     DecisionAllowed,
			Reason:       fmt.Sprintf("removed container %s", mc.ContainerName),
		})
	}

	return nil
}

// DestroyEngagement stops and removes all containers for an engagement.
func (m *SandboxManager) DestroyEngagement(ctx context.Context, engagementID string) (int, error) {
	m.mu.Lock()
	ids := make([]string, len(m.byEngagement[engagementID]))
	copy(ids, m.byEngagement[engagementID])
	m.mu.Unlock()

	removed := 0
	for _, id := range ids {
		if err := m.Remove(ctx, id); err != nil && !errors.Is(err, ErrContainerNotFound) {
			m.logger.Warn("failed to remove engagement container",
				zap.String("container", id),
				zap.String("engagement", engagementID),
				zap.Error(err))
			continue
		}
		removed++
	}

	m.mu.Lock()
	delete(m.byEngagement, engagementID)
	m.mu.Unlock()

	return removed, nil
}

// ListEngagement returns all containers for an engagement.
func (m *SandboxManager) ListEngagement(engagementID string) []*ManagedContainer {
	m.mu.Lock()
	defer m.mu.Unlock()
	ids := m.byEngagement[engagementID]
	out := make([]*ManagedContainer, 0, len(ids))
	for _, id := range ids {
		if c, ok := m.containers[id]; ok {
			cp := *c
			out = append(out, &cp)
		}
	}
	return out
}

// CleanupStale removes containers that have been stopped for longer than maxAge.
func (m *SandboxManager) CleanupStale(ctx context.Context, maxAge time.Duration) (int, error) {
	m.mu.Lock()
	var stale []string
	now := time.Now()
	for id, c := range m.containers {
		if c.Status == ContainerStatusStopped && c.StoppedAt != nil && now.Sub(*c.StoppedAt) > maxAge {
			stale = append(stale, id)
		}
	}
	m.mu.Unlock()

	removed := 0
	for _, id := range stale {
		if err := m.Remove(ctx, id); err == nil {
			removed++
		}
	}
	return removed, nil
}

func (m *SandboxManager) getContainer(id string) *ManagedContainer {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.containers[id]
	if !ok {
		return nil
	}
	cp := *c
	return &cp
}

func (m *SandboxManager) setStatus(id, status string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.containers[id]; ok {
		c.Status = status
		if status == ContainerStatusStopped || status == ContainerStatusFailed || status == ContainerStatusRemoved {
			now := time.Now()
			c.StoppedAt = &now
		}
	}
}

func (m *SandboxManager) isContainerRunning(name string) bool {
	cmd := exec.Command("docker", "inspect", "--format", "{{.State.Running}}", name)
	output, err := cmd.Output()
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(output)) == "true"
}

func buildCapabilities(zone string, config SandboxConfig) []string {
	switch zone {
	case ZoneExecution:
		caps := []string{"NET_RAW", "SETUID", "SETGID"}
		if config.AllowSysPtrace {
			caps = append(caps, "SYS_PTRACE")
		}
		if config.AllowNetAdmin {
			caps = append(caps, "NET_ADMIN")
		}
		return caps
	case ZoneEvidence:
		return nil
	default:
		return nil
	}
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}
