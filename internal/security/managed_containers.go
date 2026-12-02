package security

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

	DefaultSandboxPidsLimit    = 2048
	DefaultSandboxMemory       = "512m"
	DefaultSandboxImage        = "veritysec/worker:latest"
	SandboxStartupGracePeriod  = 2 * time.Second
	SandboxStopTimeout         = 5 * time.Second
	MaxContainersPerEngagement = 4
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

// ManagedSandboxConfig controls the managed sandbox environment.
type ManagedSandboxConfig struct {
	Enabled        bool
	DefaultImage   string
	DefaultMemory  string
	DefaultPids    int
	WorkRoot       string
	ToolsDir       string
	BridgeNetwork  string
	AllowHostNet   bool
	AllowSysPtrace bool
	AllowNetAdmin  bool
}

// DefaultManagedSandboxConfig returns a production-safe default.
func DefaultManagedSandboxConfig() ManagedSandboxConfig {
	return ManagedSandboxConfig{
		Enabled:       true,
		DefaultImage:  DefaultSandboxImage,
		DefaultMemory: DefaultSandboxMemory,
		DefaultPids:   DefaultSandboxPidsLimit,
		WorkRoot:      "/var/lib/veritysec/workspaces",
		BridgeNetwork: "veritysec-exec",
	}
}

// AuthorizeFunc checks whether a tool execution against a target is permitted.
type AuthorizeFunc func(toolName string, target string) error

// SandboxManager provisions and manages isolated Docker containers per engagement.
type SandboxManager struct {
	config       ManagedSandboxConfig
	auditFn      AuditFunc
	authorizeFn  AuthorizeFunc
	logger       *zap.Logger
	mu           sync.Mutex
	containers   map[string]*ManagedContainer
	byEngagement map[string][]string
}

func NewSandboxManager(config ManagedSandboxConfig, auditFn AuditFunc, authorizeFn AuthorizeFunc, logger *zap.Logger) *SandboxManager {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &SandboxManager{
		config:       config,
		auditFn:      auditFn,
		authorizeFn:  authorizeFn,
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
	if len(engContainers) >= MaxContainersPerEngagement {
		m.mu.Unlock()
		return nil, ErrEngagementFull
	}
	m.mu.Unlock()

	containerID := uuid.NewString()
	containerName := fmt.Sprintf("veritysec-exec-%s-%s", sandboxShortID(req.EngagementID), sandboxShortID(containerID))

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

	capAdd := buildZoneCapabilities(zone, m.config)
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
		m.setContainerStatus(containerID, ContainerStatusFailed)
		m.logger.Error("failed to provision sandbox",
			zap.String("container", containerName),
			zap.String("engagement", req.EngagementID),
			zap.Error(err),
			zap.String("output", string(output)))
		return nil, fmt.Errorf("docker run failed: %w: %s", err, string(output))
	}

	time.Sleep(SandboxStartupGracePeriod)
	if !m.isContainerRunning(containerName) {
		m.setContainerStatus(containerID, ContainerStatusFailed)
		return nil, fmt.Errorf("container exited during startup grace period")
	}

	m.setContainerStatus(containerID, ContainerStatusRunning)

	if m.auditFn != nil {
		m.auditFn("sandbox", "provision", fmt.Sprintf("provisioned container %s in zone %s", containerName, zone), map[string]interface{}{
			"image": image, "zone": zone, "network": networkMode, "engagement_id": req.EngagementID,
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

	// SIGHUP ignore wrapper (PentAGI pattern)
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

	stopCtx, cancel := context.WithTimeout(ctx, SandboxStopTimeout+5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(stopCtx, "docker", "stop", "-t",
		fmt.Sprintf("%d", int(SandboxStopTimeout.Seconds())), mc.ContainerName)
	if err := cmd.Run(); err != nil {
		m.logger.Warn("failed to stop container gracefully",
			zap.String("container", mc.ContainerName), zap.Error(err))
	}

	m.setContainerStatus(containerID, ContainerStatusStopped)

	if m.auditFn != nil {
		m.auditFn("sandbox", "stop", fmt.Sprintf("stopped container %s", mc.ContainerName), map[string]interface{}{
			"engagement_id": mc.EngagementID,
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

	m.setContainerStatus(containerID, ContainerStatusRemoved)

	if m.auditFn != nil {
		m.auditFn("sandbox", "remove", fmt.Sprintf("removed container %s", mc.ContainerName), map[string]interface{}{
			"engagement_id": mc.EngagementID,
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

// CleanupStale removes containers stopped longer than maxAge.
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

func (m *SandboxManager) setContainerStatus(id, status string) {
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

func buildZoneCapabilities(zone string, config ManagedSandboxConfig) []string {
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

func sandboxShortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}
