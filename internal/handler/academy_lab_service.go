package handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"veritysec/internal/database"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

// LabService manages Docker-based lab environments for academy exercises.
// It provisions isolated networks with target and scanner containers,
// executes tools inside the scanner, and tears everything down.
type LabService struct {
	logger      *zap.Logger
	db          *database.DB
	evidenceDir string // root directory for storing evidence files
}

func NewLabService(db *database.DB, logger *zap.Logger, evidenceDir string) *LabService {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &LabService{db: db, logger: logger, evidenceDir: evidenceDir}
}

// LabProvisionResult is returned after a lab is successfully provisioned.
type LabProvisionResult struct {
	Instance     *database.LabInstance
	TargetIP     string
	ScannerName  string
	NetworkName  string
	ContainerIDs []string
}

// ProvisionForAttempt creates an isolated lab environment for an exercise attempt.
// It creates a Docker network, starts the target container, starts a scanner container,
// discovers the target's IP, and records everything in the lab instance.
func (s *LabService) ProvisionForAttempt(ctx context.Context, lab *database.Lab, userID string) (*LabProvisionResult, error) {
	instance := &database.LabInstance{
		LabID:  lab.ID,
		UserID: userID,
		Status: database.LabProvisioning,
	}
	instance, err := s.db.CreateLabInstance(instance)
	if err != nil {
		return nil, fmt.Errorf("create lab instance: %w", err)
	}

	networkName := fmt.Sprintf("veritysec-lab-%s", shortInstanceID(instance.ID))
	scannerName := fmt.Sprintf("veritysec-scanner-%s", shortInstanceID(instance.ID))
	targetName := fmt.Sprintf("veritysec-target-%s", shortInstanceID(instance.ID))

	cleanup := func() {
		s.forceRemoveContainer(targetName)
		s.forceRemoveContainer(scannerName)
		s.removeNetwork(networkName)
		s.db.UpdateLabInstanceStatus(instance.ID, database.LabFailed)
	}

	// Create isolated network
	if err := s.createNetwork(ctx, networkName); err != nil {
		cleanup()
		return nil, fmt.Errorf("create network: %w", err)
	}

	// Parse compose_json to get target image
	targetImage := s.targetImageFromLab(lab)
	if targetImage == "" {
		cleanup()
		return nil, fmt.Errorf("no target image configured in lab %s", lab.ID)
	}

	// Parse resource limits
	limits := s.parseLimits(lab)

	// Start target container
	if err := s.startTarget(ctx, targetName, targetImage, networkName, limits); err != nil {
		cleanup()
		return nil, fmt.Errorf("start target: %w", err)
	}

	// Wait for target to be ready
	time.Sleep(2 * time.Second)

	// Get target IP
	targetIP, err := s.getContainerIP(ctx, targetName, networkName)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("get target IP: %w", err)
	}

	// Start scanner container (veritysec-tools with nmap)
	if err := s.startScanner(ctx, scannerName, networkName, limits); err != nil {
		cleanup()
		return nil, fmt.Errorf("start scanner: %w", err)
	}

	// Record container IDs
	targetID := s.getContainerID(ctx, targetName)
	scannerID := s.getContainerID(ctx, scannerName)

	now := time.Now().UTC()
	expires := now.Add(time.Duration(lab.TimeoutMinutes) * time.Minute)

	containerIDs, _ := json.Marshal([]string{targetID, scannerID})
	targetsJSON, _ := json.Marshal([]map[string]string{{"ip": targetIP, "hostname": "target.lab", "container": targetName}})

	instance.Status = database.LabRunning
	instance.ContainerIDsJSON = containerIDs
	instance.TargetsJSON = targetsJSON
	instance.SandboxContainerID = scannerID
	instance.SandboxContainerName = scannerName
	instance.TargetIP = targetIP
	instance.StartedAt = &now
	instance.ExpiresAt = &expires

	if err := s.db.UpdateLabInstance(instance); err != nil {
		cleanup()
		return nil, fmt.Errorf("update lab instance: %w", err)
	}

	s.logger.Info("lab provisioned",
		zap.String("instance", instance.ID),
		zap.String("target_ip", targetIP),
		zap.String("scanner", scannerName),
		zap.String("network", networkName))

	return &LabProvisionResult{
		Instance:     instance,
		TargetIP:     targetIP,
		ScannerName:  scannerName,
		NetworkName:  networkName,
		ContainerIDs: []string{targetID, scannerID},
	}, nil
}

// LabExecResult is the outcome of running a command in a lab's scanner container.
type LabExecResult struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	Duration int64  `json:"duration_ms"`
}

// allowedCommands lists the tool binaries learners may invoke in a lab scanner.
var allowedCommands = map[string]bool{
	"nmap": true, "nikto": true, "curl": true, "wget": true,
	"dig": true, "nslookup": true, "whois": true, "ping": true,
	"traceroute": true, "netcat": true, "nc": true,
}

// ExecInScanner runs a command inside the lab's scanner container.
// Only allowlisted commands are permitted.
func (s *LabService) ExecInScanner(ctx context.Context, instance *database.LabInstance, command []string, timeout time.Duration) (*LabExecResult, error) {
	if instance.Status != database.LabRunning {
		return nil, fmt.Errorf("lab instance is not running (status: %s)", instance.Status)
	}
	if instance.SandboxContainerName == "" {
		return nil, fmt.Errorf("lab instance has no scanner container")
	}
	if len(command) == 0 {
		return nil, fmt.Errorf("empty command")
	}

	// Validate command is in allowlist
	baseTool := command[0]
	if !allowedCommands[baseTool] {
		return nil, fmt.Errorf("command %q is not in the allowed tool list", baseTool)
	}

	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	args := []string{"exec", instance.SandboxContainerName}
	args = append(args, command...)

	start := time.Now()
	cmd := exec.CommandContext(execCtx, "docker", args...)

	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	duration := time.Since(start)

	result := &LabExecResult{
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		Duration: duration.Milliseconds(),
	}

	if execCtx.Err() != nil {
		result.ExitCode = -1
		return result, nil
	}
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			result.ExitCode = exitErr.ExitCode()
		} else {
			return nil, fmt.Errorf("docker exec failed: %w", err)
		}
	}

	return result, nil
}

// CaptureEvidence stores the tool execution output as academy evidence,
// linked to the attempt. Returns the evidence ID.
func (s *LabService) CaptureEvidence(attemptID, toolName, output string) (string, error) {
	evidenceID := uuid.NewString()
	hash := sha256.Sum256([]byte(output))
	hashHex := hex.EncodeToString(hash[:])

	// Store the bounded command output in the attempt capture journal; the
	// content hash and academy-specific storage path keep it independently
	// traceable from engagement-scoped evidence.
	storagePath := fmt.Sprintf("academy/%s/%s.txt", attemptID, evidenceID)

	now := time.Now().UTC()
	err := s.db.InsertAcademyEvidence(evidenceID, attemptID, toolName, output, hashHex, int64(len(output)), storagePath, now)
	if err != nil {
		return "", fmt.Errorf("insert academy evidence: %w", err)
	}

	return evidenceID, nil
}

// Teardown stops and removes all containers and the network for a lab instance.
func (s *LabService) Teardown(ctx context.Context, instance *database.LabInstance) error {
	// Remove scanner
	if instance.SandboxContainerName != "" {
		s.forceRemoveContainer(instance.SandboxContainerName)
	}

	// Remove targets by name from targets_json
	var targets []map[string]string
	json.Unmarshal(instance.TargetsJSON, &targets)
	for _, t := range targets {
		if name := t["container"]; name != "" {
			s.forceRemoveContainer(name)
		}
	}

	// Also remove by container ID as fallback
	var containerIDs []string
	json.Unmarshal(instance.ContainerIDsJSON, &containerIDs)
	for _, id := range containerIDs {
		if id != "" {
			s.forceRemoveContainer(id)
		}
	}

	// Remove network
	networkName := fmt.Sprintf("veritysec-lab-%s", shortInstanceID(instance.ID))
	s.removeNetwork(networkName)

	// Update instance status
	now := time.Now().UTC()
	instance.Status = database.LabStopped
	instance.StoppedAt = &now
	return s.db.UpdateLabInstance(instance)
}

// --- Docker helpers ---

func (s *LabService) createNetwork(ctx context.Context, name string) error {
	cmd := exec.CommandContext(ctx, "docker", "network", "create", "--driver", "bridge", "--internal", name)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, string(out))
	}
	return nil
}

func (s *LabService) removeNetwork(name string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	exec.CommandContext(ctx, "docker", "network", "rm", name).Run()
}

func (s *LabService) startTarget(ctx context.Context, name, image, network string, limits labLimits) error {
	// Target containers need enough capabilities to run their services (e.g. nginx binding to port 80).
	// Network isolation is enforced by the --internal Docker network, not by capability restrictions.
	args := []string{
		"run", "-d",
		"--name", name,
		"--network", network,
		"--memory", limits.memory,
		"--pids-limit", fmt.Sprint(limits.pids),
		"--security-opt", "no-new-privileges",
	}
	args = append(args, image)
	cmd := exec.CommandContext(ctx, "docker", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, string(out))
	}
	return nil
}

func (s *LabService) startScanner(ctx context.Context, name, network string, limits labLimits) error {
	args := []string{
		"run", "-d",
		"--name", name,
		"--network", network,
		"--memory", limits.memory,
		"--pids-limit", fmt.Sprint(limits.pids),
		"--cap-drop", "ALL",
		"--cap-add", "NET_RAW", // nmap needs raw sockets
		"--security-opt", "no-new-privileges",
		"veritysec-tools:latest",
		"tail", "-f", "/dev/null",
	}
	cmd := exec.CommandContext(ctx, "docker", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, string(out))
	}
	return nil
}

func (s *LabService) getContainerIP(ctx context.Context, containerName, networkName string) (string, error) {
	// Use range to iterate all networks and extract any IP — avoids quoting issues with network names
	cmd := exec.CommandContext(ctx, "docker", "inspect",
		"--format", `{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}`,
		containerName)
	out, err := cmd.CombinedOutput()
	if err != nil {
		s.logger.Error("docker inspect failed", zap.String("container", containerName), zap.Error(err), zap.String("output", string(out)))
		return "", fmt.Errorf("docker inspect: %w: %s", err, string(out))
	}
	ip := strings.TrimSpace(string(out))
	if ip == "" || ip == "<no value>" {
		return "", fmt.Errorf("container %s has no IP on network %s", containerName, networkName)
	}
	return ip, nil
}

func (s *LabService) getContainerID(ctx context.Context, name string) string {
	cmd := exec.CommandContext(ctx, "docker", "inspect", "--format", "{{.Id}}", name)
	out, _ := cmd.Output()
	return strings.TrimSpace(string(out))
}

func (s *LabService) forceRemoveContainer(name string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	exec.CommandContext(ctx, "docker", "rm", "-f", name).Run()
}

// --- Parsing helpers ---

type labLimits struct {
	memory string
	pids   int
}

func (s *LabService) parseLimits(lab *database.Lab) labLimits {
	limits := labLimits{memory: "512m", pids: 256}
	var raw map[string]interface{}
	if json.Unmarshal(lab.ResourceLimitsJSON, &raw) == nil {
		if m, ok := raw["memory"].(string); ok && m != "" {
			limits.memory = m
		}
		if p, ok := raw["pids"].(float64); ok && p > 0 {
			limits.pids = int(p)
		}
	}
	return limits
}

func (s *LabService) targetImageFromLab(lab *database.Lab) string {
	// Try lab.Image first
	if lab.Image != "" {
		return lab.Image
	}
	// Fall back to compose_json
	var compose struct {
		Services map[string]struct {
			Image string `json:"image"`
		} `json:"services"`
	}
	if json.Unmarshal(lab.ComposeJSON, &compose) == nil {
		for _, svc := range compose.Services {
			if svc.Image != "" {
				return svc.Image
			}
		}
	}
	return ""
}

func shortInstanceID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
