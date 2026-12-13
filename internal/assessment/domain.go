package assessment

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

type Domain struct {
	ID          string         `yaml:"domain"          json:"id"`
	Title       string         `yaml:"title"           json:"title"`
	Description string         `yaml:"description"     json:"description"`
	Aliases     []string       `yaml:"aliases"         json:"aliases"`
	TargetTypes []string       `yaml:"target_types"    json:"target_types"`
	Inputs      []InputDef     `yaml:"input_artifacts" json:"input_artifacts"`
	Objectives  []ObjectiveDef `yaml:"objectives"      json:"objectives"`
	Tools       []string       `yaml:"suggested_tools" json:"suggested_tools"`
}

type InputDef struct {
	Type        string   `yaml:"type"        json:"type"`
	Description string   `yaml:"description" json:"description"`
	Required    bool     `yaml:"required"    json:"required"`
	Platforms   []string `yaml:"platforms"   json:"platforms,omitempty"`
}

type ObjectiveDef struct {
	ID          string     `yaml:"id"          json:"id"`
	Title       string     `yaml:"title"       json:"title"`
	Description string     `yaml:"description" json:"description"`
	Stage       string     `yaml:"stage"       json:"stage"`
	Requires    []string   `yaml:"requires"    json:"requires,omitempty"`
	ExpandsTo   string     `yaml:"expands_to"  json:"expands_to,omitempty"`
	Checks      []CheckDef `yaml:"checks"      json:"checks"`
}

type CheckDef struct {
	ID        string   `yaml:"id"        json:"id"`
	Question  string   `yaml:"question"  json:"question"`
	Required  bool     `yaml:"required"  json:"required"`
	Platforms []string `yaml:"platforms" json:"platforms,omitempty"`
}

type Registry struct {
	mu      sync.RWMutex
	domains map[string]*Domain
	aliases map[string]string
}

func NewRegistry() *Registry {
	return &Registry{
		domains: make(map[string]*Domain),
		aliases: make(map[string]string),
	}
}

func (r *Registry) LoadDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read assessments dir: %w", err)
	}
	for _, e := range entries {
		if e.IsDir() || (!strings.HasSuffix(e.Name(), ".yaml") && !strings.HasSuffix(e.Name(), ".yml")) {
			continue
		}
		if err := r.loadFile(filepath.Join(dir, e.Name())); err != nil {
			return fmt.Errorf("load %s: %w", e.Name(), err)
		}
	}
	return nil
}

func (r *Registry) loadFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var d Domain
	if err := yaml.Unmarshal(data, &d); err != nil {
		return err
	}
	if d.ID == "" {
		return fmt.Errorf("domain id is required in %s", path)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.domains[d.ID] = &d
	for _, alias := range d.Aliases {
		r.aliases[strings.ToLower(alias)] = d.ID
	}
	return nil
}

func (r *Registry) Get(id string) (*Domain, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.domains[id]
	return d, ok
}

func (r *Registry) Resolve(nameOrAlias string) (*Domain, bool) {
	lower := strings.ToLower(strings.TrimSpace(nameOrAlias))
	r.mu.RLock()
	defer r.mu.RUnlock()
	if d, ok := r.domains[lower]; ok {
		return d, true
	}
	if id, ok := r.aliases[lower]; ok {
		return r.domains[id], true
	}
	return nil, false
}

func (r *Registry) List() []*Domain {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Domain, 0, len(r.domains))
	for _, d := range r.domains {
		out = append(out, d)
	}
	return out
}

func (r *Registry) DomainCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.domains)
}
