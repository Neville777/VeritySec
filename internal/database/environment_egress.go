package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"veritysec/internal/email"
)

// EnvironmentEgress is the environment's outbound network path. It records how
// tools leave the host (proxy, resolver, bind address) so the source of an
// execution is an auditable property of the environment, not the operator's machine.
type EnvironmentEgress struct {
	EnvironmentID   string    `json:"environment_id"`
	Name            string    `json:"name"`
	ProxyURL        string    `json:"proxy_url,omitempty"`
	DNSResolver     string    `json:"dns_resolver,omitempty"`
	BindAddress     string    `json:"bind_address,omitempty"`
	CallbackHost    string    `json:"callback_host,omitempty"`
	ProxychainsConf string    `json:"proxychains_conf,omitempty"`
	ExpectedIPs     []string  `json:"expected_ips,omitempty"`
	Notes           string    `json:"notes,omitempty"`
	CreatedBy       string    `json:"created_by,omitempty"`
	CreatedAt       time.Time `json:"created_at,omitempty"`
	UpdatedAt       time.Time `json:"updated_at,omitempty"`
	Version         int       `json:"version"`
}

func (db *DB) initEnvironmentEgress() error {
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS environment_egress_profiles (
			environment_id TEXT PRIMARY KEY,
			name TEXT NOT NULL DEFAULT 'default',
			proxy_url TEXT NOT NULL DEFAULT '',
			dns_resolver TEXT NOT NULL DEFAULT '',
			bind_address TEXT NOT NULL DEFAULT '',
			callback_host TEXT NOT NULL DEFAULT '',
			proxychains_conf TEXT NOT NULL DEFAULT '',
			expected_ips TEXT NOT NULL DEFAULT '[]',
			notes TEXT NOT NULL DEFAULT '',
			created_by TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			version INTEGER NOT NULL DEFAULT 1)`,
		`ALTER TABLE environment_egress_profiles ADD COLUMN expected_ips TEXT NOT NULL DEFAULT '[]'`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			if !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return err
			}
		}
	}
	return nil
}

const encryptedEgressProxyPrefix = "enc:v1:"

// encryptEgressProxy stores credential-bearing proxy URLs encrypted with a
// key scoped to the environment. Without a configured secret the value stays
// plaintext so development and tests keep working.
func (db *DB) encryptEgressProxy(environmentID, proxy string) (string, error) {
	proxy = strings.TrimSpace(proxy)
	secret := db.secretKeyFor("egress/" + strings.TrimSpace(environmentID))
	if proxy == "" || secret == "" || strings.HasPrefix(proxy, encryptedEgressProxyPrefix) {
		return proxy, nil
	}
	sealed, err := email.EncryptValue(proxy, secret)
	if err != nil {
		return "", fmt.Errorf("encrypt proxy credentials: %w", err)
	}
	return encryptedEgressProxyPrefix + sealed, nil
}

func (db *DB) decryptEgressProxy(environmentID, stored string) (string, error) {
	stored = strings.TrimSpace(stored)
	if !strings.HasPrefix(stored, encryptedEgressProxyPrefix) {
		return stored, nil
	}
	secret := db.secretKeyFor("egress/" + strings.TrimSpace(environmentID))
	if secret == "" {
		return "", errors.New("egress proxy is encrypted but no secret key is configured")
	}
	plain, err := email.DecryptValue(strings.TrimPrefix(stored, encryptedEgressProxyPrefix), secret)
	if err != nil {
		return "", fmt.Errorf("decrypt proxy credentials: %w", err)
	}
	return plain, nil
}

// GetEnvironmentEgress returns the profile, or (nil, nil) when none is set.
func (db *DB) GetEnvironmentEgress(environmentID string) (*EnvironmentEgress, error) {
	environmentID = strings.TrimSpace(environmentID)
	if environmentID == "" {
		return nil, errors.New("environment_id is required")
	}
	e := &EnvironmentEgress{}
	var created, updated string
	var expectedIPs string
	err := db.QueryRow(`SELECT environment_id, name, proxy_url, dns_resolver, bind_address, callback_host,
		proxychains_conf, expected_ips, notes, created_by, created_at, updated_at, version
		FROM environment_egress_profiles WHERE environment_id=?`, environmentID).
		Scan(&e.EnvironmentID, &e.Name, &e.ProxyURL, &e.DNSResolver, &e.BindAddress, &e.CallbackHost,
			&e.ProxychainsConf, &expectedIPs, &e.Notes, &e.CreatedBy, &created, &updated, &e.Version)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	e.CreatedAt, _ = parseActivityTime(created)
	e.UpdatedAt, _ = parseActivityTime(updated)
	_ = json.Unmarshal([]byte(expectedIPs), &e.ExpectedIPs)
	plain, derr := db.decryptEgressProxy(environmentID, e.ProxyURL)
	if derr != nil {
		return nil, derr
	}
	e.ProxyURL = plain
	return e, nil
}

func validateEgressProfile(e *EnvironmentEgress) error {
	if e == nil || strings.TrimSpace(e.EnvironmentID) == "" {
		return errors.New("environment_id is required")
	}
	e.ProxyURL = strings.TrimSpace(e.ProxyURL)
	e.DNSResolver = strings.TrimSpace(e.DNSResolver)
	e.BindAddress = strings.TrimSpace(e.BindAddress)
	e.CallbackHost = strings.TrimSpace(e.CallbackHost)
	e.Notes = strings.TrimSpace(e.Notes)
	e.ProxychainsConf = strings.TrimSpace(e.ProxychainsConf)
	if e.Name == "" {
		e.Name = "default"
	}
	if e.ProxyURL == "" && e.DNSResolver == "" && e.BindAddress == "" && e.CallbackHost == "" {
		return errors.New("at least one of proxy_url, dns_resolver, bind_address or callback_host is required")
	}
	if e.ProxyURL != "" {
		parsed, err := url.Parse(e.ProxyURL)
		if err != nil || parsed.Host == "" {
			return errors.New("proxy_url must be a valid URL such as socks5://127.0.0.1:1080")
		}
		switch strings.ToLower(parsed.Scheme) {
		case "socks5", "socks5h", "http", "https":
		default:
			return errors.New("proxy_url scheme must be socks5, socks5h, http or https")
		}
	}
	if e.DNSResolver != "" && net.ParseIP(e.DNSResolver) == nil {
		return errors.New("dns_resolver must be an IP address")
	}
	if e.BindAddress != "" && net.ParseIP(e.BindAddress) == nil {
		return errors.New("bind_address must be an IP address")
	}
	if e.CallbackHost != "" && strings.ContainsAny(e.CallbackHost, " /") {
		return errors.New("callback_host must be a host name or IP without a scheme or path")
	}
	e.ExpectedIPs = normalizeExpectedIPs(e.ExpectedIPs)
	for _, want := range e.ExpectedIPs {
		if !validExpectedIP(want) {
			return fmt.Errorf("expected_ips entry %q must be an IP address or CIDR range", want)
		}
	}
	return nil
}

func normalizeExpectedIPs(values []string) []string {
	out := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

func validExpectedIP(value string) bool {
	if net.ParseIP(value) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(value)
	return err == nil
}

// EgressIPMatches reports whether an observed address is allowed by any entry.
// Entries may be exact IPs or CIDR ranges.
func EgressIPMatches(expected []string, observed string) bool {
	ip := net.ParseIP(strings.TrimSpace(observed))
	if ip == nil {
		return false
	}
	for _, want := range expected {
		want = strings.TrimSpace(want)
		if want == "" {
			continue
		}
		if parsed := net.ParseIP(want); parsed != nil && parsed.Equal(ip) {
			return true
		}
		if _, network, err := net.ParseCIDR(want); err == nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

// UpsertEnvironmentEgress sets the environment's outbound path. A versioned
// update protects against two operators silently overwriting each other.
func (db *DB) UpsertEnvironmentEgress(e *EnvironmentEgress, actor string, expectedVersion int) (*EnvironmentEgress, error) {
	if err := validateEgressProfile(e); err != nil {
		return nil, err
	}
	if _, err := db.GetEnvironment(e.EnvironmentID); err != nil {
		return nil, err
	}
	existing, err := db.GetEnvironmentEgress(e.EnvironmentID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	storedProxy, err := db.encryptEgressProxy(e.EnvironmentID, e.ProxyURL)
	if err != nil {
		return nil, err
	}
	expectedJSON, _ := json.Marshal(e.ExpectedIPs)
	if string(expectedJSON) == "null" {
		expectedJSON = []byte("[]")
	}
	if existing == nil {
		if _, err := db.Exec(`INSERT INTO environment_egress_profiles
			(environment_id, name, proxy_url, dns_resolver, bind_address, callback_host, proxychains_conf, expected_ips, notes, created_by, created_at, updated_at, version)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1)`,
			e.EnvironmentID, e.Name, storedProxy, e.DNSResolver, e.BindAddress, e.CallbackHost,
			e.ProxychainsConf, string(expectedJSON), e.Notes, strings.TrimSpace(actor), now, now); err != nil {
			return nil, err
		}
		return db.GetEnvironmentEgress(e.EnvironmentID)
	}
	if expectedVersion > 0 && existing.Version != expectedVersion {
		return nil, fmt.Errorf("egress version conflict: have %d, want %d", existing.Version, expectedVersion)
	}
	res, err := db.Exec(`UPDATE environment_egress_profiles SET name=?, proxy_url=?, dns_resolver=?, bind_address=?,
		callback_host=?, proxychains_conf=?, expected_ips=?, notes=?, updated_at=?, version=version+1
		WHERE environment_id=? AND version=?`,
		e.Name, storedProxy, e.DNSResolver, e.BindAddress, e.CallbackHost, e.ProxychainsConf, string(expectedJSON), e.Notes,
		now, e.EnvironmentID, existing.Version)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, errors.New("egress version conflict")
	}
	return db.GetEnvironmentEgress(e.EnvironmentID)
}

// DeleteEnvironmentEgress removes the profile. Executions then use the host's
// ambient network path again.
func (db *DB) DeleteEnvironmentEgress(environmentID string) error {
	_, err := db.Exec(`DELETE FROM environment_egress_profiles WHERE environment_id=?`, strings.TrimSpace(environmentID))
	return err
}
