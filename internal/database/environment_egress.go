package database

import (
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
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
			notes TEXT NOT NULL DEFAULT '',
			created_by TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			version INTEGER NOT NULL DEFAULT 1)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

// GetEnvironmentEgress returns the profile, or (nil, nil) when none is set.
func (db *DB) GetEnvironmentEgress(environmentID string) (*EnvironmentEgress, error) {
	environmentID = strings.TrimSpace(environmentID)
	if environmentID == "" {
		return nil, errors.New("environment_id is required")
	}
	e := &EnvironmentEgress{}
	var created, updated string
	err := db.QueryRow(`SELECT environment_id, name, proxy_url, dns_resolver, bind_address, callback_host,
		proxychains_conf, notes, created_by, created_at, updated_at, version
		FROM environment_egress_profiles WHERE environment_id=?`, environmentID).
		Scan(&e.EnvironmentID, &e.Name, &e.ProxyURL, &e.DNSResolver, &e.BindAddress, &e.CallbackHost,
			&e.ProxychainsConf, &e.Notes, &e.CreatedBy, &created, &updated, &e.Version)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	e.CreatedAt, _ = parseActivityTime(created)
	e.UpdatedAt, _ = parseActivityTime(updated)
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
	return nil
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
	if existing == nil {
		if _, err := db.Exec(`INSERT INTO environment_egress_profiles
			(environment_id, name, proxy_url, dns_resolver, bind_address, callback_host, proxychains_conf, notes, created_by, created_at, updated_at, version)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,1)`,
			e.EnvironmentID, e.Name, e.ProxyURL, e.DNSResolver, e.BindAddress, e.CallbackHost,
			e.ProxychainsConf, e.Notes, strings.TrimSpace(actor), now, now); err != nil {
			return nil, err
		}
		return db.GetEnvironmentEgress(e.EnvironmentID)
	}
	if expectedVersion > 0 && existing.Version != expectedVersion {
		return nil, fmt.Errorf("egress version conflict: have %d, want %d", existing.Version, expectedVersion)
	}
	res, err := db.Exec(`UPDATE environment_egress_profiles SET name=?, proxy_url=?, dns_resolver=?, bind_address=?,
		callback_host=?, proxychains_conf=?, notes=?, updated_at=?, version=version+1
		WHERE environment_id=? AND version=?`,
		e.Name, e.ProxyURL, e.DNSResolver, e.BindAddress, e.CallbackHost, e.ProxychainsConf, e.Notes,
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
