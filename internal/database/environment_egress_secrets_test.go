package database

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
)

func TestEgressProxyCredentialsAreEncryptedAtRest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.db")
	db, err := NewDB(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	db.SetSecretKey("unit-test-secret")
	user, err := db.CreateRBACUser("owner", "Owner", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.CreateEnvironment(user.ID, "secret env", "")
	if err != nil {
		t.Fatal(err)
	}
	const plain = "socks5://operator:s3cret@127.0.0.1:1080"
	if _, err := db.UpsertEnvironmentEgress(&EnvironmentEgress{EnvironmentID: env.ID, ProxyURL: plain}, user.ID, 0); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := db.QueryRow(`SELECT proxy_url FROM environment_egress_profiles WHERE environment_id=?`, env.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored, encryptedEgressProxyPrefix) {
		t.Fatalf("proxy not encrypted at rest: %q", stored)
	}
	if strings.Contains(stored, "s3cret") {
		t.Fatalf("raw credential visible in storage: %q", stored)
	}
	got, err := db.GetEnvironmentEgress(env.ID)
	if err != nil || got.ProxyURL != plain {
		t.Fatalf("decrypted profile: %+v %v", got, err)
	}
	db.Close()

	reopened, err := NewDB(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	reopened.SetSecretKey("unit-test-secret")
	got, err = reopened.GetEnvironmentEgress(env.ID)
	if err != nil || got.ProxyURL != plain {
		t.Fatalf("reopen decrypt: %+v %v", got, err)
	}
	wrong, err := NewDB(filepath.Join(t.TempDir(), "x.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Close()
	wrong.SetSecretKey("different")
	wrong.Exec(`CREATE TABLE environment_egress_profiles (environment_id TEXT PRIMARY KEY, name TEXT, proxy_url TEXT, dns_resolver TEXT, bind_address TEXT, callback_host TEXT, proxychains_conf TEXT, expected_ips TEXT, notes TEXT, created_by TEXT, created_at DATETIME, updated_at DATETIME, version INTEGER)`)
	if _, err := wrong.Exec(`INSERT INTO environment_egress_profiles (environment_id, name, proxy_url, expected_ips, created_at, updated_at, version) VALUES (?,?,?,?,?,?,?)`,
		env.ID, "default", stored, "[]", time.Now(), time.Now(), 1); err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.GetEnvironmentEgress(env.ID); err == nil {
		t.Fatal("wrong secret should not decrypt the proxy")
	}
}

func TestExpectedEgressIPsValidationAndMatching(t *testing.T) {
	db := newEnvTestDB(t)
	env, err := db.CreateEnvironment("", "expected ips", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertEnvironmentEgress(&EnvironmentEgress{EnvironmentID: env.ID, ProxyURL: "socks5://127.0.0.1:1080", ExpectedIPs: []string{"not-an-ip"}}, "", 0); err == nil {
		t.Fatal("invalid expected IP accepted")
	}
	profile, err := db.UpsertEnvironmentEgress(&EnvironmentEgress{
		EnvironmentID: env.ID, ProxyURL: "socks5://127.0.0.1:1080",
		ExpectedIPs: []string{" 203.0.113.7 ", "203.0.113.7", "198.51.100.0/24", ""},
	}, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(profile.ExpectedIPs) != 2 || profile.ExpectedIPs[0] != "203.0.113.7" {
		t.Fatalf("expected IPs were not normalized: %+v", profile.ExpectedIPs)
	}
	cases := []struct {
		expected []string
		observed string
		want     bool
	}{
		{[]string{"203.0.113.7"}, "203.0.113.7", true},
		{[]string{"203.0.113.7"}, "203.0.113.8", false},
		{[]string{"198.51.100.0/24"}, "198.51.100.42", true},
		{[]string{"198.51.100.0/24"}, "198.51.101.42", false},
		{nil, "203.0.113.7", false},
		{[]string{"203.0.113.7"}, "", false},
	}
	for _, tc := range cases {
		if got := EgressIPMatches(tc.expected, tc.observed); got != tc.want {
			t.Errorf("EgressIPMatches(%v, %q) = %v want %v", tc.expected, tc.observed, got, tc.want)
		}
	}
}
