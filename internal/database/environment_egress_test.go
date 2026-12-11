package database

import (
	"strings"
	"testing"
)

func TestEnvironmentEgressValidationAndVersioning(t *testing.T) {
	db := newEnvTestDB(t)
	env, err := db.CreateEnvironment("alice", "egress env", "")
	if err != nil {
		t.Fatal(err)
	}
	if profile, err := db.GetEnvironmentEgress(env.ID); err != nil || profile != nil {
		t.Fatalf("new environment should have no profile: %+v %v", profile, err)
	}
	for _, tc := range []struct {
		name    string
		profile EnvironmentEgress
	}{
		{"bad scheme", EnvironmentEgress{ProxyURL: "ftp://127.0.0.1:21"}},
		{"bad dns", EnvironmentEgress{DNSResolver: "resolver.local"}},
		{"bad bind", EnvironmentEgress{BindAddress: "10.0.0.300"}},
		{"callback with scheme", EnvironmentEgress{CallbackHost: "https://example.com/x"}},
		{"empty", EnvironmentEgress{}},
	} {
		tc.profile.EnvironmentID = env.ID
		if _, err := db.UpsertEnvironmentEgress(&tc.profile, "alice", 0); err == nil {
			t.Fatalf("%s: expected validation error", tc.name)
		}
	}
	profile, err := db.UpsertEnvironmentEgress(&EnvironmentEgress{
		EnvironmentID: env.ID, ProxyURL: "socks5://127.0.0.1:1080", DNSResolver: "1.1.1.1", Notes: "lab proxy",
	}, "alice", 0)
	if err != nil {
		t.Fatal(err)
	}
	if profile.Version != 1 || !strings.HasPrefix(profile.ProxyURL, "socks5://") {
		t.Fatalf("unexpected profile: %+v", profile)
	}
	if _, err := db.UpsertEnvironmentEgress(&EnvironmentEgress{EnvironmentID: env.ID, ProxyURL: "socks5://127.0.0.1:1081"}, "alice", 99); err == nil {
		t.Fatal("stale version must be rejected")
	}
	updated, err := db.UpsertEnvironmentEgress(&EnvironmentEgress{EnvironmentID: env.ID, ProxyURL: "http://127.0.0.1:3128"}, "alice", profile.Version)
	if err != nil || updated.Version != 2 {
		t.Fatalf("versioned update: %+v %v", updated, err)
	}
	if err := db.DeleteEnvironmentEgress(env.ID); err != nil {
		t.Fatal(err)
	}
	if profile, _ := db.GetEnvironmentEgress(env.ID); profile != nil {
		t.Fatalf("profile not deleted: %+v", profile)
	}
}
