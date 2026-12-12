package config

import "testing"

func TestChannelRoleResolvers(t *testing.T) {
	ai := AIConfig{DefaultChannel: "a", Channels: map[string]AIChannelConfig{
		"a": {DefaultRole: " light ", InvestigationRole: "pentest"},
		"b": {},
	}}
	if r, ok := ai.ChannelDefaultRole(""); !ok || r != "light" {
		t.Fatalf("default channel role = %q %v", r, ok)
	}
	if _, ok := ai.ChannelDefaultRole("b"); ok {
		t.Fatal("channel without default_role must report not ok")
	}
	if _, ok := ai.ChannelDefaultRole("zzz"); ok {
		t.Fatal("unknown channel must report not ok")
	}
	if ai.ChannelInvestigationRole("a") != "pentest" || ai.ChannelInvestigationRole("b") != DefaultInvestigationRole || ai.ChannelInvestigationRole("zzz") != DefaultInvestigationRole {
		t.Fatal("investigation role resolution wrong")
	}
}
