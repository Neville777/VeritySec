package sandbox

import (
	"strings"
	"testing"
)

func TestBuildRunArgsForwardsSortedEnv(t *testing.T) {
	d := tempDir(t)
	got, err := BuildRunArgs(Options{
		Image: "img:latest", Network: "host", Memory: "512m", PidsLimit: 128, WorkDir: d, Argv: []string{"curl"},
		Env: map[string]string{
			"HTTPS_PROXY": "socks5://user:secret@127.0.0.1:1080",
			"NO_PROXY":    "localhost,127.0.0.1,::1",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(got, "\n")
	if strings.Count(joined, "--env") != 3 { // HOME=/tmp plus two forwarded values
		t.Fatalf("unexpected env flags: %v", got)
	}
	first := strings.Index(joined, "HTTPS_PROXY=socks5://user:secret@127.0.0.1:1080")
	second := strings.Index(joined, "NO_PROXY=localhost,127.0.0.1,::1")
	if first < 0 || second < 0 || first > second {
		t.Fatalf("env is unsorted or missing: %v", got)
	}
	if got[len(got)-1] != "curl" {
		t.Fatalf("argv moved: %v", got)
	}
}

func TestBuildRunArgsRejectsUnsafeEnv(t *testing.T) {
	d := tempDir(t)
	if _, err := BuildRunArgs(Options{Image: "img", Network: "host", Memory: "512m", PidsLimit: 128, WorkDir: d, Argv: []string{"x"},
		Env: map[string]string{"BAD KEY": "v"}}); err == nil || !strings.Contains(err.Error(), "invalid env key") {
		t.Fatalf("bad key: %v", err)
	}
	if _, err := BuildRunArgs(Options{Image: "img", Network: "host", Memory: "512m", PidsLimit: 128, WorkDir: d, Argv: []string{"x"},
		Env: map[string]string{"OK": "line1\nline2"}}); err == nil || !strings.Contains(err.Error(), "newline") {
		t.Fatalf("newline value: %v", err)
	}
	if _, err := BuildRunArgs(Options{Image: "img", Network: "host", Memory: "512m", PidsLimit: 128, WorkDir: d, Argv: []string{"x"},
		Env: map[string]string{"1BAD": "v"}}); err == nil {
		t.Fatalf("leading digit key accepted")
	}
}
