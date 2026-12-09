package toolinstall

import (
	"strings"
	"testing"
)

func TestContainerScriptUsesToolsDir(t *testing.T) {
	Configure(&Runtime{Container: true, Image: "img", ToolsDir: "/tmp/x"})
	t.Cleanup(func() { Configure(nil) })

	cases := map[string][]string{
		"arjun":     {"install", "pipx install --force arjun"},
		"subfinder": {"upgrade", "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0"},
		"wpscan":    {"install", "gem install --no-document"},
	}
	for cmd, want := range cases {
		spec, ok := Lookup(cmd)
		if !ok {
			t.Fatalf("%s not in table", cmd)
		}
		got, err := containerScript(spec, want[0])
		if err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		if !strings.Contains(got, want[1]) {
			t.Fatalf("%s: got %q, want substring %q", cmd, got, want[1])
		}
	}

	spec, _ := Lookup("subfinder")
	if got, _ := containerScript(spec, "uninstall"); got != "rm -f /opt/tools/local/bin/subfinder" {
		t.Fatalf("uninstall: %q", got)
	}
}

func TestConfigureNilReturnsHostMode(t *testing.T) {
	Configure(nil)
	if InContainer() {
		t.Fatal("expected host mode")
	}
}
