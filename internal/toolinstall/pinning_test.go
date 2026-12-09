package toolinstall

import "testing"

func TestPinnedVersionReplacesLatest(t *testing.T) {
	s := Spec{
		Command:       "subfinder",
		Method:        MethodGo,
		Package:       "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
		PinnedVersion: "v2.17.0",
	}
	got := s.pinnedPackage()
	want := "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestPinnedVersionEmptyUsesOriginalPackage(t *testing.T) {
	s := Spec{
		Command: "subfinder",
		Method:  MethodGo,
		Package: "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
	}
	if got := s.pinnedPackage(); got != s.Package {
		t.Fatalf("empty pinned version should return original package, got %q", got)
	}
}

func TestNonGoToolIgnoresPinnedVersion(t *testing.T) {
	s := Spec{Command: "arjun", Method: MethodPipx, Package: "arjun", PinnedVersion: "1.2.3"}
	if s.pinnedPackage() != "arjun" {
		t.Fatalf("pipx tool must not use pinned version in package string")
	}
}

func TestAllGoToolsArePinned(t *testing.T) {
	for _, s := range specs {
		if s.Method != MethodGo {
			continue
		}
		if s.PinnedVersion == "" {
			t.Errorf("Go tool %q has no pinned version — add PinnedVersion to prevent @latest installs", s.Command)
		}
	}
}

func TestCommandForGoInstallUsesPinnedVersion(t *testing.T) {
	s := Spec{
		Command:       "subfinder",
		Method:        MethodGo,
		Package:       "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
		PinnedVersion: "v2.17.0",
	}
	argv, err := commandFor(s, "install")
	if err != nil {
		t.Fatal(err)
	}
	want := "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0"
	if argv[len(argv)-1] != want {
		t.Fatalf("install command uses %q, want %q", argv[len(argv)-1], want)
	}
}

func TestCommandForGoUpgradeUsesPinnedVersion(t *testing.T) {
	s := Spec{
		Command:       "dalfox",
		Method:        MethodGo,
		Package:       "github.com/hahwul/dalfox/v2@latest",
		PinnedVersion: "v3.3.0",
	}
	argv, err := commandFor(s, "upgrade")
	if err != nil {
		t.Fatal(err)
	}
	want := "github.com/hahwul/dalfox/v2@v3.3.0"
	if argv[len(argv)-1] != want {
		t.Fatalf("upgrade command uses %q, want %q", argv[len(argv)-1], want)
	}
}
