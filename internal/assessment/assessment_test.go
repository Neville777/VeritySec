package assessment

import (
	"os"
	"path/filepath"
	"testing"
)

func testRegistry(t *testing.T) *Registry {
	t.Helper()
	reg := NewRegistry()
	root := findAssessmentsDir(t)
	if err := reg.LoadDir(root); err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if reg.DomainCount() == 0 {
		t.Fatal("no domains loaded")
	}
	return reg
}

func findAssessmentsDir(t *testing.T) string {
	t.Helper()
	dir, _ := os.Getwd()
	for i := 0; i < 5; i++ {
		candidate := filepath.Join(dir, "assessments")
		if fi, err := os.Stat(candidate); err == nil && fi.IsDir() {
			return candidate
		}
		dir = filepath.Dir(dir)
	}
	t.Skip("assessments/ directory not found")
	return ""
}

func TestRegistryLoadsAllDomains(t *testing.T) {
	reg := testRegistry(t)
	for _, id := range []string{"web_application", "mobile_application", "iot_device", "cloud_infrastructure", "api_security"} {
		if _, ok := reg.Get(id); !ok {
			t.Errorf("domain %q not loaded", id)
		}
	}
}

func TestRegistryResolveAlias(t *testing.T) {
	reg := testRegistry(t)
	tests := []struct {
		alias  string
		expect string
	}{
		{"android", "mobile_application"},
		{"apk", "mobile_application"},
		{"ios", "mobile_application"},
		{"firmware", "iot_device"},
		{"kubernetes", "cloud_infrastructure"},
		{"aws", "cloud_infrastructure"},
		{"graphql", "api_security"},
		{"web", "web_application"},
		{"webapp", "web_application"},
	}
	for _, tt := range tests {
		d, ok := reg.Resolve(tt.alias)
		if !ok {
			t.Errorf("Resolve(%q) not found", tt.alias)
			continue
		}
		if d.ID != tt.expect {
			t.Errorf("Resolve(%q) = %q, want %q", tt.alias, d.ID, tt.expect)
		}
	}
}

func TestIntentInterpretation(t *testing.T) {
	reg := testRegistry(t)
	intel := NewIntelligence(reg)

	tests := []struct {
		text   string
		expect string
	}{
		{"Test this Android application for vulnerabilities", "mobile_application"},
		{"Scan this APK file app.apk", "mobile_application"},
		{"Assess the security of https://example.com", "web_application"},
		{"Check our AWS infrastructure for misconfigurations", "cloud_infrastructure"},
		{"Test the REST API at /v2/users", "api_security"},
		{"Analyze this firmware image for security issues", "iot_device"},
		{"Check our Kubernetes cluster security", "cloud_infrastructure"},
	}

	for _, tt := range tests {
		result := intel.InterpretIntent(tt.text)
		if len(result.Domains) == 0 {
			t.Errorf("InterpretIntent(%q) returned no domains", tt.text)
			continue
		}
		if result.Domains[0].DomainID != tt.expect {
			t.Errorf("InterpretIntent(%q): top domain = %q, want %q", tt.text, result.Domains[0].DomainID, tt.expect)
		}
	}
}

func TestClassifyFile(t *testing.T) {
	reg := testRegistry(t)
	c := NewClassifier(reg)

	tests := []struct {
		filename string
		mime     string
		expect   string
	}{
		{"app.apk", "", "mobile_application"},
		{"MyApp.ipa", "", "mobile_application"},
		{"firmware.bin", "", "iot_device"},
		{"main.tf", "", "cloud_infrastructure"},
		{"swagger.json", "", "api_security"},
	}

	for _, tt := range tests {
		results := c.ClassifyFile(tt.filename, tt.mime)
		if len(results) == 0 {
			t.Errorf("ClassifyFile(%q) returned no results", tt.filename)
			continue
		}
		if results[0].DomainID != tt.expect {
			t.Errorf("ClassifyFile(%q) = %q, want %q", tt.filename, results[0].DomainID, tt.expect)
		}
	}
}

func TestClassifyImages(t *testing.T) {
	reg := testRegistry(t)
	c := NewClassifier(reg)

	results := c.ClassifyInput("screenshot.png", "image/png", "image_png", "")
	if len(results) == 0 {
		t.Fatal("image should return at least a fallback classification")
	}

	results = c.ClassifyInput("app_screen.jpg", "", "", "Login  Password  Sign in  Forgot password?  admin@example.com")
	found := false
	for _, r := range results {
		if r.DomainID == "web_application" {
			found = true
			break
		}
	}
	if !found {
		t.Error("image with login OCR text should classify as web_application")
	}
}

func TestClassifyPDF(t *testing.T) {
	reg := testRegistry(t)
	c := NewClassifier(reg)

	results := c.ClassifyInput("scope-document.pdf", "application/pdf", "pdf", "")
	if len(results) == 0 {
		t.Fatal("PDF should return at least a fallback classification")
	}
	found := false
	for _, r := range results {
		if r.Reason == "scope/authorization document — defines assessment boundaries" {
			found = true
		}
	}
	if !found {
		t.Error("scope-document.pdf should be recognized as scope document")
	}

	results = c.ClassifyInput("report.pdf", "", "pdf", "The Android application stores credentials in SharedPreferences. IAM policy allows s3:*")
	domains := map[string]bool{}
	for _, r := range results {
		domains[r.DomainID] = true
	}
	if !domains["mobile_application"] {
		t.Error("PDF with Android OCR content should match mobile_application")
	}
	if !domains["cloud_infrastructure"] {
		t.Error("PDF with IAM/s3 OCR content should match cloud_infrastructure")
	}
}

func TestClassifyDocuments(t *testing.T) {
	reg := testRegistry(t)
	c := NewClassifier(reg)

	tests := []struct {
		filename string
		expect   string
	}{
		{"asset-inventory.xlsx", "web_application"},
		{"network-diagram.docx", "cloud_infrastructure"},
		{"api-documentation.pdf", "api_security"},
	}
	for _, tt := range tests {
		results := c.ClassifyInput(tt.filename, "", "", "")
		found := false
		for _, r := range results {
			if r.DomainID == tt.expect {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("ClassifyInput(%q) should include %s", tt.filename, tt.expect)
		}
	}
}

func TestClassifyNetworkCaptures(t *testing.T) {
	reg := testRegistry(t)
	c := NewClassifier(reg)

	results := c.ClassifyInput("traffic.pcap", "", "pcap", "")
	found := false
	for _, r := range results {
		if r.DomainID == "iot_device" {
			found = true
			break
		}
	}
	if !found {
		t.Error("pcap should classify as iot_device")
	}
}

func TestClassifyArchives(t *testing.T) {
	reg := testRegistry(t)
	c := NewClassifier(reg)

	results := c.ClassifyInput("firmware-update-v2.3.zip", "", "", "")
	found := false
	for _, r := range results {
		if r.DomainID == "iot_device" {
			found = true
		}
	}
	if !found {
		t.Error("firmware archive should classify as iot_device")
	}
}

func TestClassifyAppStoreURLs(t *testing.T) {
	reg := testRegistry(t)
	c := NewClassifier(reg)

	results := c.ClassifyTarget("https://play.google.com/store/apps/details?id=com.example.app")
	found := false
	for _, r := range results {
		if r.DomainID == "mobile_application" && r.Platform == "android" {
			found = true
		}
	}
	if !found {
		t.Error("Play Store URL should classify as mobile_application/android")
	}

	results = c.ClassifyTarget("https://apps.apple.com/app/example/id123456")
	found = false
	for _, r := range results {
		if r.DomainID == "mobile_application" && r.Platform == "ios" {
			found = true
		}
	}
	if !found {
		t.Error("App Store URL should classify as mobile_application/ios")
	}
}

func TestClassifyOCRContentAnalysis(t *testing.T) {
	reg := testRegistry(t)
	c := NewClassifier(reg)

	results := c.ClassifyInput("unknown.png", "", "image_png",
		"kubectl get pods\nNAMESPACE  NAME  READY  STATUS\ndefault  api-server-7b4f  1/1  Running\nkube-system  coredns  1/1  Running")
	found := false
	for _, r := range results {
		if r.DomainID == "cloud_infrastructure" {
			found = true
		}
	}
	if !found {
		t.Error("image with kubectl/kubernetes OCR should classify as cloud_infrastructure")
	}
}

func TestClassifyUnknownFileHasFallback(t *testing.T) {
	reg := testRegistry(t)
	c := NewClassifier(reg)

	results := c.ClassifyInput("mystery.xyz", "", "", "")
	if len(results) == 0 {
		t.Fatal("unknown file should still return a fallback classification")
	}
}

func TestClassifyTarget(t *testing.T) {
	reg := testRegistry(t)
	c := NewClassifier(reg)

	results := c.ClassifyTarget("https://example.com/api/v1/users")
	found := map[string]bool{}
	for _, r := range results {
		found[r.DomainID] = true
	}
	if !found["web_application"] {
		t.Error("expected web_application for HTTPS URL")
	}
	if !found["api_security"] {
		t.Error("expected api_security for /api/v1/ path")
	}
}

func TestPlanGeneration(t *testing.T) {
	reg := testRegistry(t)
	p := NewPlanner(reg)

	plan := p.GeneratePlan("eng-123", []string{"mobile_application"}, "android")
	if len(plan.Objectives) == 0 {
		t.Fatal("GeneratePlan returned no objectives")
	}

	hasStatic := false
	for _, obj := range plan.Objectives {
		if obj.ID == "mobile.static" {
			hasStatic = true
			break
		}
	}
	if !hasStatic {
		t.Error("plan missing mobile.static objective")
	}

	iosOnly := 0
	for _, obj := range plan.Objectives {
		for _, check := range obj.Checks {
			if check.ID == "mobile.static.entitlements" {
				iosOnly++
			}
		}
	}
	if iosOnly > 0 {
		t.Error("Android plan should not include iOS-only checks")
	}
}

func TestPlanPlatformFiltering(t *testing.T) {
	reg := testRegistry(t)
	p := NewPlanner(reg)

	iosPlan := p.GeneratePlan("eng-456", []string{"mobile_application"}, "ios")
	hasEntitlements := false
	hasComponents := false
	for _, obj := range iosPlan.Objectives {
		for _, check := range obj.Checks {
			if check.ID == "mobile.static.entitlements" {
				hasEntitlements = true
			}
			if check.ID == "mobile.static.components" {
				hasComponents = true
			}
		}
	}
	if !hasEntitlements {
		t.Error("iOS plan should include entitlements check")
	}
	if hasComponents {
		t.Error("iOS plan should not include Android exported components check")
	}
}

func TestCoverageAnalysis(t *testing.T) {
	reg := testRegistry(t)
	p := NewPlanner(reg)
	ca := NewCoverageAnalyzer(reg)

	plan := p.GeneratePlan("eng-789", []string{"web_application"}, "")

	plan.Objectives[0].Status = ObjCompleted
	plan.Objectives[1].Status = ObjBlocked
	plan.Objectives[1].BlockReason = "requires: test credentials"

	analysis := ca.Analyze(plan)
	if analysis.Completion == 0 {
		t.Error("expected non-zero completion")
	}
	if len(analysis.Blocked) == 0 {
		t.Error("expected blocked items")
	}
	if len(analysis.Suggestions) == 0 {
		t.Error("expected suggestions for blocked items")
	}
}

func TestPlanExpansion(t *testing.T) {
	reg := testRegistry(t)
	p := NewPlanner(reg)

	plan := p.GeneratePlan("eng-exp", []string{"mobile_application"}, "android")
	originalCount := len(plan.Objectives)

	added := p.ExpandDiscoveries(plan, []string{"api_security"})
	if len(added) == 0 {
		t.Error("ExpandDiscoveries should add api_security objectives")
	}
	if len(plan.Objectives) <= originalCount {
		t.Error("plan objectives should grow after expansion")
	}

	added2 := p.ExpandDiscoveries(plan, []string{"api_security"})
	if len(added2) != 0 {
		t.Error("re-expanding same domain should add nothing")
	}
}
