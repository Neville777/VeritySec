package toolregistry

import (
	"fmt"
	"sort"
	"strings"
)

// Tool categories used by the deferred-tool registry. The model sees category names and counts,
// never the full deferred tool list, so discovery stays cheap for large tool sets.
const (
	CategoryRecon      = "recon"
	CategoryWeb        = "web"
	CategoryNetwork    = "network"
	CategoryCloud      = "cloud"
	CategoryForensic   = "forensic"
	CategoryCTF        = "ctf"
	CategoryIntel      = "intel"
	CategoryKnowledge  = "knowledge"
	CategoryAdmin      = "admin"
	CategoryFilesystem = "filesystem"
	CategorySkill      = "skill"
	CategoryToolSearch = "tool_search"
	CategoryOther      = "other"
)

// categoryOrder controls the catalog order: investigation-heavy categories first.
var categoryOrder = []string{
	CategoryRecon,
	CategoryWeb,
	CategoryNetwork,
	CategoryCloud,
	CategoryForensic,
	CategoryCTF,
	CategoryIntel,
	CategoryKnowledge,
	CategoryAdmin,
	CategoryFilesystem,
	CategorySkill,
	CategoryToolSearch,
	CategoryOther,
}

// categoryByName is the explicit category metadata for the shipped tool set. Keeping this
// hand-curated (instead of relying on descriptions) makes discovery deterministic.
var categoryByName = map[string]string{
	// Reconnaissance and asset discovery.
	"amass":               CategoryRecon,
	"arp-scan":            CategoryRecon,
	"bloodhound":          CategoryRecon,
	"complete_asset_scan": CategoryRecon,
	"dnsenum":             CategoryRecon,
	"dnslog":              CategoryRecon,
	"enum4linux-ng":       CategoryRecon,
	"fierce":              CategoryRecon,
	"fscan":               CategoryRecon,
	"masscan":             CategoryRecon,
	"nbtscan":             CategoryRecon,
	"netexec":             CategoryRecon,
	"nmap":                CategoryRecon,
	"responder":           CategoryRecon,
	"rpcclient":           CategoryRecon,
	"rustscan":            CategoryRecon,
	"smbmap":              CategoryRecon,
	"subfinder":           CategoryRecon,
	"fofa_search":         CategoryRecon,
	"quake_search":        CategoryRecon,
	"shodan_search":       CategoryRecon,
	"virustotal_search":   CategoryRecon,
	"zoomeye_search":      CategoryRecon,

	// Web application testing and HTTP analysis.
	"analyze_image":       CategoryWeb,
	"api-schema-analyzer": CategoryWeb,
	"arjun":               CategoryWeb,
	"dalfox":              CategoryWeb,
	"dirsearch":           CategoryWeb,
	"dotdotpwn":           CategoryWeb,
	"feroxbuster":         CategoryWeb,
	"ffuf":                CategoryWeb,
	"gau":                 CategoryWeb,
	"gobuster":            CategoryWeb,
	"graphql-scanner":     CategoryWeb,
	"http-framework-test": CategoryWeb,
	"jaeles":              CategoryWeb,
	"jwt-analyzer":        CategoryWeb,
	"katana":              CategoryWeb,
	"lightx":              CategoryWeb,
	"nikto":               CategoryWeb,
	"nuclei":              CategoryWeb,
	"paramspider":         CategoryWeb,
	"sqlmap":              CategoryWeb,
	"wafw00f":             CategoryWeb,
	"waybackurls":         CategoryWeb,
	"web_browse":          CategoryWeb,
	"web_fetch":           CategoryWeb,
	"web_search":          CategoryWeb,
	"wpscan":              CategoryWeb,
	"x8":                  CategoryWeb,
	"xsser":               CategoryWeb,
	"zap":                 CategoryWeb,

	// Network services, credentials and exploitation.
	"hashcat":                CategoryNetwork,
	"hashpump":               CategoryNetwork,
	"hydra":                  CategoryNetwork,
	"impacket":               CategoryNetwork,
	"john":                   CategoryNetwork,
	"manage_webshell_add":    CategoryNetwork,
	"manage_webshell_delete": CategoryNetwork,
	"manage_webshell_list":   CategoryNetwork,
	"manage_webshell_test":   CategoryNetwork,
	"manage_webshell_update": CategoryNetwork,
	"metasploit":             CategoryNetwork,
	"msfvenom":               CategoryNetwork,
	"webshell_exec":          CategoryNetwork,
	"webshell_file_list":     CategoryNetwork,
	"webshell_file_read":     CategoryNetwork,
	"webshell_file_write":    CategoryNetwork,

	// Cloud and container security.
	"checkov":     CategoryCloud,
	"clair":       CategoryCloud,
	"cloudmapper": CategoryCloud,
	"falco":       CategoryCloud,
	"kube-bench":  CategoryCloud,
	"kube-hunter": CategoryCloud,
	"pacu":        CategoryCloud,
	"prowler":     CategoryCloud,
	"scout-suite": CategoryCloud,
	"terrascan":   CategoryCloud,
	"trivy":       CategoryCloud,

	// Host and file forensics.
	"binwalk":     CategoryForensic,
	"exiftool":    CategoryForensic,
	"foremost":    CategoryForensic,
	"steghide":    CategoryForensic,
	"strings":     CategoryForensic,
	"volatility3": CategoryForensic,
	"xxd":         CategoryForensic,
	"zsteg":       CategoryForensic,

	// Binary analysis / CTF.
	"angr":          CategoryCTF,
	"checksec":      CategoryCTF,
	"gdb":           CategoryCTF,
	"ghidra":        CategoryCTF,
	"libc-database": CategoryCTF,
	"objdump":       CategoryCTF,
	"one-gadget":    CategoryCTF,
	"pwninit":       CategoryCTF,
	"pwntools":      CategoryCTF,
	"radare2":       CategoryCTF,
	"ropgadget":     CategoryCTF,
	"ropper":        CategoryCTF,

	// Vulnerability and breach intelligence.
	"ingest_breach_report": CategoryIntel,
	"search_breach_intel":  CategoryIntel,
	"search_cves":          CategoryIntel,

	// Engagement memory: facts, hypotheses, knowledge graph, methodology.
	"add_applicability_check":     CategoryKnowledge,
	"add_knowledge_edge":          CategoryKnowledge,
	"add_knowledge_node":          CategoryKnowledge,
	"create_asset":                CategoryKnowledge,
	"create_hypothesis":           CategoryKnowledge,
	"delete_asset":                CategoryKnowledge,
	"deprecate_methodology":       CategoryKnowledge,
	"deprecate_project_fact":      CategoryKnowledge,
	"get_asset":                   CategoryKnowledge,
	"get_project_fact":            CategoryKnowledge,
	"get_vulnerability":           CategoryKnowledge,
	"link_hypothesis_evidence":    CategoryKnowledge,
	"list_hypotheses":             CategoryKnowledge,
	"list_project_facts":          CategoryKnowledge,
	"list_vulnerabilities":        CategoryKnowledge,
	"promote_hypothesis":          CategoryKnowledge,
	"query_assets":                CategoryKnowledge,
	"publish_file":                CategoryFilesystem,
	"query_execution_result":      CategoryKnowledge,
	"query_knowledge_graph":       CategoryKnowledge,
	"rate_methodology":            CategoryKnowledge,
	"read_evidence":               CategoryKnowledge,
	"record_methodology":          CategoryKnowledge,
	"record_vulnerability":        CategoryKnowledge,
	"restore_project_fact":        CategoryKnowledge,
	"search_methodology":          CategoryKnowledge,
	"search_project_facts":        CategoryKnowledge,
	"set_hypothesis_status":       CategoryKnowledge,
	"update_asset":                CategoryKnowledge,
	"update_vulnerability_status": CategoryKnowledge,
	"upsert_project_fact":         CategoryKnowledge,
	"engagement_stage":            CategoryKnowledge,

	// Execution, installation and batch administration.
	"batch_task_add_task":         CategoryAdmin,
	"batch_task_create":           CategoryAdmin,
	"batch_task_delete":           CategoryAdmin,
	"batch_task_get":              CategoryAdmin,
	"batch_task_list":             CategoryAdmin,
	"batch_task_pause":            CategoryAdmin,
	"batch_task_remove_task":      CategoryAdmin,
	"batch_task_rerun":            CategoryAdmin,
	"batch_task_schedule_enabled": CategoryAdmin,
	"batch_task_start":            CategoryAdmin,
	"batch_task_update_metadata":  CategoryAdmin,
	"batch_task_update_schedule":  CategoryAdmin,
	"batch_task_update_task":      CategoryAdmin,
	"cancel_tool_execution":       CategoryAdmin,
	"exec":                        CategoryAdmin,
	"execute-python-script":       CategoryAdmin,
	"get_tool_execution":          CategoryAdmin,
	"install-python-package":      CategoryAdmin,
	"install_tool":                CategoryAdmin,
	"list_tool_installs":          CategoryAdmin,
	"tool_install_status":         CategoryAdmin,
	"tool_risk_check":             CategoryAdmin,
	"wait_tool_execution":         CategoryAdmin,

	// Eino middleware tools (not part of the MCP inventory).
	"ls":          CategoryFilesystem,
	"read_file":   CategoryFilesystem,
	"write_file":  CategoryFilesystem,
	"edit_file":   CategoryFilesystem,
	"glob":        CategoryFilesystem,
	"grep":        CategoryFilesystem,
	"execute":     CategoryFilesystem,
	"skill":       CategorySkill,
	"tool_search": CategoryToolSearch,
}

// preferredByCategory lists the tools a category query returns first when no keywords are given.
// It is also used for catalog examples, so keep it short and investigation-oriented.
var preferredByCategory = map[string][]string{
	CategoryRecon: {
		"nmap", "masscan", "rustscan", "subfinder", "amass", "dnsenum", "enum4linux-ng",
		"netexec", "smbmap", "katana", "shodan_search", "fofa_search",
	},
	CategoryWeb: {
		"dirsearch", "ffuf", "feroxbuster", "nikto", "nuclei", "arjun", "sqlmap", "dalfox",
		"http-framework-test", "graphql-scanner", "jwt-analyzer", "wpscan",
	},
	CategoryNetwork: {
		"netexec", "hydra", "impacket", "metasploit", "msfvenom", "john", "hashcat",
	},
	CategoryCloud: {
		"prowler", "scout-suite", "pacu", "trivy", "checkov", "kube-bench", "kube-hunter",
	},
	CategoryForensic: {
		"strings", "xxd", "exiftool", "binwalk", "foremost", "volatility3", "steghide", "zsteg",
	},
	CategoryCTF: {
		"checksec", "gdb", "radare2", "ghidra", "objdump", "ropgadget", "ropper", "pwntools", "angr",
	},
	CategoryIntel: {
		"search_cves", "search_breach_intel", "ingest_breach_report",
	},
	CategoryKnowledge: {
		"search_project_facts", "get_project_fact", "read_evidence", "query_execution_result",
		"query_knowledge_graph", "list_vulnerabilities",
	},
	CategoryAdmin: {
		"get_tool_execution", "wait_tool_execution", "install_tool", "tool_install_status",
		"exec", "execute-python-script",
	},
	CategoryFilesystem: {
		"read_file", "grep", "glob", "ls", "write_file", "edit_file", "execute",
	},
	CategorySkill: {"skill"},
}

// NormalizeCategory accepts common aliases so the model can use natural names.
func NormalizeCategory(raw string) string {
	c := strings.ToLower(strings.TrimSpace(raw))
	switch c {
	case "", "all":
		return ""
	case "reconnaissance", "discovery", "enumeration", "scan":
		return CategoryRecon
	case "webapp", "web_app", "http", "application":
		return CategoryWeb
	case "services", "service", "exploit", "exploitation", "creds", "credentials":
		return CategoryNetwork
	case "container", "k8s", "kubernetes", "aws", "azure", "gcp":
		return CategoryCloud
	case "memory", "files", "file", "disk":
		return CategoryForensic
	case "binary", "pwn", "reverse", "reverse-engineering":
		return CategoryCTF
	case "vuln", "vulnerability", "cve", "research":
		return CategoryIntel
	case "memory_tools", "facts", "hypotheses", "graph", "engagement":
		return CategoryKnowledge
	case "system", "execution", "install", "batch":
		return CategoryAdmin
	case "fs":
		return CategoryFilesystem
	}
	return c
}

// CategoryFor returns the category for a tool. Explicit metadata wins; unknown tools get a
// conservative heuristic so external MCP tools are still discoverable.
func CategoryFor(name, description string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(n, "mcp__") {
		parts := strings.Split(n, "__")
		if len(parts) > 1 {
			n = parts[len(parts)-1]
		}
	}
	if c, ok := categoryByName[n]; ok {
		return c
	}
	return heuristicCategory(n + " " + strings.ToLower(description))
}

func heuristicCategory(text string) string {
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(text, w) {
				return true
			}
		}
		return false
	}
	switch {
	case has("kube", "kubernetes", "cloud", "aws", "azure", "gcp", "terraform", "container", "image scan"):
		return CategoryCloud
	case has("dns", "subdomain", "port scan", "service scan", "smb", "ldap", "host discovery", "network map"):
		return CategoryRecon
	case has("http", "web", "url", "xss", "sql", "graphql", "jwt", "api", "crawl", "fuzz", "directory"):
		return CategoryWeb
	case has("binary", "reverse", "symbolic", "memory dump", "forensic", "steg"):
		return CategoryForensic
	case has("exploit", "shell", "credential", "hash", "password"):
		return CategoryNetwork
	case has("cve", "breach", "intelligence"):
		return CategoryIntel
	case has("fact", "hypothesis", "knowledge", "evidence", "methodology"):
		return CategoryKnowledge
	case has("install", "execution", "execute", "batch"):
		return CategoryAdmin
	default:
		return CategoryOther
	}
}

func preferredRank(category, name string) int {
	for i, n := range preferredByCategory[category] {
		if n == name {
			return i
		}
	}
	return len(preferredByCategory[category]) + 1
}

type CategorySummary struct {
	Name     string   `json:"name"`
	Count    int      `json:"count"`
	Examples []string `json:"examples,omitempty"`
}

// SummarizeCategories builds a compact catalog: category, tool count and a couple of examples.
func SummarizeCategories(names []string) []CategorySummary {
	counts := map[string]int{}
	available := map[string]bool{}
	for _, n := range names {
		c := CategoryFor(n, "")
		counts[c]++
		available[n] = true
	}
	out := make([]CategorySummary, 0, len(counts))
	for _, c := range categoryOrder {
		if counts[c] == 0 {
			continue
		}
		examples := make([]string, 0, 2)
		for _, n := range preferredByCategory[c] {
			if available[n] && len(examples) < 2 {
				examples = append(examples, n)
			}
		}
		out = append(out, CategorySummary{Name: c, Count: counts[c], Examples: examples})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}

// DescribeCategories renders the catalog in one compact line. It is used in the deferred-tools
// reminder so the model does not receive every deferred tool name on every call.
func DescribeCategories(names []string) string {
	summaries := SummarizeCategories(names)
	parts := make([]string, 0, len(summaries))
	for _, s := range summaries {
		part := fmt.Sprintf("%s(%d", s.Name, s.Count)
		if len(s.Examples) > 0 {
			part += ": " + strings.Join(s.Examples, ",")
		}
		part += ")"
		parts = append(parts, part)
	}
	return strings.Join(parts, " ")
}
