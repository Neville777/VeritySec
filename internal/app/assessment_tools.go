package app

import (
	"context"
	"encoding/json"

	"veritysec/internal/assessment"
	"veritysec/internal/mcp"
)

func registerAssessmentTools(server *mcp.Server, reg *assessment.Registry) {
	if reg == nil || reg.DomainCount() == 0 {
		return
	}

	intel := assessment.NewIntelligence(reg)
	planner := assessment.NewPlanner(reg)
	classifier := assessment.NewClassifier(reg)
	coverageAnalyzer := assessment.NewCoverageAnalyzer(reg)

	textResult := func(v interface{}, isErr bool) *mcp.ToolResult {
		b, _ := json.MarshalIndent(v, "", "  ")
		return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: string(b)}}, IsError: isErr}
	}
	errResult := func(msg string) *mcp.ToolResult {
		return textResult(map[string]string{"error": msg}, true)
	}

	server.RegisterTool(mcp.Tool{
		Name:             "assessment_interpret",
		Description:      "Interpret a user's security assessment request and identify which assessment domains apply. Use this when a user describes what they want tested in natural language. Returns matched domains with confidence scores.",
		ShortDescription: "Interpret assessment intent from natural language",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"text": map[string]interface{}{
					"type":        "string",
					"description": "The user's assessment request in natural language",
				},
			},
			"required": []string{"text"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		text, _ := args["text"].(string)
		if text == "" {
			return errResult("text is required"), nil
		}
		return textResult(intel.InterpretIntent(text), false), nil
	})

	server.RegisterTool(mcp.Tool{
		Name:             "assessment_domains",
		Description:      "List all available assessment domains (web, mobile, IoT, cloud, API) with their objectives and suggested tools. Use to understand what assessment capabilities are available.",
		ShortDescription: "List assessment domains",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"domain_id": map[string]interface{}{
					"type":        "string",
					"description": "Get details for a specific domain. If omitted, returns all domains.",
				},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		if id, _ := args["domain_id"].(string); id != "" {
			d, ok := reg.Get(id)
			if !ok {
				d, ok = reg.Resolve(id)
			}
			if !ok {
				return errResult("domain not found: " + id), nil
			}
			return textResult(d, false), nil
		}
		domains := reg.List()
		type summary struct {
			ID          string   `json:"id"`
			Title       string   `json:"title"`
			Description string   `json:"description"`
			Objectives  int      `json:"objective_count"`
			Tools       []string `json:"suggested_tools"`
		}
		out := make([]summary, 0, len(domains))
		for _, d := range domains {
			out = append(out, summary{
				ID: d.ID, Title: d.Title, Description: d.Description,
				Objectives: len(d.Objectives), Tools: d.Tools,
			})
		}
		return textResult(map[string]interface{}{"domains": out, "count": len(out)}, false), nil
	})

	server.RegisterTool(mcp.Tool{
		Name:             "assessment_classify",
		Description:      "Classify a target or file to determine which assessment domains apply. Use when an engagement input is uploaded or a target is specified.",
		ShortDescription: "Classify target/file for assessment",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"filename": map[string]interface{}{
					"type":        "string",
					"description": "Filename of an uploaded artifact (e.g. 'app.apk', 'firmware.bin', 'scope.pdf', 'screenshot.png')",
				},
				"mime": map[string]interface{}{
					"type":        "string",
					"description": "MIME type of the file, if known",
				},
				"detected_kind": map[string]interface{}{
					"type":        "string",
					"description": "Detection kind from the engagement input system (e.g. 'image_png', 'pdf', 'pcap', 'source_code', 'binary_unknown')",
				},
				"ocr_text": map[string]interface{}{
					"type":        "string",
					"description": "OCR-extracted text from an image or PDF, used for content-aware classification",
				},
				"target": map[string]interface{}{
					"type":        "string",
					"description": "Target URL, IP, domain, or app store link to classify",
				},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		var results []assessment.TargetClassification
		if filename, _ := args["filename"].(string); filename != "" {
			mime, _ := args["mime"].(string)
			detectedKind, _ := args["detected_kind"].(string)
			ocrText, _ := args["ocr_text"].(string)
			results = append(results, classifier.ClassifyInput(filename, mime, detectedKind, ocrText)...)
		}
		if target, _ := args["target"].(string); target != "" {
			results = append(results, classifier.ClassifyTarget(target)...)
		}
		if len(results) == 0 {
			return textResult(map[string]interface{}{"classifications": []string{}, "note": "No domains matched. Provide a filename or target."}, false), nil
		}
		return textResult(map[string]interface{}{"classifications": results}, false), nil
	})

	server.RegisterTool(mcp.Tool{
		Name:             "assessment_plan",
		Description:      "Generate a structured assessment plan with objectives, checks, and coverage tracking for the specified domains and platform.",
		ShortDescription: "Generate assessment plan",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"engagement_id": map[string]interface{}{
					"type":        "string",
					"description": "The engagement ID this plan belongs to",
				},
				"domains": map[string]interface{}{
					"type":        "array",
					"items":       map[string]interface{}{"type": "string"},
					"description": "Domain IDs to include (e.g. ['mobile_application', 'api_security'])",
				},
				"platform": map[string]interface{}{
					"type":        "string",
					"description": "Target platform for filtering (e.g. 'android', 'ios'). Omit for platform-independent.",
				},
			},
			"required": []string{"engagement_id", "domains"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		engID, _ := args["engagement_id"].(string)
		if engID == "" {
			return errResult("engagement_id is required"), nil
		}
		domainsRaw, _ := args["domains"].([]interface{})
		var domains []string
		for _, d := range domainsRaw {
			if s, ok := d.(string); ok && s != "" {
				domains = append(domains, s)
			}
		}
		if len(domains) == 0 {
			return errResult("at least one domain is required"), nil
		}
		for _, d := range domains {
			if _, ok := reg.Get(d); !ok {
				return errResult("unknown domain: " + d), nil
			}
		}
		platform, _ := args["platform"].(string)
		plan := planner.GeneratePlan(engID, domains, platform)
		return textResult(plan, false), nil
	})

	server.RegisterTool(mcp.Tool{
		Name:             "assessment_expand",
		Description:      "Expand an assessment plan based on discoveries. When testing reveals new components (backend API, Firebase, payment gateway), use this to add objectives.",
		ShortDescription: "Expand plan with discoveries",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"plan": map[string]interface{}{
					"type":        "string",
					"description": "The plan JSON from a previous assessment_plan call",
				},
				"discoveries": map[string]interface{}{
					"type":        "array",
					"items":       map[string]interface{}{"type": "string"},
					"description": "Discovered domains to add (e.g. ['api_security', 'cloud_infrastructure'])",
				},
			},
			"required": []string{"plan", "discoveries"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		planJSON, _ := args["plan"].(string)
		var plan assessment.Plan
		if err := json.Unmarshal([]byte(planJSON), &plan); err != nil {
			return errResult("invalid plan JSON: " + err.Error()), nil
		}
		discsRaw, _ := args["discoveries"].([]interface{})
		var discoveries []string
		for _, d := range discsRaw {
			if s, ok := d.(string); ok {
				discoveries = append(discoveries, s)
			}
		}
		added := planner.ExpandDiscoveries(&plan, discoveries)
		return textResult(map[string]interface{}{
			"plan":             plan,
			"added_objectives": len(added),
		}, false), nil
	})

	server.RegisterTool(mcp.Tool{
		Name:             "assessment_coverage",
		Description:      "Analyze coverage of an assessment plan. Reports tested/blocked/not-tested objectives, gaps, and suggestions. Use to report progress and identify untested areas.",
		ShortDescription: "Analyze assessment coverage",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"plan": map[string]interface{}{
					"type":        "string",
					"description": "The plan JSON to analyze",
				},
			},
			"required": []string{"plan"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		planJSON, _ := args["plan"].(string)
		var plan assessment.Plan
		if err := json.Unmarshal([]byte(planJSON), &plan); err != nil {
			return errResult("invalid plan JSON: " + err.Error()), nil
		}
		return textResult(coverageAnalyzer.Analyze(&plan), false), nil
	})
}
