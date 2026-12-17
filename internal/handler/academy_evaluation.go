package handler

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"veritysec/internal/database"
)

func timeNow() time.Time { return time.Now().UTC() }

// Evaluation holds the result of server-side exercise evaluation.
type Evaluation struct {
	Passed   bool              `json:"passed"`
	Score    int               `json:"score"`
	Feedback string            `json:"feedback"`
	Results  []CriterionResult `json:"criteria_results"`
}

// CriterionResult is the outcome of a single evaluator.
type CriterionResult struct {
	Evaluator string  `json:"evaluator"`
	Met       bool    `json:"met"`
	Score     float64 `json:"score"`
	Detail    string  `json:"detail"`
	Weight    float64 `json:"weight"`
}

func (e *Evaluation) JSON() json.RawMessage {
	b, err := json.Marshal(e)
	if err != nil {
		return json.RawMessage("{}")
	}
	return b
}

func (h *AcademyHandler) evaluateAttempt(attempt *database.Attempt, exercise *database.Exercise) *Evaluation {
	evaluators, _ := h.db.ListEvaluators(exercise.ID)

	// Fall back to criteria_match against success_criteria_json if no registered evaluators
	if len(evaluators) == 0 {
		return h.evaluateByCriteria(attempt, exercise)
	}

	var totalScore float64
	var totalWeight float64
	var results []CriterionResult

	for _, ev := range evaluators {
		result := h.runEvaluator(ev, attempt, exercise)
		results = append(results, result)
		totalScore += result.Score * result.Weight
		totalWeight += result.Weight
	}

	if totalWeight == 0 {
		totalWeight = 1
	}
	finalScore := int(totalScore / totalWeight)
	passed := finalScore >= passingScore(exercise)

	feedback := generateFeedback(results, passed, finalScore)

	return &Evaluation{
		Passed:   passed,
		Score:    finalScore,
		Feedback: feedback,
		Results:  results,
	}
}

func (h *AcademyHandler) runEvaluator(ev *database.Evaluator, attempt *database.Attempt, exercise *database.Exercise) CriterionResult {
	switch ev.EvaluatorType {
	case "criteria_match":
		return evalCriteriaMatch(ev, attempt)
	case "output_check":
		return evalOutputCheck(ev, attempt, h)
	case "tool_sequence":
		return evalToolSequence(ev, attempt, h)
	case "evidence_check":
		return evalEvidenceCheck(ev, attempt, h)
	default:
		return CriterionResult{Evaluator: ev.EvaluatorType, Weight: ev.Weight, Detail: "unknown evaluator type"}
	}
}

// evaluateByCriteria is the fallback when no evaluators are registered.
// It checks the answer against success_criteria_json keys.
func (h *AcademyHandler) evaluateByCriteria(attempt *database.Attempt, exercise *database.Exercise) *Evaluation {
	criteria := parseCriteriaJSON(exercise.SuccessCriteriaJSON)
	if len(criteria) == 0 {
		if strings.TrimSpace(attempt.Answer) == "" {
			return &Evaluation{Passed: false, Score: 0, Feedback: "No answer submitted."}
		}
		return &Evaluation{Passed: true, Score: 70, Feedback: "Answer submitted. Manual review recommended."}
	}

	answer := strings.ToLower(attempt.Answer)
	matched := 0
	total := 0
	var results []CriterionResult

	for key, val := range criteria {
		total++
		targets := extractTargets(val)
		allFound := true
		for _, t := range targets {
			if !strings.Contains(answer, strings.ToLower(t)) {
				allFound = false
				break
			}
		}
		result := CriterionResult{
			Evaluator: "criteria_match",
			Weight:    1.0,
			Detail:    key,
			Met:       allFound,
		}
		if allFound {
			result.Score = 100
			matched++
		}
		results = append(results, result)
	}

	score := 0
	if total > 0 {
		score = (matched * 100) / total
	}
	passed := score >= passingScore(exercise)
	feedback := generateFeedback(results, passed, score)

	return &Evaluation{Passed: passed, Score: score, Feedback: feedback, Results: results}
}

func evalCriteriaMatch(ev *database.Evaluator, attempt *database.Attempt) CriterionResult {
	var cfg struct {
		MatchMode       string   `json:"match_mode"`
		Targets         []string `json:"targets"`
		CaseInsensitive bool     `json:"case_insensitive"`
	}
	json.Unmarshal(ev.ConfigJSON, &cfg)

	answer := attempt.Answer
	if cfg.CaseInsensitive {
		answer = strings.ToLower(answer)
	}

	matched := 0
	for _, t := range cfg.Targets {
		target := t
		if cfg.CaseInsensitive {
			target = strings.ToLower(target)
		}
		if strings.Contains(answer, target) {
			matched++
		}
	}

	total := len(cfg.Targets)
	if total == 0 {
		return CriterionResult{Evaluator: "criteria_match", Met: true, Score: 100, Weight: ev.Weight, Detail: "no targets configured"}
	}

	score := float64(matched*100) / float64(total)
	met := false
	switch cfg.MatchMode {
	case "contains_all":
		met = matched == total
	case "contains_any":
		met = matched > 0
	default:
		met = matched == total
	}

	detail := ""
	if !met {
		missing := []string{}
		for _, t := range cfg.Targets {
			target := t
			if cfg.CaseInsensitive {
				target = strings.ToLower(target)
			}
			if !strings.Contains(answer, target) {
				missing = append(missing, t)
			}
		}
		detail = "missing: " + strings.Join(missing, ", ")
	}

	return CriterionResult{Evaluator: "criteria_match", Met: met, Score: score, Weight: ev.Weight, Detail: detail}
}

func evalOutputCheck(ev *database.Evaluator, attempt *database.Attempt, h *AcademyHandler) CriterionResult {
	var cfg struct {
		Patterns   []string `json:"patterns"`
		SourceTool string   `json:"source_tool"`
	}
	json.Unmarshal(ev.ConfigJSON, &cfg)

	// Collect tool execution output for this attempt
	answer := attempt.Answer
	// Also check against the answer text since full execution linking comes in Phase 4

	matched := 0
	for _, pattern := range cfg.Patterns {
		re, err := regexp.Compile("(?i)" + pattern)
		if err != nil {
			continue
		}
		if re.MatchString(answer) {
			matched++
		}
	}

	total := len(cfg.Patterns)
	if total == 0 {
		return CriterionResult{Evaluator: "output_check", Met: true, Score: 100, Weight: ev.Weight}
	}

	score := float64(matched*100) / float64(total)
	met := matched == total

	return CriterionResult{Evaluator: "output_check", Met: met, Score: score, Weight: ev.Weight}
}

func evalToolSequence(ev *database.Evaluator, attempt *database.Attempt, h *AcademyHandler) CriterionResult {
	var cfg struct {
		RequiredTools []string `json:"required_tools"`
		FlagsExpected []string `json:"flags_expected"`
	}
	json.Unmarshal(ev.ConfigJSON, &cfg)

	// For Phase 0, check the answer text for tool references
	// Phase 4 will check actual tool_executions via attempt_executions
	answer := strings.ToLower(attempt.Answer)

	matched := 0
	for _, tool := range cfg.RequiredTools {
		if strings.Contains(answer, strings.ToLower(tool)) {
			matched++
		}
	}

	total := len(cfg.RequiredTools)
	if total == 0 {
		return CriterionResult{Evaluator: "tool_sequence", Met: true, Score: 100, Weight: ev.Weight}
	}

	score := float64(matched*100) / float64(total)
	return CriterionResult{Evaluator: "tool_sequence", Met: matched == total, Score: score, Weight: ev.Weight}
}

func evalEvidenceCheck(ev *database.Evaluator, attempt *database.Attempt, h *AcademyHandler) CriterionResult {
	var cfg struct {
		RequiredPatterns []string `json:"required_patterns"`
		SourceTool       string   `json:"source_tool"`
		MinEvidence      int      `json:"min_evidence"`
	}
	json.Unmarshal(ev.ConfigJSON, &cfg)
	if cfg.MinEvidence == 0 {
		cfg.MinEvidence = 1
	}

	evidence, err := h.db.GetAttemptEvidenceContent(attempt.ID)
	if err != nil || len(evidence) == 0 {
		return CriterionResult{
			Evaluator: "evidence_check", Met: false, Score: 0, Weight: ev.Weight,
			Detail: "no evidence captured for this attempt",
		}
	}

	// Filter by source tool if specified
	var relevant []*database.AcademyEvidence
	for _, e := range evidence {
		if cfg.SourceTool == "" || e.SourceTool == cfg.SourceTool {
			relevant = append(relevant, e)
		}
	}

	if len(relevant) < cfg.MinEvidence {
		return CriterionResult{
			Evaluator: "evidence_check", Met: false, Score: 0, Weight: ev.Weight,
			Detail: fmt.Sprintf("need %d evidence items from %s, found %d", cfg.MinEvidence, cfg.SourceTool, len(relevant)),
		}
	}

	// Check required patterns against evidence content
	if len(cfg.RequiredPatterns) == 0 {
		return CriterionResult{Evaluator: "evidence_check", Met: true, Score: 100, Weight: ev.Weight, Detail: "evidence present"}
	}

	allContent := ""
	for _, e := range relevant {
		allContent += "\n" + e.Content
	}

	matched := 0
	var missing []string
	for _, pattern := range cfg.RequiredPatterns {
		re, err := regexp.Compile("(?i)" + pattern)
		if err != nil {
			continue
		}
		if re.MatchString(allContent) {
			matched++
		} else {
			missing = append(missing, pattern)
		}
	}

	total := len(cfg.RequiredPatterns)
	score := float64(matched*100) / float64(total)
	met := matched == total

	detail := ""
	if !met {
		detail = "evidence missing patterns: " + strings.Join(missing, ", ")
	}

	return CriterionResult{Evaluator: "evidence_check", Met: met, Score: score, Weight: ev.Weight, Detail: detail}
}

func passingScore(exercise *database.Exercise) int {
	return 70
}

func parseCriteriaJSON(raw json.RawMessage) map[string]interface{} {
	var criteria map[string]interface{}
	if err := json.Unmarshal(raw, &criteria); err == nil && len(criteria) > 0 {
		return criteria
	}
	// Handle double-encoded JSON (stored as a JSON string containing JSON)
	var s string
	if err := json.Unmarshal(raw, &s); err == nil && s != "" {
		if err := json.Unmarshal([]byte(s), &criteria); err == nil {
			return criteria
		}
	}
	return nil
}

func parseJSONArray(raw json.RawMessage) []interface{} {
	var arr []interface{}
	if err := json.Unmarshal(raw, &arr); err == nil {
		return arr
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil && s != "" {
		if err := json.Unmarshal([]byte(s), &arr); err == nil {
			return arr
		}
	}
	return nil
}

func extractTargets(val interface{}) []string {
	switch v := val.(type) {
	case string:
		return []string{v}
	case []interface{}:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case float64:
		return nil
	case bool:
		return nil
	}
	return nil
}

func generateFeedback(results []CriterionResult, passed bool, score int) string {
	if passed {
		return "Exercise passed. Well done!"
	}
	var missing []string
	for _, r := range results {
		if !r.Met && r.Detail != "" {
			missing = append(missing, r.Detail)
		}
	}
	if len(missing) > 0 {
		return "Not all criteria met. " + strings.Join(missing, "; ") + "."
	}
	return "Exercise not passed. Review the objectives and try again."
}

func (h *AcademyHandler) updateCompetencyFromExercise(userID string, exercise *database.Exercise, score int) interface{} {
	skillArea := "general"
	skillName := strings.ReplaceAll(strings.ToLower(exercise.Title), " ", "_")

	comp, _ := h.db.GetOrCreateCompetency(userID, skillArea, skillName)
	if comp == nil {
		return nil
	}

	oldLevel := comp.Level
	comp.EvidenceCount++
	now := timeNow()
	comp.LastDemonstratedAt = &now
	comp.Level = calculateLevel(comp.EvidenceCount, score)

	h.db.UpsertCompetency(comp)

	if comp.Level != oldLevel {
		return map[string]string{
			"skill_area": skillArea,
			"skill_name": skillName,
			"old_level":  oldLevel,
			"new_level":  comp.Level,
		}
	}
	return nil
}

func calculateLevel(evidenceCount, score int) string {
	switch {
	case evidenceCount >= 10 && score >= 90:
		return "expert"
	case evidenceCount >= 6 && score >= 80:
		return "proficient"
	case evidenceCount >= 3 && score >= 70:
		return "intermediate"
	case evidenceCount >= 1:
		return "beginner"
	default:
		return "novice"
	}
}
