package assessment

type CoverageAnalysis struct {
	Summary     string              `json:"summary"`
	Completion  float64             `json:"completion_pct"`
	Tested      []CoverageItem      `json:"tested"`
	Blocked     []CoverageItem      `json:"blocked"`
	NotTested   []CoverageItem      `json:"not_tested"`
	Gaps        []CoverageGap       `json:"gaps"`
	Suggestions []CoverageSuggestion `json:"suggestions"`
}

type CoverageItem struct {
	ObjectiveID string `json:"objective_id"`
	Title       string `json:"title"`
	Reason      string `json:"reason,omitempty"`
}

type CoverageGap struct {
	Area        string `json:"area"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
}

type CoverageSuggestion struct {
	Action      string `json:"action"`
	Description string `json:"description"`
	Unblocks    string `json:"unblocks,omitempty"`
}

type CoverageAnalyzer struct {
	registry *Registry
}

func NewCoverageAnalyzer(reg *Registry) *CoverageAnalyzer {
	return &CoverageAnalyzer{registry: reg}
}

func (ca *CoverageAnalyzer) Analyze(plan *Plan) *CoverageAnalysis {
	a := &CoverageAnalysis{}
	total := len(plan.Objectives)
	if total == 0 {
		a.Summary = "No objectives defined."
		return a
	}

	var completed int
	for _, obj := range plan.Objectives {
		switch obj.Status {
		case ObjCompleted:
			completed++
			a.Tested = append(a.Tested, CoverageItem{
				ObjectiveID: obj.ID,
				Title:       obj.Title,
			})
		case ObjBlocked:
			a.Blocked = append(a.Blocked, CoverageItem{
				ObjectiveID: obj.ID,
				Title:       obj.Title,
				Reason:      obj.BlockReason,
			})
			a.Suggestions = append(a.Suggestions, CoverageSuggestion{
				Action:      "provide_capability",
				Description: "Provide " + obj.BlockReason + " to unblock " + obj.Title,
				Unblocks:    obj.ID,
			})
		case ObjNotTested:
			a.NotTested = append(a.NotTested, CoverageItem{
				ObjectiveID: obj.ID,
				Title:       obj.Title,
			})
		case ObjPending, ObjInProgress:
			a.NotTested = append(a.NotTested, CoverageItem{
				ObjectiveID: obj.ID,
				Title:       obj.Title,
				Reason:      "assessment not yet reached",
			})
		}
	}

	a.Completion = float64(completed) / float64(total) * 100

	a.Gaps = ca.identifyGaps(plan)

	testedCount := completed
	blockedCount := len(a.Blocked)
	notTestedCount := len(a.NotTested)

	switch {
	case a.Completion == 100:
		a.Summary = "Assessment complete. All objectives covered."
	case blockedCount > 0 && notTestedCount > 0:
		a.Summary = formatCoverageSummary(testedCount, blockedCount, notTestedCount, total)
	case blockedCount > 0:
		a.Summary = formatCoverageSummary(testedCount, blockedCount, 0, total)
	default:
		a.Summary = formatCoverageSummary(testedCount, 0, notTestedCount, total)
	}

	return a
}

func (ca *CoverageAnalyzer) identifyGaps(plan *Plan) []CoverageGap {
	var gaps []CoverageGap

	domainCoverage := make(map[string]struct{ total, done int })
	for _, obj := range plan.Objectives {
		dc := domainCoverage[obj.DomainID]
		dc.total++
		if obj.Status == ObjCompleted {
			dc.done++
		}
		domainCoverage[obj.DomainID] = dc
	}

	for domainID, dc := range domainCoverage {
		if dc.done == 0 && dc.total > 0 {
			domain, ok := ca.registry.Get(domainID)
			title := domainID
			if ok {
				title = domain.Title
			}
			gaps = append(gaps, CoverageGap{
				Area:        title,
				Description: "No objectives completed in this domain",
				Severity:    "high",
			})
		}
	}

	for _, obj := range plan.Objectives {
		hasRequiredIncomplete := false
		for _, check := range obj.Checks {
			if check.Required && check.Status != ObjCompleted {
				hasRequiredIncomplete = true
				break
			}
		}
		if obj.Status == ObjCompleted && hasRequiredIncomplete {
			gaps = append(gaps, CoverageGap{
				Area:        obj.Title,
				Description: "Objective marked complete but required checks are incomplete",
				Severity:    "critical",
			})
		}
	}

	for _, obj := range plan.Objectives {
		if obj.ExpandsTo != "" && obj.Status == ObjCompleted {
			expanded := false
			for _, d := range plan.Domains {
				if d == obj.ExpandsTo {
					expanded = true
					break
				}
			}
			if !expanded {
				gaps = append(gaps, CoverageGap{
					Area:        obj.Title,
					Description: "Discovery suggests expanding to " + obj.ExpandsTo + " domain but it has not been added",
					Severity:    "medium",
				})
			}
		}
	}

	return gaps
}

func formatCoverageSummary(tested, blocked, notTested, total int) string {
	s := ""
	s += itoa(tested) + "/" + itoa(total) + " objectives completed"
	if blocked > 0 {
		s += ", " + itoa(blocked) + " blocked"
	}
	if notTested > 0 {
		s += ", " + itoa(notTested) + " not yet tested"
	}
	s += "."
	return s
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	buf := [20]byte{}
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
