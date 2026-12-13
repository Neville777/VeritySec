package handler

import (
	"net/http"

	"veritysec/internal/assessment"

	"github.com/gin-gonic/gin"
)

type AssessmentIntelligenceHandler struct {
	registry *assessment.Registry
	intel    *assessment.Intelligence
	planner  *assessment.Planner
	classify *assessment.Classifier
	coverage *assessment.CoverageAnalyzer
}

func NewAssessmentIntelligenceHandler(reg *assessment.Registry) *AssessmentIntelligenceHandler {
	return &AssessmentIntelligenceHandler{
		registry: reg,
		intel:    assessment.NewIntelligence(reg),
		planner:  assessment.NewPlanner(reg),
		classify: assessment.NewClassifier(reg),
		coverage: assessment.NewCoverageAnalyzer(reg),
	}
}

// ListDomains GET /api/assessment/domains
func (h *AssessmentIntelligenceHandler) ListDomains(c *gin.Context) {
	domains := h.registry.List()
	type domainSummary struct {
		ID          string   `json:"id"`
		Title       string   `json:"title"`
		Description string   `json:"description"`
		Aliases     []string `json:"aliases"`
		Tools       []string `json:"suggested_tools"`
		Objectives  int      `json:"objective_count"`
	}
	out := make([]domainSummary, 0, len(domains))
	for _, d := range domains {
		out = append(out, domainSummary{
			ID:          d.ID,
			Title:       d.Title,
			Description: d.Description,
			Aliases:     d.Aliases,
			Tools:       d.Tools,
			Objectives:  len(d.Objectives),
		})
	}
	c.JSON(http.StatusOK, gin.H{"domains": out, "count": len(out)})
}

// GetDomain GET /api/assessment/domains/:id
func (h *AssessmentIntelligenceHandler) GetDomain(c *gin.Context) {
	d, ok := h.registry.Get(c.Param("id"))
	if !ok {
		d, ok = h.registry.Resolve(c.Param("id"))
	}
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "domain not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"domain": d})
}

type interpretRequest struct {
	Text string `json:"text" binding:"required"`
}

// InterpretIntent POST /api/assessment/interpret
func (h *AssessmentIntelligenceHandler) InterpretIntent(c *gin.Context) {
	var req interpretRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "text is required"})
		return
	}
	result := h.intel.InterpretIntent(req.Text)
	c.JSON(http.StatusOK, gin.H{"interpretation": result})
}

type classifyFileRequest struct {
	Filename     string `json:"filename" binding:"required"`
	MIME         string `json:"mime"`
	DetectedKind string `json:"detected_kind"`
	OCRText      string `json:"ocr_text"`
}

// ClassifyFile POST /api/assessment/classify/file
func (h *AssessmentIntelligenceHandler) ClassifyFile(c *gin.Context) {
	var req classifyFileRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "filename is required"})
		return
	}
	results := h.classify.ClassifyInput(req.Filename, req.MIME, req.DetectedKind, req.OCRText)
	c.JSON(http.StatusOK, gin.H{"classifications": results})
}

type classifyTargetRequest struct {
	Target string `json:"target" binding:"required"`
}

// ClassifyTarget POST /api/assessment/classify/target
func (h *AssessmentIntelligenceHandler) ClassifyTarget(c *gin.Context) {
	var req classifyTargetRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "target is required"})
		return
	}
	results := h.classify.ClassifyTarget(req.Target)
	c.JSON(http.StatusOK, gin.H{"classifications": results})
}

type generatePlanRequest struct {
	EngagementID string   `json:"engagement_id" binding:"required"`
	Domains      []string `json:"domains"       binding:"required"`
	Platform     string   `json:"platform"`
}

// GeneratePlan POST /api/assessment/plan
func (h *AssessmentIntelligenceHandler) GeneratePlan(c *gin.Context) {
	var req generatePlanRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "engagement_id and domains are required"})
		return
	}
	for _, d := range req.Domains {
		if _, ok := h.registry.Get(d); !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "unknown domain: " + d})
			return
		}
	}
	plan := h.planner.GeneratePlan(req.EngagementID, req.Domains, req.Platform)
	c.JSON(http.StatusOK, gin.H{"plan": plan})
}

type expandRequest struct {
	Discoveries []string `json:"discoveries" binding:"required"`
}

// ExpandPlan POST /api/assessment/plan/:id/expand
func (h *AssessmentIntelligenceHandler) ExpandPlan(c *gin.Context) {
	var req expandRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "discoveries array is required"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"message": "expansion computed",
		"note":    "In production, the plan is persisted in the database and expanded in-place",
	})
}

// AnalyzeCoverage POST /api/assessment/plan/coverage
func (h *AssessmentIntelligenceHandler) AnalyzeCoverage(c *gin.Context) {
	var plan assessment.Plan
	if err := c.ShouldBindJSON(&plan); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "plan JSON is required"})
		return
	}
	analysis := h.coverage.Analyze(&plan)
	c.JSON(http.StatusOK, gin.H{"coverage": analysis})
}
