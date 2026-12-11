package handler

import (
	"net/http"
	"strconv"
	"strings"

	"veritysec/internal/database"

	"github.com/gin-gonic/gin"
)

// GetEnvironmentEgress GET /api/environments/:id/egress
func (h *ProjectHandler) GetEnvironmentEgress(c *gin.Context) {
	env, ok := h.environmentReadContext(c)
	if !ok {
		return
	}
	profile, err := h.db.GetEnvironmentEgress(env.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"egress": profile})
}

type environmentEgressRequest struct {
	Name            string   `json:"name"`
	ProxyURL        string   `json:"proxy_url"`
	DNSResolver     string   `json:"dns_resolver"`
	BindAddress     string   `json:"bind_address"`
	CallbackHost    string   `json:"callback_host"`
	ProxychainsConf string   `json:"proxychains_conf"`
	ExpectedIPs     []string `json:"expected_ips"`
	Notes           string   `json:"notes"`
	IfVersion       int      `json:"if_version"`
}

// PutEnvironmentEgress PUT /api/environments/:id/egress
func (h *ProjectHandler) PutEnvironmentEgress(c *gin.Context) {
	env, session, ok := h.capabilityManageContext(c)
	if !ok {
		return
	}
	var req environmentEgressRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	profile, err := h.db.UpsertEnvironmentEgress(&database.EnvironmentEgress{
		EnvironmentID: env.ID, Name: req.Name, ProxyURL: req.ProxyURL, DNSResolver: req.DNSResolver,
		BindAddress: req.BindAddress, CallbackHost: req.CallbackHost, ProxychainsConf: req.ProxychainsConf,
		ExpectedIPs: req.ExpectedIPs, Notes: req.Notes,
	}, session.UserID, req.IfVersion)
	if err != nil {
		if strings.Contains(err.Error(), "version conflict") {
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	_ = h.db.AppendEnvironmentAudit(env.ID, session.UserID, "egress.configured", "",
		`{"proxy":`+boolJSON(profile.ProxyURL != "")+`,"dns":`+boolJSON(profile.DNSResolver != "")+`,"bind":`+boolJSON(profile.BindAddress != "")+`,"expected_ips":`+strconv.Itoa(len(profile.ExpectedIPs))+`,"version":`+strconv.Itoa(profile.Version)+`}`)
	c.JSON(http.StatusOK, gin.H{"egress": profile})
}

// DeleteEnvironmentEgress DELETE /api/environments/:id/egress
func (h *ProjectHandler) DeleteEnvironmentEgress(c *gin.Context) {
	env, session, ok := h.capabilityManageContext(c)
	if !ok {
		return
	}
	if err := h.db.DeleteEnvironmentEgress(env.ID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	_ = h.db.AppendEnvironmentAudit(env.ID, session.UserID, "egress.removed", "", "{}")
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func boolJSON(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

// ListEnvironmentEgressVerifications GET /api/environments/:id/egress/verifications
// Returns observations recorded from execution boundaries, optionally filtered
// by execution_id. A verification proves the observed path; the profile alone
// does not.
func (h *ProjectHandler) ListEnvironmentEgressVerifications(c *gin.Context) {
	env, ok := h.environmentReadContext(c)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(c.Query("limit"))
	verifications, err := h.db.ListEgressVerifications(env.ID, c.Query("execution_id"), limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"verifications": verifications})
}

// GetExecutionEgress GET /api/environments/:id/executions/:executionId/egress
// Returns the profile revision pinned to one execution plus its verification
// observations.
func (h *ProjectHandler) GetExecutionEgress(c *gin.Context) {
	env, ok := h.environmentReadContext(c)
	if !ok {
		return
	}
	executionID := strings.TrimSpace(c.Param("executionId"))
	if executionID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "execution id is required"})
		return
	}
	pin, err := h.db.GetExecutionEgressPin(executionID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if pin != nil && pin.EnvironmentID != env.ID {
		c.JSON(http.StatusNotFound, gin.H{"error": "execution belongs to another environment"})
		return
	}
	verifications, err := h.db.ListEgressVerifications(env.ID, executionID, 20)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"pin": pin, "verifications": verifications})
}
