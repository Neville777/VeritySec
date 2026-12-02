package handler

import (
	"net/http"
	"strings"

	"veritysec/internal/database"
	"veritysec/internal/email"
	"veritysec/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

type BYOKHandler struct {
	db               *database.DB
	logger           *zap.Logger
	encryptionSecret string
}

func NewBYOKHandler(db *database.DB, logger *zap.Logger, encryptionSecret string) *BYOKHandler {
	return &BYOKHandler{db: db, logger: logger, encryptionSecret: encryptionSecret}
}

type upsertKeyRequest struct {
	Provider string `json:"provider" binding:"required"`
	APIKey   string `json:"api_key" binding:"required"`
	Label    string `json:"label"`
}

func (h *BYOKHandler) UpsertKey(c *gin.Context) {
	session, _ := security.CurrentSession(c)
	if session.UserID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}

	var req upsertKeyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	req.Provider = normalizeBYOKProvider(req.Provider)
	if !validBYOKProvider(req.Provider) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported provider; use: " + strings.Join(byokProviders, ", ")})
		return
	}

	encrypted, err := email.EncryptValue(req.APIKey, h.encryptionSecret)
	if err != nil {
		h.logger.Error("failed to encrypt api key", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "encryption failed"})
		return
	}

	key, err := h.db.UpsertUserAPIKey(session.UserID, req.Provider, encrypted, req.Label)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"key": gin.H{
			"id":       key.ID,
			"provider": key.Provider,
			"label":    key.Label,
			"masked":   maskKey(req.APIKey),
		},
	})
}

// byokProviders is the fixed set of provider keys a user may store a key for.
var byokProviders = []string{"openai", "openrouter", "anthropic", "google", "deepseek", "custom", "silkcompute"}

// normalizeBYOKProvider maps channel provider aliases onto the stored key's
// provider name so a saved key is actually found at request time.
func normalizeBYOKProvider(provider string) string {
	switch strings.TrimSpace(strings.ToLower(provider)) {
	case "", "openai_compatible":
		return "openai"
	case "claude":
		return "anthropic"
	}
	return strings.TrimSpace(strings.ToLower(provider))
}

func validBYOKProvider(provider string) bool {
	for _, p := range byokProviders {
		if p == provider {
			return true
		}
	}
	return false
}

func (h *BYOKHandler) ListKeys(c *gin.Context) {
	session, _ := security.CurrentSession(c)
	if session.UserID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}

	keys, err := h.db.ListUserAPIKeys(session.UserID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	out := make([]gin.H, 0, len(keys))
	for _, k := range keys {
		out = append(out, gin.H{
			"id":         k.ID,
			"provider":   k.Provider,
			"label":      k.Label,
			"created_at": k.CreatedAt,
			"updated_at": k.UpdatedAt,
		})
	}
	c.JSON(http.StatusOK, gin.H{"keys": out})
}

func (h *BYOKHandler) DeleteKey(c *gin.Context) {
	session, _ := security.CurrentSession(c)
	if session.UserID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	provider := strings.TrimSpace(c.Param("provider"))
	if err := h.db.DeleteUserAPIKey(session.UserID, provider); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (h *BYOKHandler) AdminListAllKeys(c *gin.Context) {
	keys, err := h.db.ListAllAPIKeys()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	out := make([]gin.H, 0, len(keys))
	for _, k := range keys {
		out = append(out, gin.H{
			"id":         k.ID,
			"user_id":    k.UserID,
			"provider":   k.Provider,
			"label":      k.Label,
			"created_at": k.CreatedAt,
			"updated_at": k.UpdatedAt,
		})
	}
	c.JSON(http.StatusOK, gin.H{"keys": out})
}

func (h *BYOKHandler) AdminDeleteKey(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if id == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing key id"})
		return
	}
	if err := h.db.DeleteAPIKeyByID(id); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (h *BYOKHandler) ResolveKey(userID, provider string) (string, error) {
	key, err := h.db.GetUserAPIKey(userID, provider)
	if err != nil {
		return "", err
	}
	return email.DecryptValue(key.EncryptedKey, h.encryptionSecret)
}

func maskKey(key string) string {
	if len(key) <= 8 {
		return "****"
	}
	return key[:4] + "..." + key[len(key)-4:]
}
