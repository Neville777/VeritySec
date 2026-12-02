package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

var ErrMethodologyNotFound = errors.New("methodology not found")

type LearnedMethodology struct {
	ID                   string   `json:"id"`
	Title                string   `json:"title"`
	Category             string   `json:"category"`
	Technique            string   `json:"technique"`
	Description          string   `json:"description"`
	Steps                []string `json:"steps"`
	Preconditions        string   `json:"preconditions"`
	SuccessIndicators    string   `json:"success_indicators"`
	SourceEngagementID   string   `json:"source_engagement_id,omitempty"`
	SourceConversationID string   `json:"source_conversation_id,omitempty"`
	TrustLevel           string   `json:"trust_level"`
	SuccessCount         int      `json:"success_count"`
	FailureCount         int      `json:"failure_count"`
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`
}

func (db *DB) CreateMethodology(m *LearnedMethodology) (*LearnedMethodology, error) {
	m.Title = strings.TrimSpace(m.Title)
	if m.Title == "" {
		return nil, fmt.Errorf("title is required")
	}
	m.Description = strings.TrimSpace(m.Description)
	if m.Description == "" {
		return nil, fmt.Errorf("description is required")
	}
	if m.Category == "" {
		m.Category = "general"
	}
	if m.TrustLevel == "" {
		m.TrustLevel = "provisional"
	}
	now := time.Now().UTC()
	m.ID = uuid.NewString()
	m.CreatedAt, m.UpdatedAt = now, now
	stepsJSON, _ := json.Marshal(m.Steps)
	_, err := db.Exec(`INSERT INTO learned_methodologies (id, title, category, technique, description, steps_json, preconditions, success_indicators, source_engagement_id, source_conversation_id, trust_level, success_count, failure_count, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		m.ID, m.Title, m.Category, m.Technique, m.Description, string(stepsJSON), m.Preconditions, m.SuccessIndicators,
		nullIfEmpty(m.SourceEngagementID), nullIfEmpty(m.SourceConversationID), m.TrustLevel, m.SuccessCount, m.FailureCount, m.CreatedAt, m.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("failed to create methodology: %w", err)
	}
	return m, nil
}

func (db *DB) GetMethodology(id string) (*LearnedMethodology, error) {
	var m LearnedMethodology
	var stepsJSON string
	err := db.QueryRow(`SELECT id, title, category, technique, description, steps_json, preconditions, success_indicators,
		COALESCE(source_engagement_id,''), COALESCE(source_conversation_id,''), trust_level, success_count, failure_count, created_at, updated_at
		FROM learned_methodologies WHERE id = ?`, id).Scan(
		&m.ID, &m.Title, &m.Category, &m.Technique, &m.Description, &stepsJSON, &m.Preconditions, &m.SuccessIndicators,
		&m.SourceEngagementID, &m.SourceConversationID, &m.TrustLevel, &m.SuccessCount, &m.FailureCount, &m.CreatedAt, &m.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrMethodologyNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(stepsJSON), &m.Steps)
	return &m, nil
}

func (db *DB) SearchMethodologies(category, technique, query string, limit int) ([]*LearnedMethodology, error) {
	if limit <= 0 {
		limit = 10
	}
	var clauses []string
	var args []interface{}
	clauses = append(clauses, "trust_level != 'deprecated'")
	if category != "" {
		clauses = append(clauses, "category = ?")
		args = append(args, category)
	}
	if technique != "" {
		clauses = append(clauses, "technique LIKE ?")
		args = append(args, "%"+technique+"%")
	}
	if query != "" {
		clauses = append(clauses, "(title LIKE ? OR description LIKE ? OR preconditions LIKE ?)")
		q := "%" + query + "%"
		args = append(args, q, q, q)
	}
	where := strings.Join(clauses, " AND ")
	args = append(args, limit)
	rows, err := db.Query(`SELECT id, title, category, technique, description, steps_json, preconditions, success_indicators,
		COALESCE(source_engagement_id,''), COALESCE(source_conversation_id,''), trust_level, success_count, failure_count, created_at, updated_at
		FROM learned_methodologies WHERE `+where+` ORDER BY trust_level = 'trusted' DESC, success_count DESC, created_at DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*LearnedMethodology
	for rows.Next() {
		var m LearnedMethodology
		var stepsJSON string
		if err := rows.Scan(&m.ID, &m.Title, &m.Category, &m.Technique, &m.Description, &stepsJSON, &m.Preconditions, &m.SuccessIndicators,
			&m.SourceEngagementID, &m.SourceConversationID, &m.TrustLevel, &m.SuccessCount, &m.FailureCount, &m.CreatedAt, &m.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(stepsJSON), &m.Steps)
		out = append(out, &m)
	}
	return out, rows.Err()
}

// MethodologyOutcome distinguishes why a methodology rating is positive or negative.
const (
	OutcomeSuccess                   = "success"
	OutcomeMethodologyFailure        = "methodology_failure"
	OutcomeExecutionFailure          = "execution_failure"
	OutcomeInconclusive              = "inconclusive"
	OutcomeEnvironmentalIncompatible = "environmental_incompatibility"
)

type MethodologyRating struct {
	EngagementID    string
	Success         bool
	Outcome         string // one of Outcome* constants; defaults to success/methodology_failure
	ToolExecutionID string
	EvidenceID      string
	Notes           string
}

func (db *DB) RateMethodology(id string, success bool) error {
	return db.RateMethodologyWithContext(id, &MethodologyRating{Success: success})
}

func (db *DB) RateMethodologyWithContext(id string, rating *MethodologyRating) error {
	var exists int
	if err := db.QueryRow(`SELECT 1 FROM learned_methodologies WHERE id = ?`, id).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrMethodologyNotFound
		}
		return err
	}

	now := time.Now().UTC()

	if rating.EngagementID != "" {
		// Verify engagement exists
		var engExists int
		if err := db.QueryRow(`SELECT 1 FROM engagements WHERE id = ?`, rating.EngagementID).Scan(&engExists); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("engagement %s does not exist", rating.EngagementID)
			}
			return err
		}

		// Verify provenance chain: execution must belong to this engagement
		if rating.ToolExecutionID != "" {
			var execConvID string
			err := db.QueryRow(`SELECT COALESCE(conversation_id,'') FROM tool_executions WHERE id = ? AND status = 'completed'`,
				rating.ToolExecutionID).Scan(&execConvID)
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("tool execution %s does not exist or did not complete successfully", rating.ToolExecutionID)
			}
			if err != nil {
				return err
			}
			// Verify execution belongs to this engagement's conversation
			if execConvID != "" {
				var convEngagement string
				err := db.QueryRow(`SELECT COALESCE(engagement_id,'') FROM conversations WHERE id = ?`, execConvID).Scan(&convEngagement)
				if err == nil && convEngagement != "" && convEngagement != rating.EngagementID {
					return fmt.Errorf("tool execution %s belongs to engagement %s, not %s", rating.ToolExecutionID, convEngagement, rating.EngagementID)
				}
			}
		}

		// Verify evidence exists, belongs to this engagement, and references the execution
		if rating.EvidenceID != "" {
			var evEngagement, evExecID string
			err := db.QueryRow(`SELECT engagement_id, COALESCE(tool_execution_id,'') FROM evidence WHERE id = ?`,
				rating.EvidenceID).Scan(&evEngagement, &evExecID)
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("evidence %s does not exist", rating.EvidenceID)
			}
			if err != nil {
				return err
			}
			if evEngagement != rating.EngagementID {
				return fmt.Errorf("evidence %s belongs to engagement %s, not %s", rating.EvidenceID, evEngagement, rating.EngagementID)
			}
			if rating.ToolExecutionID != "" && evExecID != "" && evExecID != rating.ToolExecutionID {
				return fmt.Errorf("evidence %s references execution %s, not %s", rating.EvidenceID, evExecID, rating.ToolExecutionID)
			}
		}

		ratingID := uuid.NewString()
		successInt := 0
		if rating.Success {
			successInt = 1
		}
		outcome := rating.Outcome
		if outcome == "" {
			if rating.Success {
				outcome = OutcomeSuccess
			} else {
				outcome = OutcomeMethodologyFailure
			}
		}
		_, err := db.Exec(`INSERT INTO methodology_ratings (id, methodology_id, engagement_id, success, outcome, tool_execution_id, evidence_id, notes, created_at)
			VALUES (?,?,?,?,?,?,?,?,?)
			ON CONFLICT(methodology_id, engagement_id) DO UPDATE SET success=excluded.success, outcome=excluded.outcome, tool_execution_id=excluded.tool_execution_id, evidence_id=excluded.evidence_id, notes=excluded.notes, created_at=excluded.created_at`,
			ratingID, id, rating.EngagementID, successInt, outcome, nullIfEmpty(rating.ToolExecutionID), nullIfEmpty(rating.EvidenceID), rating.Notes, now)
		if err != nil {
			return fmt.Errorf("failed to record methodology rating: %w", err)
		}

		// Count only genuine methodology outcomes for trust calculation
		// Execution failures and inconclusive results don't reflect on the methodology itself
		var distinctSuccesses, distinctFailures int
		db.QueryRow(`SELECT
			COALESCE(SUM(CASE WHEN success=1 AND outcome='success' THEN 1 ELSE 0 END),0),
			COALESCE(SUM(CASE WHEN success=0 AND outcome='methodology_failure' THEN 1 ELSE 0 END),0)
			FROM methodology_ratings WHERE methodology_id = ?`, id).Scan(&distinctSuccesses, &distinctFailures)

		db.Exec(`UPDATE learned_methodologies SET success_count=?, failure_count=?, updated_at=? WHERE id=?`, distinctSuccesses, distinctFailures, now, id)

		// Graduated promotion: provisional → tested (1) → validated (2) → trusted (3+, >2x ratio)
		newLevel := methodologyTrustLevel(distinctSuccesses, distinctFailures)
		db.Exec(`UPDATE learned_methodologies SET trust_level = ?, updated_at = ? WHERE id = ?`, newLevel, now, id)
	} else {
		col := "failure_count"
		if rating.Success {
			col = "success_count"
		}
		db.Exec(`UPDATE learned_methodologies SET `+col+` = `+col+` + 1, updated_at = ? WHERE id = ?`, now, id)
		// Recalculate trust level from stored counts
		var sc, fc int
		if err := db.QueryRow(`SELECT success_count, failure_count FROM learned_methodologies WHERE id = ?`, id).Scan(&sc, &fc); err == nil {
			newLevel := methodologyTrustLevel(sc, fc)
			db.Exec(`UPDATE learned_methodologies SET trust_level = ?, updated_at = ? WHERE id = ?`, newLevel, now, id)
		}
	}

	return nil
}

// methodologyTrustLevel computes the trust level from distinct engagement success/failure counts.
// Promotion: provisional → tested (1 success) → validated (2) → trusted (3+, >2x ratio).
// Demotion:  3+ failures with >2x ratio → deprecated.
func methodologyTrustLevel(successes, failures int) string {
	if failures >= 3 && failures > successes*2 {
		return "deprecated"
	}
	if successes >= 3 && successes > failures*2 {
		return "trusted"
	}
	if successes >= 2 {
		return "validated"
	}
	if successes >= 1 {
		return "tested"
	}
	return "provisional"
}

func (db *DB) DeprecateMethodology(id, reason string) error {
	res, err := db.Exec(`UPDATE learned_methodologies SET trust_level = 'deprecated', updated_at = ? WHERE id = ?`, time.Now().UTC(), id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrMethodologyNotFound
	}
	return nil
}
