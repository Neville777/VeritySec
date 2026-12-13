package database

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"veritysec/internal/mcp"

	"go.uber.org/zap"
)

// SaveToolExecution saves a tool execution record
func (db *DB) SaveToolExecution(exec *mcp.ToolExecution) error {
	argsJSON, err := json.Marshal(exec.Arguments)
	if err != nil {
		db.logger.Warn("failed to serialize execution arguments", zap.Error(err))
		argsJSON = []byte("{}")
	}

	var resultJSON sql.NullString
	if exec.Result != nil {
		resultBytes, err := json.Marshal(exec.Result)
		if err != nil {
			db.logger.Warn("failed to serialize execution result", zap.Error(err))
		} else {
			resultJSON = sql.NullString{String: string(resultBytes), Valid: true}
		}
	}

	var errorText sql.NullString
	if exec.Error != "" {
		errorText = sql.NullString{String: exec.Error, Valid: true}
	}

	var endTime sql.NullTime
	if exec.EndTime != nil {
		endTime = sql.NullTime{Time: *exec.EndTime, Valid: true}
	}

	var durationMs sql.NullInt64
	if exec.Duration > 0 {
		durationMs = sql.NullInt64{Int64: exec.Duration.Milliseconds(), Valid: true}
	}
	var partialUpdatedAt sql.NullTime
	if exec.PartialOutputUpdatedAt != nil {
		partialUpdatedAt = sql.NullTime{Time: *exec.PartialOutputUpdatedAt, Valid: true}
	}
	partialTruncated := 0
	if exec.PartialOutputTruncated {
		partialTruncated = 1
	}

	query := `
		INSERT OR REPLACE INTO tool_executions
		(id, environment_id, tool_name, arguments, status, result, error, start_time, end_time, duration_ms, partial_output, partial_output_bytes, partial_output_truncated, partial_output_updated_at, owner_user_id, conversation_id, run_id, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`

	_, err = db.Exec(query,
		exec.ID,
		nullIfEmpty(firstNonEmpty(exec.EnvironmentID, db.environmentIDForConversation(exec.ConversationID))),
		exec.ToolName,
		string(argsJSON),
		exec.Status,
		resultJSON,
		errorText,
		exec.StartTime,
		endTime,
		durationMs,
		sqlNullString(exec.PartialOutput),
		exec.PartialOutputBytes,
		partialTruncated,
		partialUpdatedAt,
		strings.TrimSpace(exec.OwnerUserID),
		strings.TrimSpace(exec.ConversationID),
		sqlNullString(exec.RunID),
		time.Now(),
	)

	if err != nil {
		db.logger.Error("failed to save tool execution record", zap.Error(err), zap.String("executionId", exec.ID))
		return err
	}

	if exec.Status == "completed" && strings.TrimSpace(exec.ConversationID) != "" {
		db.linkExecutionToActiveWorkItems(exec)
	}

	return nil
}

// UpdateToolExecutionResult updates only the result field (used to align the monitoring display with the model context after reduction).
func (db *DB) UpdateToolExecutionResult(id string, result *mcp.ToolResult) error {
	id = strings.TrimSpace(id)
	if id == "" || result == nil {
		return nil
	}
	var status string
	if err := db.QueryRow(`SELECT status FROM tool_executions WHERE id = ?`, id).Scan(&status); err != nil && err != sql.ErrNoRows {
		return err
	}
	if status == mcp.ToolExecutionStatusBlocked {
		copy := *result
		copy.Blocked, copy.IsError = true, true
		result = &copy
	}
	resultBytes, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = db.Exec(`UPDATE tool_executions SET result = ? WHERE id = ?`, string(resultBytes), id)
	if err != nil {
		db.logger.Warn("failed to update tool execution result", zap.Error(err), zap.String("executionId", id))
	}
	return err
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func sqlNullString(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

// CountToolExecutions counts the total number of tool execution records
func (db *DB) CountToolExecutions(status, toolName string) (int, error) {
	return db.CountToolExecutionsForAccess(status, toolName, RBACListAccess{Scope: RBACScopeAll})
}

func (db *DB) CountToolExecutionsForAccess(status, toolName string, access RBACListAccess) (int, error) {
	query := `SELECT COUNT(*) FROM tool_executions`
	args := []interface{}{}
	conditions := []string{}
	if status != "" {
		conditions = append(conditions, "status = ?")
		args = append(args, status)
	}
	if toolName != "" {
		// Supports partial matching (fuzzy search), case-insensitive
		conditions = append(conditions, "LOWER(tool_name) LIKE ?")
		args = append(args, "%"+strings.ToLower(toolName)+"%")
	}
	if len(conditions) > 0 {
		query += ` WHERE ` + conditions[0]
		for i := 1; i < len(conditions); i++ {
			query += ` AND ` + conditions[i]
		}
	}
	query, args = appendToolExecutionAccessSQL(query, args, access, len(conditions) > 0)
	var count int
	err := db.QueryRow(query, args...).Scan(&count)
	if err != nil {
		return 0, err
	}
	return count, nil
}

// LoadToolExecutions loads all tool execution records (supports pagination)
func (db *DB) LoadToolExecutions() ([]*mcp.ToolExecution, error) {
	return db.LoadToolExecutionsWithPagination(0, 1000, "", "")
}

// LoadToolExecutionsWithPagination loads tool execution records with pagination
// limit: max number of records to return; 0 uses the default of 1000
// offset: number of records to skip, for pagination
// status: status filter; empty string means no filtering
// toolName: tool name filter; empty string means no filtering
func (db *DB) LoadToolExecutionsWithPagination(offset, limit int, status, toolName string) ([]*mcp.ToolExecution, error) {
	if limit <= 0 {
		limit = 1000 // default limit
	}
	if limit > 10000 {
		limit = 10000 // max limit, prevents loading too much data at once
	}

	query := `
		SELECT id, tool_name, arguments, status, result, error, start_time, end_time, duration_ms, COALESCE(owner_user_id, ''), COALESCE(conversation_id, '')
		FROM tool_executions
	`
	args := []interface{}{}
	conditions := []string{}
	if status != "" {
		conditions = append(conditions, "status = ?")
		args = append(args, status)
	}
	if toolName != "" {
		// Supports partial matching (fuzzy search), case-insensitive
		conditions = append(conditions, "LOWER(tool_name) LIKE ?")
		args = append(args, "%"+strings.ToLower(toolName)+"%")
	}
	if len(conditions) > 0 {
		query += ` WHERE ` + conditions[0]
		for i := 1; i < len(conditions); i++ {
			query += ` AND ` + conditions[i]
		}
	}
	query += ` ORDER BY start_time DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var executions []*mcp.ToolExecution
	for rows.Next() {
		var exec mcp.ToolExecution
		var argsJSON string
		var resultJSON sql.NullString
		var errorText sql.NullString
		var endTime sql.NullTime
		var durationMs sql.NullInt64

		err := rows.Scan(
			&exec.ID,
			&exec.ToolName,
			&argsJSON,
			&exec.Status,
			&resultJSON,
			&errorText,
			&exec.StartTime,
			&endTime,
			&durationMs,
			&exec.OwnerUserID,
			&exec.ConversationID,
		)
		if err != nil {
			db.logger.Warn("failed to load execution record", zap.Error(err))
			continue
		}

		// Parse arguments
		if err := json.Unmarshal([]byte(argsJSON), &exec.Arguments); err != nil {
			db.logger.Warn("failed to parse execution arguments", zap.Error(err))
			exec.Arguments = make(map[string]interface{})
		}

		// Parse result
		if resultJSON.Valid && resultJSON.String != "" {
			var result mcp.ToolResult
			if err := json.Unmarshal([]byte(resultJSON.String), &result); err != nil {
				db.logger.Warn("failed to parse execution result", zap.Error(err))
			} else {
				exec.Result = &result
			}
		}

		// Set error
		if errorText.Valid {
			exec.Error = errorText.String
		}

		// Set end time
		if endTime.Valid {
			exec.EndTime = &endTime.Time
		}

		// Set duration
		if durationMs.Valid {
			exec.Duration = time.Duration(durationMs.Int64) * time.Millisecond
		}

		executions = append(executions, &exec)
	}

	return executions, nil
}

func toolExecutionsFilterSQL(status, toolName string) (string, []interface{}) {
	args := []interface{}{}
	conditions := []string{}
	if status != "" {
		conditions = append(conditions, "status = ?")
		args = append(args, status)
	}
	if toolName != "" {
		conditions = append(conditions, "LOWER(tool_name) LIKE ?")
		args = append(args, "%"+strings.ToLower(toolName)+"%")
	}
	if len(conditions) == 0 {
		return "", args
	}
	return ` WHERE ` + strings.Join(conditions, ` AND `), args
}

// ToolStatsSummary is the aggregated tool call summary (full aggregation, excluding per-tool detail)
type ToolStatsSummary struct {
	TotalCalls   int
	SuccessCalls int
	FailedCalls  int
	BlockedCalls int
	LastCallTime *time.Time
	ToolCount    int
}

// ToolStatsSummaryResult combines the summary with the Top N tool ranking
type ToolStatsSummaryResult struct {
	Summary  ToolStatsSummary
	TopTools []*mcp.ToolStats
}

// LoadToolStatsSummary aggregates statistics, returning only the summary and the Top N tools (avoiding a full map transfer).
// The monitoring page's failure count includes only genuine failures/abnormal terminations; user-cancelled calls stay in the total call count but do not count as failures.
func (db *DB) LoadToolStatsSummary(topN int) (*ToolStatsSummaryResult, error) {
	if topN <= 0 {
		topN = 6
	}
	if topN > 100 {
		topN = 100
	}

	result := &ToolStatsSummaryResult{
		TopTools: make([]*mcp.ToolStats, 0, topN),
	}

	summaryQuery := `
		SELECT COUNT(*),
			COALESCE(SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status IN ('failed', 'hard_timeout', 'orphaned') THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'blocked' THEN 1 ELSE 0 END), 0),
			MAX(start_time),
			COUNT(DISTINCT tool_name)
		FROM tool_executions
	`
	var lastCallRaw sql.NullString
	err := db.QueryRow(summaryQuery).Scan(
		&result.Summary.TotalCalls,
		&result.Summary.SuccessCalls,
		&result.Summary.FailedCalls,
		&result.Summary.BlockedCalls,
		&lastCallRaw,
		&result.Summary.ToolCount,
	)
	if err != nil {
		return nil, err
	}
	if lastCallRaw.Valid && strings.TrimSpace(lastCallRaw.String) != "" {
		if t, parseErr := time.Parse(time.RFC3339Nano, lastCallRaw.String); parseErr == nil {
			result.Summary.LastCallTime = &t
		} else if t, parseErr := time.Parse("2006-01-02 15:04:05.999999999-07:00", lastCallRaw.String); parseErr == nil {
			result.Summary.LastCallTime = &t
		} else if t, parseErr := time.Parse("2006-01-02 15:04:05", lastCallRaw.String); parseErr == nil {
			result.Summary.LastCallTime = &t
		}
	}

	topQuery := `
		SELECT tool_name,
			COUNT(*) AS total_calls,
			SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS success_calls,
			SUM(CASE WHEN status IN ('failed', 'hard_timeout', 'orphaned') THEN 1 ELSE 0 END) AS failed_calls,
			SUM(CASE WHEN status = 'blocked' THEN 1 ELSE 0 END) AS blocked_calls,
			MAX(start_time) AS last_call_time
		FROM tool_executions
		GROUP BY tool_name
		ORDER BY total_calls DESC, tool_name ASC
		LIMIT ?
	`
	rows, err := db.Query(topQuery, topN)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var stat mcp.ToolStats
		var lastCallTime sql.NullString
		if err := rows.Scan(
			&stat.ToolName,
			&stat.TotalCalls,
			&stat.SuccessCalls,
			&stat.FailedCalls,
			&stat.BlockedCalls,
			&lastCallTime,
		); err != nil {
			db.logger.Warn("failed to load Top tool stats", zap.Error(err))
			continue
		}
		if lastCallTime.Valid {
			parsed := parseDBTime(lastCallTime.String)
			stat.LastCallTime = &parsed
		}
		result.TopTools = append(result.TopTools, &stat)
	}

	return result, nil
}

func (db *DB) LoadToolStatsSummaryForAccess(topN int, access RBACListAccess) (*ToolStatsSummaryResult, error) {
	if access.Scope == RBACScopeAll {
		return db.LoadToolStatsSummary(topN)
	}
	if topN <= 0 {
		topN = 6
	}
	if topN > 100 {
		topN = 100
	}
	result := &ToolStatsSummaryResult{TopTools: make([]*mcp.ToolStats, 0, topN)}
	fromSQL, args := appendToolExecutionAccessSQL(` FROM tool_executions`, nil, access, false)
	var lastCall sql.NullString
	err := db.QueryRow(`SELECT COUNT(*),
		COALESCE(SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status IN ('failed', 'hard_timeout', 'orphaned') THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status = 'blocked' THEN 1 ELSE 0 END), 0),
		MAX(start_time), COUNT(DISTINCT tool_name)`+fromSQL, args...).Scan(
		&result.Summary.TotalCalls, &result.Summary.SuccessCalls, &result.Summary.FailedCalls, &result.Summary.BlockedCalls,
		&lastCall, &result.Summary.ToolCount,
	)
	if err != nil {
		return nil, err
	}
	if lastCall.Valid {
		parsed := parseDBTime(lastCall.String)
		result.Summary.LastCallTime = &parsed
	}
	rows, err := db.Query(`SELECT tool_name, COUNT(*),
		SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END),
		SUM(CASE WHEN status IN ('failed', 'hard_timeout', 'orphaned') THEN 1 ELSE 0 END),
		SUM(CASE WHEN status = 'blocked' THEN 1 ELSE 0 END), MAX(start_time)`+
		fromSQL+` GROUP BY tool_name ORDER BY COUNT(*) DESC, tool_name ASC LIMIT ?`, append(args, topN)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var stat mcp.ToolStats
		var last sql.NullString
		if err := rows.Scan(&stat.ToolName, &stat.TotalCalls, &stat.SuccessCalls, &stat.FailedCalls, &stat.BlockedCalls, &last); err != nil {
			return nil, err
		}
		if last.Valid {
			parsed := parseDBTime(last.String)
			stat.LastCallTime = &parsed
		}
		result.TopTools = append(result.TopTools, &stat)
	}
	return result, rows.Err()
}

// LoadToolExecutionListPage loads a paginated execution record list (excluding arguments/result, for use by the monitoring list)
func (db *DB) LoadToolExecutionListPage(offset, limit int, status, toolName string) ([]*mcp.ToolExecution, error) {
	return db.LoadToolExecutionListPageForAccess(offset, limit, status, toolName, RBACListAccess{Scope: RBACScopeAll})
}

func (db *DB) LoadToolExecutionListPageForAccess(offset, limit int, status, toolName string, access RBACListAccess) ([]*mcp.ToolExecution, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}

	query := `
		SELECT id, tool_name, status, start_time, end_time, duration_ms, COALESCE(owner_user_id, ''), COALESCE(conversation_id, '')
		FROM tool_executions
	`
	whereSQL, args := toolExecutionsFilterSQL(status, toolName)
	query += whereSQL
	query, args = appendToolExecutionAccessSQL(query, args, access, whereSQL != "")
	query += ` ORDER BY start_time DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	executions := make([]*mcp.ToolExecution, 0, limit)
	for rows.Next() {
		var exec mcp.ToolExecution
		var endTime sql.NullTime
		var durationMs sql.NullInt64

		if err := rows.Scan(
			&exec.ID,
			&exec.ToolName,
			&exec.Status,
			&exec.StartTime,
			&endTime,
			&durationMs,
			&exec.OwnerUserID,
			&exec.ConversationID,
		); err != nil {
			db.logger.Warn("failed to load execution record list", zap.Error(err))
			continue
		}
		if endTime.Valid {
			exec.EndTime = &endTime.Time
		}
		if durationMs.Valid {
			exec.Duration = time.Duration(durationMs.Int64) * time.Millisecond
		}
		executions = append(executions, &exec)
	}

	return executions, nil
}

func appendToolExecutionAccessSQL(query string, args []interface{}, access RBACListAccess, hasWhere bool) (string, []interface{}) {
	if access.Scope == RBACScopeAll {
		return query, args
	}
	userID := strings.TrimSpace(access.UserID)
	joiner := " WHERE "
	if hasWhere {
		joiner = " AND "
	}
	if userID == "" {
		return query + joiner + "1=0", args
	}
	query += joiner + `(
		owner_user_id = ?
		OR (conversation_id IS NOT NULL AND conversation_id <> '' AND (
			EXISTS (SELECT 1 FROM conversations c WHERE c.id = tool_executions.conversation_id AND c.owner_user_id = ?)
			OR EXISTS (SELECT 1 FROM rbac_resource_assignments ra WHERE ra.user_id = ? AND ra.resource_type = 'conversation' AND ra.resource_id = tool_executions.conversation_id)
			OR EXISTS (SELECT 1 FROM conversations c JOIN projects p ON p.id = c.project_id WHERE c.id = tool_executions.conversation_id AND p.owner_user_id = ?)
			OR EXISTS (SELECT 1 FROM conversations c JOIN rbac_resource_assignments pra ON pra.resource_id = c.project_id WHERE c.id = tool_executions.conversation_id AND pra.user_id = ? AND pra.resource_type = 'project')
		))
	)`
	args = append(args, userID, userID, userID, userID, userID)
	return query, args
}

// ConversationExecutionIDs returns the IDs of completed tool executions
// belonging to a conversation, newest first. Used to auto-link evidence
// when a work item is completed without explicit evidence_ids.
func (db *DB) ConversationExecutionIDs(conversationID string, limit int) ([]string, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := db.Query(`SELECT id FROM tool_executions
		WHERE conversation_id = ? AND status = 'completed'
		ORDER BY start_time DESC LIMIT ?`,
		strings.TrimSpace(conversationID), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// linkExecutionToActiveWorkItems links a completed tool execution to the work
// item whose claim owns this run. It matches by run_id first (deterministic),
// then falls back to environment match only if run_id is empty (legacy path).
// If no unambiguous match exists, the execution stays unlinked.
func (db *DB) linkExecutionToActiveWorkItems(exec *mcp.ToolExecution) {
	if exec == nil {
		return
	}
	items, err := db.ClaimedWorkItemsForConversation(strings.TrimSpace(exec.ConversationID))
	if err != nil || len(items) == 0 {
		return
	}

	execRunID := strings.TrimSpace(exec.RunID)
	var target *EnvironmentWorkItem

	if execRunID != "" {
		for _, item := range items {
			if item.ClaimedByRun == execRunID {
				target = item
				break
			}
		}
	} else {
		execEnvID := strings.TrimSpace(exec.EnvironmentID)
		if execEnvID == "" {
			execEnvID = db.environmentIDForConversation(exec.ConversationID)
		}
		var candidates []*EnvironmentWorkItem
		for _, item := range items {
			if execEnvID != "" && item.EnvironmentID != execEnvID {
				continue
			}
			candidates = append(candidates, item)
		}
		if len(candidates) == 1 {
			target = candidates[0]
		}
	}
	if target == nil {
		return
	}

	if err := db.LinkExecutionToWorkItem(target.EnvironmentID, target.ID, exec.ID, target.ClaimGeneration); err != nil {
		if db.logger != nil {
			db.logger.Warn("failed to link execution to work item",
				zap.String("executionId", exec.ID),
				zap.String("workItemId", target.ID),
				zap.Error(err))
		}
		return
	}
	_ = db.insertWorkEvent(db, target.EnvironmentID, target.ID, target.ObjectiveID,
		"work.execution_completed", "system:execution_lifecycle", exec.ConversationID,
		map[string]interface{}{
			"execution_id":     exec.ID,
			"tool_name":        exec.ToolName,
			"claim_generation": target.ClaimGeneration,
		}, time.Now().UTC())
}

// GetToolExecution fetches a single tool execution record by ID
func (db *DB) GetToolExecution(id string) (*mcp.ToolExecution, error) {
	query := `
		SELECT id, tool_name, arguments, status, result, error, start_time, end_time, duration_ms,
		       COALESCE(partial_output, ''), COALESCE(partial_output_bytes, 0), COALESCE(partial_output_truncated, 0), partial_output_updated_at,
		       COALESCE(owner_user_id, ''), COALESCE(conversation_id, '')
		FROM tool_executions
		WHERE id = ?
	`

	row := db.QueryRow(query, id)

	var exec mcp.ToolExecution
	var argsJSON string
	var resultJSON sql.NullString
	var errorText sql.NullString
	var endTime sql.NullTime
	var durationMs sql.NullInt64
	var partialTruncated int
	var partialUpdatedAt sql.NullTime

	err := row.Scan(
		&exec.ID,
		&exec.ToolName,
		&argsJSON,
		&exec.Status,
		&resultJSON,
		&errorText,
		&exec.StartTime,
		&endTime,
		&durationMs,
		&exec.PartialOutput,
		&exec.PartialOutputBytes,
		&partialTruncated,
		&partialUpdatedAt,
		&exec.OwnerUserID,
		&exec.ConversationID,
	)
	if err != nil {
		return nil, err
	}

	if err := json.Unmarshal([]byte(argsJSON), &exec.Arguments); err != nil {
		db.logger.Warn("failed to parse execution arguments", zap.Error(err))
		exec.Arguments = make(map[string]interface{})
	}

	if resultJSON.Valid && resultJSON.String != "" {
		var result mcp.ToolResult
		if err := json.Unmarshal([]byte(resultJSON.String), &result); err != nil {
			db.logger.Warn("failed to parse execution result", zap.Error(err))
		} else {
			exec.Result = &result
		}
	}

	if errorText.Valid {
		exec.Error = errorText.String
	}

	if endTime.Valid {
		exec.EndTime = &endTime.Time
	}

	if durationMs.Valid {
		exec.Duration = time.Duration(durationMs.Int64) * time.Millisecond
	}
	exec.PartialOutputTruncated = partialTruncated != 0
	if partialUpdatedAt.Valid {
		exec.PartialOutputUpdatedAt = &partialUpdatedAt.Time
	}

	return &exec, nil
}

// ListRecentExecutionsForEngagement returns the most recent tool executions
// across all conversations attached to an engagement.
func (db *DB) ListRecentExecutionsForEngagement(engagementID string, limit int) ([]*mcp.ToolExecution, error) {
	if limit <= 0 {
		limit = 10
	}
	query := `
		SELECT te.id, te.tool_name, te.arguments, te.status, te.result, te.error,
		       te.start_time, te.end_time, te.duration_ms,
		       COALESCE(te.partial_output, ''), COALESCE(te.partial_output_bytes, 0),
		       COALESCE(te.partial_output_truncated, 0), te.partial_output_updated_at,
		       COALESCE(te.owner_user_id, ''), COALESCE(te.conversation_id, '')
		FROM tool_executions te
		JOIN conversations c ON c.id = te.conversation_id
		WHERE c.engagement_id = ?
		ORDER BY te.start_time DESC
		LIMIT ?
	`
	rows, err := db.Query(query, engagementID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*mcp.ToolExecution
	for rows.Next() {
		var exec mcp.ToolExecution
		var argsJSON string
		var resultJSON sql.NullString
		var errorText sql.NullString
		var endTime sql.NullTime
		var durationMs sql.NullInt64
		var partialTruncated int
		var partialUpdatedAt sql.NullTime

		if err := rows.Scan(
			&exec.ID, &exec.ToolName, &argsJSON, &exec.Status, &resultJSON, &errorText,
			&exec.StartTime, &endTime, &durationMs,
			&exec.PartialOutput, &exec.PartialOutputBytes, &partialTruncated, &partialUpdatedAt,
			&exec.OwnerUserID, &exec.ConversationID,
		); err != nil {
			continue
		}
		if err := json.Unmarshal([]byte(argsJSON), &exec.Arguments); err != nil {
			exec.Arguments = make(map[string]interface{})
		}
		if resultJSON.Valid && resultJSON.String != "" {
			var result mcp.ToolResult
			if err := json.Unmarshal([]byte(resultJSON.String), &result); err == nil {
				exec.Result = &result
			}
		}
		if errorText.Valid {
			exec.Error = errorText.String
		}
		if endTime.Valid {
			exec.EndTime = &endTime.Time
		}
		if durationMs.Valid {
			exec.Duration = time.Duration(durationMs.Int64) * time.Millisecond
		}
		exec.PartialOutputTruncated = partialTruncated != 0
		if partialUpdatedAt.Valid {
			exec.PartialOutputUpdatedAt = &partialUpdatedAt.Time
		}
		out = append(out, &exec)
	}
	return out, nil
}

// UserCanAccessToolExecution enforces ownership for monitor detail and mutation
// endpoints. Legacy records without an owner or conversation fail closed for
// non-global users.
func (db *DB) UserCanAccessToolExecution(userID, scope, executionID string) bool {
	userID = strings.TrimSpace(userID)
	executionID = strings.TrimSpace(executionID)
	if userID == "" || executionID == "" {
		return false
	}
	if scope == RBACScopeAll {
		return true
	}
	var ownerUserID, conversationID sql.NullString
	if err := db.QueryRow(`SELECT owner_user_id, conversation_id FROM tool_executions WHERE id = ?`, executionID).Scan(&ownerUserID, &conversationID); err != nil {
		return false
	}
	if strings.TrimSpace(ownerUserID.String) == userID {
		return true
	}
	conversation := strings.TrimSpace(conversationID.String)
	return conversation != "" && db.UserCanAccessResource(userID, scope, "conversation", conversation)
}

// CancelOrphanedRunningToolExecutions bulk-marks still-running records as orphaned (e.g. after a process restart with no corresponding execution goroutine).
func (db *DB) CancelOrphanedRunningToolExecutions(endTime time.Time, errMsg string) (int64, error) {
	errMsg = strings.TrimSpace(errMsg)
	if errMsg == "" {
		errMsg = "execution interrupted (service restarted or session ended)"
	}
	query := `
		UPDATE tool_executions
		SET status = 'orphaned',
		    error = ?,
		    end_time = ?,
		    duration_ms = MAX(0, CAST((julianday(?) - julianday(start_time)) * 86400000 AS INTEGER))
		WHERE status = 'running'
	`
	res, err := db.Exec(query, errMsg, endTime, endTime)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// FinalizeStaleRunningToolExecutions marks "inactive and older than minAge" running records as orphaned.
// activeIDs are executionIds still registered with a cancel function in the current process; any not in the set that have also timed out are treated as orphaned.
func (db *DB) FinalizeStaleRunningToolExecutions(endTime time.Time, minAge time.Duration, activeIDs map[string]struct{}, errMsg string) (int64, error) {
	errMsg = strings.TrimSpace(errMsg)
	if errMsg == "" {
		errMsg = "execution interrupted (session ended)"
	}
	if minAge < 0 {
		minAge = 0
	}
	cutoff := endTime.Add(-minAge)
	rows, err := db.Query(`
		SELECT id, start_time FROM tool_executions
		WHERE status = 'running' AND start_time <= ?
	`, cutoff)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	type staleRow struct {
		id        string
		startTime time.Time
	}
	var stale []staleRow
	for rows.Next() {
		var row staleRow
		if err := rows.Scan(&row.id, &row.startTime); err != nil {
			db.logger.Warn("failed to read stale running execution records", zap.Error(err))
			continue
		}
		if activeIDs != nil {
			if _, active := activeIDs[row.id]; active {
				continue
			}
		}
		stale = append(stale, row)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(stale) == 0 {
		return 0, nil
	}

	var affected int64
	for _, row := range stale {
		durationMs := endTime.Sub(row.startTime).Milliseconds()
		if durationMs < 0 {
			durationMs = 0
		}
		res, err := db.Exec(`
			UPDATE tool_executions
			SET status = 'orphaned', error = ?, end_time = ?, duration_ms = ?
			WHERE id = ? AND status = 'running'
		`, errMsg, endTime, durationMs, row.id)
		if err != nil {
			db.logger.Warn("failed to update stale running execution record", zap.Error(err), zap.String("executionId", row.id))
			continue
		}
		n, _ := res.RowsAffected()
		affected += n
	}
	return affected, nil
}

// HasCompletedExecutionInRun checks whether a tool with the same name and argument hash
// already has a reservation in the given run. Returns the existing execution ID if found.
func (db *DB) HasCompletedExecutionInRun(runID, toolName, argsHash string) (string, bool) {
	if runID == "" || toolName == "" || argsHash == "" {
		return "", false
	}
	var existingID string
	err := db.QueryRow(`
		SELECT execution_id FROM execution_reservations
		WHERE run_id = ? AND tool_name = ? AND args_hash = ?`,
		runID, toolName, argsHash).Scan(&existingID)
	if err != nil {
		return "", false
	}
	return existingID, true
}

// ReserveExecution atomically claims a reservation for executing a tool with given args in a run.
// Returns ("", true, nil) if the reservation succeeds.
// Returns (existingExecID, false, nil) if another execution already holds the reservation.
// Returns ("", false, err) on database error.
func (db *DB) ReserveExecution(runID, toolName, argsHash, executionID string) (string, bool, error) {
	if runID == "" || toolName == "" || argsHash == "" || executionID == "" {
		return "", false, fmt.Errorf("all reservation fields are required")
	}

	_, err := db.Exec(`
		INSERT INTO execution_reservations (run_id, tool_name, args_hash, execution_id, status, reserved_at)
		VALUES (?, ?, ?, ?, 'reserved', ?)`,
		runID, toolName, argsHash, executionID, time.Now().UTC())
	if err != nil {
		var existingID, existingStatus string
		scanErr := db.QueryRow(`
			SELECT execution_id, status FROM execution_reservations
			WHERE run_id = ? AND tool_name = ? AND args_hash = ?`,
			runID, toolName, argsHash).Scan(&existingID, &existingStatus)
		if scanErr != nil {
			return "", false, fmt.Errorf("reservation conflict but cannot read existing: %w", scanErr)
		}
		return existingID, false, nil
	}
	return "", true, nil
}

// UpdateReservationStatus updates a reservation's status after execution completes.
func (db *DB) UpdateReservationStatus(runID, toolName, argsHash, status string) error {
	now := time.Now().UTC()
	_, err := db.Exec(`
		UPDATE execution_reservations
		SET status = ?, completed_at = ?
		WHERE run_id = ? AND tool_name = ? AND args_hash = ?`,
		status, now, runID, toolName, argsHash)
	return err
}

// OverrideReservation archives an existing reservation into the override history table
// and removes it so a fresh reservation can be created for re-execution.
// The original execution_id and reason are preserved for audit.
func (db *DB) OverrideReservation(runID, toolName, argsHash, reason string) error {
	if reason == "" {
		return fmt.Errorf("override reason is required for re-execution")
	}
	now := time.Now().UTC()
	_, err := db.Exec(`INSERT INTO execution_reservation_overrides
		(run_id, tool_name, args_hash, original_execution_id, override_reason, overridden_at)
		SELECT run_id, tool_name, args_hash, execution_id, ?, ?
		FROM execution_reservations
		WHERE run_id = ? AND tool_name = ? AND args_hash = ?`,
		reason, now, runID, toolName, argsHash)
	if err != nil {
		return fmt.Errorf("failed to archive reservation override: %w", err)
	}
	_, err = db.Exec(`DELETE FROM execution_reservations
		WHERE run_id = ? AND tool_name = ? AND args_hash = ?`,
		runID, toolName, argsHash)
	return err
}

// ReconcileStaleReservations finds reservations in 'reserved' or 'running' status whose
// corresponding tool_execution is not actively running in-memory, and updates their status
// to match the durable execution record. Reservations with no execution record (or one
// that is also stale) are marked 'reconciled'.
func (db *DB) ReconcileStaleReservations(activeIDs map[string]struct{}) (int64, error) {
	rows, err := db.Query(`
		SELECT er.run_id, er.tool_name, er.args_hash, er.execution_id, er.status,
		       COALESCE(te.status, '') as exec_status
		FROM execution_reservations er
		LEFT JOIN tool_executions te ON te.id = er.execution_id
		WHERE er.status IN ('reserved', 'running')`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	type staleRow struct {
		runID, toolName, argsHash, execID, resStatus, execStatus string
	}
	var stale []staleRow
	for rows.Next() {
		var r staleRow
		if err := rows.Scan(&r.runID, &r.toolName, &r.argsHash, &r.execID, &r.resStatus, &r.execStatus); err != nil {
			return 0, err
		}
		if _, active := activeIDs[r.execID]; active {
			continue
		}
		stale = append(stale, r)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}

	now := time.Now().UTC()
	var count int64
	for _, r := range stale {
		var newStatus string
		switch r.execStatus {
		case "completed":
			newStatus = "completed"
		case "failed", "hard_timeout":
			newStatus = "failed"
		case "cancelled", "orphaned":
			newStatus = "interrupted"
		default:
			newStatus = "reconciled"
		}
		_, err := db.Exec(`UPDATE execution_reservations SET status = ?, completed_at = ?
			WHERE run_id = ? AND tool_name = ? AND args_hash = ?`,
			newStatus, now, r.runID, r.toolName, r.argsHash)
		if err == nil {
			count++
		}
	}
	return count, nil
}

func hashArgs(argsJSON string) string {
	h := sha256.Sum256([]byte(argsJSON))
	return fmt.Sprintf("%x", h[:8])
}

// DeleteToolExecution deletes a tool execution record
func (db *DB) DeleteToolExecution(id string) error {
	query := `DELETE FROM tool_executions WHERE id = ?`
	_, err := db.Exec(query, id)
	if err != nil {
		db.logger.Error("failed to delete tool execution record", zap.Error(err), zap.String("executionId", id))
		return err
	}
	return nil
}

// DeleteToolExecutions bulk-deletes tool execution records
func (db *DB) DeleteToolExecutions(ids []string) error {
	if len(ids) == 0 {
		return nil
	}

	// Build placeholders for the IN query
	placeholders := make([]string, len(ids))
	args := make([]interface{}, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}

	query := `DELETE FROM tool_executions WHERE id IN (` + strings.Join(placeholders, ",") + `)`
	_, err := db.Exec(query, args...)
	if err != nil {
		db.logger.Error("failed to bulk delete tool execution records", zap.Error(err), zap.Int("count", len(ids)))
		return err
	}
	return nil
}

// GetToolExecutionsByIds fetches tool execution records by a list of IDs (used to gather statistics before bulk deletion)
func (db *DB) GetToolExecutionsByIds(ids []string) ([]*mcp.ToolExecution, error) {
	if len(ids) == 0 {
		return []*mcp.ToolExecution{}, nil
	}

	// Build placeholders for the IN query
	placeholders := make([]string, len(ids))
	args := make([]interface{}, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}

	query := `
		SELECT id, tool_name, arguments, status, result, error, start_time, end_time, duration_ms, COALESCE(owner_user_id, ''), COALESCE(conversation_id, '')
		FROM tool_executions
		WHERE id IN (` + strings.Join(placeholders, ",") + `)
	`

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var executions []*mcp.ToolExecution
	for rows.Next() {
		var exec mcp.ToolExecution
		var argsJSON string
		var resultJSON sql.NullString
		var errorText sql.NullString
		var endTime sql.NullTime
		var durationMs sql.NullInt64

		err := rows.Scan(
			&exec.ID,
			&exec.ToolName,
			&argsJSON,
			&exec.Status,
			&resultJSON,
			&errorText,
			&exec.StartTime,
			&endTime,
			&durationMs,
			&exec.OwnerUserID,
			&exec.ConversationID,
		)
		if err != nil {
			db.logger.Warn("failed to load execution record", zap.Error(err))
			continue
		}

		// Parse arguments
		if err := json.Unmarshal([]byte(argsJSON), &exec.Arguments); err != nil {
			db.logger.Warn("failed to parse execution arguments", zap.Error(err))
			exec.Arguments = make(map[string]interface{})
		}

		// Parse result
		if resultJSON.Valid && resultJSON.String != "" {
			var result mcp.ToolResult
			if err := json.Unmarshal([]byte(resultJSON.String), &result); err != nil {
				db.logger.Warn("failed to parse execution result", zap.Error(err))
			} else {
				exec.Result = &result
			}
		}

		// Set error
		if errorText.Valid {
			exec.Error = errorText.String
		}

		// Set end time
		if endTime.Valid {
			exec.EndTime = &endTime.Time
		}

		// Set duration
		if durationMs.Valid {
			exec.Duration = time.Duration(durationMs.Int64) * time.Millisecond
		}

		executions = append(executions, &exec)
	}

	return executions, nil
}

type toolExecutionStatDelta struct {
	totalCalls   int
	successCalls int
	failedCalls  int
}

// PurgeToolExecutionsBefore deletes executions older than cutoff and adjusts tool_stats.
func (db *DB) PurgeToolExecutionsBefore(cutoff time.Time) (int64, error) {
	query := `
		SELECT tool_name, status, COUNT(*) AS cnt
		FROM tool_executions
		WHERE ` + sqliteEpochGE("start_time", "<") + `
		GROUP BY tool_name, status
	`
	rows, err := db.Query(query, formatSQLiteUTC(cutoff))
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	deltas := make(map[string]*toolExecutionStatDelta)
	for rows.Next() {
		var toolName, status string
		var count int
		if err := rows.Scan(&toolName, &status, &count); err != nil {
			db.logger.Warn("failed to read stats for records pending cleanup", zap.Error(err))
			continue
		}
		toolName = strings.TrimSpace(toolName)
		if toolName == "" || count <= 0 {
			continue
		}
		delta := deltas[toolName]
		if delta == nil {
			delta = &toolExecutionStatDelta{}
			deltas[toolName] = delta
		}
		delta.totalCalls += count
		switch status {
		case "failed", "hard_timeout", "orphaned":
			delta.failedCalls += count
		case "completed":
			delta.successCalls += count
		}
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}

	res, err := db.Exec(`DELETE FROM tool_executions WHERE `+sqliteEpochGE("start_time", "<"), formatSQLiteUTC(cutoff))
	if err != nil {
		return 0, err
	}
	deleted, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}

	for toolName, delta := range deltas {
		if err := db.DecreaseToolStats(toolName, delta.totalCalls, delta.successCalls, delta.failedCalls); err != nil {
			db.logger.Warn("failed to update stats after cleaning up expired execution records",
				zap.Error(err),
				zap.String("toolName", toolName),
			)
		}
	}

	return deleted, nil
}

// SaveToolStats saves tool statistics
func (db *DB) SaveToolStats(toolName string, stats *mcp.ToolStats) error {
	var lastCallTime sql.NullTime
	if stats.LastCallTime != nil {
		lastCallTime = sql.NullTime{Time: *stats.LastCallTime, Valid: true}
	}

	query := `
		INSERT OR REPLACE INTO tool_stats 
		(tool_name, total_calls, success_calls, failed_calls, last_call_time, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`

	_, err := db.Exec(query,
		toolName,
		stats.TotalCalls,
		stats.SuccessCalls,
		stats.FailedCalls,
		lastCallTime,
		time.Now(),
	)

	if err != nil {
		db.logger.Error("failed to save tool stats", zap.Error(err), zap.String("toolName", toolName))
		return err
	}

	return nil
}

// LoadToolStats loads all tool statistics
func (db *DB) LoadToolStats() (map[string]*mcp.ToolStats, error) {
	query := `
		SELECT stats.tool_name, total_calls, success_calls, failed_calls, last_call_time,
			COALESCE(blocked.calls, 0)
		FROM tool_stats stats
		LEFT JOIN (SELECT tool_name, COUNT(*) AS calls FROM tool_executions WHERE status = 'blocked' GROUP BY tool_name) blocked
		ON blocked.tool_name = stats.tool_name
	`

	rows, err := db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	stats := make(map[string]*mcp.ToolStats)
	for rows.Next() {
		var stat mcp.ToolStats
		var lastCallTime sql.NullTime

		err := rows.Scan(
			&stat.ToolName,
			&stat.TotalCalls,
			&stat.SuccessCalls,
			&stat.FailedCalls,
			&lastCallTime,
			&stat.BlockedCalls,
		)
		if err != nil {
			db.logger.Warn("failed to load stats", zap.Error(err))
			continue
		}

		if lastCallTime.Valid {
			stat.LastCallTime = &lastCallTime.Time
		}

		stats[stat.ToolName] = &stat
	}

	return stats, nil
}

// UpdateToolStats updates tool statistics (cumulative mode)
func (db *DB) UpdateToolStats(toolName string, totalCalls, successCalls, failedCalls int, lastCallTime *time.Time) error {
	var lastCallTimeSQL sql.NullTime
	if lastCallTime != nil {
		lastCallTimeSQL = sql.NullTime{Time: *lastCallTime, Valid: true}
	}

	query := `
		INSERT INTO tool_stats (tool_name, total_calls, success_calls, failed_calls, last_call_time, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(tool_name) DO UPDATE SET
			total_calls = total_calls + ?,
			success_calls = success_calls + ?,
			failed_calls = failed_calls + ?,
			last_call_time = COALESCE(?, last_call_time),
			updated_at = ?
	`

	_, err := db.Exec(query,
		toolName, totalCalls, successCalls, failedCalls, lastCallTimeSQL, time.Now(),
		totalCalls, successCalls, failedCalls, lastCallTimeSQL, time.Now(),
	)

	if err != nil {
		db.logger.Error("failed to update tool stats", zap.Error(err), zap.String("toolName", toolName))
		return err
	}

	return nil
}

// CallsTimelineBucket is a time bucket for the call trend
type CallsTimelineBucket struct {
	BucketTime time.Time
	Total      int
	Failed     int
	Blocked    int
}

// truncateCallsTimelineBucket truncates a time to the trend chart's bucket boundary (local timezone, consistent with truncateToBucket on the handler side)
func truncateCallsTimelineBucket(t time.Time, dailyBuckets bool) time.Time {
	t = t.In(time.Local)
	if dailyBuckets {
		y, m, d := t.Date()
		return time.Date(y, m, d, 0, 0, 0, 0, time.Local)
	}
	return t.Truncate(time.Hour)
}

// LoadCallsTimeline loads the call trend over a time range (from since to now, inclusive of boundaries)
func (db *DB) LoadCallsTimeline(since time.Time, dailyBuckets bool) ([]CallsTimelineBucket, error) {
	var query string
	if dailyBuckets {
		query = `
			SELECT date(start_time, 'localtime') AS bucket,
				COUNT(*) AS total,
				SUM(CASE WHEN status IN ('failed', 'hard_timeout', 'orphaned') THEN 1 ELSE 0 END) AS failed,
				SUM(CASE WHEN status = 'blocked' THEN 1 ELSE 0 END) AS blocked
			FROM tool_executions
			WHERE start_time >= ?
			GROUP BY bucket
			ORDER BY bucket
		`
	} else {
		query = `
			SELECT strftime('%Y-%m-%d %H:00:00', start_time, 'localtime') AS bucket,
				COUNT(*) AS total,
				SUM(CASE WHEN status IN ('failed', 'hard_timeout', 'orphaned') THEN 1 ELSE 0 END) AS failed,
				SUM(CASE WHEN status = 'blocked' THEN 1 ELSE 0 END) AS blocked
			FROM tool_executions
			WHERE start_time >= ?
			GROUP BY bucket
			ORDER BY bucket
		`
	}

	rows, err := db.Query(query, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	buckets := make([]CallsTimelineBucket, 0)
	for rows.Next() {
		var bucketStr string
		var total, failed, blocked int
		if err := rows.Scan(&bucketStr, &total, &failed, &blocked); err != nil {
			db.logger.Warn("failed to load call trend", zap.Error(err))
			continue
		}
		bucketTime, err := parseCallsTimelineBucket(bucketStr, dailyBuckets)
		if err != nil {
			db.logger.Warn("failed to parse call trend time bucket", zap.Error(err), zap.String("bucket", bucketStr))
			continue
		}
		buckets = append(buckets, CallsTimelineBucket{
			BucketTime: bucketTime,
			Total:      total,
			Failed:     failed,
			Blocked:    blocked,
		})
	}
	return buckets, nil
}

func parseCallsTimelineBucket(bucketStr string, dailyBuckets bool) (time.Time, error) {
	if dailyBuckets {
		return time.ParseInLocation("2006-01-02", bucketStr, time.Local)
	}
	return time.ParseInLocation("2006-01-02 15:04:05", bucketStr, time.Local)
}

// DecreaseToolStats decreases tool statistics (used when deleting an execution record)
// If the stats drop to 0, the stats record is deleted.
func (db *DB) DecreaseToolStats(toolName string, totalCalls, successCalls, failedCalls int) error {
	// First update the stats
	query := `
		UPDATE tool_stats SET
			total_calls = CASE WHEN total_calls - ? < 0 THEN 0 ELSE total_calls - ? END,
			success_calls = CASE WHEN success_calls - ? < 0 THEN 0 ELSE success_calls - ? END,
			failed_calls = CASE WHEN failed_calls - ? < 0 THEN 0 ELSE failed_calls - ? END,
			updated_at = ?
		WHERE tool_name = ?
	`

	_, err := db.Exec(query, totalCalls, totalCalls, successCalls, successCalls, failedCalls, failedCalls, time.Now(), toolName)
	if err != nil {
		db.logger.Error("failed to decrease tool stats", zap.Error(err), zap.String("toolName", toolName))
		return err
	}

	// Check whether total_calls is now 0; if so, delete the stats record
	checkQuery := `SELECT total_calls FROM tool_stats WHERE tool_name = ?`
	var newTotalCalls int
	err = db.QueryRow(checkQuery, toolName).Scan(&newTotalCalls)
	if err != nil {
		// If the query fails (record not found), return directly
		return nil
	}

	// If total_calls is 0, delete the stats record
	if newTotalCalls == 0 {
		deleteQuery := `DELETE FROM tool_stats WHERE tool_name = ?`
		_, err = db.Exec(deleteQuery, toolName)
		if err != nil {
			db.logger.Warn("failed to delete zeroed stats record", zap.Error(err), zap.String("toolName", toolName))
			// Do not return an error, since the primary operation (updating stats) already succeeded
		} else {
			db.logger.Info("deleted zeroed stats record", zap.String("toolName", toolName))
		}
	}

	return nil
}

// ListToolExecutionsByConversation returns up to limit tool executions for a conversation,
// ordered by start time descending. Used by the adaptive layer to populate action history.
func (db *DB) ListToolExecutionsByConversation(conversationID string, limit int) ([]*mcp.ToolExecution, error) {
	if strings.TrimSpace(conversationID) == "" {
		return nil, nil
	}
	if limit <= 0 {
		limit = 500
	}
	rows, err := db.Query(`SELECT id, tool_name, COALESCE(status,'') FROM tool_executions WHERE conversation_id = ? ORDER BY start_time DESC LIMIT ?`,
		strings.TrimSpace(conversationID), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*mcp.ToolExecution
	for rows.Next() {
		ex := &mcp.ToolExecution{}
		if err := rows.Scan(&ex.ID, &ex.ToolName, &ex.Status); err != nil {
			return nil, err
		}
		out = append(out, ex)
	}
	return out, rows.Err()
}
