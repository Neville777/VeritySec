package database

import (
	"errors"
	"strings"
	"time"
)

// EnvironmentActivityItem is one durable record of work performed inside an
// environment. It is reconstructed from tool_executions, not from chat messages,
// so a new conversation can see what earlier workers did.
type EnvironmentActivityItem struct {
	ID             string     `json:"id"`
	EnvironmentID  string     `json:"environment_id,omitempty"`
	ConversationID string     `json:"conversation_id,omitempty"`
	ToolName       string     `json:"tool_name"`
	Status         string     `json:"status"`
	Arguments      string     `json:"arguments,omitempty"`
	Error          string     `json:"error,omitempty"`
	StartTime      time.Time  `json:"start_time"`
	EndTime        *time.Time `json:"end_time,omitempty"`
	DurationMS     int64      `json:"duration_ms,omitempty"`
}

// ListEnvironmentActivity returns recent tool executions owned by the
// environment, either stamped directly or produced by a conversation that is
// currently attached to it. Detached conversations keep their records, but a
// conversation that moved elsewhere no longer contributes to this view.
func (db *DB) ListEnvironmentActivity(environmentID string, limit int) ([]*EnvironmentActivityItem, error) {
	environmentID = strings.TrimSpace(environmentID)
	if environmentID == "" {
		return nil, errors.New("environment_id is required")
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := db.Query(`
		SELECT te.id, COALESCE(te.environment_id,''), COALESCE(te.conversation_id,''),
		       te.tool_name, COALESCE(te.status,''), COALESCE(te.arguments,''), COALESCE(te.error,''),
		       COALESCE(te.start_time,''), COALESCE(te.end_time,'')
		FROM tool_executions te
		WHERE te.environment_id = ?
		   OR EXISTS (
		        SELECT 1 FROM environment_conversations ec
		        WHERE ec.environment_id = ? AND ec.detached_at IS NULL
		          AND ec.conversation_id = te.conversation_id)
		ORDER BY te.start_time DESC
		LIMIT ?`, environmentID, environmentID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]*EnvironmentActivityItem, 0, limit)
	for rows.Next() {
		item := &EnvironmentActivityItem{}
		var start, end string
		if err := rows.Scan(&item.ID, &item.EnvironmentID, &item.ConversationID, &item.ToolName,
			&item.Status, &item.Arguments, &item.Error, &start, &end); err != nil {
			return nil, err
		}
		if arguments := strings.TrimSpace(item.Arguments); arguments != "" {
			item.Arguments = truncateRunes(arguments, 400)
		}
		if t, err := parseActivityTime(start); err == nil {
			item.StartTime = t
		}
		if end != "" {
			if t, err := parseActivityTime(end); err == nil {
				item.EndTime = &t
				if !item.StartTime.IsZero() {
					item.DurationMS = t.Sub(item.StartTime).Milliseconds()
				}
			}
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func parseActivityTime(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, errors.New("empty time")
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, value); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errors.New("unsupported time format")
}
