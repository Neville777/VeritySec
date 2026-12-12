package database

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

// Completion statuses stored on assistant messages (messages.completion_status). Legacy rows have none.
const (
	CompletionCompleted  = "completed"
	CompletionRefused    = "refused"
	CompletionFailed     = "failed"
	CompletionIncomplete = "incomplete"
	CompletionCancelled  = "cancelled"
)

// RefusalReasonProviderPolicy is the only refusal reason: the provider ended the turn with a policy refusal.
const RefusalReasonProviderPolicy = "provider_policy_refusal"

// MessageAuthor says WHO wrote an assistant message. It is derived from the conversation participant the message
// is bound to, so the label and colour index are stable for the whole conversation.
type MessageAuthor struct {
	ParticipantID string `json:"participantId"`
	ChannelID     string `json:"channelId"`
	ChannelName   string `json:"channelName"`
	Provider      string `json:"provider"`
	Model         string `json:"model"`
	RoleName      string `json:"roleName"`
	ColorIndex    int    `json:"colorIndex"`
}

// MessageRefusal records a provider policy refusal together with the provider's reason.
type MessageRefusal struct {
	Reason      string  `json:"reason"`
	Category    *string `json:"category"`
	Explanation *string `json:"explanation"`
}

// NewMessageRefusal builds a provider_policy_refusal record; empty strings become null.
func NewMessageRefusal(category, explanation string) *MessageRefusal {
	r := &MessageRefusal{Reason: RefusalReasonProviderPolicy}
	if c := strings.TrimSpace(category); c != "" {
		r.Category = &c
	}
	if e := strings.TrimSpace(explanation); e != "" {
		r.Explanation = &e
	}
	return r
}

// Participant is one (conversation, channel, model) that has written assistant messages.
type Participant struct {
	ID           string    `json:"id"`
	ChannelID    string    `json:"channelId"`
	ChannelName  string    `json:"channelName"`
	Provider     string    `json:"provider"`
	Model        string    `json:"model"`
	RoleName     string    `json:"roleName"`
	ColorIndex   int       `json:"colorIndex"`
	FirstSeenAt  time.Time `json:"firstSeenAt"`
	LastSeenAt   time.Time `json:"lastSeenAt"`
	MessageCount int       `json:"messageCount"`
}

// ParticipantInput identifies the serving channel/model of a turn.
type ParticipantInput struct {
	ChannelID   string
	ChannelName string
	Provider    string
	Model       string
	RoleName    string
}

func (p *Participant) author() *MessageAuthor {
	if p == nil {
		return nil
	}
	return &MessageAuthor{
		ParticipantID: p.ID, ChannelID: p.ChannelID, ChannelName: p.ChannelName, Provider: p.Provider,
		Model: p.Model, RoleName: p.RoleName, ColorIndex: p.ColorIndex,
	}
}

func scanParticipant(row interface{ Scan(dest ...any) error }) (*Participant, error) {
	var p Participant
	var first, last string
	if err := row.Scan(&p.ID, &p.ChannelID, &p.ChannelName, &p.Provider, &p.Model, &p.RoleName, &p.ColorIndex, &first, &last, &p.MessageCount); err != nil {
		return nil, err
	}
	p.FirstSeenAt, p.LastSeenAt = parseDBTime(first), parseDBTime(last)
	return &p, nil
}

const participantColumns = `id, channel_id, channel_name, provider, model, role_name, color_index, first_seen_at, last_seen_at, message_count`

// EnsureParticipant returns the participant for (conversation, channel, model), creating it with the next colour
// index when it does not exist yet. The colour index of an existing participant never changes.
func (db *DB) EnsureParticipant(conversationID string, in ParticipantInput) (*Participant, error) {
	conversationID = strings.TrimSpace(conversationID)
	in.ChannelID = strings.TrimSpace(in.ChannelID)
	in.Model = strings.TrimSpace(in.Model)
	if conversationID == "" {
		return nil, fmt.Errorf("conversation id is required")
	}
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := time.Now()
	row := tx.QueryRow(`SELECT `+participantColumns+` FROM conversation_participants WHERE conversation_id = ? AND channel_id = ? AND model = ?`,
		conversationID, in.ChannelID, in.Model)
	p, err := scanParticipant(row)
	switch {
	case err == nil:
		if _, err := tx.Exec(`UPDATE conversation_participants SET last_seen_at = ?, role_name = CASE WHEN ? <> '' THEN ? ELSE role_name END,
			channel_name = CASE WHEN ? <> '' THEN ? ELSE channel_name END, provider = CASE WHEN ? <> '' THEN ? ELSE provider END WHERE id = ?`,
			now, in.RoleName, in.RoleName, in.ChannelName, in.ChannelName, in.Provider, in.Provider, p.ID); err != nil {
			return nil, err
		}
	case err == sql.ErrNoRows:
		var next int
		if err := tx.QueryRow(`SELECT COALESCE(MAX(color_index) + 1, 0) FROM conversation_participants WHERE conversation_id = ?`, conversationID).Scan(&next); err != nil {
			return nil, err
		}
		p = &Participant{
			ID: uuid.New().String(), ChannelID: in.ChannelID, ChannelName: in.ChannelName, Provider: in.Provider,
			Model: in.Model, RoleName: in.RoleName, ColorIndex: next, FirstSeenAt: now, LastSeenAt: now,
		}
		if _, err := tx.Exec(`INSERT INTO conversation_participants (id, conversation_id, channel_id, channel_name, provider, model, role_name, color_index, first_seen_at, last_seen_at, message_count)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
			p.ID, conversationID, p.ChannelID, p.ChannelName, p.Provider, p.Model, p.RoleName, p.ColorIndex, now, now); err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return db.GetParticipant(p.ID)
}

// GetParticipant loads one participant by id.
func (db *DB) GetParticipant(id string) (*Participant, error) {
	return scanParticipant(db.QueryRow(`SELECT `+participantColumns+` FROM conversation_participants WHERE id = ?`, id))
}

// ListParticipants returns the participants of a conversation in colour (first seen) order.
func (db *DB) ListParticipants(conversationID string) ([]Participant, error) {
	rows, err := db.Query(`SELECT `+participantColumns+` FROM conversation_participants WHERE conversation_id = ? ORDER BY color_index ASC, first_seen_at ASC`, conversationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Participant{}
	for rows.Next() {
		p, err := scanParticipant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// AssignAssistantAuthor binds an assistant message to the participant of the channel/model that serves it and keeps
// the participants' message counts in step (re-assigning a message moves its count).
func (db *DB) AssignAssistantAuthor(messageID, conversationID string, in ParticipantInput) (*Participant, error) {
	p, err := db.EnsureParticipant(conversationID, in)
	if err != nil {
		return nil, err
	}
	var old sql.NullString
	if err := db.QueryRow(`SELECT participant_id FROM messages WHERE id = ?`, messageID).Scan(&old); err != nil {
		return nil, fmt.Errorf("message not found")
	}
	if old.Valid && old.String == p.ID {
		if err := db.SetMessageAuthorRole(messageID, in.RoleName); err != nil {
			return nil, err
		}
		return p, nil
	}
	if _, err := db.Exec(`UPDATE messages SET channel_id = ?, provider = ?, model = ?, participant_id = ?, role_name = COALESCE(NULLIF(?, ''), role_name) WHERE id = ?`,
		p.ChannelID, p.Provider, p.Model, p.ID, in.RoleName, messageID); err != nil {
		return nil, err
	}
	if old.Valid && old.String != "" {
		_, _ = db.Exec(`UPDATE conversation_participants SET message_count = MAX(message_count - 1, 0) WHERE id = ?`, old.String)
	}
	if _, err := db.Exec(`UPDATE conversation_participants SET message_count = message_count + 1, last_seen_at = ? WHERE id = ?`, time.Now(), p.ID); err != nil {
		return nil, err
	}
	return db.GetParticipant(p.ID)
}

// SetMessageAuthorRole records the role that actually produced an assistant message (messages.role_name is the
// source of truth for display) and keeps the participant's role_name at the LAST role it worked under. A
// participant is unique per (conversation, channel, model), so over time it can serve under different roles.
func (db *DB) SetMessageAuthorRole(messageID, role string) error {
	if strings.TrimSpace(role) == "" {
		return nil
	}
	if _, err := db.Exec(`UPDATE messages SET role_name = ? WHERE id = ?`, role, messageID); err != nil {
		return err
	}
	_, err := db.Exec(`UPDATE conversation_participants SET role_name = ? WHERE id = (SELECT participant_id FROM messages WHERE id = ?)`, role, messageID)
	return err
}

// MessageParticipantID returns the participant bound to an assistant message ("" when none).
func (db *DB) MessageParticipantID(messageID string) string {
	var id sql.NullString
	_ = db.QueryRow(`SELECT participant_id FROM messages WHERE id = ?`, messageID).Scan(&id)
	return id.String
}

// SetMessageOutcome records how an assistant message ended. A refused message is always excluded from the
// model-facing context; excluded may additionally be requested for other outcomes.
func (db *DB) SetMessageOutcome(messageID, status string, refusal *MessageRefusal, excluded bool) error {
	var refusalJSON any
	if refusal != nil {
		b, err := json.Marshal(refusal)
		if err != nil {
			return err
		}
		refusalJSON = string(b)
		excluded = true
	}
	ex := 0
	if excluded {
		ex = 1
	}
	_, err := db.Exec(`UPDATE messages SET completion_status = ?, refusal_json = ?, excluded_from_context = ? WHERE id = ?`,
		nullIfEmpty(status), refusalJSON, ex, messageID)
	return err
}

// SetMessageRetryOf marks messageID as the retry of another assistant message.
func (db *DB) SetMessageRetryOf(messageID, retryOfMessageID string) error {
	_, err := db.Exec(`UPDATE messages SET retry_of_message_id = ? WHERE id = ?`, nullIfEmpty(retryOfMessageID), messageID)
	return err
}

// MarkSuperseded keeps oldID visible but excludes it from the model context and points it at its replacement.
func (db *DB) MarkSuperseded(oldID, newID string) error {
	_, err := db.Exec(`UPDATE messages SET superseded_by = ?, excluded_from_context = 1 WHERE id = ?`, newID, oldID)
	return err
}

// MessageMeta is the non-content metadata of one message row.
type MessageMeta struct {
	ID                  string
	ConversationID      string
	Role                string
	Content             string
	CompletionStatus    string
	ExcludedFromContext bool
	RetryOfMessageID    string
	SupersededBy        string
	ParticipantID       string
	CreatedAt           time.Time
}

// ListMessageMeta returns the metadata of every message of a conversation in display order.
func (db *DB) ListMessageMeta(conversationID string) ([]MessageMeta, error) {
	rows, err := db.Query(`SELECT id, conversation_id, role, content, COALESCE(completion_status,''), excluded_from_context,
		COALESCE(retry_of_message_id,''), COALESCE(superseded_by,''), COALESCE(participant_id,''), created_at
		FROM messages WHERE conversation_id = ? ORDER BY created_at ASC, rowid ASC`, conversationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MessageMeta
	for rows.Next() {
		var m MessageMeta
		var ex int
		var created string
		if err := rows.Scan(&m.ID, &m.ConversationID, &m.Role, &m.Content, &m.CompletionStatus, &ex, &m.RetryOfMessageID, &m.SupersededBy, &m.ParticipantID, &created); err != nil {
			return nil, err
		}
		m.ExcludedFromContext = ex != 0
		m.CreatedAt = parseDBTime(created)
		out = append(out, m)
	}
	return out, rows.Err()
}

// attachMessageMeta fills the author/outcome fields of messages (one extra query per conversation).
func (db *DB) attachMessageMeta(conversationID string, msgs []Message) {
	if len(msgs) == 0 {
		return
	}
	participants, err := db.ListParticipants(conversationID)
	if err != nil {
		db.logger.Warn("failed to load participants", zap.Error(err))
		return
	}
	byID := make(map[string]*Participant, len(participants))
	for i := range participants {
		byID[participants[i].ID] = &participants[i]
	}
	rows, err := db.Query(`SELECT id, COALESCE(participant_id,''), COALESCE(completion_status,''), COALESCE(refusal_json,''), excluded_from_context,
		COALESCE(retry_of_message_id,''), COALESCE(superseded_by,''), COALESCE(role_name,'') FROM messages WHERE conversation_id = ?`, conversationID)
	if err != nil {
		db.logger.Warn("failed to load message metadata", zap.Error(err))
		return
	}
	defer rows.Close()
	type meta struct {
		participant, status, refusal, retryOf, supersededBy, role string
		excluded                                                  bool
	}
	metas := make(map[string]meta, len(msgs))
	for rows.Next() {
		var id string
		var m meta
		var ex int
		if err := rows.Scan(&id, &m.participant, &m.status, &m.refusal, &ex, &m.retryOf, &m.supersededBy, &m.role); err != nil {
			return
		}
		m.excluded = ex != 0
		metas[id] = m
	}
	for i := range msgs {
		m, ok := metas[msgs[i].ID]
		if !ok || msgs[i].Role != "assistant" {
			continue
		}
		msgs[i].Author = byID[m.participant].author()
		if msgs[i].Author != nil && m.role != "" {
			msgs[i].Author.RoleName = m.role // the role that produced THIS message, not the participant's last role
		}
		msgs[i].CompletionStatus = m.status
		msgs[i].ExcludedFromContext = m.excluded
		msgs[i].RetryOfMessageID = m.retryOf
		msgs[i].SupersededBy = m.supersededBy
		if m.refusal != "" {
			var r MessageRefusal
			if json.Unmarshal([]byte(m.refusal), &r) == nil {
				msgs[i].Refusal = &r
			}
		}
	}
}

// LastAssistantAuthor returns the participant of the most recent assistant message before beforeMessageID
// (empty = any) that has an author, or nil when there is none (new or legacy conversation).
func (db *DB) LastAssistantAuthor(conversationID, beforeMessageID string) (*Participant, error) {
	metas, err := db.ListMessageMeta(conversationID)
	if err != nil {
		return nil, err
	}
	end := len(metas)
	if beforeMessageID != "" {
		for i, m := range metas {
			if m.ID == beforeMessageID {
				end = i
				break
			}
		}
	}
	for i := end - 1; i >= 0; i-- {
		if metas[i].Role == "assistant" && metas[i].ParticipantID != "" {
			p, err := db.GetParticipant(metas[i].ParticipantID)
			if err != nil {
				return nil, err
			}
			return p, nil
		}
	}
	return nil, nil
}
