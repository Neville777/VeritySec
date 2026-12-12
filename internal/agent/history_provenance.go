package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

// TraceProducerKey is the extra-metadata key on a persisted trace message that records which provider/channel/model
// produced it. Messages written before this existed carry no key and are "unknown".
const TraceProducerKey = "veritysec_producer"

// ProducerUnknown marks replayed assistant messages whose producer was never recorded (legacy rows).
const ProducerUnknown = "unknown"

// Producer is the provider/channel/model that wrote an assistant message.
type Producer struct {
	Provider  string
	ChannelID string
	Model     string
}

// String is the compact form stored in trace metadata: provider|channel|model.
func (p Producer) String() string {
	if p.Provider == "" && p.ChannelID == "" && p.Model == "" {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(p.Provider)) + "|" + strings.TrimSpace(p.ChannelID) + "|" + strings.TrimSpace(p.Model)
}

// ParseProducer parses the String form.
func ParseProducer(s string) Producer {
	parts := strings.SplitN(strings.TrimSpace(s), "|", 3)
	for len(parts) < 3 {
		parts = append(parts, "")
	}
	return Producer{Provider: parts[0], ChannelID: parts[1], Model: parts[2]}
}

func canonicalProvider(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	switch p {
	case "anthropic":
		return "claude"
	case "", "openai_compatible":
		return "openai"
	}
	return p
}

// SameModel reports whether two producers are the same provider and model. Provider-specific reasoning blocks
// (signed thinking, reasoning_content) are only replayed to the model that wrote them; the channel does not matter.
func (p Producer) SameModel(o Producer) bool {
	return canonicalProvider(p.Provider) == canonicalProvider(o.Provider) &&
		strings.EqualFold(strings.TrimSpace(p.Model), strings.TrimSpace(o.Model))
}

// ReplayReport says what PrepareHistoryForProducer changed.
type ReplayReport struct {
	ReasoningStripped int // assistant messages whose reasoning text/signature were removed
	ToolIDsRewritten  int // distinct tool-call ids that were replaced
}

// PrepareHistoryForProducer makes a restored history safe to send to the target model.
//
//   - Assistant messages written by a DIFFERENT provider/model lose their provider-specific reasoning blocks
//     (reasoning text and signature) but keep their visible text and tool calls. A message of unknown origin
//     (legacy rows) is kept as is unless unknownIsForeign is set (a model change was detected for this turn).
//   - Assistant messages without a recorded producer are marked ProducerUnknown so they are not mistaken for
//     messages written during the run that is about to persist the trace.
//   - Tool-call ids that are not valid for every supported provider are replaced deterministically, the same way
//     on the call and on its tool result.
func PrepareHistoryForProducer(msgs []ChatMessage, target Producer, unknownIsForeign bool) ([]ChatMessage, ReplayReport) {
	var rep ReplayReport
	out := make([]ChatMessage, len(msgs))
	copy(out, msgs)
	for i := range out {
		m := &out[i]
		if !strings.EqualFold(m.Role, "assistant") {
			continue
		}
		unknown := m.Producer == "" || m.Producer == ProducerUnknown
		foreign := false
		if unknown {
			foreign = unknownIsForeign
			m.Producer = ProducerUnknown
		} else {
			foreign = !ParseProducer(m.Producer).SameModel(target)
		}
		if foreign && (m.ReasoningContent != "" || m.ReasoningSignature != "") {
			m.ReasoningContent = ""
			m.ReasoningSignature = ""
			rep.ReasoningStripped++
		}
	}
	var n int
	out, n = NormalizeToolCallIDs(out)
	rep.ToolIDsRewritten = n
	return out, rep
}

// validToolCallID is the intersection of the id rules of the supported providers: Anthropic requires
// ^[a-zA-Z0-9_-]{1,64}$ and OpenAI rejects ids longer than 40 characters.
var validToolCallID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,40}$`)

// NormalizeToolCallIDs replaces every tool-call id that is not valid for all supported providers with a
// deterministic "call_<hash>" id. The same replacement is applied to the assistant tool call and to the tool
// message that answers it, so pairs stay valid. It returns the number of distinct ids replaced.
func NormalizeToolCallIDs(msgs []ChatMessage) ([]ChatMessage, int) {
	mapping := map[string]string{}
	rewrite := func(id string) string {
		if id == "" || validToolCallID.MatchString(id) {
			return id
		}
		if v, ok := mapping[id]; ok {
			return v
		}
		sum := sha256.Sum256([]byte(id))
		v := "call_" + hex.EncodeToString(sum[:])[:24]
		mapping[id] = v
		return v
	}
	out := make([]ChatMessage, len(msgs))
	copy(out, msgs)
	for i := range out {
		m := &out[i]
		if len(m.ToolCalls) > 0 {
			calls := make([]ToolCall, len(m.ToolCalls))
			copy(calls, m.ToolCalls)
			for j := range calls {
				calls[j].ID = rewrite(calls[j].ID)
			}
			m.ToolCalls = calls
		}
		if m.ToolCallID != "" {
			m.ToolCallID = rewrite(m.ToolCallID)
		}
	}
	return out, len(mapping)
}
