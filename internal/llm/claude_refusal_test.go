package llm

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
	"github.com/cloudwego/eino/schema/claude"
)

type fakeInner struct {
	gen    *schema.AgenticMessage
	genErr error
	chunks []*schema.AgenticMessage
	recv   error // error returned after the chunks (nil = io.EOF)
}

func (f *fakeInner) Generate(context.Context, []*schema.AgenticMessage, ...model.Option) (*schema.AgenticMessage, error) {
	return f.gen, f.genErr
}

func (f *fakeInner) Stream(context.Context, []*schema.AgenticMessage, ...model.Option) (*schema.StreamReader[*schema.AgenticMessage], error) {
	sr, sw := schema.Pipe[*schema.AgenticMessage](len(f.chunks) + 1)
	go func() {
		defer sw.Close()
		for _, c := range f.chunks {
			sw.Send(c, nil)
		}
		if f.recv != nil {
			sw.Send(nil, f.recv)
		}
	}()
	return sr, nil
}

func textMsg(s string) *schema.AgenticMessage {
	return &schema.AgenticMessage{Role: schema.AgenticRoleTypeAssistant,
		ContentBlocks: []*schema.ContentBlock{schema.NewContentBlock(&schema.AssistantGenText{Text: s})}}
}

func refusalMsg() *schema.AgenticMessage {
	return &schema.AgenticMessage{Role: schema.AgenticRoleTypeAssistant,
		ResponseMeta: &schema.AgenticResponseMeta{ClaudeExtension: &claude.ResponseMetaExtension{
			StopReason:  "refusal",
			StopDetails: &claude.StopDetails{Category: "cyber", Explanation: "blocked by cyber safeguards"},
		}}}
}

func drain(t *testing.T, sr *schema.StreamReader[*schema.AgenticMessage]) (chunks int, err error) {
	t.Helper()
	for {
		_, e := sr.Recv()
		if e == io.EOF {
			return chunks, nil
		}
		if e != nil {
			return chunks, e
		}
		chunks++
	}
}

func TestGenerateStopReasonRefusalIsTypedWithCategory(t *testing.T) {
	m := &claudeRefusalDetector{inner: &fakeInner{gen: refusalMsg()}}
	_, err := m.Generate(context.Background(), nil)
	ref, ok := AsRefusal(err)
	if !ok || ref.Category != "cyber" || ref.Explanation != "blocked by cyber safeguards" {
		t.Fatalf("err = %v ref = %+v", err, ref)
	}
}

func TestGenerateEmptyResultIsNotARefusal(t *testing.T) {
	m := &claudeRefusalDetector{inner: &fakeInner{gen: &schema.AgenticMessage{Role: schema.AgenticRoleTypeAssistant}}}
	out, err := m.Generate(context.Background(), nil)
	if err != nil || out == nil {
		t.Fatalf("empty result must pass through unchanged, got %v %v", out, err)
	}
	if text, _ := AgenticText(out); text != "" {
		t.Fatalf("empty result must not be replaced by a synthesized notice: %q", text)
	}
}

func TestGenerateNetworkErrorStaysOrdinary(t *testing.T) {
	netErr := errors.New("dial tcp: connection reset by peer")
	m := &claudeRefusalDetector{inner: &fakeInner{genErr: netErr}}
	_, err := m.Generate(context.Background(), nil)
	if !errors.Is(err, netErr) {
		t.Fatalf("err = %v", err)
	}
	if _, ok := AsRefusal(err); ok {
		t.Fatal("a network error must not be a refusal")
	}
}

func TestStreamRefusalIsTypedAndStopReasonIsTheOnlySignal(t *testing.T) {
	m := &claudeRefusalDetector{inner: &fakeInner{chunks: []*schema.AgenticMessage{refusalMsg()}}}
	sr, err := m.Stream(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := drain(t, sr); err == nil {
		t.Fatal("expected a refusal error")
	} else if _, ok := AsRefusal(err); !ok {
		t.Fatalf("err = %v", err)
	}
}

func TestStreamNetworkErrorWithoutContentStaysOrdinary(t *testing.T) {
	netErr := errors.New("read tcp: i/o timeout")
	m := &claudeRefusalDetector{inner: &fakeInner{recv: netErr}}
	sr, err := m.Stream(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = drain(t, sr)
	if err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("a mid-stream network error must surface as an error, got %v", err)
	}
	if _, ok := AsRefusal(err); ok {
		t.Fatal("a network error must not be a refusal")
	}
}

func TestStreamEmptyEndIsNotARefusal(t *testing.T) {
	m := &claudeRefusalDetector{inner: &fakeInner{}}
	sr, _ := m.Stream(context.Background(), nil)
	n, err := drain(t, sr)
	if err != nil || n != 0 {
		t.Fatalf("empty stream: n=%d err=%v", n, err)
	}
}

func TestStreamNormalContentPassesThrough(t *testing.T) {
	m := &claudeRefusalDetector{inner: &fakeInner{chunks: []*schema.AgenticMessage{textMsg("a"), textMsg("b")}}}
	sr, _ := m.Stream(context.Background(), nil)
	n, err := drain(t, sr)
	if err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestRefusalDisplayTextRecognisedIncludingLegacyRows(t *testing.T) {
	if !IsRefusalDisplayText(RefusalUserMessage(&RefusalError{Explanation: "x"})) || !IsRefusalDisplayText(anthropicRefusalMessage) {
		t.Fatal("refusal notice not recognised")
	}
	if IsRefusalDisplayText("The scan found 3 open ports.") {
		t.Fatal("ordinary text misclassified")
	}
}
