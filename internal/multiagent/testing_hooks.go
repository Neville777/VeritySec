package multiagent

import (
	"context"
	"net/http"

	"veritysec/internal/config"
	"veritysec/internal/reasoning"

	"github.com/cloudwego/eino/components/model"
	"go.uber.org/zap"
)

// UseFakeAgenticModelForTesting makes RunEinoSingleChatModelAgent use m instead of a real provider client and returns
// a restore function. It exists so handler-level tests can drive full single-agent runs without any network or key.
// Never call it from production code.
func UseFakeAgenticModelForTesting(m model.AgenticModel) (restore func()) {
	old := newEinoSingleModelFactory
	newEinoSingleModelFactory = func(*http.Client, *reasoning.ClientIntent, *zap.Logger) einoAgenticModelConfigFactory {
		return func(context.Context, config.OpenAIConfig, einoModelMode) (model.AgenticModel, error) { return m, nil }
	}
	return func() { newEinoSingleModelFactory = old }
}
