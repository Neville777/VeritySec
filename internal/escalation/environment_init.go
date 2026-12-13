package escalation

import (
	"context"
	"fmt"
	"strings"

	"veritysec/internal/database"

	"go.uber.org/zap"
)

// DBEnvironmentInitializer implements EnvironmentInitializer using the database.
// It ensures every investigation starts with:
//  1. An effective policy (seeded from app defaults if none exists)
//  2. A durable objective derived from the user's reason
//  3. An initial work item under that objective
//
// All operations are idempotent: retries, model switches and reconnections
// never create duplicates.
type DBEnvironmentInitializer struct {
	DB             *database.DB
	PolicyDefaults database.DefaultPolicyDefaults
	Logger         *zap.Logger
}

func (i *DBEnvironmentInitializer) InitializeForInvestigation(ctx context.Context, environmentID, conversationID, reason, actor string) error {
	if i == nil || i.DB == nil {
		return nil
	}
	log := i.Logger
	if log == nil {
		log = zap.NewNop()
	}

	// 1. Ensure effective policy
	policy, err := i.DB.EnsureDefaultPolicy(environmentID, i.PolicyDefaults)
	if err != nil {
		log.Warn("environment init: policy failed", zap.String("env", environmentID), zap.Error(err))
		return fmt.Errorf("ensure policy: %w", err)
	}
	log.Info("environment initialized with policy",
		zap.String("env", environmentID),
		zap.Int("run_token_budget", policy.RunTokenBudget),
		zap.Int("version", policy.Version),
	)

	// 2. Ensure durable objective
	title := objectiveTitleFromReason(reason)
	obj, created, err := i.DB.EnsureObjectiveForConversation(environmentID, conversationID, title, reason, actor)
	if err != nil {
		log.Warn("environment init: objective failed", zap.String("env", environmentID), zap.Error(err))
		return fmt.Errorf("ensure objective: %w", err)
	}
	if created {
		log.Info("environment objective created",
			zap.String("env", environmentID),
			zap.String("objective_id", obj.ID),
			zap.String("title", obj.Title),
		)

		// 3. Create initial work item under the objective
		_, err = i.DB.CreateEnvironmentWorkItem(environmentID, database.CreateWorkItemInput{
			ObjectiveID: obj.ID,
			Title:       "Establish attack surface",
			Description: "Identify targets, perform reconnaissance, and map the application's exposed services and technologies.",
			Kind:        database.WorkKindInvestigation,
			Priority:    0,
		}, "system:init", conversationID)
		if err != nil {
			log.Warn("environment init: work item failed", zap.String("env", environmentID), zap.Error(err))
			return fmt.Errorf("create initial work item: %w", err)
		}
	}

	return nil
}

func objectiveTitleFromReason(reason string) string {
	reason = strings.TrimSpace(reason)
	if reason == "" || strings.EqualFold(reason, "Started by the user from the chat page") {
		return "Investigation"
	}
	if len(reason) > 120 {
		reason = reason[:120]
	}
	return reason
}
