package app

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/cloudwego/eino/schema"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"veritysec/internal/toolinstall"

	"veritysec/internal/agent"
	"veritysec/internal/artifactstream"
	"veritysec/internal/assessment"
	"veritysec/internal/audit"
	"veritysec/internal/authctx"
	"veritysec/internal/breachintel"
	"veritysec/internal/c2"
	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/delegation"
	"veritysec/internal/einomcp"
	"veritysec/internal/einoobserve"
	"veritysec/internal/email"
	"veritysec/internal/handler"
	"veritysec/internal/hitl"
	"veritysec/internal/investigation"
	"veritysec/internal/knowledge"
	"veritysec/internal/logger"
	"veritysec/internal/mcp"
	"veritysec/internal/mcp/builtin"
	"veritysec/internal/monitor"
	"veritysec/internal/multiagent"
	"veritysec/internal/robot"
	"veritysec/internal/security"
	"veritysec/internal/skillpackage"
	"veritysec/internal/storage"
	"veritysec/internal/toolguard"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"golang.org/x/net/http2"
)

// App is the application
type App struct {
	config             *config.Config
	logger             *logger.Logger
	router             *gin.Engine
	mcpServer          *mcp.Server
	externalMCPMgr     *mcp.ExternalMCPManager
	agent              *agent.Agent
	executor           *security.Executor
	db                 *database.DB
	knowledgeDB        *database.DB // Knowledge base database connection (if using a separate database)
	auth               *security.AuthManager
	knowledgeManager   *knowledge.Manager        // Knowledge base manager (for dynamic initialization)
	knowledgeRetriever *knowledge.Retriever      // Knowledge base retriever (for dynamic initialization)
	knowledgeIndexer   *knowledge.Indexer        // Knowledge base indexer (for dynamic initialization)
	knowledgeHandler   *handler.KnowledgeHandler // Knowledge base handler (for dynamic initialization)
	agentHandler       *handler.AgentHandler     // Agent handler (used to update the knowledge base manager)
	robotHandler       *handler.RobotHandler     // Robot handler (DingTalk/Lark/WeCom, etc.)
	robotMu            sync.Mutex                // protects the robot long-lived connection's cancel
	dingCancel         context.CancelFunc        // DingTalk Stream cancel function, used to restart on config changes
	larkCancel         context.CancelFunc        // Lark long-lived connection cancel function, used to restart on config changes
	wechatCancel       context.CancelFunc        // WeChat iLink long-polling cancel function
	telegramCancel     context.CancelFunc        // Telegram long-polling cancel function
	slackCancel        context.CancelFunc        // Slack Socket Mode cancel function
	discordCancel      context.CancelFunc        // Discord Gateway cancel function
	qqCancel           context.CancelFunc        // QQ WebSocket cancel function
	alertCancel        context.CancelFunc        // vulnerability alert persistent delivery worker
	workSweepCancel    context.CancelFunc        // expired work-lease sweeper
	workSweepDone      chan struct{}             // closed when the sweeper exits
	c2Manager          *c2.Manager               // C2 manager (nil when C2 is not enabled)
	artifacts          *artifactstream.Store     // durable environment artifact store
	c2Watchdog         *c2.SessionWatchdog       // C2 session watchdog
	c2WatchdogCancel   context.CancelFunc        // watchdog cancel function
	c2Handler          *handler.C2Handler        // C2 REST (synchronized with the Manager lifecycle)
	storageHandler     *handler.StorageHandler   // runtime space usage stats and garbage cleanup
	auditSvc           *audit.Service
	securityComponents *securityComponents
}

// New creates a new application
func New(cfg *config.Config, log *logger.Logger, configPath string) (*App, error) {
	toolGuard, err := toolguard.NewManager(cfg.EffectiveToolGuard())
	if err != nil {
		return nil, fmt.Errorf("initialize tool-call interception rules: %w", err)
	}
	if err := multiagent.InitADK(); err != nil {
		return nil, fmt.Errorf("initialize Eino ADK: %w", err)
	}

	gin.SetMode(gin.ReleaseMode)
	toolinstall.Init()
	// Same as gin.Default() but the access log skips GET /api/health probes (noise).
	router := gin.New()
	router.Use(gin.LoggerWithConfig(gin.LoggerConfig{SkipPaths: []string{"/api/health"}}), gin.Recovery())
	// Trust no proxy by default so rate limits key on the real connection IP, not a spoofable X-Forwarded-For.
	_ = router.SetTrustedProxies(nil)

	// CORS middleware — merge env CORS_ORIGINS with config
	corsOrigins := cfg.Server.CORSAllowedOrigins
	if envCORS := os.Getenv("CORS_ORIGINS"); envCORS != "" {
		for _, o := range strings.Split(envCORS, ",") {
			if o = strings.TrimSpace(o); o != "" {
				corsOrigins = append(corsOrigins, o)
			}
		}
	}
	router.Use(corsMiddleware(corsOrigins))

	// initialize database
	dbPath := cfg.Database.Path
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}

	var db *database.DB
	if database.IsPostgresMode() {
		var pgErr error
		db, pgErr = database.NewPostgresDB(log.Logger)
		if pgErr != nil {
			return nil, fmt.Errorf("failed to initialize postgres database: %w", pgErr)
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0755); err != nil {
			return nil, fmt.Errorf("failed to create database directory: %w", err)
		}
		var sqliteErr error
		db, sqliteErr = database.NewDB(dbPath, log.Logger)
		if sqliteErr != nil {
			return nil, fmt.Errorf("failed to initialize database: %w", sqliteErr)
		}
	}
	db.SetSecretKey(cfg.Security.SecretKey)
	db.SetEnvironmentPolicyDefaults(database.DefaultPolicyDefaults{
		RunTokenBudget: cfg.Agent.RunTokenBudget,
	})
	multiagent.ModelCallUsageSink = func(conversationID string, callIndex int, usage *schema.TokenUsage, manifestJSON string, costUSD *float64, info multiagent.ModelCallInfo) {
		model, provider := info.Model, info.Provider
		// Cost is decided once, now, with the pricing in effect at this moment, and stored with the call.
		callCost, recErr := multiagent.RecordModelCall(db, cfg.AI, conversationID, callIndex, usage, manifestJSON, costUSD, info)
		if recErr != nil {
			log.Logger.Warn("failed to record model call usage", zap.Error(recErr))
		}
		inputCap := cfg.Agent.MaxInputTokensPerCall
		if inputCap <= 0 {
			inputCap = cfg.OpenAI.MaxTotalTokens
		}
		cached := 0
		reasoning := 0
		prompt, completion, total := 0, 0, 0
		if usage != nil {
			prompt = usage.PromptTokens
			completion = usage.CompletionTokens
			total = usage.TotalTokens
			cached = usage.PromptTokenDetails.CachedTokens
			reasoning = usage.CompletionTokensDetails.ReasoningTokens
		}
		cost := 0.0
		if callCost.USD != nil {
			cost = *callCost.USD
		}
		var manifest struct {
			SystemChars      int            `json:"system_chars"`
			ToolDefChars     int            `json:"tool_def_chars"`
			ToolDefCount     int            `json:"tool_def_count"`
			ToolClassChars   map[string]int `json:"tool_class_chars"`
			ToolClassCounts  map[string]int `json:"tool_class_counts"`
			StaticToolCount  int            `json:"static_tool_count"`
			DynamicToolCount int            `json:"dynamic_tool_count"`
		}
		_ = json.Unmarshal([]byte(manifestJSON), &manifest)
		systemTokensEst := (manifest.SystemChars + 3) / 4
		toolSchemaTokensEst := (manifest.ToolDefChars + 3) / 4
		conversationTokensEst := prompt - systemTokensEst - toolSchemaTokensEst
		if conversationTokensEst < 0 {
			conversationTokensEst = 0
		}
		log.Logger.Info("model call usage",
			zap.String("conversation_id", conversationID),
			zap.Int("call_index", callIndex),
			zap.String("model", model),
			zap.String("provider", provider),
			zap.String("channel_id", info.ChannelID),
			zap.String("cost_source", callCost.Source),
			zap.Int("prompt_tokens", prompt),
			zap.Int("cached_input_tokens", cached),
			zap.Int("completion_tokens", completion),
			zap.Int("reasoning_tokens", reasoning),
			zap.Int("total_tokens", total),
			zap.Int("input_cap_tokens", inputCap),
			zap.Bool("over_input_cap", inputCap > 0 && prompt > inputCap),
			zap.Int("system_tokens_est", systemTokensEst),
			zap.Int("tool_schema_tokens_est", toolSchemaTokensEst),
			zap.Int("tool_schema_count", manifest.ToolDefCount),
			zap.Int("tool_schema_static_count", manifest.StaticToolCount),
			zap.Int("tool_schema_dynamic_count", manifest.DynamicToolCount),
			zap.Any("tool_schema_class_chars", manifest.ToolClassChars),
			zap.Any("tool_schema_class_counts", manifest.ToolClassCounts),
			zap.Int("conversation_tokens_est", conversationTokensEst),
			zap.Float64("cost_usd", cost),
			zap.String("context_manifest", manifestJSON),
		)
		_ = db.RecordInvestigationUsage(conversationID, prompt, completion, cached, total, cost)
	}

	// auth manager (mount RBAC after database init)
	authManager := security.NewAuthManager(cfg.Auth.SessionDurationHours)
	if err := authManager.AttachRBACStore(db); err != nil {
		return nil, fmt.Errorf("failed to initialize RBAC: %w", err)
	}
	for platform, userID := range cfg.Robots.ServiceAccountUserIDs() {
		user, userErr := db.GetRBACUserByID(userID)
		if userErr != nil || !user.Enabled {
			return nil, fmt.Errorf("robots.%s.auth.service_user_id must point to an enabled RBAC user", platform)
		}
	}

	startOpenRouterKeyPoller(db, func() config.AIConfig { return cfg.AI }, log.Logger)

	auditSvc := audit.NewService(db, cfg, log.Logger)
	audit.RegisterConversationCreateHook(auditSvc)
	einomcp.SetScopeAuditSink(auditSvc.RecordSystem)
	multiagent.SetConversationStageResolver(func(conversationID string) string {
		eid, err := db.ConversationEngagementID(conversationID)
		if err != nil || strings.TrimSpace(eid) == "" {
			return ""
		}
		stages, err := db.ListAssessmentStages(eid)
		if err != nil {
			return ""
		}
		if cur := database.CurrentStage(stages); cur != nil {
			return cur.Stage
		}
		return ""
	})
	auditSvc.PurgeExpired()
	audit.StartRetentionLoop(auditSvc, log.Logger)
	if err := db.PurgeWorkflowPackageLifecycle(time.Now().UTC()); err != nil {
		log.Logger.Warn("failed to clean up expired workflow package records", zap.Error(err))
	}
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for range ticker.C {
			if err := db.PurgeWorkflowPackageLifecycle(time.Now().UTC()); err != nil {
				log.Logger.Warn("failed to clean up expired workflow package records", zap.Error(err))
			}
		}
	}()

	monitorRetention := monitor.NewService(db, cfg, log.Logger)
	monitorRetention.PurgeExpired()
	monitor.StartRetentionLoop(monitorRetention, log.Logger)

	if err := handler.NewHITLManager(db, log.Logger).EnsureSchema(); err != nil {
		log.Logger.Warn("failed to initialize HITL tables", zap.Error(err))
	}
	hitlRetention := hitl.NewService(db, cfg, log.Logger)
	hitlRetention.PurgeExpired()
	hitl.StartRetentionLoop(hitlRetention, log.Logger)

	// create MCP server (with database persistence)
	mcpServer := mcp.NewServerWithStorage(log.Logger, db)
	mcpServer.SetToolAuthorizer(chainToolAuthorizers(mcpToolAuthorizer(db), mcpScopeAuthorizer(db, cfg)))
	mcpServer.SetToolCompletionHook(func(ctx context.Context, executionID, status string) {
		// Release the concurrency slot even when the tool failed or was
		// cancelled; the usage reservation is reconciled by the run runtime.
		db.ReleaseEnvironmentReservationsForExecution(executionID)
	})
	mcpServer.SetToolGuard(toolGuard)
	mcpServer.ConfigureHTTPToolCallTimeoutFromAgentMinutes(cfg.Agent.ToolTimeoutMinutes)
	mcpServer.ConfigureToolWaitTimeoutSeconds(cfg.Agent.ToolWaitTimeoutSeconds)
	mcpServer.ConfigureToolResultMaxBytes(cfg.MultiAgent.EinoMiddleware.ReductionMaxLengthForTruncEffective())
	mcpServer.ConfigureToolResultSpillRoot(cfg.MultiAgent.EinoMiddleware.ReductionRootDir)

	// create security tool executor
	executor := security.NewExecutor(&cfg.Security, mcpServer, log.Logger)
	executor.SetShellNoOutputTimeoutSeconds(cfg.Agent.ShellNoOutputTimeoutSeconds)
	executor.SetToolOutputMaxBytes(cfg.MultiAgent.EinoMiddleware.ReductionMaxLengthForTruncEffective())
	executor.SetToolOutputSpillRoot(cfg.MultiAgent.EinoMiddleware.ReductionRootDir)
	executor.SetWorkspaceBase(cfg.Agent.WorkspaceRootDir)
	executor.SetToolExecution(cfg.ToolExecution, filepath.Dir(cfg.Database.Path))
	executor.SetSandboxBroker(cfg.Sandbox.Broker)
	executor.SetEgressObserver(environmentEgressObserver(db, log.Logger))
	artifactRoot := strings.TrimSpace(cfg.Agent.EnvironmentArtifactsDir)
	if artifactRoot == "" {
		artifactRoot = filepath.Join(filepath.Dir(dbPath), "environment_artifacts")
	}
	artifactSync := time.Duration(cfg.Agent.EnvironmentArtifactSyncSeconds) * time.Second
	if artifactSync <= 0 {
		artifactSync = time.Second
	}
	artifactEncryption, encryptionErr := artifactEncryptionFromConfig(cfg.Agent)
	if encryptionErr != nil {
		log.Logger.Warn("artifact encryption configuration is incomplete", zap.Error(encryptionErr))
	}
	artifactStore := artifactstream.New(db, artifactstream.Config{
		Root:            artifactRoot,
		MaxBytes:        cfg.Agent.EnvironmentArtifactMaxBytes,
		SyncInterval:    artifactSync,
		ChunkBytes:      cfg.Agent.EnvironmentArtifactChunkBytes,
		RetainChunks:    cfg.Agent.EnvironmentArtifactRetainChunks,
		ProcessMaxBytes: cfg.Agent.EnvironmentArtifactProcessMaxBytes,
		Encryption:      artifactEncryption,
	}, log.Logger)
	if recovered, failed, err := artifactStore.Recover(context.Background()); err != nil {
		log.Logger.Warn("failed to recover streamed environment artifacts", zap.Error(err))
	} else if recovered > 0 || failed > 0 {
		log.Logger.Info("recovered streamed environment artifacts", zap.Int("partial", recovered), zap.Int("failed", failed))
	}
	go artifactStore.RunProcessor(context.Background())
	executor.SetDurableOutputFactory(artifactStore.NewSink)
	executor.SetArtifactIngester(artifactStore.IngestFile)

	// register tools
	executor.RegisterTools(mcpServer)

	// register vulnerability recording tools
	registerVulnerabilityTools(mcpServer, db, log.Logger)
	registerInvestigationTools(mcpServer, db)
	registerEnvironmentTools(mcpServer, db)
	registerHypothesisTools(mcpServer, db, log.Logger)
	registerAssetTools(mcpServer, db, log.Logger)
	registerProjectFactTools(mcpServer, db, cfg, log.Logger)
	registerVisionTools(mcpServer, cfg, log.Logger)
	registerKnowledgeGraphTools(mcpServer, db, log.Logger)
	registerMethodologyTools(mcpServer, db, log.Logger)

	// create external MCP manager (uses the same storage as the internal MCP server)
	externalMCPMgr := mcp.NewExternalMCPManagerWithStorage(log.Logger, db)
	externalMCPMgr.SetToolAuthorizer(externalMCPToolAuthorizer(db))
	externalMCPMgr.SetToolGuard(toolGuard)
	externalMCPMgr.ConfigureToolWaitTimeoutSeconds(cfg.Agent.ToolWaitTimeoutSeconds)
	externalMCPMgr.ConfigureToolResultMaxBytes(cfg.MultiAgent.EinoMiddleware.ReductionMaxLengthForTruncEffective())
	externalMCPMgr.ConfigureToolResultSpillRoot(cfg.MultiAgent.EinoMiddleware.ReductionRootDir)
	externalMCPMgr.ConfigureResilience(mcp.ExternalMCPResilienceConfig{
		MaxConcurrentPerServer:  cfg.Agent.ExternalMCPMaxConcurrentPerServer,
		MaxConcurrentTotal:      cfg.Agent.ExternalMCPMaxConcurrentTotal,
		CircuitFailureThreshold: cfg.Agent.ExternalMCPCircuitFailureThreshold,
		CircuitCooldown:         time.Duration(cfg.Agent.ExternalMCPCircuitCooldownSeconds) * time.Second,
	})
	mcp.RegisterExecutionControlTools(mcpServer, externalMCPMgr)
	if cfg.ExternalMCP.Servers != nil {
		externalMCPMgr.LoadConfigs(&cfg.ExternalMCP)
		// start all enabled external MCP clients
		externalMCPMgr.StartAllEnabled()
	}

	execReconciler := monitor.NewExecutionReconciler(db, mcpServer, externalMCPMgr, log.Logger)
	execReconciler.ReconcileOnStartup()
	monitor.StartStaleRunningReconcileLoop(execReconciler, log.Logger)

	// Reconcile investigation plan steps that were left in running state by a previous crash.
	// This runs after the tool execution reconciler so execution statuses are already up to date.
	go func() {
		invIDs, err := db.ListInvestigationIDsWithRunningSteps()
		if err != nil {
			log.Logger.Warn("startup: failed to list investigations with running steps", zap.Error(err))
			return
		}
		total := 0
		orphaned := 0
		for _, id := range invIDs {
			// First reset orphaned claims (claimed but never dispatched — crash before dispatch).
			n2, err := db.ReconcileOrphanedClaims(id, 60)
			if err != nil {
				log.Logger.Warn("startup: failed to reconcile orphaned claims",
					zap.String("investigation_id", id), zap.Error(err))
			} else {
				orphaned += n2
			}
			// Then reconcile steps whose executions have finished (crash after dispatch).
			n, err := db.ReconcileRunningSteps(id)
			if err != nil {
				log.Logger.Warn("startup: failed to reconcile investigation plan steps",
					zap.String("investigation_id", id), zap.Error(err))
				continue
			}
			total += n
		}
		if total > 0 || orphaned > 0 {
			log.Logger.Info("startup: investigation plan step recovery complete",
				zap.Int("investigations", len(invIDs)),
				zap.Int("steps_reconciled", total),
				zap.Int("orphaned_claims_reset", orphaned))
		}
	}()

	secComps := initSecurityComponents(db, log.Logger)

	// create Agent
	maxIterations := cfg.Agent.MaxIterations
	if maxIterations <= 0 {
		maxIterations = 30 // default value
	}
	agent := agent.NewAgent(&cfg.OpenAI, &cfg.Agent, mcpServer, externalMCPMgr, log.Logger, maxIterations)
	agent.SetExternalToolResultSink(func(ctx context.Context, toolName, executionID, content string) {
		if strings.TrimSpace(content) == "" {
			return
		}
		if err := artifactStore.CaptureBytes(ctx, "mcp:"+toolName, "external mcp: "+toolName, []byte(content)); err != nil {
			log.Logger.Warn("external MCP result capture failed", zap.String("tool", toolName), zap.String("executionId", executionID), zap.Error(err))
		}
	})
	agent.UpdateToolDescriptionMode(cfg.Security.ToolDescriptionMode)

	// initialize the knowledge base module (if enabled)
	var knowledgeManager *knowledge.Manager
	var knowledgeRetriever *knowledge.Retriever
	var knowledgeIndexer *knowledge.Indexer
	var knowledgeHandler *handler.KnowledgeHandler

	var knowledgeDBConn *database.DB
	log.Logger.Debug("check knowledge base configuration", zap.Bool("enabled", cfg.Knowledge.Enabled))
	if cfg.Knowledge.Enabled {
		// determine the knowledge base database path
		knowledgeDBPath := cfg.Database.KnowledgeDBPath
		var knowledgeDB *sql.DB

		if knowledgeDBPath != "" {
			// use a separate knowledge base database
			// ensure the directory exists
			if err := os.MkdirAll(filepath.Dir(knowledgeDBPath), 0755); err != nil {
				return nil, fmt.Errorf("failed to create knowledge base database directory: %w", err)
			}

			var err error
			knowledgeDBConn, err = database.NewKnowledgeDB(knowledgeDBPath, log.Logger)
			if err != nil {
				return nil, fmt.Errorf("failed to initialize knowledge base database: %w", err)
			}
			knowledgeDB = knowledgeDBConn.DB
			log.Logger.Info("use a separate knowledge base database", zap.String("path", knowledgeDBPath))
		} else {
			// backward compatibility: use the conversation database
			knowledgeDB = db.DB
			log.Logger.Info("storing knowledge base data in the conversation database (recommend configuring knowledge_db_path to separate the data)")
		}

		// create knowledge base manager
		knowledgeManager = knowledge.NewManager(knowledgeDB, cfg.Knowledge.BasePath, log.Logger)

		// create embedder
		// use the OpenAI config's API key (if not specified in the knowledge base config)
		if cfg.Knowledge.Embedding.APIKey == "" {
			cfg.Knowledge.Embedding.APIKey = cfg.OpenAI.APIKey
		}
		if cfg.Knowledge.Embedding.BaseURL == "" {
			cfg.Knowledge.Embedding.BaseURL = cfg.OpenAI.BaseURL
		}

		embedder, err := knowledge.NewEmbedder(context.Background(), &cfg.Knowledge, &cfg.OpenAI, log.Logger)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize knowledge base embedder: %w", err)
		}

		// create retriever (Eino MultiQuery + reranking pipeline)
		retrievalConfig := knowledge.RetrievalConfigFromYAML(cfg.Knowledge.Retrieval)
		knowledgeRetriever = knowledge.NewRetriever(knowledgeDB, embedder, retrievalConfig, log.Logger)
		if err := knowledge.WireRetrieverPipeline(context.Background(), knowledgeRetriever, &cfg.OpenAI); err != nil {
			return nil, fmt.Errorf("failed to initialize knowledge base retrieval pipeline: %w", err)
		}

		// create indexer (Eino Compose chain)
		knowledgeIndexer, err = knowledge.NewIndexer(context.Background(), knowledgeDB, embedder, log.Logger, &cfg.Knowledge)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize knowledge base indexer: %w", err)
		}

		// register the knowledge retrieval tool with the MCP server
		knowledge.RegisterKnowledgeTool(mcpServer, knowledgeRetriever, knowledgeManager, log.Logger)

		// create knowledge base API handler
		knowledgeHandler = handler.NewKnowledgeHandler(knowledgeManager, knowledgeRetriever, knowledgeIndexer, db, log.Logger)
		knowledgeHandler.SetAudit(auditSvc)
		log.Logger.Info("knowledge base module initialization complete", zap.Bool("handler_created", knowledgeHandler != nil))

		// scan the knowledge base and build the index (async)
		go func() {
			itemsToIndex, err := knowledgeManager.ScanKnowledgeBase()
			if err != nil {
				log.Logger.Warn("failed to scan knowledge base", zap.Error(err))
				return
			}

			// check whether an index already exists
			hasIndex, err := knowledgeIndexer.HasIndex()
			if err != nil {
				log.Logger.Warn("failed to check index status", zap.Error(err))
				return
			}

			if hasIndex {
				// if an index already exists, only index newly added or updated items
				if len(itemsToIndex) > 0 {
					log.Logger.Info("detected an existing knowledge base index, starting incremental indexing", zap.Int("count", len(itemsToIndex)))
					ctx := context.Background()
					consecutiveFailures := 0
					var firstFailureItemID string
					var firstFailureError error
					failedCount := 0

					for _, itemID := range itemsToIndex {
						if err := knowledgeIndexer.IndexItem(ctx, itemID); err != nil {
							failedCount++
							consecutiveFailures++

							if consecutiveFailures == 1 {
								firstFailureItemID = itemID
								firstFailureError = err
								log.Logger.Warn("failed to index knowledge item", zap.String("itemId", itemID), zap.Error(err))
							}

							// if 2 consecutive failures occur, stop incremental indexing immediately
							if consecutiveFailures >= 2 {
								log.Logger.Error("too many consecutive indexing failures, stopping incremental indexing immediately",
									zap.Int("consecutiveFailures", consecutiveFailures),
									zap.Int("totalItems", len(itemsToIndex)),
									zap.String("firstFailureItemId", firstFailureItemID),
									zap.Error(firstFailureError),
								)
								break
							}
							continue
						}

						// reset the consecutive-failure count on success
						if consecutiveFailures > 0 {
							consecutiveFailures = 0
							firstFailureItemID = ""
							firstFailureError = nil
						}
					}
					log.Logger.Info("incremental indexing complete", zap.Int("totalItems", len(itemsToIndex)), zap.Int("failedCount", failedCount))
				} else {
					log.Logger.Info("detected an existing knowledge base index; no new or updated items need indexing")
				}
				return
			}

			// cold start: only build the index for knowledge items that have no vector yet (same semantics as IndexMissing)
			log.Logger.Info("no knowledge base index detected, starting automatic index build")
			ctx := context.Background()
			if err := knowledgeIndexer.IndexMissing(ctx); err != nil {
				log.Logger.Warn("failed to automatically build the knowledge base index", zap.Error(err))
			}
		}()
	}

	// The config file path must be passed in by the entry point (consistent with the -config flag). Do not use os.Args[1] again, otherwise `./veritysec --https` would treat --https as the path.
	configPath = strings.TrimSpace(configPath)
	if configPath == "" {
		configPath = "config.yaml"
	}

	skillsDir := skillpackage.SkillsRootFromConfig(cfg.SkillsDir, configPath)
	log.Logger.Debug("Skills directory (Eino ADK skill middleware + web management API)", zap.String("skillsDir", skillsDir))
	configDir := filepath.Dir(configPath)
	plantaskRel := strings.TrimSpace(cfg.MultiAgent.EinoMiddleware.PlantaskRelDir)
	if plantaskRel == "" {
		plantaskRel = ".eino/plantask"
	}
	plantaskBase := filepath.Join(skillsDir, plantaskRel)
	// Match eino_adk_run_loop: checkpoint_dir is used as configured (relative to process CWD when not absolute).
	checkpointBase := strings.TrimSpace(cfg.MultiAgent.EinoMiddleware.CheckpointDir)
	reductionRoot := strings.TrimSpace(cfg.MultiAgent.EinoMiddleware.ReductionRootDir)
	workspaceRoot := strings.TrimSpace(cfg.Agent.WorkspaceRootDir)
	db.SetEinoConversationDirs(plantaskBase, checkpointBase, reductionRoot, workspaceRoot)

	// Runtime space garbage cleanup: the root directory always reuses the same resolved values from above,
	// to avoid re-deriving them inside the storage package and causing the "cleaned directory" to differ from the "actually written directory".
	workspaceRootDir := strings.TrimSpace(workspaceRoot)
	if workspaceRootDir == "" {
		workspaceRootDir = filepath.Join("tmp", "workspace")
	}
	reductionRootDir := strings.TrimSpace(reductionRoot)
	if reductionRootDir == "" {
		reductionRootDir = filepath.Join("tmp", "reduction")
	}
	diagnosticLogDir := strings.TrimSpace(cfg.Log.DiagnosticDir)
	if diagnosticLogDir == "" {
		diagnosticLogDir = "log"
	}
	// chat_uploads and tmp/c2 are currently both fixed paths relative to the process's working directory
	// (see handler.chatUploadsRootDirName and c2.NewManager in app/c2_lifecycle.go).
	chatUploadsRoot := "chat_uploads"
	c2Root := filepath.Join("tmp", "c2")
	// Have DeleteConversation also delete uploaded attachments: its chat_upload_artifacts rows are already
	// removed by ON DELETE CASCADE, but previously the files on disk would be left behind permanently.
	db.SetChatUploadsDir(chatUploadsRoot)
	storageCleaner := storage.NewCleaner(storage.Options{
		Config: cfg,
		Paths: storage.Paths{
			Workspace:            workspaceRootDir,
			Reduction:            reductionRootDir,
			ConversationArtifact: db.ConversationArtifactsBaseDir(),
			Plantask:             plantaskBase,
			C2:                   c2Root,
			ChatUploads:          chatUploadsRoot,
			WorkflowCheckpoints:  filepath.Join(filepath.Dir(dbPath), "workflow-checkpoints"),
			DiagnosticLogs:       diagnosticLogDir,
		},
		Activity: db,
		Logger:   log.Logger,
	})
	storageService := storage.NewService(storageCleaner, cfg, log.Logger)
	storage.StartRetentionLoop(storageService, log.Logger)
	storageHandler := handler.NewStorageHandler(storageCleaner, cfg, log.Logger)
	storageHandler.SetAudit(auditSvc)

	agent.SetPromptBaseDir(configDir)

	agentsDir := cfg.AgentsDir
	if agentsDir == "" {
		agentsDir = "agents"
	}
	if !filepath.IsAbs(agentsDir) {
		agentsDir = filepath.Join(configDir, agentsDir)
	}
	if err := os.MkdirAll(agentsDir, 0755); err != nil {
		log.Logger.Warn("failed to create the agents directory", zap.String("path", agentsDir), zap.Error(err))
	}
	markdownAgentsHandler := handler.NewMarkdownAgentsHandler(agentsDir)
	markdownAgentsHandler.SetAudit(auditSvc)
	log.Logger.Debug("multi-agent Markdown sub-agent directory", zap.String("agentsDir", agentsDir))

	// create handlers
	agentHandler := handler.NewAgentHandler(agent, db, cfg, log.Logger)
	SetInvestigationCompletionHook(func(conversationID string) {
		if agentHandler != nil && agentHandler.TaskManager() != nil {
			_, _ = agentHandler.TaskManager().CancelTask(conversationID, handler.ErrTaskCancelled)
		}
	})
	agentHandler.SetAudit(auditSvc)
	agentHandler.SetAgentsMarkdownDir(agentsDir)
	// if the knowledge base is enabled, set the knowledge base manager on the AgentHandler so retrieval logs can be recorded
	if knowledgeManager != nil {
		agentHandler.SetKnowledgeManager(knowledgeManager)
	}
	monitorHandler := handler.NewMonitorHandler(mcpServer, executor, db, log.Logger)
	monitorHandler.SetAudit(auditSvc)
	monitorHandler.SetMonitorRetention(monitorRetention)
	monitorHandler.SetExternalMCPManager(externalMCPMgr) // set the external MCP manager so external MCP execution records can be retrieved
	monitorHandler.SetTaskManager(agentHandler.TaskManager())
	monitorHandler.SetAgentHandler(agentHandler)
	notificationHandler := handler.NewNotificationHandler(db, agentHandler, log.Logger)
	authHandler := handler.NewAuthHandler(authManager, cfg, configPath, log.Logger)
	authHandler.SetAudit(auditSvc)
	attackChainHandler := handler.NewAttackChainHandler(db, &cfg.OpenAI, log.Logger)
	attackChainHandler.SetConfig(cfg)
	vulnerabilityHandler := handler.NewVulnerabilityHandler(db, log.Logger)
	investigationHandler := handler.NewInvestigationHandler(db, &cfg.OpenAI, log.Logger)
	investigationHandler.SetConfig(cfg)
	investigationHandler.SetDispatcher(&investigation.MCPDispatcher{Server: mcpServer, DB: db, Logger: log.Logger})
	vulnerabilityHandler.SetTaskStateProvider(agentHandler)
	vulnerabilityHandler.SetVerifier(&database.EvidenceStore{Root: filepath.Join(filepath.Dir(dbPath), "evidence")}, cfg)
	assetHandler := handler.NewAssetHandler(db, log.Logger)
	projectHandler := handler.NewProjectHandler(db, log.Logger)
	projectHandler.SetArtifactStore(artifactStore)
	engagementHandler := handler.NewEngagementHandler(db, filepath.Join(filepath.Dir(dbPath), "evidence"), log.Logger)
	engagementHandler.SetRetention(func() int { return cfg.Evidence.RetentionDaysEffective() })
	engagementHandler.SetAudit(auditSvc)
	engagementHandler.SetLiveUsageAIConfig(func() config.AIConfig { return cfg.AI })
	engagementHandler.SetApprovalTTL(cfg.MultiAgent.EinoMiddleware.EngagementApprovalTTLEffective())
	engagementHandler.SetNarrativeModel(cfg)
	assessmentRegistry := assessment.NewRegistry()
	assessmentsDir := filepath.Join(configDir, "assessments")
	if err := assessmentRegistry.LoadDir(assessmentsDir); err != nil {
		log.Logger.Warn("failed to load assessment domains", zap.String("dir", assessmentsDir), zap.Error(err))
	} else {
		log.Logger.Info("assessment domains loaded", zap.Int("count", assessmentRegistry.DomainCount()))
	}
	assessmentIntelHandler := handler.NewAssessmentIntelligenceHandler(assessmentRegistry)
	academyHandler := handler.NewAcademyHandler(db, log.Logger)
	academyHandler.SetAudit(auditSvc)
	labService := handler.NewLabService(db, log.Logger, "data/academy-evidence")
	academyHandler.SetLabService(labService)
	runHandler := handler.NewRunHandler(db, log.Logger)
	rbacHandler := handler.NewRBACHandler(db, log.Logger)
	rbacHandler.SetAudit(auditSvc)
	rbacHandler.SetAuthManager(authManager)
	emailSvc := email.NewService(cfg.Email.ResendAPIKey, cfg.Email.FromAddress, "VeritySec", cfg.Email.AppURL)
	rbacHandler.SetEmailService(emailSvc)

	byokHandler := handler.NewBYOKHandler(db, log.Logger, cfg.Security.SecretKey)
	agentHandler.SetBYOKHandler(byokHandler)
	accessReqHandler := handler.NewAccessRequestHandler(db, log.Logger)
	accessReqHandler.SetAudit(auditSvc)
	accessReqHandler.SetEmailService(emailSvc)

	mitreHandler := handler.NewMitreAttackHandler(db, log.Logger)
	mitreHandler.SeedTechniques()
	owaspHandler := handler.NewOWASPTestHandler(db, log.Logger)
	owaspHandler.SeedTestCases()
	scopeGateHandler := handler.NewScopeGateHandler(db, log.Logger)
	cveFeedHandler := handler.NewCVEFeedHandler(db, log.Logger)
	cveFeedHandler.StartBackgroundRefresh(4 * time.Hour)

	breachIntelStore := breachintel.NewStore(db)
	breachintel.RegisterTools(mcpServer, breachIntelStore, log.Logger)
	breachIntelFeedHandler := breachintel.NewFeedHandler(breachIntelStore, log.Logger)
	breachIntelFeedHandler.StartBackgroundRefresh(6 * time.Hour)

	pocHandler := handler.NewPoCValidationHandler(db, log.Logger)
	knowledgeGraphHandler := handler.NewKnowledgeGraphHandler(db, log.Logger)
	cicdHandler := handler.NewCICDHandler(db, log.Logger)
	autofixHandler := handler.NewAutofixHandler(db, log.Logger)
	goalHandler := handler.NewAutonomousGoalHandler(db, log.Logger)

	workflowHandler := handler.NewWorkflowHandler(db, log.Logger)
	workflowHandler.SetAudit(auditSvc)
	workflowHandler.SetRuntime(agent, cfg)
	vulnerabilityHandler.SetAudit(auditSvc)
	webshellHandler := handler.NewWebShellHandler(log.Logger, db)
	webshellHandler.SetArtifactStore(artifactStore)
	webshellHandler.SetAudit(auditSvc)
	chatUploadsHandler := handler.NewChatUploadsHandler(log.Logger, db)
	chatUploadsHandler.SetAudit(auditSvc)
	registerWebshellTools(mcpServer, db, webshellHandler, log.Logger)
	registerWebshellManagementTools(mcpServer, db, webshellHandler, log.Logger)
	registerToolInstallTools(mcpServer)
	registerEngagementStageTools(mcpServer, db, auditSvc)
	registerAssessmentTools(mcpServer, assessmentRegistry)
	evidenceRoot := filepath.Join(filepath.Dir(dbPath), "evidence")
	registerReadEvidenceTool(mcpServer, db, evidenceRoot)
	registerQueryExecutionResultTool(mcpServer, db, evidenceRoot)
	registerPublishFileTool(mcpServer, db, auditSvc, cfg)
	captureWebToolOutput := func(ctx context.Context, toolName, title string, data []byte) {
		if err := artifactStore.CaptureBytes(ctx, toolName, title, data); err != nil {
			log.Logger.Warn("web tool result capture failed", zap.String("tool", toolName), zap.Error(err))
		}
	}
	registerWebTools(mcpServer, getWebSearchStore(), captureWebToolOutput)
	configHandler := handler.NewConfigHandler(configPath, cfg, mcpServer, executor, agent, attackChainHandler, externalMCPMgr, log.Logger)
	configHandler.SetDB(db)
	configHandler.SetModelWorkloadBuilder(newModelWorkloadBuilder(agent))
	configHandler.SetToolGuard(toolGuard)
	configHandler.SetAudit(auditSvc)
	agentHandler.SetHitlToolWhitelistSaver(configHandler)
	agentHandler.SetHitlAuditStrategySaver(configHandler)
	agentHandler.SetHitlDefaultReviewerSaver(configHandler)
	externalMCPHandler := handler.NewExternalMCPHandler(externalMCPMgr, cfg, configPath, log.Logger)
	externalMCPHandler.SetAudit(auditSvc)
	roleHandler := handler.NewRoleHandler(cfg, configPath, log.Logger)
	roleHandler.SetDB(db)
	roleHandler.SetAudit(auditSvc)
	skillsHandler := handler.NewSkillsHandler(cfg, configPath, log.Logger)
	skillsHandler.SetAudit(auditSvc)
	fofaHandler := handler.NewFofaHandler(cfg, log.Logger)
	terminalHandler := handler.NewTerminalHandler(log.Logger)
	if db != nil {
		skillsHandler.SetDB(db) // set the database connection so call statistics can be retrieved
	}

	// ============================================================================
	// initialize the C2 module (can be disabled via config to save local deployment resources)
	// ============================================================================
	c2Manager, c2Watchdog, watchdogCancel := setupC2Runtime(cfg, db, agentHandler, artifactStore, log.Logger)
	if c2Manager != nil {
		registerC2Tools(mcpServer, c2Manager, log.Logger, cfg.Server.Port)
	}
	c2Handler := handler.NewC2Handler(c2Manager, log.Logger)
	c2Handler.SetAudit(auditSvc)

	// create OpenAPI handler
	conversationHandler := handler.NewConversationHandler(db, log.Logger)
	escalator := configHandler.NewEscalator(db, auditSvc)
	agentHandler.SetEscalator(escalator)
	conversationHandler.SetEscalator(escalator)
	// Model switching: channel lookup, per-user permission and the cached (never probed) readiness verdicts.
	channelCatalog := handler.NewChannelCatalog(func() *config.Config { return cfg }, configHandler, nil, byokHandler)
	agentHandler.SetChannelCatalog(channelCatalog)
	// Selective delegation between AI participants: the model proposes (delegate_task), the server decides.
	agentHandler.SetDelegationEvidenceRoot(evidenceRoot)
	delegation.RegisterOn(mcpServer, agentHandler.DelegationService())
	SetDelegationApprovalOwner(func(ctx context.Context, args map[string]interface{}) delegation.Asker {
		return agentHandler.DelegationService().ApprovalOwner(ctx, args, false)
	})
	if n := db.RecoverOrphanedDelegations(); n > 0 {
		log.Logger.Info("cancelled delegations interrupted by a restart", zap.Int("count", n))
	}
	conversationHandler.SetChannelCatalog(channelCatalog)
	conversationHandler.SetAudit(auditSvc)
	conversationHandler.SetTaskStopper(agentHandler)
	conversationHandler.SetTaskStateProvider(agentHandler)
	auditHandler := handler.NewAuditHandler(db, auditSvc, log.Logger)
	robotHandler := handler.NewRobotHandler(cfg, db, agentHandler, log.Logger)
	robotHandler.SetAudit(auditSvc)
	db.SetVulnerabilityCreatedHook(robotHandler.NotifyNewVulnerability)
	openAPIHandler := handler.NewOpenAPIHandler(db, log.Logger, conversationHandler, agentHandler)

	// create the App instance (some fields are filled in later)
	app := &App{
		config:             cfg,
		logger:             log,
		router:             router,
		mcpServer:          mcpServer,
		externalMCPMgr:     externalMCPMgr,
		agent:              agent,
		executor:           executor,
		db:                 db,
		knowledgeDB:        knowledgeDBConn,
		auth:               authManager,
		knowledgeManager:   knowledgeManager,
		knowledgeRetriever: knowledgeRetriever,
		knowledgeIndexer:   knowledgeIndexer,
		knowledgeHandler:   knowledgeHandler,
		agentHandler:       agentHandler,
		robotHandler:       robotHandler,
		c2Manager:          c2Manager,
		artifacts:          artifactStore,
		c2Watchdog:         c2Watchdog,
		c2WatchdogCancel:   watchdogCancel,
		c2Handler:          c2Handler,
		storageHandler:     storageHandler,
		auditSvc:           auditSvc,
		securityComponents: secComps,
	}
	// Lark/DingTalk long-lived connections (no public network needed); started in the background when enabled; later restarted via RestartRobotConnections when the frontend applies config changes
	app.startRobotConnections()
	alertCtx, alertCancel := context.WithCancel(context.Background())
	app.alertCancel = alertCancel
	go robotHandler.RunVulnerabilityAlertWorker(alertCtx)
	app.startWorkLeaseSweeper()

	// set the vulnerability tool registrar (built-in tool, must be set)
	vulnerabilityRegistrar := func() error {
		registerVulnerabilityTools(mcpServer, db, log.Logger)
		registerInvestigationTools(mcpServer, db)
		registerEnvironmentTools(mcpServer, db)
		registerHypothesisTools(mcpServer, db, log.Logger)
		registerAssetTools(mcpServer, db, log.Logger)
		registerProjectFactTools(mcpServer, db, cfg, log.Logger)
		registerVisionTools(mcpServer, cfg, log.Logger)
		registerKnowledgeGraphTools(mcpServer, db, log.Logger)
		registerMethodologyTools(mcpServer, db, log.Logger)
		return nil
	}
	configHandler.SetVulnerabilityToolRegistrar(vulnerabilityRegistrar)

	// set the WebShell tool registrar (re-registered on ApplyConfig)
	webshellRegistrar := func() error {
		registerWebshellTools(mcpServer, db, webshellHandler, log.Logger)
		registerWebshellManagementTools(mcpServer, db, webshellHandler, log.Logger)
		registerToolInstallTools(mcpServer)
		registerEngagementStageTools(mcpServer, db, auditSvc)
		registerReadEvidenceTool(mcpServer, db, filepath.Join(filepath.Dir(dbPath), "evidence"))
		registerQueryExecutionResultTool(mcpServer, db, filepath.Join(filepath.Dir(dbPath), "evidence"))
		registerPublishFileTool(mcpServer, db, auditSvc, cfg)
		delegation.RegisterOn(mcpServer, agentHandler.DelegationService())
		SetDelegationApprovalOwner(func(ctx context.Context, args map[string]interface{}) delegation.Asker {
			return agentHandler.DelegationService().ApprovalOwner(ctx, args, false)
		})
		registerWebTools(mcpServer, getWebSearchStore(), captureWebToolOutput)
		return nil
	}
	configHandler.SetWebshellToolRegistrar(webshellRegistrar)

	// Skills are provided by the Eino ADK skill middleware (multi-agent); the MCP-style skill tools are not registered here
	configHandler.SetSkillsToolRegistrar(func() error { return nil })

	handler.RegisterBatchTaskMCPTools(mcpServer, agentHandler, log.Logger)
	batchTaskToolRegistrar := func() error {
		handler.RegisterBatchTaskMCPTools(mcpServer, agentHandler, log.Logger)
		return nil
	}
	configHandler.SetBatchTaskToolRegistrar(batchTaskToolRegistrar)

	// set the knowledge base initializer (for dynamic initialization, needs to be set after the App is created)
	configHandler.SetKnowledgeInitializer(func() (*handler.KnowledgeHandler, error) {
		knowledgeHandler, err := initializeKnowledge(cfg, db, knowledgeDBConn, mcpServer, agentHandler, app, log.Logger)
		if err != nil {
			return nil, err
		}

		// after dynamic initialization, set the knowledge base tool registrar and retriever updater
		// this way tools can be re-registered on subsequent ApplyConfig calls
		if app.knowledgeRetriever != nil && app.knowledgeManager != nil {
			// create a closure that captures references to knowledgeRetriever and knowledgeManager
			registrar := func() error {
				knowledge.RegisterKnowledgeTool(mcpServer, app.knowledgeRetriever, app.knowledgeManager, log.Logger)
				return nil
			}
			configHandler.SetKnowledgeToolRegistrar(registrar)
			// set the retriever updater so the retriever config can be updated on ApplyConfig
			configHandler.SetRetrieverUpdater(app.knowledgeRetriever)
			log.Logger.Info("knowledge base tool registrar and retriever updater have been set after dynamic initialization")
		}

		return knowledgeHandler, nil
	})

	// if the knowledge base is enabled, set the knowledge base tool registrar and retriever updater
	if cfg.Knowledge.Enabled && knowledgeRetriever != nil && knowledgeManager != nil {
		// create a closure that captures references to knowledgeRetriever and knowledgeManager
		registrar := func() error {
			knowledge.RegisterKnowledgeTool(mcpServer, knowledgeRetriever, knowledgeManager, log.Logger)
			return nil
		}
		configHandler.SetKnowledgeToolRegistrar(registrar)
		// set the retriever updater so the retriever config can be updated on ApplyConfig
		configHandler.SetRetrieverUpdater(knowledgeRetriever)
	}

	// set the robot connection restarter so new DingTalk/Lark/WeChat config takes effect without restarting the service after the frontend applies config
	configHandler.SetRobotRestarter(app)

	wechatRobotHandler := handler.NewWechatRobotHandler(cfg, configHandler, log.Logger)

	configHandler.SetC2Runtime(app)
	configHandler.SetC2ToolRegistrar(func() error {
		if app.config.C2.EnabledEffective() && app.c2Manager != nil {
			registerC2Tools(mcpServer, app.c2Manager, log.Logger, app.config.Server.Port)
		}
		return nil
	})

	// The one-click update acts on this installation's own tree, rooted where the live config
	// file is. Its restart hook exits after a graceful shutdown, which is only "a restart" when
	// something supervises the process - so the endpoint reports whether it is standing down or
	// whether somebody has to start it again, instead of promising a boot that may not happen.
	updateHandler := handler.NewUpdateHandler(configDir, log.Logger, auditSvc, func() {
		app.Shutdown()
		os.Exit(0)
	}, configHandler.UpdateSource, configHandler.SetUpdateSource)

	// set up routes (uses the App instance to fetch handlers dynamically)
	setupRoutes(
		router,
		authHandler,
		agentHandler,
		monitorHandler,
		notificationHandler,
		conversationHandler,
		robotHandler,
		wechatRobotHandler,
		configHandler,
		externalMCPHandler,
		attackChainHandler,
		app, // pass the App instance so knowledgeHandler can be fetched dynamically
		vulnerabilityHandler,
		investigationHandler,
		assetHandler,
		projectHandler,
		engagementHandler,
		runHandler,
		workflowHandler,
		webshellHandler,
		chatUploadsHandler,
		roleHandler,
		skillsHandler,
		markdownAgentsHandler,
		fofaHandler,
		terminalHandler,
		app.c2Handler,
		auditHandler,
		auditSvc,
		rbacHandler,
		mcpServer,
		authManager,
		openAPIHandler,
		updateHandler,
		byokHandler,
		accessReqHandler,
		mitreHandler,
		owaspHandler,
		scopeGateHandler,
		cveFeedHandler,
		pocHandler,
		knowledgeGraphHandler,
		cicdHandler,
		autofixHandler,
		goalHandler,
		academyHandler,
		assessmentIntelHandler,
	)

	return app, nil

}

// mcpHandlerWithAuth forwards to the MCP handler after authorization passes; if auth_header is configured it validates the request header, otherwise it passes through directly
func (a *App) mcpHandlerWithAuth(w http.ResponseWriter, r *http.Request) {
	cfg := a.config.MCP
	if authHeader := strings.TrimSpace(r.Header.Get("Authorization")); len(authHeader) > 7 && strings.EqualFold(authHeader[:7], "Bearer ") {
		if session, ok := a.auth.ValidateToken(strings.TrimSpace(authHeader[7:])); ok && session.Permissions["mcp:execute"] {
			principal := authctx.NewPrincipalWithScopes(session.UserID, session.Username, session.Scope, session.Permissions, session.PermissionScopes)
			a.mcpServer.HandleHTTP(w, r.WithContext(authctx.WithPrincipal(r.Context(), principal)))
			return
		}
	}
	if !cfg.AllowGlobalAccess || strings.TrimSpace(cfg.AuthHeader) == "" || strings.TrimSpace(cfg.AuthHeaderValue) == "" {
		http.Error(w, "use an authorized user bearer token; global MCP service access is disabled", http.StatusUnauthorized)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get(cfg.AuthHeader)), []byte(cfg.AuthHeaderValue)) != 1 {
		a.logger.Logger.Debug("MCP authorization failed: header missing or value mismatch", zap.String("header", cfg.AuthHeader))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"unauthorized"}`))
		return
	}
	permissions := make(map[string]bool, len(security.PermissionCatalog))
	for permission := range security.PermissionCatalog {
		permissions[permission] = true
	}
	principal := authctx.NewPrincipal("service:mcp", "mcp-service", database.RBACScopeAll, permissions)
	r = r.WithContext(authctx.WithPrincipal(r.Context(), principal))
	a.mcpServer.HandleHTTP(w, r)
}

// Run starts the application (kept for backward compatibility, does not support graceful shutdown)
func (a *App) Run() error {
	return a.RunWithContext(context.Background())
}

// RunWithContext starts the application, supporting graceful shutdown via context cancellation
func (a *App) RunWithContext(ctx context.Context) error {
	// honest, token-free model status (cheap layers only, background, never blocks boot)
	startStartupModelReadiness(ctx, a.logger.Logger, a.config)

	// start the MCP server (if enabled)
	var mcpServer *http.Server
	if a.config.MCP.Enabled {
		mcpAddr := fmt.Sprintf("%s:%d", a.config.MCP.Host, a.config.MCP.Port)
		a.logger.Info("starting MCP server", zap.String("address", mcpAddr))

		mux := http.NewServeMux()
		mux.HandleFunc("/mcp", a.mcpHandlerWithAuth)

		mcpServer = &http.Server{Addr: mcpAddr, Handler: mux}
		go func() {
			if err := mcpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				a.logger.Error("MCP server failed to start", zap.Error(err))
			}
		}()
	}

	// start the main server (optional HTTPS + HTTP/2, see config server.tls_*)
	addr := fmt.Sprintf("%s:%d", a.config.Server.Host, a.config.Server.Port)
	tlsMode, tlsConf, certFile, keyFile, tlsErr := prepareMainServerTLS(&a.config.Server)
	if tlsErr != nil {
		return tlsErr
	}

	srv := &http.Server{Addr: addr, Handler: a.router}
	var mainMux *mainServerMux
	httpRedirect := config.ServerHTTPRedirectEnabled(&a.config.Server)
	if tlsMode != mainTLSOff {
		srv.TLSConfig = tlsConf
		if err := http2.ConfigureServer(srv, &http2.Server{}); err != nil {
			return fmt.Errorf("main service HTTP/2 configuration failed: %w", err)
		}
		switch tlsMode {
		case mainTLSFromFiles:
			a.logger.Debug("starting HTTPS main service (HTTP/2 negotiation enabled)",
				zap.String("address", addr),
				zap.String("cert", certFile),
			)
		case mainTLSInMemorySelfSigned:
			a.logger.Debug("starting HTTPS main service (in-memory self-signed certificate, test only; HTTP/2 negotiation enabled)",
				zap.String("address", addr),
			)
		}
		if httpRedirect {
			a.logger.Debug("HTTP→HTTPS auto-redirect enabled (same-port sniffing/splitting)", zap.String("address", addr))
		}
	} else {
		a.logger.Debug("starting HTTP main service", zap.String("address", addr))
	}

	// listen for context cancellation to gracefully shut down the HTTP server
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if mainMux != nil {
			if err := mainMux.Shutdown(shutdownCtx); err != nil {
				a.logger.Error("failed to shut down the HTTP/HTTPS splitting server", zap.Error(err))
			}
		} else if err := srv.Shutdown(shutdownCtx); err != nil {
			a.logger.Error("HTTP server failed to shut down", zap.Error(err))
		}
		if mcpServer != nil {
			if err := mcpServer.Shutdown(shutdownCtx); err != nil {
				a.logger.Error("MCP server failed to shut down", zap.Error(err))
			}
		}
	}()

	var err error
	switch {
	case tlsMode != mainTLSOff && httpRedirect:
		var tlsConfReady *tls.Config
		tlsConfReady, err = ensureMainTLSConfigCerts(tlsMode, tlsConf, certFile, keyFile)
		if err != nil {
			return fmt.Errorf("load TLS certificate: %w", err)
		}
		srv.TLSConfig = tlsConfReady
		var ln net.Listener
		ln, err = net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		mainMux = newMainServerMux(ln, srv, portFromListenAddr(addr), a.logger.Logger)
		err = mainMux.Serve()
	case tlsMode == mainTLSOff:
		err = srv.ListenAndServe()
	case tlsMode == mainTLSFromFiles:
		err = srv.ListenAndServeTLS(certFile, keyFile)
	case tlsMode == mainTLSInMemorySelfSigned:
		var ln net.Listener
		ln, err = tls.Listen("tcp", addr, srv.TLSConfig)
		if err == nil {
			err = srv.Serve(ln)
		}
	default:
		err = srv.ListenAndServe()
	}
	if err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// Shutdown shuts down the application
func (a *App) Shutdown() {
	a.stopWorkLeaseSweeper()
	if a.agentHandler != nil {
		a.agentHandler.ShutdownTasks()
	}
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = einoobserve.ShutdownOtel(shutdownCtx)
	shutdownCancel()
	if a.alertCancel != nil {
		a.alertCancel()
		a.alertCancel = nil
	}

	// stop DingTalk/Lark long-lived connections
	a.robotMu.Lock()
	if a.dingCancel != nil {
		a.dingCancel()
		a.dingCancel = nil
	}
	if a.larkCancel != nil {
		a.larkCancel()
		a.larkCancel = nil
	}
	a.robotMu.Unlock()

	a.shutdownC2()

	// stop all external MCP clients
	if a.externalMCPMgr != nil {
		a.externalMCPMgr.StopAll()
	}

	// close the knowledge base database connection (if using a separate database)
	if a.knowledgeDB != nil {
		if err := a.knowledgeDB.Close(); err != nil {
			a.logger.Logger.Warn("failed to close the knowledge base database connection", zap.Error(err))
		}
	}

	// close the main database connection
	if a.db != nil {
		if err := a.db.Close(); err != nil {
			a.logger.Logger.Warn("failed to close the main database connection", zap.Error(err))
		}
	}
}

// startRobotConnections starts DingTalk/Lark long-lived connections based on the current config (does not close existing connections first; used only for the first start)
func (a *App) startRobotConnections() {
	a.robotMu.Lock()
	defer a.robotMu.Unlock()
	cfg := a.config
	if cfg.Robots.Lark.Enabled && cfg.Robots.Lark.AppID != "" && cfg.Robots.Lark.AppSecret != "" {
		ctx, cancel := context.WithCancel(context.Background())
		a.larkCancel = cancel
		go robot.StartLark(ctx, cfg.Robots, a.robotHandler, a.logger.Logger)
	}
	if cfg.Robots.Dingtalk.Enabled && cfg.Robots.Dingtalk.ClientID != "" && cfg.Robots.Dingtalk.ClientSecret != "" {
		ctx, cancel := context.WithCancel(context.Background())
		a.dingCancel = cancel
		go robot.StartDing(ctx, cfg.Robots, a.robotHandler, a.logger.Logger)
	}
	if cfg.Robots.Wechat.Enabled && cfg.Robots.Wechat.BotToken != "" {
		ctx, cancel := context.WithCancel(context.Background())
		a.wechatCancel = cancel
		go robot.StartWechat(ctx, cfg.Robots, a.robotHandler, cfg.Version, a.logger.Logger)
	}
	if cfg.Robots.Telegram.Enabled && strings.TrimSpace(cfg.Robots.Telegram.BotToken) != "" {
		ctx, cancel := context.WithCancel(context.Background())
		a.telegramCancel = cancel
		go robot.StartTelegram(ctx, cfg.Robots, a.robotHandler, a.logger.Logger)
	}
	if cfg.Robots.Slack.Enabled && strings.TrimSpace(cfg.Robots.Slack.BotToken) != "" && strings.TrimSpace(cfg.Robots.Slack.AppToken) != "" {
		ctx, cancel := context.WithCancel(context.Background())
		a.slackCancel = cancel
		go robot.StartSlack(ctx, cfg.Robots, a.robotHandler, a.logger.Logger)
	}
	if cfg.Robots.Discord.Enabled && strings.TrimSpace(cfg.Robots.Discord.BotToken) != "" {
		ctx, cancel := context.WithCancel(context.Background())
		a.discordCancel = cancel
		go robot.StartDiscord(ctx, cfg.Robots, a.robotHandler, a.logger.Logger)
	}
	if cfg.Robots.QQ.Enabled && strings.TrimSpace(cfg.Robots.QQ.AppID) != "" && strings.TrimSpace(cfg.Robots.QQ.ClientSecret) != "" {
		ctx, cancel := context.WithCancel(context.Background())
		a.qqCancel = cancel
		go robot.StartQQ(ctx, cfg.Robots, a.robotHandler, a.logger.Logger)
	}
}

// RestartRobotConnections restarts the DingTalk/Lark/WeChat long-lived connections so changes take effect immediately after the frontend applies config (implements handler.RobotRestarter)
func (a *App) RestartRobotConnections() {
	a.robotMu.Lock()
	if a.dingCancel != nil {
		a.dingCancel()
		a.dingCancel = nil
	}
	if a.larkCancel != nil {
		a.larkCancel()
		a.larkCancel = nil
	}
	if a.wechatCancel != nil {
		a.wechatCancel()
		a.wechatCancel = nil
	}
	if a.telegramCancel != nil {
		a.telegramCancel()
		a.telegramCancel = nil
	}
	if a.slackCancel != nil {
		a.slackCancel()
		a.slackCancel = nil
	}
	if a.discordCancel != nil {
		a.discordCancel()
		a.discordCancel = nil
	}
	if a.qqCancel != nil {
		a.qqCancel()
		a.qqCancel = nil
	}
	a.robotMu.Unlock()
	// give the old goroutine a bit of time to exit
	time.Sleep(200 * time.Millisecond)
	a.startRobotConnections()
}

// setupRoutes sets up routes
func setupRoutes(
	router *gin.Engine,
	authHandler *handler.AuthHandler,
	agentHandler *handler.AgentHandler,
	monitorHandler *handler.MonitorHandler,
	notificationHandler *handler.NotificationHandler,
	conversationHandler *handler.ConversationHandler,
	robotHandler *handler.RobotHandler,
	wechatRobotHandler *handler.WechatRobotHandler,
	configHandler *handler.ConfigHandler,
	externalMCPHandler *handler.ExternalMCPHandler,
	attackChainHandler *handler.AttackChainHandler,
	app *App, // pass the App instance so knowledgeHandler can be fetched dynamically
	vulnerabilityHandler *handler.VulnerabilityHandler,
	investigationHandler *handler.InvestigationHandler,
	assetHandler *handler.AssetHandler,
	projectHandler *handler.ProjectHandler,
	engagementHandler *handler.EngagementHandler,
	runHandler *handler.RunHandler,
	workflowHandler *handler.WorkflowHandler,
	webshellHandler *handler.WebShellHandler,
	chatUploadsHandler *handler.ChatUploadsHandler,
	roleHandler *handler.RoleHandler,
	skillsHandler *handler.SkillsHandler,
	markdownAgentsHandler *handler.MarkdownAgentsHandler,
	fofaHandler *handler.FofaHandler,
	terminalHandler *handler.TerminalHandler,
	c2Handler *handler.C2Handler,
	auditHandler *handler.AuditHandler,
	auditSvc *audit.Service,
	rbacHandler *handler.RBACHandler,
	mcpServer *mcp.Server,
	authManager *security.AuthManager,
	openAPIHandler *handler.OpenAPIHandler,
	updateHandler *handler.UpdateHandler,
	byokHandler *handler.BYOKHandler,
	accessReqHandler *handler.AccessRequestHandler,
	mitreHandler *handler.MitreAttackHandler,
	owaspHandler *handler.OWASPTestHandler,
	scopeGateHandler *handler.ScopeGateHandler,
	cveFeedHandler *handler.CVEFeedHandler,
	pocHandler *handler.PoCValidationHandler,
	knowledgeGraphHandler *handler.KnowledgeGraphHandler,
	cicdHandler *handler.CICDHandler,
	autofixHandler *handler.AutofixHandler,
	goalHandler *handler.AutonomousGoalHandler,
	academyHandler *handler.AcademyHandler,
	assessmentIntelHandler *handler.AssessmentIntelligenceHandler,
) {
	// API routes
	api := router.Group("/api")

	// authentication-related routes
	authRoutes := api.Group("/auth")
	loginRL := security.NewRateLimiter(10, 1*time.Minute)
	{
		authRoutes.GET("/setup", authHandler.NeedsSetup)
		authRoutes.POST("/setup", security.RateLimitMiddleware(loginRL), authHandler.Setup)
		authRoutes.POST("/login", security.RateLimitMiddleware(loginRL), authHandler.Login)
		authRoutes.POST("/logout", security.AuthMiddleware(authManager), authHandler.Logout)
		authRoutes.POST("/change-password", security.AuthMiddleware(authManager), security.RequirePermission("auth:self"), authHandler.ChangePassword)
		authRoutes.GET("/validate", security.AuthMiddleware(authManager), authHandler.Validate)
		authRoutes.POST("/robot-binding-code", security.AuthMiddleware(authManager), security.RequirePermission("auth:self"), robotHandler.CreateRobotBindingCode)
		authRoutes.GET("/robot-bindings", security.AuthMiddleware(authManager), security.RequirePermission("auth:self"), robotHandler.ListMyRobotBindings)
		authRoutes.DELETE("/robot-bindings/:id", security.AuthMiddleware(authManager), security.RequirePermission("auth:self"), robotHandler.DeleteMyRobotBinding)
	}

	// public access request endpoint (no login required)
	accessRL := security.NewRateLimiter(5, 1*time.Minute)
	api.POST("/access-requests", security.RateLimitMiddleware(accessRL), accessReqHandler.Submit)

	// robot callback (no login required, called by WeCom/DingTalk/Lark servers)
	// add rate limiting: at most 60 requests per IP per minute, to prevent abuse
	robotRL := security.NewRateLimiter(60, 1*time.Minute)
	robotGroup := api.Group("/robot")
	robotGroup.Use(security.RateLimitMiddleware(robotRL))
	{
		robotGroup.GET("/wecom", robotHandler.HandleWecomGET)
		robotGroup.POST("/wecom", robotHandler.HandleWecomPOST)
		robotGroup.POST("/dingtalk", robotHandler.HandleDingtalkPOST)
		robotGroup.POST("/lark", robotHandler.HandleLarkPOST)
	}

	protected := api.Group("")
	protected.Use(security.AuthMiddleware(authManager))
	protected.Use(security.RBACMiddlewareWithDenyHook(app.db, func(c *gin.Context, reason, permission string) {
		if auditSvc != nil {
			auditSvc.Record(c, audit.Entry{
				Level: "warn", Category: "rbac", Action: "access_denied", Result: "failure",
				Message: "RBAC denied access", ResourceType: "route", ResourceID: c.FullPath(),
				Detail: map[string]interface{}{"reason": reason, "permission": permission, "method": c.Request.Method},
			})
		}
	}))
	{
		protected.GET("/rbac/me", rbacHandler.Me)
		protected.GET("/rbac/metadata", rbacHandler.Metadata)
		protected.GET("/rbac/users", rbacHandler.ListUsers)
		protected.POST("/rbac/users", rbacHandler.CreateUser)
		protected.PUT("/rbac/users/:id", rbacHandler.UpdateUser)
		protected.DELETE("/rbac/users/:id", rbacHandler.DeleteUser)
		protected.GET("/rbac/roles", rbacHandler.ListRoles)
		protected.POST("/rbac/roles", rbacHandler.CreateRole)
		protected.PUT("/rbac/roles/:id", rbacHandler.UpdateRole)
		protected.DELETE("/rbac/roles/:id", rbacHandler.DeleteRole)
		protected.GET("/rbac/resource-assignments", rbacHandler.ListResourceAssignments)
		protected.GET("/rbac/resources", rbacHandler.ListAssignableResources)
		protected.POST("/rbac/resource-assignments", rbacHandler.AssignResource)
		protected.DELETE("/rbac/resource-assignments/:id", rbacHandler.DeleteResourceAssignment)

		// BYOK - user API key management
		protected.GET("/user/api-keys", byokHandler.ListKeys)
		protected.POST("/user/api-keys", byokHandler.UpsertKey)
		protected.DELETE("/user/api-keys/:provider", byokHandler.DeleteKey)

		// Admin BYOK management - view and revoke any user's keys
		protected.GET("/admin/api-keys", security.RequirePermission("config:write"), byokHandler.AdminListAllKeys)
		protected.DELETE("/admin/api-keys/:id", security.RequirePermission("config:write"), byokHandler.AdminDeleteKey)

		// Access request management (admin only)
		protected.GET("/access-requests", accessReqHandler.List)
		protected.POST("/access-requests/:id/review", accessReqHandler.Review)

		// Robot test (login required): POST /api/robot/test, body: {"platform":"dingtalk","user_id":"test","text":"help"}, used to verify robot logic
		protected.POST("/robot/test", robotHandler.HandleRobotTest)

		// WeChat iLink QR code binding (login required)
		protected.POST("/robot/wechat/qrcode", wechatRobotHandler.HandleWechatQRCode)
		protected.GET("/robot/wechat/qrcode/status", wechatRobotHandler.HandleWechatQRCodeStatus)
		protected.POST("/robot/wechat/qrcode/verify", wechatRobotHandler.HandleWechatVerifyCode)
		protected.GET("/robot/wechat/status", wechatRobotHandler.HandleWechatStatus)

		// Eino ADK single agent (ChatModelAgent + Runner; does not depend on multi_agent.enabled)
		protected.POST("/eino-agent", agentHandler.EinoSingleAgentLoop)
		protected.POST("/eino-agent/runs", agentHandler.SubmitSingleAgentRun)
		protected.POST("/multi-agent/runs", agentHandler.SubmitMultiAgentRun)
		protected.GET("/eino-agent/runs/:runId", agentHandler.GetAgentRun)
		protected.GET("/multi-agent/runs/:runId", agentHandler.GetAgentRun)
		protected.POST("/eino-agent/stream", agentHandler.EinoSingleAgentLoopStream)
		protected.GET("/hitl/pending", agentHandler.ListHITLPending)
		protected.GET("/hitl/logs", agentHandler.ListHITLLogs)
		protected.DELETE("/hitl/logs", agentHandler.DeleteHITLLogs)
		protected.GET("/hitl/logs/:id", agentHandler.GetHITLLog)
		protected.POST("/hitl/decision", agentHandler.DecideHITLInterrupt)
		protected.POST("/hitl/dismiss", agentHandler.DismissHITLInterrupt)
		protected.GET("/hitl/config/:conversationId", agentHandler.GetHITLConversationConfig)
		protected.PUT("/hitl/config", agentHandler.UpsertHITLConversationConfig)
		protected.GET("/hitl/tool-whitelist", agentHandler.GetHITLGlobalToolWhitelist)
		protected.PUT("/hitl/tool-whitelist", agentHandler.SetHITLGlobalToolWhitelist)
		protected.POST("/hitl/tool-whitelist", agentHandler.MergeHITLGlobalToolWhitelist)
		protected.GET("/hitl/default-config", agentHandler.GetHITLDefaultConfig)
		protected.PUT("/hitl/default-config", agentHandler.UpdateHITLDefaultConfig)
		protected.GET("/hitl/default-reviewer", agentHandler.GetHITLDefaultReviewer)
		protected.PUT("/hitl/default-reviewer", agentHandler.UpdateHITLDefaultReviewer)
		protected.GET("/hitl/audit-strategy", agentHandler.GetHITLAuditStrategy)
		protected.PUT("/hitl/audit-strategy", agentHandler.UpdateHITLAuditStrategy)
		// Agent Loop cancellation and task list
		protected.POST("/agent-loop/cancel", agentHandler.CancelAgentLoop)
		protected.GET("/agent-loop/tasks", agentHandler.ListAgentTasks)
		protected.GET("/agent-loop/task-events", agentHandler.SubscribeAgentTaskEvents)
		protected.GET("/agent-loop/tasks/completed", agentHandler.ListCompletedTasks)

		// Eino DeepAgent multi-agent (coexists with the single agent, requires config.multi_agent.enabled)
		// multi-agent routes are always registered; availability is decided at runtime by h.config.MultiAgent.Enabled (no restart needed after applying config)
		protected.POST("/multi-agent", agentHandler.MultiAgentLoop)
		protected.POST("/multi-agent/stream", agentHandler.MultiAgentLoopStream)
		protected.GET("/multi-agent/markdown-agents", markdownAgentsHandler.ListMarkdownAgents)
		protected.GET("/multi-agent/markdown-agents/:filename", markdownAgentsHandler.GetMarkdownAgent)
		protected.POST("/multi-agent/markdown-agents", markdownAgentsHandler.CreateMarkdownAgent)
		protected.PUT("/multi-agent/markdown-agents/:filename", markdownAgentsHandler.UpdateMarkdownAgent)
		protected.DELETE("/multi-agent/markdown-agents/:filename", markdownAgentsHandler.DeleteMarkdownAgent)

		// information gathering - FOFA query (backend proxy)
		protected.POST("/fofa/search", fofaHandler.Search)
		// information gathering - parse natural language into FOFA syntax (requires manual confirmation before querying)
		protected.POST("/fofa/parse", fofaHandler.ParseNaturalLanguage)

		// asset management
		protected.GET("/assets", assetHandler.List)
		protected.GET("/assets/selection", assetHandler.Selection)
		protected.GET("/assets/stats", assetHandler.Stats)
		protected.POST("/assets/import", assetHandler.Import)
		protected.POST("/assets/scan-links", assetHandler.RecordScans)
		protected.PUT("/assets/bulk", assetHandler.BulkUpdate)
		protected.PUT("/assets/project-binding", assetHandler.UpdateProjectBinding)
		protected.POST("/assets/batch-delete", assetHandler.BatchDelete)
		protected.POST("/assets/merge", security.RequirePermission("asset:write"), assetHandler.Merge)
		protected.PUT("/assets/:id", assetHandler.Update)
		protected.DELETE("/assets/:id", assetHandler.Delete)

		// batch task management
		protected.POST("/batch-tasks", agentHandler.CreateBatchQueue)
		protected.GET("/batch-tasks", agentHandler.ListBatchQueues)
		protected.GET("/batch-tasks/:queueId", agentHandler.GetBatchQueue)
		protected.POST("/batch-tasks/:queueId/start", agentHandler.StartBatchQueue)
		protected.POST("/batch-tasks/:queueId/rerun", agentHandler.RerunBatchQueue)
		protected.POST("/batch-tasks/:queueId/pause", agentHandler.PauseBatchQueue)
		protected.PUT("/batch-tasks/:queueId/metadata", agentHandler.UpdateBatchQueueMetadata)
		protected.PUT("/batch-tasks/:queueId/schedule", agentHandler.UpdateBatchQueueSchedule)
		protected.PUT("/batch-tasks/:queueId/schedule-enabled", agentHandler.SetBatchQueueScheduleEnabled)
		protected.DELETE("/batch-tasks/:queueId", agentHandler.DeleteBatchQueue)
		protected.PUT("/batch-tasks/:queueId/tasks/:taskId", agentHandler.UpdateBatchTask)
		protected.POST("/batch-tasks/:queueId/tasks/:taskId/run", agentHandler.RunSingleBatchTask)
		protected.POST("/batch-tasks/:queueId/tasks", agentHandler.AddBatchTask)
		protected.DELETE("/batch-tasks/:queueId/tasks/:taskId", agentHandler.DeleteBatchTask)

		// conversation history
		protected.GET("/usage/tokens", conversationHandler.GetTokenUsageStats)
		protected.POST("/conversations", conversationHandler.CreateConversation)
		protected.GET("/conversations", conversationHandler.ListConversations)
		protected.GET("/conversations/:id", conversationHandler.GetConversation)
		protected.GET("/conversations/:id/token-usage", conversationHandler.GetConversationTokenUsageStats)
		protected.GET("/conversations/:id/plan-tasks", conversationHandler.GetConversationPlanTasks)
		// Multi-model conversations: who wrote what, and which models the user may switch to (cached readiness only).
		protected.GET("/conversations/:id/participants", conversationHandler.GetConversationParticipants)
		protected.GET("/conversations/:id/delegations", conversationHandler.GetConversationDelegations)
		protected.GET("/delegations/:id", agentHandler.GetDelegation)
		protected.POST("/delegations/:id/cancel", agentHandler.CancelDelegation)
		protected.GET("/conversations/:id/switch-candidates", conversationHandler.GetSwitchCandidates)
		protected.GET("/messages/:id/process-details", conversationHandler.GetMessageProcessDetails)
		protected.POST("/messages/:id/continue", agentHandler.ContinueMessage)
		protected.GET("/runs/:messageId/workspace", runHandler.GetRunWorkspace)
		protected.GET("/runs/:messageId/events", runHandler.GetRunEvents)
		protected.GET("/runs/:messageId/resume-plan", runHandler.GetResumePlan)
		protected.POST("/runs/:messageId/resume", agentHandler.ResumeRun)
		protected.GET("/process-details/:id", conversationHandler.GetProcessDetail)
		protected.PUT("/conversations/:id", conversationHandler.UpdateConversation)
		protected.PUT("/conversations/:id/project", conversationHandler.SetConversationProject)
		protected.DELETE("/conversations/:id", conversationHandler.DeleteConversation)
		protected.POST("/conversations/:id/delete-turn", conversationHandler.DeleteConversationTurn)
		protected.PUT("/conversations/:id/pinned", conversationHandler.UpdateConversationPinned)
		// Light -> investigation escalation is decided server-side (internal/escalation).
		protected.POST("/conversations/:id/start-investigation", security.RequirePermission("agent:execute"), conversationHandler.StartInvestigation)

		// monitoring
		protected.GET("/monitor", monitorHandler.Monitor)
		protected.GET("/monitor/execution/:id", monitorHandler.GetExecution)
		protected.POST("/monitor/execution/:id/cancel", monitorHandler.CancelExecution)
		protected.POST("/monitor/executions/names", monitorHandler.BatchGetToolNames)
		protected.DELETE("/monitor/execution/:id", monitorHandler.DeleteExecution)
		protected.DELETE("/monitor/executions", monitorHandler.DeleteExecutions)
		protected.GET("/monitor/stats", monitorHandler.GetStats)
		protected.GET("/monitor/calls-timeline", monitorHandler.GetCallsTimeline)
		protected.GET("/notifications/summary", notificationHandler.GetSummary)
		protected.POST("/notifications/read", notificationHandler.MarkRead)

		// configuration management
		protected.GET("/config", configHandler.GetConfig)
		protected.GET("/tool-guard", configHandler.GetToolGuard)
		protected.PUT("/tool-guard", configHandler.UpdateToolGuard)
		protected.POST("/tool-guard/test", configHandler.TestToolGuard)
		protected.GET("/config/tools", configHandler.GetTools)
		protected.GET("/tools/installs", handler.ListToolInstalls)
		protected.POST("/tools/installs", handler.StartToolInstall)
		protected.GET("/tools/installs/jobs/:id", handler.GetToolInstallJob)
		protected.GET("/events/ws", handler.EventsWS)
		protected.GET("/tools/risk", handler.ListToolRisk)
		protected.GET("/tools/registry", configHandler.ListToolRegistry)
		protected.GET("/web-search/providers", handler.ListWebSearchProviders(getWebSearchStore()))
		protected.PUT("/web-search/providers/:id", handler.UpdateWebSearchProvider(getWebSearchStore()))
		protected.POST("/web-search/providers/:id/test", handler.TestWebSearchProvider(getWebSearchStore()))
		protected.GET("/config/tools/:name/schema", configHandler.GetToolSchema)
		protected.PUT("/config", configHandler.UpdateConfig)
		protected.POST("/config/apply", configHandler.ApplyConfig)
		protected.POST("/config/test-openai", configHandler.TestOpenAI)
		// Layered model readiness (connectivity/capability/compatibility); GET, config:read.
		protected.GET("/config/model-readiness", configHandler.GetModelReadiness)
		protected.POST("/config/test-typesafe", configHandler.TestTypeSafe)
		protected.POST("/config/test-vision", configHandler.TestVision)
		protected.POST("/config/list-models", configHandler.ListModels)

		// system update (keep this installation's own source up to date: view, check, apply, progress, rollback, onboarding, update source)
		protected.GET("/system/update", updateHandler.GetStatus)
		protected.GET("/system/update/job", updateHandler.Job)
		protected.POST("/system/update/check", updateHandler.Check)
		protected.POST("/system/update/apply", updateHandler.Apply)
		protected.POST("/system/update/restart", updateHandler.Restart)
		protected.POST("/system/update/rollback", updateHandler.Rollback)
		protected.POST("/system/update/adopt", updateHandler.Adopt)
		protected.POST("/system/update/source", updateHandler.SaveSource)

		// system settings - terminal (execute commands, improve ops efficiency)
		protected.POST("/terminal/run", terminalHandler.RunCommand)
		protected.POST("/terminal/run/stream", terminalHandler.RunCommandStream)
		protected.GET("/terminal/ws", terminalHandler.RunCommandWS)

		// platform audit log
		protected.GET("/audit/meta", auditHandler.Meta)
		protected.GET("/audit/summary", auditHandler.Summary)
		protected.GET("/audit/logs", auditHandler.ListLogs)
		protected.GET("/audit/logs/export", auditHandler.ExportLogs)
		protected.GET("/audit/logs/:id", auditHandler.GetLog)

		// runtime space usage and garbage cleanup
		protected.GET("/storage/meta", app.storageHandler.Meta)
		protected.GET("/storage/status", app.storageHandler.Status)
		protected.POST("/storage/cleanup", app.storageHandler.Cleanup)

		// external MCP management
		protected.GET("/external-mcp", externalMCPHandler.GetExternalMCPs)
		protected.GET("/external-mcp/stats", externalMCPHandler.GetExternalMCPStats)
		protected.GET("/external-mcp/:name", externalMCPHandler.GetExternalMCP)
		protected.PUT("/external-mcp/:name", externalMCPHandler.AddOrUpdateExternalMCP)
		protected.DELETE("/external-mcp/:name", externalMCPHandler.DeleteExternalMCP)
		protected.POST("/external-mcp/:name/start", externalMCPHandler.StartExternalMCP)
		protected.POST("/external-mcp/:name/stop", externalMCPHandler.StopExternalMCP)

		// attack chain visualization
		protected.GET("/attack-chain/:conversationId", attackChainHandler.GetAttackChain)
		protected.POST("/attack-chain/:conversationId/regenerate", attackChainHandler.RegenerateAttackChain)

		// knowledge base management (routes are always registered; the handler is fetched dynamically via the App instance)
		knowledgeRoutes := protected.Group("/knowledge")
		{
			knowledgeRoutes.GET("/categories", func(c *gin.Context) {
				if app.knowledgeHandler == nil {
					c.JSON(http.StatusOK, gin.H{
						"categories": []string{},
						"enabled":    false,
						"message":    "Knowledge base feature is not enabled; please enable knowledge retrieval in system settings",
					})
					return
				}
				app.knowledgeHandler.GetCategories(c)
			})
			knowledgeRoutes.GET("/items", func(c *gin.Context) {
				if app.knowledgeHandler == nil {
					c.JSON(http.StatusOK, gin.H{
						"items":   []interface{}{},
						"enabled": false,
						"message": "Knowledge base feature is not enabled; please enable knowledge retrieval in system settings",
					})
					return
				}
				app.knowledgeHandler.GetItems(c)
			})
			knowledgeRoutes.GET("/items/:id", func(c *gin.Context) {
				if app.knowledgeHandler == nil {
					c.JSON(http.StatusOK, gin.H{
						"enabled": false,
						"message": "Knowledge base feature is not enabled; please enable knowledge retrieval in system settings",
					})
					return
				}
				app.knowledgeHandler.GetItem(c)
			})
			knowledgeRoutes.POST("/items", func(c *gin.Context) {
				if app.knowledgeHandler == nil {
					c.JSON(http.StatusOK, gin.H{
						"enabled": false,
						"error":   "Knowledge base feature is not enabled; please enable knowledge retrieval in system settings",
					})
					return
				}
				app.knowledgeHandler.CreateItem(c)
			})
			knowledgeRoutes.PUT("/items/:id", func(c *gin.Context) {
				if app.knowledgeHandler == nil {
					c.JSON(http.StatusOK, gin.H{
						"enabled": false,
						"error":   "Knowledge base feature is not enabled; please enable knowledge retrieval in system settings",
					})
					return
				}
				app.knowledgeHandler.UpdateItem(c)
			})
			knowledgeRoutes.DELETE("/items/:id", func(c *gin.Context) {
				if app.knowledgeHandler == nil {
					c.JSON(http.StatusOK, gin.H{
						"enabled": false,
						"error":   "Knowledge base feature is not enabled; please enable knowledge retrieval in system settings",
					})
					return
				}
				app.knowledgeHandler.DeleteItem(c)
			})
			knowledgeRoutes.GET("/index-status", func(c *gin.Context) {
				if app.knowledgeHandler == nil {
					c.JSON(http.StatusOK, gin.H{
						"enabled":          false,
						"total_items":      0,
						"indexed_items":    0,
						"progress_percent": 0,
						"is_complete":      false,
						"message":          "Knowledge base feature is not enabled; please enable knowledge retrieval in system settings",
					})
					return
				}
				app.knowledgeHandler.GetIndexStatus(c)
			})
			knowledgeRoutes.POST("/index", func(c *gin.Context) {
				if app.knowledgeHandler == nil {
					c.JSON(http.StatusOK, gin.H{
						"enabled": false,
						"error":   "Knowledge base feature is not enabled; please enable knowledge retrieval in system settings",
					})
					return
				}
				app.knowledgeHandler.StartIndex(c)
			})
			knowledgeRoutes.POST("/scan", func(c *gin.Context) {
				if app.knowledgeHandler == nil {
					c.JSON(http.StatusOK, gin.H{
						"enabled": false,
						"error":   "Knowledge base feature is not enabled; please enable knowledge retrieval in system settings",
					})
					return
				}
				app.knowledgeHandler.ScanKnowledgeBase(c)
			})
			knowledgeRoutes.GET("/retrieval-logs", func(c *gin.Context) {
				if app.knowledgeHandler == nil {
					c.JSON(http.StatusOK, gin.H{
						"logs":    []interface{}{},
						"enabled": false,
						"message": "Knowledge base feature is not enabled; please enable knowledge retrieval in system settings",
					})
					return
				}
				app.knowledgeHandler.GetRetrievalLogs(c)
			})
			knowledgeRoutes.DELETE("/retrieval-logs/:id", func(c *gin.Context) {
				if app.knowledgeHandler == nil {
					c.JSON(http.StatusOK, gin.H{
						"enabled": false,
						"error":   "Knowledge base feature is not enabled; please enable knowledge retrieval in system settings",
					})
					return
				}
				app.knowledgeHandler.DeleteRetrievalLog(c)
			})
			knowledgeRoutes.POST("/search", func(c *gin.Context) {
				if app.knowledgeHandler == nil {
					c.JSON(http.StatusOK, gin.H{
						"results": []interface{}{},
						"enabled": false,
						"message": "Knowledge base feature is not enabled; please enable knowledge retrieval in system settings",
					})
					return
				}
				app.knowledgeHandler.Search(c)
			})
			knowledgeRoutes.GET("/stats", func(c *gin.Context) {
				if app.knowledgeHandler == nil {
					c.JSON(http.StatusOK, gin.H{
						"enabled":          false,
						"total_categories": 0,
						"total_items":      0,
						"message":          "Knowledge base feature is not enabled; please enable knowledge retrieval in system settings",
					})
					return
				}
				app.knowledgeHandler.GetStats(c)
			})
		}

		// vulnerability management
		protected.GET("/vulnerabilities", vulnerabilityHandler.ListVulnerabilities)
		protected.GET("/vulnerabilities/export", vulnerabilityHandler.ExportVulnerabilities)
		protected.DELETE("/vulnerabilities/batch", vulnerabilityHandler.BatchDeleteVulnerabilities)
		protected.GET("/vulnerabilities/filter-options", vulnerabilityHandler.GetVulnerabilityFilterOptions)
		protected.GET("/vulnerabilities/stats", vulnerabilityHandler.GetVulnerabilityStats)
		protected.GET("/vulnerability-alerts/subscription", vulnerabilityHandler.GetMyAlertSubscription)
		protected.PUT("/vulnerability-alerts/subscription", vulnerabilityHandler.UpdateMyAlertSubscription)
		protected.GET("/vulnerabilities/:id", vulnerabilityHandler.GetVulnerability)
		protected.GET("/vulnerabilities/:id/download", vulnerabilityHandler.DownloadVulnerability)
		protected.POST("/vulnerabilities", vulnerabilityHandler.CreateVulnerability)
		protected.POST("/vulnerabilities/:id/retest", vulnerabilityHandler.CreateRetest)
		protected.PUT("/vulnerabilities/:id", vulnerabilityHandler.UpdateVulnerability)
		protected.DELETE("/vulnerabilities/:id", vulnerabilityHandler.DeleteVulnerability)
		protected.PUT("/vulnerabilities/:id/confidence", vulnerabilityHandler.UpdateVulnerabilityConfidence)
		protected.PUT("/vulnerabilities/:id/lifecycle", security.RequirePermission("project:write"), vulnerabilityHandler.UpdateVulnerabilityLifecycle)
		protected.POST("/vulnerabilities/:id/evidence", vulnerabilityHandler.LinkEvidence)
		protected.GET("/vulnerabilities/:id/claims", vulnerabilityHandler.ListClaims)
		protected.POST("/vulnerabilities/:id/claims", vulnerabilityHandler.CreateClaim)
		protected.POST("/vulnerabilities/:id/claims/:claimId/evidence", vulnerabilityHandler.LinkClaimEvidence)
		protected.PUT("/vulnerabilities/:id/claims/:claimId", vulnerabilityHandler.UpdateClaim)
		protected.POST("/vulnerabilities/:id/verify", vulnerabilityHandler.VerifyFinding)
		protected.POST("/vulnerabilities/:id/verify-http", vulnerabilityHandler.VerifyFindingHTTP)
		protected.POST("/investigations", security.RequirePermission("project:write"), investigationHandler.Create)
		protected.GET("/investigations/:id", security.RequirePermission("project:read"), investigationHandler.Get)
		protected.POST("/investigations/:id/checks/:checkId", security.RequirePermission("project:write"), investigationHandler.SetCheck)
		protected.POST("/investigations/:id/finalize", security.RequirePermission("project:write"), investigationHandler.Finalize)
		protected.GET("/investigations/:id/events", security.RequirePermission("project:read"), investigationHandler.ListEvents)
		protected.GET("/investigations/:id/objectives", security.RequirePermission("project:read"), investigationHandler.ListObjectives)
		protected.POST("/investigations/:id/objectives", security.RequirePermission("project:write"), investigationHandler.AddObjective)
		protected.POST("/investigations/:id/objectives/:objectiveId/approve", security.RequirePermission("project:write"), investigationHandler.ApproveObjective)
		protected.POST("/investigations/:id/assess", security.RequirePermission("project:read"), investigationHandler.Assess)
		protected.POST("/investigations/:id/plan", security.RequirePermission("project:write"), investigationHandler.Plan)
		protected.POST("/investigations/:id/next", security.RequirePermission("project:write"), investigationHandler.Next)
		protected.POST("/investigations/:id/steps/:stepId/execute", security.RequirePermission("project:write"), investigationHandler.ExecuteStep)
		protected.POST("/investigations/:id/steps/:stepId/evidence", security.RequirePermission("project:write"), investigationHandler.LinkEvidence)
		protected.POST("/investigations/:id/reconcile", security.RequirePermission("project:write"), investigationHandler.ReconcileSteps)
		protected.GET("/vulnerabilities/:id/verification", vulnerabilityHandler.GetVerification)

		// project management and fact blackboard
		// engagements, evidence and audience reports (project:* permissions)
		protected.GET("/engagements", engagementHandler.ListEngagements)
		protected.POST("/engagements", engagementHandler.CreateEngagement)
		protected.GET("/engagements/:id", engagementHandler.GetEngagement)
		protected.PUT("/engagements/:id", engagementHandler.UpdateEngagement)
		protected.DELETE("/engagements/:id", engagementHandler.DeleteEngagement)
		protected.POST("/engagements/:id/conversations", engagementHandler.AttachConversation)
		protected.POST("/engagements/:id/findings", engagementHandler.AttachFinding)
		protected.POST("/engagements/:id/assets", engagementHandler.AttachAsset)
		protected.GET("/engagements/:id/findings", engagementHandler.ListEngagementFindings)
		protected.GET("/engagements/:id/review-queue", security.RequirePermission("project:read"), engagementHandler.GetReviewQueue)
		protected.GET("/engagements/:id/assets", engagementHandler.ListEngagementAssets)
		protected.GET("/engagements/:id/asset-graph", engagementHandler.GetAssetGraph)
		protected.POST("/engagements/:id/asset-relationships", engagementHandler.CreateAssetRelationship)
		protected.PUT("/asset-relationships/:id", engagementHandler.UpdateAssetRelationship)
		protected.GET("/usage/calls", engagementHandler.ListModelCalls)
		protected.GET("/usage/live", engagementHandler.GetLiveUsage)
		protected.GET("/engagements/:id/export", engagementHandler.ExportEngagementCSV)
		protected.POST("/engagements/:id/evidence", engagementHandler.CreateEvidence)
		protected.GET("/engagements/:id/evidence", engagementHandler.ListEvidence)
		protected.GET("/engagements/:id/hypotheses", security.RequirePermission("project:read"), engagementHandler.ListHypotheses)
		protected.POST("/engagements/:id/hypotheses", security.RequirePermission("project:write"), engagementHandler.CreateHypothesis)
		protected.POST("/hypotheses/:id/evidence", security.RequirePermission("project:write"), engagementHandler.LinkHypothesisEvidence)
		protected.POST("/hypotheses/:id/applicability", security.RequirePermission("project:write"), engagementHandler.AddHypothesisApplicability)
		protected.POST("/hypotheses/:id/promote", security.RequirePermission("project:write"), engagementHandler.PromoteHypothesis)
		protected.POST("/engagements/:id/inputs", engagementHandler.UploadInput)
		protected.GET("/engagements/:id/inputs", engagementHandler.ListInputs)
		protected.GET("/engagements/:id/inputs/:inputId/indicators", engagementHandler.ListInputIndicators)
		protected.GET("/engagements/:id/inputs/:inputId/observations", engagementHandler.ListInputObservations)
		protected.POST("/input-indicators/:id/authorize", engagementHandler.AuthorizeInputIndicator)
		protected.GET("/engagements/:id/report", engagementHandler.GetReport)
		protected.GET("/engagements/:id/report-snapshots", engagementHandler.ListReportSnapshots)
		protected.GET("/report-snapshots/:id", engagementHandler.GetReportSnapshot)
		protected.GET("/engagements/:id/stages", engagementHandler.ListStages)
		protected.GET("/engagements/:id/approvals", engagementHandler.ListApprovals)
		protected.POST("/approval-requests/:id/decision", engagementHandler.DecideApproval)
		protected.POST("/engagements/:id/stages/:stage/start", engagementHandler.StartStage)
		protected.POST("/engagements/:id/stages/:stage/complete", engagementHandler.CompleteStage)
		protected.POST("/engagements/:id/stages/:stage/skip", engagementHandler.SkipStage)
		protected.GET("/engagements/:id/stages/:stage/tasks", engagementHandler.ListStageTasks)
		protected.POST("/engagements/:id/stages/:stage/tasks", engagementHandler.CreateStageTask)
		protected.PUT("/stage-tasks/:id", engagementHandler.UpdateStageTask)
		protected.GET("/engagements/:id/stages/:stage/plans", engagementHandler.ListStagePlans)
		protected.GET("/engagements/:id/stages/:stage/next-task", security.RequirePermission("project:read"), engagementHandler.NextStagePlanTask)
		protected.POST("/stage-plan-tasks/:id/result", security.RequirePermission("project:write"), engagementHandler.ResultStagePlanTask)
		protected.POST("/stage-plans/:id/activate", security.RequirePermission("project:write"), engagementHandler.ActivateStagePlan)
		protected.PUT("/stage-plan-tasks/:id", security.RequirePermission("project:write"), engagementHandler.UpdateStagePlanTask)
		protected.GET("/tool-executions/:id/observations", engagementHandler.ListToolObservations)
		protected.GET("/evidence/:id", engagementHandler.GetEvidence)
		protected.POST("/evidence/purge", engagementHandler.PurgeEvidence)

		// Assessment Intelligence — domain-independent assessment planning
		protected.GET("/assessment/domains", assessmentIntelHandler.ListDomains)
		protected.GET("/assessment/domains/:id", assessmentIntelHandler.GetDomain)
		protected.POST("/assessment/interpret", assessmentIntelHandler.InterpretIntent)
		protected.POST("/assessment/classify/file", assessmentIntelHandler.ClassifyFile)
		protected.POST("/assessment/classify/target", assessmentIntelHandler.ClassifyTarget)
		protected.POST("/assessment/plan", assessmentIntelHandler.GeneratePlan)
		protected.POST("/assessment/plan/:id/expand", assessmentIntelHandler.ExpandPlan)
		protected.POST("/assessment/plan/coverage", assessmentIntelHandler.AnalyzeCoverage)

		// MITRE ATT&CK technique catalog + vulnerability mappings
		protected.GET("/mitre/techniques", mitreHandler.ListTechniques)
		protected.GET("/vulnerabilities/:id/attack-mappings", mitreHandler.GetVulnMappings)
		protected.POST("/vulnerabilities/:id/attack-mappings", mitreHandler.AddVulnMapping)
		protected.DELETE("/vulnerabilities/:id/attack-mappings/:technique_id", mitreHandler.RemoveVulnMapping)

		// OWASP test case library + per-engagement test results
		protected.GET("/owasp/test-cases", owaspHandler.ListTestCases)
		protected.GET("/engagements/:id/test-results", owaspHandler.GetEngagementResults)
		protected.POST("/engagements/:id/test-results/init", owaspHandler.InitEngagementTests)
		protected.PUT("/engagements/:id/test-results/:result_id", owaspHandler.UpdateTestResult)

		// engagement scope gates + noise governor
		protected.GET("/engagements/:id/scope-rules", scopeGateHandler.ListScopeRules)
		protected.POST("/engagements/:id/scope-rules", scopeGateHandler.AddScopeRule)
		protected.DELETE("/engagements/:id/scope-rules/:rule_id", scopeGateHandler.DeleteScopeRule)
		protected.GET("/engagements/:id/noise-config", scopeGateHandler.GetNoiseConfig)
		protected.PUT("/engagements/:id/noise-config", scopeGateHandler.UpdateNoiseConfig)

		// CVE feed + exploitability scoring
		protected.GET("/cves", cveFeedHandler.SearchCVEs)
		protected.GET("/cves/categories", cveFeedHandler.GetCategories)
		protected.GET("/cves/:cve_id", cveFeedHandler.GetCVEDetail)
		protected.PUT("/cves/:cve_id/ai-analysis", cveFeedHandler.SaveAIAnalysis)
		protected.GET("/vulnerabilities/:id/cve-links", cveFeedHandler.GetVulnCVELinks)
		protected.POST("/vulnerabilities/:id/cve-links", cveFeedHandler.LinkVulnCVE)
		protected.DELETE("/vulnerabilities/:id/cve-links/:cve_id", cveFeedHandler.UnlinkVulnCVE)

		// PoC validation
		protected.GET("/vulnerabilities/:id/poc-validations", pocHandler.ListByVuln)
		protected.POST("/vulnerabilities/:id/poc-validations", pocHandler.Create)
		protected.GET("/poc-validations/:poc_id", pocHandler.GetDetail)
		protected.PUT("/poc-validations/:poc_id", pocHandler.UpdateStatus)

		// knowledge graph (target + progress)
		protected.GET("/engagements/:id/knowledge/nodes", knowledgeGraphHandler.ListNodes)
		protected.POST("/engagements/:id/knowledge/nodes", knowledgeGraphHandler.AddNode)
		protected.DELETE("/engagements/:id/knowledge/nodes/:node_id", knowledgeGraphHandler.DeleteNode)
		protected.GET("/engagements/:id/knowledge/edges", knowledgeGraphHandler.ListEdges)
		protected.POST("/engagements/:id/knowledge/edges", knowledgeGraphHandler.AddEdge)
		protected.DELETE("/engagements/:id/knowledge/edges/:edge_id", knowledgeGraphHandler.DeleteEdge)
		protected.GET("/engagements/:id/knowledge/graph", knowledgeGraphHandler.GetGraph)

		// CI/CD pipeline integration
		protected.GET("/cicd/tokens", cicdHandler.ListTokens)
		protected.POST("/cicd/tokens", cicdHandler.CreateToken)
		protected.DELETE("/cicd/tokens/:token_id", cicdHandler.DeleteToken)
		protected.GET("/cicd/runs", cicdHandler.ListRuns)
		protected.POST("/cicd/runs", cicdHandler.TriggerRun)

		// auto-fix PR suggestions
		protected.GET("/vulnerabilities/:id/autofix", autofixHandler.ListByVuln)
		protected.POST("/vulnerabilities/:id/autofix", autofixHandler.Create)
		protected.PUT("/autofix/:fix_id", autofixHandler.UpdateStatus)

		// autonomous goal-driven decomposition
		protected.GET("/engagements/:id/goals", goalHandler.ListGoals)
		protected.POST("/engagements/:id/goals", goalHandler.CreateGoal)
		protected.PUT("/goals/:goal_id", goalHandler.UpdateGoal)
		protected.POST("/engagements/:id/goals/:goal_id/decompose", goalHandler.DecomposeGoal)
		protected.GET("/engagements/:id/goal-tree", goalHandler.GetGoalTree)

		protected.GET("/projects/dashboard-summary", projectHandler.GetDashboardSummary)
		protected.GET("/projects", projectHandler.ListProjects)
		protected.POST("/projects", projectHandler.CreateProject)
		protected.GET("/projects/:id/stats", projectHandler.GetProjectStats)
		protected.GET("/projects/:id/conversations", projectHandler.ListProjectConversations)
		protected.GET("/projects/:id/workspace", projectHandler.GetProjectWorkspace)
		protected.GET("/projects/:id/artifacts", security.RequirePermission("project:read"), projectHandler.ListProjectArtifacts)
		protected.GET("/projects/:id", projectHandler.GetProject)
		// Environment — the persistent container every conversation works within
		protected.GET("/environments", security.RequirePermission("project:read"), projectHandler.ListEnvironments)
		protected.POST("/environments", security.RequirePermission("project:write"), projectHandler.CreateEnvironment)
		protected.GET("/conversations/:id/environment", security.RequirePermission("project:read"), projectHandler.ResolveEnvironmentForConversation)
		protected.GET("/environments/:id", security.RequirePermission("project:read"), projectHandler.GetEnvironment)
		protected.GET("/environments/:id/summary", security.RequirePermission("project:read"), projectHandler.GetEnvironmentSummary)
		protected.GET("/environments/:id/conversations", security.RequirePermission("project:read"), projectHandler.ListEnvironmentConversations)
		protected.POST("/environments/:id/conversations", security.RequirePermission("project:write"), projectHandler.AttachEnvironmentConversation)
		protected.POST("/environments/:id/projects", security.RequirePermission("project:write"), projectHandler.LinkEnvironmentProject)
		protected.DELETE("/environments/:id/conversations/:conversationId", security.RequirePermission("project:write"), projectHandler.DetachEnvironmentConversation)
		protected.GET("/environments/:id/investigations", security.RequirePermission("project:read"), projectHandler.ListEnvironmentInvestigations)
		protected.GET("/environments/:id/evidence", security.RequirePermission("project:read"), projectHandler.ListEnvironmentEvidence)
		protected.GET("/environments/:id/artifacts", security.RequirePermission("project:read"), projectHandler.ListEnvironmentArtifacts)
		protected.GET("/environments/:id/artifacts/:artifactId", security.RequirePermission("project:read"), projectHandler.GetEnvironmentArtifact)
		protected.GET("/environments/:id/artifacts/:artifactId/content", security.RequirePermission("project:read"), projectHandler.DownloadEnvironmentArtifact)
		protected.GET("/environments/:id/artifacts/:artifactId/chunks", security.RequirePermission("project:read"), projectHandler.ListEnvironmentArtifactChunks)
		protected.GET("/environments/:id/artifacts/:artifactId/chunks/:sequence", security.RequirePermission("project:read"), projectHandler.DownloadEnvironmentArtifactChunk)
		protected.GET("/environments/:id/artifacts/:artifactId/processing", security.RequirePermission("project:read"), projectHandler.ListEnvironmentArtifactProcessing)
		protected.POST("/environments/:id/artifacts/:artifactId/verify", security.RequirePermission("project:read"), projectHandler.VerifyEnvironmentArtifact)
		protected.GET("/environments/:id/artifacts/:artifactId/observations", security.RequirePermission("project:read"), projectHandler.ListArtifactObservations)
		protected.POST("/environments/:id/artifacts/:artifactId/reprocess", security.RequirePermission("project:write"), projectHandler.ReprocessEnvironmentArtifact)
		protected.GET("/environments/:id/observations", security.RequirePermission("project:read"), projectHandler.ListEnvironmentObservations)
		protected.POST("/environments/:id/observations/:observationId/review", security.RequirePermission("project:write"), projectHandler.ReviewEnvironmentObservation)
		protected.GET("/environments/:id/observations/:observationId/reviews", security.RequirePermission("project:read"), projectHandler.ListObservationReviews)
		protected.GET("/environments/:id/observation-policy", security.RequirePermission("project:read"), projectHandler.GetObservationPolicy)
		protected.PUT("/environments/:id/observation-policy", security.RequirePermission("project:write"), projectHandler.PutObservationPolicy)
		protected.GET("/environments/:id/knowledge-links", security.RequirePermission("project:read"), projectHandler.ListKnowledgeLinks)
		protected.POST("/environments/:id/knowledge-links", security.RequirePermission("project:write"), projectHandler.CreateKnowledgeLink)
		protected.GET("/environments/:id/attack-chain", security.RequirePermission("project:read"), projectHandler.ListEnvironmentAttackChain)
		protected.GET("/environments/:id/facts", security.RequirePermission("project:read"), projectHandler.ListEnvironmentFacts)
		protected.GET("/environments/:id/activity", security.RequirePermission("project:read"), projectHandler.ListEnvironmentActivity)
		protected.POST("/environments/:id/investigations/:investigationId/resume", security.RequirePermission("project:write"), projectHandler.ResumeEnvironmentInvestigation)
		protected.GET("/environments/:id/members", security.RequirePermission("project:read"), projectHandler.ListEnvironmentMembers)
		protected.POST("/environments/:id/members", security.RequirePermission("project:write"), projectHandler.AddEnvironmentMember)
		protected.PUT("/environments/:id/members/:userId", security.RequirePermission("project:write"), projectHandler.UpdateEnvironmentMember)
		protected.DELETE("/environments/:id/members/:userId", security.RequirePermission("project:write"), projectHandler.RemoveEnvironmentMember)
		protected.GET("/environments/:id/policy", security.RequirePermission("project:read"), projectHandler.GetEnvironmentPolicy)
		protected.PUT("/environments/:id/policy", security.RequirePermission("project:write"), projectHandler.UpdateEnvironmentPolicy)
		protected.GET("/environments/:id/capabilities", security.RequirePermission("project:read"), projectHandler.ListEnvironmentCapabilities)
		protected.PUT("/environments/:id/capabilities/:tool", security.RequirePermission("project:write"), projectHandler.UpdateEnvironmentCapability)
		protected.POST("/environments/:id/capabilities", security.RequirePermission("project:write"), projectHandler.DiscoverEnvironmentCapability)
		protected.POST("/environments/:id/capabilities/:tool/install", security.RequirePermission("project:write"), projectHandler.InstallEnvironmentCapability)
		protected.POST("/environments/:id/capabilities/:tool/validate", security.RequirePermission("project:write"), projectHandler.ValidateEnvironmentCapability)
		protected.POST("/environments/:id/capabilities/:tool/promote", security.RequirePermission("project:write"), projectHandler.PromoteEnvironmentCapability)
		protected.POST("/environments/:id/capabilities/:tool/approve", security.RequirePermission("project:write"), projectHandler.ApproveEnvironmentCapability)
		protected.POST("/environments/:id/capabilities/:tool/activate", security.RequirePermission("project:write"), projectHandler.ActivateEnvironmentCapability)
		protected.POST("/environments/:id/capabilities/:tool/quarantine", security.RequirePermission("project:write"), projectHandler.QuarantineEnvironmentCapability)
		protected.POST("/environments/:id/capabilities/:tool/restore", security.RequirePermission("project:write"), projectHandler.RestoreEnvironmentCapability)
		protected.POST("/environments/:id/capabilities/:tool/revoke", security.RequirePermission("project:write"), projectHandler.RevokeEnvironmentCapability)
		protected.POST("/environments/:id/capabilities/:tool/replace", security.RequirePermission("project:write"), projectHandler.ReplaceEnvironmentCapability)
		protected.GET("/environments/:id/capabilities/:tool/history", security.RequirePermission("project:read"), projectHandler.EnvironmentCapabilityHistory)
		protected.GET("/environments/:id/audit", security.RequirePermission("project:read"), projectHandler.ListEnvironmentAudit)
		protected.GET("/environments/:id/audit/verify", security.RequirePermission("project:read"), projectHandler.VerifyEnvironmentAudit)
		protected.GET("/environments/:id/approvals", security.RequirePermission("project:read"), projectHandler.ListEnvironmentApprovals)
		protected.POST("/environments/:id/approvals/:approvalId/:action", security.RequirePermission("project:write"), projectHandler.DecideEnvironmentApproval)
		protected.GET("/environments/:id/objectives", security.RequirePermission("project:read"), projectHandler.ListEnvironmentObjectives)
		protected.POST("/environments/:id/objectives", security.RequirePermission("project:write"), projectHandler.CreateEnvironmentObjective)
		protected.GET("/environments/:id/objectives/:objectiveId", security.RequirePermission("project:read"), projectHandler.GetEnvironmentObjective)
		protected.PATCH("/environments/:id/objectives/:objectiveId", security.RequirePermission("project:write"), projectHandler.UpdateEnvironmentObjective)
		protected.GET("/environments/:id/work-items", security.RequirePermission("project:read"), projectHandler.ListEnvironmentWorkItems)
		protected.POST("/environments/:id/work-items", security.RequirePermission("project:write"), projectHandler.CreateEnvironmentWorkItem)
		protected.GET("/environments/:id/work-items/:workItemId", security.RequirePermission("project:read"), projectHandler.GetEnvironmentWorkItem)
		protected.POST("/environments/:id/work-items/:workItemId/claim", security.RequirePermission("project:write"), projectHandler.ClaimEnvironmentWorkItem)
		protected.POST("/environments/:id/work-items/:workItemId/heartbeat", security.RequirePermission("project:write"), projectHandler.HeartbeatEnvironmentWorkItem)
		protected.POST("/environments/:id/work-items/:workItemId/release", security.RequirePermission("project:write"), projectHandler.ReleaseEnvironmentWorkItem)
		protected.POST("/environments/:id/work-items/:workItemId/complete", security.RequirePermission("project:write"), projectHandler.CompleteEnvironmentWorkItem)
		protected.POST("/environments/:id/work-items/:workItemId/block", security.RequirePermission("project:write"), projectHandler.BlockEnvironmentWorkItem)
		protected.POST("/environments/:id/work-items/:workItemId/unblock", security.RequirePermission("project:write"), projectHandler.UnblockEnvironmentWorkItem)
		protected.POST("/environments/:id/work-items/:workItemId/cancel", security.RequirePermission("project:write"), projectHandler.CancelEnvironmentWorkItem)
		protected.GET("/environments/:id/work-events", security.RequirePermission("project:read"), projectHandler.ListEnvironmentWorkEvents)
		protected.GET("/environments/:id/retrieve", security.RequirePermission("project:read"), projectHandler.RetrieveEnvironmentContext)
		protected.GET("/environments/:id/egress", security.RequirePermission("project:read"), projectHandler.GetEnvironmentEgress)
		protected.PUT("/environments/:id/egress", security.RequirePermission("project:write"), projectHandler.PutEnvironmentEgress)
		protected.DELETE("/environments/:id/egress", security.RequirePermission("project:write"), projectHandler.DeleteEnvironmentEgress)
		protected.GET("/environments/:id/egress/verifications", security.RequirePermission("project:read"), projectHandler.ListEnvironmentEgressVerifications)
		protected.GET("/environments/:id/executions/:executionId/egress", security.RequirePermission("project:read"), projectHandler.GetExecutionEgress)
		protected.PUT("/projects/:id", projectHandler.UpdateProject)
		protected.DELETE("/projects/:id", projectHandler.DeleteProject)
		protected.GET("/projects/:id/fact-graph", projectHandler.GetFactGraph)
		protected.GET("/projects/:id/fact-edges", projectHandler.ListFactEdges)
		protected.POST("/projects/:id/fact-edges", projectHandler.CreateFactEdge)
		protected.DELETE("/projects/:id/fact-edges/:edgeId", projectHandler.DeleteFactEdge)
		protected.POST("/projects/:id/promote-attack-chain/:conversationId", projectHandler.PromoteAttackChain)
		protected.GET("/projects/:id/facts", projectHandler.ListFacts)
		protected.POST("/projects/:id/facts", projectHandler.CreateFact)
		protected.PUT("/projects/:id/facts/:factId", projectHandler.UpdateFact)
		protected.DELETE("/projects/:id/facts/:factId", projectHandler.DeleteFact)
		protected.POST("/projects/:id/facts/deprecate", projectHandler.DeprecateFact)
		protected.POST("/projects/:id/facts/restore", projectHandler.RestoreFact)

		// WebShell management (proxy execution + connection config stored in SQLite)
		protected.GET("/webshell/connections", webshellHandler.ListConnections)
		protected.POST("/webshell/connections", webshellHandler.CreateConnection)
		protected.GET("/webshell/connections/:id/ai-history", webshellHandler.GetAIHistory)
		protected.GET("/webshell/connections/:id/ai-conversations", webshellHandler.ListAIConversations)
		protected.GET("/webshell/connections/:id/state", webshellHandler.GetConnectionState)
		protected.PUT("/webshell/connections/:id", webshellHandler.UpdateConnection)
		protected.PUT("/webshell/connections/:id/state", webshellHandler.SaveConnectionState)
		protected.DELETE("/webshell/connections/:id", webshellHandler.DeleteConnection)
		protected.POST("/webshell/exec", webshellHandler.Exec)
		protected.POST("/webshell/file", webshellHandler.FileOp)

		// C2 management (returns 503 when not enabled, to avoid a nil Handler pointer)
		c2Routes := protected.Group("/c2")
		c2Routes.Use(func(c *gin.Context) {
			if app.c2Manager == nil {
				c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{
					"error":   "c2_disabled",
					"message": "C2 feature is disabled in system settings",
					"enabled": false,
				})
				return
			}
			c.Next()
		})
		c2Routes.GET("/listeners", c2Handler.ListListeners)
		c2Routes.POST("/listeners", c2Handler.CreateListener)
		c2Routes.GET("/listeners/:id", c2Handler.GetListener)
		c2Routes.PUT("/listeners/:id", c2Handler.UpdateListener)
		c2Routes.DELETE("/listeners/:id", c2Handler.DeleteListener)
		c2Routes.POST("/listeners/:id/start", c2Handler.StartListener)
		c2Routes.POST("/listeners/:id/stop", c2Handler.StopListener)
		c2Routes.GET("/sessions", c2Handler.ListSessions)
		c2Routes.DELETE("/sessions", c2Handler.DeleteSessions)
		c2Routes.GET("/sessions/:id", c2Handler.GetSession)
		c2Routes.DELETE("/sessions/:id", c2Handler.DeleteSession)
		c2Routes.PUT("/sessions/:id/sleep", c2Handler.SetSessionSleep)
		c2Routes.PUT("/sessions/:id/note", c2Handler.SetSessionNote)
		c2Routes.GET("/tasks", c2Handler.ListTasks)
		c2Routes.DELETE("/tasks", c2Handler.DeleteTasks)
		c2Routes.GET("/tasks/:id", c2Handler.GetTask)
		c2Routes.POST("/tasks", c2Handler.CreateTask)
		c2Routes.POST("/tasks/:id/cancel", c2Handler.CancelTask)
		c2Routes.GET("/tasks/:id/wait", c2Handler.WaitTask)
		c2Routes.POST("/sessions/:id/tasks", c2Handler.CreateTask)
		c2Routes.POST("/payloads/oneliner", c2Handler.PayloadOneliner)
		c2Routes.POST("/payloads/build", c2Handler.PayloadBuild)
		c2Routes.GET("/payloads/:id/download", c2Handler.PayloadDownload)
		c2Routes.GET("/events", c2Handler.ListEvents)
		c2Routes.DELETE("/events", c2Handler.DeleteEvents)
		c2Routes.GET("/events/stream", c2Handler.EventStream)
		c2Routes.POST("/files/upload", c2Handler.UploadFileForImplant)
		c2Routes.GET("/files", c2Handler.ListFiles)
		c2Routes.GET("/tasks/:id/result-file", c2Handler.DownloadResultFile)
		c2Routes.GET("/profiles", c2Handler.ListProfiles)
		c2Routes.GET("/profiles/:id", c2Handler.GetProfile)
		c2Routes.POST("/profiles", c2Handler.CreateProfile)
		c2Routes.PUT("/profiles/:id", c2Handler.UpdateProfile)
		c2Routes.DELETE("/profiles/:id", c2Handler.DeleteProfile)

		// conversation attachment (chat_uploads) management
		protected.GET("/chat-uploads", chatUploadsHandler.List)
		protected.GET("/chat-uploads/export", chatUploadsHandler.Export)
		protected.GET("/chat-uploads/download", chatUploadsHandler.Download)
		protected.GET("/chat-uploads/path", chatUploadsHandler.ResolvePath)
		protected.GET("/chat-uploads/content", chatUploadsHandler.GetContent)
		protected.POST("/chat-uploads", chatUploadsHandler.Upload)
		protected.POST("/chat-uploads/mkdir", chatUploadsHandler.Mkdir)
		protected.DELETE("/chat-uploads", chatUploadsHandler.Delete)
		protected.PUT("/chat-uploads/rename", chatUploadsHandler.Rename)
		protected.PUT("/chat-uploads/content", chatUploadsHandler.PutContent)

		// role management
		protected.GET("/roles", roleHandler.GetRoles)
		protected.GET("/roles/:name", roleHandler.GetRole)
		protected.POST("/roles", roleHandler.CreateRole)
		protected.PUT("/roles/:name", roleHandler.UpdateRole)
		protected.DELETE("/roles/:name", roleHandler.DeleteRole)

		// workflow definitions (fixed graph structure; business fields are stored in graph_json)
		protected.GET("/workflows/runs/pending", workflowHandler.ListPendingRuns)
		protected.GET("/workflows/runs/:runId/replay", workflowHandler.ReplayRun)
		protected.GET("/workflows/runs/:runId", workflowHandler.GetRun)
		protected.POST("/workflows/runs/:runId/resume", workflowHandler.ResumeRun)
		protected.POST("/workflows/validate", workflowHandler.Validate)
		protected.POST("/workflows/dry-run", workflowHandler.DryRun)
		protected.POST("/workflows/generate-draft", workflowHandler.GenerateDraft)
		protected.GET("/workflows/:id/package", workflowHandler.ExportPackage)
		protected.POST("/workflow-package-inspections", workflowHandler.CreatePackageInspection)
		protected.GET("/workflow-package-inspections/:inspectionId", workflowHandler.GetPackageInspection)
		protected.POST("/workflow-package-imports", workflowHandler.ApplyPackageImport)
		protected.GET("/workflow-package-imports/:importId", workflowHandler.GetPackageImport)
		protected.GET("/workflows", workflowHandler.List)
		protected.GET("/workflows/:id", workflowHandler.Get)
		protected.POST("/workflows", workflowHandler.Create)
		protected.PUT("/workflows/:id", workflowHandler.Update)
		protected.DELETE("/workflows/:id", workflowHandler.Delete)

		// Skills management (specific paths must be registered before /skills/:name)
		protected.GET("/skills", skillsHandler.GetSkills)
		protected.GET("/skills/stats", skillsHandler.GetSkillStats)
		protected.DELETE("/skills/stats", skillsHandler.ClearSkillStats)
		protected.GET("/skills/:name/files", skillsHandler.ListSkillPackageFiles)
		protected.GET("/skills/:name/file", skillsHandler.GetSkillPackageFile)
		protected.PUT("/skills/:name/file", skillsHandler.PutSkillPackageFile)
		protected.GET("/skills/:name/bound-roles", skillsHandler.GetSkillBoundRoles)
		protected.POST("/skills", skillsHandler.CreateSkill)
		protected.PUT("/skills/:name", skillsHandler.UpdateSkill)
		protected.DELETE("/skills/:name", skillsHandler.DeleteSkill)
		protected.DELETE("/skills/:name/stats", skillsHandler.ClearSkillStatsByName)
		protected.GET("/skills/:name", skillsHandler.GetSkill)

		// MCP endpoint
		protected.POST("/mcp", func(c *gin.Context) {
			mcpServer.HandleHTTP(c.Writer, c.Request)
		})

		// OpenAPI result aggregation endpoint (optional, used to get the full result of a conversation)
		protected.GET("/conversations/:id/results", openAPIHandler.GetConversationResults)
	}

	// OpenAPI spec (requires authentication, to avoid exposing API structure information)
	protected.GET("/openapi/spec", openAPIHandler.GetOpenAPISpec)

	// API documentation page (publicly accessible, but requires login to use the API)
	router.GET("/api-docs", func(c *gin.Context) {
		c.HTML(http.StatusOK, "api-docs.html", nil)
	})

	// static files
	router.Static("/static", "./web/static")
	router.LoadHTMLGlob("web/templates/*")

	// health check (unauthenticated, for load balancers / Render)
	router.GET("/api/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok", "version": app.config.Version})
	})

	// well-known / SEO files served at root
	router.StaticFile("/robots.txt", "./web/static/robots.txt")
	router.StaticFile("/sitemap.xml", "./web/static/sitemap.xml")
	router.StaticFile("/favicon.ico", "./web/static/favicon.ico")
	router.StaticFile("/site.webmanifest", "./web/static/site.webmanifest")
	router.StaticFile("/.well-known/security.txt", "./web/static/security.txt")

	// frontend pages — landing is the public homepage; /app is the authenticated SPA
	router.GET("/", func(c *gin.Context) {
		c.HTML(http.StatusOK, "landing.html", nil)
	})
	appHandler := func(c *gin.Context) {
		version := app.config.Version
		if version == "" {
			version = "v1.0.0"
		}
		c.HTML(http.StatusOK, "index.html", gin.H{"Version": version})
	}
	router.GET("/app", appHandler)
	router.GET("/app/*path", appHandler)

	// Academy routes
	academy := protected.Group("/academy")
	{
		academy.GET("/dashboard", academyHandler.GetDashboard)

		academy.GET("/paths", academyHandler.ListLearningPaths)
		academy.POST("/paths", academyHandler.CreateLearningPath)
		academy.GET("/paths/:id", academyHandler.GetLearningPath)
		academy.PUT("/paths/:id", academyHandler.UpdateLearningPath)
		academy.DELETE("/paths/:id", academyHandler.DeleteLearningPath)
		academy.POST("/paths/:id/enroll", academyHandler.Enroll)
		academy.GET("/paths/:id/courses", academyHandler.ListCourses)
		academy.POST("/paths/:id/courses", academyHandler.CreateCourse)

		academy.GET("/courses/:id", academyHandler.GetCourse)
		academy.PUT("/courses/:id", academyHandler.UpdateCourse)
		academy.DELETE("/courses/:id", academyHandler.DeleteCourse)
		academy.GET("/courses/:id/lessons", academyHandler.ListLessons)
		academy.POST("/courses/:id/lessons", academyHandler.CreateLesson)

		academy.GET("/lessons/:id", academyHandler.GetLesson)
		academy.PUT("/lessons/:id", academyHandler.UpdateLesson)
		academy.DELETE("/lessons/:id", academyHandler.DeleteLesson)
		academy.GET("/lessons/:id/exercises", academyHandler.ListExercises)
		academy.POST("/lessons/:id/exercises", academyHandler.CreateExercise)

		academy.GET("/exercises/:id", academyHandler.GetExercise)
		academy.PUT("/exercises/:id", academyHandler.UpdateExercise)
		academy.DELETE("/exercises/:id", academyHandler.DeleteExercise)
		academy.POST("/exercises/:id/labs", academyHandler.LinkExerciseLab)
		academy.DELETE("/exercises/:id/labs/:labId", academyHandler.UnlinkExerciseLab)
		academy.GET("/exercises/:id/progress", academyHandler.GetExerciseProgress)
		academy.POST("/exercises/:id/start", academyHandler.StartExercise)
		academy.POST("/exercises/:id/submit", academyHandler.SubmitExercise)
		academy.POST("/exercises/:id/executions", academyHandler.RecordExecution)
		academy.POST("/exercises/:id/attempts", academyHandler.CreateAttempt)
		academy.GET("/exercises/:id/attempts", academyHandler.ListAttempts)
		academy.GET("/attempts/:id", academyHandler.GetAttempt)
		academy.POST("/attempts/:id/submit", academyHandler.SubmitAttempt)
		academy.POST("/attempts/:id/abandon", academyHandler.AbandonAttempt)
		academy.POST("/attempts/:id/conversation", academyHandler.LinkAttemptConversation)
		academy.POST("/attempts/:id/hint", academyHandler.RevealHint)

		academy.GET("/labs", academyHandler.ListLabs)
		academy.POST("/labs", academyHandler.CreateLab)
		academy.GET("/labs/:id", academyHandler.GetLab)
		academy.PUT("/labs/:id", academyHandler.UpdateLab)
		academy.DELETE("/labs/:id", academyHandler.DeleteLab)

		academy.POST("/lab-instances", academyHandler.LaunchLabInstance)
		academy.GET("/lab-instances", academyHandler.ListLabInstances)
		academy.GET("/lab-instances/:id", academyHandler.GetLabInstance)
		academy.POST("/lab-instances/:id/stop", academyHandler.StopLabInstance)
		academy.POST("/lab-instances/:id/exec", academyHandler.ExecInLabInstance)

		academy.GET("/enrollments", academyHandler.ListEnrollments)
		academy.PUT("/enrollments/:id", academyHandler.UpdateEnrollment)

		academy.GET("/progress", academyHandler.ListUserProgress)

		academy.GET("/competencies", academyHandler.ListCompetencies)
		academy.POST("/competencies", academyHandler.UpsertCompetency)

		academy.GET("/assessments", academyHandler.ListAssessments)
		academy.POST("/assessments", academyHandler.CreateAssessment)
		academy.GET("/assessments/:id", academyHandler.GetAssessment)
		academy.PUT("/assessments/:id", academyHandler.UpdateAssessment)
	}
}

// registerWebshellTools registers WebShell-related MCP tools, for the AI assistant to execute commands and file operations on a specified connection
func registerWebshellTools(mcpServer *mcp.Server, db *database.DB, webshellHandler *handler.WebShellHandler, logger *zap.Logger) {
	if db == nil || webshellHandler == nil {
		logger.Warn("skipping WebShell tool registration: db or webshellHandler is nil")
		return
	}

	// webshell_exec
	execTool := mcp.Tool{
		Name:             builtin.ToolWebshellExec,
		Description:      "Execute a system command on the specified WebShell connection and return its standard output. connection_id is selected by the user in the AI assistant context.",
		ShortDescription: "Execute a command on a WebShell connection",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"connection_id": map[string]interface{}{
					"type":        "string",
					"description": "WebShell connection ID (e.g. ws_xxx)",
				},
				"command": map[string]interface{}{
					"type":        "string",
					"description": "The system command to execute",
				},
			},
			"required": []string{"connection_id", "command"},
		},
	}
	execHandler := func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		cid, _ := args["connection_id"].(string)
		cmd, _ := args["command"].(string)
		if cid == "" || cmd == "" {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "connection_id and command are both required"}}, IsError: true}, nil
		}
		conn, err := db.GetWebshellConnection(cid)
		if err != nil || conn == nil {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "WebShell connection not found, or the query failed"}}, IsError: true}, nil
		}
		output, ok, errMsg := webshellHandler.ExecWithConnection(conn, cmd)
		webshellHandler.CaptureOutput(ctx, cid, "webshell_exec", "webshell: exec "+cid, output)
		if errMsg != "" {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: errMsg}}, IsError: true}, nil
		}
		if !ok {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "HTTP status was not 200, output:\n" + output}}, IsError: false}, nil
		}
		return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: output}}, IsError: false}, nil
	}
	mcpServer.RegisterTool(execTool, execHandler)

	// webshell_file_list
	listTool := mcp.Tool{
		Name:             builtin.ToolWebshellFileList,
		Description:      "List directory contents on the specified WebShell connection. path defaults to the current directory (.).",
		ShortDescription: "List a directory on WebShell",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"connection_id": map[string]interface{}{"type": "string", "description": "WebShell connection ID"},
				"path":          map[string]interface{}{"type": "string", "description": "Directory path, defaults to ."},
			},
			"required": []string{"connection_id"},
		},
	}
	listHandler := func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		cid, _ := args["connection_id"].(string)
		path, _ := args["path"].(string)
		if cid == "" {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "connection_id is required"}}, IsError: true}, nil
		}
		conn, err := db.GetWebshellConnection(cid)
		if err != nil || conn == nil {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "WebShell connection not found"}}, IsError: true}, nil
		}
		output, ok, errMsg := webshellHandler.FileOpWithConnection(conn, "list", path, "", "")
		webshellHandler.CaptureOutput(ctx, cid, "webshell_file_list", "file: "+strings.TrimSpace(path), output)
		if errMsg != "" {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: errMsg}}, IsError: true}, nil
		}
		return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: output}}, IsError: !ok}, nil
	}
	mcpServer.RegisterTool(listTool, listHandler)

	// webshell_file_read
	readTool := mcp.Tool{
		Name:             builtin.ToolWebshellFileRead,
		Description:      "Read file content on the specified WebShell connection.",
		ShortDescription: "Read a file on WebShell",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"connection_id": map[string]interface{}{"type": "string", "description": "WebShell connection ID"},
				"path":          map[string]interface{}{"type": "string", "description": "File path"},
			},
			"required": []string{"connection_id", "path"},
		},
	}
	readHandler := func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		cid, _ := args["connection_id"].(string)
		path, _ := args["path"].(string)
		if cid == "" || path == "" {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "connection_id and path are required"}}, IsError: true}, nil
		}
		conn, err := db.GetWebshellConnection(cid)
		if err != nil || conn == nil {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "WebShell connection not found"}}, IsError: true}, nil
		}
		output, ok, errMsg := webshellHandler.FileOpWithConnection(conn, "read", path, "", "")
		webshellHandler.CaptureOutput(ctx, cid, "webshell_file_read", "file: "+strings.TrimSpace(path), output)
		if errMsg != "" {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: errMsg}}, IsError: true}, nil
		}
		return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: output}}, IsError: !ok}, nil
	}
	mcpServer.RegisterTool(readTool, readHandler)

	// webshell_file_write
	writeTool := mcp.Tool{
		Name:             builtin.ToolWebshellFileWrite,
		Description:      "Write file content on the specified WebShell connection (overwrites an existing file).",
		ShortDescription: "Write a file on WebShell",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"connection_id": map[string]interface{}{"type": "string", "description": "WebShell connection ID"},
				"path":          map[string]interface{}{"type": "string", "description": "File path"},
				"content":       map[string]interface{}{"type": "string", "description": "The content to write"},
			},
			"required": []string{"connection_id", "path", "content"},
		},
	}
	writeHandler := func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		cid, _ := args["connection_id"].(string)
		path, _ := args["path"].(string)
		content, _ := args["content"].(string)
		if cid == "" || path == "" {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "connection_id and path are required"}}, IsError: true}, nil
		}
		conn, err := db.GetWebshellConnection(cid)
		if err != nil || conn == nil {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "WebShell connection not found"}}, IsError: true}, nil
		}
		output, ok, errMsg := webshellHandler.FileOpWithConnection(conn, "write", path, content, "")
		if errMsg != "" {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: errMsg}}, IsError: true}, nil
		}
		if !ok {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "The write may have failed, output:\n" + output}}, IsError: false}, nil
		}
		return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "Write succeeded\n" + output}}, IsError: false}, nil
	}
	mcpServer.RegisterTool(writeTool, writeHandler)

	logger.Debug("WebShell tools registered successfully")
}

// registerWebshellManagementTools registers WebShell connection management MCP tools
func registerWebshellManagementTools(mcpServer *mcp.Server, db *database.DB, webshellHandler *handler.WebShellHandler, logger *zap.Logger) {
	if db == nil {
		logger.Warn("skipping WebShell management tool registration: db is nil")
		return
	}
	projectIDFromToolArgs := func(ctx context.Context, args map[string]interface{}) string {
		projectID, _ := args["project_id"].(string)
		projectID = strings.TrimSpace(projectID)
		if projectID == "" {
			projectID = strings.TrimSpace(mcp.MCPProjectIDFromContext(ctx))
		}
		return projectID
	}
	explicitProjectIDFromToolArgs := func(args map[string]interface{}) string {
		projectID, _ := args["project_id"].(string)
		return strings.TrimSpace(projectID)
	}
	authorizeWebshellToolProject := func(principal authctx.Principal, permission, projectID string) *mcp.ToolResult {
		projectID = strings.TrimSpace(projectID)
		if projectID == "" {
			return nil
		}
		if projectID == database.ProjectFilterUnbound {
			return nil
		}
		if !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), "project", projectID) {
			return &mcp.ToolResult{
				Content: []mcp.Content{{Type: "text", Text: "No permission to access project: " + projectID}},
				IsError: true,
			}
		}
		return nil
	}

	// manage_webshell_list - list all webshell connections
	listTool := mcp.Tool{
		Name:             builtin.ToolManageWebshellList,
		Description:      "List saved WebShell connections, returning connection ID, URL, type, owning project, remarks, etc. By default, filters by the current conversation's project boundary: project conversations see their own project's connections, conversations not bound to a project see unbound connections; when project_id is explicitly passed, filters by that project.",
		ShortDescription: "List all WebShell connections",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"project_id": map[string]interface{}{
					"type":        "string",
					"description": "Project ID; when omitted, defaults to the current project in a project conversation.",
				},
			},
		},
	}
	listHandler := func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		connections := []database.WebShellConnection{}
		var err error
		if principal, ok := authctx.PrincipalFromContext(ctx); ok {
			projectID := explicitProjectIDFromToolArgs(args)
			if projectID == "" {
				projectID = mcpEffectiveProjectFilter(ctx, db)
			}
			if result := authorizeWebshellToolProject(principal, "webshell:read", projectID); result != nil {
				return result, nil
			}
			connections, err = db.ListWebshellConnectionsForAccess(principal.UserID, principal.ScopeFor("webshell:read"), projectID)
		} else {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "Missing authentication identity"}}, IsError: true}, nil
		}
		if err != nil {
			return &mcp.ToolResult{
				Content: []mcp.Content{{Type: "text", Text: "Failed to get connection list: " + err.Error()}},
				IsError: true,
			}, nil
		}
		if len(connections) == 0 {
			return &mcp.ToolResult{
				Content: []mcp.Content{{Type: "text", Text: "No WebShell connections yet"}},
				IsError: false,
			}, nil
		}
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("Found %d WebShell connection(s):\n\n", len(connections)))
		for _, conn := range connections {
			sb.WriteString(fmt.Sprintf("ID: %s\n", conn.ID))
			sb.WriteString(fmt.Sprintf("  URL: %s\n", conn.URL))
			sb.WriteString(fmt.Sprintf("  Type: %s\n", conn.Type))
			sb.WriteString(fmt.Sprintf("  Method: %s\n", conn.Method))
			sb.WriteString(fmt.Sprintf("  Command parameter: %s\n", conn.CmdParam))
			if conn.ProjectID != "" {
				sb.WriteString(fmt.Sprintf("  Project ID: %s\n", conn.ProjectID))
			} else {
				sb.WriteString("  Project: unbound\n")
			}
			if conn.Remark != "" {
				sb.WriteString(fmt.Sprintf("  Remark: %s\n", conn.Remark))
			}
			sb.WriteString(fmt.Sprintf("  Created at: %s\n", conn.CreatedAt.Format("2006-01-02 15:04:05")))
			sb.WriteString("\n")
		}
		return &mcp.ToolResult{
			Content: []mcp.Content{{Type: "text", Text: sb.String()}},
			IsError: false,
		}, nil
	}
	mcpServer.RegisterTool(listTool, listHandler)

	// manage_webshell_add - add a new webshell connection
	addTool := mcp.Tool{
		Name:             builtin.ToolManageWebshellAdd,
		Description:      "Add a new WebShell connection to the management system. Supports PHP, ASP, ASPX, JSP, and other one-liner webshell types.",
		ShortDescription: "Add a WebShell connection",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"url": map[string]interface{}{
					"type":        "string",
					"description": "Shell address, e.g. http://target.com/shell.php (required)",
				},
				"password": map[string]interface{}{
					"type":        "string",
					"description": "Connection password/key, e.g. the connection password used by Behinder/AntSword",
				},
				"type": map[string]interface{}{
					"type":        "string",
					"description": "Shell type: php, asp, aspx, jsp; defaults to php",
					"enum":        []string{"php", "asp", "aspx", "jsp"},
				},
				"method": map[string]interface{}{
					"type":        "string",
					"description": "Request method: GET or POST; defaults to POST",
					"enum":        []string{"GET", "POST"},
				},
				"cmd_param": map[string]interface{}{
					"type":        "string",
					"description": "Command parameter name; defaults to cmd when omitted",
				},
				"remark": map[string]interface{}{
					"type":        "string",
					"description": "Remark, a recognizable label",
				},
			},
			"required": []string{"url"},
		},
	}
	addHandler := func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		urlStr, _ := args["url"].(string)
		if urlStr == "" {
			return &mcp.ToolResult{
				Content: []mcp.Content{{Type: "text", Text: "Error: the url parameter is required"}},
				IsError: true,
			}, nil
		}

		password, _ := args["password"].(string)
		shellType, _ := args["type"].(string)
		if shellType == "" {
			shellType = "php"
		}
		method, _ := args["method"].(string)
		if method == "" {
			method = "post"
		}
		cmdParam, _ := args["cmd_param"].(string)
		if cmdParam == "" {
			cmdParam = "cmd"
		}
		remark, _ := args["remark"].(string)
		principal, ok := authctx.PrincipalFromContext(ctx)
		if !ok {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "Missing authentication identity"}}, IsError: true}, nil
		}
		projectID := projectIDFromToolArgs(ctx, args)
		if result := authorizeWebshellToolProject(principal, "webshell:write", projectID); result != nil {
			return result, nil
		}

		// generate connection ID
		connID := "ws_" + strings.ReplaceAll(uuid.New().String(), "-", "")[:12]
		conn := &database.WebShellConnection{
			ID:        connID,
			URL:       urlStr,
			Password:  password,
			Type:      strings.ToLower(shellType),
			Method:    strings.ToLower(method),
			CmdParam:  cmdParam,
			Remark:    remark,
			ProjectID: projectID,
			CreatedAt: time.Now(),
		}

		if err := db.CreateWebshellConnection(conn); err != nil {
			return &mcp.ToolResult{
				Content: []mcp.Content{{Type: "text", Text: "Failed to add WebShell connection: " + err.Error()}},
				IsError: true,
			}, nil
		}
		_ = db.SetResourceOwner("webshell", conn.ID, principal.UserID)
		_ = db.AssignResourceToUser(principal.UserID, "webshell", conn.ID)
		projectLine := "Project: unbound"
		if conn.ProjectID != "" {
			projectLine = "Project ID: " + conn.ProjectID
		}

		return &mcp.ToolResult{
			Content: []mcp.Content{{
				Type: "text",
				Text: fmt.Sprintf("WebShell connection added successfully!\n\nConnection ID: %s\nURL: %s\nType: %s\nMethod: %s\nCommand parameter: %s\n%s", conn.ID, conn.URL, conn.Type, conn.Method, conn.CmdParam, projectLine),
			}},
			IsError: false,
		}, nil
	}
	mcpServer.RegisterTool(addTool, addHandler)

	// manage_webshell_update - update a webshell connection
	updateTool := mcp.Tool{
		Name:             builtin.ToolManageWebshellUpdate,
		Description:      "Update information for an existing WebShell connection.",
		ShortDescription: "Update a WebShell connection",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"connection_id": map[string]interface{}{
					"type":        "string",
					"description": "The WebShell connection ID to update (required)",
				},
				"url": map[string]interface{}{
					"type":        "string",
					"description": "New shell address",
				},
				"password": map[string]interface{}{
					"type":        "string",
					"description": "New connection password/key",
				},
				"type": map[string]interface{}{
					"type":        "string",
					"description": "New shell type: php, asp, aspx, jsp",
					"enum":        []string{"php", "asp", "aspx", "jsp"},
				},
				"method": map[string]interface{}{
					"type":        "string",
					"description": "New request method: GET or POST",
					"enum":        []string{"GET", "POST"},
				},
				"cmd_param": map[string]interface{}{
					"type":        "string",
					"description": "New command parameter name",
				},
				"remark": map[string]interface{}{
					"type":        "string",
					"description": "New remark",
				},
				"project_id": map[string]interface{}{
					"type":        "string",
					"description": "New owning project ID; pass an empty string to unbind.",
				},
			},
			"required": []string{"connection_id"},
		},
	}
	updateHandler := func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		connID, _ := args["connection_id"].(string)
		if connID == "" {
			return &mcp.ToolResult{
				Content: []mcp.Content{{Type: "text", Text: "Error: the connection_id parameter is required"}},
				IsError: true,
			}, nil
		}

		// get the existing connection
		existing, err := db.GetWebshellConnection(connID)
		if err != nil || existing == nil {
			return &mcp.ToolResult{
				Content: []mcp.Content{{Type: "text", Text: "The specified WebShell connection was not found: " + connID}},
				IsError: true,
			}, nil
		}

		// update fields (if new values were provided)
		if urlStr, ok := args["url"].(string); ok && urlStr != "" {
			existing.URL = urlStr
		}
		if password, ok := args["password"].(string); ok {
			existing.Password = password
		}
		if shellType, ok := args["type"].(string); ok && shellType != "" {
			existing.Type = strings.ToLower(shellType)
		}
		if method, ok := args["method"].(string); ok && method != "" {
			existing.Method = strings.ToLower(method)
		}
		if cmdParam, ok := args["cmd_param"].(string); ok && cmdParam != "" {
			existing.CmdParam = cmdParam
		}
		if remark, ok := args["remark"].(string); ok {
			existing.Remark = remark
		}
		if projectID, ok := args["project_id"].(string); ok {
			projectID = strings.TrimSpace(projectID)
			if projectID != "" {
				principal, ok := authctx.PrincipalFromContext(ctx)
				if !ok {
					return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "Missing authentication identity"}}, IsError: true}, nil
				}
				if result := authorizeWebshellToolProject(principal, "webshell:write", projectID); result != nil {
					return result, nil
				}
			}
			existing.ProjectID = projectID
		}

		if err := db.UpdateWebshellConnection(existing); err != nil {
			return &mcp.ToolResult{
				Content: []mcp.Content{{Type: "text", Text: "Failed to update WebShell connection: " + err.Error()}},
				IsError: true,
			}, nil
		}

		return &mcp.ToolResult{
			Content: []mcp.Content{{
				Type: "text",
				Text: fmt.Sprintf("WebShell connection updated successfully!\n\nConnection ID: %s\nURL: %s\nType: %s\nMethod: %s\nCommand parameter: %s\nProject ID: %s\nRemark: %s", existing.ID, existing.URL, existing.Type, existing.Method, existing.CmdParam, existing.ProjectID, existing.Remark),
			}},
			IsError: false,
		}, nil
	}
	mcpServer.RegisterTool(updateTool, updateHandler)

	// manage_webshell_delete - delete a webshell connection
	deleteTool := mcp.Tool{
		Name:             builtin.ToolManageWebshellDelete,
		Description:      "Delete the specified WebShell connection.",
		ShortDescription: "Delete a WebShell connection",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"connection_id": map[string]interface{}{
					"type":        "string",
					"description": "The WebShell connection ID to delete (required)",
				},
			},
			"required": []string{"connection_id"},
		},
	}
	deleteHandler := func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		connID, _ := args["connection_id"].(string)
		if connID == "" {
			return &mcp.ToolResult{
				Content: []mcp.Content{{Type: "text", Text: "Error: the connection_id parameter is required"}},
				IsError: true,
			}, nil
		}

		if err := db.DeleteWebshellConnection(connID); err != nil {
			return &mcp.ToolResult{
				Content: []mcp.Content{{Type: "text", Text: "Failed to delete WebShell connection: " + err.Error()}},
				IsError: true,
			}, nil
		}

		return &mcp.ToolResult{
			Content: []mcp.Content{{
				Type: "text",
				Text: fmt.Sprintf("WebShell connection %s was deleted successfully", connID),
			}},
			IsError: false,
		}, nil
	}
	mcpServer.RegisterTool(deleteTool, deleteHandler)

	// manage_webshell_test - test a webshell connection
	testTool := mcp.Tool{
		Name:             builtin.ToolManageWebshellTest,
		Description:      "Test whether the specified WebShell connection is usable by attempting to run a simple command (such as whoami or dir).",
		ShortDescription: "Test a WebShell connection",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"connection_id": map[string]interface{}{
					"type":        "string",
					"description": "The WebShell connection ID to test (required)",
				},
				"command": map[string]interface{}{
					"type":        "string",
					"description": "Test command; defaults to whoami (Linux) or dir (Windows)",
				},
			},
			"required": []string{"connection_id"},
		},
	}
	testHandler := func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		connID, _ := args["connection_id"].(string)
		if connID == "" {
			return &mcp.ToolResult{
				Content: []mcp.Content{{Type: "text", Text: "Error: the connection_id parameter is required"}},
				IsError: true,
			}, nil
		}

		// get the connection
		conn, err := db.GetWebshellConnection(connID)
		if err != nil || conn == nil {
			return &mcp.ToolResult{
				Content: []mcp.Content{{Type: "text", Text: "The specified WebShell connection was not found: " + connID}},
				IsError: true,
			}, nil
		}

		// determine the test command
		testCmd, _ := args["command"].(string)
		if testCmd == "" {
			// choose the default command based on the shell type
			if conn.Type == "asp" || conn.Type == "aspx" {
				testCmd = "dir"
			} else {
				testCmd = "whoami"
			}
		}

		// execute the test command
		output, ok, errMsg := webshellHandler.ExecWithConnection(conn, testCmd)
		if errMsg != "" {
			return &mcp.ToolResult{
				Content: []mcp.Content{{Type: "text", Text: fmt.Sprintf("Connection test failed!\n\nConnection ID: %s\nURL: %s\nError: %s", connID, conn.URL, errMsg)}},
				IsError: true,
			}, nil
		}

		if !ok {
			return &mcp.ToolResult{
				Content: []mcp.Content{{Type: "text", Text: fmt.Sprintf("Connection test failed! HTTP status was not 200\n\nConnection ID: %s\nURL: %s\nOutput: %s", connID, conn.URL, output)}},
				IsError: true,
			}, nil
		}

		return &mcp.ToolResult{
			Content: []mcp.Content{{
				Type: "text",
				Text: fmt.Sprintf("Connection test succeeded!\n\nConnection ID: %s\nURL: %s\nType: %s\n\nTest command: %s\nOutput:\n%s", connID, conn.URL, conn.Type, testCmd, output),
			}},
			IsError: false,
		}, nil
	}
	mcpServer.RegisterTool(testTool, testHandler)

	logger.Debug("WebShell management tools registered successfully")
}

// initializeKnowledge initializes the knowledge base components (for dynamic initialization)
func initializeKnowledge(
	cfg *config.Config,
	db *database.DB,
	knowledgeDBConn *database.DB,
	mcpServer *mcp.Server,
	agentHandler *handler.AgentHandler,
	app *App, // pass the App reference so the knowledge base components can be updated
	logger *zap.Logger,
) (*handler.KnowledgeHandler, error) {
	// determine the knowledge base database path
	knowledgeDBPath := cfg.Database.KnowledgeDBPath
	var knowledgeDB *sql.DB

	if knowledgeDBPath != "" {
		// use a separate knowledge base database
		// ensure the directory exists
		if err := os.MkdirAll(filepath.Dir(knowledgeDBPath), 0755); err != nil {
			return nil, fmt.Errorf("failed to create knowledge base database directory: %w", err)
		}

		var err error
		knowledgeDBConn, err = database.NewKnowledgeDB(knowledgeDBPath, logger)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize knowledge base database: %w", err)
		}
		knowledgeDB = knowledgeDBConn.DB
		logger.Info("use a separate knowledge base database", zap.String("path", knowledgeDBPath))
	} else {
		// backward compatibility: use the conversation database
		knowledgeDB = db.DB
		logger.Info("storing knowledge base data in the conversation database (recommend configuring knowledge_db_path to separate the data)")
	}

	// create knowledge base manager
	knowledgeManager := knowledge.NewManager(knowledgeDB, cfg.Knowledge.BasePath, logger)

	// create embedder
	// use the OpenAI config's API key (if not specified in the knowledge base config)
	if cfg.Knowledge.Embedding.APIKey == "" {
		cfg.Knowledge.Embedding.APIKey = cfg.OpenAI.APIKey
	}
	if cfg.Knowledge.Embedding.BaseURL == "" {
		cfg.Knowledge.Embedding.BaseURL = cfg.OpenAI.BaseURL
	}

	embedder, err := knowledge.NewEmbedder(context.Background(), &cfg.Knowledge, &cfg.OpenAI, logger)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize knowledge base embedder: %w", err)
	}

	// create retriever (Eino MultiQuery + reranking pipeline)
	retrievalConfig := knowledge.RetrievalConfigFromYAML(cfg.Knowledge.Retrieval)
	knowledgeRetriever := knowledge.NewRetriever(knowledgeDB, embedder, retrievalConfig, logger)
	if err := knowledge.WireRetrieverPipeline(context.Background(), knowledgeRetriever, &cfg.OpenAI); err != nil {
		return nil, fmt.Errorf("failed to initialize knowledge base retrieval pipeline: %w", err)
	}

	// create indexer (Eino Compose chain)
	knowledgeIndexer, err := knowledge.NewIndexer(context.Background(), knowledgeDB, embedder, logger, &cfg.Knowledge)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize knowledge base indexer: %w", err)
	}

	// register the knowledge retrieval tool with the MCP server
	knowledge.RegisterKnowledgeTool(mcpServer, knowledgeRetriever, knowledgeManager, logger)

	// create knowledge base API handler
	knowledgeHandler := handler.NewKnowledgeHandler(knowledgeManager, knowledgeRetriever, knowledgeIndexer, db, logger)
	if app != nil && app.auditSvc != nil {
		knowledgeHandler.SetAudit(app.auditSvc)
	}
	logger.Info("knowledge base module initialization complete", zap.Bool("handler_created", knowledgeHandler != nil))

	// set the knowledge base manager on the AgentHandler so retrieval logs can be recorded
	agentHandler.SetKnowledgeManager(knowledgeManager)

	// update the knowledge base components in App (if App is not nil, this is a dynamic initialization)
	if app != nil {
		app.knowledgeManager = knowledgeManager
		app.knowledgeRetriever = knowledgeRetriever
		app.knowledgeIndexer = knowledgeIndexer
		app.knowledgeHandler = knowledgeHandler
		// if a separate database is used, update knowledgeDB
		if knowledgeDBPath != "" {
			app.knowledgeDB = knowledgeDBConn
		}
		logger.Info("App's knowledge base components have been updated")
	}

	// scan the knowledge base and build the index (async)
	go func() {
		itemsToIndex, err := knowledgeManager.ScanKnowledgeBase()
		if err != nil {
			logger.Warn("failed to scan knowledge base", zap.Error(err))
			return
		}

		// check whether an index already exists
		hasIndex, err := knowledgeIndexer.HasIndex()
		if err != nil {
			logger.Warn("failed to check index status", zap.Error(err))
			return
		}

		if hasIndex {
			// if an index already exists, only index newly added or updated items
			if len(itemsToIndex) > 0 {
				logger.Info("detected an existing knowledge base index, starting incremental indexing", zap.Int("count", len(itemsToIndex)))
				ctx := context.Background()
				consecutiveFailures := 0
				var firstFailureItemID string
				var firstFailureError error
				failedCount := 0

				for _, itemID := range itemsToIndex {
					if err := knowledgeIndexer.IndexItem(ctx, itemID); err != nil {
						failedCount++
						consecutiveFailures++

						if consecutiveFailures == 1 {
							firstFailureItemID = itemID
							firstFailureError = err
							logger.Warn("failed to index knowledge item", zap.String("itemId", itemID), zap.Error(err))
						}

						// if 2 consecutive failures occur, stop incremental indexing immediately
						if consecutiveFailures >= 2 {
							logger.Error("too many consecutive indexing failures, stopping incremental indexing immediately",
								zap.Int("consecutiveFailures", consecutiveFailures),
								zap.Int("totalItems", len(itemsToIndex)),
								zap.String("firstFailureItemId", firstFailureItemID),
								zap.Error(firstFailureError),
							)
							break
						}
						continue
					}

					// reset the consecutive-failure count on success
					if consecutiveFailures > 0 {
						consecutiveFailures = 0
						firstFailureItemID = ""
						firstFailureError = nil
					}
				}
				logger.Info("incremental indexing complete", zap.Int("totalItems", len(itemsToIndex)), zap.Int("failedCount", failedCount))
			} else {
				logger.Info("detected an existing knowledge base index; no new or updated items need indexing")
			}
			return
		}

		// cold start: only build the index for knowledge items that have no vector yet (same semantics as IndexMissing)
		logger.Info("no knowledge base index detected, starting automatic index build")
		ctx := context.Background()
		if err := knowledgeIndexer.IndexMissing(ctx); err != nil {
			logger.Warn("failed to automatically build the knowledge base index", zap.Error(err))
		}
	}()

	return knowledgeHandler, nil
}

// corsMiddleware allows same-origin requests, valid Chromium extension
// origins, and exact origins explicitly configured by the operator. CORS is
// not an authentication boundary; API access still requires a valid session.
func corsMiddleware(configuredOrigins []string) gin.HandlerFunc {
	allowedOrigins := make(map[string]struct{}, len(configuredOrigins))
	for _, origin := range configuredOrigins {
		if normalized, ok := normalizeCORSOrigin(origin); ok {
			allowedOrigins[normalized] = struct{}{}
		}
	}

	return func(c *gin.Context) {
		origin := strings.TrimSpace(c.GetHeader("Origin"))
		if origin != "" {
			c.Writer.Header().Add("Vary", "Origin")
			normalized, valid := normalizeCORSOrigin(origin)
			_, explicitlyAllowed := allowedOrigins[normalized]
			parsed, _ := url.Parse(origin)
			sameHost := valid && strings.EqualFold(parsed.Host, c.Request.Host)
			browserExtension := valid && isChromiumExtensionOrigin(parsed)
			if !sameHost && !browserExtension && !explicitlyAllowed {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "cross-origin request denied"})
				return
			}
			c.Writer.Header().Set("Access-Control-Allow-Origin", origin)
			c.Writer.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		c.Writer.Header().Set("Access-Control-Allow-Headers", "Content-Type, Content-Length, Accept-Encoding, X-CSRF-Token, Authorization, accept, origin, Cache-Control, X-Requested-With")
		c.Writer.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS, GET, PUT, DELETE")
		c.Writer.Header().Set("Access-Control-Max-Age", "600")

		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(204)
			return
		}

		c.Next()
	}
}

// isChromiumExtensionOrigin accepts only Chrome's canonical 32-character
// extension IDs (letters a-p). It does not allow arbitrary custom schemes or
// web origins, and the extension must separately obtain host permission.
func isChromiumExtensionOrigin(origin *url.URL) bool {
	if origin == nil || !strings.EqualFold(origin.Scheme, "chrome-extension") || origin.Port() != "" {
		return false
	}
	id := strings.ToLower(origin.Hostname())
	if len(id) != 32 {
		return false
	}
	for _, ch := range id {
		if ch < 'a' || ch > 'p' {
			return false
		}
	}
	return true
}

// normalizeCORSOrigin validates and canonicalizes a serialized origin. CORS
// origins never contain credentials, paths, query strings, or fragments.
func normalizeCORSOrigin(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "*" || strings.EqualFold(raw, "null") {
		return "", false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil ||
		(parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", false
	}
	return strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host), true
}

// artifactEncryptionFromConfig builds the artifact keyring from YAML and
// environment overrides. VERITYSEC_ARTIFACT_ENCRYPTION_KEYS accepts
// id=base64 pairs separated by commas or semicolons; a single
// VERITYSEC_ARTIFACT_ENCRYPTION_KEY is also accepted. Invalid keys are reported
// by artifactstream.New, which then falls back to plaintext.
func artifactEncryptionFromConfig(agentCfg config.AgentConfig) (artifactstream.Encryption, error) {
	out := artifactstream.Encryption{
		Keys:        map[string][]byte{},
		ActiveKeyID: strings.TrimSpace(agentCfg.EnvironmentArtifactEncryptionKeyID),
	}
	var firstErr error
	decode := func(id, encoded string) {
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("artifact encryption key %q: %w", id, err)
			}
			return
		}
		out.Keys[id] = key
	}
	for id, encoded := range agentCfg.EnvironmentArtifactEncryptionKeys {
		decode(id, encoded)
	}
	if id := strings.TrimSpace(os.Getenv("VERITYSEC_ARTIFACT_ENCRYPTION_KEY_ID")); id != "" {
		out.ActiveKeyID = id
	}
	if encoded := strings.TrimSpace(os.Getenv("VERITYSEC_ARTIFACT_ENCRYPTION_KEY")); encoded != "" {
		id := out.ActiveKeyID
		if id == "" {
			id = "v1"
		}
		decode(id, encoded)
	}
	for _, pair := range strings.FieldsFunc(os.Getenv("VERITYSEC_ARTIFACT_ENCRYPTION_KEYS"), func(r rune) bool {
		return r == ',' || r == ';' || r == '\n'
	}) {
		id, encoded, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if !ok {
			if firstErr == nil {
				firstErr = fmt.Errorf("artifact encryption pair %q is not id=base64", pair)
			}
			continue
		}
		decode(strings.TrimSpace(id), encoded)
	}
	if len(out.Keys) == 0 {
		return artifactstream.Encryption{}, firstErr
	}
	return out, firstErr
}
