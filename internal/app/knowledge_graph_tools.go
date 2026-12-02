package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"veritysec/internal/database"
	"veritysec/internal/mcp"
	"veritysec/internal/mcp/builtin"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

func registerKnowledgeGraphTools(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	registerAddKnowledgeNodeTool(mcpServer, db, logger)
	registerAddKnowledgeEdgeTool(mcpServer, db, logger)
	registerQueryKnowledgeGraphTool(mcpServer, db, logger)
	if logger != nil {
		logger.Debug("Knowledge graph MCP tools registered")
	}
}

func registerAddKnowledgeNodeTool(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	tool := mcp.Tool{
		Name:             builtin.ToolAddKnowledgeNode,
		Description:      "Add a node to the engagement's knowledge graph. Use this to record discovered entities: hosts, services, endpoints, credentials, vulnerabilities, findings, tool outputs, or notes. Each node has a type, label, and optional structured data. The knowledge graph persists across conversation turns and builds a reusable map of the target environment.",
		ShortDescription: "Add a node to the engagement knowledge graph",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"node_type": map[string]interface{}{
					"type":        "string",
					"enum":        []string{"host", "service", "endpoint", "credential", "vulnerability", "finding", "tool_output", "note"},
					"description": "Type of entity being recorded",
				},
				"label": map[string]interface{}{
					"type":        "string",
					"description": "Human-readable label, e.g. '192.168.1.1', 'Apache/2.4.49', '/api/login'",
				},
				"data": map[string]interface{}{
					"type":        "object",
					"description": "Structured data about the node (port numbers, versions, paths, etc.)",
				},
			},
			"required": []string{"node_type", "label"},
		},
	}
	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		engID, err := engagementIDFromToolCtx(db, ctx)
		if err != nil {
			return textResult(err.Error(), true), nil
		}
		nodeType := strings.TrimSpace(strArg(args, "node_type"))
		label := strings.TrimSpace(strArg(args, "label"))
		if nodeType == "" || label == "" {
			return textResult("node_type and label are required", true), nil
		}
		dataBytes := []byte("{}")
		if d, ok := args["data"]; ok && d != nil {
			dataBytes, _ = json.Marshal(d)
		}
		id := uuid.NewString()
		_, err = db.Exec(`INSERT INTO knowledge_nodes (id, engagement_id, node_type, label, data_json, discovered_by, created_at)
			VALUES (?, ?, ?, ?, ?, 'agent', ?)`, id, engID, nodeType, label, string(dataBytes), time.Now().UTC())
		if err != nil {
			return textResult(fmt.Sprintf("failed to add knowledge node: %v", err), true), nil
		}
		return textResult(fmt.Sprintf("Knowledge node added: %s [%s] (id: %s)", label, nodeType, id), false), nil
	})
}

func registerAddKnowledgeEdgeTool(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	tool := mcp.Tool{
		Name:             builtin.ToolAddKnowledgeEdge,
		Description:      "Add a relationship edge between two knowledge graph nodes. Edge types: 'hosts' (host→service), 'exposes' (service→endpoint), 'exploits' (vulnerability→service), 'leads_to' (finding→finding), 'authenticates' (credential→service), 'discovered' (tool_output→any), 'related' (general association), 'blocks' (defense→attack).",
		ShortDescription: "Add an edge between knowledge graph nodes",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"source_node_id": map[string]interface{}{
					"type":        "string",
					"description": "ID of the source node",
				},
				"target_node_id": map[string]interface{}{
					"type":        "string",
					"description": "ID of the target node",
				},
				"edge_type": map[string]interface{}{
					"type":        "string",
					"enum":        []string{"hosts", "exposes", "exploits", "leads_to", "authenticates", "discovered", "related", "blocks"},
					"description": "Type of relationship",
				},
				"data": map[string]interface{}{
					"type":        "object",
					"description": "Optional structured data about the relationship",
				},
			},
			"required": []string{"source_node_id", "target_node_id", "edge_type"},
		},
	}
	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		engID, err := engagementIDFromToolCtx(db, ctx)
		if err != nil {
			return textResult(err.Error(), true), nil
		}
		src := strings.TrimSpace(strArg(args, "source_node_id"))
		tgt := strings.TrimSpace(strArg(args, "target_node_id"))
		edgeType := strings.TrimSpace(strArg(args, "edge_type"))
		if src == "" || tgt == "" || edgeType == "" {
			return textResult("source_node_id, target_node_id, and edge_type are required", true), nil
		}
		dataBytes := []byte("{}")
		if d, ok := args["data"]; ok && d != nil {
			dataBytes, _ = json.Marshal(d)
		}
		id := uuid.NewString()
		_, err = db.Exec(`INSERT INTO knowledge_edges (id, engagement_id, source_node_id, target_node_id, edge_type, data_json, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, id, engID, src, tgt, edgeType, string(dataBytes), time.Now().UTC())
		if err != nil {
			return textResult(fmt.Sprintf("failed to add knowledge edge: %v", err), true), nil
		}
		return textResult(fmt.Sprintf("Edge added: %s -[%s]-> %s (id: %s)", src, edgeType, tgt, id), false), nil
	})
}

func registerQueryKnowledgeGraphTool(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	tool := mcp.Tool{
		Name:             builtin.ToolQueryKnowledgeGraph,
		Description:      "Query the engagement's knowledge graph. Returns nodes and edges matching the filter criteria. Use this to recall what has been discovered about the target, find paths between entities, or enumerate all known services/endpoints/credentials.",
		ShortDescription: "Query the engagement knowledge graph",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"node_type": map[string]interface{}{
					"type":        "string",
					"description": "Filter by node type (optional)",
				},
				"label_contains": map[string]interface{}{
					"type":        "string",
					"description": "Filter nodes whose label contains this text (optional)",
				},
				"include_edges": map[string]interface{}{
					"type":        "boolean",
					"description": "Include edges connected to matching nodes (default true)",
				},
			},
		},
	}
	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		engID, err := engagementIDFromToolCtx(db, ctx)
		if err != nil {
			return textResult(err.Error(), true), nil
		}
		nodeType := strings.TrimSpace(strArg(args, "node_type"))
		labelFilter := strings.TrimSpace(strArg(args, "label_contains"))
		includeEdges := true
		if v, ok := args["include_edges"]; ok {
			if b, ok := v.(bool); ok {
				includeEdges = b
			}
		}

		query := "SELECT id, node_type, label, data_json, discovered_by, created_at FROM knowledge_nodes WHERE engagement_id = ?"
		qargs := []interface{}{engID}
		if nodeType != "" {
			query += " AND node_type = ?"
			qargs = append(qargs, nodeType)
		}
		if labelFilter != "" {
			query += " AND label LIKE ?"
			qargs = append(qargs, "%"+labelFilter+"%")
		}
		query += " ORDER BY created_at"
		rows, err := db.Query(query, qargs...)
		if err != nil {
			return textResult(fmt.Sprintf("query failed: %v", err), true), nil
		}
		defer rows.Close()

		var sb strings.Builder
		nodeIDs := map[string]bool{}
		count := 0
		for rows.Next() {
			var id, nt, lbl, dataJSON, disc string
			var created time.Time
			if err := rows.Scan(&id, &nt, &lbl, &dataJSON, &disc, &created); err != nil {
				continue
			}
			nodeIDs[id] = true
			count++
			sb.WriteString(fmt.Sprintf("- [%s] %s (id: %s, by: %s)\n", nt, lbl, id, disc))
			if dataJSON != "{}" && dataJSON != "" {
				sb.WriteString(fmt.Sprintf("  data: %s\n", dataJSON))
			}
		}

		if count == 0 {
			return textResult("No knowledge nodes found matching the criteria.", false), nil
		}
		result := fmt.Sprintf("%d node(s) found:\n%s", count, sb.String())

		if includeEdges && len(nodeIDs) > 0 {
			edgeRows, err := db.Query(`SELECT e.id, e.source_node_id, e.target_node_id, e.edge_type,
				COALESCE(sn.label,'?'), COALESCE(tn.label,'?')
				FROM knowledge_edges e
				LEFT JOIN knowledge_nodes sn ON sn.id = e.source_node_id
				LEFT JOIN knowledge_nodes tn ON tn.id = e.target_node_id
				WHERE e.engagement_id = ? ORDER BY e.created_at`, engID)
			if err == nil {
				defer edgeRows.Close()
				var esb strings.Builder
				ecount := 0
				for edgeRows.Next() {
					var eid, src, tgt, et, srcLabel, tgtLabel string
					if err := edgeRows.Scan(&eid, &src, &tgt, &et, &srcLabel, &tgtLabel); err != nil {
						continue
					}
					if !nodeIDs[src] && !nodeIDs[tgt] {
						continue
					}
					ecount++
					esb.WriteString(fmt.Sprintf("- %s -[%s]-> %s\n", srcLabel, et, tgtLabel))
				}
				if ecount > 0 {
					result += fmt.Sprintf("\n%d related edge(s):\n%s", ecount, esb.String())
				}
			}
		}
		return textResult(result, false), nil
	})
}
