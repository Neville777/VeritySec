package database

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "github.com/mattn/go-sqlite3"
	"go.uber.org/zap"
)

// Legacy installations created attack chains and facts with cascading foreign
// keys. Startup must rebuild both without losing rows, then keep them when the
// conversation or project is deleted.
func TestLegacyEnvironmentTablesMigrateOnStartup(t *testing.T) {
	sqlDB, err := sql.Open("sqlite3", sqliteOpenDSN(filepath.Join(t.TempDir(), "legacy.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	db := &DB{DB: sqlDB, logger: zap.NewNop()}
	for _, ddl := range []string{
		`CREATE TABLE conversations (id TEXT PRIMARY KEY)`,
		`CREATE TABLE tool_executions (id TEXT PRIMARY KEY)`,
		`CREATE TABLE projects (id TEXT PRIMARY KEY)`,
		`CREATE TABLE attack_chain_nodes (id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL, environment_id TEXT,
			node_type TEXT NOT NULL, node_name TEXT NOT NULL, tool_execution_id TEXT, metadata TEXT, risk_score INTEGER DEFAULT 0,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE,
			FOREIGN KEY (tool_execution_id) REFERENCES tool_executions(id) ON DELETE SET NULL)`,
		`CREATE TABLE attack_chain_edges (id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL, source_node_id TEXT NOT NULL,
			target_node_id TEXT NOT NULL, edge_type TEXT NOT NULL, weight INTEGER DEFAULT 1,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE,
			FOREIGN KEY (source_node_id) REFERENCES attack_chain_nodes(id) ON DELETE CASCADE,
			FOREIGN KEY (target_node_id) REFERENCES attack_chain_nodes(id) ON DELETE CASCADE)`,
		`CREATE TABLE project_facts (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, environment_id TEXT, fact_key TEXT NOT NULL,
			category TEXT NOT NULL DEFAULT 'note', summary TEXT NOT NULL DEFAULT '', body TEXT, confidence TEXT NOT NULL DEFAULT 'tentative',
			source_conversation_id TEXT, source_message_id TEXT, pinned INTEGER NOT NULL DEFAULT 0, related_vulnerability_id TEXT,
			created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL,
			FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE, UNIQUE(project_id, fact_key))`,
		`CREATE TABLE project_fact_edges (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, source_fact_key TEXT NOT NULL,
			target_fact_key TEXT NOT NULL, edge_type TEXT NOT NULL, confidence TEXT NOT NULL DEFAULT 'tentative',
			source_conversation_id TEXT, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL,
			FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
			UNIQUE(project_id, source_fact_key, target_fact_key, edge_type))`,
	} {
		if _, err := db.Exec(ddl); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO conversations (id) VALUES ('c1')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO projects (id) VALUES ('p1')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO attack_chain_nodes (id, conversation_id, environment_id, node_type, node_name) VALUES ('n1','c1','env-1','tool','nmap')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO attack_chain_edges (id, conversation_id, source_node_id, target_node_id, edge_type) VALUES ('e1','c1','n1','n1','leads_to')`); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"a", "b"} {
		if _, err := db.Exec(`INSERT INTO project_facts (id, project_id, environment_id, fact_key, created_at, updated_at) VALUES (?,?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`, "f-"+key, "p1", "env-1", key); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO project_fact_edges (id, project_id, source_fact_key, target_fact_key, edge_type, created_at, updated_at) VALUES ('fe1','p1','a','b','supports',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}

	if err := db.migrateAttackChainConversationFK(); err != nil {
		t.Fatal(err)
	}
	if err := db.migrateProjectFactProjectFK(); err != nil {
		t.Fatal(err)
	}
	// Second pass must be a no-op.
	if err := db.migrateAttackChainConversationFK(); err != nil {
		t.Fatal(err)
	}
	if err := db.migrateProjectFactProjectFK(); err != nil {
		t.Fatal(err)
	}

	if _, err := db.Exec(`DELETE FROM conversations WHERE id='c1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM projects WHERE id='p1'`); err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string]int{
		`SELECT COUNT(*) FROM attack_chain_nodes`:                               1,
		`SELECT COUNT(*) FROM attack_chain_edges`:                               1,
		`SELECT COUNT(*) FROM project_facts`:                                    2,
		`SELECT COUNT(*) FROM project_fact_edges`:                               1,
		`SELECT COUNT(*) FROM attack_chain_nodes WHERE conversation_id IS NULL`: 1,
		`SELECT COUNT(*) FROM project_facts WHERE project_id IS NULL`:           2,
	} {
		var got int
		if err := db.QueryRow(query).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("%s = %d, want %d", query, got, want)
		}
	}
}
