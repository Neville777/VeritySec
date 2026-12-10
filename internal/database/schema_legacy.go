package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"go.uber.org/zap"
)

// This is a historical foreign-key semantic migration, not a column repair
// list. Rebuild from the latest definition while retaining extra columns,
// indexes, triggers and dependent rows in old installations.
func (db *DB) migrateVulnerabilitiesConversationFK() error {
	ok, err := vulnerabilitiesConversationFKOnDeleteSetNull(db.DB)
	if err != nil || ok {
		return err
	}
	reference, err := openSchemaReference(applicationSchema)
	if err != nil {
		return err
	}
	defer reference.Close()
	var latest string
	if err := reference.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name='vulnerabilities'`).Scan(&latest); err != nil {
		return err
	}
	createNew := "CREATE TABLE vulnerabilities_new " + latest[strings.Index(latest, "("):]

	// Changing foreign_keys inside a transaction is ineffective. Pin one
	// connection and disable it before the transaction to avoid cascading drops.
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF"); err != nil {
		return err
	}
	defer conn.ExecContext(ctx, "PRAGMA foreign_keys=ON")
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(createNew); err != nil {
		return err
	}
	var original string
	if err := tx.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name='vulnerabilities'`).Scan(&original); err != nil {
		return err
	}
	definitions, err := columnDefinitions(original)
	if err != nil {
		return err
	}
	oldColumns, err := schemaColumns(tx, "vulnerabilities")
	if err != nil {
		return err
	}
	newColumns, err := schemaColumns(tx, "vulnerabilities_new")
	if err != nil {
		return err
	}
	present := map[string]bool{}
	for _, c := range newColumns {
		present[strings.ToLower(c.name)] = true
	}
	var names, values []string
	for _, c := range oldColumns {
		key := strings.ToLower(c.name)
		if !present[key] {
			if _, err := tx.Exec("ALTER TABLE vulnerabilities_new ADD COLUMN " + definitions[key]); err != nil {
				return fmt.Errorf("failed to preserve extra vulnerability field %s: %w", c.name, err)
			}
		}
		if c.hidden != 0 {
			continue
		}
		quoted := quoteSchemaName(c.name)
		names = append(names, quoted)
		if key == "retest_log" {
			values = append(values, "COALESCE("+quoted+", '')")
		} else {
			values = append(values, quoted)
		}
	}
	rows, err := tx.Query(`SELECT sql FROM sqlite_master WHERE tbl_name='vulnerabilities' AND type IN ('index','trigger') AND sql IS NOT NULL ORDER BY type, name`)
	if err != nil {
		return err
	}
	var objects []string
	for rows.Next() {
		var ddl string
		if err := rows.Scan(&ddl); err != nil {
			rows.Close()
			return err
		}
		objects = append(objects, ddl)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	copyRows := "INSERT INTO vulnerabilities_new (" + strings.Join(names, ",") + ") SELECT " + strings.Join(values, ",") + " FROM vulnerabilities"
	if _, err := tx.Exec(copyRows); err != nil {
		return fmt.Errorf("failed to preserve vulnerability data: %w", err)
	}
	if _, err := tx.Exec("DROP TABLE vulnerabilities"); err != nil {
		return err
	}
	if _, err := tx.Exec("ALTER TABLE vulnerabilities_new RENAME TO vulnerabilities"); err != nil {
		return err
	}
	for _, ddl := range objects {
		if _, err := tx.Exec(ddl); err != nil {
			return err
		}
	}
	rows, err = tx.Query("PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	violation := rows.Next()
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if violation {
		return fmt.Errorf("vulnerability foreign key migration validation failed, original data has been preserved")
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	db.logger.Info("vulnerabilities table migrated: vulnerability records are preserved when a conversation is deleted", zap.Int("preserved_columns", len(oldColumns)))
	return nil
}

func vulnerabilitiesConversationFKOnDeleteSetNull(db *sql.DB) (bool, error) {
	rows, err := db.Query(`PRAGMA foreign_key_list(vulnerabilities)`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var id, seq int
		var table, from, to, onUpdate, onDelete, match string
		if err := rows.Scan(&id, &seq, &table, &from, &to, &onUpdate, &onDelete, &match); err != nil {
			return false, err
		}
		if from == "conversation_id" {
			found = true
			if !strings.EqualFold(onDelete, "SET NULL") {
				return false, nil
			}
		}
	}
	return found, rows.Err()
}

// migrateAttackChainConversationFK makes attack chains environment-owned state:
// deleting the conversation that produced a chain keeps its nodes and edges, and
// edges are stamped with the same environment as their nodes. The migration is
// idempotent and only rebuilds tables whose foreign-key semantics are stale.
func (db *DB) migrateAttackChainConversationFK() error {
	nodesNeed, err := db.foreignKeyNeedsSetNull("attack_chain_nodes", "conversation_id")
	if err != nil {
		return err
	}
	edgesNeed, err := db.foreignKeyNeedsSetNull("attack_chain_edges", "conversation_id")
	if err != nil {
		return err
	}
	if !nodesNeed && !edgesNeed {
		return nil
	}
	if edgesNeed {
		if err := db.rebuildTableFromReference("attack_chain_edges"); err != nil {
			return fmt.Errorf("failed to migrate attack_chain_edges: %w", err)
		}
	}
	if nodesNeed {
		if err := db.rebuildTableFromReference("attack_chain_nodes"); err != nil {
			return fmt.Errorf("failed to migrate attack_chain_nodes: %w", err)
		}
	}
	db.logger.Info("attack chain tables migrated: nodes and edges survive conversation deletion")
	return nil
}

// migrateProjectFactProjectFK keeps facts and fact edges when the organizational
// project is deleted. Their environment_id remains the ownership boundary.
func (db *DB) migrateProjectFactProjectFK() error {
	factsNeed, err := db.foreignKeyNeedsSetNull("project_facts", "project_id")
	if err != nil {
		return err
	}
	edgesNeed, err := db.foreignKeyNeedsSetNull("project_fact_edges", "project_id")
	if err != nil {
		return err
	}
	if !factsNeed && !edgesNeed {
		return nil
	}
	if edgesNeed {
		if err := db.rebuildTableFromReference("project_fact_edges"); err != nil {
			return fmt.Errorf("failed to migrate project_fact_edges: %w", err)
		}
	}
	if factsNeed {
		if err := db.rebuildTableFromReference("project_facts"); err != nil {
			return fmt.Errorf("failed to migrate project_facts: %w", err)
		}
	}
	db.logger.Info("project fact tables migrated: facts and edges survive project deletion")
	return nil
}

// foreignKeyNeedsSetNull reports whether table.column must be rebuilt: the table
// must exist, the column must be nullable, and its conversation/project foreign
// key must use ON DELETE SET NULL.
func (db *DB) foreignKeyNeedsSetNull(table, column string) (bool, error) {
	var notNull int
	err := db.QueryRow(`SELECT "notnull" FROM pragma_table_info(?) WHERE name = ?`, table, column).Scan(&notNull)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if notNull != 0 {
		return true, nil
	}
	found := false
	rows, err := db.Query(`PRAGMA foreign_key_list(` + quoteSchemaName(table) + `)`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, seq int
		var refTable, from, to, onUpdate, onDelete, match string
		if err := rows.Scan(&id, &seq, &refTable, &from, &to, &onUpdate, &onDelete, &match); err != nil {
			return false, err
		}
		if from == column {
			found = true
			if !strings.EqualFold(onDelete, "SET NULL") {
				return true, nil
			}
		}
	}
	return !found, rows.Err()
}

// rebuildTableFromReference rebuilds a table from the embedded latest schema,
// preserving every existing row, extra legacy columns, indexes and triggers.
// Foreign keys are disabled on one pinned connection so dropping the old table
// cannot cascade away dependent environment state.
func (db *DB) rebuildTableFromReference(table string) error {
	reference, err := openSchemaReference(applicationSchema)
	if err != nil {
		return err
	}
	defer reference.Close()
	var latest string
	if err := reference.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&latest); err != nil {
		return err
	}
	open := strings.Index(latest, "(")
	if open < 0 {
		return fmt.Errorf("schema for %s has no column list", table)
	}
	newTable := table + "_new"
	createNew := "CREATE TABLE " + quoteSchemaName(newTable) + " " + latest[open:]

	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF"); err != nil {
		return err
	}
	defer conn.ExecContext(ctx, "PRAGMA foreign_keys=ON")
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DROP TABLE IF EXISTS " + quoteSchemaName(newTable)); err != nil {
		return err
	}
	if _, err := tx.Exec(createNew); err != nil {
		return err
	}
	var original string
	if err := tx.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&original); err != nil {
		return err
	}
	definitions, err := columnDefinitions(original)
	if err != nil {
		return err
	}
	oldColumns, err := schemaColumns(tx, table)
	if err != nil {
		return err
	}
	newColumns, err := schemaColumns(tx, newTable)
	if err != nil {
		return err
	}
	present := map[string]bool{}
	for _, c := range newColumns {
		present[strings.ToLower(c.name)] = true
	}
	var names, values []string
	for _, c := range oldColumns {
		key := strings.ToLower(c.name)
		if !present[key] {
			definition, ok := definitions[key]
			if !ok {
				return fmt.Errorf("table %s column %s has no definition to preserve", table, c.name)
			}
			if _, err := tx.Exec("ALTER TABLE " + quoteSchemaName(newTable) + " ADD COLUMN " + definition); err != nil {
				return fmt.Errorf("failed to preserve extra %s field %s: %w", table, c.name, err)
			}
		}
		if c.hidden != 0 {
			continue
		}
		quoted := quoteSchemaName(c.name)
		names = append(names, quoted)
		values = append(values, quoted)
	}
	rows, err := tx.Query(`SELECT sql FROM sqlite_master WHERE tbl_name=? AND type IN ('index','trigger') AND sql IS NOT NULL ORDER BY type, name`, table)
	if err != nil {
		return err
	}
	var objects []string
	for rows.Next() {
		var ddl string
		if err := rows.Scan(&ddl); err != nil {
			rows.Close()
			return err
		}
		objects = append(objects, ddl)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	copyRows := "INSERT INTO " + quoteSchemaName(newTable) + " (" + strings.Join(names, ",") + ") SELECT " + strings.Join(values, ",") + " FROM " + quoteSchemaName(table)
	if _, err := tx.Exec(copyRows); err != nil {
		return fmt.Errorf("failed to preserve %s rows: %w", table, err)
	}
	if _, err := tx.Exec("DROP TABLE " + quoteSchemaName(table)); err != nil {
		return err
	}
	if _, err := tx.Exec("ALTER TABLE " + quoteSchemaName(newTable) + " RENAME TO " + quoteSchemaName(table)); err != nil {
		return err
	}
	for _, ddl := range objects {
		if _, err := tx.Exec(ddl); err != nil {
			return fmt.Errorf("failed to recreate %s schema object: %w", table, err)
		}
	}
	rows, err = tx.Query("PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	violation := rows.Next()
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if violation {
		return fmt.Errorf("%s foreign key migration validation failed, original data preserved", table)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}
