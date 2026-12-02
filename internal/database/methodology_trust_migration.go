package database

import (
	"context"
	"strings"
)

func (db *DB) migrateMethodologyTrustLevelConstraint() error {
	var ddl string
	err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name='learned_methodologies'`).Scan(&ddl)
	if err != nil {
		return nil
	}
	if strings.Contains(ddl, "'tested'") {
		return nil
	}

	reference, err := openSchemaReference(applicationSchema)
	if err != nil {
		return err
	}
	defer reference.Close()

	var latest string
	if err := reference.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name='learned_methodologies'`).Scan(&latest); err != nil {
		return err
	}
	createNew := "CREATE TABLE learned_methodologies_new " + latest[strings.Index(latest, "("):]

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

	oldColumns, err := schemaColumns(tx, "learned_methodologies")
	if err != nil {
		return err
	}
	newColumns, err := schemaColumns(tx, "learned_methodologies_new")
	if err != nil {
		return err
	}
	newSet := map[string]bool{}
	for _, c := range newColumns {
		newSet[strings.ToLower(c.name)] = true
	}
	oldDefs, err := columnDefinitions(ddl)
	if err != nil {
		return err
	}
	for _, c := range oldColumns {
		key := strings.ToLower(c.name)
		if !newSet[key] {
			if def, ok := oldDefs[key]; ok {
				tx.Exec("ALTER TABLE learned_methodologies_new ADD COLUMN " + def)
			}
		}
	}

	var names []string
	for _, c := range oldColumns {
		if c.hidden != 0 {
			continue
		}
		if newSet[strings.ToLower(c.name)] || oldDefs[strings.ToLower(c.name)] != "" {
			names = append(names, quoteSchemaName(c.name))
		}
	}
	cols := strings.Join(names, ",")
	if _, err := tx.Exec("INSERT INTO learned_methodologies_new (" + cols + ") SELECT " + cols + " FROM learned_methodologies"); err != nil {
		return err
	}

	rows, err := tx.Query(`SELECT sql FROM sqlite_master WHERE tbl_name='learned_methodologies' AND type IN ('index','trigger') AND sql IS NOT NULL ORDER BY type, name`)
	if err != nil {
		return err
	}
	var objects []string
	for rows.Next() {
		var obj string
		if err := rows.Scan(&obj); err != nil {
			rows.Close()
			return err
		}
		objects = append(objects, obj)
	}
	rows.Close()

	if _, err := tx.Exec("DROP TABLE learned_methodologies"); err != nil {
		return err
	}
	if _, err := tx.Exec("ALTER TABLE learned_methodologies_new RENAME TO learned_methodologies"); err != nil {
		return err
	}
	for _, obj := range objects {
		tx.Exec(obj)
	}
	return tx.Commit()
}
