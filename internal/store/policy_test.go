package store

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

const settingsOncePerQuery = 42

// policies returns one line for each row security policy of the schema.
func policies(t *testing.T, s *Store) []string {
	t.Helper()
	rows, err := s.pool.Query(context.Background(), `SELECT format('%s %s %s %s %s USING %s CHECK %s',
			tablename, policyname, permissive, cmd, roles, qual, with_check)
		FROM pg_policies WHERE schemaname = current_schema()
		ORDER BY tablename, policyname`)
	if err != nil {
		t.Fatalf("read the policies: %v", err)
	}
	lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatalf("read the policies: %v", err)
	}
	if len(lines) == 0 {
		t.Fatal("the schema has no policies")
	}
	return lines
}

// outsideSelects returns expr without its parenthesized subqueries, as
// PostgreSQL writes them.
func outsideSelects(expr string) string {
	var out strings.Builder
	depth := 0 // parentheses open since the outermost subquery began
	for i, r := range expr {
		switch {
		case r == '(' && (depth > 0 || strings.HasPrefix(expr[i:], "( SELECT ")):
			depth++
		case r == ')' && depth > 0:
			depth--
		case depth == 0:
			out.WriteRune(r)
		}
	}
	return out.String()
}

// A setting read outside a subquery is evaluated for every row that a query
// reads.
func TestPoliciesReadSettingsOncePerQuery(t *testing.T) {
	// A schema of its own, because tests of other packages add a policy to the shared one and drop
	// it again while this reads.
	s, provider := storeBefore(t, settingsOncePerQuery)
	if _, err := provider.Up(context.Background()); err != nil {
		t.Fatalf("migrate up: %v", err)
	}
	for _, policy := range policies(t, s) {
		if strings.Contains(outsideSelects(policy), "current_setting") {
			t.Errorf("current_setting outside a SELECT:\n%s", policy)
		}
	}
}

func TestSettingsPolicyMigrationDownRestoresThePolicies(t *testing.T) {
	ctx := context.Background()
	s, provider := storeBefore(t, settingsOncePerQuery)
	before := strings.Join(policies(t, s), "\n")
	if _, err := provider.UpTo(ctx, settingsOncePerQuery); err != nil {
		t.Fatalf("migrate up: %v", err)
	}
	if _, err := provider.DownTo(ctx, settingsOncePerQuery-1); err != nil {
		t.Fatalf("migrate down: %v", err)
	}
	if after := strings.Join(policies(t, s), "\n"); after != before {
		t.Errorf("after up and down:\n%s\nwant:\n%s", after, before)
	}
}

// Each statement reads the settings again, so a change inside a transaction
// applies to the next statement.
func TestPoliciesFollowASettingChangedInATransaction(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	workspace, other := newWorkspace(t, s), newWorkspace(t, s)
	source := idInWorkspace(t, s, workspace, `INSERT INTO sources
		(workspace_id, name, integration, config) VALUES ($1, 'gone', 'entra', '{}') RETURNING id`,
		workspace)
	if err := addUnitStatus(s, workspace, source, "apps/tenant"); err != nil {
		t.Fatalf("add the unit status: %v", err)
	}
	idInWorkspace(t, s, workspace,
		`UPDATE sources SET deleted_at = now() WHERE id = $1 RETURNING id`, source)

	err := s.inTx(ctx, workspace, pgx.TxOptions{}, false, func(tx pgx.Tx) error {
		for _, step := range []struct {
			setting, value string
			want           int
		}{
			{"ilune.include_deleted_sources", "", 0},
			{"ilune.include_deleted_sources", "on", 1},
			{"ilune.workspace_id", other.String(), 0},
			{"ilune.workspace_id", "", 0},
			{"ilune.workspace_id", workspace.String(), 1},
			{"ilune.include_deleted_sources", "off", 0},
		} {
			if _, err := tx.Exec(ctx, `SELECT set_config($1, $2, true)`,
				step.setting, step.value); err != nil {
				return err
			}
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM unit_status`).Scan(&n); err != nil {
				return err
			}
			if n != step.want {
				t.Errorf("after %s = %q: %d rows, want %d", step.setting, step.value, n, step.want)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("read with changing settings: %v", err)
	}
}
