package store

import (
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
)

// ViolatesUnique reports whether err breaks the unique index or constraint with
// this name.
func ViolatesUnique(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == constraint
}
