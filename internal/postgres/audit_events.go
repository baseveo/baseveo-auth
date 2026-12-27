package postgres

import (
	"context"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/baseveo/baseveo-auth/internal/audit"
)

// uuidPattern tells the ID of an account from the arbitrary text of an administration route.
var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)

type transactionKey struct{}

// database runs statements in the transaction that Atomically put in the context, if any, and
// on the pool otherwise, so that every method of the store can take part in one.
type database struct {
	pool *pgxpool.Pool
}

// querier is what pgxpool.Pool and pgx.Tx share.
type querier interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, arguments ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, arguments ...any) pgx.Row
}

func (database database) current(ctx context.Context) querier {
	if transaction, found := ctx.Value(transactionKey{}).(pgx.Tx); found {
		return transaction
	}
	return database.pool
}

// Begin starts a transaction, or a savepoint inside the one of the context.
func (database database) Begin(ctx context.Context) (pgx.Tx, error) {
	return database.current(ctx).Begin(ctx)
}

func (database database) Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
	return database.current(ctx).Exec(ctx, sql, arguments...)
}

func (database database) Query(ctx context.Context, sql string, arguments ...any) (pgx.Rows, error) {
	return database.current(ctx).Query(ctx, sql, arguments...)
}

func (database database) QueryRow(ctx context.Context, sql string, arguments ...any) pgx.Row {
	return database.current(ctx).QueryRow(ctx, sql, arguments...)
}

// Atomically runs work in one transaction, that every method of the store joins when it is
// called with the context work receives.
func (store *Store) Atomically(ctx context.Context, work func(ctx context.Context) error) error {
	return pgx.BeginFunc(ctx, store.pool, func(transaction pgx.Tx) error {
		return work(context.WithValue(ctx, transactionKey{}, transaction))
	})
}

// RecordEvent appends an event to the audit log.
func (store *Store) RecordEvent(ctx context.Context, event audit.Event) error {
	return recordEvent(ctx, store.pool, event)
}

func recordEvent(ctx context.Context, target querier, event audit.Event) error {
	if !uuidPattern.MatchString(event.UserID) {
		event.UserID = ""
	}
	_, err := target.Exec(ctx, `
		INSERT INTO auth.audit_events (occurred_at, event, outcome, reason, actor_type, user_id, request_id)
		VALUES ($1, $2, $3, $4, $5, $6::uuid, $7)`,
		event.OccurredAt, string(event.Name), event.Outcome, nullableString(event.Reason), string(event.Actor),
		nullableString(event.UserID), nullableString(event.RequestID),
	)
	if err != nil {
		return fmt.Errorf("record %s in the audit log: %w", event.Name, err)
	}
	return nil
}

// ExportEvents gives write every event after the ID after, in order. An export that starts after
// the last ID of the previous one misses none: it first waits, briefly, for the events of the
// transactions under way, whose IDs may be lower than some already visible.
func (store *Store) ExportEvents(ctx context.Context, after int64, write func(audit.Event) error) error {
	var last int64
	err := pgx.BeginFunc(ctx, store.pool, func(transaction pgx.Tx) error {
		if _, err := transaction.Exec(ctx, "SET LOCAL lock_timeout = '5s'"); err != nil {
			return err
		}
		if _, err := transaction.Exec(ctx, "LOCK TABLE auth.audit_events IN SHARE MODE"); err != nil {
			return err
		}
		return transaction.QueryRow(ctx, "SELECT coalesce(max(id), 0) FROM auth.audit_events").Scan(&last)
	})
	if err != nil {
		return fmt.Errorf("find the last audit event: %w", err)
	}
	rows, err := store.pool.Query(ctx, `
		SELECT id, occurred_at, event, outcome, coalesce(reason, ''), actor_type, coalesce(user_id::text, ''), coalesce(request_id, '')
		FROM auth.audit_events WHERE id > $1 AND id <= $2 ORDER BY id`,
		after, last,
	)
	if err != nil {
		return fmt.Errorf("select audit events: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var event audit.Event
		if err := rows.Scan(&event.ID, &event.OccurredAt, &event.Name, &event.Outcome, &event.Reason, &event.Actor, &event.UserID, &event.RequestID); err != nil {
			return fmt.Errorf("read audit event: %w", err)
		}
		if err := write(event); err != nil {
			return fmt.Errorf("write audit event: %w", err)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read audit events: %w", err)
	}
	return nil
}

// purgeEvents deletes the events older than before, one batch at a time.
func (store *Store) purgeEvents(ctx context.Context, before time.Time) (int64, error) {
	var total int64
	for {
		var deleted int64
		if err := store.pool.QueryRow(ctx, "SELECT auth.purge_audit_events($1, $2)", before, cleanupBatch).Scan(&deleted); err != nil {
			return total, err
		}
		total += deleted
		if deleted < cleanupBatch {
			return total, nil
		}
	}
}
