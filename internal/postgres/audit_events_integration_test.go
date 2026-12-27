//go:build integration

package postgres_test

import (
	"context"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/accesstoken"
	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/audit"
	"github.com/baseveo/baseveo-auth/internal/cleanup"
	"github.com/baseveo/baseveo-auth/internal/password"
	"github.com/baseveo/baseveo-auth/internal/postgres"
	basetoken "github.com/baseveo/baseveo-go/accesstoken"
	"github.com/baseveo/baseveo-go/requestid"
)

const alicePassword = "correct horse battery staple"

// newService runs the use cases on the store.
func newService(t *testing.T, store *postgres.Store) *account.Service {
	t.Helper()
	random := rand.NewChaCha8([32]byte{1})
	key, err := basetoken.GenerateKey(random)
	require.NoError(t, err)
	clock := func() time.Time { return now }
	issuer, err := accesstoken.NewIssuer(key, nil, "baseveo-auth", 15*time.Minute, clock)
	require.NoError(t, err)
	service, err := account.NewService(account.Dependencies{
		Store: store, AccessTokens: issuer, RefreshTokenLifetime: time.Hour, Now: clock, Random: random,
		PasswordHasher: password.NewHasher(password.Parameters{Memory: 64, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}, random, 4),
	})
	require.NoError(t, err)
	return service
}

func exported(t *testing.T, store *postgres.Store, after int64) []audit.Event {
	t.Helper()
	var events []audit.Event
	require.NoError(t, store.ExportEvents(t.Context(), after, func(event audit.Event) error {
		events = append(events, event)
		return nil
	}))
	return events
}

func insertEvent(t *testing.T, store *postgres.Store, at time.Time) {
	t.Helper()
	require.NoError(t, store.RecordEvent(t.Context(), audit.Event{OccurredAt: at, Name: audit.SignOut, Outcome: audit.Success, Actor: audit.User}))
}

func TestEventsKeepTheAccountAndTheRequest(t *testing.T) {
	store := newStore(t)
	service := newService(t, store)
	ctx := requestid.WithID(t.Context(), "REQUEST7")

	signedUp, err := service.SignUp(ctx, "alice@example.com", alicePassword, nil, "")
	require.NoError(t, err)
	require.ErrorIs(t, service.DeleteUser(ctx, "alice@example.com", false), account.ErrUserNotFound)

	events := exported(t, store, 0)
	require.Len(t, events, 3)
	assert.Equal(t, audit.SignUp, events[0].Name)
	assert.Equal(t, signedUp.Session.User.ID, events[0].UserID)
	assert.Equal(t, audit.SignIn, events[1].Name)
	assert.Equal(t, "user_not_found", events[2].Reason)
	assert.Empty(t, events[2].UserID, "the text of the route is not an ID")
	for _, event := range events {
		assert.Equal(t, "REQUEST7", event.RequestID)
		assert.True(t, now.Equal(event.OccurredAt))
	}
}

func TestNothingSensitiveHappensWithoutItsEvent(t *testing.T) {
	store, pool := newStoreWithPool(t)
	service := newService(t, store)
	signedUp, err := service.SignUp(t.Context(), "alice@example.com", alicePassword, nil, "")
	require.NoError(t, err)
	userID := signedUp.Session.User.ID
	var sessionID string
	require.NoError(t, pool.QueryRow(t.Context(), "SELECT id::text FROM auth.sessions").Scan(&sessionID))
	state := func() string {
		return exec(t, pool, `SELECT jsonb_build_object(
			'users', (SELECT jsonb_agg(to_jsonb(users)) FROM auth.users),
			'sessions', (SELECT jsonb_agg(to_jsonb(sessions)) FROM auth.sessions),
			'tokens', (SELECT count(*) FROM auth.refresh_tokens))::text`)
	}
	before := state()
	// From now on, every insertion fails, as on a full disk.
	exec(t, pool, "ALTER TABLE auth.audit_events ADD CONSTRAINT broken CHECK (false) NOT VALID")
	ban := time.Hour

	operations := map[string]func(ctx context.Context) error{
		"sign-up": func(ctx context.Context) error {
			_, err := service.SignUp(ctx, "bob@example.com", alicePassword, nil, "")
			return err
		},
		"sign-out": func(ctx context.Context) error {
			return service.SignOut(ctx, userID, sessionID, account.SignOutGlobal)
		},
		"password change": func(ctx context.Context) error {
			_, err := service.ChangePassword(ctx, userID, sessionID, "another long passphrase")
			return err
		},
		"ban": func(ctx context.Context) error {
			_, err := service.UpdateUserAsAdmin(ctx, userID, account.AdminUpdate{Ban: &ban})
			return err
		},
		"soft deletion": func(ctx context.Context) error { return service.DeleteUser(ctx, userID, true) },
		"deletion":      func(ctx context.Context) error { return service.DeleteUser(ctx, userID, false) },
		"sign-in": func(ctx context.Context) error {
			_, err := service.SignInWithPassword(ctx, "alice@example.com", alicePassword)
			return err
		},
	}
	for name, operation := range operations {
		require.Error(t, operation(t.Context()), name)
		assert.Equal(t, before, state(), name)
	}

	exec(t, pool, "ALTER TABLE auth.audit_events DROP CONSTRAINT broken")
	require.NoError(t, service.DeleteUser(t.Context(), userID, false))
	events := exported(t, store, 0)
	assert.Equal(t, audit.UserDeleted, events[len(events)-1].Name)
	assert.Equal(t, userID, events[len(events)-1].UserID, "the event outlives the account")
}

func TestReplayingARefreshTokenIsRecordedWithTheRevocation(t *testing.T) {
	store := newStore(t)
	user, sessionID := createUserWithSession(t, store)
	hash := saveRefreshToken(t, store, sessionID, "token")
	_, err := useRefreshToken(t, store, hash)
	require.NoError(t, err)

	for range 2 {
		_, err = useRefreshToken(t, store, hash)
		require.ErrorIs(t, err, account.ErrRefreshTokenReused)
	}

	events := exported(t, store, 0)
	require.Len(t, events, 1)
	assert.Equal(t, audit.SessionRevoked, events[0].Name)
	assert.Equal(t, user.ID, events[0].UserID)
}

func TestTheAuditLogOnlyAcceptsNewEvents(t *testing.T) {
	store, pool := newStoreWithPool(t)
	insertEvent(t, store, time.Now().AddDate(-1, 0, 0))

	for _, statement := range []string{
		"UPDATE auth.audit_events SET outcome = 'success'",
		"DELETE FROM auth.audit_events",
		"TRUNCATE auth.audit_events",
	} {
		_, err := pool.Exec(t.Context(), statement)
		require.ErrorContains(t, err, "only accepts new events", statement)
	}
	assert.Len(t, exported(t, store, 0), 1)
}

func TestThePurgeKeepsThirtyDaysWhateverItIsAsked(t *testing.T) {
	store, pool := newStoreWithPool(t)
	today := time.Now()
	for _, days := range []int{200, 100, 31, 29, 0} {
		insertEvent(t, store, today.AddDate(0, 0, -days))
	}

	result, err := store.Clean(t.Context(), cleanup.Cleaner{AuditRetention: 180 * 24 * time.Hour}.Policy(today))
	require.NoError(t, err)
	assert.EqualValues(t, 1, result.AuditEvents)
	assert.Equal(t, "2", exec(t, pool, "SELECT auth.purge_audit_events(now() + interval '1 day', 100)::text"))
	_, err = pool.Exec(t.Context(), "DELETE FROM auth.audit_events")
	require.Error(t, err, "the purge leaves the log protected")

	assert.Len(t, exported(t, store, 0), 2)
}

func TestTheRolesOfTheAPICannotReadNorPurgeTheAuditLog(t *testing.T) {
	_, pool := newStoreWithPool(t)
	exec(t, pool, `DO $$ BEGIN CREATE ROLE audit_stranger; EXCEPTION WHEN duplicate_object THEN NULL; END $$`)
	exec(t, pool, "GRANT USAGE ON SCHEMA auth TO audit_stranger")

	for _, statement := range []string{
		"SELECT * FROM auth.audit_events",
		"INSERT INTO auth.audit_events (occurred_at, event, outcome, actor_type) VALUES (now(), 'sign_in', 'success', 'user')",
		"SELECT auth.purge_audit_events(now(), 1)",
	} {
		err := pgx.BeginFunc(t.Context(), pool, func(transaction pgx.Tx) error {
			if _, err := transaction.Exec(t.Context(), "SET LOCAL ROLE audit_stranger"); err != nil {
				return err
			}
			_, err := transaction.Exec(t.Context(), statement)
			return err
		})
		require.ErrorContains(t, err, "permission denied", statement)
	}
}

func TestAnExportMissesNoEventOfATransactionUnderWay(t *testing.T) {
	store, _ := newStoreWithPool(t)
	inserted, finish := make(chan struct{}), make(chan struct{})
	committed := make(chan error, 1)
	go func() {
		committed <- store.Atomically(t.Context(), func(ctx context.Context) error {
			err := store.RecordEvent(ctx, audit.Event{OccurredAt: now, Name: audit.SignOut, Outcome: audit.Success, Actor: audit.User})
			close(inserted)
			<-finish
			return err
		})
	}()
	<-inserted
	insertEvent(t, store, now) // Visible at once, with a higher ID than the event still under way.
	time.AfterFunc(100*time.Millisecond, func() { close(finish) })

	first := exported(t, store, 0)

	require.NoError(t, <-committed)
	require.Len(t, first, 2)
	insertEvent(t, store, now)
	assert.Len(t, exported(t, store, first[1].ID), 1, "the next export starts after the last ID")
}
