//go:build integration

package postgres_test

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/postgres"
)

// newStoreWithListedUsers holds users that differ in everything a list sorts and filters on.
func newStoreWithListedUsers(t *testing.T) *postgres.Store {
	t.Helper()
	store, pool := newStoreAndPool(t)
	_, err := pool.Exec(t.Context(), `
		INSERT INTO auth.users (id, email, password_hash, created_at, updated_at, email_confirmed_at, last_sign_in_at, banned_until, is_anonymous) VALUES
			('00000000-0000-4000-8000-000000000001', 'alice@example.com', 'hash', $1::timestamptz, $1, NULL, $1::timestamptz + interval '3 hours', NULL, false),
			('00000000-0000-4000-8000-000000000002', 'bob@example.com', NULL, $1, $1, $1, $1::timestamptz + interval '1 hour', $1::timestamptz + interval '1 day', false),
			('00000000-0000-4000-8000-000000000003', 'carol@other.org', NULL, $1::timestamptz + interval '1 minute', $1, $1, NULL, $1::timestamptz - interval '1 day', false),
			('00000000-0000-4000-8000-000000000004', NULL, NULL, $1::timestamptz + interval '2 minutes', $1, NULL, $1::timestamptz + interval '2 hours', NULL, true),
			('00000000-0000-4000-8000-000000000005', 'dave@example.com', NULL, $1::timestamptz + interval '3 minutes', $1, NULL, NULL, NULL, false)`, now)
	require.NoError(t, err)
	_, err = pool.Exec(t.Context(), `
		INSERT INTO auth.identities (user_id, provider, provider_user_id, email, created_at, last_sign_in_at) VALUES
			('00000000-0000-4000-8000-000000000002', 'google', 'subject-of-bob', 'bob@provider.example', $1::timestamptz + interval '1 hour', $1),
			('00000000-0000-4000-8000-000000000002', 'github', 'other-subject', 'bob@provider.example', $1, $1::timestamptz + interval '1 hour')`, now)
	require.NoError(t, err)
	return store
}

// lastDigits names the users of a page by the last digit of their ID.
func lastDigits(page account.UsersPage) string {
	var digits strings.Builder
	for _, user := range page.Users {
		digits.WriteString(user.ID[len(user.ID)-1:])
	}
	return digits.String()
}

func TestListUsersSortsAndFilters(t *testing.T) {
	yes, no := true, false
	tests := []struct {
		name      string
		query     account.UserQuery
		want      string
		wantTotal int
	}{
		{name: "newest first, then by ID", query: account.UserQuery{}, want: "54312", wantTotal: 5},
		{name: "oldest first is the reverse", query: account.UserQuery{Ascending: true}, want: "21345", wantTotal: 5},
		{name: "last to sign in first, never at the end", query: account.UserQuery{Sort: account.SortByLastSignInAt}, want: "14235", wantTotal: 5},
		{name: "never signed in first", query: account.UserQuery{Sort: account.SortByLastSignInAt, Ascending: true}, want: "53241", wantTotal: 5},
		{name: "by email, none at the end", query: account.UserQuery{Sort: account.SortByEmail, Ascending: true}, want: "12354", wantTotal: 5},
		{name: "by email backwards", query: account.UserQuery{Sort: account.SortByEmail}, want: "45321", wantTotal: 5},
		{name: "banned now", query: account.UserQuery{Banned: &yes}, want: "2", wantTotal: 1},
		{name: "not banned, or no longer", query: account.UserQuery{Banned: &no}, want: "5431", wantTotal: 4},
		{name: "one provider among several", query: account.UserQuery{Provider: "github"}, want: "2", wantTotal: 1},
		{name: "email has a password or a confirmed address, and no identity", query: account.UserQuery{Provider: "email"}, want: "31", wantTotal: 2},
		{name: "a provider nobody uses", query: account.UserQuery{Provider: "keycloak"}, want: "", wantTotal: 0},
		{
			name:  "everything together",
			query: account.UserQuery{EmailContains: "example.com", Anonymous: &no, Banned: &no, Provider: "email", Sort: account.SortByEmail},
			want:  "1", wantTotal: 1,
		},
		{
			name:  "a page of a filtered list counts every match",
			query: account.UserQuery{EmailContains: "example.com", Sort: account.SortByEmail, Ascending: true, Limit: 2, Offset: 1},
			want:  "25", wantTotal: 3,
		},
		{
			name:  "past the last page of a filtered list",
			query: account.UserQuery{Banned: &no, Limit: 2, Offset: 10},
			want:  "", wantTotal: 4,
		},
	}
	store := newStoreWithListedUsers(t)
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			test.query.Now = now
			if test.query.Limit == 0 {
				test.query.Limit = 10
			}

			page, err := store.ListUsers(t.Context(), test.query)

			require.NoError(t, err)
			assert.Equal(t, test.want, lastDigits(page))
			assert.Equal(t, test.wantTotal, page.Total)
		})
	}
}

func TestUsersComeWithTheirIdentitiesOldestFirst(t *testing.T) {
	store := newStoreWithListedUsers(t)

	page, listErr := store.ListUsers(t.Context(), account.UserQuery{Provider: "google", Limit: 1})
	user, findErr := store.FindUserByID(t.Context(), "00000000-0000-4000-8000-000000000002")

	require.NoError(t, listErr)
	require.NoError(t, findErr)
	require.Len(t, page.Users, 1)
	for _, found := range []account.User{user, page.Users[0]} {
		require.Len(t, found.Identities, 2)
		assert.Equal(t, "github", found.Identities[0].Provider)
		assert.True(t, now.Equal(found.Identities[0].CreatedAt))
		assert.True(t, now.Add(time.Hour).Equal(found.Identities[0].LastSignInAt))
		assert.Equal(t, "google", found.Identities[1].Provider)
	}
}

func TestListUsersRefusesAnUnknownSort(t *testing.T) {
	store := newStore(t)

	_, err := store.ListUsers(t.Context(), account.UserQuery{Sort: "password_hash", Limit: 1})

	require.Error(t, err)
}

func TestEverySortOfTheUsersReadsItsIndex(t *testing.T) {
	_, pool := newStoreAndPool(t)
	_, err := pool.Exec(t.Context(), `
		INSERT INTO auth.users (email, password_hash, created_at, updated_at, last_sign_in_at)
		SELECT number || '@example.com', 'hash', $1::timestamptz + number * interval '1 second', $1,
			CASE WHEN number % 2 = 0 THEN $1::timestamptz + number * interval '1 minute' END
		FROM generate_series(1, 5000) AS number`, now)
	require.NoError(t, err)
	_, err = pool.Exec(t.Context(), "ANALYZE auth.users")
	require.NoError(t, err)

	indexes := map[account.UserSort]string{
		account.SortByCreatedAt:    "users_listed_created_at_idx",
		account.SortByLastSignInAt: "users_listed_last_sign_in_at_idx",
		account.SortByEmail:        "users_listed_email_idx",
	}
	for sort, index := range indexes {
		for _, ascending := range []bool{false, true} {
			query := account.UserQuery{Sort: sort, Ascending: ascending, Now: now, Limit: 50}
			statement, err := postgres.ListUsersQuery(query)
			require.NoError(t, err)

			rows, err := pool.Query(t.Context(), "EXPLAIN "+statement, append(postgres.ListParameters(query), query.Limit, query.Offset)...)
			require.NoError(t, err)
			lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
			require.NoError(t, err)

			plan := strings.Join(lines, "\n")
			assert.Contains(t, plan, index, "ascending: %t\n%s", ascending, plan)
			assert.NotContains(t, plan, "Sort Key: users.", plan)
		}
	}
}
