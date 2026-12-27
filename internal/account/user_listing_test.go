package account_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
)

// newClientWithListedUsers has, oldest first: alice with a password, banned for a day; bob, who
// signed in with GitHub; and an anonymous user.
func newClientWithListedUsers(t *testing.T) apiClient {
	t.Helper()
	fixture, _ := newFixtureWithOAuth(t, func(dependencies *account.Dependencies) { dependencies.AnonymousSignInEnabled = true })
	client := newAPIClientFromFixture(t, fixture)
	client.createUser("alice@example.com")
	page := decode[usersBody](t, client.sendAs("service_role", http.MethodGet, "/admin/users", ""))
	banned := client.sendAs("service_role", http.MethodPut, "/admin/users/"+page.Users[0].ID, `{"ban_duration":"24h"}`)
	require.Equal(t, http.StatusOK, banned.Code, banned.Body.String())
	client.clock.Advance(time.Minute)
	finishOAuth(t, fixture)
	client.clock.Advance(time.Minute)
	anonymous := client.send(http.MethodPost, "/anonymous", `{}`, "")
	require.Equal(t, http.StatusCreated, anonymous.Code, anonymous.Body.String())
	return client
}

func TestAdminSortsAndFiltersUsers(t *testing.T) {
	tests := []struct {
		name  string
		query string
		want  []string
	}{
		{name: "newest first by default", query: "", want: []string{"", "bob@example.com", "alice@example.com"}},
		{name: "oldest first", query: "sort=created_at&order=asc", want: []string{"alice@example.com", "bob@example.com", ""}},
		{name: "never signed in last", query: "sort=last_sign_in_at", want: []string{"", "bob@example.com", "alice@example.com"}},
		{name: "by email", query: "sort=email&order=asc", want: []string{"alice@example.com", "bob@example.com", ""}},
		{name: "banned", query: "banned=true", want: []string{"alice@example.com"}},
		{name: "not banned", query: "banned=false", want: []string{"", "bob@example.com"}},
		{name: "a password", query: "provider=email", want: []string{"alice@example.com"}},
		{name: "an OAuth provider", query: "provider=github", want: []string{"bob@example.com"}},
		{name: "together", query: "email=example&anonymous=false&banned=false&provider=github&sort=email", want: []string{"bob@example.com"}},
		{name: "nobody", query: "banned=true&provider=github", want: []string{}},
	}
	client := newClientWithListedUsers(t)
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			recorder := client.sendAs("service_role", http.MethodGet, "/admin/users?"+test.query, "")

			require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
			page := decode[usersBody](t, recorder)
			assert.Equal(t, test.want, emailsOf(page.Users))
			assert.Equal(t, len(test.want), page.Total)
		})
	}
}

func TestABanThatEndedNoLongerCounts(t *testing.T) {
	client := newClientWithListedUsers(t)
	client.clock.Advance(25 * time.Hour)

	page := decode[usersBody](t, client.sendAs("service_role", http.MethodGet, "/admin/users?banned=true", ""))

	assert.Zero(t, page.Total)
}

func TestAdminRefusesAnUnknownSortOrFilter(t *testing.T) {
	tests := []struct {
		query         string
		wantError     string
		wantReason    string
		wantParameter string
		wantExpected  []string
	}{
		{"sort=password_hash", "invalid_request", "unknown_value", "sort", []string{"created_at", "last_sign_in_at", "email"}},
		{"order=up", "invalid_request", "unknown_value", "order", []string{"desc", "asc"}},
		{"banned=maybe", "invalid_request", "invalid_boolean", "banned", []string{"true", "false"}},
		{"anonymous=maybe", "invalid_request", "invalid_boolean", "anonymous", []string{"true", "false"}},
		{"provider=gitlab", "unsupported_provider", "", "provider", []string{"email", "github"}},
	}
	client := newClientWithListedUsers(t)
	for _, test := range tests {
		t.Run(test.query, func(t *testing.T) {
			recorder := client.sendAs("service_role", http.MethodGet, "/admin/users?"+test.query, "")

			assert.Equal(t, http.StatusBadRequest, recorder.Code)
			body := decode[struct {
				Error     string   `json:"error"`
				Reason    string   `json:"reason"`
				Parameter string   `json:"parameter"`
				Expected  []string `json:"expected"`
			}](t, recorder)
			assert.Equal(t, test.wantError, body.Error)
			assert.Equal(t, test.wantReason, body.Reason)
			assert.Equal(t, test.wantParameter, body.Parameter)
			assert.Equal(t, test.wantExpected, body.Expected)
		})
	}
}

func TestOnlyAdministratorsSeeIdentitiesWithoutWhoTheyAre(t *testing.T) {
	client := newClientWithListedUsers(t)
	type identities struct {
		ID         string              `json:"id"`
		Identities []map[string]string `json:"identities"`
	}
	listed := decode[struct {
		Users []identities `json:"users"`
	}](t, client.sendAs("service_role", http.MethodGet, "/admin/users?sort=created_at&order=asc", ""))
	require.Len(t, listed.Users, 3)
	alone := decode[identities](t, client.sendAs("service_role", http.MethodGet, "/admin/users/"+listed.Users[1].ID, ""))

	assert.NotNil(t, listed.Users[0].Identities)
	assert.Empty(t, listed.Users[0].Identities)
	require.Len(t, alone.Identities, 1)
	assert.Equal(t, listed.Users[1], alone)
	assert.Equal(t, "github", alone.Identities[0]["provider"])
	assert.Len(t, alone.Identities[0], 3, "only provider, created_at and last_sign_in_at")

	session := client.sendAs("anon", http.MethodPost, "/token?grant_type=password", `{"email":"alice@example.com","password":"correct horse battery staple"}`)
	assert.NotContains(t, session.Body.String(), "identities")
}
