package account_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/audit"
	"github.com/baseveo/baseveo-go/requestid"
)

// takeTrail empties the audit log and gives a line per event: name, reason of a refusal, actor.
func takeTrail(fixture fixture) []string {
	lines := []string{}
	for _, event := range takeEvents(fixture) {
		line := string(event.Name)
		if event.Outcome == audit.Refused {
			line += " refused:" + event.Reason
		}
		lines = append(lines, line+" by "+string(event.Actor))
	}
	return lines
}

func takeEvents(fixture fixture) []audit.Event {
	fixture.store.mutex.Lock()
	defer fixture.store.mutex.Unlock()
	events := fixture.store.events
	fixture.store.events = nil
	return events
}

func TestAnEventHoldsTheTimeTheAccountAndTheRequest(t *testing.T) {
	client := newAPIClient(t)
	session := client.signUp()
	takeEvents(client.fixture)
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/token?grant_type=password",
		strings.NewReader(`{"email":"`+aliceEmail+`","password":"not her password"}`))
	request.Header.Set(requestid.Header, "REQUEST7")

	requestid.Middleware(client.router).ServeHTTP(httptest.NewRecorder(), request)

	assert.Equal(t, []audit.Event{{
		OccurredAt: client.clock.Now(), Name: audit.SignIn, Outcome: audit.Refused, Reason: "invalid_credentials",
		Actor: audit.Client, UserID: session.User.ID, RequestID: "REQUEST7",
	}}, takeEvents(client.fixture))
}

func TestPasswordSignInsAreAudited(t *testing.T) {
	client := newAPIClient(t)
	session := client.signUp()
	assert.Equal(t, []string{"sign_up by client", "sign_in by user"}, takeTrail(client.fixture))

	client.signInWithPassword(aliceEmail, alicePassword)
	client.signInWithPassword(bobEmail, alicePassword)
	assert.Equal(t, []string{"sign_in by user", "sign_in refused:invalid_credentials by client"}, takeTrail(client.fixture))

	client.wrongPasswords(aliceEmail, 10)
	takeTrail(client.fixture)
	client.signInWithPassword(aliceEmail, alicePassword)
	assert.Equal(t, []string{"sign_in refused:too_many_sign_in_attempts by client"}, takeTrail(client.fixture))

	client.send(http.MethodPost, "/token?grant_type=refresh_token", `{"refresh_token":"`+session.RefreshToken+`"}`, "")
	assert.Empty(t, takeTrail(client.fixture), "a renewal is not an event")
	client.send(http.MethodPost, "/token?grant_type=refresh_token", `{"refresh_token":"`+session.RefreshToken+`"}`, "")
	client.send(http.MethodPost, "/token?grant_type=refresh_token", `{"refresh_token":"`+session.RefreshToken+`"}`, "")
	assert.Equal(t, []string{"session_revoked by system"}, takeTrail(client.fixture), "only the first replay ends the session")

	client.send(http.MethodPost, "/logout?scope=global", "", session.AccessToken)
	assert.Equal(t, []string{"sign_out by user"}, takeTrail(client.fixture))
}

func TestARecoveryIsAuditedFromTheRequestToTheNewPassword(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	signedInAlice(t, fixture)
	fixture.clock.Advance(2 * time.Minute)
	takeTrail(fixture)

	require.NoError(t, fixture.service.RequestPasswordRecovery(t.Context(), bobEmail, ""))
	assert.Empty(t, takeTrail(fixture), "no account is concerned")
	require.NoError(t, fixture.service.RequestPasswordRecovery(t.Context(), aliceEmail, ""))
	sent := fixture.mailer.messages()
	_, token := linkToken(t, sent[len(sent)-1])
	signedIn, err := fixture.service.Verify(t.Context(), account.PurposePasswordRecovery, token)
	require.NoError(t, err)
	_, err = fixture.service.Verify(t.Context(), account.PurposePasswordRecovery, token)
	require.ErrorIs(t, err, account.ErrLinkUsed)
	claims, err := fixture.accessTokens.Verify(signedIn.AccessToken)
	require.NoError(t, err)
	password := "another long passphrase"
	_, err = fixture.service.UpdateUser(t.Context(), account.NewCaller(claims), account.UserUpdate{Password: &password})
	require.NoError(t, err)
	_, err = fixture.service.UpdateUser(t.Context(), account.NewCaller(claims), account.UserUpdate{Password: &password})
	require.ErrorIs(t, err, account.ErrReauthenticationNeeded)

	assert.Equal(t, []string{
		"password_recovery_requested by client",
		"email_confirmed by user", "password_recovery_used by user", "sign_in by user",
		"sign_in refused:link_used by client",
		"password_changed by user",
		"password_changed refused:reauthentication_needed by user",
	}, takeTrail(fixture))
}

func TestAnEmailChangeIsAuditedOnceBothAddressesConfirm(t *testing.T) {
	fixture := newFixtureWithEmail(t, emailOn)
	_, toNew, toCurrent := requestSecureEmailChange(t, fixture)
	assert.Contains(t, takeTrail(fixture), "email_change_requested by user")

	_, err := confirmWithLink(t, fixture, toNew)
	require.ErrorIs(t, err, account.ErrOtherAddressMustConfirm)
	assert.Empty(t, takeTrail(fixture))
	_, err = confirmWithLink(t, fixture, toCurrent)
	require.NoError(t, err)

	assert.Equal(t, []string{"email_changed by user", "sign_in by user"}, takeTrail(fixture))
}

func TestSecondFactorsAreAudited(t *testing.T) {
	client := newMFAClient(t, emailOff)
	enrolment, session := client.verifiedSession()
	assert.Equal(t, []string{"sign_up by client", "sign_in by user", "factor_enrolled by user", "factor_verified by user"}, takeTrail(client.fixture))

	challenge := client.challenge(session.AccessToken, enrolment.ID)
	client.verify(session.AccessToken, enrolment.ID, challenge.ID, "not a code")
	client.send(http.MethodPost, "/recovery-codes", "", session.AccessToken)
	client.send(http.MethodPost, "/recovery-codes/verify", `{"code":"00000-00000"}`, session.AccessToken)
	client.send(http.MethodDelete, "/factors/"+enrolment.ID, "", session.AccessToken)

	assert.Equal(t, []string{
		"factor_verified refused:invalid_code by user", "recovery_codes_generated by user",
		"recovery_code_used refused:invalid_code by user", "factor_removed by user",
	}, takeTrail(client.fixture))
}

func TestOAuthSignInsAreAudited(t *testing.T) {
	fixture, provider := newFixtureWithOAuth(t)
	code := finishOAuth(t, fixture)
	_, err := fixture.service.ExchangeAuthCode(t.Context(), code, "a wrong verifier")
	require.ErrorIs(t, err, account.ErrCodeVerifierMismatch)
	provider.profile.ID, provider.profile.EmailVerified = "43", false

	_, err = fixture.service.FinishOAuth(t.Context(), account.OAuthCallback{State: startOAuth(t, fixture), Code: "provider-code"})
	require.Error(t, err)

	assert.Equal(t, []string{
		"sign_up by client", "identity_linked by user", "sign_in refused:code_verifier_mismatch by client",
		"sign_in refused:email_not_verified by client",
	}, takeTrail(fixture))
}

func TestAdministrationIsAudited(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)
	user := client.createUser(bobEmail)
	target := "/admin/users/" + user.ID
	tests := []struct {
		name, role, method, target, body string
		expected                         []string
	}{
		{name: "address already taken", role: "service_role", method: http.MethodPost, target: "/admin/users", body: `{"email":"bob@example.com","password":"` + alicePassword + `"}`, expected: []string{"user_created refused:email_taken by service_role"}},
		{name: "mistake in a form", role: "service_role", method: http.MethodPost, target: "/admin/users", body: `{"email":"nope","password":"short"}`, expected: []string{}},
		{name: "several changes", role: "service_role", method: http.MethodPut, target: target, body: `{"email":"robert@example.com","password":"` + alicePassword + `","ban_duration":"24h","app_metadata":{"team":"ops"}}`, expected: []string{"email_changed by service_role", "password_changed by service_role", "user_banned by service_role", "user_updated by service_role"}},
		{name: "ban lifted", role: "service_role", method: http.MethodPut, target: target, body: `{"ban_duration":"none"}`, expected: []string{"user_unbanned by service_role"}},
		{name: "link", role: "service_role", method: http.MethodPost, target: "/admin/generate_link", body: `{"type":"recovery","email":"robert@example.com"}`, expected: []string{"link_generated by service_role"}},
		{name: "invitation", role: "service_role", method: http.MethodPost, target: "/invite", body: `{"email":"carol@example.com"}`, expected: []string{"user_invited by service_role"}},
		{name: "unknown factor", role: "service_role", method: http.MethodDelete, target: target + "/factors/unknown", expected: []string{"factor_removed refused:factor_not_found by service_role"}},
		{name: "another role", role: "anon", method: http.MethodDelete, target: target, expected: []string{"admin_access refused:forbidden by client"}},
		{name: "reading", role: "service_role", method: http.MethodGet, target: target, expected: []string{}},
		{name: "soft deletion", role: "service_role", method: http.MethodDelete, target: target + "?soft=true", expected: []string{"user_deleted by service_role"}},
		{name: "deletion", role: "service_role", method: http.MethodDelete, target: target, expected: []string{"user_deleted by service_role"}},
		{name: "unknown user", role: "service_role", method: http.MethodDelete, target: target, expected: []string{"user_deleted refused:user_not_found by service_role"}},
	}
	takeTrail(client.fixture)
	for _, test := range tests {
		client.sendAs(test.role, test.method, test.target, test.body)

		assert.Equal(t, test.expected, takeTrail(client.fixture), test.name)
	}
}

func TestTheAuditLogHoldsNothingAClientWrote(t *testing.T) {
	client := newAPIClientWithEmail(t, emailOn)
	client.send(http.MethodPost, "/signup", `{"email":"`+aliceEmail+`","password":"`+alicePassword+`","data":{"nickname":"zorglub"}}`, "")
	client.send(http.MethodPost, "/verify", `{"type":"recovery","email":"`+aliceEmail+`","code":"123456"}`, "")
	client.send(http.MethodPost, "/verify", `{"type":"recovery","token":"a-secret-token"}`, "")
	client.signInWithPassword(aliceEmail, "guessed password")

	recorded := fmt.Sprintf("%+v", takeEvents(client.fixture))

	for _, written := range []string{"example.com", alicePassword, "zorglub", "123456", "a-secret-token", "guessed"} {
		assert.NotContains(t, recorded, written)
	}
}

func TestARefusalIsAuditedWhenTheClientHangsUp(t *testing.T) {
	fixture := newFixture(t)
	ctx, hangUp := context.WithCancel(t.Context())
	hangUp()

	_, err := fixture.service.SignInWithPassword(ctx, aliceEmail, alicePassword)

	require.ErrorIs(t, err, account.ErrInvalidCredentials)
	assert.Equal(t, []string{"sign_in refused:invalid_credentials by client"}, takeTrail(fixture))
}

func TestWithoutItsAuditLogTheServiceStillRefusesAndNothingElseSucceeds(t *testing.T) {
	client := newAPIClient(t)
	client.signUp()
	client.fixture.store.auditFailure = errors.New("disk full")

	refused := client.signInWithPassword(aliceEmail, "not her password")
	accepted := client.signInWithPassword(aliceEmail, alicePassword)

	assert.Equal(t, http.StatusBadRequest, refused.Code)
	assert.Equal(t, http.StatusInternalServerError, accepted.Code)
	assert.NotContains(t, accepted.Body.String(), "disk full")
}
