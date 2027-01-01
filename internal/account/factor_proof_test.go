package account_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/encryption"
)

const enrolTablet = `{"factor_type":"totp","friendly_name":"Tablet"`

// unprovenSession gives an aal2 session whose proof is too old to serve.
func (client mfaClient) unprovenSession() sessionBody {
	client.t.Helper()
	_, session := client.verifiedSession()
	client.clock.Advance(5*time.Minute + time.Second)
	return session
}

func TestASessionAloneCannotMakeItsOwnProof(t *testing.T) {
	tests := []struct {
		name    string
		session func(client mfaClient) sessionBody
		target  string
		body    string
	}{
		{name: "first factor", session: func(client mfaClient) sessionBody { return client.signUp() }, target: "/factors", body: enrolTablet + "}"},
		{name: "another factor", session: mfaClient.unprovenSession, target: "/factors", body: enrolTablet + "}"},
		{name: "recovery codes", session: mfaClient.unprovenSession, target: "/recovery-codes"},
		{name: "recovery codes, empty object", session: mfaClient.unprovenSession, target: "/recovery-codes", body: "{}"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newMFAClient(t, emailOn)
			session := test.session(client)
			factors := client.currentUser(session.AccessToken).Factors

			recorder := client.send(http.MethodPost, test.target, test.body, session.AccessToken)

			require.Equal(t, http.StatusUnauthorized, recorder.Code, recorder.Body.String())
			refusal := decodeDetailedError(t, recorder)
			assert.Equal(t, "reauthentication_needed", refusal.Error)
			assert.Equal(t, []string{"current_password", "nonce"}, refusal.Expected)
			assert.Equal(t, factors, client.currentUser(session.AccessToken).Factors)
			assert.Zero(t, client.recoveryCodesStatus(session.AccessToken).Remaining)
		})
	}
}

func TestEachFreshProofAllowsAFactorAndRecoveryCodes(t *testing.T) {
	proofs := []struct {
		name  string
		proof func(client mfaClient, session sessionBody) string
	}{
		{name: "current password", proof: func(mfaClient, sessionBody) string { return currentPasswordJSON }},
		{name: "emailed code", proof: func(client mfaClient, session sessionBody) string {
			return `"nonce":"` + client.reauthenticationCode(session.AccessToken) + `"`
		}},
	}
	for _, test := range proofs {
		t.Run(test.name, func(t *testing.T) {
			client := newMFAClient(t, emailOn)
			session := client.unprovenSession()

			enrolled := client.send(http.MethodPost, "/factors", enrolTablet+","+test.proof(client, session)+"}", session.AccessToken)
			client.clock.Advance(2 * time.Minute)
			generated := client.send(http.MethodPost, "/recovery-codes", "{"+test.proof(client, session)+"}", session.AccessToken)

			assert.Equal(t, http.StatusOK, enrolled.Code, enrolled.Body.String())
			assert.Equal(t, http.StatusOK, generated.Code, generated.Body.String())
		})
	}
}

func TestAVerifiedFactorCoversTheRecoveryCodesThatFollow(t *testing.T) {
	client := newMFAClient(t, emailOn)
	_, session := client.verifiedSession()

	first := client.send(http.MethodPost, "/recovery-codes", "", session.AccessToken)
	second := client.send(http.MethodPost, "/recovery-codes", "", session.AccessToken)

	assert.Equal(t, http.StatusOK, first.Code, first.Body.String())
	assert.Equal(t, http.StatusUnauthorized, second.Code, "a proof covers one change")
}

func TestAWrongProofIsRefusedAndCountedByTheFactorRoutes(t *testing.T) {
	for _, target := range []string{"/factors", "/recovery-codes"} {
		t.Run(target, func(t *testing.T) {
			client := newMFAClient(t, emailOn)
			session := client.unprovenSession()
			body := func(proof string) string {
				if target == "/factors" {
					return enrolTablet + "," + proof + "}"
				}
				return "{" + proof + "}"
			}

			for range 10 {
				recorder := client.send(http.MethodPost, target, body(`"current_password":"a wrong password"`), session.AccessToken)
				require.Equal(t, http.StatusBadRequest, recorder.Code, recorder.Body.String())
				refusal := decodeDetailedError(t, recorder)
				require.Equal(t, "reauthentication_not_valid", refusal.Error)
				require.Equal(t, "current_password", refusal.Parameter)
			}
			limited := client.send(http.MethodPost, target, body(currentPasswordJSON), session.AccessToken)

			assert.Equal(t, http.StatusTooManyRequests, limited.Code)
			assert.Equal(t, "too_many_sign_in_attempts", decodeDetailedError(t, limited).Reason)
			assert.NotEmpty(t, limited.Header().Get("Retry-After"))
		})
	}
}

func TestARefusedEnrolmentKeepsTheSessionProof(t *testing.T) {
	client := newMFAClient(t, emailOn)
	_, session := client.verifiedSession()
	taken := client.send(http.MethodPost, "/factors", `{"factor_type":"totp","friendly_name":"Phone"}`, session.AccessToken)
	require.Equal(t, http.StatusConflict, taken.Code, taken.Body.String())

	recorder := client.send(http.MethodPost, "/factors", enrolTablet+"}", session.AccessToken)

	assert.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
}

func TestAnApplicationSessionNeedsAProofToEnrol(t *testing.T) {
	client := newApplicationClient(t, emailOff)
	credential := client.signUpAlice()

	recorder := client.request(http.MethodPost, "/factors", enrolTablet+"}", credential)

	assert.Equal(t, http.StatusUnauthorized, recorder.Code)
	assert.Equal(t, "reauthentication_needed", decodeDetailedError(t, recorder).Error)
}

// Without email nor password, the only proof left before the first factor is the sign-in itself.
func TestAUserWithoutPasswordNorEmailsEnrolsRightAfterASignIn(t *testing.T) {
	tests := []struct {
		name     string
		after    time.Duration
		expected int
	}{
		{name: "recent sign-in", after: 4 * time.Minute, expected: http.StatusOK},
		{name: "older sign-in", after: 5 * time.Minute, expected: http.StatusUnauthorized},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture, _ := newFixtureWithOAuth(t, func(dependencies *account.Dependencies) {
				dependencies.Mailer = nil
				dependencies.FactorKey = testKeyring(t, encryption.LegacyKeyID, map[string]byte{encryption.LegacyKeyID: 3})
			})
			client := mfaClient{newAPIClientFromFixture(t, fixture)}
			signedIn, err := fixture.service.ExchangeAuthCode(t.Context(), finishOAuth(t, fixture), testCodeVerifier)
			require.NoError(t, err)
			client.clock.Advance(test.after)

			recorder := client.send(http.MethodPost, "/factors", enrolTablet+"}", signedIn.AccessToken)

			require.Equal(t, test.expected, recorder.Code, recorder.Body.String())
			if test.expected == http.StatusUnauthorized {
				refusal := decodeDetailedError(t, recorder)
				assert.Equal(t, "reauthentication_needed", refusal.Error)
				assert.Contains(t, refusal.Message, "sign in again")
			}
		})
	}
}

func TestARefusedProofOfAFactorIsAudited(t *testing.T) {
	client := newMFAClient(t, emailOn)
	session := client.unprovenSession()
	takeTrail(client.fixture)

	client.send(http.MethodPost, "/factors", enrolTablet+"}", session.AccessToken)
	client.send(http.MethodPost, "/recovery-codes", "", session.AccessToken)

	assert.Equal(t, []string{
		"factor_enrolled refused:reauthentication_needed by user", "recovery_codes_generated refused:reauthentication_needed by user",
	}, takeTrail(client.fixture))
}
