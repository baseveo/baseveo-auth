package account_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/account"
	"github.com/baseveo/baseveo-auth/internal/captcha"
)

// fakeCaptcha accepts the token "valid", refuses the others, and gives no verdict when down.
type fakeCaptcha struct{ down bool }

func (fakeCaptcha) Provider() string { return captcha.Turnstile }

func (fake fakeCaptcha) Verify(_ context.Context, token string) error {
	switch {
	case fake.down:
		return errors.New("dial tcp 192.0.2.1:443: i/o timeout")
	case token != "valid":
		return captcha.ErrInvalidToken
	default:
		return nil
	}
}

func newCaptchaClient(t *testing.T, verifier account.CaptchaVerifier) apiClient {
	t.Helper()
	return newAPIClientFromFixture(t, newFixtureWith(t, emailOn, func(dependencies *account.Dependencies) {
		dependencies.Captcha = verifier
		dependencies.AnonymousSignInEnabled = true
	}))
}

// protectedRoutes are the routes that check the CAPTCHA, with a body that succeeds for alice,
// whose account exists.
var protectedRoutes = []struct {
	target string
	body   string
	status int
}{
	{target: "/signup", body: `{"email":"bob@example.com","password":"` + alicePassword + `"`, status: http.StatusCreated},
	{target: "/token?grant_type=password", body: `{"email":"` + aliceEmail + `","password":"` + alicePassword + `"`, status: http.StatusOK},
	{target: "/otp", body: `{"email":"` + aliceEmail + `"`, status: http.StatusAccepted},
	{target: "/anonymous", body: `{"data":{}`, status: http.StatusCreated},
	{target: "/recover", body: `{"email":"` + aliceEmail + `"`, status: http.StatusAccepted},
	{target: "/resend", body: `{"email":"` + aliceEmail + `"`, status: http.StatusAccepted},
}

func TestProtectedRoutesRequireAValidCaptcha(t *testing.T) {
	tests := []struct {
		name     string
		verifier fakeCaptcha
		token    string
		status   int
		error    string
		reason   string
	}{
		{name: "missing", status: http.StatusBadRequest, error: "invalid_request", reason: "captcha_missing"},
		{name: "invalid", token: `,"captcha_token":"used"`, status: http.StatusBadRequest, error: "invalid_request", reason: "captcha_invalid"},                            //nolint:gosec // G101: a made-up token
		{name: "provider down", verifier: fakeCaptcha{down: true}, token: `,"captcha_token":"valid"`, status: http.StatusServiceUnavailable, error: "captcha_unavailable"}, //nolint:gosec // G101: a made-up token
	}
	for _, route := range protectedRoutes {
		for _, test := range tests {
			t.Run(route.target+" "+test.name, func(t *testing.T) {
				client := newCaptchaClient(t, test.verifier)
				_, err := client.fixture.signUp(t, aliceEmail, alicePassword)
				require.NoError(t, err)
				sent := len(client.fixture.mailer.messages())

				recorder := client.send(http.MethodPost, route.target, route.body+test.token+`}`, "")

				assert.Equal(t, test.status, recorder.Code)
				refusal := decodeDetailedError(t, recorder)
				assert.Equal(t, test.error, refusal.Error)
				assert.Equal(t, test.reason, refusal.Reason)
				assert.NotContains(t, recorder.Body.String(), "dial tcp")
				assert.Len(t, client.fixture.mailer.messages(), sent, "a refused request sends no email")
			})
		}
		t.Run(route.target+" valid", func(t *testing.T) {
			client := newCaptchaClient(t, fakeCaptcha{})
			_, err := client.fixture.signUp(t, aliceEmail, alicePassword)
			require.NoError(t, err)

			recorder := client.send(http.MethodPost, route.target, route.body+`,"captcha_token":"valid"}`, "")

			assert.Equal(t, route.status, recorder.Code, recorder.Body.String())
		})
		t.Run(route.target+" with the service_role key", func(t *testing.T) {
			client := newCaptchaClient(t, fakeCaptcha{down: true})
			_, err := client.fixture.signUp(t, aliceEmail, alicePassword)
			require.NoError(t, err)

			assert.Equal(t, route.status, client.sendAs("service_role", http.MethodPost, route.target, route.body+`}`).Code)
			assert.Equal(t, http.StatusBadRequest, client.sendAs("anon", http.MethodPost, route.target, route.body+`}`).Code)
		})
		t.Run(route.target+" ignores the token when the CAPTCHA is off", func(t *testing.T) {
			client := newCaptchaClient(t, nil)
			_, err := client.fixture.signUp(t, aliceEmail, alicePassword)
			require.NoError(t, err)

			recorder := client.send(http.MethodPost, route.target, route.body+`,"captcha_token":"used"}`, "")

			assert.Equal(t, route.status, recorder.Code, recorder.Body.String())
		})
	}
}

func TestARefusedCaptchaHidesWhatIsWrongWithTheRequest(t *testing.T) {
	client := newCaptchaClient(t, fakeCaptcha{})

	recorder := client.send(http.MethodPost, "/signup", `{"email":"nope","password":"short","captcha_token":"used"}`, "")

	assert.Equal(t, "captcha_invalid", decodeDetailedError(t, recorder).Reason)
}

func TestRoutesThatAlreadyNeedASecretTakeNoCaptcha(t *testing.T) {
	client := newCaptchaClient(t, fakeCaptcha{})
	for target, body := range map[string]string{ //nolint:gosec // G101: made-up tokens
		"/token?grant_type=refresh_token": `{"refresh_token":"unknown"}`,
		"/token?grant_type=pkce":          `{"auth_code":"unknown","code_verifier":"unknown"}`,
		"/verify":                         `{"type":"magiclink","token":"unknown"}`,
	} {
		recorder := client.send(http.MethodPost, target, body, "")

		assert.False(t, strings.HasPrefix(decodeDetailedError(t, recorder).Reason, "captcha"), target)
	}
}

func TestSettingsNameTheCaptchaProvider(t *testing.T) {
	with := newCaptchaClient(t, fakeCaptcha{}).send(http.MethodGet, "/settings", "", "")
	without := newCaptchaClient(t, nil).send(http.MethodGet, "/settings", "", "")

	assert.Contains(t, with.Body.String(), `"captcha":{"provider":"turnstile"}`)
	assert.Contains(t, without.Body.String(), `"captcha":null`)
}
