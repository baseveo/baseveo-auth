package captcha_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/captcha"
)

// redirectTo sends every request to a test server, whatever its address, and keeps the address.
type redirectTo struct {
	server    *httptest.Server
	requested string
}

func (transport *redirectTo) RoundTrip(request *http.Request) (*http.Response, error) {
	transport.requested = request.URL.String()
	target, err := url.Parse(transport.server.URL)
	if err != nil {
		return nil, err
	}
	request = request.Clone(request.Context())
	request.URL = target
	return transport.server.Client().Transport.RoundTrip(request)
}

func newVerifier(t *testing.T, provider string, timeout time.Duration, handler http.HandlerFunc) (*captcha.Verifier, *redirectTo) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	transport := &redirectTo{server: server}
	verifier, err := captcha.NewVerifier(provider, "the-secret", &http.Client{Transport: transport, Timeout: timeout})
	require.NoError(t, err)
	return verifier, transport
}

func TestVerifyAsksTheProvider(t *testing.T) {
	for provider, address := range map[string]string{
		captcha.Turnstile: "https://challenges.cloudflare.com/turnstile/v0/siteverify",
		captcha.HCaptcha:  "https://api.hcaptcha.com/siteverify",
	} {
		t.Run(provider, func(t *testing.T) {
			var form url.Values
			verifier, transport := newVerifier(t, provider, time.Second, func(writer http.ResponseWriter, request *http.Request) {
				assert.NoError(t, request.ParseForm())
				form = request.PostForm
				_, _ = io.WriteString(writer, `{"success":true}`)
			})

			err := verifier.Verify(t.Context(), "the-token")

			require.NoError(t, err)
			assert.Equal(t, address, transport.requested)
			assert.Equal(t, url.Values{"secret": {"the-secret"}, "response": {"the-token"}}, form)
			assert.Equal(t, provider, verifier.Provider())
		})
	}
}

func TestVerifyTellsARefusedTokenFromAMissingVerdict(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		body     string
		expected error
	}{
		{name: "invalid token", status: 200, body: `{"success":false,"error-codes":["invalid-input-response"]}`, expected: captcha.ErrInvalidToken},
		{name: "used or expired at Turnstile", status: 200, body: `{"success":false,"error-codes":["timeout-or-duplicate"]}`, expected: captcha.ErrInvalidToken},
		{name: "used at hCaptcha", status: 200, body: `{"success":false,"error-codes":["already-seen-response"]}`, expected: captcha.ErrInvalidToken},
		{name: "refused with a 400", status: 400, body: `{"success":false,"error-codes":["invalid-input-response"]}`, expected: captcha.ErrInvalidToken},
		{name: "wrong secret", status: 200, body: `{"success":false,"error-codes":["invalid-input-secret"]}`, expected: captcha.ErrUnavailable},
		{name: "provider's own error", status: 200, body: `{"success":false,"error-codes":["internal-error"]}`, expected: captcha.ErrUnavailable},
		{name: "refusal without a code", status: 200, body: `{"success":false}`, expected: captcha.ErrUnavailable},
		{name: "server error that claims success", status: 500, body: `{"success":true}`, expected: captcha.ErrUnavailable},
		{name: "not JSON", status: 200, body: `<html>`, expected: captcha.ErrUnavailable},
		{name: "empty", status: 200, body: ``, expected: captcha.ErrUnavailable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			verifier, _ := newVerifier(t, captcha.Turnstile, time.Second, func(writer http.ResponseWriter, _ *http.Request) {
				writer.WriteHeader(test.status)
				_, _ = io.WriteString(writer, test.body)
			})

			err := verifier.Verify(t.Context(), "the-token")

			require.ErrorIs(t, err, test.expected)
			assert.NotContains(t, err.Error(), "the-secret")
			assert.NotContains(t, err.Error(), "the-token")
		})
	}
}

func TestVerifyRefusesWhenTheProviderIsSlowOrUnreachable(t *testing.T) {
	release := make(chan struct{})
	slow, _ := newVerifier(t, captcha.Turnstile, 20*time.Millisecond, func(http.ResponseWriter, *http.Request) { <-release })
	t.Cleanup(func() { close(release) })
	unreachable, transport := newVerifier(t, captcha.HCaptcha, time.Second, func(http.ResponseWriter, *http.Request) {})
	transport.server.Close()

	require.ErrorIs(t, slow.Verify(t.Context(), "the-token"), captcha.ErrUnavailable)
	require.ErrorIs(t, unreachable.Verify(t.Context(), "the-token"), captcha.ErrUnavailable)
}

func TestNewVerifierRefusesAnUnknownProvider(t *testing.T) {
	_, err := captcha.NewVerifier("recaptcha", "the-secret", http.DefaultClient)

	require.Error(t, err)
}
