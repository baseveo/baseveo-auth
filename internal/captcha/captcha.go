// Package captcha checks with a third party, Cloudflare Turnstile or hCaptcha, that a request
// comes from a page where its challenge was passed.
package captcha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// Names of the providers, the values of CAPTCHA_PROVIDER.
const (
	Turnstile = "turnstile"
	HCaptcha  = "hcaptcha"
)

// Providers lists the accepted names.
var Providers = []string{Turnstile, HCaptcha}

var (
	// ErrInvalidToken refuses a token that the provider says is wrong, expired or already used.
	ErrInvalidToken = errors.New("the CAPTCHA token is wrong, expired or already used: solve the CAPTCHA again")
	// ErrUnavailable means the provider gave no verdict on the token. The request must be
	// refused: letting it through would turn an outage into a way around the CAPTCHA.
	ErrUnavailable = errors.New("the CAPTCHA cannot be checked for now")
)

// verifyURLs are where each provider checks tokens. Both take the same form and answer alike.
var verifyURLs = map[string]string{
	Turnstile: "https://challenges.cloudflare.com/turnstile/v0/siteverify",
	HCaptcha:  "https://api.hcaptcha.com/siteverify",
}

// tokenErrorCodes are the error codes of both providers that blame the token. Any other, such as
// invalid-input-secret, is a problem between this service and the provider.
var tokenErrorCodes = []string{
	"missing-input-response", "invalid-input-response", "timeout-or-duplicate",
	"expired-input-response", "already-seen-response", "invalid-or-already-seen-response",
}

// maximumResponseBytes caps what is read from a provider, whose answers are small.
const maximumResponseBytes = 64 << 10

// Verifier checks tokens with one provider.
type Verifier struct {
	provider string
	url      string
	secret   string
	client   *http.Client
}

// NewVerifier returns a Verifier for one of Providers. client must have a timeout.
func NewVerifier(provider, secret string, client *http.Client) (*Verifier, error) {
	verifyURL, known := verifyURLs[provider]
	if !known {
		return nil, fmt.Errorf("unknown CAPTCHA provider %q", provider)
	}
	return &Verifier{provider: provider, url: verifyURL, secret: secret, client: client}, nil
}

// Provider is the provider's name, which tells an application which widget to show.
func (verifier *Verifier) Provider() string {
	return verifier.provider
}

// Verify returns nil only when the provider says that token is valid. Otherwise the error is
// ErrInvalidToken, or wraps ErrUnavailable. It never holds the secret or the token.
func (verifier *Verifier) Verify(ctx context.Context, token string) error {
	form := url.Values{"secret": {verifier.secret}, "response": {token}}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, verifier.url, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := verifier.client.Do(request)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer func() { _ = response.Body.Close() }()

	var verdict struct {
		Success    bool     `json:"success"`
		ErrorCodes []string `json:"error-codes"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, maximumResponseBytes)).Decode(&verdict); err != nil {
		return fmt.Errorf("%w: %s answered %d without a readable verdict: %w", ErrUnavailable, verifier.provider, response.StatusCode, err)
	}
	blamesToken := func(code string) bool { return slices.Contains(tokenErrorCodes, code) }
	switch {
	case response.StatusCode == http.StatusOK && verdict.Success:
		return nil
	// A refusal may come with a 4xx status.
	case response.StatusCode < http.StatusInternalServerError && !verdict.Success && slices.ContainsFunc(verdict.ErrorCodes, blamesToken):
		return ErrInvalidToken
	default:
		return fmt.Errorf("%w: %s answered %d with error codes %q", ErrUnavailable, verifier.provider, response.StatusCode, verdict.ErrorCodes)
	}
}
