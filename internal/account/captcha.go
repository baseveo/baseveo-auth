package account

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/baseveo/baseveo-auth/internal/captcha"
	"github.com/baseveo/baseveo-go/httperror"
)

// CaptchaVerifier checks the token that a CAPTCHA widget gave the application. Verify returns
// captcha.ErrInvalidToken for a refused token; any other error means there is no verdict.
type CaptchaVerifier interface {
	Provider() string
	Verify(ctx context.Context, token string) error
}

// CaptchaSettings tells an application which widget to show.
type CaptchaSettings struct {
	Provider string `json:"provider"`
}

// captchaField is part of the body of every route that a script could abuse: those that create
// an account, check a password or send an email. It is ignored when the CAPTCHA is off.
type captchaField struct {
	CaptchaToken string `json:"captcha_token"`
}

// passesCaptcha checks the token of a protected route. Handlers call it as soon as the body is
// read, before the service: a refusal reveals nothing about accounts and sends no email. When it
// returns false, it has answered the request. The service_role key passes without a token: Studio
// and servers hold it, which have no widget to show, and it can do more than these routes anyway.
func (handler *Handler) passesCaptcha(writer http.ResponseWriter, request *http.Request, field captchaField) bool {
	verifier := handler.service.dependencies.Captcha
	if verifier == nil || request.Header.Get(RoleHeader) == serviceRole {
		return true
	}
	if field.CaptchaToken == "" {
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{
			Error: "invalid_request", Reason: "captcha_missing", Parameter: "captcha_token",
			Message: "this project requires a CAPTCHA: send the token of its widget",
		})
		return false
	}
	err := verifier.Verify(request.Context(), field.CaptchaToken)
	switch {
	case err == nil:
		return true
	case errors.Is(err, captcha.ErrInvalidToken):
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{
			Error: "invalid_request", Reason: "captcha_invalid", Message: captcha.ErrInvalidToken.Error(), Parameter: "captcha_token",
		})
	default:
		slog.ErrorContext(request.Context(), "CAPTCHA not checked: request refused", "provider", verifier.Provider(), "path", request.URL.Path, "error", err)
		writeError(writer, http.StatusServiceUnavailable, "captcha_unavailable", captcha.ErrUnavailable.Error()+": try again later")
	}
	return false
}
