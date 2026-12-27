package account

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/baseveo/baseveo-auth/internal/audit"
	"github.com/baseveo/baseveo-go/requestid"
)

// refusalRecordTimeout bounds the recording of a refusal, which outlives the request.
const refusalRecordTimeout = 5 * time.Second

// AuditStore keeps the audit log.
type AuditStore interface {
	// Atomically runs work in one transaction: every method of the Store called with the context
	// work receives takes part in it. An error of work undoes them all, and is returned as it is.
	Atomically(ctx context.Context, work func(ctx context.Context) error) error
	// RecordEvent appends an event. A UserID that is not an ID is left out.
	RecordEvent(ctx context.Context, event audit.Event) error
}

// refusals gives the reason to record for each refusal without a ReasonError. An error that is
// not here is a mistake in a form, or a failure, which the logs hold: neither is audited.
var refusals = []struct {
	err    error
	reason string
}{
	{ErrInvalidCredentials, "invalid_credentials"},
	{ErrTooManySignInAttempts, "too_many_sign_in_attempts"},
	{ErrTooManyCodeAttempts, "too_many_code_attempts"},
	{ErrTooManyFactorAttempts, "too_many_factor_attempts"},
	{ErrTooManyEmails, "email_sent_recently"},
	{ErrEmailNotConfirmed, "email_not_confirmed"},
	{ErrEmailTaken, "email_taken"},
	{ErrUserBanned, "user_banned"},
	{ErrUserNotFound, "user_not_found"},
	{ErrSignUpDisabled, "signup_disabled"},
	{ErrAnonymousSignInDisabled, "anonymous_sign_in_disabled"},
	{ErrAnonymousUser, "anonymous_user"},
	{ErrInsufficientAAL, "insufficient_aal"},
	{ErrReauthenticationNeeded, "reauthentication_needed"},
	{ErrReauthenticationNotValid, "reauthentication_not_valid"},
	{ErrFactorNotFound, "factor_not_found"},
	{ErrTooManyFactors, "too_many_factors"},
	{ErrNoVerifiedFactor, "no_verified_factor"},
	{ErrSessionNotFound, "session_revoked"},
	{ErrInvalidOAuthState, "invalid_state"},
}

// refusalReason is the reason to record for err, or "" when err is not a refusal to audit.
func refusalReason(err error) string {
	var oauthError *OAuthError
	switch {
	case err == nil, errors.Is(err, ErrWeakPassword), errors.Is(err, ErrRedirectNotAllowed):
		return ""
	case errors.As(err, &oauthError):
		if oauthError.Code == OAuthServerError {
			return ""
		}
		return oauthError.Code
	case reasonOf(err) != "":
		return reasonOf(err)
	}
	for _, refusal := range refusals {
		if errors.Is(err, refusal.err) {
			return refusal.reason
		}
	}
	return ""
}

// event describes a success, now, for the request of ctx.
func (service *Service) event(ctx context.Context, name audit.Name, actor audit.Actor, userID string) audit.Event {
	return audit.Event{
		OccurredAt: service.dependencies.Now(), Name: name, Outcome: audit.Success, Actor: actor, UserID: userID,
		RequestID: requestid.FromContext(ctx),
	}
}

// audited runs work, which must call the store with the context it receives, and records the
// events it returns, all in one transaction: nothing sensitive happens without its trace. The
// transaction holds a connection and locks, so work neither hashes a password nor sends an email.
func (service *Service) audited(ctx context.Context, work func(ctx context.Context) ([]audit.Event, error)) error {
	return service.dependencies.Store.Atomically(ctx, func(ctx context.Context) error {
		events, err := work(ctx)
		if err != nil {
			return err
		}
		for _, event := range events {
			if err := service.dependencies.Store.RecordEvent(ctx, event); err != nil {
				return err
			}
		}
		return nil
	})
}

// auditedAttempt is audited for work that writes something even when it refuses, such as the
// count of wrong codes: a refusal is kept with its event, then returned.
func (service *Service) auditedAttempt(ctx context.Context, event audit.Event, work func(ctx context.Context) error) error {
	var refusal error
	err := service.audited(ctx, func(ctx context.Context) ([]audit.Event, error) {
		err := work(ctx)
		if reason := refusalReason(err); reason != "" {
			refusal = err
			event.Outcome, event.Reason = audit.Refused, reason
			return []audit.Event{event}, nil
		}
		return []audit.Event{event}, err
	})
	if err != nil {
		return err
	}
	return refusal
}

// recordRefusal records that an action was refused with err, and does nothing for any other
// outcome. The refusal stands even if it cannot be recorded, which the logs then tell. A client
// that hangs up does not escape the log.
func (service *Service) recordRefusal(ctx context.Context, name audit.Name, actor audit.Actor, userID string, err error) {
	reason := refusalReason(err)
	if reason == "" {
		return
	}
	event := service.event(ctx, name, actor, userID)
	event.Outcome, event.Reason = audit.Refused, reason
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), refusalRecordTimeout)
	defer cancel()
	if err := service.dependencies.Store.RecordEvent(ctx, event); err != nil {
		slog.ErrorContext(ctx, "refusal missing from the audit log", "event", string(name), "reason", reason, "user_id", userID, "error", err)
	}
}
