// Package audit describes the security events the service keeps: what happened to which account,
// never with a secret, an address or anything a client chose.
package audit

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// Name says what happened.
type Name string

// The events. The README describes them: a new one goes there too.
const (
	SignUp                Name = "sign_up"
	SignIn                Name = "sign_in"
	SignOut               Name = "sign_out"
	SessionRevoked        Name = "session_revoked"
	RecoveryRequested     Name = "password_recovery_requested"
	RecoveryUsed          Name = "password_recovery_used"
	PasswordChanged       Name = "password_changed"
	EmailConfirmed        Name = "email_confirmed"
	EmailChangeRequested  Name = "email_change_requested"
	EmailChanged          Name = "email_changed"
	IdentityLinked        Name = "identity_linked"
	FactorEnrolled        Name = "factor_enrolled"
	FactorVerified        Name = "factor_verified"
	FactorRemoved         Name = "factor_removed"
	RecoveryCodesReplaced Name = "recovery_codes_generated"
	RecoveryCodeUsed      Name = "recovery_code_used"
	AdminAccess           Name = "admin_access"
	UserCreated           Name = "user_created"
	UserInvited           Name = "user_invited"
	UserUpdated           Name = "user_updated"
	UserBanned            Name = "user_banned"
	UserUnbanned          Name = "user_unbanned"
	UserDeleted           Name = "user_deleted"
	LinkGenerated         Name = "link_generated"
)

// Actor says who acted, as far as the service knows.
type Actor string

// The actors.
const (
	// Client is a request that has not proved who it comes from.
	Client Actor = "client"
	// User is the account's own user.
	User Actor = "user"
	// ServiceRole is whoever holds the service_role key. It is shared by the application's
	// servers and Studio, so it names no person.
	ServiceRole Actor = "service_role"
	// System is the service itself.
	System Actor = "system"
)

// Outcomes of an event.
const (
	Success = "success"
	Refused = "refused"
)

// Event is one line of the log. Every field but UserID and RequestID comes from a closed list.
type Event struct {
	// ID grows with each event; the store gives it.
	ID         int64
	OccurredAt time.Time
	Name       Name
	Outcome    string
	// Reason is why the action was refused, empty for a success.
	Reason string
	Actor  Actor
	// UserID is the account concerned, empty when unknown. It stays after the account is deleted.
	UserID string
	// RequestID is the gateway's, which finds the request in the logs of every service.
	RequestID string
}

// Formats are the formats of an export.
var Formats = []string{"jsonl", "csv"}

// Writer writes events in one of Formats.
type Writer interface {
	Write(event Event) error
	// Close writes what is still buffered. It does not close the output.
	Close() error
}

// NewWriter returns a Writer to output.
func NewWriter(format string, output io.Writer) (Writer, error) {
	switch format {
	case "jsonl":
		return jsonWriter{encoder: json.NewEncoder(output)}, nil
	case "csv":
		writer := csv.NewWriter(output)
		header := []string{"id", "occurred_at", "event", "outcome", "reason", "actor_type", "user_id", "request_id"}
		if err := writer.Write(header); err != nil {
			return nil, fmt.Errorf("write CSV header: %w", err)
		}
		return csvWriter{writer: writer}, nil
	default:
		return nil, fmt.Errorf("unknown format %q: use %s", format, strings.Join(Formats, " or "))
	}
}

type jsonWriter struct{ encoder *json.Encoder }

func (writer jsonWriter) Write(event Event) error {
	return writer.encoder.Encode(struct {
		ID         int64  `json:"id"`
		OccurredAt string `json:"occurred_at"`
		Name       Name   `json:"event"`
		Outcome    string `json:"outcome"`
		Reason     string `json:"reason,omitempty"`
		Actor      Actor  `json:"actor_type"`
		UserID     string `json:"user_id,omitempty"`
		RequestID  string `json:"request_id,omitempty"`
	}{event.ID, timestamp(event), event.Name, event.Outcome, event.Reason, event.Actor, event.UserID, event.RequestID})
}

func (jsonWriter) Close() error { return nil }

type csvWriter struct{ writer *csv.Writer }

func (writer csvWriter) Write(event Event) error {
	return writer.writer.Write([]string{
		strconv.FormatInt(event.ID, 10), timestamp(event), neutral(string(event.Name)), neutral(event.Outcome),
		neutral(event.Reason), neutral(string(event.Actor)), neutral(event.UserID), neutral(event.RequestID),
	})
}

func (writer csvWriter) Close() error {
	writer.writer.Flush()
	return writer.writer.Error()
}

func timestamp(event Event) string {
	return event.OccurredAt.UTC().Format(time.RFC3339Nano)
}

// neutral keeps a spreadsheet from running a value as a formula: a request ID may start with -.
func neutral(value string) string {
	if value != "" && strings.ContainsRune("=+-@\t\r\n", rune(value[0])) {
		return "'" + value
	}
	return value
}
