package audit_test

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baseveo/baseveo-auth/internal/audit"
)

func export(t *testing.T, format string, events ...audit.Event) string {
	t.Helper()
	var output strings.Builder
	writer, err := audit.NewWriter(format, &output)
	require.NoError(t, err)
	for _, event := range events {
		require.NoError(t, writer.Write(event))
	}
	require.NoError(t, writer.Close())
	return output.String()
}

var (
	paris   = time.FixedZone("Paris", 3600)
	refusal = audit.Event{
		ID: 7, OccurredAt: time.Date(2026, time.December, 27, 10, 0, 0, 500, paris), Name: audit.SignIn, Outcome: audit.Refused,
		Reason: "invalid_credentials", Actor: audit.Client, UserID: "2faa5cf8-b243-404c-a421-50e325e446a0", RequestID: "-2+3",
	}
	success = audit.Event{ID: 8, OccurredAt: refusal.OccurredAt, Name: audit.SignOut, Outcome: audit.Success, Actor: audit.User}
)

func TestJSONLinesHoldOneEventEachInUTC(t *testing.T) {
	//nolint:testifylint // The lines, not one JSON document.
	assert.Equal(t, `{"id":7,"occurred_at":"2026-12-27T09:00:00.0000005Z","event":"sign_in","outcome":"refused","reason":"invalid_credentials","actor_type":"client","user_id":"2faa5cf8-b243-404c-a421-50e325e446a0","request_id":"-2+3"}
{"id":8,"occurred_at":"2026-12-27T09:00:00.0000005Z","event":"sign_out","outcome":"success","actor_type":"user"}
`, export(t, "jsonl", refusal, success))
}

func TestCSVNeutralizesFormulas(t *testing.T) {
	assert.Equal(t, `id,occurred_at,event,outcome,reason,actor_type,user_id,request_id
7,2026-12-27T09:00:00.0000005Z,sign_in,refused,invalid_credentials,client,2faa5cf8-b243-404c-a421-50e325e446a0,'-2+3
8,2026-12-27T09:00:00.0000005Z,sign_out,success,,user,,
`, export(t, "csv", refusal, success))
	for _, start := range []string{"=", "+", "-", "@", "\t", "\r"} {
		assert.Contains(t, export(t, "csv", audit.Event{RequestID: start + "1"}), "'"+start+"1")
	}
}

func TestAnUnknownFormatIsRefused(t *testing.T) {
	_, err := audit.NewWriter("xml", &strings.Builder{})

	require.ErrorContains(t, err, "jsonl or csv")
}
