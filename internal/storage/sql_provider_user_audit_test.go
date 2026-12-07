// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/authelia/authelia/v4/internal/model"
)

func newTestUserAuditProvider(t *testing.T) *SQLiteProvider {
	t.Helper()

	provider := newTestSQLiteProviderWithEncryption(t)

	require.NoError(t, provider.StartupCheck())

	return provider
}

func newTestUserAuditEvent(target string, occurredAt time.Time, field string) model.UserAuditEvent {
	return model.UserAuditEvent{
		OccurredAt: occurredAt,
		Action:     model.UserAuditActionModify,
		Admin:      "admin",
		Target:     target,
		Field:      field,
		OldSummary: sql.NullString{String: "old", Valid: true},
		NewSummary: sql.NullString{String: "new", Valid: true},
		RemoteIP:   model.NewNullIPFromString("127.0.0.1"),
	}
}

func TestSQLProviderAppendAndLoadUserAuditEvents(t *testing.T) {
	provider := newTestUserAuditProvider(t)

	ctx := context.Background()

	first := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	second := first.Add(time.Minute)

	require.NoError(t, provider.AppendUserAuditEvents(ctx, []model.UserAuditEvent{
		newTestUserAuditEvent("john", first, "mail"),
		newTestUserAuditEvent("john", second, "groups"),
		newTestUserAuditEvent("fred", second, "display_name"),
	}))

	events, err := provider.LoadUserAuditEvents(ctx, model.UserAuditEventFilter{Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 3)

	// Newest first, ties broken by id descending.
	assert.Equal(t, "fred", events[0].Target)
	assert.Equal(t, "groups", events[1].Field)
	assert.Equal(t, "mail", events[2].Field)
	assert.Equal(t, "admin", events[0].Admin)
	assert.Equal(t, "127.0.0.1", events[0].RemoteIP.String())
	assert.Equal(t, "old", events[0].OldSummary.String)
	assert.Equal(t, "new", events[0].NewSummary.String)
}

func TestSQLProviderLoadUserAuditEventsFilters(t *testing.T) {
	provider := newTestUserAuditProvider(t)

	ctx := context.Background()

	base := time.Date(2026, 2, 1, 9, 0, 0, 0, time.UTC)

	events := []model.UserAuditEvent{
		newTestUserAuditEvent("john", base, "mail"),
		newTestUserAuditEvent("fred", base.Add(time.Minute), "groups"),
	}
	events[1].Admin = "root"

	require.NoError(t, provider.AppendUserAuditEvents(ctx, events))

	targeted, err := provider.LoadUserAuditEvents(ctx, model.UserAuditEventFilter{Target: "john", Limit: 10})
	require.NoError(t, err)
	require.Len(t, targeted, 1)
	assert.Equal(t, "john", targeted[0].Target)

	byAdmin, err := provider.LoadUserAuditEvents(ctx, model.UserAuditEventFilter{Admin: "root", Limit: 10})
	require.NoError(t, err)
	require.Len(t, byAdmin, 1)
	assert.Equal(t, "fred", byAdmin[0].Target)

	byAction, err := provider.LoadUserAuditEvents(ctx, model.UserAuditEventFilter{Action: model.UserAuditActionModify, Limit: 10})
	require.NoError(t, err)
	assert.Len(t, byAction, 2)

	missing, err := provider.LoadUserAuditEvents(ctx, model.UserAuditEventFilter{Target: "nobody", Limit: 10})
	require.NoError(t, err)
	assert.Empty(t, missing)
}

func TestSQLProviderLoadUserAuditEventsCursorPaging(t *testing.T) {
	provider := newTestUserAuditProvider(t)

	ctx := context.Background()

	base := time.Date(2026, 3, 1, 8, 0, 0, 0, time.UTC)

	// Five events across two timestamps so the (occurred_at, id) tie-break is exercised.
	inserted := []model.UserAuditEvent{
		newTestUserAuditEvent("john", base, "mail"),
		newTestUserAuditEvent("john", base, "groups"),
		newTestUserAuditEvent("john", base.Add(time.Minute), "display_name"),
		newTestUserAuditEvent("john", base.Add(time.Minute), "given_name"),
		newTestUserAuditEvent("john", base.Add(2*time.Minute), "locale"),
	}

	require.NoError(t, provider.AppendUserAuditEvents(ctx, inserted))

	// Page one: limit two.
	pageOne, err := provider.LoadUserAuditEvents(ctx, model.UserAuditEventFilter{Limit: 2})
	require.NoError(t, err)
	require.Len(t, pageOne, 2)
	assert.Equal(t, "locale", pageOne[0].Field)
	assert.Equal(t, "given_name", pageOne[1].Field)

	// Retrying the exact same request returns the identical rows: the cursorless first page is stable.
	retry, err := provider.LoadUserAuditEvents(ctx, model.UserAuditEventFilter{Limit: 2})
	require.NoError(t, err)
	require.Len(t, retry, 2)
	assert.Equal(t, pageOne[0].ID, retry[0].ID)
	assert.Equal(t, pageOne[1].ID, retry[1].ID)

	// Page two via the cursor of the last row of page one.
	cursor := model.UserAuditEventCursor{OccurredAt: pageOne[1].OccurredAt, ID: pageOne[1].ID}

	pageTwo, err := provider.LoadUserAuditEvents(ctx, model.UserAuditEventFilter{Limit: 2, Cursor: &cursor})
	require.NoError(t, err)
	require.Len(t, pageTwo, 2)
	assert.Equal(t, "display_name", pageTwo[0].Field)
	assert.Equal(t, "groups", pageTwo[1].Field)

	// No row from page one may reappear.
	for _, prior := range pageOne {
		for _, current := range pageTwo {
			assert.NotEqual(t, prior.ID, current.ID)
		}
	}

	cursor = model.UserAuditEventCursor{OccurredAt: pageTwo[1].OccurredAt, ID: pageTwo[1].ID}

	pageThree, err := provider.LoadUserAuditEvents(ctx, model.UserAuditEventFilter{Limit: 2, Cursor: &cursor})
	require.NoError(t, err)
	require.Len(t, pageThree, 1)
	assert.Equal(t, "mail", pageThree[0].Field)

	// A cursor past the end returns an empty page.
	cursor = model.UserAuditEventCursor{OccurredAt: pageThree[0].OccurredAt, ID: pageThree[0].ID}

	empty, err := provider.LoadUserAuditEvents(ctx, model.UserAuditEventFilter{Limit: 2, Cursor: &cursor})
	require.NoError(t, err)
	assert.Empty(t, empty)
}

func TestSQLProviderAnonymizeUserAuditEventsByTarget(t *testing.T) {
	provider := newTestUserAuditProvider(t)

	ctx := context.Background()

	base := time.Date(2026, 4, 1, 7, 0, 0, 0, time.UTC)

	require.NoError(t, provider.AppendUserAuditEvents(ctx, []model.UserAuditEvent{
		newTestUserAuditEvent("john", base, "mail"),
		newTestUserAuditEvent("john", base.Add(time.Minute), "groups"),
		newTestUserAuditEvent("fred", base, "mail"),
	}))

	require.NoError(t, provider.AnonymizeUserAuditEventsByTarget(ctx, "john"))

	events, err := provider.LoadUserAuditEvents(ctx, model.UserAuditEventFilter{Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 3)

	var (
		anonymized int
		fredSeen   bool
	)

	for _, event := range events {
		switch event.Target {
		case "fred":
			fredSeen = true

			assert.False(t, event.TargetDeleted)
		default:
			anonymized++

			assert.True(t, event.TargetDeleted)
			assert.Len(t, event.Target, 64)
			assert.NotEqual(t, "john", event.Target)
		}
	}

	assert.Equal(t, 2, anonymized)
	assert.True(t, fredSeen)

	// A second anonymization is idempotent: already anonymized rows are not rewritten.
	require.NoError(t, provider.AnonymizeUserAuditEventsByTarget(ctx, "john"))

	// The retained digest is deterministic for the same key and target.
	digest := userAuditHMACSignature(provider.keys.userAuditHMAC, "john")

	events, err = provider.LoadUserAuditEvents(ctx, model.UserAuditEventFilter{Limit: 10})
	require.NoError(t, err)

	for _, event := range events {
		if event.TargetDeleted {
			assert.Equal(t, digest, event.Target)
		}
	}
}

func TestSQLProviderPruneUserAuditEvents(t *testing.T) {
	provider := newTestUserAuditProvider(t)

	ctx := context.Background()

	old := time.Now().Add(-2 * time.Hour)
	recent := time.Now()

	require.NoError(t, provider.AppendUserAuditEvents(ctx, []model.UserAuditEvent{
		newTestUserAuditEvent("john", old, "mail"),
		newTestUserAuditEvent("john", old.Add(time.Minute), "groups"),
		newTestUserAuditEvent("john", recent, "mail"),
	}))

	preview, err := provider.GetUserAuditEventsPrunePreview(ctx, time.Hour)
	require.NoError(t, err)
	assert.Equal(t, int64(2), preview.TotalCount)

	results, err := provider.PruneUserAuditEvents(ctx, time.Hour, 1)
	require.NoError(t, err)
	assert.Equal(t, int64(2), results.TotalDeleted)
	assert.Equal(t, 2, results.TotalBatches)

	events, err := provider.LoadUserAuditEvents(ctx, model.UserAuditEventFilter{Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	assert.Equal(t, recent.Unix(), events[0].OccurredAt.Unix())

	stats, err := provider.GetUserAuditEventsStats(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(1), stats.TotalCount)

	_, err = provider.PruneUserAuditEvents(ctx, time.Hour, 0)
	require.EqualError(t, err, "error pruning table 'user_audit_log': batch size must be greater than 0 but is 0")
}

func TestSQLProviderAppendUserAuditEventsEmpty(t *testing.T) {
	provider := newTestUserAuditProvider(t)

	require.NoError(t, provider.AppendUserAuditEvents(context.Background(), nil))

	stats, err := provider.GetUserAuditEventsStats(context.Background())
	require.NoError(t, err)
	assert.Equal(t, int64(0), stats.TotalCount)
}

func TestSQLProviderMigrationV0038(t *testing.T) {
	provider := newTestSQLiteProviderWithEncryption(t)

	ctx := context.Background()

	require.NoError(t, provider.SchemaMigrate(ctx, true, 38))

	var tables []string

	require.NoError(t, provider.db.SelectContext(ctx, &tables, "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'user_audit_log';"))
	assert.Equal(t, []string{"user_audit_log"}, tables)

	var indexes []string

	require.NoError(t, provider.db.SelectContext(ctx, &indexes, "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'user_audit_log';"))
	assert.ElementsMatch(t, []string{"user_audit_log_target_idx", "user_audit_log_occurred_idx"}, indexes)

	_, err := provider.db.ExecContext(ctx, fmt.Sprintf(
		"INSERT INTO %s (action, admin, target, target_deleted, field, remote_ip) VALUES ('modify', 'admin', 'john', FALSE, 'mail', NULL);",
		tableUserAuditLog,
	))
	require.NoError(t, err)

	require.NoError(t, provider.SchemaMigrate(ctx, false, 37))

	tables = nil

	require.NoError(t, provider.db.SelectContext(ctx, &tables, "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'user_audit_log';"))
	assert.Empty(t, tables)
}
