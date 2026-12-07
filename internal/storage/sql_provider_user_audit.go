// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/authelia/authelia/v4/internal/model"
)

const userAuditSignatureContext = "authelia:user_audit:target:v1"

// userAuditHMACSignature returns the deterministic, keyed digest of a target username. The digest is the only target
// reference retained once the user is deleted, so audit history stays linkable per deleted user without keeping the
// username itself.
func userAuditHMACSignature(key []byte, target string) string {
	h := hmac.New(sha256.New, key)

	h.Write([]byte(userAuditSignatureContext))
	h.Write([]byte(target))

	return hex.EncodeToString(h.Sum(nil))
}

func (p *SQLProvider) getHMACUserAudit(ctx context.Context) (key []byte, err error) {
	return p.getHMACKey(ctx, hmacNameUserAudit, sha256.BlockSize)
}

// AppendUserAuditEvents inserts the given audit events in a single statement batch. Callers only invoke this after
// the underlying user mutation has committed, so failed operations never produce an audit row.
func (p *SQLProvider) AppendUserAuditEvents(ctx context.Context, events []model.UserAuditEvent) (err error) {
	if len(events) == 0 {
		return nil
	}

	stmt := p.conn(ctx)

	for i, event := range events {
		if _, err = stmt.ExecContext(ctx, p.sqlInsertUserAuditEvent,
			event.OccurredAt,
			string(event.Action),
			event.Admin,
			event.Target,
			event.TargetDeleted,
			event.Field,
			event.OldSummary,
			event.NewSummary,
			event.RemoteIP,
		); err != nil {
			return fmt.Errorf("error inserting user audit event %d for target '%s': %w", i, event.Target, err)
		}
	}

	return nil
}

// LoadUserAuditEvents returns audit events matching the filter in stable (occurred_at, id) descending order. Paging
// uses the opaque cursor carried on model.UserAuditEventFilter so a page boundary never shifts when new events are
// inserted concurrently.
func (p *SQLProvider) LoadUserAuditEvents(ctx context.Context, filter model.UserAuditEventFilter) (events []model.UserAuditEvent, err error) {
	query, args := p.buildUserAuditEventsQuery(filter)

	events = make([]model.UserAuditEvent, 0, filter.Limit)

	if err = p.conn(ctx).SelectContext(ctx, &events, query, args...); err != nil {
		return nil, fmt.Errorf("error loading user audit events: %w", err)
	}

	return events, nil
}

func (p *SQLProvider) buildUserAuditEventsQuery(filter model.UserAuditEventFilter) (query string, args []any) {
	var builder strings.Builder

	builder.WriteString(p.sqlSelectUserAuditEvents)

	clauses := make([]string, 0, 4)

	if filter.Target != "" {
		clauses = append(clauses, "target = ?")
		args = append(args, filter.Target)
	}

	if filter.Admin != "" {
		clauses = append(clauses, "admin = ?")
		args = append(args, filter.Admin)
	}

	if filter.Action != "" {
		clauses = append(clauses, "action = ?")
		args = append(args, string(filter.Action))
	}

	if filter.Cursor != nil {
		// Rows strictly older than the cursor position, or sharing its timestamp with a smaller id.
		clauses = append(clauses, "(occurred_at < ? OR (occurred_at = ? AND id < ?))")
		args = append(args, filter.Cursor.OccurredAt, filter.Cursor.OccurredAt, filter.Cursor.ID)
	}

	if len(clauses) != 0 {
		builder.WriteString("\nWHERE ")
		builder.WriteString(strings.Join(clauses, " AND "))
	}

	builder.WriteString("\nORDER BY occurred_at DESC, id DESC\nLIMIT ?;")

	args = append(args, filter.Limit)

	query = p.db.Rebind(builder.String())

	return query, args
}

// AnonymizeUserAuditEventsByTarget replaces the username of every retained event of a deleted user with its keyed
// digest and marks the rows as belonging to a deleted target. It leaves the operator, field, summaries, and timing
// untouched so the events remain traceable within the retention period.
func (p *SQLProvider) AnonymizeUserAuditEventsByTarget(ctx context.Context, target string) (err error) {
	if target == "" {
		return nil
	}

	if len(p.keys.userAuditHMAC) == 0 {
		return errors.New("error anonymizing user audit events: the user audit hmac key is not initialized")
	}

	digest := userAuditHMACSignature(p.keys.userAuditHMAC, target)

	if _, err = p.conn(ctx).ExecContext(ctx, p.sqlAnonymizeUserAuditEventsByTarget, digest, target); err != nil {
		return fmt.Errorf("error anonymizing user audit events for target '%s': %w", target, err)
	}

	return nil
}

// PruneUserAuditEvents deletes user_audit_log records older than the cutoff duration in batches of at most batchSize
// records, stopping once a batch deletes fewer records than the batch size.
func (p *SQLProvider) PruneUserAuditEvents(ctx context.Context, cutoffDuration time.Duration, batchSize int) (results *DeleteAuthLogResults, err error) {
	if batchSize <= 0 {
		return &DeleteAuthLogResults{}, fmt.Errorf("error pruning table 'user_audit_log': batch size must be greater than 0 but is %d", batchSize)
	}

	var (
		result   sql.Result
		affected int64
	)

	start, cutoff := time.Now(), time.Now().Add(-cutoffDuration)
	results = &DeleteAuthLogResults{}

	defer func() {
		results.TotalTime = time.Since(start)

		if results.TotalBatches > 0 {
			results.AverageTime = results.TotalTime / time.Duration(results.TotalBatches)
		}

		if seconds := results.TotalTime.Seconds(); seconds > 0 {
			results.RecordsPerSecond = int(float64(results.TotalDeleted) / seconds)
		}
	}()

	for {
		if result, err = p.conn(ctx).ExecContext(ctx, p.sqlDeleteUserAuditEventsBatch, cutoff, batchSize); err != nil {
			return results, fmt.Errorf("error deleting batch %d from table 'user_audit_log': %w", results.TotalBatches+1, err)
		}

		if affected, err = result.RowsAffected(); err != nil {
			return results, fmt.Errorf("error retrieving rows affected by batch %d from table 'user_audit_log': %w", results.TotalBatches+1, err)
		}

		if affected > 0 {
			results.TotalBatches++
			results.TotalDeleted += affected
		}

		if affected < int64(batchSize) {
			return results, nil
		}
	}
}

// GetUserAuditEventsPrunePreview shows what records would be deleted without actually deleting them.
func (p *SQLProvider) GetUserAuditEventsPrunePreview(ctx context.Context, cutoffDuration time.Duration) (stats *DeleteAuthLogStats, err error) {
	stats = &DeleteAuthLogStats{}

	if err = p.conn(ctx).GetContext(ctx, stats, p.sqlSelectTotalMinMaxUserAuditEvents, time.Now().Add(-cutoffDuration)); err != nil {
		return nil, fmt.Errorf("error retrieving preview for table 'user_audit_log': %w", err)
	}

	return stats, nil
}

// GetUserAuditEventsStats retrieves overall statistics for the user_audit_log table.
func (p *SQLProvider) GetUserAuditEventsStats(ctx context.Context) (stats *DeleteAuthLogStats, err error) {
	stats = &DeleteAuthLogStats{}

	if err = p.conn(ctx).GetContext(ctx, stats, p.sqlSelectUserAuditEventsStats); err != nil {
		return nil, fmt.Errorf("error retrieving stats for table 'user_audit_log': %w", err)
	}

	return stats, nil
}
