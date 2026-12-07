// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/valyala/fasthttp"

	"github.com/authelia/authelia/v4/internal/authentication"
	"github.com/authelia/authelia/v4/internal/middlewares"
	"github.com/authelia/authelia/v4/internal/model"
	"github.com/authelia/authelia/v4/internal/utils"
)

// Audit field and query parameter names.
const (
	auditFieldPassword = "password"

	auditQueryCursor = "cursor"
	auditQueryLimit  = "limit"
	auditQueryTarget = "target"
	auditQueryAdmin  = "admin"
	auditQueryAction = "action"

	auditDefaultLimit = 25
	auditMaxLimit     = 100

	// auditSummaryMaxLength bounds the size of a single redacted before/after summary. Values which would exceed it
	// are truncated rather than stored whole, keeping the table a trace rather than a data mirror.
	auditSummaryMaxLength = 256
)

// auditSensitiveFields are never represented with a value in an audit event. Events for these fields record the field
// name only with empty summaries.
var auditSensitiveFields = []string{auditFieldPassword}

// UserAuditEventResponse is the JSON representation of a single audit event on the query endpoint. Storage types
// ([sql.NullString], [model.NullIP]) are flattened into plain strings so the response never leaks persistence shapes
// or secrets.
type UserAuditEventResponse struct {
	ID            int64     `json:"id"`
	OccurredAt    time.Time `json:"occurred_at"`
	Action        string    `json:"action"`
	Admin         string    `json:"admin"`
	Target        string    `json:"target"`
	TargetDeleted bool      `json:"target_deleted"`
	Field         string    `json:"field"`
	OldSummary    string    `json:"old_summary,omitempty"`
	NewSummary    string    `json:"new_summary,omitempty"`
	RemoteIP      string    `json:"remote_ip,omitempty"`
}

// UserAuditEventsGETResponse is the response body of the user audit events endpoint.
type UserAuditEventsGETResponse struct {
	Events     []UserAuditEventResponse `json:"events"`
	NextCursor string                   `json:"next_cursor,omitempty"`
	HasMore    bool                     `json:"has_more"`
}

// newUserAuditEventResponse maps a stored event into its API representation. NULL summaries and IPs become empty
// strings, which are omitted thanks to the omitempty tags.
func newUserAuditEventResponse(event model.UserAuditEvent) UserAuditEventResponse {
	response := UserAuditEventResponse{
		ID:            event.ID,
		OccurredAt:    event.OccurredAt,
		Action:        string(event.Action),
		Admin:         event.Admin,
		Target:        event.Target,
		TargetDeleted: event.TargetDeleted,
		Field:         event.Field,
	}

	if event.OldSummary.Valid {
		response.OldSummary = event.OldSummary.String
	}

	if event.NewSummary.Valid {
		response.NewSummary = event.NewSummary.String
	}

	if event.RemoteIP.IP != nil {
		response.RemoteIP = event.RemoteIP.String()
	}

	return response
}

func newUserAuditEventResponses(events []model.UserAuditEvent) []UserAuditEventResponse {
	responses := make([]UserAuditEventResponse, len(events))

	for i, event := range events {
		responses[i] = newUserAuditEventResponse(event)
	}

	return responses
}

// recordUserAuditEvents persists the given events after a successful administrator mutation. A persistence failure is
// reported but never rolled back: the underlying mutation has already committed, so the caller returns a warning
// rather than an error.
func recordUserAuditEvents(ctx *middlewares.AutheliaCtx, events []model.UserAuditEvent) {
	if len(events) == 0 || !ctx.Configuration.Administration.IsUserManagementEnabled() {
		return
	}

	if err := ctx.Providers.StorageProvider.AppendUserAuditEvents(ctx, events); err != nil {
		ctx.Logger.WithError(err).WithField("target", events[0].Target).
			Error("User change was applied but the audit event(s) could not be persisted")
	}
}

// newUserAuditEvent builds a single audit event, applying redaction to the summaries.
func newUserAuditEvent(ctx *middlewares.AutheliaCtx, admin string, action model.UserAuditAction, target, field string, oldValue, newValue any) model.UserAuditEvent {
	// Keep the local time location: the SQLite driver persists timestamps as offset-bearing text, and every other
	// table writes time.Now() without UTC conversion, so sharing the location keeps range and cursor comparisons
	// consistent across rows.
	event := model.UserAuditEvent{
		OccurredAt: ctx.GetClock().Now(),
		Action:     action,
		Admin:      admin,
		Target:     target,
		Field:      field,
		RemoteIP:   model.NewNullIP(ctx.RemoteIP()),
	}

	if !slices.Contains(auditSensitiveFields, field) {
		event.OldSummary = newAuditSummary(oldValue, field)
		event.NewSummary = newAuditSummary(newValue, field)
	}

	return event
}

// newAuditSummary renders a field value into a bounded, redacted [sql.NullString]. A nil or empty value becomes NULL
// so the distinction between "cleared" and "set to an empty string" stays visible.
func newAuditSummary(value any, field string) (summary sql.NullString) {
	if value == nil || utils.IsEmptyValue(value) {
		return sql.NullString{}
	}

	rendered := renderAuditValue(value, field)
	if rendered == "" {
		return sql.NullString{}
	}

	if len(rendered) > auditSummaryMaxLength {
		rendered = rendered[:auditSummaryMaxLength-3] + "..."
	}

	return sql.NullString{String: rendered, Valid: true}
}

// renderAuditValue produces the redacted textual representation of a field value. Email addresses are masked with the
// shared redactEmail helper, groups and other scalar values are rendered directly, and compound values are rendered
// as stable JSON. It never renders secrets: sensitive fields are skipped by the caller.
func renderAuditValue(value any, field string) string {
	switch v := value.(type) {
	case string:
		if field == authentication.AttributeMail {
			return redactEmail(v)
		}

		return v
	case []string:
		if field == authentication.AttributeMail {
			redacted := make([]string, len(v))

			for i, email := range v {
				redacted[i] = redactEmail(email)
			}

			return strings.Join(redacted, ",")
		}

		return strings.Join(v, ",")
	default:
		data, err := json.Marshal(v)
		if err != nil {
			return ""
		}

		return string(data)
	}
}

// buildModifyAuditEvents creates one audit event per field that actually changed between the old user details and the
// applied partial update, preserving the order of the provider mask.
func buildModifyAuditEvents(ctx *middlewares.AutheliaCtx, admin string, oldUser, partialUpdate *authentication.UserDetailsExtended, providerMask []string) (events []model.UserAuditEvent) {
	changed := GenerateUserChangeLogWithMask(oldUser, partialUpdate, providerMask)

	for _, field := range changed {
		oldValue, newValue := auditFieldValues(oldUser, partialUpdate, field)

		events = append(events, newUserAuditEvent(ctx, admin, model.UserAuditActionModify, oldUser.Username, field, oldValue, newValue))
	}

	return events
}

// auditFieldValues extracts the before and after value of a field in the API vocabulary used by the change log.
func auditFieldValues(oldUser, partialUpdate *authentication.UserDetailsExtended, field string) (oldValue, newValue any) {
	if key, ok := strings.CutPrefix(field, authentication.PrefixAttributeExtra); ok {
		return oldUser.GetExtra()[key], partialUpdate.GetExtra()[key]
	}

	switch field {
	case authentication.AttributeGroups:
		return oldUser.GetGroups(), partialUpdate.GetGroups()
	case authentication.AttributeMail:
		return oldUser.GetEmails(), partialUpdate.GetEmails()
	}

	if attribute, ok := authentication.LookupUserAttribute(field); ok && attribute.Value != nil {
		return attribute.Value(oldUser), attribute.Value(partialUpdate)
	}

	return nil, nil
}

// UserAuditEventsGET returns a stable-cursor page of administrator user change audit events. It is only reachable
// behind the elevated administrator middleware, so ordinary users and the log output endpoints can never reach it.
func UserAuditEventsGET(ctx *middlewares.AutheliaCtx) {
	filter, ok := parseUserAuditFilter(ctx)
	if !ok {
		return
	}

	events, err := ctx.Providers.StorageProvider.LoadUserAuditEvents(ctx, filter)
	if err != nil {
		ctx.Logger.WithError(err).Error("Error occurred retrieving user audit events")
		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageOperationFailed)

		return
	}

	response := UserAuditEventsGETResponse{
		Events: newUserAuditEventResponses(events),
	}

	// Fetch one extra row's worth of signal by comparing the returned count with the limit: when a full page is
	// returned another page exists, and the cursor points at the last returned row.
	if len(events) == filter.Limit {
		last := events[len(events)-1]

		response.HasMore = true
		response.NextCursor = encodeUserAuditCursor(model.UserAuditEventCursor{OccurredAt: last.OccurredAt, ID: last.ID})
	}

	ctx.Response.SetStatusCode(fasthttp.StatusOK)

	_ = ctx.SetJSONBody(response)
}

func parseUserAuditFilter(ctx *middlewares.AutheliaCtx) (filter model.UserAuditEventFilter, ok bool) {
	var err error

	filter = model.UserAuditEventFilter{
		Target: string(ctx.QueryArgs().Peek(auditQueryTarget)),
		Admin:  string(ctx.QueryArgs().Peek(auditQueryAdmin)),
		Action: model.UserAuditAction(ctx.QueryArgs().Peek(auditQueryAction)),
		Limit:  auditDefaultLimit,
	}

	if rawLimit := string(ctx.QueryArgs().Peek(auditQueryLimit)); rawLimit != "" {
		if filter.Limit, err = strconv.Atoi(rawLimit); err != nil || filter.Limit <= 0 {
			ctx.Logger.Debugf("Invalid user audit events limit '%s'", rawLimit)
			ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
			ctx.SetJSONError(messageInvalidRequest)

			return filter, false
		}

		if filter.Limit > auditMaxLimit {
			filter.Limit = auditMaxLimit
		}
	}

	switch filter.Action {
	case model.UserAuditActionCreate, model.UserAuditActionModify, model.UserAuditActionDelete, model.UserAuditActionPasswordChange, "":
	default:
		ctx.Logger.Debugf("Invalid user audit events action '%s'", filter.Action)
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messageInvalidRequest)

		return filter, false
	}

	if rawCursor := string(ctx.QueryArgs().Peek(auditQueryCursor)); rawCursor != "" {
		cursor, err := decodeUserAuditCursor(rawCursor)
		if err != nil {
			ctx.Logger.WithError(err).Debug("Invalid user audit events cursor")
			ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
			ctx.SetJSONError(messageInvalidRequest)

			return filter, false
		}

		filter.Cursor = &cursor
	}

	return filter, true
}

// encodeUserAuditCursor renders a cursor as URL-safe base64 JSON. The opaque form keeps clients from relying on its
// internal shape while remaining stable across retries of the same page.
func encodeUserAuditCursor(cursor model.UserAuditEventCursor) string {
	data, _ := json.Marshal(cursor)

	return base64.RawURLEncoding.EncodeToString(data)
}

func decodeUserAuditCursor(raw string) (cursor model.UserAuditEventCursor, err error) {
	data, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return cursor, fmt.Errorf("cursor is not valid base64: %w", err)
	}

	if err = json.Unmarshal(data, &cursor); err != nil {
		return cursor, fmt.Errorf("cursor is not a valid cursor: %w", err)
	}

	if cursor.ID <= 0 || cursor.OccurredAt.IsZero() {
		return cursor, fmt.Errorf("cursor is missing its position")
	}

	return cursor, nil
}
