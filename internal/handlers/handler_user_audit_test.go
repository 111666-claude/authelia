// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
	"go.uber.org/mock/gomock"

	"github.com/authelia/authelia/v4/internal/authentication"
	"github.com/authelia/authelia/v4/internal/configuration/schema"
	"github.com/authelia/authelia/v4/internal/middlewares"
	"github.com/authelia/authelia/v4/internal/mocks"
	"github.com/authelia/authelia/v4/internal/model"
)

var testAuditCursorTime = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func setAdminSession(t *testing.T, mock *mocks.MockAutheliaCtx) {
	t.Helper()

	userSession, err := mock.Ctx.GetSession()
	require.NoError(t, err)

	userSession.Username = "admin"

	require.NoError(t, mock.Ctx.SaveSession(&userSession))
}

func enableUserManagement(mock *mocks.MockAutheliaCtx) {
	mock.Ctx.Configuration.Administration.Enabled = true
	mock.Ctx.Configuration.Administration.EnableUserManagement = true
	mock.Ctx.Configuration.Administration.AdminGroup = "admins"
}

// TestChangeUserPATCHAuditsSuccessfulGroupChange verifies a committed group change produces exactly one audit event
// carrying the operator, target, field, timing, and redacted summaries.
func TestChangeUserPATCHAuditsSuccessfulGroupChange(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)

	defer mock.Close()

	enableUserManagement(mock)
	setAdminSession(t, mock)
	mock.Ctx.SetUserValue("username", "john")
	mock.Ctx.QueryArgs().Set("update_mask", "groups")
	mock.Ctx.Request.SetBodyString(`{"groups":["dev","ops"]}`)

	oldUser := &authentication.UserDetailsExtended{UserDetails: &authentication.UserDetails{
		Username: "john",
		Groups:   []string{"dev"},
	}}

	mock.UserProviderMock.EXPECT().GetUser("john").Return(oldUser, nil)
	mock.UserProviderMock.EXPECT().GetRequiredAttributes().Return([]string{"username", "mail"}).AnyTimes()
	mock.UserProviderMock.EXPECT().
		GetSupportedAttributes().
		Return(map[string]authentication.UserManagementAttributeMetadata{"groups": {Type: authentication.Text}}).
		AnyTimes()
	mock.UserProviderMock.EXPECT().ListGroups().Return([]string{"dev", "ops"}, nil)
	mock.UserProviderMock.EXPECT().ValidatePartialUpdate(gomock.Any(), []string{"groups"}).Return(nil)
	mock.UserProviderMock.EXPECT().UpdateUserWithMask("john", gomock.Any(), []string{"groups"}).Return(nil)

	var captured []model.UserAuditEvent

	mock.StorageMock.EXPECT().AppendUserAuditEvents(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ any, events []model.UserAuditEvent) error {
			captured = events

			return nil
		},
	)

	ChangeUserPATCH(mock.Ctx)

	assert.Equal(t, fasthttp.StatusOK, mock.Ctx.Response.StatusCode())
	require.Len(t, captured, 1)

	event := captured[0]
	assert.Equal(t, model.UserAuditActionModify, event.Action)
	assert.Equal(t, "admin", event.Admin)
	assert.Equal(t, "john", event.Target)
	assert.Equal(t, authentication.AttributeGroups, event.Field)
	assert.False(t, event.OccurredAt.IsZero())
	require.True(t, event.OldSummary.Valid)
	require.True(t, event.NewSummary.Valid)
	assert.Equal(t, "dev", event.OldSummary.String)
	assert.Equal(t, "dev,ops", event.NewSummary.String)
	assert.False(t, event.TargetDeleted)
}

// TestChangeUserPATCHDoesNotAuditFailedEmailChange verifies a validation failure never reaches the storage layer,
// i.e. failed operations are not recorded.
func TestChangeUserPATCHDoesNotAuditFailedEmailChange(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)

	defer mock.Close()

	enableUserManagement(mock)
	setAdminSession(t, mock)
	mock.Ctx.SetUserValue("username", "john")
	mock.Ctx.QueryArgs().Set("update_mask", "mail")
	mock.Ctx.Request.SetBodyString(`{"mail":"not-an-email"}`)

	mock.UserProviderMock.EXPECT().
		GetUser("john").
		Return(&authentication.UserDetailsExtended{UserDetails: &authentication.UserDetails{Username: "john"}}, nil)
	mock.UserProviderMock.EXPECT().GetRequiredAttributes().Return([]string{"username", "mail"}).AnyTimes()
	mock.UserProviderMock.EXPECT().
		GetSupportedAttributes().
		Return(map[string]authentication.UserManagementAttributeMetadata{"mail": {Type: authentication.Text}}).
		AnyTimes()

	// No AppendUserAuditEvents expectation: the gomock controller fails the test on an unexpected call.
	ChangeUserPATCH(mock.Ctx)

	assert.Equal(t, fasthttp.StatusBadRequest, mock.Ctx.Response.StatusCode())
	mock.AssertKO(t, middlewares.ErrorMessageUserEmailInvalid, fasthttp.StatusBadRequest)
}

// TestChangeUserPATCHRedactsEmailSummaries verifies email values are masked before persistence.
func TestChangeUserPATCHRedactsEmailSummaries(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)

	defer mock.Close()

	enableUserManagement(mock)
	setAdminSession(t, mock)
	mock.Ctx.SetUserValue("username", "john")
	mock.Ctx.QueryArgs().Set("update_mask", "mail")
	mock.Ctx.Request.SetBodyString(`{"mail":"jane.doe@example.com"}`)

	oldUser := &authentication.UserDetailsExtended{UserDetails: &authentication.UserDetails{
		Username: "john",
		Emails:   []string{"john.doe@example.com"},
	}}

	mock.UserProviderMock.EXPECT().GetUser("john").Return(oldUser, nil)
	mock.UserProviderMock.EXPECT().GetRequiredAttributes().Return([]string{"username", "mail"}).AnyTimes()
	mock.UserProviderMock.EXPECT().
		GetSupportedAttributes().
		Return(map[string]authentication.UserManagementAttributeMetadata{"mail": {Type: authentication.Text}}).
		AnyTimes()
	mock.UserProviderMock.EXPECT().ValidatePartialUpdate(gomock.Any(), []string{"mail"}).Return(nil)
	mock.UserProviderMock.EXPECT().UpdateUserWithMask("john", gomock.Any(), []string{"mail"}).Return(nil)

	var captured []model.UserAuditEvent

	mock.StorageMock.EXPECT().AppendUserAuditEvents(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ any, events []model.UserAuditEvent) error {
			captured = events

			return nil
		},
	)

	ChangeUserPATCH(mock.Ctx)

	require.Len(t, captured, 1)
	assert.Equal(t, "j******e@example.com", captured[0].NewSummary.String)
	assert.Equal(t, "j******e@example.com", captured[0].OldSummary.String)
}

func TestUserAuditEventsGETPagingAndFilters(t *testing.T) {
	t.Run("ShouldRejectInvalidLimit", func(t *testing.T) {
		mock := mocks.NewMockAutheliaCtx(t)

		defer mock.Close()

		mock.Ctx.QueryArgs().Set(auditQueryLimit, "zero")

		UserAuditEventsGET(mock.Ctx)

		mock.AssertKO(t, middlewares.ErrorMessageInvalidRequest, fasthttp.StatusBadRequest)
	})

	t.Run("ShouldRejectInvalidCursor", func(t *testing.T) {
		mock := mocks.NewMockAutheliaCtx(t)

		defer mock.Close()

		mock.Ctx.QueryArgs().Set(auditQueryCursor, "%%%not-base64%%%")

		UserAuditEventsGET(mock.Ctx)

		mock.AssertKO(t, middlewares.ErrorMessageInvalidRequest, fasthttp.StatusBadRequest)
	})

	t.Run("ShouldRejectInvalidAction", func(t *testing.T) {
		mock := mocks.NewMockAutheliaCtx(t)

		defer mock.Close()

		mock.Ctx.QueryArgs().Set(auditQueryAction, "drop_table")

		UserAuditEventsGET(mock.Ctx)

		mock.AssertKO(t, middlewares.ErrorMessageInvalidRequest, fasthttp.StatusBadRequest)
	})

	t.Run("ShouldReturnFullPageWithCursor", func(t *testing.T) {
		mock := mocks.NewMockAutheliaCtx(t)

		defer mock.Close()

		mock.Ctx.QueryArgs().Set(auditQueryLimit, "2")

		base := model.UserAuditEvent{
			Action:     model.UserAuditActionModify,
			Admin:      "admin",
			Target:     "john",
			Field:      "mail",
			OccurredAt: testAuditCursorTime,
		}

		events := []model.UserAuditEvent{
			base,
			func() model.UserAuditEvent {
				e := base
				e.ID = 2
				e.Field = "groups"

				return e
			}(),
		}
		events[0].ID = 1

		mock.StorageMock.EXPECT().LoadUserAuditEvents(gomock.Any(), gomock.Any()).Return(events, nil)

		UserAuditEventsGET(mock.Ctx)

		assert.Equal(t, fasthttp.StatusOK, mock.Ctx.Response.StatusCode())

		var response UserAuditEventsGETResponse

		mock.GetResponseData(t, &response)
		assert.True(t, response.HasMore)
		assert.NotEmpty(t, response.NextCursor)
		assert.Len(t, response.Events, 2)

		// The cursor must decode back to the last row position and be stable across a retry.
		decoded, err := decodeUserAuditCursor(response.NextCursor)
		require.NoError(t, err)
		assert.Equal(t, int64(2), decoded.ID)

		reencoded := encodeUserAuditCursor(decoded)
		assert.Equal(t, response.NextCursor, reencoded)
	})

	t.Run("ShouldReturnLastPageWithoutCursor", func(t *testing.T) {
		mock := mocks.NewMockAutheliaCtx(t)

		defer mock.Close()

		mock.StorageMock.EXPECT().
			LoadUserAuditEvents(gomock.Any(), gomock.Any()).
			Return([]model.UserAuditEvent{{ID: 7, Action: model.UserAuditActionDelete}}, nil)

		UserAuditEventsGET(mock.Ctx)

		var response UserAuditEventsGETResponse

		mock.GetResponseData(t, &response)
		assert.False(t, response.HasMore)
		assert.Empty(t, response.NextCursor)
	})
}

func TestNewUserAuditEventResponseFlattensStorageTypes(t *testing.T) {
	event := model.UserAuditEvent{
		ID:            5,
		OccurredAt:    testAuditCursorTime,
		Action:        model.UserAuditActionModify,
		Admin:         "admin",
		Target:        "john",
		TargetDeleted: true,
		Field:         "mail",
		OldSummary:    sql.NullString{String: "j***e@example.com", Valid: true},
		NewSummary:    sql.NullString{}, // NULL: cleared value must serialize as omitted.
		RemoteIP:      model.NewNullIPFromString("10.0.0.1"),
	}

	response := newUserAuditEventResponse(event)

	assert.Equal(t, int64(5), response.ID)
	assert.Equal(t, "modify", response.Action)
	assert.Equal(t, "j***e@example.com", response.OldSummary)
	assert.Empty(t, response.NewSummary)
	assert.Equal(t, "10.0.0.1", response.RemoteIP)
	assert.True(t, response.TargetDeleted)

	// The wire representation must contain no persistence types (no "String"/"Valid"/"IP" sub-objects).
	data, err := json.Marshal(response)
	require.NoError(t, err)

	body := string(data)
	assert.NotContains(t, body, `"Valid"`)
	assert.NotContains(t, body, `"IP":`)
	assert.Contains(t, body, `"remote_ip":"10.0.0.1"`)
	assert.NotContains(t, body, "new_summary")
}

func TestNewUserAuditEventResponseOmitsNilIP(t *testing.T) {
	response := newUserAuditEventResponse(model.UserAuditEvent{
		ID:     1,
		Action: model.UserAuditActionDelete,
	})

	data, err := json.Marshal(response)
	require.NoError(t, err)
	assert.NotContains(t, string(data), "remote_ip")
}

func TestDeleteUserDELETEAuditsAndAnonymizes(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)

	defer mock.Close()

	enableUserManagement(mock)
	setAdminSession(t, mock)
	mock.Ctx.SetUserValue("username", "john")

	mock.UserProviderMock.EXPECT().
		GetUser("john").
		Return(&authentication.UserDetailsExtended{UserDetails: &authentication.UserDetails{Username: "john"}}, nil)
	mock.UserProviderMock.EXPECT().DeleteUser("john").Return(nil)

	var captured []model.UserAuditEvent

	mock.StorageMock.EXPECT().AppendUserAuditEvents(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ any, events []model.UserAuditEvent) error {
			captured = events

			return nil
		},
	)
	mock.StorageMock.EXPECT().AnonymizeUserAuditEventsByTarget(gomock.Any(), "john").Return(nil)
	expectDeleteUserData(mock)

	DeleteUserDELETE(mock.Ctx)

	assert.Equal(t, fasthttp.StatusOK, mock.Ctx.Response.StatusCode())
	require.Len(t, captured, 1)

	event := captured[0]
	assert.Equal(t, model.UserAuditActionDelete, event.Action)
	assert.Equal(t, "admin", event.Admin)
	assert.Equal(t, "john", event.Target)
	assert.Equal(t, "username", event.Field)
	assert.False(t, event.OldSummary.Valid)
	assert.False(t, event.NewSummary.Valid)
}

func TestAdminChangePasswordPOSTAuditsWithoutSecret(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)

	defer mock.Close()

	enableUserManagement(mock)
	mock.Ctx.Providers.PasswordPolicy = middlewares.NewPasswordPolicyProvider(schema.PasswordPolicy{Standard: schema.PasswordPolicyStandard{Enabled: true, MinLength: 8}})
	setAdminSession(t, mock)
	mock.Ctx.SetUserValue("username", "john")
	mock.Ctx.Request.SetBodyString(`{"password":"Sup3rS3cret!Passw0rd"}`)

	mock.UserProviderMock.EXPECT().
		GetUser("john").
		Return(&authentication.UserDetailsExtended{UserDetails: &authentication.UserDetails{Username: "john", Emails: []string{}}}, nil)
	mock.UserProviderMock.EXPECT().
		UpdatePassword("john", "Sup3rS3cret!Passw0rd").Return(nil)
	mock.StorageMock.EXPECT().
		UpdatePasswordChangedDateByUsername(gomock.Any(), "john", gomock.Any()).Return(nil)

	var captured []model.UserAuditEvent

	mock.StorageMock.EXPECT().AppendUserAuditEvents(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ any, events []model.UserAuditEvent) error {
			captured = events

			return nil
		},
	)

	AdminChangePasswordPOST(mock.Ctx)

	require.Len(t, captured, 1)
	assert.Equal(t, model.UserAuditActionPasswordChange, captured[0].Action)
	assert.Equal(t, auditFieldPassword, captured[0].Field)
	assert.False(t, captured[0].OldSummary.Valid)
	assert.False(t, captured[0].NewSummary.Valid)
}
