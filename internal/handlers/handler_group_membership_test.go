// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
	"go.uber.org/mock/gomock"

	"github.com/authelia/authelia/v4/internal/authentication"
	"github.com/authelia/authelia/v4/internal/middlewares"
	"github.com/authelia/authelia/v4/internal/mocks"
	"github.com/authelia/authelia/v4/internal/model"
	"github.com/authelia/authelia/v4/internal/storage"
)

func newGroupMembershipMockCtx(t *testing.T, username, group string) *mocks.MockAutheliaCtx {
	t.Helper()

	mock := mocks.NewMockAutheliaCtx(t)
	t.Cleanup(mock.Close)

	mock.Ctx.SetUserValue("username", username)

	if group != "" {
		mock.Ctx.SetUserValue("group", group)
	}

	mock.UserProviderMock.EXPECT().GetUser(username).Return(&authentication.UserDetailsExtended{
		UserDetails: &authentication.UserDetails{Username: username},
	}, nil).AnyTimes()

	return mock
}

func decodeGroupMembershipEnvelope(t *testing.T, body []byte) struct {
	Status string                  `json:"status"`
	Data   GroupMembershipResponse `json:"data"`
} {
	t.Helper()

	var envelope struct {
		Status string                  `json:"status"`
		Data   GroupMembershipResponse `json:"data"`
	}

	require.NoError(t, json.Unmarshal(body, &envelope))

	return envelope
}

func decodeGroupMembershipListEnvelope(t *testing.T, body []byte) struct {
	Status string                    `json:"status"`
	Data   []GroupMembershipResponse `json:"data"`
} {
	t.Helper()

	var envelope struct {
		Status string                    `json:"status"`
		Data   []GroupMembershipResponse `json:"data"`
	}

	require.NoError(t, json.Unmarshal(body, &envelope))

	return envelope
}

func TestGroupMembershipsGET(t *testing.T) {
	t.Run("ShouldReturnMemberships", func(t *testing.T) {
		mock := newGroupMembershipMockCtx(t, "john", "")

		expiry := time.Now().UTC().Add(time.Hour)

		mock.StorageMock.EXPECT().LoadUserGroupMembershipsByUsername(gomock.Any(), "john").
			Return([]model.UserGroupMembership{{
				Username:  "john",
				GroupName: "review",
				ExpiresAt: &expiry,
				Version:   1,
				CreatedAt: time.Now().UTC(),
				UpdatedAt: time.Now().UTC(),
			}}, nil)

		GroupMembershipsGET(mock.Ctx)

		assert.Equal(t, fasthttp.StatusOK, mock.Ctx.Response.StatusCode())

		envelope := decodeGroupMembershipListEnvelope(t, mock.Ctx.Response.Body())
		assert.Equal(t, "OK", envelope.Status)
		require.Len(t, envelope.Data, 1)
		assert.Equal(t, "review", envelope.Data[0].Group)
		assert.Equal(t, 1, envelope.Data[0].Version)
		assert.True(t, envelope.Data[0].Active)
	})

	t.Run("ShouldReturnNotFoundForUnknownUser", func(t *testing.T) {
		mock := mocks.NewMockAutheliaCtx(t)
		t.Cleanup(mock.Close)
		mock.Ctx.SetUserValue("username", "ghost")

		mock.UserProviderMock.EXPECT().GetUser("ghost").Return(nil, authentication.ErrUserNotFound)

		GroupMembershipsGET(mock.Ctx)

		mock.AssertKO(t, middlewares.ErrorMessageUserNotFound, fasthttp.StatusNotFound)
	})

	t.Run("ShouldReturn500WhenStorageFails", func(t *testing.T) {
		mock := newGroupMembershipMockCtx(t, "john", "")

		mock.StorageMock.EXPECT().LoadUserGroupMembershipsByUsername(gomock.Any(), "john").
			Return(nil, assert.AnError)

		GroupMembershipsGET(mock.Ctx)

		mock.Assert500KO(t, middlewares.ErrorMessageOperationFailed)
	})
}

func TestGroupMembershipGET(t *testing.T) {
	t.Run("ShouldReturnMembership", func(t *testing.T) {
		mock := newGroupMembershipMockCtx(t, "john", "review")

		mock.StorageMock.EXPECT().LoadUserGroupMembership(gomock.Any(), "john", "review").
			Return(&model.UserGroupMembership{Username: "john", GroupName: "review", Version: 2}, nil)

		GroupMembershipGET(mock.Ctx)

		assert.Equal(t, fasthttp.StatusOK, mock.Ctx.Response.StatusCode())

		envelope := decodeGroupMembershipEnvelope(t, mock.Ctx.Response.Body())
		assert.Equal(t, "review", envelope.Data.Group)
		assert.Equal(t, 2, envelope.Data.Version)
	})

	t.Run("ShouldReturn404WhenMissing", func(t *testing.T) {
		mock := newGroupMembershipMockCtx(t, "john", "missing")

		mock.StorageMock.EXPECT().LoadUserGroupMembership(gomock.Any(), "john", "missing").
			Return(nil, storage.ErrGroupMembershipNotFound)

		GroupMembershipGET(mock.Ctx)

		mock.AssertKO(t, middlewares.ErrorMessageGroupMembershipNotFound, fasthttp.StatusNotFound)
	})
}

func TestGroupMembershipPUT(t *testing.T) {
	t.Run("ShouldCreateMembershipWithExpiry", func(t *testing.T) {
		mock := newGroupMembershipMockCtx(t, "john", "review")

		mock.Ctx.Request.SetBodyString(`{"expires_at":"2099-01-02T03:04:05Z"}`)

		mock.StorageMock.EXPECT().LoadUserGroupMembership(gomock.Any(), "john", "review").
			Return(nil, storage.ErrGroupMembershipNotFound)

		mock.StorageMock.EXPECT().CreateUserGroupMembership(gomock.Any(), gomock.Any()).
			DoAndReturn(func(_ context.Context, membership model.UserGroupMembership) (model.UserGroupMembership, error) {
				require.Equal(t, "john", membership.Username)
				require.Equal(t, "review", membership.GroupName)
				require.NotNil(t, membership.ExpiresAt)
				assert.Equal(t, 2099, membership.ExpiresAt.Year())

				return model.UserGroupMembership{
					ID:        7,
					Username:  membership.Username,
					GroupName: membership.GroupName,
					ExpiresAt: membership.ExpiresAt,
					Version:   1,
					CreatedAt: time.Now().UTC(),
					UpdatedAt: time.Now().UTC(),
				}, nil
			})

		GroupMembershipPUT(mock.Ctx)

		assert.Equal(t, fasthttp.StatusCreated, mock.Ctx.Response.StatusCode())
		assert.Equal(t, `"1"`, string(mock.Ctx.Response.Header.Peek(fasthttp.HeaderETag)))

		envelope := decodeGroupMembershipEnvelope(t, mock.Ctx.Response.Body())
		assert.Equal(t, "OK", envelope.Status)
		assert.Equal(t, 1, envelope.Data.Version)
		assert.True(t, envelope.Data.Active)
	})

	t.Run("ShouldCreatePermanentMembershipWithoutExpiry", func(t *testing.T) {
		mock := newGroupMembershipMockCtx(t, "john", "review")

		mock.Ctx.Request.SetBodyString(`{}`)

		mock.StorageMock.EXPECT().LoadUserGroupMembership(gomock.Any(), "john", "review").
			Return(nil, storage.ErrGroupMembershipNotFound)

		mock.StorageMock.EXPECT().CreateUserGroupMembership(gomock.Any(), gomock.Any()).
			Return(model.UserGroupMembership{Username: "john", GroupName: "review", Version: 1}, nil)

		GroupMembershipPUT(mock.Ctx)

		assert.Equal(t, fasthttp.StatusCreated, mock.Ctx.Response.StatusCode())

		envelope := decodeGroupMembershipEnvelope(t, mock.Ctx.Response.Body())
		assert.Nil(t, envelope.Data.ExpiresAt)
		assert.True(t, envelope.Data.Active)
	})

	t.Run("ShouldRejectInvalidJSON", func(t *testing.T) {
		mock := newGroupMembershipMockCtx(t, "john", "review")
		mock.Ctx.Request.SetBodyString(`{not-json`)

		GroupMembershipPUT(mock.Ctx)

		mock.AssertKO(t, middlewares.ErrorMessageInvalidRequest, fasthttp.StatusBadRequest)
	})

	t.Run("ShouldRejectInvalidGroupName", func(t *testing.T) {
		mock := newGroupMembershipMockCtx(t, "john", "bad group!")
		mock.Ctx.Request.SetBodyString(`{}`)

		GroupMembershipPUT(mock.Ctx)

		mock.AssertKO(t, middlewares.ErrorMessageGroupNameInvalid, fasthttp.StatusBadRequest)
	})

	t.Run("ShouldRejectPastExpiry", func(t *testing.T) {
		mock := newGroupMembershipMockCtx(t, "john", "review")
		mock.Ctx.Request.SetBodyString(`{"expires_at":"2001-01-01T00:00:00Z"}`)

		GroupMembershipPUT(mock.Ctx)

		mock.AssertKO(t, middlewares.ErrorMessageGroupMembershipExpiryInvalid, fasthttp.StatusBadRequest)
	})

	t.Run("ShouldRequireVersionForRenewal", func(t *testing.T) {
		mock := newGroupMembershipMockCtx(t, "john", "review")
		mock.Ctx.Request.SetBodyString(`{"expires_at":"2099-01-02T03:04:05Z"}`)

		mock.StorageMock.EXPECT().LoadUserGroupMembership(gomock.Any(), "john", "review").
			Return(&model.UserGroupMembership{Username: "john", GroupName: "review", Version: 2}, nil)

		GroupMembershipPUT(mock.Ctx)

		mock.AssertKO(t, middlewares.ErrorMessageGroupMembershipVersionRequired, fasthttp.StatusBadRequest)
	})

	t.Run("ShouldMapVersionConflictTo409", func(t *testing.T) {
		mock := newGroupMembershipMockCtx(t, "john", "review")
		mock.Ctx.Request.SetBodyString(`{"version":1,"expires_at":"2099-01-02T03:04:05Z"}`)

		mock.StorageMock.EXPECT().LoadUserGroupMembership(gomock.Any(), "john", "review").
			Return(&model.UserGroupMembership{Username: "john", GroupName: "review", Version: 2}, nil)

		mock.StorageMock.EXPECT().RenewUserGroupMembership(gomock.Any(), "john", "review", 1, gomock.Any(), gomock.Any()).
			Return(model.UserGroupMembership{}, storage.ErrGroupMembershipVersionConflict)

		GroupMembershipPUT(mock.Ctx)

		mock.AssertKO(t, middlewares.ErrorMessageGroupMembershipVersionConflict, fasthttp.StatusConflict)
	})

	t.Run("ShouldRenewWithBodyVersion", func(t *testing.T) {
		mock := newGroupMembershipMockCtx(t, "john", "review")
		mock.Ctx.Request.SetBodyString(`{"version":2,"expires_at":"2099-01-02T03:04:05Z"}`)

		mock.StorageMock.EXPECT().LoadUserGroupMembership(gomock.Any(), "john", "review").
			Return(&model.UserGroupMembership{Username: "john", GroupName: "review", Version: 2}, nil)

		mock.StorageMock.EXPECT().RenewUserGroupMembership(gomock.Any(), "john", "review", 2, gomock.Any(), gomock.Any()).
			Return(model.UserGroupMembership{Username: "john", GroupName: "review", Version: 3}, nil)

		GroupMembershipPUT(mock.Ctx)

		assert.Equal(t, fasthttp.StatusOK, mock.Ctx.Response.StatusCode())
		assert.Equal(t, `"3"`, string(mock.Ctx.Response.Header.Peek(fasthttp.HeaderETag)))

		envelope := decodeGroupMembershipEnvelope(t, mock.Ctx.Response.Body())
		assert.Equal(t, 3, envelope.Data.Version)
	})

	t.Run("ShouldAcceptVersionFromIfMatchHeader", func(t *testing.T) {
		mock := newGroupMembershipMockCtx(t, "john", "review")
		mock.Ctx.Request.Header.Set(fasthttp.HeaderIfMatch, `"4"`)
		mock.Ctx.Request.SetBodyString(`{"expires_at":"2099-01-02T03:04:05Z"}`)

		mock.StorageMock.EXPECT().LoadUserGroupMembership(gomock.Any(), "john", "review").
			Return(&model.UserGroupMembership{Username: "john", GroupName: "review", Version: 4}, nil)

		mock.StorageMock.EXPECT().RenewUserGroupMembership(gomock.Any(), "john", "review", 4, gomock.Any(), gomock.Any()).
			Return(model.UserGroupMembership{Username: "john", GroupName: "review", Version: 5}, nil)

		GroupMembershipPUT(mock.Ctx)

		assert.Equal(t, fasthttp.StatusOK, mock.Ctx.Response.StatusCode())

		envelope := decodeGroupMembershipEnvelope(t, mock.Ctx.Response.Body())
		assert.Equal(t, 5, envelope.Data.Version)
	})

	t.Run("ShouldMapConcurrentCreateDuplicateTo409", func(t *testing.T) {
		mock := newGroupMembershipMockCtx(t, "john", "review")
		mock.Ctx.Request.SetBodyString(`{}`)

		mock.StorageMock.EXPECT().LoadUserGroupMembership(gomock.Any(), "john", "review").
			Return(nil, storage.ErrGroupMembershipNotFound)

		mock.StorageMock.EXPECT().CreateUserGroupMembership(gomock.Any(), gomock.Any()).
			Return(model.UserGroupMembership{}, storage.ErrGroupMembershipAlreadyExists)

		GroupMembershipPUT(mock.Ctx)

		mock.AssertKO(t, middlewares.ErrorMessageGroupMembershipAlreadyExists, fasthttp.StatusConflict)
	})
}

func TestGroupMembershipDELETE(t *testing.T) {
	t.Run("ShouldCancelMembership", func(t *testing.T) {
		mock := newGroupMembershipMockCtx(t, "john", "review")

		mock.StorageMock.EXPECT().DeleteUserGroupMembership(gomock.Any(), "john", "review").Return(nil)

		GroupMembershipDELETE(mock.Ctx)

		assert.Equal(t, fasthttp.StatusOK, mock.Ctx.Response.StatusCode())
		assert.Equal(t, `{"status":"OK"}`, string(mock.Ctx.Response.Body()))
	})

	t.Run("ShouldReturn404WhenMissing", func(t *testing.T) {
		mock := newGroupMembershipMockCtx(t, "john", "missing")

		mock.StorageMock.EXPECT().DeleteUserGroupMembership(gomock.Any(), "john", "missing").
			Return(storage.ErrGroupMembershipNotFound)

		GroupMembershipDELETE(mock.Ctx)

		mock.AssertKO(t, middlewares.ErrorMessageGroupMembershipNotFound, fasthttp.StatusNotFound)
	})

	t.Run("ShouldReturn500WhenStorageFails", func(t *testing.T) {
		mock := newGroupMembershipMockCtx(t, "john", "review")

		mock.StorageMock.EXPECT().DeleteUserGroupMembership(gomock.Any(), "john", "review").
			Return(assert.AnError)

		GroupMembershipDELETE(mock.Ctx)

		mock.AssertKO(t, middlewares.ErrorMessageGroupMembershipDeleteFailed, fasthttp.StatusInternalServerError)
	})
}
