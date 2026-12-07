// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/valyala/fasthttp"

	"github.com/authelia/authelia/v4/internal/authentication"
	"github.com/authelia/authelia/v4/internal/middlewares"
	"github.com/authelia/authelia/v4/internal/model"
	"github.com/authelia/authelia/v4/internal/storage"
	"github.com/authelia/authelia/v4/internal/utils"
)

// GroupMembershipResponse is the representation of an administrator managed user/group membership returned by the
// group membership endpoints. Version is the optimistic concurrency token a renewal must present.
type GroupMembershipResponse struct {
	Username  string     `json:"username"`
	Group     string     `json:"group"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Version   int        `json:"version"`
	Active    bool       `json:"active"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// groupMembershipUpdateRequest is the body of a grant or renewal. ExpiresAt is an RFC 3339 timestamp or null/absent
// for a permanent membership. Version is required when renewing an existing membership.
type groupMembershipUpdateRequest struct {
	ExpiresAt *string `json:"expires_at"`
	Version   *int    `json:"version"`
}

// GroupMembershipsGET lists every administrator managed membership of the specified user, including expired rows so
// administrators can inspect and renew them.
func GroupMembershipsGET(ctx *middlewares.AutheliaCtx) {
	username, ok := getPathUsername(ctx)
	if !ok {
		return
	}

	if !ensureUserExists(ctx, username) {
		return
	}

	memberships, err := ctx.Providers.StorageProvider.LoadUserGroupMembershipsByUsername(ctx, username)
	if err != nil {
		ctx.Logger.WithError(err).Errorf("Unable to retrieve group memberships for user '%s'", username)
		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageOperationFailed)

		return
	}

	now := ctx.GetClock().Now()

	responses := make([]GroupMembershipResponse, 0, len(memberships))

	for _, membership := range memberships {
		responses = append(responses, newGroupMembershipResponse(membership, now))
	}

	_ = ctx.SetJSONBody(responses)
}

// GroupMembershipGET retrieves a single administrator managed membership.
func GroupMembershipGET(ctx *middlewares.AutheliaCtx) {
	username, group, ok := getGroupMembershipPath(ctx)
	if !ok {
		return
	}

	if !ensureUserExists(ctx, username) {
		return
	}

	membership, err := ctx.Providers.StorageProvider.LoadUserGroupMembership(ctx, username, group)
	if err != nil {
		handleGroupMembershipStorageError(ctx, err, username, group, messageGroupMembershipNotFound)

		return
	}

	_ = ctx.SetJSONBody(newGroupMembershipResponse(*membership, ctx.GetClock().Now()))
}

// GroupMembershipPUT grants a membership or renews an existing one. A grant (no current row) is created with version
// 1. A renewal must carry the observed version either in the body "version" field or the If-Match header; the
// conditional update rejects concurrent renewals with 409. The expiry is optional; when omitted or null the membership
// is permanent within the overlay.
func GroupMembershipPUT(ctx *middlewares.AutheliaCtx) {
	username, group, ok := getGroupMembershipPath(ctx)
	if !ok {
		return
	}

	if !utils.ValidateNewGroup(group) {
		ctx.Logger.Debugf("Unable to update group membership for user '%s': the group name '%s' is invalid", username, group)
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messageGroupNameInvalid)

		return
	}

	if !ensureUserExists(ctx, username) {
		return
	}

	var request groupMembershipUpdateRequest
	if err := ctx.ParseBody(&request); err != nil {
		ctx.Logger.WithError(err).Errorf("Unable to update group membership for user '%s' and group '%s': unable to parse request body", username, group)
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messageInvalidRequest)

		return
	}

	expiresAt, err := parseMembershipExpiry(request.ExpiresAt, ctx.GetClock().Now())
	if err != nil {
		ctx.Logger.Debugf("Unable to update group membership for user '%s' and group '%s': %s", username, group, err.Error())
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messageGroupMembershipExpiryInvalid)

		return
	}

	expectedVersion, versionProvided, err := parseMembershipVersionCondition(&request, ctx)
	if err != nil {
		ctx.Logger.Debugf("Unable to update group membership for user '%s' and group '%s': %s", username, group, err.Error())
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messageUpdateMaskInvalid)

		return
	}

	store := ctx.Providers.StorageProvider

	existing, err := store.LoadUserGroupMembership(ctx, username, group)
	if err != nil && !errors.Is(err, storage.ErrGroupMembershipNotFound) {
		ctx.Logger.WithError(err).Errorf("Unable to retrieve group membership for user '%s' and group '%s'", username, group)
		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageOperationFailed)

		return
	}

	adminSession, _ := ctx.GetSession()

	if existing == nil {
		// Creating a new membership. A version condition is meaningless for a row which does not exist yet; a supplied
		// version of zero is treated as absent.
		if versionProvided && expectedVersion != 0 {
			ctx.Logger.Debugf("Unable to create group membership for user '%s' and group '%s': a membership already exists or the version condition does not match", username, group)
			ctx.Response.SetStatusCode(fasthttp.StatusConflict)
			ctx.SetJSONError(messageGroupMembershipAlreadyExists)

			return
		}

		created, createErr := store.CreateUserGroupMembership(ctx, model.UserGroupMembership{
			Username:  username,
			GroupName: group,
			ExpiresAt: expiresAt,
		})
		if createErr != nil {
			if errors.Is(createErr, storage.ErrGroupMembershipAlreadyExists) {
				ctx.Response.SetStatusCode(fasthttp.StatusConflict)
				ctx.SetJSONError(messageGroupMembershipAlreadyExists)

				return
			}

			ctx.Logger.WithError(createErr).Errorf("Unable to create group membership for user '%s' and group '%s'", username, group)
			ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
			ctx.SetJSONError(messageUnableToUpdateGroupMembership)

			return
		}

		ctx.Logger.WithFields(newAdminAuditFields(ctx, adminSession.Username, "username", username)).
			WithField("group", group).
			Info("Group membership was granted by admin")

		respondGroupMembership(ctx, fasthttp.StatusCreated, created)

		return
	}

	// The membership already exists: renewals are conditional and must carry the version the administrator observed.
	if !versionProvided || expectedVersion == 0 {
		ctx.Logger.Debugf("Unable to renew group membership for user '%s' and group '%s': the version condition is missing (current version %d)",
			username, group, existing.Version)
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messageGroupMembershipVersionRequired)

		return
	}

	updated, renewErr := store.RenewUserGroupMembership(ctx, username, group, expectedVersion, expiresAt, ctx.GetClock().Now())
	if renewErr != nil {
		switch {
		case errors.Is(renewErr, storage.ErrGroupMembershipVersionConflict):
			ctx.Logger.WithFields(newAdminAuditFields(ctx, adminSession.Username, "username", username)).
				WithField("group", group).
				Debugf("Group membership renewal conflicted for version %d", expectedVersion)

			ctx.Response.SetStatusCode(fasthttp.StatusConflict)
			ctx.SetJSONError(messageGroupMembershipVersionConflict)

			return
		case errors.Is(renewErr, storage.ErrGroupMembershipNotFound):
			ctx.Response.SetStatusCode(fasthttp.StatusNotFound)
			ctx.SetJSONError(messageGroupMembershipNotFound)

			return
		default:
			ctx.Logger.WithError(renewErr).Errorf("Unable to renew group membership for user '%s' and group '%s'", username, group)
			ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
			ctx.SetJSONError(messageUnableToUpdateGroupMembership)

			return
		}
	}

	ctx.Logger.WithFields(newAdminAuditFields(ctx, adminSession.Username, "username", username)).
		WithField("group", group).
		Infof("Group membership was renewed by admin (version %d)", updated.Version)

	respondGroupMembership(ctx, fasthttp.StatusOK, updated)
}

// GroupMembershipDELETE cancels the administrator managed overlay membership for the specified user and group. It only
// deletes the overlay row; groups supplied by the authentication backend (static file groups or LDAP) are never
// modified, so a same named permanent member keeps their access.
func GroupMembershipDELETE(ctx *middlewares.AutheliaCtx) {
	username, group, ok := getGroupMembershipPath(ctx)
	if !ok {
		return
	}

	if !ensureUserExists(ctx, username) {
		return
	}

	adminSession, _ := ctx.GetSession()

	if err := ctx.Providers.StorageProvider.DeleteUserGroupMembership(ctx, username, group); err != nil {
		if errors.Is(err, storage.ErrGroupMembershipNotFound) {
			ctx.Logger.Debugf("Group membership for user '%s' and group '%s' not found for cancellation", username, group)
			ctx.Response.SetStatusCode(fasthttp.StatusNotFound)
			ctx.SetJSONError(messageGroupMembershipNotFound)

			return
		}

		ctx.Logger.WithError(err).Errorf("Unable to cancel group membership for user '%s' and group '%s'", username, group)
		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageUnableToDeleteGroupMembership)

		return
	}

	ctx.Logger.WithFields(newAdminAuditFields(ctx, adminSession.Username, "username", username)).
		WithField("group", group).
		Info("Group membership was cancelled by admin")

	ctx.Response.SetStatusCode(fasthttp.StatusOK)
	ctx.ReplyOK()
}

func getGroupMembershipPath(ctx *middlewares.AutheliaCtx) (username, group string, ok bool) {
	username, ok = getPathUsername(ctx)
	if !ok {
		return "", "", false
	}

	var err error

	if group, err = middlewares.PathParam(ctx, "group"); err != nil {
		ctx.Logger.WithError(err).Debug("Unable to read the group from the path as it is not correctly encoded")
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messageGroupNameInvalid)

		return "", "", false
	}

	if group == "" {
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messageGroupNameRequired)

		return "", "", false
	}

	return username, group, true
}

// ensureUserExists verifies the target account exists in the authentication backend. The canonical username returned
// by the provider is not required for the storage key, which is normalized case-sensitively as addressed; callers use
// the path value consistently.
func ensureUserExists(ctx *middlewares.AutheliaCtx, username string) bool {
	userDetails, err := ctx.Providers.UserProvider.GetUser(username)
	if err != nil {
		if errors.Is(err, authentication.ErrUserNotFound) {
			ctx.Logger.Debugf("User '%s' not found for group membership operation", username)
			ctx.Response.SetStatusCode(fasthttp.StatusNotFound)
			ctx.SetJSONError(messageUserNotFound)

			return false
		}

		ctx.Logger.WithError(err).Errorf("Unable to retrieve user '%s' for group membership operation", username)
		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageOperationFailed)

		return false
	}

	if userDetails == nil || userDetails.Username == "" {
		ctx.Response.SetStatusCode(fasthttp.StatusNotFound)
		ctx.SetJSONError(messageUserNotFound)

		return false
	}

	return true
}

func parseMembershipExpiry(raw *string, now time.Time) (expiresAt *time.Time, err error) {
	if raw == nil {
		return nil, nil
	}

	value := strings.TrimSpace(*raw)
	if value == "" || strings.EqualFold(value, "null") {
		return nil, nil
	}

	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return nil, fmt.Errorf("expires_at must be an RFC 3339 timestamp: %w", err)
	}

	parsed = parsed.UTC()

	if !parsed.After(now) {
		return nil, fmt.Errorf("expires_at must be in the future")
	}

	return &parsed, nil
}

// parseMembershipVersionCondition resolves the optimistic concurrency version from the body version field or the
// If-Match header. The boolean reports whether a version condition was supplied.
func parseMembershipVersionCondition(request *groupMembershipUpdateRequest, ctx *middlewares.AutheliaCtx) (version int, provided bool, err error) {
	if request.Version != nil {
		if *request.Version < 0 {
			return 0, false, fmt.Errorf("version must be a positive integer")
		}

		return *request.Version, true, nil
	}

	raw := strings.TrimSpace(string(ctx.Request.Header.Peek(fasthttp.HeaderIfMatch)))
	if raw == "" {
		return 0, false, nil
	}

	raw = strings.TrimPrefix(raw, "W/")
	raw = strings.Trim(raw, `"`)

	parsed, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || parsed < 0 {
		return 0, false, fmt.Errorf("If-Match must contain the membership version as an integer ETag")
	}

	return parsed, true, nil
}

func newGroupMembershipResponse(membership model.UserGroupMembership, now time.Time) GroupMembershipResponse {
	return GroupMembershipResponse{
		Username:  membership.Username,
		Group:     membership.GroupName,
		ExpiresAt: membership.ExpiresAt,
		Version:   membership.Version,
		Active:    membership.Active(now),
		CreatedAt: membership.CreatedAt,
		UpdatedAt: membership.UpdatedAt,
	}
}

func respondGroupMembership(ctx *middlewares.AutheliaCtx, status int, membership model.UserGroupMembership) {
	response := newGroupMembershipResponse(membership, ctx.GetClock().Now())

	ctx.Response.Header.Set(fasthttp.HeaderETag, fmt.Sprintf(`"%d"`, response.Version))
	ctx.Response.SetStatusCode(status)

	if err := ctx.SetJSONBody(response); err != nil {
		ctx.Logger.Errorf("Unable to set group membership response body: %+v", err)
		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageOperationFailed)
	}
}

func handleGroupMembershipStorageError(ctx *middlewares.AutheliaCtx, err error, username, group string, notFound middlewares.ErrorMessage) {
	switch {
	case errors.Is(err, storage.ErrGroupMembershipNotFound):
		ctx.Logger.Debugf("Group membership for user '%s' and group '%s' not found", username, group)
		ctx.Response.SetStatusCode(fasthttp.StatusNotFound)
		ctx.SetJSONError(notFound)
	default:
		ctx.Logger.WithError(err).Errorf("Unable to retrieve group membership for user '%s' and group '%s'", username, group)
		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageOperationFailed)
	}
}
