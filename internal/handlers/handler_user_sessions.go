// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"errors"

	"github.com/valyala/fasthttp"

	"github.com/authelia/authelia/v4/internal/middlewares"
	"github.com/authelia/authelia/v4/internal/session"
)

// UserSessionsGET returns the active sessions of the user making the request, across every configured session cookie
// domain, with a device summary, the recent activity, and the public identifier they reference a session with. The
// session which made the request is marked current.
func UserSessionsGET(ctx *middlewares.AutheliaCtx) {
	userSession, err := ctx.GetSession()
	if err != nil {
		ctx.Logger.WithError(err).Error("Error occurred retrieving user session while listing the sessions of a user")

		ctx.SetStatusCode(fasthttp.StatusForbidden)
		ctx.SetJSONError(messageOperationFailed)

		return
	}

	infos, err := ctx.Providers.Session.ListByUsername(ctx, userSession.Username, userSession.PublicID)
	if err != nil {
		ctx.Logger.WithError(err).WithField("username", userSession.Username).
			Error("Error occurred listing the active sessions of the user")

		ctx.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageOperationFailed)

		return
	}

	if err = ctx.SetJSONBody(infos); err != nil {
		ctx.Logger.WithError(err).Error("Error occurred setting the active sessions response in body")
	}
}

// UserSessionDELETE revokes a single session of the user making the request, identified by its public identifier,
// without touching any of their other sessions. The next request which presents the revoked session cookie or its
// authorization cookie resolves to no record and is treated as anonymous. Revoking the current session also discards
// the cookies of the request as a logout would. A stale or unknown identifier returns 404.
func UserSessionDELETE(ctx *middlewares.AutheliaCtx) {
	publicID, ok := getPathSessionID(ctx)
	if !ok {
		return
	}

	userSession, err := ctx.GetSession()
	if err != nil {
		ctx.Logger.WithError(err).Error("Error occurred retrieving user session while revoking a session")

		ctx.SetStatusCode(fasthttp.StatusForbidden)
		ctx.SetJSONError(messageOperationFailed)

		return
	}

	if err = ctx.Providers.Session.DestroyByPublicID(ctx, userSession.Username, publicID); err != nil {
		if errors.Is(err, session.ErrSessionNotFound) {
			ctx.Logger.WithField("session_id", publicID).Debug("Unable to revoke the session as no active session matches the identifier")

			ctx.SetStatusCode(fasthttp.StatusNotFound)
			ctx.SetJSONError(messageUserSessionNotFound)

			return
		}

		ctx.Logger.WithError(err).WithField("session_id", publicID).
			Error("Error occurred revoking the session of the user")

		ctx.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageOperationFailed)

		return
	}

	ctx.Logger.WithFields(map[string]any{"session_id": publicID, "username": userSession.Username}).
		Info("User revoked one of their sessions")

	if publicID == userSession.PublicID {
		// The owner revoked the device they are using: clear its cookies as a logout would so the response doesn't
		// carry a reference to the destroyed session.
		provider, perr := ctx.GetSessionProvider()
		if perr == nil {
			if derr := provider.Destroy(ctx); derr != nil {
				ctx.Logger.WithError(derr).Debug("Error occurred discarding the cookies of the revoked current session")
			}
		}
	}

	ctx.ReplyOK()
}

// getPathSessionID reads the public session identifier path parameter, rejecting an empty value.
func getPathSessionID(ctx *middlewares.AutheliaCtx) (publicID string, ok bool) {
	var err error

	if publicID, err = middlewares.PathParam(ctx, "sessionID"); err != nil {
		ctx.Logger.WithError(err).Debug("Unable to read the session identifier from the path as it is not correctly encoded")
		ctx.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messageUserSessionIDInvalid)

		return "", false
	}

	if publicID == "" {
		ctx.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messageUserSessionIDRequired)

		return "", false
	}

	return publicID, true
}
