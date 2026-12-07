// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"time"

	"github.com/valyala/fasthttp"

	"github.com/authelia/authelia/v4/internal/middlewares"
)

// userOIDCClientIDUserValue is the path parameter holding the OAuth 2.0 client identifier.
const userOIDCClientIDUserValue = "clientID"

// maxUserOIDCClientIDLength bounds the client identifier accepted from the path. The value is used as a parameter
// in SQL statements so it cannot alter the query, and the router already limits it to a single path segment.
const maxUserOIDCClientIDLength = 255

type bodyGETUserOIDCClients struct {
	Clients []bodyUserOIDCClient `json:"clients"`
}

type bodyUserOIDCClient struct {
	ClientID             string    `json:"client_id"`
	ClientName           string    `json:"client_name"`
	LogoURI              string    `json:"logo_uri,omitempty"`
	CreatedAt            time.Time `json:"created_at"`
	LastUsedAt           time.Time `json:"last_used_at"`
	Scopes               []string  `json:"scopes,omitempty"`
	ConsentPreconfigured bool      `json:"consent_preconfigured"`
	HasActiveSession     bool      `json:"has_active_session"`
}

// UserOIDCClientsGET returns the list of OAuth 2.0 / OpenID Connect clients the authenticated user has authorized.
// The list is aggregated per client from the user's active token and flow sessions and their valid remembered
// consent records, so revoking a client removes it from the list. Client display metadata is enriched from the
// server configuration; a client which is no longer configured is still listed by its identifier so the user can
// revoke its remaining records.
func UserOIDCClientsGET(ctx *middlewares.AutheliaCtx) {
	userSession, err := ctx.GetSession()
	if err != nil {
		ctx.Logger.WithError(err).Errorf("Error occurred loading the authorized OpenID Connect clients: %s", errStrUserSessionData)

		ctx.SetJSONError(messageOperationFailed)
		ctx.SetStatusCode(fasthttp.StatusForbidden)

		return
	}

	if userSession.IsAnonymous() {
		ctx.Logger.WithError(errUserAnonymous).Error("Error occurred loading the authorized OpenID Connect clients")

		ctx.SetJSONError(messageOperationFailed)

		return
	}

	clients, err := ctx.Providers.StorageProvider.LoadOAuth2AuthorizedClientsByUsername(ctx, userSession.Username)
	if err != nil {
		ctx.Logger.WithError(err).WithField("username", userSession.Username).Error("Error occurred loading the authorized OpenID Connect clients")

		ctx.SetJSONError(messageUserOIDCClientsLoadFailed)

		return
	}

	body := bodyGETUserOIDCClients{Clients: make([]bodyUserOIDCClient, 0, len(clients))}

	for _, client := range clients {
		name, logoURI := userOIDCClientDisplayMetadata(ctx, client.ClientID)

		body.Clients = append(body.Clients, bodyUserOIDCClient{
			ClientID:             client.ClientID,
			ClientName:           name,
			LogoURI:              logoURI,
			CreatedAt:            client.CreatedAt,
			LastUsedAt:           client.LastUsedAt,
			Scopes:               client.Scopes,
			ConsentPreconfigured: client.ConsentPreconfigured,
			HasActiveSession:     client.HasActiveSession,
		})
	}

	if err = ctx.SetJSONBody(body); err != nil {
		ctx.Logger.WithError(err).Errorf("Error occurred loading the authorized OpenID Connect clients: %s", errStrRespBody)
	}
}

// UserOIDCClientDELETE revokes the authorization of a single OAuth 2.0 / OpenID Connect client for the
// authenticated user. The client's access token sessions, refresh token sessions, flow sessions, consent sessions
// and remembered consent pre-configurations are all invalidated in one scoped transaction; the sessions and consent
// records of the user's other clients are untouched. The operation is idempotent: repeating the same revocation
// returns the same success and converges on the same revoked state. Re-authorizing the client afterwards requires a
// fresh consent because the remembered consent record was revoked.
func UserOIDCClientDELETE(ctx *middlewares.AutheliaCtx) {
	userSession, err := ctx.GetSession()
	if err != nil {
		ctx.Logger.WithError(err).Errorf("Error occurred revoking an authorized OpenID Connect client: %s", errStrUserSessionData)

		ctx.SetJSONError(messageOperationFailed)
		ctx.SetStatusCode(fasthttp.StatusForbidden)

		return
	}

	if userSession.IsAnonymous() {
		ctx.Logger.WithError(errUserAnonymous).Error("Error occurred revoking an authorized OpenID Connect client")

		ctx.SetJSONError(messageOperationFailed)

		return
	}

	clientID, ok := ctx.UserValue(userOIDCClientIDUserValue).(string)
	if !ok || !isValidUserOIDCClientID(clientID) {
		ctx.Logger.Errorf("Error occurred revoking an authorized OpenID Connect client: the %s user value was not a valid client identifier", userOIDCClientIDUserValue)

		ctx.SetJSONError(messageUserOIDCClientIDInvalid)
		ctx.SetStatusCode(fasthttp.StatusBadRequest)

		return
	}

	// The revocation is scoped to the authenticated user's username and the client identifier at the storage
	// layer, so a user cannot revoke another user's client authorization by guessing a client id. The conditional
	// statements make repeated submissions idempotent.
	if err = ctx.Providers.StorageProvider.RevokeOAuth2SessionsByUsernameAndClientID(ctx, userSession.Username, clientID); err != nil {
		ctx.Logger.WithError(err).WithFields(map[string]any{"username": userSession.Username, "client_id": clientID}).Error("Error occurred revoking an authorized OpenID Connect client")

		ctx.SetJSONError(messageUserOIDCClientRevokeFailed)

		return
	}

	ctx.Logger.WithFields(map[string]any{"username": userSession.Username, "client_id": clientID}).Info("Revoked the OpenID Connect client authorization for the user")

	ctx.ReplyOK()
}

func isValidUserOIDCClientID(clientID string) bool {
	return clientID != "" && len(clientID) <= maxUserOIDCClientIDLength
}

// userOIDCClientDisplayMetadata resolves the configured display name and logo URI of a client. When the client is
// no longer present in the configuration the identifier itself is used as the name so the user can still identify
// and revoke the orphaned authorization.
func userOIDCClientDisplayMetadata(ctx *middlewares.AutheliaCtx, clientID string) (name, logoURI string) {
	if ctx.Providers.OpenIDConnect != nil {
		if client, err := ctx.Providers.OpenIDConnect.GetRegisteredClient(ctx, clientID); err == nil && client != nil {
			name = client.GetName()

			if logo := client.GetLogoURI(); logo != nil {
				logoURI = logo.String()
			}

			return name, logoURI
		}
	}

	return clientID, ""
}
