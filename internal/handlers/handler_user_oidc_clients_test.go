// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
	"go.uber.org/mock/gomock"

	"github.com/authelia/authelia/v4/internal/configuration/schema"
	"github.com/authelia/authelia/v4/internal/mocks"
	"github.com/authelia/authelia/v4/internal/model"
	"github.com/authelia/authelia/v4/internal/oidc"
)

func TestUserOIDCClientsGET(t *testing.T) {
	t.Run("ShouldReturnClientsWithConfiguredMetadata", func(t *testing.T) {
		mock := mocks.NewMockAutheliaCtx(t)
		defer mock.Close()

		userSession, err := mock.Ctx.GetSession()
		require.NoError(t, err)

		userSession.Username = "john"
		userSession.AuthenticationMethodRefs.UsernameAndPassword = true

		require.NoError(t, mock.Ctx.SaveSession(&userSession))

		created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		lastUsed := created.Add(time.Hour)

		mock.StorageMock.EXPECT().
			LoadOAuth2AuthorizedClientsByUsername(mock.Ctx, "john").
			Return([]model.OAuth2AuthorizedClient{
				{
					ClientID:             "client-a",
					CreatedAt:            created,
					LastUsedAt:           lastUsed,
					Scopes:               []string{"openid", "profile"},
					ConsentPreconfigured: true,
					HasActiveSession:     true,
				},
			}, nil)

		logoURL, err := url.Parse("https://assets.example.com/client-a/logo.png")
		require.NoError(t, err)

		config := newTestOIDCConfig(t)
		config.Clients = []schema.IdentityProvidersOpenIDConnectClient{
			{
				ID:                      "client-a",
				Name:                    "Client A Application",
				AuthorizationPolicy:     "one_factor",
				TokenEndpointAuthMethod: oidc.ClientAuthMethodClientSecretPost,
				LogoURI:                 logoURL,
			},
		}

		mock.Ctx.Configuration.IdentityProviders.OIDC = config
		mock.Ctx.Providers.OpenIDConnect = oidc.NewOpenIDConnectProvider(&mock.Ctx.Configuration, mock.StorageMock, mock.Ctx.Providers.Templates)

		UserOIDCClientsGET(mock.Ctx)

		assert.Equal(t, fasthttp.StatusOK, mock.Ctx.Response.StatusCode())

		body := string(mock.Ctx.Response.Body())
		assert.Contains(t, body, `"status":"OK"`)
		assert.Contains(t, body, `"client_id":"client-a"`)
		assert.Contains(t, body, `"client_name":"Client A Application"`)
		assert.Contains(t, body, `"logo_uri":"https://assets.example.com/client-a/logo.png"`)
		assert.Contains(t, body, `"consent_preconfigured":true`)
		assert.Contains(t, body, `"has_active_session":true`)
		assert.Contains(t, body, `"scopes":["openid","profile"]`)
		assert.Contains(t, body, created.Format(time.RFC3339Nano))
	})

	t.Run("ShouldFallBackToTheClientIDWhenItIsNoLongerConfigured", func(t *testing.T) {
		mock := mocks.NewMockAutheliaCtx(t)
		defer mock.Close()

		userSession, err := mock.Ctx.GetSession()
		require.NoError(t, err)

		userSession.Username = "john"
		userSession.AuthenticationMethodRefs.UsernameAndPassword = true

		require.NoError(t, mock.Ctx.SaveSession(&userSession))

		mock.StorageMock.EXPECT().
			LoadOAuth2AuthorizedClientsByUsername(mock.Ctx, "john").
			Return([]model.OAuth2AuthorizedClient{{ClientID: "removed-client", CreatedAt: time.Now(), LastUsedAt: time.Now()}}, nil)

		UserOIDCClientsGET(mock.Ctx)

		assert.Equal(t, fasthttp.StatusOK, mock.Ctx.Response.StatusCode())

		body := string(mock.Ctx.Response.Body())
		assert.Contains(t, body, `"client_id":"removed-client","client_name":"removed-client"`)
		assert.NotContains(t, body, `"logo_uri"`)
	})

	t.Run("ShouldReturnAnEmptyList", func(t *testing.T) {
		mock := mocks.NewMockAutheliaCtx(t)
		defer mock.Close()

		userSession, err := mock.Ctx.GetSession()
		require.NoError(t, err)

		userSession.Username = "john"
		userSession.AuthenticationMethodRefs.UsernameAndPassword = true

		require.NoError(t, mock.Ctx.SaveSession(&userSession))

		mock.StorageMock.EXPECT().
			LoadOAuth2AuthorizedClientsByUsername(mock.Ctx, "john").
			Return(nil, nil)

		UserOIDCClientsGET(mock.Ctx)

		assert.Equal(t, fasthttp.StatusOK, mock.Ctx.Response.StatusCode())
		assert.Contains(t, string(mock.Ctx.Response.Body()), `"clients":[]`)
	})

	t.Run("ShouldReturnKOWhenTheStorageFails", func(t *testing.T) {
		mock := mocks.NewMockAutheliaCtx(t)
		defer mock.Close()

		userSession, err := mock.Ctx.GetSession()
		require.NoError(t, err)

		userSession.Username = "john"
		userSession.AuthenticationMethodRefs.UsernameAndPassword = true

		require.NoError(t, mock.Ctx.SaveSession(&userSession))

		mock.StorageMock.EXPECT().
			LoadOAuth2AuthorizedClientsByUsername(mock.Ctx, "john").
			Return(nil, errors.New("database unavailable"))

		UserOIDCClientsGET(mock.Ctx)

		body := string(mock.Ctx.Response.Body())
		assert.Contains(t, body, `"status":"KO"`)
		assert.Contains(t, body, `"code":"user_oidc_clients_load_failed"`)
	})

	t.Run("ShouldRejectAnAnonymousSession", func(t *testing.T) {
		mock := mocks.NewMockAutheliaCtx(t)
		defer mock.Close()

		UserOIDCClientsGET(mock.Ctx)

		assert.Contains(t, string(mock.Ctx.Response.Body()), `"status":"KO"`)
	})
}

func TestUserOIDCClientDELETE(t *testing.T) {
	t.Run("ShouldRevokeOnlyTheScopedClient", func(t *testing.T) {
		mock := mocks.NewMockAutheliaCtx(t)
		defer mock.Close()

		userSession, err := mock.Ctx.GetSession()
		require.NoError(t, err)

		userSession.Username = "john"
		userSession.AuthenticationMethodRefs.UsernameAndPassword = true

		require.NoError(t, mock.Ctx.SaveSession(&userSession))

		mock.Ctx.SetUserValue(userOIDCClientIDUserValue, "client-a")

		mock.StorageMock.EXPECT().
			RevokeOAuth2SessionsByUsernameAndClientID(mock.Ctx, "john", "client-a").
			Return(nil)

		UserOIDCClientDELETE(mock.Ctx)

		assert.Equal(t, fasthttp.StatusOK, mock.Ctx.Response.StatusCode())
		assert.Equal(t, `{"status":"OK"}`, string(mock.Ctx.Response.Body()))
	})

	t.Run("ShouldRejectAMissingClientID", func(t *testing.T) {
		mock := mocks.NewMockAutheliaCtx(t)
		defer mock.Close()

		userSession, err := mock.Ctx.GetSession()
		require.NoError(t, err)

		userSession.Username = "john"
		userSession.AuthenticationMethodRefs.UsernameAndPassword = true

		require.NoError(t, mock.Ctx.SaveSession(&userSession))

		UserOIDCClientDELETE(mock.Ctx)

		assert.Equal(t, fasthttp.StatusBadRequest, mock.Ctx.Response.StatusCode())
		assert.Contains(t, string(mock.Ctx.Response.Body()), `"code":"user_oidc_client_id_invalid"`)
	})

	t.Run("ShouldRejectAnInvalidClientID", func(t *testing.T) {
		testCases := []struct {
			Name     string
			ClientID string
		}{
			{"Empty", ""},
			{"TooLong", string(make([]byte, maxUserOIDCClientIDLength+1))},
		}

		for _, tc := range testCases {
			t.Run(tc.Name, func(t *testing.T) {
				mock := mocks.NewMockAutheliaCtx(t)
				defer mock.Close()

				userSession, err := mock.Ctx.GetSession()
				require.NoError(t, err)

				userSession.Username = "john"
				userSession.AuthenticationMethodRefs.UsernameAndPassword = true

				require.NoError(t, mock.Ctx.SaveSession(&userSession))

				mock.Ctx.SetUserValue(userOIDCClientIDUserValue, tc.ClientID)

				UserOIDCClientDELETE(mock.Ctx)

				assert.Equal(t, fasthttp.StatusBadRequest, mock.Ctx.Response.StatusCode())
				assert.Contains(t, string(mock.Ctx.Response.Body()), `"code":"user_oidc_client_id_invalid"`)
			})
		}
	})

	t.Run("ShouldReturnKOWhenTheStorageFails", func(t *testing.T) {
		mock := mocks.NewMockAutheliaCtx(t)
		defer mock.Close()

		userSession, err := mock.Ctx.GetSession()
		require.NoError(t, err)

		userSession.Username = "john"
		userSession.AuthenticationMethodRefs.UsernameAndPassword = true

		require.NoError(t, mock.Ctx.SaveSession(&userSession))

		mock.Ctx.SetUserValue(userOIDCClientIDUserValue, "client-a")

		mock.StorageMock.EXPECT().
			RevokeOAuth2SessionsByUsernameAndClientID(mock.Ctx, "john", "client-a").
			Return(errors.New("database unavailable"))

		UserOIDCClientDELETE(mock.Ctx)

		assert.Contains(t, string(mock.Ctx.Response.Body()), `"status":"KO"`)
		assert.Contains(t, string(mock.Ctx.Response.Body()), `"code":"user_oidc_client_revoke_failed"`)
	})

	t.Run("ShouldNotRevokeWhenTheSessionIsAnonymous", func(t *testing.T) {
		mock := mocks.NewMockAutheliaCtx(t)
		defer mock.Close()

		mock.Ctx.SetUserValue(userOIDCClientIDUserValue, "client-a")

		UserOIDCClientDELETE(mock.Ctx)

		assert.Contains(t, string(mock.Ctx.Response.Body()), `"status":"KO"`)
	})

	t.Run("ShouldPassTheSessionUsernameAndPathClientIDToStorage", func(t *testing.T) {
		mock := mocks.NewMockAutheliaCtx(t)
		defer mock.Close()

		userSession, err := mock.Ctx.GetSession()
		require.NoError(t, err)

		userSession.Username = "alice"
		userSession.AuthenticationMethodRefs.UsernameAndPassword = true

		require.NoError(t, mock.Ctx.SaveSession(&userSession))

		mock.Ctx.SetUserValue(userOIDCClientIDUserValue, "totally-valid-client_1.2")

		mock.StorageMock.EXPECT().
			RevokeOAuth2SessionsByUsernameAndClientID(gomock.Any(), "alice", "totally-valid-client_1.2").
			Return(nil)

		UserOIDCClientDELETE(mock.Ctx)

		assert.Equal(t, fasthttp.StatusOK, mock.Ctx.Response.StatusCode())
	})
}
