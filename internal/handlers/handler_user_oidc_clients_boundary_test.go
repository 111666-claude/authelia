// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"

	"github.com/authelia/authelia/v4/internal/authentication"
	"github.com/authelia/authelia/v4/internal/configuration/schema"
	"github.com/authelia/authelia/v4/internal/expression"
	"github.com/authelia/authelia/v4/internal/mocks"
	"github.com/authelia/authelia/v4/internal/model"
	"github.com/authelia/authelia/v4/internal/oidc"
	"github.com/authelia/authelia/v4/internal/storage"
)

// The boundary verification scenario from the task:
//
//   - One user (john) authorizes two OIDC clients A and B, each with its own authorization-code issued access and
//     refresh tokens plus remembered consent pre-configurations.
//   - Concurrent refresh traffic for A and B is in flight when A is revoked through the self-service endpoint.
//   - The revocation must kill every A token and every A pre-consent (so re-authorization demands consent again),
//     be idempotent on repeated submission, and leave B's tokens, pre-consent and sessions fully working.
const (
	boundaryUser      = testUsername
	boundaryClientA   = "boundary-client-a"
	boundaryClientB   = "boundary-client-b"
	boundarySecret    = "boundary-secret"
	boundaryRedirectA = "https://app-a.example.com/oidc/callback" //nolint:gosec // Test redirect URI.
	boundaryRedirectB = "https://app-b.example.com/oidc/callback" //nolint:gosec // Test redirect URI.
	boundarySubject   = "9c1d2e3f-4a5b-6c7d-8e9f-0a1b2c3d4e5f"
)

type boundaryTokenSet struct {
	access  string
	refresh string
}

type boundaryRefreshResult struct {
	status   int
	response map[string]any
}

type boundaryEnv struct {
	t       *testing.T
	store   *storage.SQLiteProvider
	oidc    *oidc.OpenIDConnectProvider
	main    *mocks.MockAutheliaCtx
	subject uuid.UUID
}

func newBoundaryEnv(t *testing.T) *boundaryEnv {
	t.Helper()

	storeConfig := &schema.Configuration{
		Storage: schema.Storage{
			EncryptionKey: "authelia-test-key-not-a-secret-authelia-test-key-not-a-secret",
			Local:         &schema.StorageLocal{Path: filepath.Join(t.TempDir(), "boundary.sqlite3")},
		},
	}

	store, err := storage.NewSQLiteProvider(storeConfig)
	require.NoError(t, err)
	require.NoError(t, store.StartupCheck())

	t.Cleanup(func() { _ = store.Close() })

	main := mocks.NewMockAutheliaCtxWithUserSession(t, newTestOIDCUserSession(1))
	t.Cleanup(main.Close)

	// The mock builds a zero-value fasthttp.RequestCtx which implements context.Context with a nil Done channel;
	// database/sql waits on the context while acquiring connections. Initializing it the way the fasthttp server
	// does per request installs the shared never-closing server done channel, making the mock context safe to pass
	// into the real storage provider.
	main.Ctx.RequestCtx.Init2(nil, nil, true)

	config := newTestOIDCConfig(t)
	config.Clients = []schema.IdentityProvidersOpenIDConnectClient{
		newBoundaryTestClient(t, boundaryClientA, "Boundary Client A", boundaryRedirectA),
		newBoundaryTestClient(t, boundaryClientB, "Boundary Client B", boundaryRedirectB),
	}

	main.Ctx.Configuration.IdentityProviders.OIDC = config
	main.Ctx.Providers.StorageProvider = store
	main.Ctx.Providers.OpenIDConnect = oidc.NewOpenIDConnectProvider(&main.Ctx.Configuration, store, main.Ctx.Providers.Templates)
	main.Ctx.Providers.UserAttributeResolver = expression.NewUserAttributes(&main.Ctx.Configuration)

	boundaryExpectUserDetails(t, main)

	subject := uuid.MustParse(boundarySubject)

	require.NoError(t, store.SaveUserOpaqueIdentifier(t.Context(), model.UserOpaqueIdentifier{
		Service:    "openid",
		SectorID:   "",
		Username:   boundaryUser,
		Identifier: subject,
	}))

	// Seed the remembered consent records (the production write path is SaveOAuth2ConsentPreConfiguration, used by
	// the consent screen's remember choice). One grant matches the silent openid probe; the other matches the
	// offline_access grant used to issue refresh tokens. The per-client revocation must invalidate all of them.
	for _, clientID := range []string{boundaryClientA, boundaryClientB} {
		for _, scopes := range [][]string{{oidc.ScopeOpenID}, {oidc.ScopeOpenID, oidc.ScopeOfflineAccess}} {
			_, err = store.SaveOAuth2ConsentPreConfiguration(t.Context(), model.OAuth2ConsentPreConfig{
				ClientID:  clientID,
				Subject:   subject,
				CreatedAt: time.Now().Truncate(time.Second),
				Scopes:    model.StringSlicePipeDelimited(scopes),
			})
			require.NoError(t, err)
		}
	}

	return &boundaryEnv{t: t, store: store, oidc: main.Ctx.Providers.OpenIDConnect, main: main, subject: subject}
}

func newBoundaryTestClient(t *testing.T, id, name, redirect string) schema.IdentityProvidersOpenIDConnectClient {
	t.Helper()

	return schema.IdentityProvidersOpenIDConnectClient{
		ID:                           id,
		Name:                         name,
		Secret:                       mustDecodeTestSecret(t, "$plaintext$"+boundarySecret),
		AuthorizationPolicy:          "one_factor",
		GrantTypes:                   []string{oidc.GrantTypeAuthorizationCode, oidc.GrantTypeRefreshToken},
		ResponseTypes:                []string{oidc.ResponseTypeAuthorizationCodeFlow},
		Scopes:                       []string{oidc.ScopeOpenID, oidc.ScopeOfflineAccess},
		RedirectURIs:                 []string{redirect},
		TokenEndpointAuthMethod:      oidc.ClientAuthMethodClientSecretPost,
		ConsentMode:                  "pre-configured",
		ConsentPreConfiguredDuration: &testOIDCPreConfiguredDuration,
	}
}

func boundaryExpectUserDetails(t *testing.T, mock *mocks.MockAutheliaCtx) {
	t.Helper()

	details := newTestOIDCUserDetails()

	mock.UserProviderMock.EXPECT().
		GetDetails(boundaryUser).
		AnyTimes().
		Return(details, nil)

	mock.UserProviderMock.EXPECT().
		GetDetailsExtended(boundaryUser).
		AnyTimes().
		Return(&authentication.UserDetailsExtended{UserDetails: details}, nil)
}

// newRequestCtx returns an isolated Authelia context for a protocol request running outside the main goroutine.
// It shares the real storage and OIDC provider with the main context, as the production server shares providers
// across requests while giving every request its own context.
func (env *boundaryEnv) newRequestCtx() *mocks.MockAutheliaCtx {
	mock := mocks.NewMockAutheliaCtx(env.t)
	env.t.Cleanup(mock.Close)

	mock.Ctx.RequestCtx.Init2(nil, nil, true)

	mock.Ctx.Providers.StorageProvider = env.store
	mock.Ctx.Providers.OpenIDConnect = env.oidc
	mock.Ctx.Providers.UserAttributeResolver = expression.NewUserAttributes(&mock.Ctx.Configuration)

	boundaryExpectUserDetails(env.t, mock)

	return mock
}

func boundaryAuthorizationValues(clientID, redirect string, scopes []string) url.Values {
	return url.Values{
		oidc.FormParameterClientID:     {clientID},
		oidc.FormParameterResponseType: {oidc.ResponseTypeAuthorizationCodeFlow},
		oidc.FormParameterRedirectURI:  {redirect},
		oidc.FormParameterScope:        {strings.Join(scopes, " ")},
		oidc.FormParameterState:        {"boundary-state"},
	}
}

// seedApprovedConsent persists a fully approved and user-agent-bound consent session whose form matches the given
// authorization values, mirroring the state the consent POST leaves behind for the second authorization GET with
// the consent_id challenge.
func (env *boundaryEnv) seedApprovedConsent(clientID string, values url.Values, challenge uuid.UUID, scopes []string) {
	env.t.Helper()

	now := time.Now()

	consent := &model.OAuth2ConsentSession{
		ChallengeID:     challenge,
		ClientID:        clientID,
		Subject:         uuid.NullUUID{UUID: env.subject, Valid: true},
		Binding:         mocks.UserAgentBindingDigest,
		Authorized:      true,
		Granted:         false,
		RequestedAt:     now.Add(-time.Minute),
		ExpiresAt:       now.Add(time.Hour),
		RespondedAt:     sql.NullTime{Time: now, Valid: true},
		Form:            values.Encode(),
		RequestedScopes: model.StringSlicePipeDelimited(scopes),
		GrantedScopes:   model.StringSlicePipeDelimited(scopes),
	}

	require.NoError(env.t, env.store.SaveOAuth2ConsentSession(env.t.Context(), consent))
}

// runAuthorizationGET invokes the authorization endpoint on the main context. The fasthttp query arguments carry
// the optional consent_id because the handler reads it from the fasthttp context while the OAuth 2.0 request form
// comes from the net/http request, as in the existing handler tests.
func (env *boundaryEnv) runAuthorizationGET(values url.Values, consentID string) (*httptest.ResponseRecorder, *url.URL) {
	env.t.Helper()

	requestURI := testOIDCAuthorizationEndpoint
	if consentID != "" {
		requestURI += "?consent_id=" + consentID
	}

	env.main.Ctx.Request.SetRequestURI(requestURI)

	recorder, req := newTestOAuth2Request(env.t, fasthttp.MethodGet, testOIDCAuthorizationEndpoint, values)

	OAuth2AuthorizationGET(env.main.Ctx, recorder, req)

	location, err := url.Parse(recorder.Header().Get(fasthttp.HeaderLocation))
	require.NoError(env.t, err)

	return recorder, location
}

// establishTokens drives the offline_access authorization through an approved explicit consent session and
// exchanges the resulting code for an access/refresh token pair with the real token endpoint and storage.
func (env *boundaryEnv) establishTokens(clientID, redirect string) boundaryTokenSet {
	env.t.Helper()

	scopes := []string{oidc.ScopeOpenID, oidc.ScopeOfflineAccess}
	values := boundaryAuthorizationValues(clientID, redirect, scopes)
	challenge := uuid.New()

	env.seedApprovedConsent(clientID, values, challenge, scopes)

	recorder, location := env.runAuthorizationGET(values, challenge.String())

	require.Equal(env.t, http.StatusSeeOther, recorder.Code, "authorization for %s: %s", clientID, recorder.Body.String())
	require.Empty(env.t, location.Query().Get("error"), "authorization for %s failed: %s", clientID, location.Query().Get("error_description"))

	code := location.Query().Get(testOIDCFormParameterCode)
	require.NotEmpty(env.t, code, "authorization for %s did not return a code: %s", clientID, location.String())

	return env.exchangeCode(clientID, redirect, code)
}

// preConfiguredCode performs a scope-only authorization request which the client's pre-configured consent mode
// grants silently from a matching remembered pre-configuration. It returns the issued code (empty when the flow
// redirects to the consent screen).
func (env *boundaryEnv) preConfiguredCode(clientID, redirect string, scope string) (code string, location *url.URL, recorder *httptest.ResponseRecorder) {
	env.t.Helper()

	values := boundaryAuthorizationValues(clientID, redirect, []string{scope})

	recorder, location = env.runAuthorizationGET(values, "")

	require.Equal(env.t, http.StatusSeeOther, recorder.Code, "pre-configured authorization for %s: %s", clientID, recorder.Body.String())

	return location.Query().Get(testOIDCFormParameterCode), location, recorder
}

func (env *boundaryEnv) exchangeCode(clientID, redirect, code string) boundaryTokenSet {
	env.t.Helper()

	recorder, req := newTestOAuth2Request(env.t, fasthttp.MethodPost, testOIDCTokenEndpoint, url.Values{
		testOIDCFormParameterGrantType:    {oidc.GrantTypeAuthorizationCode},
		oidc.FormParameterClientID:        {clientID},
		testOIDCFormParameterClientSecret: {boundarySecret},
		testOIDCFormParameterCode:         {code},
		oidc.FormParameterRedirectURI:     {redirect},
	})

	OAuth2TokenPOST(env.main.Ctx, recorder, req)

	require.Equal(env.t, http.StatusOK, recorder.Code, "code exchange for %s: %s", clientID, recorder.Body.String())

	response := getTestOAuth2ErrorResponse(env.t, recorder)

	access, ok := response["access_token"].(string)
	require.True(env.t, ok, "access_token missing for %s: %v", clientID, response)

	refresh, ok := response["refresh_token"].(string)
	require.True(env.t, ok, "refresh_token missing for %s: %v", clientID, response)

	return boundaryTokenSet{access: access, refresh: refresh}
}

// refreshToken performs one refresh-grant call on an isolated context and never calls testing.T fail helpers, so
// it is safe to invoke from concurrent goroutines.
func (env *boundaryEnv) refreshToken(clientID, refreshToken string) boundaryRefreshResult {
	mock := env.newRequestCtx()

	recorder, req := newTestOAuth2Request(env.t, fasthttp.MethodPost, testOIDCTokenEndpoint, url.Values{
		testOIDCFormParameterGrantType:    {oidc.GrantTypeRefreshToken},
		oidc.FormParameterClientID:        {clientID},
		testOIDCFormParameterClientSecret: {boundarySecret},
		"refresh_token":                   {refreshToken},
	})

	OAuth2TokenPOST(mock.Ctx, recorder, req)

	response := map[string]any{}
	_ = json.Unmarshal(recorder.Body.Bytes(), &response)

	return boundaryRefreshResult{status: recorder.Code, response: response}
}

func (env *boundaryEnv) introspect(clientID, token string) map[string]any {
	env.t.Helper()

	mock := env.newRequestCtx()

	recorder, req := newTestOAuth2Request(env.t, fasthttp.MethodPost, testOIDCIntrospectionEndpoint, url.Values{
		testOIDCFormParameterToken:        {token},
		oidc.FormParameterClientID:        {clientID},
		testOIDCFormParameterClientSecret: {boundarySecret},
	})

	OAuth2IntrospectionPOST(mock.Ctx, recorder, req)

	require.Equal(env.t, http.StatusOK, recorder.Code, "introspection for %s: %s", clientID, recorder.Body.String())

	return getTestOAuth2ErrorResponse(env.t, recorder)
}

func (env *boundaryEnv) revokeClient(clientID string) (status int, body string) {
	env.t.Helper()

	env.main.Ctx.SetUserValue(userOIDCClientIDUserValue, clientID)
	UserOIDCClientDELETE(env.main.Ctx)

	return env.main.Ctx.Response.StatusCode(), string(env.main.Ctx.Response.Body())
}

func (env *boundaryEnv) listClients() []map[string]any {
	env.t.Helper()

	UserOIDCClientsGET(env.main.Ctx)

	require.Equal(env.t, fasthttp.StatusOK, env.main.Ctx.Response.StatusCode())

	var wrapped struct {
		Status string `json:"status"`
		Data   struct {
			Clients []map[string]any `json:"clients"`
		} `json:"data"`
	}

	require.NoError(env.t, json.Unmarshal(env.main.Ctx.Response.Body(), &wrapped))
	require.Equal(env.t, "OK", wrapped.Status)

	return wrapped.Data.Clients
}

func (env *boundaryEnv) requireUsablePreConfigCount(clientID string, expected int) {
	env.t.Helper()

	rows, err := env.store.LoadOAuth2ConsentPreConfigurations(context.Background(), clientID, env.subject, time.Now())
	require.NoError(env.t, err)

	defer func() { require.NoError(env.t, rows.Close()) }()

	count := 0

	for rows.Next() {
		cfg, err := rows.Get()
		require.NoError(env.t, err)
		assert.Equal(env.t, clientID, cfg.ClientID)
		count++
	}

	assert.Equal(env.t, expected, count, "usable pre-consent records for %s", clientID)
}

func TestUserOIDCClientRevocationBoundaryABConcurrentRefresh(t *testing.T) {
	env := newBoundaryEnv(t)

	// Phase 0: the seeded openid pre-consents silently authorize both clients, proving the probe mechanism and
	// the presence of the remembered consent records before any revocation.
	codeAProbe, locAProbe, _ := env.preConfiguredCode(boundaryClientA, boundaryRedirectA, oidc.ScopeOpenID)
	require.NotEmpty(t, codeAProbe, "A openid pre-consent should issue a code: %s", locAProbe.String())

	codeBProbe, locBProbe, _ := env.preConfiguredCode(boundaryClientB, boundaryRedirectB, oidc.ScopeOpenID)
	require.NotEmpty(t, codeBProbe, "B openid pre-consent should issue a code: %s", locBProbe.String())

	env.requireUsablePreConfigCount(boundaryClientA, 2)
	env.requireUsablePreConfigCount(boundaryClientB, 2)

	// Phase 1: each client gets its own real authorization-code token set (access + refresh) through the
	// offline_access explicit consent flow.
	tokensA := env.establishTokens(boundaryClientA, boundaryRedirectA)
	tokensB := env.establishTokens(boundaryClientB, boundaryRedirectB)

	clients := env.listClients()
	require.Len(t, clients, 2)

	listedIDs := map[string]map[string]any{}
	for _, client := range clients {
		listedIDs[client["client_id"].(string)] = client
	}

	require.Contains(t, listedIDs, boundaryClientA)
	require.Contains(t, listedIDs, boundaryClientB)
	assert.Equal(t, "Boundary Client A", listedIDs[boundaryClientA]["client_name"])
	assert.Equal(t, "Boundary Client B", listedIDs[boundaryClientB]["client_name"])
	assert.Equal(t, true, listedIDs[boundaryClientA]["consent_preconfigured"])
	assert.Equal(t, true, listedIDs[boundaryClientB]["consent_preconfigured"])
	assert.Equal(t, true, listedIDs[boundaryClientA]["has_active_session"])
	assert.Equal(t, true, listedIDs[boundaryClientB]["has_active_session"])

	// Sanity check: both access tokens are active before revocation.
	assert.Equal(t, true, env.introspect(boundaryClientA, tokensA.access)["active"])
	assert.Equal(t, true, env.introspect(boundaryClientB, tokensB.access)["active"])

	// Phase 2: concurrent refresh traffic for A and B while A is revoked.
	const (
		aBurstSize     = 6
		bRefreshCycles = 5
	)

	var (
		wg              sync.WaitGroup
		start           = make(chan struct{})
		aTokensMu       sync.Mutex
		aFreshRefreshes []string
		aFreshAccesses  []string
		bMu             sync.Mutex
		bCurrentRefresh = tokensB.refresh
		bSuccesses      atomic.Int32
		bFailures       atomic.Int32
	)

	// A burst: several goroutines present A's original refresh token simultaneously. Rotation/reuse semantics
	// mean at most one can rotate that exact token; the rest are rejected, and every resulting token belongs to
	// the client the revocation is about to kill.
	for range aBurstSize {
		wg.Add(1)

		go func() {
			defer wg.Done()

			<-start

			result := env.refreshToken(boundaryClientA, tokensA.refresh)

			if result.status == http.StatusOK {
				aTokensMu.Lock()

				if rt, ok := result.response["refresh_token"].(string); ok {
					aFreshRefreshes = append(aFreshRefreshes, rt)
				}

				if at, ok := result.response["access_token"].(string); ok {
					aFreshAccesses = append(aFreshAccesses, at)
				}

				aTokensMu.Unlock()
			}
		}()
	}

	// B worker: sequential rotations following the returned refresh token, so B keeps producing fresh pairs
	// through and after the A revocation.
	wg.Add(1)

	go func() {
		defer wg.Done()

		<-start

		for range bRefreshCycles {
			bMu.Lock()
			current := bCurrentRefresh
			bMu.Unlock()

			result := env.refreshToken(boundaryClientB, current)

			if result.status == http.StatusOK {
				bSuccesses.Add(1)

				bMu.Lock()
				if rt, ok := result.response["refresh_token"].(string); ok {
					bCurrentRefresh = rt
				}
				bMu.Unlock()
			} else {
				bFailures.Add(1)
			}

			time.Sleep(10 * time.Millisecond)
		}
	}()

	close(start)

	// Let the burst enter the token endpoint before the revocation transaction lands.
	time.Sleep(25 * time.Millisecond)

	// First submission of the A revocation: the scoped transaction invalidates A's tokens and pre-consent.
	status, body := env.revokeClient(boundaryClientA)
	assert.Equal(t, fasthttp.StatusOK, status)
	assert.Equal(t, `{"status":"OK"}`, body)

	// Immediate duplicate submission must converge on the same result.
	status, body = env.revokeClient(boundaryClientA)
	assert.Equal(t, fasthttp.StatusOK, status)
	assert.Equal(t, `{"status":"OK"}`, body)

	wg.Wait()

	// A third submission after the concurrent phase is still the same successful, idempotent operation.
	status, body = env.revokeClient(boundaryClientA)
	assert.Equal(t, fasthttp.StatusOK, status)
	assert.Equal(t, `{"status":"OK"}`, body)

	// B's rotation stream must have made progress despite the concurrent A revocation and burst.
	assert.GreaterOrEqual(t, bSuccesses.Load(), int32(1), "expected at least one successful B rotation, failures=%d", bFailures.Load())

	// Phase 3: the revocation boundary at the protocol and storage levels.

	// 3a. The self-service list no longer contains A but still contains B.
	clients = env.listClients()
	require.Len(t, clients, 1)
	assert.Equal(t, boundaryClientB, clients[0]["client_id"])
	assert.Equal(t, "Boundary Client B", clients[0]["client_name"])
	assert.Equal(t, true, clients[0]["consent_preconfigured"])
	assert.Equal(t, true, clients[0]["has_active_session"])

	// 3b. Every A access token known from the initial set and from any burst rotation is inactive.
	assert.Equal(t, false, env.introspect(boundaryClientA, tokensA.access)["active"])

	aTokensMu.Lock()
	allARefreshes := append([]string{tokensA.refresh}, aFreshRefreshes...)
	freshAAccesses := append([]string(nil), aFreshAccesses...)
	aTokensMu.Unlock()

	for _, access := range freshAAccesses {
		assert.Equal(t, false, env.introspect(boundaryClientA, access)["active"], "rotated A access token survived revocation")
	}

	// Every A refresh token (original and any minted during the burst) is rejected by the token endpoint.
	for _, refresh := range allARefreshes {
		result := env.refreshToken(boundaryClientA, refresh)
		assert.NotEqual(t, http.StatusOK, result.status, "A refresh token still worked after revocation: %s", refresh)
		assert.NotEmpty(t, result.response["error"], "expected an OAuth error for revoked A refresh token, got %v", result.response)
	}

	// 3c. Re-authorization of A with the openid scope can no longer use the remembered consent: it is redirected
	// to the consent decision page instead of being issued a code, so the user must consent again.
	codeAAfter, locationAAfter, recorderAAfter := env.preConfiguredCode(boundaryClientA, boundaryRedirectA, oidc.ScopeOpenID)
	assert.Empty(t, codeAAfter, "A was issued a code without re-consent after revocation")
	require.Equal(t, http.StatusSeeOther, recorderAAfter.Code)
	assert.Contains(t, locationAAfter.Path, oidc.FrontendEndpointPathConsentDecision, "A should be sent to the consent screen, location=%s", locationAAfter.String())
	assert.NotEmpty(t, locationAAfter.Query().Get("flow_id"))

	// 3d. B's remembered openid consent still issues a silent code after A's revocation.
	codeBAfter, locationBAfter, _ := env.preConfiguredCode(boundaryClientB, boundaryRedirectB, oidc.ScopeOpenID)
	require.NotEmpty(t, codeBAfter, "B pre-consent should still issue a code after A revocation: %s", locationBAfter.String())

	// B also completes a fresh offline_access grant (new approved consent) and a refresh of the resulting pair,
	// proving B's sessions and token machinery are unaffected by the scoped A revocation.
	tokensBNew := env.establishTokens(boundaryClientB, boundaryRedirectB)
	assert.Equal(t, true, env.introspect(boundaryClientB, tokensBNew.access)["active"])

	var refreshedB boundaryRefreshResult

	for attempt := range 3 {
		refreshedB = env.refreshToken(boundaryClientB, tokensBNew.refresh)
		if refreshedB.status == http.StatusOK {
			break
		}

		time.Sleep(time.Duration(attempt+1) * 50 * time.Millisecond)
	}

	require.Equal(t, http.StatusOK, refreshedB.status, "B refresh after revocation failed: %v", refreshedB.response)

	newBAccess, ok := refreshedB.response["access_token"].(string)
	require.True(t, ok)
	assert.Equal(t, true, env.introspect(boundaryClientB, newBAccess)["active"])

	// 3e. The pre-consent records follow the boundary exactly: none usable for A, both still usable for B.
	env.requireUsablePreConfigCount(boundaryClientA, 0)
	env.requireUsablePreConfigCount(boundaryClientB, 2)
}
