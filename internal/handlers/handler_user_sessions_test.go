// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"

	"github.com/authelia/authelia/v4/internal/middlewares"
	"github.com/authelia/authelia/v4/internal/mocks"
	"github.com/authelia/authelia/v4/internal/session"
)

// getSessionListResponse decodes the OK envelope of a session listing response.
func getSessionListResponse(t *testing.T, mock *mocks.MockAutheliaCtx) (status string, infos []session.SessionInfo) {
	t.Helper()

	response := struct {
		Status string                `json:"status"`
		Data   []session.SessionInfo `json:"data"`
	}{}

	require.NoError(t, json.Unmarshal(mock.Ctx.Response.Body(), &response))

	return response.Status, response.Data
}

const testUserAgentDesktop = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36"

const testUserAgentMobile = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) Version/18.2 Mobile/15E148 Safari/604.1"

// newDeviceAutheliaCtx builds a second request context sharing the providers and configuration of the mock, so a
// session saved through it is stored in the same session repository as the mock request.
func newDeviceAutheliaCtx(t *testing.T, mock *mocks.MockAutheliaCtx, userAgent string) *middlewares.AutheliaCtx {
	t.Helper()

	requestCtx := fasthttp.RequestCtx{}

	requestCtx.Request.Header.Set(fasthttp.HeaderXForwardedProto, "https")
	requestCtx.Request.Header.Set(fasthttp.HeaderXForwardedHost, "login.example.com:8080")
	requestCtx.Request.Header.Set("User-Agent", userAgent)

	return middlewares.NewAutheliaCtx(&requestCtx, mock.Ctx.Configuration, mock.Ctx.Providers)
}

// nextRequestContext builds a fresh request context which presents the same session cookies as the given context,
// simulating the next request of the device without the request scoped session cache of the previous one.
func nextRequestContext(t *testing.T, mock *mocks.MockAutheliaCtx, previous *middlewares.AutheliaCtx, userAgent string) *middlewares.AutheliaCtx {
	t.Helper()

	ctx := newDeviceAutheliaCtx(t, mock, userAgent)

	previous.Request.Header.VisitAllCookie(func(key, value []byte) {
		ctx.Request.Header.SetCookie(string(key), string(value))
	})

	return ctx
}

// saveDeviceSession persists an authenticated session for the username through the given context and returns its
// public identifier.
func saveDeviceSession(t *testing.T, ctx *middlewares.AutheliaCtx, username, userAgent string) (publicID string) {
	t.Helper()

	ctx.Request.Header.Set("User-Agent", userAgent)

	provider, err := ctx.GetSessionProvider()
	require.NoError(t, err)

	userSession := provider.New(username)
	userSession.SetOneFactorPassword(ctx.GetClock().Now(), false)

	require.NoError(t, provider.Save(ctx, &userSession))
	require.NotEmpty(t, userSession.PublicID)

	return userSession.PublicID
}

func TestUserSessionsGET(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)
	defer mock.Close()

	mock.Ctx.Request.Header.Set("User-Agent", testUserAgentDesktop)

	currentPID := saveDeviceSession(t, mock.Ctx, testUsername, testUserAgentDesktop)

	// A second device signs in to the same account.
	deviceCtx := newDeviceAutheliaCtx(t, mock, testUserAgentMobile)
	otherPID := saveDeviceSession(t, deviceCtx, testUsername, testUserAgentMobile)

	// A session of another user on the same repository must never be listed.
	fredCtx := newDeviceAutheliaCtx(t, mock, testUserAgentDesktop)
	saveDeviceSession(t, fredCtx, "fred", testUserAgentDesktop)

	UserSessionsGET(mock.Ctx)

	assert.Equal(t, fasthttp.StatusOK, mock.Ctx.Response.StatusCode())

	_, responseData := getSessionListResponse(t, mock)

	require.Len(t, responseData, 2)

	byID := map[string]session.SessionInfo{}

	for _, info := range responseData {
		byID[info.PublicID] = info
		assert.Equal(t, "example.com", info.CookieDomain)
		assert.False(t, info.CreatedAt.IsZero())
		assert.False(t, info.LastActivity.IsZero())
	}

	current, ok := byID[currentPID]
	require.True(t, ok)
	assert.True(t, current.Current)
	assert.Equal(t, "Chrome", current.Device.Browser)
	assert.Equal(t, "Windows", current.Device.OperatingSystem)
	assert.Equal(t, session.DevicePlatformDesktop, current.Device.Platform)

	other, ok := byID[otherPID]
	require.True(t, ok)
	assert.False(t, other.Current)
	assert.Equal(t, "Safari", other.Device.Browser)
	assert.Equal(t, "iOS", other.Device.OperatingSystem)
	assert.Equal(t, session.DevicePlatformMobile, other.Device.Platform)
}

func TestUserSessionsGETShouldOnlyMarkTheRequestingSessionCurrent(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)
	defer mock.Close()

	// The mock request is an established session of the owner on a desktop device.
	currentPID := saveDeviceSession(t, mock.Ctx, testUsername, testUserAgentDesktop)

	deviceCtx := newDeviceAutheliaCtx(t, mock, testUserAgentMobile)
	otherPID := saveDeviceSession(t, deviceCtx, testUsername, testUserAgentMobile)

	UserSessionsGET(mock.Ctx)

	_, responseData := getSessionListResponse(t, mock)

	require.Len(t, responseData, 2)

	currents := 0

	for _, info := range responseData {
		switch info.PublicID {
		case currentPID:
			assert.True(t, info.Current)
			currents++
		case otherPID:
			assert.False(t, info.Current)
		}
	}

	assert.Equal(t, 1, currents, "exactly the session which made the request is marked current")
}

func TestUserSessionDELETE(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)
	defer mock.Close()

	mock.Ctx.Request.Header.Set("User-Agent", testUserAgentDesktop)

	currentPID := saveDeviceSession(t, mock.Ctx, testUsername, testUserAgentDesktop)

	deviceCtx := newDeviceAutheliaCtx(t, mock, testUserAgentMobile)
	otherPID := saveDeviceSession(t, deviceCtx, testUsername, testUserAgentMobile)

	mock.Ctx.SetUserValue("sessionID", otherPID)

	UserSessionDELETE(mock.Ctx)

	mock.Assert200OK(t, nil)

	// The revoked device resolves to an anonymous session on its next request.
	nextCtx := nextRequestContext(t, mock, deviceCtx, testUserAgentMobile)

	revoked, err := nextCtx.GetSessionProvider()
	require.NoError(t, err)

	revokedSession, err := revoked.Get(nextCtx)
	require.NoError(t, err)
	assert.True(t, revokedSession.IsAnonymous(), "the revoked session must be invalid on its next request")

	// The current device stays online.
	currentSession, err := mock.Ctx.GetSession()
	require.NoError(t, err)
	assert.Equal(t, testUsername, currentSession.Username)
	assert.Equal(t, currentPID, currentSession.PublicID, "the other device must remain online")

	// Revoking the same identifier again reports not found.
	UserSessionDELETE(mock.Ctx)

	mock.Assert404KO(t, middlewares.ErrorMessageUserSessionNotFound)
}

func TestUserSessionDELETEShouldRevokeTheCurrentSessionAndClearItsCookies(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)
	defer mock.Close()

	currentPID := saveDeviceSession(t, mock.Ctx, testUsername, testUserAgentDesktop)

	mock.Ctx.SetUserValue("sessionID", currentPID)

	UserSessionDELETE(mock.Ctx)

	mock.Assert200OK(t, nil)

	// The cookies of the revoked current session are discarded as a logout would.
	assert.NotEmpty(t, mock.Ctx.Response.Header.PeekCookie("__Host-Http-authelia_session"))

	sessionNow, err := mock.Ctx.GetSession()
	require.NoError(t, err)
	assert.True(t, sessionNow.IsAnonymous())
}

func TestUserSessionDELETEShouldRequireAnIdentifier(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)
	defer mock.Close()

	saveDeviceSession(t, mock.Ctx, testUsername, testUserAgentDesktop)

	mock.Ctx.SetUserValue("sessionID", "")

	UserSessionDELETE(mock.Ctx)

	mock.AssertKO(t, middlewares.ErrorMessageUserSessionIDRequired, fasthttp.StatusBadRequest)
}

func TestUserSessionDELETEShouldRejectAnUnknownIdentifier(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)
	defer mock.Close()

	saveDeviceSession(t, mock.Ctx, testUsername, testUserAgentDesktop)

	mock.Ctx.SetUserValue("sessionID", "unknown-public-identifier")

	UserSessionDELETE(mock.Ctx)

	mock.Assert404KO(t, middlewares.ErrorMessageUserSessionNotFound)
}

func TestUserSessionDELETEShouldNeverRevokeASessionOfAnotherUser(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)
	defer mock.Close()

	johnPID := saveDeviceSession(t, mock.Ctx, testUsername, testUserAgentDesktop)

	fredCtx := newDeviceAutheliaCtx(t, mock, testUserAgentMobile)
	fredPID := saveDeviceSession(t, fredCtx, "fred", testUserAgentMobile)

	// John attempts to revoke the session of Fred using its public identifier.
	mock.Ctx.SetUserValue("sessionID", fredPID)

	UserSessionDELETE(mock.Ctx)

	mock.Assert404KO(t, middlewares.ErrorMessageUserSessionNotFound)

	// Fred's session is untouched.
	fredProvider, err := fredCtx.GetSessionProvider()
	require.NoError(t, err)

	fredSession, err := fredProvider.Get(fredCtx)
	require.NoError(t, err)
	assert.Equal(t, "fred", fredSession.Username)
	assert.Equal(t, fredPID, fredSession.PublicID)

	// John's session is untouched as well.
	johnSession, err := mock.Ctx.GetSession()
	require.NoError(t, err)
	assert.Equal(t, johnPID, johnSession.PublicID)
}

func TestUserSessionDELETEConcurrentRequest(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)
	defer mock.Close()

	// The mock request is the current session of the owner, and the other device is the session being revoked.
	saveDeviceSession(t, mock.Ctx, testUsername, testUserAgentDesktop)

	otherCtx := newDeviceAutheliaCtx(t, mock, testUserAgentMobile)
	otherPID := saveDeviceSession(t, otherCtx, testUsername, testUserAgentMobile)

	// The other device loads its session before the revocation lands, as an in-flight request would, and holds the
	// loaded reference it intends to write back.
	loaded, err := otherCtx.GetSessionProvider()
	require.NoError(t, err)

	inFlight, err := loaded.Get(otherCtx)
	require.NoError(t, err)
	require.Equal(t, otherPID, inFlight.PublicID)

	mock.Ctx.SetUserValue("sessionID", otherPID)

	UserSessionDELETE(mock.Ctx)

	mock.Assert200OK(t, nil)

	// A request which loaded the session before it was revoked writes its stale reference back afterwards. The
	// repository never restores the destroyed record under its old identifier: the stale request is moved onto a new
	// anonymous session instead, so the revoked identity can't be resurrected.
	refresh := *inFlight
	refresh.LastActivity = time.Now().Unix()

	_ = loaded.Save(otherCtx, &refresh)

	// The stale session cookie resolves to an anonymous session on the next request, which has no request cache.
	nextCtx := nextRequestContext(t, mock, otherCtx, testUserAgentMobile)

	next, err := nextCtx.GetSessionProvider()
	require.NoError(t, err)

	nextSession, err := next.Get(nextCtx)
	require.NoError(t, err)
	assert.True(t, nextSession.IsAnonymous(), "a concurrent refresh must not resurrect the revoked session")

	// The revoked identifier no longer appears in the listing, while the current device stays online.
	UserSessionsGET(mock.Ctx)

	_, remaining := getSessionListResponse(t, mock)
	require.Len(t, remaining, 1)
	assert.NotEqual(t, otherPID, remaining[0].PublicID)
}

func TestUserSessionDeviceInfoIsCapturedAtAuthentication(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)
	defer mock.Close()

	pid := saveDeviceSession(t, mock.Ctx, testUsername, testUserAgentDesktop)

	userSession, err := mock.Ctx.GetSession()
	require.NoError(t, err)
	require.Equal(t, pid, userSession.PublicID)
	require.NotNil(t, userSession.Device)

	assert.Equal(t, "Chrome", userSession.Device.Browser)
	assert.Equal(t, "Windows", userSession.Device.OperatingSystem)
	assert.NotZero(t, userSession.CreatedAt)
}

func TestUserSessionsGETResponseMatchesSchema(t *testing.T) {
	mock := mocks.NewMockAutheliaCtx(t)
	defer mock.Close()

	saveDeviceSession(t, mock.Ctx, testUsername, testUserAgentDesktop)

	UserSessionsGET(mock.Ctx)

	status, responseData := getSessionListResponse(t, mock)

	require.Len(t, responseData, 1)
	assert.Equal(t, "OK", status)
	assert.NotEmpty(t, responseData[0].PublicID)
}
