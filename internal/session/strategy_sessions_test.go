// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/authelia/authelia/v4/internal/configuration/schema"
)

const testUserAgentChromeWindows = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

const testUserAgentSafariIPhone = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1"

// newTestDeviceSession persists an authenticated session for the given user agent on a fresh context, returning the
// context which holds its cookies and the public identifier of the session.
func newTestDeviceSession(t *testing.T, strategy Strategy, username, userAgent string) (ctx *testContext, publicID string) {
	t.Helper()

	ctx = newTestDeviceContext(userAgent)

	userSession := strategy.New(username)
	userSession.SetOneFactorPassword(time.Now(), false)

	require.NoError(t, strategy.Save(ctx, &userSession))
	require.NotEmpty(t, userSession.PublicID)

	return ctx, userSession.PublicID
}

func TestDefaultStrategy_SaveShouldCaptureTheDeviceAndCreationTime(t *testing.T) {
	strategy := newTestStrategy(t, nil)

	ctx := newTestDeviceContext(testUserAgentChromeWindows)

	userSession := strategy.New(testUsername)
	userSession.SetOneFactorPassword(time.Now(), false)

	before := time.Now().Unix()

	require.NoError(t, strategy.Save(ctx, &userSession))

	actual, err := strategy.Get(ctx)

	require.NoError(t, err)
	require.NotNil(t, actual)
	require.NotNil(t, actual.Device)

	assert.Equal(t, "Chrome", actual.Device.Browser)
	assert.Equal(t, "Windows", actual.Device.OperatingSystem)
	assert.Equal(t, DevicePlatformDesktop, actual.Device.Platform)
	assert.Equal(t, testUserAgentChromeWindows, actual.Device.UserAgent)
	assert.GreaterOrEqual(t, actual.CreatedAt, before)
	assert.Equal(t, actual.CreatedAt, actual.LastActivity)
}

func TestDefaultStrategy_RegenerateShouldRetainTheDeviceAndCreationTime(t *testing.T) {
	strategy := newTestStrategy(t, nil)

	ctx := newTestDeviceContext(testUserAgentChromeWindows)

	userSession := strategy.New(testUsername)
	userSession.SetOneFactorPassword(time.Now(), false)

	require.NoError(t, strategy.Save(ctx, &userSession))

	createdAt := userSession.CreatedAt

	// A regeneration moves the session to a new identifier while preserving the session data.
	require.NoError(t, strategy.Regenerate(ctx))

	actual, err := strategy.Get(ctx)

	require.NoError(t, err)
	require.NotNil(t, actual)
	require.NotNil(t, actual.Device)

	assert.Equal(t, createdAt, actual.CreatedAt)
	assert.Equal(t, "Chrome", actual.Device.Browser)
	assert.Equal(t, testUserAgentChromeWindows, actual.Device.UserAgent)
}

func TestDefaultStrategy_ListByUsernameShouldReturnTheSessionsOfTwoDevices(t *testing.T) {
	repository := newRevocationRepository()
	strategy := newTestStrategyWithRepository(t, repository, nil)

	ctxOne, pidOne := newTestDeviceSession(t, strategy, testUsername, testUserAgentChromeWindows)
	ctxTwo, pidTwo := newTestDeviceSession(t, strategy, testUsername, testUserAgentSafariIPhone)

	// A session of another user must never appear in the list.
	_, pidOther := newTestDeviceSession(t, strategy, "fred", testUserAgentChromeWindows)

	infos, err := strategy.ListByUsername(context.Background(), testUsername, pidOne)

	require.NoError(t, err)
	require.Len(t, infos, 2)

	byID := map[string]SessionInfo{}

	for _, info := range infos {
		byID[info.PublicID] = info

		assert.Equal(t, testDomain, info.CookieDomain)
		assert.False(t, info.CreatedAt.IsZero())
		assert.False(t, info.LastActivity.IsZero())
	}

	one, ok := byID[pidOne]
	require.True(t, ok)
	assert.True(t, one.Current, "the session which made the request must be marked current")
	assert.Equal(t, "Chrome", one.Device.Browser)
	assert.Equal(t, "Windows", one.Device.OperatingSystem)
	assert.Equal(t, DevicePlatformDesktop, one.Device.Platform)

	two, ok := byID[pidTwo]
	require.True(t, ok)
	assert.False(t, two.Current, "the other device must not be marked current")
	assert.Equal(t, "Safari", two.Device.Browser)
	assert.Equal(t, "iOS", two.Device.OperatingSystem)
	assert.Equal(t, DevicePlatformMobile, two.Device.Platform)

	_, ok = byID[pidOther]
	assert.False(t, ok, "the session of another user must not be listed")

	// Both sessions must remain usable after the listing.
	oneSession, err := strategy.Get(ctxOne)
	require.NoError(t, err)
	assert.Equal(t, testUsername, oneSession.Username)

	twoSession, err := strategy.Get(ctxTwo)
	require.NoError(t, err)
	assert.Equal(t, testUsername, twoSession.Username)
}

func TestDefaultStrategy_DestroyByPublicIDShouldRevokeOnlyTheTargetedSession(t *testing.T) {
	repository := newRevocationRepository()
	strategy := newTestStrategyWithRepository(t, repository, nil)

	ctxOne, pidOne := newTestDeviceSession(t, strategy, testUsername, testUserAgentChromeWindows)
	ctxTwo, pidTwo := newTestDeviceSession(t, strategy, testUsername, testUserAgentSafariIPhone)

	require.NoError(t, strategy.DestroyByPublicID(context.Background(), testUsername, pidTwo))

	// The revoked session resolves to an anonymous session on its next request.
	revoked, err := strategy.Get(ctxTwo)
	require.NoError(t, err)
	assert.True(t, revoked.IsAnonymous(), "the revoked session must be invalid on its next request")

	// The other device stays online.
	other, err := strategy.Get(ctxOne)
	require.NoError(t, err)
	assert.False(t, other.IsAnonymous())
	assert.Equal(t, pidOne, other.PublicID, "the other device must keep its session")

	// The revoked public identifier no longer resolves, and revoking it again reports not found.
	_, err = strategy.ListByUsername(context.Background(), testUsername, pidOne)
	require.NoError(t, err)

	err = strategy.DestroyByPublicID(context.Background(), testUsername, pidTwo)
	assert.ErrorIs(t, err, ErrSessionNotFound)
}

func TestDefaultStrategy_DestroyByPublicIDShouldRefuseASessionOfAnotherUser(t *testing.T) {
	strategy := newTestStrategy(t, nil)

	_, pidJohn := newTestDeviceSession(t, strategy, testUsername, testUserAgentChromeWindows)
	_, pidFred := newTestDeviceSession(t, strategy, "fred", testUserAgentSafariIPhone)

	// John must never be able to revoke the session of Fred using its public identifier.
	err := strategy.DestroyByPublicID(context.Background(), testUsername, pidFred)
	assert.ErrorIs(t, err, ErrSessionNotFound)

	infos, err := strategy.ListByUsername(context.Background(), "fred", pidFred)
	require.NoError(t, err)
	require.Len(t, infos, 1)
	assert.Equal(t, pidFred, infos[0].PublicID)

	// The empty identifier is rejected rather than matching anything.
	err = strategy.DestroyByPublicID(context.Background(), testUsername, "")
	assert.ErrorIs(t, err, ErrSessionNotFound)

	// John can still revoke his own session.
	require.NoError(t, strategy.DestroyByPublicID(context.Background(), testUsername, pidJohn))
}

func TestDefaultStrategy_DestroyByPublicIDShouldRemoveTheAuthzIndex(t *testing.T) {
	repository := newRevocationRepository()
	strategy := newTestStrategyWithRepository(t, repository, nil).(*DefaultStrategy)

	ctx, pid := newTestDeviceSession(t, strategy, testUsername, testUserAgentChromeWindows)

	// Reading the session establishes the authz cookie index it uses on authorization endpoints.
	_, err := strategy.Get(ctx)
	require.NoError(t, err)

	sid := strategy.codec.Sign(strategy.getCookieID(ctx, strategy.name))
	_, aid := strategy.getAuthzValue(sid)

	indexRecord, err := repository.Get(context.Background(), strategy.authzIssuer, aid)
	require.NoError(t, err)
	require.NotNil(t, indexRecord, "the authorization index of an authenticated session must exist")

	require.NoError(t, strategy.DestroyByPublicID(context.Background(), testUsername, pid))

	// The production backends retain the pointer record without its data as a tombstone, which the authorization view
	// resolves to no session, so the authorization cookie can't resurrect the revoked session.
	indexRecord, err = repository.Get(context.Background(), strategy.authzIssuer, aid)
	require.NoError(t, err)
	require.NotNil(t, indexRecord)
	assert.Empty(t, indexRecord.GetSessionData())

	authzCtx := newTestDeviceContext(testUserAgentChromeWindows)
	authzCtx.authz = true
	authzCtx.cookies[strategy.authzName] = ctx.cookies[strategy.authzName]

	resolved, err := strategy.Authz().Get(authzCtx)
	require.NoError(t, err)
	assert.True(t, resolved.IsAnonymous(), "the authorization cookie must not resolve to the revoked session")
}

func TestDefaultStrategy_DestroyByPublicIDConcurrentRefresh(t *testing.T) {
	repository := newRevocationRepository()
	strategy := newTestStrategyWithRepository(t, repository, nil).(*DefaultStrategy)

	ctx, pid := newTestDeviceSession(t, strategy, testUsername, testUserAgentChromeWindows)

	// Load the session as a concurrent request would before the revocation lands.
	loaded, err := strategy.Get(ctx)
	require.NoError(t, err)
	require.Equal(t, pid, loaded.PublicID)

	var wg sync.WaitGroup

	// A concurrent refresh writes the loaded session back, as an authorization endpoint activity save or a request
	// which touched the session would.
	wg.Add(1)

	go func() {
		defer wg.Done()

		refresh := *loaded
		refresh.LastActivity = time.Now().Unix()

		// The save must either be refused as superseded or succeed only when the record still exists; after the
		// revocation completes it must never recreate the destroyed session.
		serr := strategy.Save(ctx, &refresh)
		if serr == nil {
			assert.Equal(t, pid, refresh.PublicID)
		}
	}()

	// Revoke the session while the refresh is in flight.
	require.NoError(t, strategy.DestroyByPublicID(context.Background(), testUsername, pid))

	wg.Wait()

	// The record must be gone regardless of the order the two operations completed in.
	record, err := repository.GetByPublicID(context.Background(), strategy.issuer, pid)
	require.NoError(t, err)
	assert.Nil(t, record, "a concurrent refresh must not resurrect the revoked session")

	// The next request on the device is anonymous.
	next, err := strategy.Get(newTestDeviceContext(testUserAgentChromeWindows).withCookies(ctx))
	require.NoError(t, err)
	assert.True(t, next.IsAnonymous())
}

// withCookies returns the context after copying the cookies of another context, simulating a new request which
// presents the same session cookie.
func (c *testContext) withCookies(other *testContext) *testContext {
	for name, value := range other.cookies {
		c.cookies[name] = value
	}

	return c
}

func TestDefaultProvider_ListByUsernameAndDestroyByPublicIDAcrossDomains(t *testing.T) {
	repository := newRevocationRepository()

	provider := &DefaultProvider{strategies: map[string]Strategy{}}

	for _, domain := range []string{testDomain, "example.org"} {
		provider.strategies[domain] = newTestStrategyWithRepository(t, repository, func(config *schema.SessionCookie) {
			config.Domain = domain
		})
	}

	// Two devices on the primary domain, and one on the secondary domain.
	strategyOne, err := provider.GetStrategy(testDomain)
	require.NoError(t, err)

	_, pidOne := newTestDeviceSession(t, strategyOne, testUsername, testUserAgentChromeWindows)
	_, pidTwo := newTestDeviceSession(t, strategyOne, testUsername, testUserAgentSafariIPhone)

	strategyTwo, err := provider.GetStrategy("example.org")
	require.NoError(t, err)

	_, pidOtherDomain := newTestDeviceSession(t, strategyTwo, testUsername, testUserAgentChromeWindows)

	// The list aggregates every configured cookie domain.
	infos, err := provider.ListByUsername(context.Background(), testUsername, pidOne)
	require.NoError(t, err)
	require.Len(t, infos, 3)

	domains := map[string]int{}
	currents := 0

	for _, info := range infos {
		domains[info.CookieDomain]++

		if info.Current {
			currents++
		}
	}

	assert.Equal(t, 2, domains[testDomain])
	assert.Equal(t, 1, domains["example.org"])
	assert.Equal(t, 1, currents, "only the session which made the request is marked current")

	// Revoking the session on the secondary domain leaves both primary domain devices online.
	require.NoError(t, provider.DestroyByPublicID(context.Background(), testUsername, pidOtherDomain))

	remaining, err := provider.ListByUsername(context.Background(), testUsername, pidOne)
	require.NoError(t, err)
	require.Len(t, remaining, 2)

	for _, info := range remaining {
		assert.NotEqual(t, pidOtherDomain, info.PublicID)
	}

	// An unknown identifier is reported as not found across every domain.
	err = provider.DestroyByPublicID(context.Background(), testUsername, "does-not-exist")
	assert.ErrorIs(t, err, ErrSessionNotFound)

	// Revoking one of the remaining sessions leaves the last one intact.
	require.NoError(t, provider.DestroyByPublicID(context.Background(), testUsername, pidTwo))

	remaining, err = provider.ListByUsername(context.Background(), testUsername, pidOne)
	require.NoError(t, err)
	require.Len(t, remaining, 1)
	assert.Equal(t, pidOne, remaining[0].PublicID)

	// A stale revocation returns not found and leaves the surviving session alone.
	err = provider.DestroyByPublicID(context.Background(), testUsername, pidTwo)
	assert.ErrorIs(t, err, ErrSessionNotFound)

	remaining, err = provider.ListByUsername(context.Background(), testUsername, pidOne)
	require.NoError(t, err)
	require.Len(t, remaining, 1)
}

func TestDefaultStrategy_DestroyByPublicIDShouldSurviveAnIdentifierMove(t *testing.T) {
	repository := newRevocationRepository()
	strategy := newTestStrategyWithRepository(t, repository, nil)

	ctx, pid := newTestDeviceSession(t, strategy, testUsername, testUserAgentChromeWindows)

	// Regeneration moves the session to a new identifier while retaining the public identifier.
	require.NoError(t, strategy.Regenerate(ctx))

	moved, err := strategy.Get(ctx)
	require.NoError(t, err)
	require.Equal(t, pid, moved.PublicID, "regeneration retains the public identifier")

	// The revocation follows the public identifier to the moved record.
	require.NoError(t, strategy.DestroyByPublicID(context.Background(), testUsername, pid))

	next, err := strategy.Get(ctx)
	require.NoError(t, err)
	assert.True(t, next.IsAnonymous(), "the moved session must be invalid after it is revoked")

	err = strategy.DestroyByPublicID(context.Background(), testUsername, pid)
	assert.ErrorIs(t, err, ErrSessionNotFound)
}

func TestSessionInfoTimesAreUTC(t *testing.T) {
	strategy := newTestStrategy(t, nil)

	_, pid := newTestDeviceSession(t, strategy, testUsername, testUserAgentChromeWindows)

	infos, err := strategy.ListByUsername(context.Background(), testUsername, pid)
	require.NoError(t, err)
	require.Len(t, infos, 1)

	assert.Equal(t, time.UTC, infos[0].CreatedAt.Location())
	assert.Equal(t, time.UTC, infos[0].LastActivity.Location())
}

func TestDefaultStrategy_ListByUsernameShouldSkipDestroyedTombstones(t *testing.T) {
	strategy := newTestStrategyWithRepository(t, newRevocationRepository(), nil)

	_, pidOne := newTestDeviceSession(t, strategy, testUsername, testUserAgentChromeWindows)
	ctxTwo, pidTwo := newTestDeviceSession(t, strategy, testUsername, testUserAgentSafariIPhone)

	require.NoError(t, strategy.Destroy(ctxTwo))

	infos, err := strategy.ListByUsername(context.Background(), testUsername, pidOne)
	require.NoError(t, err)
	require.Len(t, infos, 1)
	assert.Equal(t, pidOne, infos[0].PublicID)

	// The destroyed identifier is no longer revocable.
	assert.ErrorIs(t, strategy.DestroyByPublicID(context.Background(), testUsername, pidTwo), ErrSessionNotFound)
}

func ExampleParseDeviceInfo() {
	device := ParseDeviceInfo("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36")

	fmt.Println(device.OperatingSystem, device.Browser, device.Platform)
	// Output: Windows Chrome desktop
}
