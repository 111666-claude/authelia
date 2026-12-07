// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/authelia/authelia/v4/internal/model"
)

var (
	testOAuth2ClientBoundarySubjectJohn = uuid.MustParse("7a1b2c3d-4e5f-4a6b-8c7d-0e1f2a3b4c5d")
	testOAuth2ClientBoundarySubjectFred = uuid.MustParse("8b2c3d4e-5f6a-4b7c-9d8e-1f2a3b4c5d6e")

	testOAuth2ClientBoundaryA = "boundary-client-a"
	testOAuth2ClientBoundaryB = "boundary-client-b"
	testOAuth2ClientBoundaryC = "boundary-client-c-revoked"
)

// newTestOAuth2ClientBoundaryState seeds a full set of OAuth 2.0 records for one user/client pair: every session
// table the per-client revocation sweeps, a consent pre-configuration and an open consent session. The timestamps
// are fixed so aggregation ordering and scope merging are deterministic.
func newTestOAuth2ClientBoundaryState(t *testing.T, ctx context.Context, provider *SQLiteProvider, username string, subject uuid.UUID, clientID string, at time.Time, scopes ...string) {
	t.Helper()

	// The same user/client-independent opaque identifier is seeded once per user even when several clients are
	// seeded through this helper; a duplicate insert is the expected case and is ignored.
	if err := provider.SaveUserOpaqueIdentifier(ctx, model.UserOpaqueIdentifier{
		Service:    "openid",
		SectorID:   username,
		Username:   username,
		Identifier: subject,
	}); err != nil && !IsUniqueConstraintViolation(err) {
		require.NoError(t, err)
	}

	sessionScopes := model.StringSlicePipeDelimited(scopes)
	subjectNull := sql.NullString{String: subject.String(), Valid: true}

	sessionTypes := []OAuth2SessionType{
		OAuth2SessionTypeAccessToken,
		OAuth2SessionTypeAuthorizeCode,
		OAuth2SessionTypeOpenIDConnect,
		OAuth2SessionTypePKCEChallenge,
		OAuth2SessionTypeRefreshToken,
	}

	for _, sessionType := range sessionTypes {
		require.NoError(t, provider.SaveOAuth2Session(ctx, sessionType, model.OAuth2Session{
			ChallengeID:     model.MustNullUUID(model.NewRandomNullUUID()),
			RequestID:       fmt.Sprintf("%s-%s-%s", username, clientID, sessionType),
			ClientID:        clientID,
			Signature:       fmt.Sprintf("%s-%s-%s-signature", username, clientID, sessionType),
			Subject:         subjectNull,
			Active:          true,
			RequestedAt:     at,
			RequestedScopes: sessionScopes,
			GrantedScopes:   sessionScopes,
			Session:         []byte("{}"),
		}))
	}

	require.NoError(t, provider.SaveOAuth2DeviceCodeSession(ctx, &model.OAuth2DeviceCodeSession{
		RequestID:         fmt.Sprintf("%s-%s-device", username, clientID),
		ClientID:          clientID,
		Signature:         fmt.Sprintf("%s-%s-device-signature", username, clientID),
		UserCodeSignature: fmt.Sprintf("%s-%s-user-code", username, clientID),
		Subject:           subjectNull,
		RequestedAt:       at,
		CheckedAt:         at,
		RequestedScopes:   sessionScopes,
		GrantedScopes:     sessionScopes,
		Active:            true,
		Session:           []byte("{}"),
	}))

	_, err := provider.SaveOAuth2ConsentPreConfiguration(ctx, model.OAuth2ConsentPreConfig{
		ClientID:  clientID,
		Subject:   subject,
		CreatedAt: at,
		Scopes:    sessionScopes,
	})
	require.NoError(t, err)

	require.NoError(t, provider.SaveOAuth2ConsentSession(ctx, &model.OAuth2ConsentSession{
		ChallengeID:     uuid.New(),
		ClientID:        clientID,
		Subject:         uuid.NullUUID{UUID: subject, Valid: true},
		RequestedAt:     at,
		ExpiresAt:       at.Add(2 * time.Hour),
		RequestedScopes: sessionScopes,
		GrantedScopes:   sessionScopes,
	}))
}

func TestSQLProviderLoadOAuth2AuthorizedClientsByUsername(t *testing.T) {
	provider := newTestSQLiteProvider(t)
	require.NoError(t, provider.StartupCheck())

	ctx := context.Background()

	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// john authorizes A (older activity, openid+profile across records) and B (newer activity, offline access).
	newTestOAuth2ClientBoundaryState(t, ctx, provider, "john", testOAuth2ClientBoundarySubjectJohn, testOAuth2ClientBoundaryA, base, "openid", "profile")
	newTestOAuth2ClientBoundaryState(t, ctx, provider, "john", testOAuth2ClientBoundarySubjectJohn, testOAuth2ClientBoundaryB, base.Add(2*time.Hour), "openid", "offline_access")

	// fred authorizes the same client A; the list must be scoped per user.
	newTestOAuth2ClientBoundaryState(t, ctx, provider, "fred", testOAuth2ClientBoundarySubjectFred, testOAuth2ClientBoundaryA, base, "openid")

	// john's client C only has revoked records after an explicit revoke and must not be listed.
	newTestOAuth2ClientBoundaryState(t, ctx, provider, "john", testOAuth2ClientBoundarySubjectJohn, testOAuth2ClientBoundaryC, base.Add(-24*time.Hour), "openid")
	require.NoError(t, provider.RevokeOAuth2SessionsByUsernameAndClientID(ctx, "john", testOAuth2ClientBoundaryC))

	clients, err := provider.LoadOAuth2AuthorizedClientsByUsername(ctx, "john")
	require.NoError(t, err)
	require.Len(t, clients, 2)

	// Most recent activity first: B then A.
	assert.Equal(t, testOAuth2ClientBoundaryB, clients[0].ClientID)
	assert.True(t, clients[0].HasActiveSession)
	assert.True(t, clients[0].ConsentPreconfigured)
	assert.Equal(t, []string{"offline_access", "openid"}, clients[0].Scopes)
	assert.Equal(t, base.Add(2*time.Hour), clients[0].LastUsedAt)
	assert.Equal(t, base.Add(2*time.Hour), clients[0].CreatedAt)

	assert.Equal(t, testOAuth2ClientBoundaryA, clients[1].ClientID)
	assert.True(t, clients[1].HasActiveSession)
	assert.True(t, clients[1].ConsentPreconfigured)
	assert.Equal(t, []string{"openid", "profile"}, clients[1].Scopes)
	assert.Equal(t, base, clients[1].LastUsedAt)
	assert.Equal(t, base, clients[1].CreatedAt)

	fredClients, err := provider.LoadOAuth2AuthorizedClientsByUsername(ctx, "fred")
	require.NoError(t, err)
	require.Len(t, fredClients, 1)
	assert.Equal(t, testOAuth2ClientBoundaryA, fredClients[0].ClientID)
	assert.Equal(t, []string{"openid"}, fredClients[0].Scopes)

	_, err = provider.LoadOAuth2AuthorizedClientsByUsername(ctx, "")
	require.EqualError(t, err, "error loading authorized oauth2 clients: the username is empty")

	// Revoking A for john removes A from john's list while B and fred's A remain.
	require.NoError(t, provider.RevokeOAuth2SessionsByUsernameAndClientID(ctx, "john", testOAuth2ClientBoundaryA))

	clients, err = provider.LoadOAuth2AuthorizedClientsByUsername(ctx, "john")
	require.NoError(t, err)
	require.Len(t, clients, 1)
	assert.Equal(t, testOAuth2ClientBoundaryB, clients[0].ClientID)

	fredClients, err = provider.LoadOAuth2AuthorizedClientsByUsername(ctx, "fred")
	require.NoError(t, err)
	require.Len(t, fredClients, 1)
	assert.Equal(t, testOAuth2ClientBoundaryA, fredClients[0].ClientID)
}

func TestSQLProviderRevokeOAuth2SessionsByUsernameAndClientIDBoundary(t *testing.T) {
	provider := newTestSQLiteProvider(t)
	require.NoError(t, provider.StartupCheck())

	ctx := context.Background()
	now := time.Now()

	newTestOAuth2ClientBoundaryState(t, ctx, provider, "john", testOAuth2ClientBoundarySubjectJohn, testOAuth2ClientBoundaryA, now.Add(-time.Hour), "openid")
	newTestOAuth2ClientBoundaryState(t, ctx, provider, "john", testOAuth2ClientBoundarySubjectJohn, testOAuth2ClientBoundaryB, now.Add(-time.Hour), "openid")
	newTestOAuth2ClientBoundaryState(t, ctx, provider, "fred", testOAuth2ClientBoundarySubjectFred, testOAuth2ClientBoundaryA, now.Add(-time.Hour), "openid")

	require.NoError(t, provider.RevokeOAuth2SessionsByUsernameAndClientID(ctx, "john", testOAuth2ClientBoundaryA))

	// Every john/A record is revoked/deactivated across every swept table.
	for _, table := range testUserMetadataOAuth2SessionTables {
		assert.Equal(t, 0, countTestUserMetadataRows(t, ctx, provider, table, testOAuth2ClientBoundarySubjectJohn,
			fmt.Sprintf("client_id = '%s' AND (active = TRUE OR revoked = FALSE)", testOAuth2ClientBoundaryA)), table)
		assert.Equal(t, 1, countTestUserMetadataRows(t, ctx, provider, table, testOAuth2ClientBoundarySubjectJohn,
			fmt.Sprintf("client_id = '%s' AND active = FALSE AND revoked = TRUE", testOAuth2ClientBoundaryA)), table)
	}

	assert.Equal(t, 1, countTestUserMetadataRows(t, ctx, provider, tableOAuth2ConsentPreConfiguration, testOAuth2ClientBoundarySubjectJohn,
		fmt.Sprintf("client_id = '%s' AND revoked = TRUE", testOAuth2ClientBoundaryA)))
	assert.Equal(t, 0, countTestUserMetadataRows(t, ctx, provider, tableOAuth2ConsentPreConfiguration, testOAuth2ClientBoundarySubjectJohn,
		fmt.Sprintf("client_id = '%s' AND revoked = FALSE", testOAuth2ClientBoundaryA)))

	assert.False(t, loadTestUserMetadataConsentSessionExpiresAtForClient(t, ctx, provider, testOAuth2ClientBoundarySubjectJohn, testOAuth2ClientBoundaryA).After(time.Now()))

	// john/B is untouched.
	for _, table := range testUserMetadataOAuth2SessionTables {
		assert.Equal(t, 1, countTestUserMetadataRows(t, ctx, provider, table, testOAuth2ClientBoundarySubjectJohn,
			fmt.Sprintf("client_id = '%s' AND active = TRUE AND revoked = FALSE", testOAuth2ClientBoundaryB)), table)
	}

	assert.Equal(t, 1, countTestUserMetadataRows(t, ctx, provider, tableOAuth2ConsentPreConfiguration, testOAuth2ClientBoundarySubjectJohn,
		fmt.Sprintf("client_id = '%s' AND revoked = FALSE", testOAuth2ClientBoundaryB)))
	assert.True(t, loadTestUserMetadataConsentSessionExpiresAtForClient(t, ctx, provider, testOAuth2ClientBoundarySubjectJohn, testOAuth2ClientBoundaryB).After(time.Now()))

	// fred/A is untouched: the revocation is scoped to the username as well as the client.
	for _, table := range testUserMetadataOAuth2SessionTables {
		assert.Equal(t, 1, countTestUserMetadataRows(t, ctx, provider, table, testOAuth2ClientBoundarySubjectFred,
			fmt.Sprintf("client_id = '%s' AND active = TRUE AND revoked = FALSE", testOAuth2ClientBoundaryA)), table)
	}

	// Repeating the same revocation is a no-op success and does not change the row counts.
	before := countTestUserMetadataRows(t, ctx, provider, tableOAuth2RefreshTokenSession, testOAuth2ClientBoundarySubjectJohn,
		fmt.Sprintf("client_id = '%s' AND revoked = TRUE", testOAuth2ClientBoundaryA))
	require.NoError(t, provider.RevokeOAuth2SessionsByUsernameAndClientID(ctx, "john", testOAuth2ClientBoundaryA))
	require.NoError(t, provider.RevokeOAuth2SessionsByUsernameAndClientID(ctx, "john", testOAuth2ClientBoundaryA))

	after := countTestUserMetadataRows(t, ctx, provider, tableOAuth2RefreshTokenSession, testOAuth2ClientBoundarySubjectJohn,
		fmt.Sprintf("client_id = '%s' AND revoked = TRUE", testOAuth2ClientBoundaryA))
	assert.Equal(t, before, after)

	// Revoking an unknown client succeeds and changes nothing.
	require.NoError(t, provider.RevokeOAuth2SessionsByUsernameAndClientID(ctx, "john", "client-does-not-exist"))
	assert.Equal(t, 1, countTestUserMetadataRows(t, ctx, provider, tableOAuth2RefreshTokenSession, testOAuth2ClientBoundarySubjectJohn,
		fmt.Sprintf("client_id = '%s' AND active = TRUE AND revoked = FALSE", testOAuth2ClientBoundaryB)))

	// Argument validation.
	require.EqualError(t, provider.RevokeOAuth2SessionsByUsernameAndClientID(ctx, "", testOAuth2ClientBoundaryA),
		fmt.Sprintf("error revoking oauth2 sessions for client '%s': the username is empty", testOAuth2ClientBoundaryA))
	require.EqualError(t, provider.RevokeOAuth2SessionsByUsernameAndClientID(ctx, "john", ""),
		"error revoking oauth2 sessions for user 'john': the client id is empty")
}

func TestSQLProviderRevokeOAuth2SessionsByUsernameAndClientIDRollback(t *testing.T) {
	provider := newTestSQLiteProvider(t)
	require.NoError(t, provider.StartupCheck())

	ctx := context.Background()

	newTestOAuth2ClientBoundaryState(t, ctx, provider, "john", testOAuth2ClientBoundarySubjectJohn, testOAuth2ClientBoundaryA, time.Now().Add(-time.Hour), "openid")
	newTestUserMetadataFailingConsentSessionUpdate(t, ctx, provider)

	err := provider.RevokeOAuth2SessionsByUsernameAndClientID(ctx, "john", testOAuth2ClientBoundaryA)
	require.EqualError(t, err, fmt.Sprintf(
		"error revoking oauth2 consent sessions for user 'john' client '%s': boom", testOAuth2ClientBoundaryA))

	// The whole transaction rolled back: the refresh and access statements that ran before the failing consent
	// session statement are undone as well.
	for _, table := range testUserMetadataOAuth2SessionTables {
		assert.Equal(t, 1, countTestUserMetadataRows(t, ctx, provider, table, testOAuth2ClientBoundarySubjectJohn,
			fmt.Sprintf("client_id = '%s' AND active = TRUE AND revoked = FALSE", testOAuth2ClientBoundaryA)), table)
	}
}

// TestSQLProviderRevokeOAuth2SessionsByUsernameAndClientIDConcurrentRotation interleaves the per-client revocation
// with refresh-token rotation write sequences for both clients. It verifies the revocation boundary under
// concurrency: client A ends fully revoked while client B's rotations all commit and its records stay active.
func TestSQLProviderRevokeOAuth2SessionsByUsernameAndClientIDConcurrentRotation(t *testing.T) {
	provider := newTestSQLiteProvider(t)
	require.NoError(t, provider.StartupCheck())

	// Serialize access to the single SQLite file so concurrent write sequences cannot surface SQLITE_BUSY and the
	// test exercises logical interleaving rather than driver lock handling.
	if db, ok := provider.db.(*SQLXWrapDB); ok {
		db.DB.SetMaxOpenConns(1)
	}

	ctx := context.Background()
	base := time.Now()

	newTestOAuth2ClientBoundaryState(t, ctx, provider, "john", testOAuth2ClientBoundarySubjectJohn, testOAuth2ClientBoundaryA, base, "openid")
	newTestOAuth2ClientBoundaryState(t, ctx, provider, "john", testOAuth2ClientBoundarySubjectJohn, testOAuth2ClientBoundaryB, base, "openid")

	const rotations = 6

	rotate := func(clientID string, subject uuid.UUID, errs *[]error, errsMu *sync.Mutex, wg *sync.WaitGroup, start <-chan struct{}) {
		defer wg.Done()

		<-start

		refreshSig := fmt.Sprintf("john-%s-refresh token-signature", clientID)
		accessSig := fmt.Sprintf("john-%s-access token-signature", clientID)
		scopes := model.StringSlicePipeDelimited{"openid"}

		record := func(err error) {
			if err == nil {
				return
			}

			errsMu.Lock()
			*errs = append(*errs, err)
			errsMu.Unlock()
		}

		for i := range rotations {
			newRefreshSig := fmt.Sprintf("%s-rot-%d-refresh", clientID, i)
			newAccessSig := fmt.Sprintf("%s-rot-%d-access", clientID, i)

			// Mirror Store.RotateRefreshToken: deactivate the current refresh session and revoke its paired access
			// session, then persist the rotated pair as new active rows.
			if err := provider.DeactivateOAuth2Session(ctx, OAuth2SessionTypeRefreshToken, refreshSig); err != nil {
				record(err)

				return
			}

			if err := provider.RevokeOAuth2Session(ctx, OAuth2SessionTypeAccessToken, accessSig); err != nil {
				record(err)

				return
			}

			if err := provider.SaveOAuth2Session(ctx, OAuth2SessionTypeRefreshToken, model.OAuth2Session{
				ChallengeID:     model.MustNullUUID(model.NewRandomNullUUID()),
				RequestID:       fmt.Sprintf("john-%s-refresh-rot-%d", clientID, i),
				ClientID:        clientID,
				Signature:       newRefreshSig,
				Subject:         sql.NullString{String: subject.String(), Valid: true},
				Active:          true,
				RequestedAt:     base.Add(time.Duration(i) * time.Second),
				GrantedScopes:   scopes,
				Session:         []byte("{}"),
				AccessSignature: newAccessSig,
			}); err != nil {
				record(err)

				return
			}

			if err := provider.SaveOAuth2Session(ctx, OAuth2SessionTypeAccessToken, model.OAuth2Session{
				ChallengeID:   model.MustNullUUID(model.NewRandomNullUUID()),
				RequestID:     fmt.Sprintf("john-%s-access-rot-%d", clientID, i),
				ClientID:      clientID,
				Signature:     newAccessSig,
				Subject:       sql.NullString{String: subject.String(), Valid: true},
				Active:        true,
				RequestedAt:   base.Add(time.Duration(i) * time.Second),
				GrantedScopes: scopes,
				Session:       []byte("{}"),
			}); err != nil {
				record(err)

				return
			}

			refreshSig, accessSig = newRefreshSig, newAccessSig
		}
	}

	var (
		wg       sync.WaitGroup
		aErrs    []error
		bErrs    []error
		errsMu   sync.Mutex
		start    = make(chan struct{})
		revokeWg sync.WaitGroup
	)

	wg.Add(2)
	go rotate(testOAuth2ClientBoundaryA, testOAuth2ClientBoundarySubjectJohn, &aErrs, &errsMu, &wg, start)
	go rotate(testOAuth2ClientBoundaryB, testOAuth2ClientBoundarySubjectJohn, &bErrs, &errsMu, &wg, start)

	revokeWg.Add(2)

	revokeOnce := func() {
		defer revokeWg.Done()
		<-start

		_ = provider.RevokeOAuth2SessionsByUsernameAndClientID(ctx, "john", testOAuth2ClientBoundaryA)
	}

	go revokeOnce()
	go revokeOnce()

	close(start)

	wg.Wait()
	revokeWg.Wait()

	// Client B's rotation sequence must complete without any error even though the A revocation ran concurrently.
	require.Empty(t, bErrs, "client B rotation errors: %v", bErrs)

	// Client A has no active session left: the revocation sweep covers the original rows and every rotated pair.
	assert.Equal(t, 0, countTestUserMetadataRows(t, ctx, provider, tableOAuth2RefreshTokenSession, testOAuth2ClientBoundarySubjectJohn,
		fmt.Sprintf("client_id = '%s' AND active = TRUE AND revoked = FALSE", testOAuth2ClientBoundaryA)))
	assert.Equal(t, 0, countTestUserMetadataRows(t, ctx, provider, tableOAuth2AccessTokenSession, testOAuth2ClientBoundarySubjectJohn,
		fmt.Sprintf("client_id = '%s' AND active = TRUE AND revoked = FALSE", testOAuth2ClientBoundaryA)))
	assert.Equal(t, 0, countTestUserMetadataRows(t, ctx, provider, tableOAuth2ConsentPreConfiguration, testOAuth2ClientBoundarySubjectJohn,
		fmt.Sprintf("client_id = '%s' AND revoked = FALSE", testOAuth2ClientBoundaryA)))

	// Client B's final rotated pair is active and its pre-consent remains valid.
	assert.Equal(t, 1, countTestUserMetadataRows(t, ctx, provider, tableOAuth2RefreshTokenSession, testOAuth2ClientBoundarySubjectJohn,
		fmt.Sprintf("client_id = '%s' AND signature = '%s-rot-%d-refresh' AND active = TRUE AND revoked = FALSE", testOAuth2ClientBoundaryB, testOAuth2ClientBoundaryB, rotations-1)))
	assert.Equal(t, 1, countTestUserMetadataRows(t, ctx, provider, tableOAuth2ConsentPreConfiguration, testOAuth2ClientBoundarySubjectJohn,
		fmt.Sprintf("client_id = '%s' AND revoked = FALSE", testOAuth2ClientBoundaryB)))

	clients, err := provider.LoadOAuth2AuthorizedClientsByUsername(ctx, "john")
	require.NoError(t, err)

	clientIDs := make([]string, 0, len(clients))
	for _, client := range clients {
		clientIDs = append(clientIDs, client.ClientID)
	}

	assert.NotContains(t, clientIDs, testOAuth2ClientBoundaryA)
	assert.Contains(t, clientIDs, testOAuth2ClientBoundaryB)
}

func loadTestUserMetadataConsentSessionExpiresAtForClient(t *testing.T, ctx context.Context, provider *SQLiteProvider, subject uuid.UUID, clientID string) time.Time {
	t.Helper()

	var row struct {
		ExpiresAt time.Time `db:"expires_at"`
	}

	require.NoError(t, provider.db.GetContext(ctx, &row,
		fmt.Sprintf("SELECT expires_at FROM %s WHERE subject = ? AND client_id = ?;", tableOAuth2ConsentSession),
		subject.String(), clientID))

	return row.ExpiresAt
}
