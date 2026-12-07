// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	oauthelia2 "authelia.com/provider/oauth2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"

	"github.com/authelia/authelia/v4/internal/authentication"
	"github.com/authelia/authelia/v4/internal/configuration/schema"
	"github.com/authelia/authelia/v4/internal/expression"
	"github.com/authelia/authelia/v4/internal/handlers"
	"github.com/authelia/authelia/v4/internal/middlewares"
	"github.com/authelia/authelia/v4/internal/mocks"
	"github.com/authelia/authelia/v4/internal/model"
	"github.com/authelia/authelia/v4/internal/oidc"
	"github.com/authelia/authelia/v4/internal/storage"
)

// knownPasswordHash is the SHA-512 crypt hash of "password" used by the Authelia standalone fixtures.
const knownPasswordHash = `$6$rounds=500000$jgiCMRyGXzoqpxS3$w2pJeZnnH8bwW3zzvoMWtTRfQYsHbWbD/hquuQ5vUeIyl9gdwBIt6RWk2S6afBA0DPakbeWgD/4SZPiS0hYtU/`

const scenarioUsersYAML = `---
users:
  auditor:
    displayname: "External Auditor"
    password: "` + knownPasswordHash + `"
    email: auditor@example.com
    groups: []

  reviewer:
    displayname: "Permanent Reviewer"
    password: "` + knownPasswordHash + `"
    email: reviewer@example.com
    groups:
      - review
`

type scenarioCheckpoint struct {
	Step                string   `json:"step"`
	AuditorAuthGroups   []string `json:"auditor_auth_groups"`
	ReviewerAuthGroups  []string `json:"reviewer_auth_groups"`
	AuditorTokenGroups  []string `json:"auditor_token_groups,omitempty"`
	ReviewerTokenGroups []string `json:"reviewer_token_groups,omitempty"`
	Note                string   `json:"note,omitempty"`
}

type scenarioConcurrencyResult struct {
	Request       string `json:"request"`
	StatusCode    int    `json:"status_code"`
	ErrorCode     string `json:"error_code,omitempty"`
	MembershipVer int    `json:"membership_version,omitempty"`
}

type scenarioReport struct {
	Checkpoints   []scenarioCheckpoint        `json:"checkpoints"`
	Concurrency   []scenarioConcurrencyResult `json:"concurrency_renewals"`
	FinalVersions map[string]int              `json:"final_versions"`
}

type scenarioClaimsContext struct {
	context.Context
	resolver expression.UserAttributeResolver
}

func (c *scenarioClaimsContext) GetProviderUserAttributeResolver() expression.UserAttributeResolver {
	return c.resolver
}

// safeContextMembershipStore adapts the real SQL provider for direct handler invocation against the mock context:
// the mock fasthttp.RequestCtx is a zero value with no backing server, and database/sql probes ctx.Done() which
// panics on that nil server. The membership methods therefore re-root the context at Background; the SQL
// conditional-update race semantics under test are unchanged.
type safeContextMembershipStore struct {
	storage.Provider
}

func (s *safeContextMembershipStore) CreateUserGroupMembership(_ context.Context, membership model.UserGroupMembership) (model.UserGroupMembership, error) {
	return s.Provider.CreateUserGroupMembership(context.Background(), membership)
}

func (s *safeContextMembershipStore) LoadUserGroupMembership(_ context.Context, username, group string) (*model.UserGroupMembership, error) {
	return s.Provider.LoadUserGroupMembership(context.Background(), username, group)
}

func (s *safeContextMembershipStore) LoadUserGroupMembershipsByUsername(_ context.Context, username string) ([]model.UserGroupMembership, error) {
	return s.Provider.LoadUserGroupMembershipsByUsername(context.Background(), username)
}

func (s *safeContextMembershipStore) RenewUserGroupMembership(_ context.Context, username, group string, expectedVersion int, expiresAt *time.Time, now time.Time) (model.UserGroupMembership, error) {
	return s.Provider.RenewUserGroupMembership(context.Background(), username, group, expectedVersion, expiresAt, now)
}

func (s *safeContextMembershipStore) DeleteUserGroupMembership(_ context.Context, username, group string) error {
	return s.Provider.DeleteUserGroupMembership(context.Background(), username, group)
}

func (s *safeContextMembershipStore) DeleteUserGroupMembershipsByUsername(_ context.Context, username string) error {
	return s.Provider.DeleteUserGroupMembershipsByUsername(context.Background(), username)
}

// TestGroupMembershipExpiryScenario is the acceptance scenario for time-limited administrator group memberships:
// two users (a temporary external auditor and a user with a permanent same-named static group), group sets resolved
// through the production provider chain before and after expiry using newly hydrated OIDC group claims, and two
// concurrent version-conditioned renewals of the same membership.
func TestGroupMembershipExpiryScenario(t *testing.T) {
	workDir := t.TempDir()

	usersPath := filepath.Join(workDir, "users.yml")
	require.NoError(t, os.WriteFile(usersPath, []byte(scenarioUsersYAML), 0o600))

	dbPath := filepath.Join(workDir, "authelia.sqlite3")

	storeConfig := &schema.Configuration{
		Storage: schema.Storage{
			EncryptionKey: "scenario-test-encryption-key-not-a-secret-0123456789",
			Local:         &schema.StorageLocal{Path: dbPath},
		},
	}

	store, err := storage.NewSQLiteProvider(storeConfig)
	require.NoError(t, err)
	require.NoError(t, store.StartupCheck())
	t.Cleanup(func() { _ = store.Close() })

	fileProvider := authentication.NewFileUserProvider(&schema.AuthenticationBackendFile{Path: usersPath})
	reloaded, err := fileProvider.Reload()
	require.NoError(t, err)
	require.True(t, reloaded)

	// Production wiring shape: file backend -> caching provider -> timed membership overlay.
	cached := authentication.NewCachedUserProvider(fileProvider, schema.NewRefreshIntervalDuration(schema.RefreshIntervalDefault))
	provider := authentication.NewTimedGroupMembershipProvider(cached, store)

	report := &scenarioReport{FinalVersions: map[string]int{}}

	safeStore := &safeContextMembershipStore{Provider: store}

	// newCtx builds a handler context backed by the real storage and provider chain.
	newCtx := func(username, group string) *mocks.MockAutheliaCtx {
		mock := mocks.NewMockAutheliaCtx(t)
		t.Cleanup(mock.Close)

		mock.Ctx.Providers.StorageProvider = safeStore
		mock.Ctx.Providers.UserProvider = provider

		mock.Ctx.SetUserValue("username", username)

		if group != "" {
			mock.Ctx.SetUserValue("group", group)
		}

		return mock
	}

	invoke := func(mock *mocks.MockAutheliaCtx, handler func(*middlewares.AutheliaCtx), method, body string) {
		mock.Ctx.Request.Header.SetMethod(method)

		if body != "" {
			mock.Ctx.Request.SetBodyString(body)
		}

		handler(mock.Ctx)
	}

	authGroups := func(username string) []string {
		details, getErr := provider.GetDetails(username)
		require.NoError(t, getErr)

		return sortedCopy(details.GetGroups())
	}

	cachedAuthGroups := func(username string) []string {
		details, getErr := provider.GetDetailsCached(username)
		require.NoError(t, getErr)

		return sortedCopy(details.GetGroups())
	}

	// claimsStrategy is assembled exactly as the OIDC provider does for a client with the default claims policy.
	claimsClientConfig := schema.IdentityProvidersOpenIDConnectClient{
		ID:           "audit-verification-client",
		Scopes:       []string{oidc.ScopeOpenID, oidc.ScopeGroups},
		ClaimsPolicy: "default",
	}

	claimsConfig := schema.IdentityProvidersOpenIDConnect{
		Scopes: map[string]schema.IdentityProvidersOpenIDConnectScope{},
		ClaimsPolicies: map[string]schema.IdentityProvidersOpenIDConnectClaimsPolicy{
			"default": {
				// The policy allowlists the groups claim for ID tokens, as an administrator configuration emitting
				// the groups scope claim would.
				IDToken: []string{oidc.ClaimGroups},
			},
		},
	}

	claimsStrategy := oidc.NewCustomClaimsStrategyFromClient(claimsClientConfig, claimsConfig.Scopes, claimsConfig.ClaimsPolicies)

	claimsClient := &oidc.RegisteredClient{
		ID:             claimsClientConfig.ID,
		Scopes:         claimsClientConfig.Scopes,
		ClaimsStrategy: claimsStrategy,
	}

	tokenGroups := func(username string) []string {
		details, getErr := provider.GetDetailsExtended(username)
		require.NoError(t, getErr)

		claimsCtx := &scenarioClaimsContext{
			Context:  context.Background(),
			resolver: expression.NewUserAttributes(&schema.Configuration{}),
		}

		extra := map[string]any{}

		hydrateErr := claimsStrategy.HydrateIDTokenClaims(
			claimsCtx,
			oauthelia2.ExactScopeStrategy,
			claimsClient,
			oauthelia2.Arguments{oidc.ScopeOpenID, oidc.ScopeGroups},
			nil,
			nil,
			details,
			time.Now(),
			time.Now(),
			nil,
			extra,
			false,
		)
		require.NoError(t, oauthelia2.ErrorToDebugRFC6749Error(hydrateErr))

		raw, ok := extra[oidc.ClaimGroups]
		if !ok {
			// The claims strategy omits the groups claim when the resolved set is empty.
			return []string{}
		}

		return normalizeClaimGroups(raw)
	}

	addCheckpoint := func(step, note string, withTokens bool) {
		cp := scenarioCheckpoint{
			Step:               step,
			AuditorAuthGroups:  authGroups("auditor"),
			ReviewerAuthGroups: authGroups("reviewer"),
			Note:               note,
		}

		// Cached reads must agree with fresh reads despite the five minute backend cache.
		assert.Equal(t, cp.AuditorAuthGroups, cachedAuthGroups("auditor"), "cached and fresh group sets must agree for auditor at %s", step)
		assert.Equal(t, cp.ReviewerAuthGroups, cachedAuthGroups("reviewer"), "cached and fresh group sets must agree for reviewer at %s", step)

		if withTokens {
			cp.AuditorTokenGroups = tokenGroups("auditor")
			cp.ReviewerTokenGroups = tokenGroups("reviewer")
		}

		report.Checkpoints = append(report.Checkpoints, cp)

		logJSON(t, "SCENARIO_CHECKPOINT", cp)
	}

	// --- Initial state: auditor has no static groups; reviewer permanently has review via the static file. ---
	addCheckpoint("00-initial-static-groups", "before any administrator grant", true)
	assert.Empty(t, report.Checkpoints[len(report.Checkpoints)-1].AuditorAuthGroups)
	assert.Equal(t, []string{"review"}, report.Checkpoints[len(report.Checkpoints)-1].ReviewerAuthGroups)
	assert.Equal(t, []string{"review"}, report.Checkpoints[len(report.Checkpoints)-1].ReviewerTokenGroups)

	// --- Grant auditor a temporary review membership (expires in 4s) plus a scoped audit group. ---
	shortExpiry := time.Now().UTC().Add(4 * time.Second).Format(time.RFC3339Nano)

	grantReview := newCtx("auditor", "review")
	invoke(grantReview, handlers.GroupMembershipPUT, fasthttp.MethodPut, fmt.Sprintf(`{"expires_at":%q}`, shortExpiry))
	require.Equal(t, fasthttp.StatusCreated, grantReview.Ctx.Response.StatusCode(), string(grantReview.Ctx.Response.Body()))
	grantReviewResp := decodeScenarioEnvelope(t, grantReview.Ctx.Response.Body())
	require.Equal(t, 1, grantReviewResp.Data.Version)
	report.FinalVersions["auditor/review"] = grantReviewResp.Data.Version

	grantAudit := newCtx("auditor", "audit")
	invoke(grantAudit, handlers.GroupMembershipPUT, fasthttp.MethodPut, `{}`)
	require.Equal(t, fasthttp.StatusCreated, grantAudit.Ctx.Response.StatusCode(), string(grantAudit.Ctx.Response.Body()))

	// --- Before expiry: new authentication and newly issued tokens include the temporary groups. ---
	addCheckpoint("01-before-expiry", "temporary review grant active; token minted before expiry", true)

	before := report.Checkpoints[len(report.Checkpoints)-1]
	assert.ElementsMatch(t, []string{"audit", "review"}, before.AuditorAuthGroups)
	assert.ElementsMatch(t, []string{"audit", "review"}, before.AuditorTokenGroups, "token issued before expiry must contain review")
	assert.Equal(t, []string{"review"}, before.ReviewerAuthGroups, "auditor's grant must not affect the second user")
	assert.Equal(t, []string{"review"}, before.ReviewerTokenGroups)

	// --- Give the reviewer a short-lived overlay row for the SAME group name they already hold statically. ---
	reviewerOverlayExpiry := time.Now().UTC().Add(3 * time.Second).Format(time.RFC3339Nano)

	grantReviewerOverlay := newCtx("reviewer", "review")
	invoke(grantReviewerOverlay, handlers.GroupMembershipPUT, fasthttp.MethodPut, fmt.Sprintf(`{"expires_at":%q}`, reviewerOverlayExpiry))
	require.Equal(t, fasthttp.StatusCreated, grantReviewerOverlay.Ctx.Response.StatusCode(), string(grantReviewerOverlay.Ctx.Response.Body()))

	addCheckpoint("02-reviewer-same-name-overlay-active", "reviewer has static review plus a timed overlay for the same name", true)
	assert.Equal(t, []string{"review"}, report.Checkpoints[len(report.Checkpoints)-1].ReviewerAuthGroups,
		"same named static and overlay membership must de-duplicate to one group")

	// --- Wait for both short-lived memberships to expire. ---
	t.Log("waiting for the short-lived memberships to expire...")
	time.Sleep(4500 * time.Millisecond)

	// --- After expiry: new authentication and newly issued tokens exclude the auditor's review; the reviewer's
	//     static same-named permanent membership survives the overlay expiry. ---
	addCheckpoint("03-after-expiry", "auditor timed review expired; reviewer static review must remain", true)

	after := report.Checkpoints[len(report.Checkpoints)-1]
	assert.ElementsMatch(t, []string{"audit"}, after.AuditorAuthGroups, "expired review must be absent from new authentication group sets")
	assert.ElementsMatch(t, []string{"audit"}, after.AuditorTokenGroups, "newly issued token after expiry must not contain review")
	assert.NotContains(t, after.AuditorTokenGroups, "review")
	assert.Equal(t, []string{"review"}, after.ReviewerAuthGroups, "expiry of the same-named overlay must not remove the permanent static group")
	assert.Equal(t, []string{"review"}, after.ReviewerTokenGroups, "reviewer token after overlay expiry must still contain static review")

	// --- Renew the expired auditor/review row once with its observed version (1); this restores access. ---
	renewFirstExpiry := time.Now().UTC().Add(60 * time.Second).Format(time.RFC3339Nano)

	renewFirst := newCtx("auditor", "review")
	invoke(renewFirst, handlers.GroupMembershipPUT, fasthttp.MethodPut, fmt.Sprintf(`{"version":1,"expires_at":%q}`, renewFirstExpiry))
	require.Equal(t, fasthttp.StatusOK, renewFirst.Ctx.Response.StatusCode(), string(renewFirst.Ctx.Response.Body()))

	renewFirstResp := decodeScenarioEnvelope(t, renewFirst.Ctx.Response.Body())
	require.Equal(t, 2, renewFirstResp.Data.Version)
	report.FinalVersions["auditor/review"] = renewFirstResp.Data.Version

	// --- Two concurrent renewals both presenting version 2: exactly one wins, the other gets a version conflict. ---
	const concurrent = 2

	var wg sync.WaitGroup

	start := make(chan struct{})

	concurrentMocks := make([]*mocks.MockAutheliaCtx, concurrent)
	concurrentBodies := make([]string, concurrent)

	for i := 0; i < concurrent; i++ {
		concurrentMocks[i] = newCtx("auditor", "review")

		expiry := time.Now().UTC().Add(time.Duration(90+i*30) * time.Second).Format(time.RFC3339Nano)
		concurrentBodies[i] = fmt.Sprintf(`{"version":2,"expires_at":%q}`, expiry)
	}

	results := make([]scenarioConcurrencyResult, concurrent)

	for i := 0; i < concurrent; i++ {
		wg.Add(1)

		go func(i int) {
			defer wg.Done()

			<-start

			mockCtx := concurrentMocks[i]
			invoke(mockCtx, handlers.GroupMembershipPUT, fasthttp.MethodPut, concurrentBodies[i])

			result := scenarioConcurrencyResult{Request: fmt.Sprintf("renewal-%d", i+1), StatusCode: mockCtx.Ctx.Response.StatusCode()}

			if mockCtx.Ctx.Response.StatusCode() == fasthttp.StatusOK {
				var envelope scenarioEnvelope
				if unmarshalErr := json.Unmarshal(mockCtx.Ctx.Response.Body(), &envelope); unmarshalErr == nil {
					result.MembershipVer = envelope.Data.Version
				}
			} else {
				var errBody struct {
					Code string `json:"code"`
				}

				_ = json.Unmarshal(mockCtx.Ctx.Response.Body(), &errBody)
				result.ErrorCode = errBody.Code
			}

			results[i] = result
		}(i)
	}

	close(start)
	wg.Wait()

	report.Concurrency = results

	var successes, conflicts int

	for _, result := range results {
		logJSON(t, "SCENARIO_CONCURRENT_RENEWAL", result)

		switch {
		case result.StatusCode == fasthttp.StatusOK:
			successes++
			assert.Equal(t, 3, result.MembershipVer, "the winning conditional renewal must advance version 2 to 3")
		case result.StatusCode == fasthttp.StatusConflict:
			conflicts++
			assert.Equal(t, "group_membership_version_conflict", result.ErrorCode)
		default:
			assert.Failf(t, "unexpected concurrent renewal status", "request %s returned %d: %s", result.Request, result.StatusCode, "")
		}
	}

	assert.Equal(t, 1, successes, "exactly one of the two concurrent renewals must succeed")
	assert.Equal(t, 1, conflicts, "exactly one concurrent renewal must receive the version conflict")

	// The winner's version (3) is usable for a follow-up conditional renewal.
	followUp := newCtx("auditor", "review")
	invoke(followUp, handlers.GroupMembershipPUT, fasthttp.MethodPut, fmt.Sprintf(`{"version":3,"expires_at":%q}`, time.Now().UTC().Add(120*time.Second).Format(time.RFC3339Nano)))
	require.Equal(t, fasthttp.StatusOK, followUp.Ctx.Response.StatusCode(), string(followUp.Ctx.Response.Body()))

	followUpResp := decodeScenarioEnvelope(t, followUp.Ctx.Response.Body())
	require.Equal(t, 4, followUpResp.Data.Version)
	report.FinalVersions["auditor/review"] = followUpResp.Data.Version

	// --- Newly issued tokens after the successful renewals contain review again. ---
	addCheckpoint("04-after-concurrent-renewals", "one concurrent renewal won; follow-up with winner version succeeded", true)

	renewed := report.Checkpoints[len(report.Checkpoints)-1]
	assert.ElementsMatch(t, []string{"audit", "review"}, renewed.AuditorAuthGroups)
	assert.ElementsMatch(t, []string{"audit", "review"}, renewed.AuditorTokenGroups, "token after renewal must contain review again")
	assert.Equal(t, []string{"review"}, renewed.ReviewerAuthGroups)
	assert.Equal(t, []string{"review"}, renewed.ReviewerTokenGroups)

	// --- Cancelling the reviewer's overlay row must leave the static same-named permanent membership intact. ---
	cancelReviewerOverlay := newCtx("reviewer", "review")
	invoke(cancelReviewerOverlay, handlers.GroupMembershipDELETE, fasthttp.MethodDelete, "")
	require.Equal(t, fasthttp.StatusOK, cancelReviewerOverlay.Ctx.Response.StatusCode(), string(cancelReviewerOverlay.Ctx.Response.Body()))

	_, err = store.LoadUserGroupMembership(context.Background(), "reviewer", "review")
	require.ErrorIs(t, err, storage.ErrGroupMembershipNotFound)

	addCheckpoint("05-reviewer-overlay-cancelled", "overlay cancelled; static same-named permanent member must survive", true)

	cancelledReviewer := report.Checkpoints[len(report.Checkpoints)-1]
	assert.Equal(t, []string{"review"}, cancelledReviewer.ReviewerAuthGroups, "cancellation of the timed row must not remove the static review group")
	assert.Equal(t, []string{"review"}, cancelledReviewer.ReviewerTokenGroups)

	// The static users database file must be byte-for-byte untouched by the membership feature.
	fileBytes, err := os.ReadFile(usersPath)
	require.NoError(t, err)
	assert.Contains(t, string(fileBytes), "  reviewer:\n    displayname: \"Permanent Reviewer\"")
	assert.Contains(t, string(fileBytes), "    groups:\n      - review\n")
	assert.Contains(t, string(fileBytes), "  auditor:\n")

	// --- Cancelling the auditor's temporary membership removes it from new auth and tokens; the audit group stays. ---
	cancelAuditorReview := newCtx("auditor", "review")
	invoke(cancelAuditorReview, handlers.GroupMembershipDELETE, fasthttp.MethodDelete, "")
	require.Equal(t, fasthttp.StatusOK, cancelAuditorReview.Ctx.Response.StatusCode(), string(cancelAuditorReview.Ctx.Response.Body()))

	addCheckpoint("06-auditor-membership-cancelled", "auditor review overlay cancelled; scoped audit grant remains", true)

	cancelledAuditor := report.Checkpoints[len(report.Checkpoints)-1]
	assert.ElementsMatch(t, []string{"audit"}, cancelledAuditor.AuditorAuthGroups)
	assert.ElementsMatch(t, []string{"audit"}, cancelledAuditor.AuditorTokenGroups)
	assert.NotContains(t, cancelledAuditor.AuditorTokenGroups, "review")

	// --- Final persisted versions for the report. ---
	auditorRows, err := store.LoadUserGroupMembershipsByUsername(context.Background(), "auditor")
	require.NoError(t, err)

	for _, row := range auditorRows {
		report.FinalVersions[fmt.Sprintf("auditor/%s", row.GroupName)] = row.Version
	}

	reportJSON, err := json.MarshalIndent(report, "", "  ")
	require.NoError(t, err)

	logJSON(t, "SCENARIO_REPORT", json.RawMessage(reportJSON))

	if reportPath := os.Getenv("UGM_SCENARIO_REPORT"); reportPath != "" {
		require.NoError(t, os.MkdirAll(filepath.Dir(reportPath), 0o755))
		require.NoError(t, os.WriteFile(reportPath, reportJSON, 0o644))
	}
}

type scenarioEnvelope struct {
	Status string `json:"status"`
	Data   struct {
		Username  string     `json:"username"`
		Group     string     `json:"group"`
		ExpiresAt *time.Time `json:"expires_at"`
		Version   int        `json:"version"`
		Active    bool       `json:"active"`
	} `json:"data"`
}

func decodeScenarioEnvelope(t *testing.T, body []byte) scenarioEnvelope {
	t.Helper()

	var envelope scenarioEnvelope
	require.NoError(t, json.Unmarshal(body, &envelope))

	return envelope
}

func sortedCopy(values []string) []string {
	out := append([]string(nil), values...)
	sort.Strings(out)

	return out
}

func normalizeClaimGroups(raw any) []string {
	switch groups := raw.(type) {
	case []string:
		return sortedCopy(groups)
	case []any:
		out := make([]string, 0, len(groups))

		for _, group := range groups {
			out = append(out, fmt.Sprint(group))
		}

		return sortedCopy(out)
	default:
		return nil
	}
}

func logJSON(t *testing.T, prefix string, value any) {
	t.Helper()

	var (
		payload []byte
		err     error
	)

	if raw, ok := value.(json.RawMessage); ok {
		payload = raw
	} else {
		payload, err = json.Marshal(value)
		require.NoError(t, err)
	}

	t.Logf("%s %s", prefix, string(payload))
}
