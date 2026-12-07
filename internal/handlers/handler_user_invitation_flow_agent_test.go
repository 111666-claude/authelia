// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"

	"github.com/authelia/authelia/v4/internal/authentication"
	"github.com/authelia/authelia/v4/internal/clock"
	"github.com/authelia/authelia/v4/internal/configuration/schema"
	"github.com/authelia/authelia/v4/internal/middlewares"
	"github.com/authelia/authelia/v4/internal/model"
	"github.com/authelia/authelia/v4/internal/notification"
	"github.com/authelia/authelia/v4/internal/random"
	"github.com/authelia/authelia/v4/internal/storage"
	"github.com/authelia/authelia/v4/internal/templates"
)

// invitationFlowFixedTime is the frozen instant shared by every clock-dependent assertion in the flow tests.
var invitationFlowFixedTime = time.Date(2026, time.December, 8, 12, 0, 0, 0, time.UTC)

// invitationFlowMail captures invitation emails sent by the handler.
type invitationFlowMail struct {
	recipient mail.Address
	subject   string
	values    templates.EmailIdentityVerificationJWTValues
}

// invitationFlowNotifier is an in-memory Notifier which records invitation emails and can be forced to fail.
type invitationFlowNotifier struct {
	mu    sync.Mutex
	mails []invitationFlowMail
	fail  bool
	err   error
}

func (n *invitationFlowNotifier) Send(_ context.Context, recipient mail.Address, subject string, _ *templates.EmailTemplate, data any) error {
	n.mu.Lock()
	defer n.mu.Unlock()

	if n.fail {
		if n.err != nil {
			return n.err
		}

		return errors.New("invitation flow: simulated SMTP failure")
	}

	values, ok := data.(templates.EmailIdentityVerificationJWTValues)
	if !ok {
		return errors.New("invitation flow: unexpected email template data type")
	}

	n.mails = append(n.mails, invitationFlowMail{recipient: recipient, subject: subject, values: values})

	return nil
}

func (n *invitationFlowNotifier) StartupCheck() error { return nil }

func (n *invitationFlowNotifier) snapshot() []invitationFlowMail {
	n.mu.Lock()
	defer n.mu.Unlock()

	return append([]invitationFlowMail(nil), n.mails...)
}

func (n *invitationFlowNotifier) setFail(fail bool) {
	n.mu.Lock()
	defer n.mu.Unlock()

	n.fail = fail
}

var _ notification.Notifier = (*invitationFlowNotifier)(nil)

// invitationFlowHarness wires real file authentication and SQLite storage components with a frozen clock and a
// capturing notifier so the invitation lifecycle can be exercised end to end through the handlers.
type invitationFlowHarness struct {
	t            *testing.T
	cfg          schema.Configuration
	providers    middlewares.Providers
	store        storage.Provider
	fileProvider *authentication.FileUserProvider
	notifier     *invitationFlowNotifier
	clock        *clock.Fixed
	usersPath    string
	dbPath       string
}

func newInvitationFlowHarness(t *testing.T, lifespan time.Duration) *invitationFlowHarness {
	t.Helper()

	dir := t.TempDir()

	usersPath := filepath.Join(dir, "users.yml")
	// Seed a valid database with one fixture user; the invitation scenarios create their own users.
	seedUsersYAML := "users:\n" +
		"  john:\n" +
		"    displayname: John\n" +
		"    password: \"$argon2id$v=19$m=32768,t=1,p=8$eUhVT1dQa082YVk2VUhDMQ$E8QI4jHbUBt3EdsU1NFDu4Bq5jObKNx7nBKSn1EYQxk\"\n" +
		"    email: john@example.com\n"
	require.NoError(t, os.WriteFile(usersPath, []byte(seedUsersYAML), 0o600))

	dbPath := filepath.Join(dir, "authelia.sqlite3")

	fileConfig := &schema.AuthenticationBackendFile{Path: usersPath}
	fileConfig.Password = schema.DefaultPasswordConfig

	fileProvider := authentication.NewFileUserProvider(fileConfig)
	require.NoError(t, fileProvider.StartupCheck())

	storageConfig := &schema.Configuration{
		Storage: schema.Storage{
			EncryptionKey: "invitation-flow-test-encryption-key-0123456789abcdef",
			Local:         &schema.StorageLocal{Path: dbPath},
		},
	}

	store, err := storage.NewProvider(storageConfig, nil)
	require.NoError(t, err)
	require.NotNil(t, store)

	migrator, ok := store.(interface {
		SchemaMigrate(ctx context.Context, up bool, version int) error
	})
	require.True(t, ok, "SQLite provider must expose SchemaMigrate")
	require.NoError(t, migrator.SchemaMigrate(context.Background(), true, storage.SchemaLatest))

	fixedClock := clock.NewFixed(invitationFlowFixedTime)

	cfg := schema.Configuration{}
	cfg.Administration.Enabled = true
	cfg.Administration.EnableUserManagement = true
	cfg.Administration.AdminGroup = "authelia-admin"
	cfg.Administration.Invitation.Lifespan = lifespan
	cfg.IdentityValidation.ResetPassword.JWTSecret = "invitation-flow-jwt-secret"
	cfg.IdentityValidation.ResetPassword.JWTAlgorithm = "HS256"
	cfg.Session.Cookies = []schema.SessionCookie{
		{
			SessionCookieCommon: schema.SessionCookieCommon{
				Name:       "authelia_session",
				RememberMe: schema.DefaultSessionConfiguration.RememberMe,
				Expiration: schema.DefaultSessionConfiguration.Expiration,
			},
			Domain:                "example.com",
			DefaultRedirectionURL: mustParseInvitationFlowURL("https://www.example.com"),
			AutheliaURL:           mustParseInvitationFlowURL("https://login.example.com:8080"),
		},
	}

	templatesProvider, err := templates.New(templates.Config{})
	require.NoError(t, err)

	notifier := &invitationFlowNotifier{}

	providers := middlewares.Providers{
		UserProvider:    fileProvider,
		StorageProvider: store,
		Notifier:        notifier,
		Templates:       templatesProvider,
		PasswordPolicy:  middlewares.NewPasswordPolicyProvider(schema.PasswordPolicy{}),
		Clock:           fixedClock,
		Random:          random.New(),
	}

	return &invitationFlowHarness{
		t:            t,
		cfg:          cfg,
		providers:    providers,
		store:        store,
		fileProvider: fileProvider,
		notifier:     notifier,
		clock:        fixedClock,
		usersPath:    usersPath,
		dbPath:       dbPath,
	}
}

func mustParseInvitationFlowURL(raw string) *url.URL {
	parsed, err := url.Parse(raw)
	if err != nil {
		panic(err)
	}

	return parsed
}

// newContext builds an AutheliaCtx with the portal issuer headers and the given JSON body. Every call gets a fresh
// fasthttp request context initialized like a server context so real storage drivers can use it as a context.Context.
func (h *invitationFlowHarness) newContext(body string) *middlewares.AutheliaCtx {
	requestCtx := &fasthttp.RequestCtx{}
	requestCtx.Init(&fasthttp.Request{}, nil, nil)

	requestCtx.Request.Header.Set(fasthttp.HeaderXForwardedProto, "https")
	requestCtx.Request.Header.Set(fasthttp.HeaderXForwardedHost, "login.example.com:8080")
	requestCtx.Request.Header.Set(fasthttp.HeaderContentType, "application/json")
	requestCtx.Request.SetBodyString(body)

	return middlewares.NewAutheliaCtx(requestCtx, h.cfg, h.providers)
}

func (h *invitationFlowHarness) newContextWithPathValue(key, value string) *middlewares.AutheliaCtx {
	ctx := h.newContext("")
	ctx.SetUserValue(key, value)

	return ctx
}

func invitationFlowTokenFromMail(t *testing.T, mail invitationFlowMail) string {
	t.Helper()

	link, err := url.Parse(mail.values.LinkURL)
	require.NoError(t, err)

	token := link.Query().Get("token")
	require.NotEmpty(t, token)

	assert.Equal(t, "/invitation/accept", link.Path)

	return token
}

func invitationFlowBodyCode(t *testing.T, body []byte) string {
	t.Helper()

	var response struct {
		Status string `json:"status"`
		Code   string `json:"code"`
	}

	require.NoError(t, json.Unmarshal(body, &response))

	return response.Code
}

func invitationFlowBodyCodeSafe(body []byte) string {
	var response struct {
		Code string `json:"code"`
	}

	_ = json.Unmarshal(body, &response)

	return response.Code
}

func invitationFlowLoadLatest(t *testing.T, h *invitationFlowHarness, username string) *model.UserInvitation {
	t.Helper()

	invitation, err := h.store.LoadLatestUserInvitationByUsername(context.Background(), username)
	require.NoError(t, err)

	return invitation
}

// TestUserInvitationFlowHappyPathAndDirectCompatibility exercises the full invitation lifecycle through the existing
// POST /api/admin/users invitation mode and verifies the activated account accepts the chosen password.
func TestUserInvitationFlowHappyPathAndDirectCompatibility(t *testing.T) {
	h := newInvitationFlowHarness(t, time.Hour)

	// The legacy create endpoint gains an optional invitation mode marker.
	createCtx := h.newContext(`{"username":"inviteduser","display_name":"Invited User","mail":"invited@example.com","invite":true}`)
	NewUserPOST(createCtx)

	assert.Equal(t, fasthttp.StatusCreated, createCtx.Response.StatusCode())
	assert.Equal(t, `{"status":"OK"}`, string(createCtx.Response.Body()))

	mails := h.notifier.snapshot()
	require.Len(t, mails, 1)
	assert.Equal(t, "invited@example.com", mails[0].recipient.Address)
	assert.Equal(t, invitationSubject, mails[0].subject)

	token := invitationFlowTokenFromMail(t, mails[0])

	// The pending account must not accept the recipient's chosen password before activation.
	valid, err := h.fileProvider.CheckUserPassword("inviteduser", "Invited-Strong-Pass-2026!")
	require.NoError(t, err)
	assert.False(t, valid, "the pending account must not authenticate with a password that has not been set")

	existing, err := h.fileProvider.GetUser("inviteduser")
	require.NoError(t, err)
	require.NotNil(t, existing)
	assert.Equal(t, "Invited User", existing.DisplayName)

	// The verify endpoint lets the recipient confirm the identity bound to the token.
	verifyCtx := h.newContext(`{"token":"` + token + `"}`)
	InvitationVerifyPOST(verifyCtx)

	assert.Equal(t, fasthttp.StatusOK, verifyCtx.Response.StatusCode())
	assert.Contains(t, string(verifyCtx.Response.Body()), `"username":"inviteduser"`)
	assert.Contains(t, string(verifyCtx.Response.Body()), `"email":"invited@example.com"`)
	assert.Contains(t, string(verifyCtx.Response.Body()), `"status":"pending"`)

	// Accept with a compliant password.
	acceptCtx := h.newContext(`{"token":"` + token + `","password":"Invited-Strong-Pass-2026!"}`)
	InvitationAcceptPOST(acceptCtx)

	assert.Equal(t, fasthttp.StatusOK, acceptCtx.Response.StatusCode(), string(acceptCtx.Response.Body()))
	assert.Equal(t, `{"status":"OK"}`, string(acceptCtx.Response.Body()))

	// The chosen password now authenticates the activated account.
	valid, err = h.fileProvider.CheckUserPassword("inviteduser", "Invited-Strong-Pass-2026!")
	require.NoError(t, err)
	assert.True(t, valid, "the activated account must authenticate with the password set during acceptance")

	invitation := invitationFlowLoadLatest(t, h, "inviteduser")
	assert.Equal(t, model.UserInvitationStatusAccepted, invitation.Status(h.clock.Now()))
	assert.True(t, invitation.AcceptedAt.Valid)

	// A repeated acceptance with the same one-time token cannot activate a second time.
	repeatCtx := h.newContext(`{"token":"` + token + `","password":"Invited-Strong-Pass-2026!"}`)
	InvitationAcceptPOST(repeatCtx)

	assert.Equal(t, fasthttp.StatusConflict, repeatCtx.Response.StatusCode())
	assert.Equal(t, middlewares.ErrorMessageInvitationAlreadyAccepted.Code, invitationFlowBodyCode(t, repeatCtx.Response.Body()))

	// The old direct creation path (password supplied up front, no invitation marker) remains fully compatible.
	directCtx := h.newContext(`{"username":"directuser","password":"Direct-Strong-Pass-2026!","display_name":"Direct User","mail":"direct@example.com"}`)
	NewUserPOST(directCtx)

	assert.Equal(t, fasthttp.StatusCreated, directCtx.Response.StatusCode(), string(directCtx.Response.Body()))
	assert.Equal(t, `{"status":"OK"}`, string(directCtx.Response.Body()))

	valid, err = h.fileProvider.CheckUserPassword("directuser", "Direct-Strong-Pass-2026!")
	require.NoError(t, err)
	assert.True(t, valid)

	assert.Empty(t, h.notifier.snapshot()[1:], "the direct path must not send an invitation email")
}

// TestUserInvitationFlowExpiredTokenWithFrozenClock freezes the clock, lets the short-lived token expire, advances the
// clock, and verifies the expired token cannot activate the account and the invitation record reflects expiry.
func TestUserInvitationFlowExpiredTokenWithFrozenClock(t *testing.T) {
	h := newInvitationFlowHarness(t, time.Minute)

	createCtx := h.newContext(`{"username":"expireduser","display_name":"Expired User","mail":"expired@example.com"}`)
	UserInvitationCreatePOST(createCtx)

	assert.Equal(t, fasthttp.StatusCreated, createCtx.Response.StatusCode(), string(createCtx.Response.Body()))

	mails := h.notifier.snapshot()
	require.Len(t, mails, 1)

	token := invitationFlowTokenFromMail(t, mails[0])

	// Advance the frozen clock beyond the one minute lifespan.
	h.clock.Set(invitationFlowFixedTime.Add(2 * time.Minute))

	acceptCtx := h.newContext(`{"token":"` + token + `","password":"Expired-Strong-Pass-2026!"}`)
	InvitationAcceptPOST(acceptCtx)

	assert.Equal(t, fasthttp.StatusBadRequest, acceptCtx.Response.StatusCode())
	assert.Equal(t, middlewares.ErrorMessageInvitationTokenExpired.Code, invitationFlowBodyCode(t, acceptCtx.Response.Body()))

	verifyCtx := h.newContext(`{"token":"` + token + `"}`)
	InvitationVerifyPOST(verifyCtx)

	assert.Equal(t, fasthttp.StatusBadRequest, verifyCtx.Response.StatusCode())
	assert.Equal(t, middlewares.ErrorMessageInvitationTokenExpired.Code, invitationFlowBodyCode(t, verifyCtx.Response.Body()))

	// The account is still pending: the intended password was never set and login fails.
	valid, err := h.fileProvider.CheckUserPassword("expireduser", "Expired-Strong-Pass-2026!")
	require.NoError(t, err)
	assert.False(t, valid)

	invitation := invitationFlowLoadLatest(t, h, "expireduser")
	assert.Equal(t, model.UserInvitationStatusExpired, invitation.Status(h.clock.Now()))
	assert.False(t, invitation.AcceptedAt.Valid)
	assert.False(t, invitation.RevokedAt.Valid)
}

// TestUserInvitationFlowConcurrentAccepts fires many simultaneous accepts of the same token and asserts exactly one
// activation succeeds. Run under -race for the concurrency check.
func TestUserInvitationFlowConcurrentAccepts(t *testing.T) {
	h := newInvitationFlowHarness(t, time.Hour)

	createCtx := h.newContext(`{"username":"raceuser","display_name":"Race User","mail":"race@example.com"}`)
	UserInvitationCreatePOST(createCtx)

	assert.Equal(t, fasthttp.StatusCreated, createCtx.Response.StatusCode(), string(createCtx.Response.Body()))

	mails := h.notifier.snapshot()
	require.Len(t, mails, 1)

	token := invitationFlowTokenFromMail(t, mails[0])
	password := "Race-Strong-Pass-2026!"

	const workers = 8

	start := make(chan struct{})

	var wg sync.WaitGroup

	results := make([]struct {
		status int
		body   []byte
	}, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)

		go func(i int) {
			defer wg.Done()

			<-start

			ctx := h.newContext(`{"token":"` + token + `","password":"` + password + `"}`)
			InvitationAcceptPOST(ctx)

			results[i] = struct {
				status int
				body   []byte
			}{status: ctx.Response.StatusCode(), body: append([]byte(nil), ctx.Response.Body()...)}
		}(i)
	}

	close(start)
	wg.Wait()

	successes := 0

	for i, result := range results {
		code := invitationFlowBodyCodeSafe(result.body)

		if result.status == fasthttp.StatusOK && code == "" {
			successes++
		} else {
			assert.Equal(t, fasthttp.StatusConflict, result.status, "worker %d got unexpected status %d body %s", i, result.status, string(result.body))
			assert.Equal(t, middlewares.ErrorMessageInvitationAlreadyAccepted.Code, code, "worker %d", i)
		}
	}

	assert.Equal(t, 1, successes, "exactly one concurrent accept must activate the invitation")

	valid, err := h.fileProvider.CheckUserPassword("raceuser", password)
	require.NoError(t, err)
	assert.True(t, valid, "the winning accept must have set the chosen password")

	invitation := invitationFlowLoadLatest(t, h, "raceuser")
	assert.Equal(t, model.UserInvitationStatusAccepted, invitation.Status(h.clock.Now()))
	assert.True(t, invitation.AcceptedAt.Valid)

	// A final sequential accept after the race is rejected as a duplicate.
	repeatCtx := h.newContext(`{"token":"` + token + `","password":"` + password + `"}`)
	InvitationAcceptPOST(repeatCtx)

	assert.Equal(t, fasthttp.StatusConflict, repeatCtx.Response.StatusCode())
	assert.Equal(t, middlewares.ErrorMessageInvitationAlreadyAccepted.Code, invitationFlowBodyCode(t, repeatCtx.Response.Body()))
}

// TestUserInvitationFlowRevocation verifies an admin revocation blocks acceptance and is itself idempotent in its
// rejection semantics.
func TestUserInvitationFlowRevocation(t *testing.T) {
	h := newInvitationFlowHarness(t, time.Hour)

	createCtx := h.newContext(`{"username":"revokeuser","display_name":"Revoke User","mail":"revoke@example.com"}`)
	UserInvitationCreatePOST(createCtx)

	assert.Equal(t, fasthttp.StatusCreated, createCtx.Response.StatusCode(), string(createCtx.Response.Body()))

	invitation := invitationFlowLoadLatest(t, h, "revokeuser")
	token := invitationFlowTokenFromMail(t, h.notifier.snapshot()[0])

	revokeCtx := h.newContextWithPathValue("jti", invitation.JTI.String())
	UserInvitationRevokePOST(revokeCtx)

	assert.Equal(t, fasthttp.StatusOK, revokeCtx.Response.StatusCode(), string(revokeCtx.Response.Body()))
	assert.Equal(t, `{"status":"OK"}`, string(revokeCtx.Response.Body()))

	// Acceptance of a revoked token is refused.
	acceptCtx := h.newContext(`{"token":"` + token + `","password":"Revoke-Strong-Pass-2026!"}`)
	InvitationAcceptPOST(acceptCtx)

	assert.Equal(t, fasthttp.StatusConflict, acceptCtx.Response.StatusCode())
	assert.Equal(t, middlewares.ErrorMessageInvitationRevoked.Code, invitationFlowBodyCode(t, acceptCtx.Response.Body()))

	valid, err := h.fileProvider.CheckUserPassword("revokeuser", "Revoke-Strong-Pass-2026!")
	require.NoError(t, err)
	assert.False(t, valid)

	reloaded := invitationFlowLoadLatest(t, h, "revokeuser")
	assert.Equal(t, model.UserInvitationStatusRevoked, reloaded.Status(h.clock.Now()))
	assert.True(t, reloaded.RevokedAt.Valid)

	// Revoking again reports the terminal state as a conflict rather than succeeding twice.
	againCtx := h.newContextWithPathValue("jti", invitation.JTI.String())
	UserInvitationRevokePOST(againCtx)

	assert.Equal(t, fasthttp.StatusConflict, againCtx.Response.StatusCode())
	assert.Equal(t, middlewares.ErrorMessageInvitationRevoked.Code, invitationFlowBodyCode(t, againCtx.Response.Body()))

	// The username-addressed revocation route works for a second invitation.
	create2Ctx := h.newContext(`{"username":"revokebyuser","display_name":"Revoke By User","mail":"revokebyuser@example.com"}`)
	UserInvitationCreatePOST(create2Ctx)

	assert.Equal(t, fasthttp.StatusCreated, create2Ctx.Response.StatusCode(), string(create2Ctx.Response.Body()))

	userRevokeCtx := h.newContextWithPathValue("username", "revokebyuser")
	UserInvitationRevokeByUserDELETE(userRevokeCtx)

	assert.Equal(t, fasthttp.StatusOK, userRevokeCtx.Response.StatusCode(), string(userRevokeCtx.Response.Body()))

	second := invitationFlowLoadLatest(t, h, "revokebyuser")
	assert.Equal(t, model.UserInvitationStatusRevoked, second.Status(h.clock.Now()))
}

// TestUserInvitationFlowEmailFailureRollback verifies that a failed invitation email removes the pending account and
// token record, leaving no usable half-finished account, and that the username can subsequently be invited again.
func TestUserInvitationFlowEmailFailureRollback(t *testing.T) {
	h := newInvitationFlowHarness(t, time.Hour)

	h.notifier.setFail(true)

	failedCtx := h.newContext(`{"username":"mailfailuser","display_name":"Mail Fail User","mail":"mailfail@example.com"}`)
	UserInvitationCreatePOST(failedCtx)

	assert.Equal(t, fasthttp.StatusInternalServerError, failedCtx.Response.StatusCode())
	assert.Equal(t, middlewares.ErrorMessageUserInvitationEmailFailed.Code, invitationFlowBodyCode(t, failedCtx.Response.Body()))

	// The pending account must have been rolled back from the authentication backend.
	_, err := h.fileProvider.GetUser("mailfailuser")
	require.Error(t, err)
	assert.True(t, errors.Is(err, authentication.ErrUserNotFound), "expected ErrUserNotFound, got %v", err)

	valid, passwordErr := h.fileProvider.CheckUserPassword("mailfailuser", "Anything-Strong-2026!")
	assert.False(t, valid)
	require.Error(t, passwordErr)

	// The invitation record must also be gone.
	_, err = h.store.LoadLatestUserInvitationByUsername(context.Background(), "mailfailuser")
	require.Error(t, err)

	invitations, err := h.store.LoadUserInvitations(context.Background(), 0)
	require.NoError(t, err)
	assert.Empty(t, invitations)

	// The users database file must not contain the rolled-back username.
	contents, readErr := os.ReadFile(h.usersPath)
	require.NoError(t, readErr)
	assert.NotContains(t, string(contents), "mailfailuser")

	// Once email delivery works again the same username can be invited and the flow completes.
	h.notifier.setFail(false)

	retryCtx := h.newContext(`{"username":"mailfailuser","display_name":"Mail Fail User","mail":"mailfail@example.com"}`)
	UserInvitationCreatePOST(retryCtx)

	assert.Equal(t, fasthttp.StatusCreated, retryCtx.Response.StatusCode(), string(retryCtx.Response.Body()))

	mails := h.notifier.snapshot()
	require.Len(t, mails, 1)

	token := invitationFlowTokenFromMail(t, mails[0])

	acceptCtx := h.newContext(`{"token":"` + token + `","password":"MailFail-Strong-Pass-2026!"}`)
	InvitationAcceptPOST(acceptCtx)

	assert.Equal(t, fasthttp.StatusOK, acceptCtx.Response.StatusCode(), string(acceptCtx.Response.Body()))

	valid, err = h.fileProvider.CheckUserPassword("mailfailuser", "MailFail-Strong-Pass-2026!")
	require.NoError(t, err)
	assert.True(t, valid)
}

// TestUserInvitationFlowDuplicatePendingAndReinvite verifies a second invitation for a user with a pending
// invitation is refused, while a revoked or expired invitation allows a fresh invitation and activation.
func TestUserInvitationFlowDuplicatePendingAndReinvite(t *testing.T) {
	h := newInvitationFlowHarness(t, time.Hour)

	firstCreate := h.newContext(`{"username":"dupuser","display_name":"Dup User","mail":"dup@example.com"}`)
	UserInvitationCreatePOST(firstCreate)

	assert.Equal(t, fasthttp.StatusCreated, firstCreate.Response.StatusCode(), string(firstCreate.Response.Body()))

	firstMail := h.notifier.snapshot()[0]
	firstToken := invitationFlowTokenFromMail(t, firstMail)
	firstInvitation := invitationFlowLoadLatest(t, h, "dupuser")

	// A duplicate creation while the first invitation is still pending is a conflict.
	dupCreate := h.newContext(`{"username":"dupuser","display_name":"Dup User","mail":"dup@example.com"}`)
	UserInvitationCreatePOST(dupCreate)

	assert.Equal(t, fasthttp.StatusConflict, dupCreate.Response.StatusCode())
	assert.Equal(t, middlewares.ErrorMessageUserInvitationAlreadyPending.Code, invitationFlowBodyCode(t, dupCreate.Response.Body()))

	// An administrator revokes the pending invitation.
	revokeCtx := h.newContextWithPathValue("jti", firstInvitation.JTI.String())
	UserInvitationRevokePOST(revokeCtx)

	assert.Equal(t, fasthttp.StatusOK, revokeCtx.Response.StatusCode(), string(revokeCtx.Response.Body()))

	// The revoked token cannot activate the account.
	oldAccept := h.newContext(`{"token":"` + firstToken + `","password":"Dup-Strong-Pass-2026!"}`)
	InvitationAcceptPOST(oldAccept)

	assert.Equal(t, fasthttp.StatusConflict, oldAccept.Response.StatusCode())
	assert.Equal(t, middlewares.ErrorMessageInvitationRevoked.Code, invitationFlowBodyCode(t, oldAccept.Response.Body()))

	// Re-inviting after revocation issues a fresh token and rotates the provisional password.
	reCreate := h.newContext(`{"username":"dupuser","display_name":"Dup User","mail":"dup@example.com"}`)
	UserInvitationCreatePOST(reCreate)

	assert.Equal(t, fasthttp.StatusCreated, reCreate.Response.StatusCode(), string(reCreate.Response.Body()))

	mails := h.notifier.snapshot()
	require.Len(t, mails, 2)

	secondToken := invitationFlowTokenFromMail(t, mails[1])
	assert.NotEqual(t, firstToken, secondToken)

	accept := h.newContext(`{"token":"` + secondToken + `","password":"Dup-New-Strong-Pass-2026!"}`)
	InvitationAcceptPOST(accept)

	assert.Equal(t, fasthttp.StatusOK, accept.Response.StatusCode(), string(accept.Response.Body()))

	valid, err := h.fileProvider.CheckUserPassword("dupuser", "Dup-New-Strong-Pass-2026!")
	require.NoError(t, err)
	assert.True(t, valid)

	// Re-invitation after expiry with a frozen clock: the expired invite is superseded by a fresh valid token.
	expH := newInvitationFlowHarness(t, time.Minute)

	expCreate := expH.newContext(`{"username":"expdup","display_name":"Exp Dup","mail":"expdup@example.com"}`)
	UserInvitationCreatePOST(expCreate)

	assert.Equal(t, fasthttp.StatusCreated, expCreate.Response.StatusCode())

	expH.clock.Set(invitationFlowFixedTime.Add(2 * time.Minute))

	reExpCreate := expH.newContext(`{"username":"expdup","display_name":"Exp Dup","mail":"expdup@example.com"}`)
	UserInvitationCreatePOST(reExpCreate)

	assert.Equal(t, fasthttp.StatusCreated, reExpCreate.Response.StatusCode(), string(reExpCreate.Response.Body()))

	expMails := expH.notifier.snapshot()
	require.Len(t, expMails, 2)

	newToken := invitationFlowTokenFromMail(t, expMails[1])

	acceptNew := expH.newContext(`{"token":"` + newToken + `","password":"ExpDup-Strong-Pass-2026!"}`)
	InvitationAcceptPOST(acceptNew)

	assert.Equal(t, fasthttp.StatusOK, acceptNew.Response.StatusCode(), string(acceptNew.Response.Body()))

	valid, err = expH.fileProvider.CheckUserPassword("expdup", "ExpDup-Strong-Pass-2026!")
	require.NoError(t, err)
	assert.True(t, valid)
}

// TestUserInvitationFlowListAndUnknownToken checks the administrative list response shape and the verify endpoint
// for an unknown token.
func TestUserInvitationFlowListAndUnknownToken(t *testing.T) {
	h := newInvitationFlowHarness(t, time.Hour)

	createCtx := h.newContext(`{"username":"listuser","display_name":"List User","mail":"list@example.com"}`)
	UserInvitationCreatePOST(createCtx)

	assert.Equal(t, fasthttp.StatusCreated, createCtx.Response.StatusCode())

	listCtx := h.newContext(``)
	UserInvitationListGET(listCtx)

	assert.Equal(t, fasthttp.StatusOK, listCtx.Response.StatusCode())

	var listResponse struct {
		Status string `json:"status"`
		Data   struct {
			Invitations []UserInvitationResponse `json:"invitations"`
		} `json:"data"`
	}

	require.NoError(t, json.Unmarshal(listCtx.Response.Body(), &listResponse))
	assert.Equal(t, "OK", listResponse.Status)
	require.Len(t, listResponse.Data.Invitations, 1)
	assert.Equal(t, "listuser", listResponse.Data.Invitations[0].Username)
	assert.Equal(t, "list@example.com", listResponse.Data.Invitations[0].Email)
	assert.Equal(t, model.UserInvitationStatusPending, listResponse.Data.Invitations[0].Status)
	assert.NotEmpty(t, listResponse.Data.Invitations[0].JTI)

	unknownCtx := h.newContext(`{"token":"not-a-real-token"}`)
	InvitationVerifyPOST(unknownCtx)

	assert.Equal(t, fasthttp.StatusBadRequest, unknownCtx.Response.StatusCode())
	assert.Equal(t, middlewares.ErrorMessageInvitationTokenInvalid.Code, invitationFlowBodyCode(t, unknownCtx.Response.Body()))
}
