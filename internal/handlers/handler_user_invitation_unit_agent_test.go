// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"database/sql"
	"net/mail"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
	"go.uber.org/mock/gomock"

	"github.com/authelia/authelia/v4/internal/authentication"
	"github.com/authelia/authelia/v4/internal/configuration/schema"
	"github.com/authelia/authelia/v4/internal/middlewares"
	"github.com/authelia/authelia/v4/internal/mocks"
	"github.com/authelia/authelia/v4/internal/model"
	"github.com/authelia/authelia/v4/internal/templates"
)

// newInvitationUnitMockCtx builds a MockAutheliaCtx configured with the invitation JWT secret and a permissive
// password policy, with an authenticated admin session for audit fields.
func newInvitationUnitMockCtx(t *testing.T) *mocks.MockAutheliaCtx {
	t.Helper()

	mock := mocks.NewMockAutheliaCtx(t)
	mock.Ctx.Configuration.IdentityValidation.ResetPassword.JWTSecret = "invitation-unit-secret"
	mock.Ctx.Configuration.IdentityValidation.ResetPassword.JWTAlgorithm = "HS256"
	mock.Ctx.Providers.PasswordPolicy = middlewares.NewPasswordPolicyProvider(schema.PasswordPolicy{})

	userSession, err := mock.Ctx.GetSession()
	require.NoError(t, err)

	userSession.Username = "admin"
	userSession.AuthenticationMethodRefs.UsernameAndPassword = true

	require.NoError(t, mock.Ctx.SaveSession(&userSession))

	return mock
}

func invitationUnitToken(t *testing.T, secret, jti, username, action string, issuedAt, expiresAt time.Time) string {
	t.Helper()

	claims := &model.IdentityVerificationClaim{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        jti,
			Issuer:    "https://login.example.com:8080",
			IssuedAt:  jwt.NewNumericDate(issuedAt),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
		Action:   action,
		Username: username,
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	signed, err := token.SignedString([]byte(secret))
	require.NoError(t, err)

	return signed
}

// TestAgentUserInvitationCreateWithMocks verifies the dedicated create endpoint persists the invitation, mints a
// UserInvitation action token, and emails the identity-verification template with the accept link.
func TestAgentUserInvitationCreateWithMocks(t *testing.T) {
	mock := newInvitationUnitMockCtx(t)
	defer mock.Close()

	mock.Ctx.Request.SetBodyString(`{"username":"john","display_name":"John Doe","mail":"john@example.com"}`)

	mock.UserProviderMock.EXPECT().ValidateUserData(gomock.Any()).Return(nil)
	mock.UserProviderMock.EXPECT().GetUser("john").Return(nil, authentication.ErrUserNotFound)
	mock.UserProviderMock.EXPECT().AddUser(gomock.Any()).Return(nil)
	mock.UserProviderMock.EXPECT().GetUser("john").Return(&authentication.UserDetailsExtended{
		UserDetails: &authentication.UserDetails{Username: "john", DisplayName: "John Doe", Emails: []string{"john@example.com"}},
	}, nil)
	mock.StorageMock.EXPECT().CreateNewUserMetadata(mock.Ctx, "john").Return(nil)

	var stored model.UserInvitation

	mock.StorageMock.EXPECT().SaveUserInvitation(mock.Ctx, gomock.Any()).DoAndReturn(
		func(_ context.Context, invitation model.UserInvitation) error {
			stored = invitation

			return nil
		},
	)

	mock.NotifierMock.EXPECT().Send(gomock.Eq(mock.Ctx), gomock.Any(), gomock.Eq(invitationSubject), gomock.Any(), gomock.Any()).
		DoAndReturn(func(_ context.Context, to mail.Address, _ string, _ any, data any) error {
			assert.Equal(t, "john@example.com", to.Address)

			values, ok := data.(templates.EmailIdentityVerificationJWTValues)
			require.True(t, ok)

			link, err := url.Parse(values.LinkURL)
			require.NoError(t, err)
			assert.Equal(t, "/invitation/accept", link.Path)

			token := link.Query().Get("token")
			require.NotEmpty(t, token)

			claims := &model.IdentityVerificationClaim{}

			_, err = jwt.ParseWithClaims(token, claims, func(_ *jwt.Token) (any, error) {
				return []byte("invitation-unit-secret"), nil
			}, jwt.WithoutClaimsValidation())
			require.NoError(t, err)

			assert.Equal(t, ActionUserInvitation, claims.Action)
			assert.Equal(t, "john", claims.Username)
			assert.Equal(t, stored.JTI.String(), claims.ID)

			return nil
		})

	UserInvitationCreatePOST(mock.Ctx)

	assert.Equal(t, fasthttp.StatusCreated, mock.Ctx.Response.StatusCode())
	assert.Equal(t, `{"status":"OK"}`, string(mock.Ctx.Response.Body()))

	assert.Equal(t, "john", stored.Username)
	assert.Equal(t, "john@example.com", stored.Email)
	assert.Equal(t, "admin", stored.CreatedBy)
	assert.True(t, stored.ExpiresAt.After(stored.CreatedAt))
}

// TestAgentInvitationAcceptExpiredToken maps an expired JWT to the stable expired code without touching storage.
func TestAgentInvitationAcceptExpiredToken(t *testing.T) {
	mock := newInvitationUnitMockCtx(t)
	defer mock.Close()

	now := time.Now()
	token := invitationUnitToken(t, "invitation-unit-secret", uuid.NewString(), "john", ActionUserInvitation,
		now.Add(-2*time.Hour), now.Add(-time.Hour))

	mock.Ctx.Request.SetBodyString(`{"token":"` + token + `","password":"Strong-Pass-2026!"}`)

	InvitationAcceptPOST(mock.Ctx)

	assert.Equal(t, fasthttp.StatusBadRequest, mock.Ctx.Response.StatusCode())
	assert.Equal(t, `{"status":"KO","code":"invitation_token_expired","message":"The invitation has expired and can no longer be accepted."}`,
		string(mock.Ctx.Response.Body()))
}

// TestAgentInvitationAcceptAlreadyAccepted maps a stored accepted invitation to the conflict code.
func TestAgentInvitationAcceptAlreadyAccepted(t *testing.T) {
	mock := newInvitationUnitMockCtx(t)
	defer mock.Close()

	jti := uuid.New()
	now := time.Now()

	token := invitationUnitToken(t, "invitation-unit-secret", jti.String(), "john", ActionUserInvitation,
		now.Add(-time.Minute), now.Add(time.Hour))

	mock.Ctx.Request.SetBodyString(`{"token":"` + token + `","password":"Strong-Pass-2026!"}`)

	mock.StorageMock.EXPECT().LoadUserInvitation(mock.Ctx, jti.String()).Return(&model.UserInvitation{
		JTI:        jti,
		Username:   "john",
		ExpiresAt:  now.Add(time.Hour),
		AcceptedAt: sql.NullTime{Time: now, Valid: true},
	}, nil)

	InvitationAcceptPOST(mock.Ctx)

	assert.Equal(t, fasthttp.StatusConflict, mock.Ctx.Response.StatusCode())
	assert.Equal(t, middlewares.ErrorMessageInvitationAlreadyAccepted.Code, invitationFlowBodyCode(t, mock.Ctx.Response.Body()))
}

// TestAgentInvitationAcceptWrongAction rejects a reset-password token presented to the invitation endpoint.
func TestAgentInvitationAcceptWrongAction(t *testing.T) {
	mock := newInvitationUnitMockCtx(t)
	defer mock.Close()

	now := time.Now()
	token := invitationUnitToken(t, "invitation-unit-secret", uuid.NewString(), "john", ActionResetPassword,
		now.Add(-time.Minute), now.Add(time.Hour))

	mock.Ctx.Request.SetBodyString(`{"token":"` + token + `","password":"Strong-Pass-2026!"}`)

	InvitationAcceptPOST(mock.Ctx)

	assert.Equal(t, fasthttp.StatusBadRequest, mock.Ctx.Response.StatusCode())
	assert.Equal(t, middlewares.ErrorMessageInvitationTokenInvalid.Code, invitationFlowBodyCode(t, mock.Ctx.Response.Body()))
}

// TestAgentUserInvitationRevokeNotFound returns 404 for an unknown JTI.
func TestAgentUserInvitationRevokeNotFound(t *testing.T) {
	mock := newInvitationUnitMockCtx(t)
	defer mock.Close()

	jti := uuid.NewString()
	mock.Ctx.SetUserValue("jti", jti)

	mock.StorageMock.EXPECT().LoadUserInvitation(mock.Ctx, jti).Return(nil, sql.ErrNoRows)

	UserInvitationRevokePOST(mock.Ctx)

	assert.Equal(t, fasthttp.StatusNotFound, mock.Ctx.Response.StatusCode())
	assert.Equal(t, middlewares.ErrorMessageInvitationNotFound.Code, invitationFlowBodyCode(t, mock.Ctx.Response.Body()))
}

// TestAgentInvitationAcceptWeakPasswordRejectedBeforeTokenCheck verifies policy validation precedes token checks.
func TestAgentInvitationAcceptWeakPasswordRejectedBeforeTokenCheck(t *testing.T) {
	mock := newInvitationUnitMockCtx(t)
	defer mock.Close()

	mock.Ctx.Providers.PasswordPolicy = middlewares.NewPasswordPolicyProvider(schema.PasswordPolicy{
		Standard: schema.PasswordPolicyStandard{Enabled: true, MinLength: 12},
	})

	mock.Ctx.Request.SetBodyString(`{"token":"anything","password":"short"}`)

	InvitationAcceptPOST(mock.Ctx)

	assert.Equal(t, fasthttp.StatusBadRequest, mock.Ctx.Response.StatusCode())
	assert.Equal(t, middlewares.ErrorMessagePasswordPolicy.Code, invitationFlowBodyCode(t, mock.Ctx.Response.Body()))
}
