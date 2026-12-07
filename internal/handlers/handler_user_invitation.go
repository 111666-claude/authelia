// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/valyala/fasthttp"

	"github.com/authelia/authelia/v4/internal/authentication"
	"github.com/authelia/authelia/v4/internal/configuration/schema"
	"github.com/authelia/authelia/v4/internal/middlewares"
	"github.com/authelia/authelia/v4/internal/model"
	"github.com/authelia/authelia/v4/internal/random"
	"github.com/authelia/authelia/v4/internal/session"
	"github.com/authelia/authelia/v4/internal/storage"
	"github.com/authelia/authelia/v4/internal/templates"
	"github.com/authelia/authelia/v4/internal/utils"
)

const (
	// invitationQueryArgToken is the query argument carrying the signed invitation token in email links.
	invitationQueryArgToken = "token"

	// invitationAcceptPagePath is the portal route rendered for a recipient opening an invitation link. It reads the
	// token query argument and submits the chosen password to the accept API.
	invitationAcceptPagePath = "/invitation/accept"

	// invitationRevokePagePath is the portal route rendered for the revocation link included in invitation emails.
	invitationRevokePagePath = "/revoke/invitation"

	invitationSubject        = "You've been invited to Authelia"
	invitationMailTitle      = "You've been invited to Authelia"
	invitationButtonText     = "Set your password"
	invitationRevokeText     = "Revoke invitation"
	invitationProvisionalLen = 60
)

// invitationProvisionalCharset is the alphabet used for the random password which protects a pending account until
// the recipient sets their own password. The generated value additionally contains one character from each character
// class so it satisfies a strict password policy.
const invitationProvisionalCharset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+[]{}:;"

// UserInvitationResponse is the administrative representation of an invitation. The signed token is never returned.
type UserInvitationResponse struct {
	ID         int        `json:"id"`
	JTI        string     `json:"jti"`
	Username   string     `json:"username"`
	Email      string     `json:"email"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	Status     string     `json:"status"`
	AcceptedAt *time.Time `json:"accepted_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

// UserInvitationListResponse is the response body of the administrative invitation list endpoint.
type UserInvitationListResponse struct {
	Invitations []UserInvitationResponse `json:"invitations"`
}

// UserInvitationVerifyResponse is returned by the public token verification endpoint so the recipient can confirm
// the account identity before choosing a password.
type UserInvitationVerifyResponse struct {
	Token       string    `json:"token,omitempty"`
	Username    string    `json:"username"`
	DisplayName string    `json:"display_name,omitempty"`
	Email       string    `json:"email"`
	Status      string    `json:"status"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type userInvitationAcceptRequestBody struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

type userInvitationTokenRequestBody struct {
	Token string `json:"token"`
}

type userInvitationModeRequestBody struct {
	Invite         bool   `json:"invite"`
	SendInvitation bool   `json:"send_invitation"`
	Mode           string `json:"mode"`
}

// invitationRequestError carries the HTTP status and stable API error message for a rejected invitation request.
type invitationRequestError struct {
	status  int
	message middlewares.ErrorMessage
	cause   error
}

func (e *invitationRequestError) Error() string {
	if e.cause != nil {
		return fmt.Sprintf("invitation request rejected (%s): %v", e.message.Code, e.cause)
	}

	return fmt.Sprintf("invitation request rejected (%s)", e.message.Code)
}

func newInvitationRequestError(status int, message middlewares.ErrorMessage, cause error) *invitationRequestError {
	return &invitationRequestError{status: status, message: message, cause: cause}
}

// maybeHandleInviteUserCreate detects the optional invitation mode on the existing POST /api/admin/users endpoint and
// handles the request when one of the supported mode markers is present. It returns true when the request was handled.
// The legacy direct-creation path is untouched when no marker is present.
func maybeHandleInviteUserCreate(ctx *middlewares.AutheliaCtx, request *authentication.UserDetailsExtended) bool {
	var mode userInvitationModeRequestBody

	if err := json.Unmarshal(ctx.PostBody(), &mode); err != nil {
		// The body was already parsed successfully into UserDetailsExtended, so this can only fail for an unexpected
		// encoding; treat it as "not an invitation request" and let the legacy path respond.
		return false
	}

	if !mode.Invite && !mode.SendInvitation && !strings.EqualFold(mode.Mode, "invite") && mode.Mode != "invitation" {
		return false
	}

	createUserInvitation(ctx, request)

	return true
}

// UserInvitationCreatePOST creates a pending user account and a one-time invitation token, then emails the recipient
// a link to set their initial password. It is the dedicated invitation endpoint equivalent to POST /api/admin/users
// with the invitation mode enabled.
func UserInvitationCreatePOST(ctx *middlewares.AutheliaCtx) {
	request := &authentication.UserDetailsExtended{UserDetails: &authentication.UserDetails{}}

	if err := ctx.ParseBody(request); err != nil {
		ctx.Logger.WithError(err).Error("Unable to create user invitation: unable to parse request body")
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messageInvalidRequest)

		return
	}

	createUserInvitation(ctx, request)
}

// CreateInvitationPOST is an alias for UserInvitationCreatePOST for callers using the shorter action name.
func CreateInvitationPOST(ctx *middlewares.AutheliaCtx) {
	UserInvitationCreatePOST(ctx)
}

// CreateUserInvitationPOST and NewUserInvitationPOST are additional naming aliases for the invitation create handler.
func CreateUserInvitationPOST(ctx *middlewares.AutheliaCtx) {
	UserInvitationCreatePOST(ctx)
}

// NewUserInvitationPOST is an alias for UserInvitationCreatePOST following the NewUserPOST naming convention.
func NewUserInvitationPOST(ctx *middlewares.AutheliaCtx) {
	UserInvitationCreatePOST(ctx)
}

// createUserInvitation implements the invitation creation workflow shared by the legacy create endpoint in invitation
// mode and the dedicated invitations endpoint. The response is fully written by this function.
//
//nolint:gocyclo
func createUserInvitation(ctx *middlewares.AutheliaCtx, request *authentication.UserDetailsExtended) {
	var (
		err          error
		now          = ctx.GetClock().Now()
		lifespan     = invitationLifespan(ctx.Configuration)
		adminSession session.UserSession
		admin        string
	)

	adminSession, _ = ctx.GetSession()
	admin = adminSession.Username

	emails := request.GetEmails()
	if len(emails) == 0 || !utils.ValidateEmailString(emails[0]) {
		ctx.Logger.Debugf("Unable to create an invitation for user '%s': a valid email address is required", request.GetUsername())
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messageInvalidEmailAddress)

		return
	}

	email := emails[0]

	// A pending account is protected by a strong random password which nobody knows. The recipient replaces it with
	// their own compliant password when they accept the invitation. Generating the provisional password before the
	// shared validation pipeline keeps username, attribute, group and password-policy validation identical to the
	// direct creation path.
	provisional, err := generateProvisionalInvitationPassword(ctx.Providers.Random)
	if err != nil {
		ctx.Logger.WithError(err).Errorf("Unable to create an invitation for user '%s': unable to generate the provisional password", request.GetUsername())
		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageUnableToCreateUserInvitation)

		return
	}

	request.Password = provisional

	userData, err := authentication.ValidateNewUser(ctx.Providers.UserProvider, ctx.Providers.PasswordPolicy, request)
	if err != nil {
		handleNewUserValidationError(ctx, request, err)

		return
	}

	var (
		username       string
		newAccount     bool
		metadataFailed bool
	)

	existing, err := ctx.Providers.UserProvider.GetUser(userData.Username)

	switch {
	case err == nil:
		// The account already exists. An invitation is issued for it only when its most recent invitation is in a
		// terminal non-accepted state (expired or revoked), in which case the provisional password is rotated and a
		// fresh token is minted. An active pending invitation is a duplicate, an accepted invitation means the account
		// is activated, and an account with no invitation history was created directly.
		username = existing.Username

		latest, loadErr := ctx.Providers.StorageProvider.LoadLatestUserInvitationByUsername(ctx, username)

		switch {
		case loadErr == nil && latest.Status(now) == model.UserInvitationStatusAccepted:
			ctx.Logger.Debugf("Unable to create an invitation for user '%s': the account has already been activated", username)
			ctx.Response.SetStatusCode(fasthttp.StatusConflict)
			ctx.SetJSONError(messageUserAlreadyExists)

			return
		case loadErr == nil && latest.IsActive(now):
			ctx.Logger.Debugf("Unable to create an invitation for user '%s': a pending invitation already exists", username)
			ctx.Response.SetStatusCode(fasthttp.StatusConflict)
			ctx.SetJSONError(messageInvitationAlreadyPending)

			return
		case loadErr == nil:
			if err = ctx.Providers.UserProvider.UpdatePassword(username, provisional); err != nil {
				ctx.Logger.WithError(err).Errorf("Unable to rotate the provisional password for the stale pending account '%s'", username)
				ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
				ctx.SetJSONError(messageUnableToCreateUserInvitation)

				return
			}
		case errors.Is(loadErr, sql.ErrNoRows):
			ctx.Logger.Debugf("Unable to create an invitation for user '%s': the user already exists and has no invitation history", username)
			ctx.Response.SetStatusCode(fasthttp.StatusConflict)
			ctx.SetJSONError(messageUserAlreadyExists)

			return
		default:
			ctx.Logger.WithError(loadErr).Errorf("Unable to load the latest invitation for user '%s'", username)
			ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
			ctx.SetJSONError(messageUnableToCreateUserInvitation)

			return
		}

	case errors.Is(err, authentication.ErrUserNotFound):
		newAccount = true

		if err = ctx.Providers.UserProvider.AddUser(userData); err != nil {
			handleInvitationAddUserError(ctx, userData.Username, err)

			return
		}

		created, getErr := ctx.Providers.UserProvider.GetUser(userData.Username)
		if getErr != nil {
			ctx.Logger.WithError(getErr).Errorf("Invitation account '%s' was created but its canonical username could not be retrieved; rolling back", userData.Username)
			rollbackInvitationAccount(ctx, userData.Username)
			ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
			ctx.SetJSONError(messageUnableToCreateUserInvitation)

			return
		}

		username = created.Username

		if metadataErr := ctx.Providers.StorageProvider.CreateNewUserMetadata(ctx, username); metadataErr != nil {
			metadataFailed = true

			ctx.Logger.WithError(metadataErr).Errorf("User '%s' was invited but their user metadata could not be created", username)
		}

	default:
		ctx.Logger.WithError(err).Errorf("Unable to retrieve user '%s' before creating an invitation", userData.Username)
		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageUnableToCreateUserInvitation)

		return
	}

	jti, err := uuid.NewRandom()
	if err != nil {
		ctx.Logger.WithError(err).Error("Unable to generate a JTI for the user invitation")

		if newAccount {
			rollbackInvitationAccount(ctx, username)
		}

		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageUnableToCreateUserInvitation)

		return
	}

	issuedAt := now
	expiresAt := now.Add(lifespan)

	invitation := model.NewUserInvitation(jti, username, email, admin, issuedAt, expiresAt, model.NewIP(ctx.RemoteIP()))

	if err = ctx.Providers.StorageProvider.SaveUserInvitation(ctx, invitation); err != nil {
		ctx.Logger.WithError(err).Errorf("Unable to save the user invitation for '%s'", username)

		if newAccount {
			rollbackInvitationAccount(ctx, username)
		}

		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageUnableToCreateUserInvitation)

		return
	}

	token, issuerURL, err := mintUserInvitationToken(ctx, &invitation)
	if err != nil {
		ctx.Logger.WithError(err).Errorf("Unable to sign the user invitation token for '%s'", username)
		_ = ctx.Providers.StorageProvider.DeleteUserInvitation(ctx, jti.String())

		if newAccount {
			rollbackInvitationAccount(ctx, username)
		}

		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageUnableToCreateUserInvitation)

		return
	}

	displayName := request.GetDisplayName()
	if displayName == "" {
		displayName = username
	}

	linkURL := buildInvitationLinkURL(issuerURL, token, invitationAcceptPagePath)
	revocationLinkURL := buildInvitationLinkURL(issuerURL, token, invitationRevokePagePath)

	domain, _ := ctx.GetCookieDomain()

	data := templates.EmailIdentityVerificationJWTValues{
		Title:              invitationMailTitle,
		LinkURL:            linkURL,
		LinkText:           invitationButtonText,
		RevocationLinkURL:  revocationLinkURL,
		RevocationLinkText: invitationRevokeText,
		DisplayName:        displayName,
		Domain:             domain,
		RemoteIP:           ctx.RemoteIP().String(),
	}

	if err = ctx.Providers.Notifier.Send(ctx, mail.Address{Name: displayName, Address: email}, invitationSubject, ctx.Providers.Templates.GetIdentityVerificationJWTEmailTemplate(), data); err != nil {
		ctx.Logger.WithError(err).WithFields(map[string]any{
			"username": username,
			"email":    email,
			"jti":      jti.String(),
		}).Error("Unable to send the user invitation email; rolling back the pending invitation")

		// The token was never delivered, so remove the invitation record. For a newly created account remove the
		// pending user as well so a mail failure never leaves a half-finished account behind.
		if deleteErr := ctx.Providers.StorageProvider.DeleteUserInvitation(ctx, jti.String()); deleteErr != nil {
			ctx.Logger.WithError(deleteErr).WithField("jti", jti.String()).Error("Unable to delete the undelivered user invitation")
		}

		if newAccount {
			rollbackInvitationAccount(ctx, username)
		}

		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageUnableToSendUserInvitationEmail)

		return
	}

	ctx.Logger.WithFields(newAdminAuditFields(ctx, admin, "username", username)).
		WithField("email", email).
		Info("User invitation was created by admin")

	if metadataFailed {
		ctx.Response.SetStatusCode(fasthttp.StatusMultiStatus)
		ctx.SetJSONWarning(messageIncompleteUserCreation)

		return
	}

	ctx.Response.SetStatusCode(fasthttp.StatusCreated)
	ctx.ReplyOK()
}

// UserInvitationListGET returns every invitation known to the storage provider, newest first. It requires an elevated
// administrator session via the route middleware.
func UserInvitationListGET(ctx *middlewares.AutheliaCtx) {
	limit := 0

	if raw := string(ctx.QueryArgs().Peek("limit")); raw != "" {
		if parsed, err := parseIntQuery(raw); err == nil && parsed > 0 {
			limit = parsed
		}
	}

	invitations, err := ctx.Providers.StorageProvider.LoadUserInvitations(ctx, limit)
	if err != nil {
		ctx.Logger.WithError(err).Error("Unable to list user invitations")
		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageUnableToCreateUserInvitation)

		return
	}

	response := UserInvitationListResponse{Invitations: make([]UserInvitationResponse, 0, len(invitations))}

	now := ctx.GetClock().Now()

	for _, invitation := range invitations {
		item := UserInvitationResponse{
			ID:        invitation.ID,
			JTI:       invitation.JTI.String(),
			Username:  invitation.Username,
			Email:     invitation.Email,
			CreatedBy: invitation.CreatedBy,
			CreatedAt: invitation.CreatedAt,
			ExpiresAt: invitation.ExpiresAt,
			Status:    invitation.Status(now),
		}

		if invitation.AcceptedAt.Valid {
			acceptedAt := invitation.AcceptedAt.Time
			item.AcceptedAt = &acceptedAt
		}

		if invitation.RevokedAt.Valid {
			revokedAt := invitation.RevokedAt.Time
			item.RevokedAt = &revokedAt
		}

		response.Invitations = append(response.Invitations, item)
	}

	_ = ctx.SetJSONBody(response)
	ctx.SetStatusCode(fasthttp.StatusOK)
}

// ListUserInvitationsGET is an alias for UserInvitationListGET.
func ListUserInvitationsGET(ctx *middlewares.AutheliaCtx) {
	UserInvitationListGET(ctx)
}

// UserInvitationRevokePOST revokes an invitation identified by its token JTI. It requires an elevated administrator
// session via the route middleware.
func UserInvitationRevokePOST(ctx *middlewares.AutheliaCtx) {
	jti, ok := getPathInvitationJTI(ctx)
	if !ok {
		return
	}

	revokeUserInvitationByJTI(ctx, jti)
}

// RevokeUserInvitationPOST is a naming alias for UserInvitationRevokePOST.
func RevokeUserInvitationPOST(ctx *middlewares.AutheliaCtx) {
	UserInvitationRevokePOST(ctx)
}

// UserInvitationDeleteDELETE revokes an invitation identified by its token JTI using the DELETE method.
func UserInvitationDeleteDELETE(ctx *middlewares.AutheliaCtx) {
	jti, ok := getPathInvitationJTI(ctx)
	if !ok {
		return
	}

	revokeUserInvitationByJTI(ctx, jti)
}

// DeleteUserInvitationDELETE is a naming alias for UserInvitationDeleteDELETE.
func DeleteUserInvitationDELETE(ctx *middlewares.AutheliaCtx) {
	UserInvitationDeleteDELETE(ctx)
}

// RevokeInvitationPOST is an alias for UserInvitationRevokePOST.
func RevokeInvitationPOST(ctx *middlewares.AutheliaCtx) {
	UserInvitationRevokePOST(ctx)
}

// UserInvitationRevokeByUserDELETE revokes the most recent invitation of the named user. It allows the administrator
// UI to revoke an invitation from the user row without knowing the token JTI.
func UserInvitationRevokeByUserDELETE(ctx *middlewares.AutheliaCtx) {
	username, ok := getPathUsername(ctx)
	if !ok {
		return
	}

	username = strings.TrimSpace(username)

	invitation, err := ctx.Providers.StorageProvider.LoadLatestUserInvitationByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			ctx.Logger.Debugf("Unable to revoke invitation for user '%s': no invitation found", username)
			ctx.Response.SetStatusCode(fasthttp.StatusNotFound)
			ctx.SetJSONError(messageInvitationNotFound)

			return
		}

		ctx.Logger.WithError(err).Errorf("Unable to load the invitation for user '%s'", username)
		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageUnableToAcceptInvitation)

		return
	}

	revokeUserInvitationRecord(ctx, invitation)
}

func revokeUserInvitationByJTI(ctx *middlewares.AutheliaCtx, jti string) {
	invitation, err := ctx.Providers.StorageProvider.LoadUserInvitation(ctx, jti)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			ctx.Logger.Debugf("Unable to revoke invitation with jti '%s': not found", jti)
			ctx.Response.SetStatusCode(fasthttp.StatusNotFound)
			ctx.SetJSONError(messageInvitationNotFound)

			return
		}

		ctx.Logger.WithError(err).Errorf("Unable to load invitation with jti '%s'", jti)
		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageUnableToAcceptInvitation)

		return
	}

	revokeUserInvitationRecord(ctx, invitation)
}

func revokeUserInvitationRecord(ctx *middlewares.AutheliaCtx, invitation *model.UserInvitation) {
	now := ctx.GetClock().Now()

	switch invitation.Status(now) {
	case model.UserInvitationStatusAccepted:
		ctx.Logger.Debugf("Unable to revoke invitation '%s' for user '%s': already accepted", invitation.JTI, invitation.Username)
		ctx.Response.SetStatusCode(fasthttp.StatusConflict)
		ctx.SetJSONError(messageInvitationAlreadyAccepted)

		return
	case model.UserInvitationStatusRevoked:
		ctx.Logger.Debugf("Unable to revoke invitation '%s' for user '%s': already revoked", invitation.JTI, invitation.Username)
		ctx.Response.SetStatusCode(fasthttp.StatusConflict)
		ctx.SetJSONError(messageInvitationRevoked)

		return
	}

	if err := ctx.Providers.StorageProvider.RevokeUserInvitation(ctx, invitation.JTI.String(), model.NewNullIP(ctx.RemoteIP()), now); err != nil {
		if errors.Is(err, storage.ErrUserInvitationNotClaimed) {
			ctx.Logger.Debugf("Unable to revoke invitation '%s': it changed state concurrently", invitation.JTI)
			ctx.Response.SetStatusCode(fasthttp.StatusConflict)
			ctx.SetJSONError(messageInvitationRevoked)

			return
		}

		ctx.Logger.WithError(err).Errorf("Unable to revoke invitation '%s' for user '%s'", invitation.JTI, invitation.Username)
		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageUnableToAcceptInvitation)

		return
	}

	adminSession, _ := ctx.GetSession()

	ctx.Logger.WithFields(newAdminAuditFields(ctx, adminSession.Username, "username", invitation.Username)).
		WithField("jti", invitation.JTI.String()).
		Info("User invitation was revoked by admin")

	ctx.Response.SetStatusCode(fasthttp.StatusOK)
	ctx.ReplyOK()
}

// InvitationVerifyPOST validates an invitation token without consuming it and returns the account identity the
// recipient is about to set a password for.
func InvitationVerifyPOST(ctx *middlewares.AutheliaCtx) {
	var body userInvitationTokenRequestBody

	if err := ctx.ParseBody(&body); err != nil {
		ctx.Logger.WithError(err).Error("Unable to verify the user invitation: unable to parse request body")
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messageInvalidRequest)

		return
	}

	invitation, err := validateInvitationToken(ctx, body.Token)
	if err != nil {
		writeInvitationTokenError(ctx, err)

		return
	}

	displayName := invitation.Username

	if details, detailsErr := ctx.Providers.UserProvider.GetDetails(invitation.Username); detailsErr == nil && details != nil && details.DisplayName != "" {
		displayName = details.DisplayName
	} else if detailsErr != nil {
		ctx.Logger.WithError(detailsErr).Debugf("Unable to resolve the display name for invited user '%s'", invitation.Username)
	}

	response := UserInvitationVerifyResponse{
		Username:    invitation.Username,
		DisplayName: displayName,
		Email:       invitation.Email,
		Status:      model.UserInvitationStatusPending,
		ExpiresAt:   invitation.ExpiresAt,
	}

	_ = ctx.SetJSONBody(response)
	ctx.SetStatusCode(fasthttp.StatusOK)
}

// InvitationAcceptPOST is the public, unauthenticated endpoint a recipient calls with the one-time token and their
// chosen compliant password. The token is claimed atomically so an expired, revoked, repeated, or concurrently
// accepted invitation activates the account at most once.
func InvitationAcceptPOST(ctx *middlewares.AutheliaCtx) {
	var body userInvitationAcceptRequestBody

	if err := ctx.ParseBody(&body); err != nil {
		ctx.Logger.WithError(err).Error("Unable to accept the user invitation: unable to parse request body")
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messageInvalidRequest)

		return
	}

	if body.Token == "" {
		ctx.Logger.Debug("Unable to accept the user invitation: no token was provided")
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messageInvitationTokenInvalid)

		return
	}

	if err := validatePasswordLength(body.Password); err != nil {
		ctx.Logger.WithError(err).Debug("Unable to accept the user invitation: the chosen password is too long")
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messagePasswordWeak)

		return
	}

	if err := ctx.Providers.PasswordPolicy.Check(body.Password); err != nil {
		ctx.Logger.WithError(err).Debug("Unable to accept the user invitation: the chosen password does not meet the password policy")
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messagePasswordWeak)

		return
	}

	invitation, err := validateInvitationToken(ctx, body.Token)
	if err != nil {
		writeInvitationTokenError(ctx, err)

		return
	}

	now := ctx.GetClock().Now()

	// The atomic conditional claim is the exactly-once linearization point. Two concurrent accepts with the same
	// token race here; exactly one update affects the row and proceeds to set the password.
	claimed, err := ctx.Providers.StorageProvider.ClaimUserInvitation(ctx, invitation.JTI.String(), model.NewNullIP(ctx.RemoteIP()), now)
	if err != nil {
		if errors.Is(err, storage.ErrUserInvitationNotClaimed) {
			classifyUnclaimableInvitation(ctx, invitation.JTI.String(), err)

			return
		}

		ctx.Logger.WithError(err).WithField("jti", invitation.JTI.String()).Error("Unable to claim the user invitation")
		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageUnableToAcceptInvitation)

		return
	}

	if err = ctx.Providers.UserProvider.UpdatePassword(claimed.Username, body.Password); err != nil {
		switch {
		case utils.IsStringInSliceContains(err.Error(), ldapPasswordComplexityCodes),
			utils.IsStringInSliceContains(err.Error(), ldapPasswordComplexityErrors):
			ctx.Logger.WithError(err).WithField("username", claimed.Username).Debug("Unable to accept the user invitation as the chosen password does not meet the backend complexity requirements")
			ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
			ctx.SetJSONError(messagePasswordBackendComplexity)
		default:
			ctx.Logger.WithError(err).WithField("username", claimed.Username).Error("Unable to set the initial password for the invited user")
			ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
			ctx.SetJSONError(messageUnableToAcceptInvitation)
		}

		return
	}

	recordUserPasswordChanged(ctx, claimed.Username)

	ctx.Logger.WithFields(map[string]any{
		"username":  claimed.Username,
		"jti":       claimed.JTI.String(),
		"remote_ip": ctx.RemoteIP().String(),
	}).Info("User invitation was accepted and the account was activated")

	ctx.Response.SetStatusCode(fasthttp.StatusOK)
	ctx.ReplyOK()
}

// AcceptUserInvitationPOST is an alias for InvitationAcceptPOST.
func AcceptUserInvitationPOST(ctx *middlewares.AutheliaCtx) {
	InvitationAcceptPOST(ctx)
}

// AcceptInvitationPOST is a shorter alias for InvitationAcceptPOST.
func AcceptInvitationPOST(ctx *middlewares.AutheliaCtx) {
	InvitationAcceptPOST(ctx)
}

// UserInvitationAcceptPOST is a naming alias for InvitationAcceptPOST.
func UserInvitationAcceptPOST(ctx *middlewares.AutheliaCtx) {
	InvitationAcceptPOST(ctx)
}

// VerifyInvitationPOST is an alias for InvitationVerifyPOST.
func VerifyInvitationPOST(ctx *middlewares.AutheliaCtx) {
	InvitationVerifyPOST(ctx)
}

// InvitationRevokeDELETE allows the token holder (the recipient) to revoke an invitation they did not initiate, mirroring
// the self-service password reset revocation endpoint.
func InvitationRevokeDELETE(ctx *middlewares.AutheliaCtx) {
	var body userInvitationTokenRequestBody

	if err := ctx.ParseBody(&body); err != nil {
		ctx.Logger.WithError(err).Error("Unable to revoke the user invitation: unable to parse request body")
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messageInvalidRequest)

		return
	}

	invitation, err := validateInvitationToken(ctx, body.Token)
	if err != nil {
		writeInvitationTokenError(ctx, err)

		return
	}

	if err = ctx.Providers.StorageProvider.RevokeUserInvitation(ctx, invitation.JTI.String(), model.NewNullIP(ctx.RemoteIP()), ctx.GetClock().Now()); err != nil {
		if errors.Is(err, storage.ErrUserInvitationNotClaimed) {
			ctx.Response.SetStatusCode(fasthttp.StatusConflict)
			ctx.SetJSONError(messageInvitationRevoked)

			return
		}

		ctx.Logger.WithError(err).WithField("jti", invitation.JTI.String()).Error("Unable to revoke the user invitation")
		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageUnableToAcceptInvitation)

		return
	}

	ctx.Logger.WithFields(map[string]any{
		"username":  invitation.Username,
		"jti":       invitation.JTI.String(),
		"remote_ip": ctx.RemoteIP().String(),
	}).Info("User invitation was revoked by the token holder")

	ctx.ReplyOK()
}

// validateInvitationToken parses and verifies the signed invitation token and checks the stored record exists, matches
// the claims, and is still in the pending lifecycle state. It returns a *invitationRequestError for every expected
// rejection so handlers can write the stable coded response.
func validateInvitationToken(ctx *middlewares.AutheliaCtx, tokenString string) (*model.UserInvitation, error) {
	if strings.TrimSpace(tokenString) == "" {
		return nil, newInvitationRequestError(fasthttp.StatusBadRequest, messageInvitationTokenInvalid, nil)
	}

	claims, err := parseInvitationTokenClaims(ctx, tokenString)
	if err != nil {
		return nil, err
	}

	jti, err := uuid.Parse(claims.ID)
	if err != nil {
		return nil, newInvitationRequestError(fasthttp.StatusBadRequest, messageInvitationTokenInvalid, err)
	}

	invitation, err := ctx.Providers.StorageProvider.LoadUserInvitation(ctx, jti.String())
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, newInvitationRequestError(fasthttp.StatusNotFound, messageInvitationNotFound, err)
		}

		return nil, fmt.Errorf("loading user invitation: %w", err)
	}

	if invitation.JTI != jti || !strings.EqualFold(invitation.Username, claims.Username) {
		return nil, newInvitationRequestError(fasthttp.StatusBadRequest, messageInvitationTokenInvalid,
			errors.New("token claims do not match the stored invitation"))
	}

	if requestErr := invitationLifecycleRequestError(invitation, ctx.GetClock().Now()); requestErr != nil {
		return nil, requestErr
	}

	return invitation, nil
}

// parseInvitationTokenClaims verifies the signature, issuer, algorithm and time bounds of an invitation token and
// enforces the UserInvitation action. Token validation failures are mapped to coded client errors.
func parseInvitationTokenClaims(ctx *middlewares.AutheliaCtx, tokenString string) (*model.IdentityVerificationClaim, error) {
	issuerURL, err := ctx.IssuerURL()
	if err != nil {
		return nil, fmt.Errorf("determining issuer for invitation token: %w", err)
	}

	claims := &model.IdentityVerificationClaim{}

	parserOptions := []jwt.ParserOption{
		jwt.WithIssuedAt(),
		jwt.WithStrictDecoding(),
		jwt.WithIssuer(issuerURL.String()),
		jwt.WithValidMethods([]string{invitationJWTAlgorithm(ctx.Configuration)}),
		ctx.GetClock().GetJWTWithTimeFuncOption(),
	}

	parsed, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (any, error) {
		return []byte(ctx.Configuration.IdentityValidation.ResetPassword.JWTSecret), nil
	}, parserOptions...)
	if err != nil {
		switch {
		case errors.Is(err, jwt.ErrTokenExpired):
			return nil, newInvitationRequestError(fasthttp.StatusBadRequest, messageInvitationTokenExpired, err)
		case errors.Is(err, jwt.ErrTokenNotValidYet), errors.Is(err, jwt.ErrTokenSignatureInvalid):
			return nil, newInvitationRequestError(fasthttp.StatusBadRequest, messageInvitationTokenInvalid, err)
		default:
			return nil, newInvitationRequestError(fasthttp.StatusBadRequest, messageInvitationTokenInvalid, err)
		}
	}

	if !parsed.Valid {
		return nil, newInvitationRequestError(fasthttp.StatusBadRequest, messageInvitationTokenInvalid, nil)
	}

	if claims.Action != ActionUserInvitation {
		return nil, newInvitationRequestError(fasthttp.StatusBadRequest, messageInvitationTokenInvalid,
			fmt.Errorf("token action '%s' is not '%s'", claims.Action, ActionUserInvitation))
	}

	return claims, nil
}

// invitationLifecycleRequestError maps a non-pending invitation status to the corresponding coded rejection.
func invitationLifecycleRequestError(invitation *model.UserInvitation, now time.Time) *invitationRequestError {
	switch invitation.Status(now) {
	case model.UserInvitationStatusAccepted:
		return newInvitationRequestError(fasthttp.StatusConflict, messageInvitationAlreadyAccepted, nil)
	case model.UserInvitationStatusRevoked:
		return newInvitationRequestError(fasthttp.StatusConflict, messageInvitationRevoked, nil)
	case model.UserInvitationStatusExpired:
		return newInvitationRequestError(fasthttp.StatusBadRequest, messageInvitationTokenExpired, nil)
	default:
		return nil
	}
}

// classifyUnclaimableInvitation reloads an invitation whose atomic claim affected no rows and writes the precise
// terminal-state response. It is used by the accept path when a concurrent request won the claim first.
func classifyUnclaimableInvitation(ctx *middlewares.AutheliaCtx, jti string, claimErr error) {
	invitation, err := ctx.Providers.StorageProvider.LoadUserInvitation(ctx, jti)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			ctx.Response.SetStatusCode(fasthttp.StatusNotFound)
			ctx.SetJSONError(messageInvitationNotFound)

			return
		}

		ctx.Logger.WithError(err).WithError(claimErr).WithField("jti", jti).Error("Unable to reload an unclaimable user invitation")
		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageUnableToAcceptInvitation)

		return
	}

	switch invitation.Status(ctx.GetClock().Now()) {
	case model.UserInvitationStatusAccepted:
		ctx.Response.SetStatusCode(fasthttp.StatusConflict)
		ctx.SetJSONError(messageInvitationAlreadyAccepted)
	case model.UserInvitationStatusRevoked:
		ctx.Response.SetStatusCode(fasthttp.StatusConflict)
		ctx.SetJSONError(messageInvitationRevoked)
	case model.UserInvitationStatusExpired:
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messageInvitationTokenExpired)
	default:
		ctx.Response.SetStatusCode(fasthttp.StatusConflict)
		ctx.SetJSONError(messageInvitationAlreadyAccepted)
	}
}

func writeInvitationTokenError(ctx *middlewares.AutheliaCtx, err error) {
	var requestErr *invitationRequestError

	if errors.As(err, &requestErr) {
		ctx.Logger.WithError(requestErr.cause).Debug(requestErr.Error())
		ctx.Response.SetStatusCode(requestErr.status)
		ctx.SetJSONError(requestErr.message)

		return
	}

	ctx.Logger.WithError(err).Error("Unexpected error validating the user invitation token")
	ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
	ctx.SetJSONError(messageUnableToAcceptInvitation)
}

func getPathInvitationJTI(ctx *middlewares.AutheliaCtx) (jti string, ok bool) {
	jti, err := middlewares.PathParam(ctx, "jti")
	if err != nil {
		ctx.Logger.WithError(err).Debug("Unable to read the invitation JTI from the path as it is not correctly encoded")
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messageInvalidRequest)

		return "", false
	}

	if _, parseErr := uuid.Parse(jti); parseErr != nil {
		ctx.Logger.Debugf("Unable to revoke invitation: the path JTI '%s' is not a valid UUID", jti)
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messageInvitationNotFound)

		return "", false
	}

	return jti, true
}

func handleInvitationAddUserError(ctx *middlewares.AutheliaCtx, username string, err error) {
	var passwordErr *authentication.SetPasswordError

	switch {
	case errors.As(err, &passwordErr) && ldapIsConstraintViolation(passwordErr):
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messagePasswordWeak)
	case ldapIsEntryAlreadyExists(err) || errors.Is(err, authentication.ErrUserExists):
		ctx.Response.SetStatusCode(fasthttp.StatusConflict)
		ctx.SetJSONError(messageUserAlreadyExists)
	case errors.Is(err, authentication.ErrUserInvalid):
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.SetJSONError(messageUserInvalid)
	default:
		ctx.Logger.WithError(err).Errorf("Unable to create the invited user '%s'", username)
		ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
		ctx.SetJSONError(messageUnableToCreateUserInvitation)
	}
}

func ldapIsConstraintViolation(err error) bool {
	return ldap.IsErrorAnyOf(err, ldap.LDAPResultConstraintViolation)
}

func ldapIsEntryAlreadyExists(err error) bool {
	return ldap.IsErrorAnyOf(err, ldap.LDAPResultEntryAlreadyExists)
}

// rollbackInvitationAccount removes a pending account after a later step of invitation creation failed. Failures are
// logged but do not override the response already being prepared.
func rollbackInvitationAccount(ctx *middlewares.AutheliaCtx, username string) {
	if err := ctx.Providers.UserProvider.DeleteUser(username); err != nil {
		ctx.Logger.WithError(err).Errorf("Rollback failed: unable to delete the pending invited user '%s'", username)
	}

	if err := ctx.Providers.StorageProvider.DeleteUserByUsername(ctx, username); err != nil {
		ctx.Logger.WithError(err).Errorf("Rollback failed: unable to delete metadata for the pending invited user '%s'", username)
	}
}

func invitationLifespan(config schema.Configuration) time.Duration {
	if config.Administration.Invitation.Lifespan > 0 {
		return config.Administration.Invitation.Lifespan
	}

	return schema.DefaultAdministrationConfiguration.Invitation.Lifespan
}

func invitationJWTAlgorithm(config schema.Configuration) string {
	switch config.IdentityValidation.ResetPassword.JWTAlgorithm {
	case "HS384":
		return "HS384"
	case "HS512":
		return "HS512"
	default:
		return "HS256"
	}
}

// mintUserInvitationToken signs the invitation token and returns it together with the issuer URL used in the claims and
// the email link.
func mintUserInvitationToken(ctx *middlewares.AutheliaCtx, invitation *model.UserInvitation) (tokenString string, issuerURL *url.URL, err error) {
	if issuerURL, err = ctx.IssuerURL(); err != nil {
		return "", nil, err
	}

	claims := &model.IdentityVerificationClaim{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        invitation.JTI.String(),
			Issuer:    issuerURL.String(),
			IssuedAt:  jwt.NewNumericDate(invitation.CreatedAt),
			ExpiresAt: jwt.NewNumericDate(invitation.ExpiresAt),
		},
		Action:   ActionUserInvitation,
		Username: invitation.Username,
	}

	var method *jwt.SigningMethodHMAC

	switch invitationJWTAlgorithm(ctx.Configuration) {
	case "HS384":
		method = jwt.SigningMethodHS384
	case "HS512":
		method = jwt.SigningMethodHS512
	default:
		method = jwt.SigningMethodHS256
	}

	token := jwt.NewWithClaims(method, claims)

	tokenString, err = token.SignedString([]byte(ctx.Configuration.IdentityValidation.ResetPassword.JWTSecret))
	if err != nil {
		return "", nil, err
	}

	return tokenString, issuerURL, nil
}

func buildInvitationLinkURL(issuerURL *url.URL, token, pagePath string) string {
	linkURL := &url.URL{
		Scheme: issuerURL.Scheme,
		Host:   issuerURL.Host,
		Path:   issuerURL.Path,
	}

	query := linkURL.Query()
	query.Set(invitationQueryArgToken, token)
	linkURL.RawQuery = query.Encode()

	return linkURL.JoinPath(pagePath).String()
}

// generateProvisionalInvitationPassword returns a cryptographically random password which contains at least one
// character from each common character class. It is used only as the inaccessible placeholder credential of a pending
// account.
func generateProvisionalInvitationPassword(provider random.Provider) (string, error) {
	if provider == nil {
		provider = random.New()
	}

	parts := []string{
		"abcdefghijklmnopqrstuvwxyz",
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
		"0123456789",
		"!@#$%^&*",
	}

	password := strings.Builder{}
	password.Grow(invitationProvisionalLen)

	for _, charset := range parts {
		value, err := provider.StringCustomErr(4, charset)
		if err != nil {
			return "", err
		}

		password.WriteString(value)
	}

	filler, err := provider.StringCustomErr(invitationProvisionalLen-len(parts)*4, invitationProvisionalCharset)
	if err != nil {
		return "", err
	}

	password.WriteString(filler)

	return password.String(), nil
}

func parseIntQuery(value string) (int, error) {
	var parsed int

	_, err := fmt.Sscanf(strings.TrimSpace(value), "%d", &parsed)

	return parsed, err
}
