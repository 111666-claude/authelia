// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/authelia/authelia/v4/internal/model"
)

type oauth2AuthorizedClientRow struct {
	ClientID   string                         `db:"client_id"`
	ActivityAt time.Time                      `db:"activity_at"`
	Scopes     model.StringSlicePipeDelimited `db:"scopes"`
	IsConsent  int                            `db:"is_consent"`
}

// LoadOAuth2AuthorizedClientsByUsername returns the distinct OAuth 2.0 clients the given user has authorized,
// aggregated from the user's active sessions and valid consent pre-configurations across every opaque identifier
// of the user. The rows are merged per client and ordered by most recent activity descending.
func (p *SQLProvider) LoadOAuth2AuthorizedClientsByUsername(ctx context.Context, username string) (clients []model.OAuth2AuthorizedClient, err error) {
	if username == "" {
		return nil, fmt.Errorf("error loading authorized oauth2 clients: the username is empty")
	}

	var rows []oauth2AuthorizedClientRow

	// The placeholders appear in the same order as the branches of the UNION query: one username per session
	// table (access, authorize code, device code, openid connect, pkce request, refresh), then the consent
	// pre-configuration expiry cutoff and username.
	args := []any{username, username, username, username, username, username, time.Now(), username}

	if err = p.db.SelectContext(ctx, &rows, p.sqlSelectOAuth2AuthorizedClients, args...); err != nil {
		return nil, fmt.Errorf("error loading authorized oauth2 clients for user '%s': %w", username, err)
	}

	aggregated := make(map[string]*model.OAuth2AuthorizedClient, len(rows))

	for _, row := range rows {
		if row.ClientID == "" {
			continue
		}

		client, ok := aggregated[row.ClientID]
		if !ok {
			client = &model.OAuth2AuthorizedClient{ClientID: row.ClientID, CreatedAt: row.ActivityAt}

			aggregated[row.ClientID] = client
		}

		if row.ActivityAt.Before(client.CreatedAt) {
			client.CreatedAt = row.ActivityAt
		}

		if client.LastUsedAt.IsZero() || row.ActivityAt.After(client.LastUsedAt) {
			client.LastUsedAt = row.ActivityAt
		}

		if row.IsConsent == 1 {
			client.ConsentPreconfigured = true
		} else {
			client.HasActiveSession = true
		}

		client.Scopes = append(client.Scopes, []string(row.Scopes)...)
	}

	clients = make([]model.OAuth2AuthorizedClient, 0, len(aggregated))

	for _, client := range aggregated {
		client.Scopes = deduplicateAndSortStrings(client.Scopes)

		clients = append(clients, *client)
	}

	sort.Slice(clients, func(i, j int) bool {
		if clients[i].LastUsedAt.Equal(clients[j].LastUsedAt) {
			return clients[i].ClientID < clients[j].ClientID
		}

		return clients[i].LastUsedAt.After(clients[j].LastUsedAt)
	})

	return clients, nil
}

func deduplicateAndSortStrings(values []string) (result []string) {
	if len(values) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(values))

	for _, value := range values {
		if value == "" {
			continue
		}

		if _, ok := seen[value]; ok {
			continue
		}

		seen[value] = struct{}{}

		result = append(result, value)
	}

	sort.Strings(result)

	return result
}

// RevokeOAuth2SessionsByUsernameAndClientID deactivates and revokes only the OAuth 2.0 records of the given client
// for every opaque identifier of a specific user in a single transaction. It mirrors the sweep ordering of
// RevokeOAuth2SessionsByUsername (refresh and access token sessions first and last) so a refresh token rotation
// that is in flight cannot leave a rotated pair behind, while every statement is additionally scoped to the client
// so the other clients of the user remain active. The conditional updates make repeated submissions converge on the
// same state.
func (p *SQLProvider) RevokeOAuth2SessionsByUsernameAndClientID(ctx context.Context, username, clientID string) (err error) {
	if username == "" {
		return fmt.Errorf("error revoking oauth2 sessions for client '%s': the username is empty", clientID)
	}

	if clientID == "" {
		return fmt.Errorf("error revoking oauth2 sessions for user '%s': the client id is empty", username)
	}

	var tx SQLXTx

	if tx, err = p.db.BeginTxx(ctx, nil); err != nil {
		return fmt.Errorf("error beginning transaction to revoke oauth2 sessions for user '%s' client '%s': %w", username, clientID, err)
	}

	now := time.Now()

	queries := []struct {
		name  string
		query string
		args  []any
	}{
		{"refresh token sessions", p.sqlRevokeOAuth2RefreshTokenSessionsByUsernameAndClientID, []any{clientID, username}},
		{"access token sessions", p.sqlRevokeOAuth2AccessTokenSessionsByUsernameAndClientID, []any{clientID, username}},
		{"authorize code sessions", p.sqlRevokeOAuth2AuthorizeCodeSessionsByUsernameAndClientID, []any{clientID, username}},
		{"device code sessions", p.sqlRevokeOAuth2DeviceCodeSessionsByUsernameAndClientID, []any{clientID, username}},
		{"openid connect sessions", p.sqlRevokeOAuth2OpenIDConnectSessionsByUsernameAndClientID, []any{clientID, username}},
		{"pkce request sessions", p.sqlRevokeOAuth2PKCERequestSessionsByUsernameAndClientID, []any{clientID, username}},
		{"consent pre-configurations", p.sqlRevokeOAuth2ConsentPreConfigurationsByUsernameAndClientID, []any{clientID, username}},
		{"consent sessions", p.sqlExpireOAuth2ConsentSessionsByUsernameAndClientID, []any{now, now, clientID, username}},
		{"refresh token sessions", p.sqlRevokeOAuth2RefreshTokenSessionsByUsernameAndClientID, []any{clientID, username}},
		{"access token sessions", p.sqlRevokeOAuth2AccessTokenSessionsByUsernameAndClientID, []any{clientID, username}},
	}

	for _, q := range queries {
		if _, err = tx.ExecContext(ctx, q.query, q.args...); err != nil {
			err = fmt.Errorf("error revoking oauth2 %s for user '%s' client '%s': %w", q.name, username, clientID, err)

			if rollbackErr := tx.Rollback(); rollbackErr != nil {
				return fmt.Errorf("%w: error rolling back transaction: %w", err, rollbackErr)
			}

			return err
		}
	}

	if err = tx.Commit(); err != nil {
		return fmt.Errorf("error committing transaction to revoke oauth2 sessions for user '%s' client '%s': %w", username, clientID, err)
	}

	return nil
}
