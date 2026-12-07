// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

export interface OIDCAuthorizedClient {
    client_id: string;
    client_name: string;
    logo_uri?: string;
    created_at: string;
    last_used_at: string;
    scopes?: string[];
    consent_preconfigured: boolean;
    has_active_session: boolean;
}

export interface OIDCAuthorizedClients {
    clients: OIDCAuthorizedClient[];
}
