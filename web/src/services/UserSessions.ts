// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { UserSessionsPath } from "@services/Api";
import { DeleteWithOptionalResponse, GetWithOptionalData } from "@services/Client";

export interface UserSessionDevice {
    browser: string;
    operating_system: string;
    platform: string;
    user_agent: string;
}

export interface UserSession {
    id: string;
    cookie_domain: string;
    device: UserSessionDevice;
    created_at: string;
    last_activity: string;
    expires?: string;
    current: boolean;
}

export async function getUserSessions(signal?: AbortSignal) {
    return GetWithOptionalData<UserSession[]>(UserSessionsPath, signal);
}

export async function deleteUserSession(sessionID: string) {
    return DeleteWithOptionalResponse(`${UserSessionsPath}/${encodeURIComponent(sessionID)}`);
}
