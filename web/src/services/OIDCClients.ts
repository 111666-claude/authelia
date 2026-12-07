// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { OIDCAuthorizedClients } from "@models/OIDCClient";
import { UserOIDCClientsPath } from "@services/Api";
import { DeleteWithOptionalResponse, Get } from "@services/Client";

export async function getOIDCClients(signal?: AbortSignal): Promise<OIDCAuthorizedClients> {
    return Get<OIDCAuthorizedClients>(UserOIDCClientsPath, signal);
}

export async function deleteOIDCClient(clientID: string, signal?: AbortSignal): Promise<void> {
    await DeleteWithOptionalResponse<void>(`${UserOIDCClientsPath}/${encodeURIComponent(clientID)}`, undefined, signal);
}
