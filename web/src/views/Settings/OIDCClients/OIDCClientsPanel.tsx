// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { AppWindow, Trash2 } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Button } from "@components/UI/Button";
import { Card, CardContent } from "@components/UI/Card";
import { OIDCAuthorizedClient } from "@models/OIDCClient";

interface Props {
    clients: OIDCAuthorizedClient[];
    onRevoke: (_client: OIDCAuthorizedClient) => void;
}

function formatDateTime(value: string): string {
    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
        return value;
    }

    return date.toLocaleString();
}

const OIDCClientsPanel = function (props: Props) {
    const { t: translate } = useTranslation("settings");

    return (
        <Card id={"user-oidc-clients-panel"}>
            <CardContent className="grid grid-cols-12 gap-4 p-4">
                <div className="col-span-12">
                    <h5 className="text-xl font-semibold">{translate("Authorized OpenID Connect Clients")}</h5>
                    <p className="mt-1 text-sm text-muted-foreground">
                        {translate(
                            "These applications are authorized to use your Authelia account. Revoking an application ends its tokens and removes its remembered consent without affecting your other applications.",
                        )}
                    </p>
                </div>
                <div className="col-span-12">
                    {props.clients.length === 0 ? (
                        <p className="text-sm text-muted-foreground">
                            {translate("No OpenID Connect clients are authorized")}
                        </p>
                    ) : (
                        <ul className="flex list-none flex-col gap-3 p-0">
                            {props.clients.map((client) => (
                                <li
                                    key={client.client_id}
                                    data-testid={`oidc-client-${client.client_id}`}
                                    className="flex flex-col gap-3 rounded-lg border border-border p-4 sm:flex-row sm:items-center"
                                >
                                    <div className="flex size-10 shrink-0 items-center justify-center rounded-md bg-muted">
                                        {client.logo_uri ? (
                                            <img
                                                src={client.logo_uri}
                                                alt=""
                                                className="size-7 rounded object-contain"
                                                loading="lazy"
                                            />
                                        ) : (
                                            <AppWindow className="size-6 text-primary" />
                                        )}
                                    </div>
                                    <div className="min-w-0 grow">
                                        <div className="flex flex-wrap items-center gap-2">
                                            <span className="font-medium">{client.client_name}</span>
                                            {client.consent_preconfigured ? (
                                                <span className="rounded-full bg-primary/10 px-2 py-0.5 text-xs text-primary">
                                                    {translate("Remembered consent")}
                                                </span>
                                            ) : null}
                                            {client.has_active_session ? (
                                                <span className="rounded-full bg-green-500/10 px-2 py-0.5 text-xs text-green-600 dark:text-green-400">
                                                    {translate("Active session")}
                                                </span>
                                            ) : null}
                                        </div>
                                        <div
                                            className="mt-0.5 truncate font-mono text-xs text-muted-foreground"
                                            title={client.client_id}
                                        >
                                            {client.client_id}
                                        </div>
                                        <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
                                            {client.scopes && client.scopes.length > 0 ? (
                                                <span>
                                                    {translate("Scopes")}: {client.scopes.join(" ")}
                                                </span>
                                            ) : null}
                                            <span>
                                                {translate("Last used")}: {formatDateTime(client.last_used_at)}
                                            </span>
                                        </div>
                                    </div>
                                    <Button
                                        id={`oidc-client-revoke-${client.client_id}`}
                                        variant={"ghost"}
                                        color={"destructive"}
                                        aria-label={translate("Revoke access for {{name}}", {
                                            name: client.client_name,
                                        })}
                                        title={translate("Revoke access for {{name}}", { name: client.client_name })}
                                        onClick={() => props.onRevoke(client)}
                                    >
                                        <Trash2 className="size-4" />
                                        {translate("Revoke")}
                                    </Button>
                                </li>
                            ))}
                        </ul>
                    )}
                </div>
            </CardContent>
        </Card>
    );
};

export default OIDCClientsPanel;
