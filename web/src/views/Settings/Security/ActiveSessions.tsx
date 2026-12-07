// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useState } from "react";

import { Laptop, Monitor, Smartphone, Tablet, Trash2 } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Badge } from "@components/UI/Badge";
import { Button } from "@components/UI/Button";
import { Card } from "@components/UI/Card";
import { Spinner } from "@components/UI/Spinner";
import { useNotifications } from "@contexts/NotificationsContext";
import { getRelativeTimeString } from "@hooks/RelativeTimeString";
import { useSignOut } from "@hooks/SignOut";
import { useUserSessions } from "@hooks/UserSessions";
import { UserSession, deleteUserSession } from "@services/UserSessions";
import UserSessionRevokeDialog from "@views/Settings/Security/UserSessionRevokeDialog";

function deviceIcon(platform: string) {
    const className = "size-5 shrink-0";

    switch (platform) {
        case "mobile":
            return <Smartphone className={className} />;
        case "tablet":
            return <Tablet className={className} />;
        case "desktop":
            return <Monitor className={className} />;
        default:
            return <Laptop className={className} />;
    }
}

function SessionRow({ onRevoke, session }: { session: UserSession; onRevoke: (session: UserSession) => void }) {
    const { t: translate } = useTranslation("settings");

    const lastActivity = session.last_activity ? new Date(session.last_activity) : null;

    return (
        <div
            className="flex items-center gap-3 rounded border border-muted-foreground/50 p-3"
            data-testid="session-row"
        >
            <div className="text-muted-foreground">{deviceIcon(session.device.platform)}</div>

            <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                    <p className="font-medium" data-testid="session-device">
                        {session.device.browser} · {session.device.operating_system}
                    </p>
                    {session.current ? <Badge variant="secondary">{translate("This device")}</Badge> : null}
                </div>
                <p className="text-sm text-muted-foreground" data-testid="session-activity">
                    {translate("Last active")}: {getRelativeTimeString(lastActivity)}
                </p>
                <p className="text-xs text-muted-foreground/80" data-testid="session-domain">
                    {session.cookie_domain}
                </p>
            </div>

            <Button
                variant="ghost"
                color="destructive"
                aria-label={translate("Revoke Session")}
                onClick={() => onRevoke(session)}
            >
                <Trash2 className="size-4" />
            </Button>
        </div>
    );
}

const ActiveSessions = function () {
    const { t: translate } = useTranslation("settings");
    const { createErrorNotification, createSuccessNotification } = useNotifications();
    const doSignOut = useSignOut();

    const [sessions, fetchSessions, inProgress, fetchError] = useUserSessions();
    const [revoking, setRevoking] = useState<undefined | UserSession>(undefined);

    useEffect(() => {
        fetchSessions();
    }, [fetchSessions]);

    useEffect(() => {
        if (fetchError) {
            createErrorNotification(translate("There was an issue retrieving your active sessions"));
        }
    }, [fetchError, createErrorNotification, translate]);

    const handleRevoke = useCallback(async () => {
        if (!revoking) {
            return;
        }

        const target = revoking;

        try {
            await deleteUserSession(target.id);
        } catch (err) {
            console.error(err);

            createErrorNotification(translate("There was a problem revoking the session"));
            setRevoking(undefined);

            return;
        }

        setRevoking(undefined);

        // Revoking the current session is equivalent to signing out: follow the normal sign out flow rather than
        // refetching a list the now anonymous request can no longer read.
        if (target.current) {
            doSignOut(false);

            return;
        }

        createSuccessNotification(translate("The session was revoked successfully"));
        fetchSessions();
    }, [revoking, createErrorNotification, createSuccessNotification, doSignOut, fetchSessions, translate]);

    return (
        <Card className="w-full">
            <div className="flex flex-col gap-3 p-4">
                <h2 className="text-lg font-semibold">{translate("Active Sessions")}</h2>

                {inProgress && !sessions ? <Spinner /> : null}

                {sessions && sessions.length === 0 ? (
                    <p className="text-sm text-muted-foreground">{translate("No active sessions found")}</p>
                ) : null}

                <div className="flex flex-col gap-2">
                    {sessions?.map((session) => (
                        <SessionRow key={session.id} session={session} onRevoke={setRevoking} />
                    ))}
                </div>
            </div>

            <UserSessionRevokeDialog
                open={revoking !== undefined}
                session={revoking}
                onConfirm={() => {
                    handleRevoke().catch(console.error);
                }}
                onCancel={() => setRevoking(undefined)}
            />
        </Card>
    );
};

export default ActiveSessions;
