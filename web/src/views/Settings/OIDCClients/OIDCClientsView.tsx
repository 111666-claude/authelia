// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useState } from "react";

import { useTranslation } from "react-i18next";

import { Button } from "@components/UI/Button";
import { Card, CardContent } from "@components/UI/Card";
import { Spinner } from "@components/UI/Spinner";
import { useNotifications } from "@contexts/NotificationsContext";
import { useRemoteCall } from "@hooks/RemoteCall";
import { OIDCAuthorizedClient } from "@models/OIDCClient";
import { getOIDCClients } from "@services/OIDCClients";
import OIDCClientDeleteDialog from "@views/Settings/OIDCClients/OIDCClientDeleteDialog";
import OIDCClientsPanel from "@views/Settings/OIDCClients/OIDCClientsPanel";

const OIDCClientsView = function () {
    const { t: translate } = useTranslation("settings");
    const { createErrorNotification } = useNotifications();

    const [clientsResponse, fetchClients, , fetchClientsError] = useRemoteCall(getOIDCClients);

    const [refreshState, setRefreshState] = useState(0);
    const [deleteOpen, setDeleteOpen] = useState(false);
    const [deleteClient, setDeleteClient] = useState<OIDCAuthorizedClient | undefined>();

    const handleRefresh = useCallback(() => {
        setRefreshState((state) => state + 1);
    }, []);

    useEffect(() => {
        fetchClients();
    }, [fetchClients, refreshState]);

    useEffect(() => {
        if (fetchClientsError) {
            createErrorNotification(
                translate("There was an issue retrieving the {{item}}", {
                    item: translate("Authorized OpenID Connect Clients"),
                }),
            );
        }
    }, [fetchClientsError, createErrorNotification, translate]);

    const handleRevoke = useCallback((client: OIDCAuthorizedClient) => {
        setDeleteClient(client);
        setDeleteOpen(true);
    }, []);

    const handleDialogClose = useCallback(() => {
        setDeleteOpen(false);
        setDeleteClient(undefined);
        handleRefresh();
    }, [handleRefresh]);

    const clients = clientsResponse?.clients ?? [];

    return (
        <div className="grid grid-cols-1 gap-4">
            {clientsResponse === undefined ? (
                <Card>
                    <CardContent className="flex justify-center p-6">
                        {fetchClientsError ? (
                            <div className="flex flex-col items-center gap-3">
                                <p className="text-sm text-muted-foreground">
                                    {translate("Unable to load the authorized OpenID Connect clients")}
                                </p>
                                <Button
                                    id="oidc-clients-retry"
                                    variant={"outline"}
                                    color={"primary"}
                                    onClick={fetchClients}
                                >
                                    {translate("Retry")}
                                </Button>
                            </div>
                        ) : (
                            <Spinner size={20} />
                        )}
                    </CardContent>
                </Card>
            ) : (
                <OIDCClientsPanel clients={clients} onRevoke={handleRevoke} />
            )}
            <OIDCClientDeleteDialog open={deleteOpen} client={deleteClient} handleClose={handleDialogClose} />
        </div>
    );
};

export default OIDCClientsView;
