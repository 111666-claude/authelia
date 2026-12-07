// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { useTranslation } from "react-i18next";

import { useNotifications } from "@contexts/NotificationsContext";
import { OIDCAuthorizedClient } from "@models/OIDCClient";
import { deleteOIDCClient } from "@services/OIDCClients";
import DeleteDialog from "@views/Settings/TwoFactorAuthentication/DeleteDialog";

interface Props {
    open: boolean;
    client?: OIDCAuthorizedClient;
    handleClose: () => void;
}

const OIDCClientDeleteDialog = function (props: Props) {
    const { t: translate } = useTranslation("settings");
    const { createErrorNotification, createSuccessNotification } = useNotifications();

    const handleRemove = async () => {
        if (!props.client) {
            return;
        }

        const item = translate("{{name}} application", { name: props.client.client_name });

        try {
            await deleteOIDCClient(props.client.client_id);
        } catch (err) {
            console.error(err);

            createErrorNotification(
                translate("There was a problem {{action}} the {{item}}", {
                    action: translate("revoking"),
                    item,
                }),
            );

            return;
        }

        createSuccessNotification(
            translate("Successfully {{action}} the {{item}}", {
                action: translate("revoked"),
                item,
            }),
        );

        props.handleClose();
    };

    return (
        <DeleteDialog
            open={props.open}
            onConfirm={() => handleRemove().catch(console.error)}
            onCancel={props.handleClose}
            title={translate("Revoke {{item}}", {
                item: props.client
                    ? translate("{{name}} application", { name: props.client.client_name })
                    : translate("Authorized OpenID Connect Clients"),
            })}
            text={translate(
                "Revoking access invalidates the access and refresh tokens and the remembered consent for the {{name}} application. Its active sessions end immediately, while other applications remain signed in. The application will need to request consent again the next time it is authorized.",
                { name: props.client?.client_name ?? "" },
            )}
        />
    );
};

export default OIDCClientDeleteDialog;
