// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { useTranslation } from "react-i18next";

import { UserSession } from "@services/UserSessions";
import DeleteDialog from "@views/Settings/TwoFactorAuthentication/DeleteDialog";

interface Props {
    open: boolean;
    session?: UserSession;
    onConfirm: () => void;
    onCancel: () => void;
}

const UserSessionRevokeDialog = function (props: Props) {
    const { t: translate } = useTranslation("settings");

    const device = props.session
        ? `${props.session.device.browser} · ${props.session.device.operating_system}`
        : translate("Session");

    return (
        <DeleteDialog
            open={props.open}
            onConfirm={props.onConfirm}
            onCancel={props.onCancel}
            title={translate("Revoke Session")}
            text={translate(
                "The device described as {{device}} will be signed out on its next request. The other devices signed in to your account stay signed in.",
                { device },
            )}
        />
    );
};

export default UserSessionRevokeDialog;
