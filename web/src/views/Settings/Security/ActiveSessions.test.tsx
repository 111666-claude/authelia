// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { fireEvent, render, screen, waitFor } from "@testing-library/react";

import { UserSession } from "@services/UserSessions";
import ActiveSessions from "@views/Settings/Security/ActiveSessions";

const mocks = vi.hoisted(() => ({
    createErrorNotification: vi.fn(),
    createSuccessNotification: vi.fn(),
    deleteUserSession: vi.fn(),
    doSignOut: vi.fn(),
    fetchSessions: vi.fn(),
}));

vi.mock("react-i18next", () => ({
    useTranslation: () => ({ t: (key: string) => key }),
}));

vi.mock("@contexts/NotificationsContext", () => ({
    useNotifications: () => ({
        createErrorNotification: mocks.createErrorNotification,
        createSuccessNotification: mocks.createSuccessNotification,
    }),
}));

vi.mock("@services/UserSessions", () => ({
    deleteUserSession: (...args: any[]) => mocks.deleteUserSession(...args),
}));

vi.mock("@hooks/SignOut", () => ({
    useSignOut: () => mocks.doSignOut,
}));

vi.mock("@hooks/UserSessions", () => ({
    useUserSessions: () => [sessionsData, mocks.fetchSessions, inProgress, fetchError],
}));

let sessionsData: undefined | UserSession[];
let inProgress: boolean;
let fetchError: Error | undefined;

const desktopSession: UserSession = {
    cookie_domain: "example.com",
    created_at: "2026-12-01T00:00:00Z",
    current: true,
    device: {
        browser: "Chrome",
        operating_system: "Windows",
        platform: "desktop",
        user_agent: "UA",
    },
    id: "desktop-id",
    last_activity: "2026-12-08T00:00:00Z",
};

const mobileSession: UserSession = {
    cookie_domain: "example.com",
    created_at: "2026-12-02T00:00:00Z",
    current: false,
    device: {
        browser: "Safari",
        operating_system: "iOS",
        platform: "mobile",
        user_agent: "UA",
    },
    id: "mobile-id",
    last_activity: "2026-12-07T00:00:00Z",
};

beforeEach(() => {
    vi.clearAllMocks();
    sessionsData = [desktopSession, mobileSession];
    inProgress = false;
    fetchError = undefined;
});

it("fetches the sessions on mount and renders every device", () => {
    render(<ActiveSessions />);

    expect(mocks.fetchSessions).toHaveBeenCalledOnce();

    const rows = screen.getAllByTestId("session-row");
    expect(rows).toHaveLength(2);

    expect(screen.getByText("Chrome · Windows")).toBeInTheDocument();
    expect(screen.getByText("Safari · iOS")).toBeInTheDocument();
    expect(screen.getByText("This device")).toBeInTheDocument();
});

it("shows the empty state when there are no sessions", () => {
    sessionsData = [];

    render(<ActiveSessions />);

    expect(screen.getByText("No active sessions found")).toBeInTheDocument();
});

it("surfaces a fetch failure as a notification", () => {
    sessionsData = undefined;
    fetchError = new Error("boom");

    render(<ActiveSessions />);

    expect(mocks.createErrorNotification).toHaveBeenCalledWith("There was an issue retrieving your active sessions");
});

it("revokes the selected session after confirmation and refreshes the list", async () => {
    mocks.deleteUserSession.mockResolvedValue(undefined);

    render(<ActiveSessions />);

    const revokeButtons = screen.getAllByRole("button", { name: "Revoke Session" });
    fireEvent.click(revokeButtons[1]);

    expect(screen.getByText("Revoke Session")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Remove" }));

    await waitFor(() => expect(mocks.deleteUserSession).toHaveBeenCalledWith("mobile-id"));

    expect(mocks.createSuccessNotification).toHaveBeenCalledWith("The session was revoked successfully");
    expect(mocks.fetchSessions).toHaveBeenCalledTimes(2);
});

it("notifies without refreshing when revoking fails", async () => {
    mocks.deleteUserSession.mockRejectedValue(new Error("boom"));

    render(<ActiveSessions />);

    fireEvent.click(screen.getAllByRole("button", { name: "Revoke Session" })[0]);
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));

    await waitFor(() =>
        expect(mocks.createErrorNotification).toHaveBeenCalledWith("There was a problem revoking the session"),
    );

    expect(mocks.fetchSessions).toHaveBeenCalledOnce();
});

it("follows the sign out flow when revoking the current session", async () => {
    mocks.deleteUserSession.mockResolvedValue(undefined);

    render(<ActiveSessions />);

    fireEvent.click(screen.getAllByRole("button", { name: "Revoke Session" })[0]);
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));

    await waitFor(() => expect(mocks.deleteUserSession).toHaveBeenCalledWith("desktop-id"));

    expect(mocks.doSignOut).toHaveBeenCalledWith(false);
    expect(mocks.fetchSessions).toHaveBeenCalledOnce();
    expect(mocks.createSuccessNotification).not.toHaveBeenCalled();
});
