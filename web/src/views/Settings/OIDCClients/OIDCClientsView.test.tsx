// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { render, screen, waitFor, within } from "@testing-library/react";
import { expect, it, vi } from "vitest";

import OIDCClientsView from "@views/Settings/OIDCClients/OIDCClientsView";

const getOIDCClients = vi.fn();
const createErrorNotification = vi.fn();
const createSuccessNotification = vi.fn();

vi.mock("react-i18next", () => ({
    useTranslation: () => ({
        t: (key: string, options?: Record<string, unknown>) =>
            options ? key.replace(/\{\{(\w+)\}\}/g, (_match, name: string) => String(options[name] ?? "")) : key,
    }),
}));

vi.mock("@contexts/NotificationsContext", () => ({
    useNotifications: () => ({
        createErrorNotification,
        createSuccessNotification,
    }),
}));

vi.mock("@services/OIDCClients", () => ({
    deleteOIDCClient: vi.fn(),
    getOIDCClients: (...args: unknown[]) => getOIDCClients(...args),
}));

vi.mock("@views/Settings/OIDCClients/OIDCClientDeleteDialog", () => ({
    default: ({ client, open }: { open: boolean; client?: { client_name: string } }) =>
        open ? <div data-testid="oidc-delete-dialog">{client?.client_name}</div> : null,
}));

beforeEach(() => {
    getOIDCClients.mockReset();
    createErrorNotification.mockReset();
    createSuccessNotification.mockReset();
});

it("renders the authorized clients returned by the service", async () => {
    getOIDCClients.mockResolvedValue({
        clients: [
            {
                client_id: "client-a",
                client_name: "Boundary Client A",
                consent_preconfigured: true,
                created_at: "2026-01-01T00:00:00Z",
                has_active_session: true,
                last_used_at: "2026-06-01T12:00:00Z",
                scopes: ["openid", "offline_access"],
            },
            {
                client_id: "client-b",
                client_name: "Boundary Client B",
                consent_preconfigured: false,
                created_at: "2026-01-02T00:00:00Z",
                has_active_session: true,
                last_used_at: "2026-06-02T12:00:00Z",
            },
        ],
    });

    render(<OIDCClientsView />);

    await waitFor(() => expect(screen.getByText("Boundary Client A")).toBeInTheDocument());
    expect(screen.getByText("Boundary Client B")).toBeInTheDocument();
    expect(screen.getByText("client-a")).toBeInTheDocument();
    expect(screen.getByText("Remembered consent")).toBeInTheDocument();
    expect(screen.getAllByText("Active session")).toHaveLength(2);
});

it("renders the empty state when no clients are authorized", async () => {
    getOIDCClients.mockResolvedValue({ clients: [] });

    render(<OIDCClientsView />);

    await waitFor(() => expect(screen.getByText("No OpenID Connect clients are authorized")).toBeInTheDocument());
});

it("opens the revoke dialog for the selected client", async () => {
    getOIDCClients.mockResolvedValue({
        clients: [
            {
                client_id: "client-a",
                client_name: "Boundary Client A",
                consent_preconfigured: true,
                created_at: "2026-01-01T00:00:00Z",
                has_active_session: true,
                last_used_at: "2026-06-01T12:00:00Z",
            },
        ],
    });

    render(<OIDCClientsView />);

    await waitFor(() => expect(screen.getByText("Boundary Client A")).toBeInTheDocument());

    screen.getByRole("button", { name: /Revoke access for Boundary Client A/ }).click();

    const dialog = await waitFor(() => screen.getByTestId("oidc-delete-dialog"));
    expect(within(dialog).getByText("Boundary Client A")).toBeInTheDocument();
});

it("shows a retry action when the list fails to load", async () => {
    getOIDCClients.mockRejectedValue(new Error("network"));

    render(<OIDCClientsView />);

    await waitFor(() =>
        expect(screen.getByText("Unable to load the authorized OpenID Connect clients")).toBeInTheDocument(),
    );

    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
    expect(createErrorNotification).toHaveBeenCalled();
});
