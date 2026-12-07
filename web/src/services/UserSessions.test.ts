// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

import { DeleteWithOptionalResponse, GetWithOptionalData } from "@services/Client";
import { deleteUserSession, getUserSessions } from "@services/UserSessions";

vi.mock("@services/Api", () => ({
    UserSessionsPath: "/user/sessions",
}));
vi.mock("@services/Client", () => ({
    DeleteWithOptionalResponse: vi.fn(),
    GetWithOptionalData: vi.fn(),
}));

it("gets the active sessions", async () => {
    const sessions = [{ current: true, id: "one" }];
    (GetWithOptionalData as any).mockResolvedValue(sessions);

    const result = await getUserSessions();

    expect(GetWithOptionalData).toHaveBeenCalledWith("/user/sessions", undefined);
    expect(result).toBe(sessions);
});

it("passes an abort signal when fetching the active sessions", async () => {
    const signal = new AbortController().signal;
    (GetWithOptionalData as any).mockResolvedValue([]);

    await getUserSessions(signal);

    expect(GetWithOptionalData).toHaveBeenCalledWith("/user/sessions", signal);
});

it("revokes a session by its encoded identifier", async () => {
    (DeleteWithOptionalResponse as any).mockResolvedValue(undefined);

    await deleteUserSession("abc/123");

    expect(DeleteWithOptionalResponse).toHaveBeenCalledWith("/user/sessions/abc%2F123");
});
