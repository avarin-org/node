import type { ParsedUrlQueryInput } from "node:querystring";

import { createMock } from "@golevelup/ts-vitest";
import { describe, expect, it } from "vitest";

import type { AccessToken } from "../../entities/access-token.ts";
import { createTokenResponse } from "./create-token-response.ts";

describe("createTokenResponse()", () => {
  it("should return a Token Response based on the data of the provided Access Token.", () => {
    const scopes = ["foo", "bar"];

    const accessToken = createMock<AccessToken>({
      expiresAt: new Date(Date.now() + 3_600_000),
      id: "access_token",
      scopes,
      type: "Bearer",
    });

    expect(createTokenResponse(accessToken)).toStrictEqual<ParsedUrlQueryInput>({
      access_token: "access_token",
      expires_in: 3600,
      scope: "foo bar",
      token_type: "Bearer",
    });
  });
});
