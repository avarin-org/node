import { Buffer } from "node:buffer";

import { beforeEach, describe, expect, it } from "vitest";

import { DEFAULT_SESSION_COOKIE } from "../../constants.ts";
import type { CookiesSettingsParameters } from "./cookies-settings.parameters.ts";
import { CookiesSettings } from "./cookies-settings.ts";

const invalidSessionCookies: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  "",
];

describe("Cookies Settings", () => {
  describe("constructor", () => {
    let parameters: CookiesSettingsParameters;

    beforeEach(() => {
      parameters = { session: "session" };
    });

    it.each(invalidSessionCookies)("should throw when the provided Session Cookie is invalid.", (session) => {
      const error = new TypeError("The provided Session Cookie is invalid.");
      expect(() => new CookiesSettings({ ...parameters, session })).toThrow(error);
    });

    it("should instantiate a new Cookies Settings with the provided values.", () => {
      expect(new CookiesSettings({ session: "session" })).toStrictEqual<Partial<CookiesSettings>>(
        expect.objectContaining<Partial<CookiesSettings>>({ session: "session" }),
      );
    });

    it("should instantiate a new Cookies Settings with the default values.", () => {
      expect(new CookiesSettings({})).toStrictEqual<Partial<CookiesSettings>>(
        expect.objectContaining<Partial<CookiesSettings>>({ session: DEFAULT_SESSION_COOKIE }),
      );
    });
  });
});
