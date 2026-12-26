import { Buffer } from "node:buffer";
import { URL } from "node:url";

import { beforeEach, describe, expect, it } from "vitest";

import type { InteractionsSettingsParameters } from "./interactions-settings.parameters.ts";
import { InteractionsSettings } from "./interactions-settings.ts";

const invalidErrorUrls: any[] = [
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
  "a",
];

const invalidRegistrationUrls: any[] = [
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
  "a",
];

const invalidAccountSelectionUrls: any[] = [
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
  "a",
];

const invalidLoginUrls: any[] = [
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
  "a",
];

const invalidConsentUrls: any[] = [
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
  "a",
];

describe("Interactions Settings", () => {
  describe("constructor", () => {
    let parameters: InteractionsSettingsParameters;

    beforeEach(() => {
      parameters = {
        accountSelectionUrl: "https://provider.example.com/oidc/account-selection",
        consentUrl: "https://provider.example.com/oidc/consent",
        errorUrl: "https://provider.example.com/oidc/error",
        loginUrl: "https://provider.example.com/oidc/login",
        registrationUrl: "https://provider.example.com/oidc/registration",
      };
    });

    it.each(invalidErrorUrls)("should throw when the provided Error Page URL is invalid.", (errorUrl) => {
      const error = new TypeError("The provided Error Page URL is invalid.");
      expect(() => new InteractionsSettings({ ...parameters, errorUrl })).toThrow(error);
    });

    it.each(invalidRegistrationUrls)(
      "should throw when the provided Registration Page URL is invalid.",
      (registrationUrl) => {
        const error = new TypeError("The provided Registration Page URL is invalid.");
        expect(() => new InteractionsSettings({ ...parameters, registrationUrl })).toThrow(error);
      },
    );

    it.each(invalidAccountSelectionUrls)(
      "should throw when the provided Account Selection Page URL is invalid.",
      (accountSelectionUrl) => {
        const error = new TypeError("The provided Account Selection Page URL is invalid.");
        expect(() => new InteractionsSettings({ ...parameters, accountSelectionUrl })).toThrow(error);
      },
    );

    it.each(invalidLoginUrls)("should throw when the provided Login Page URL is invalid.", (loginUrl) => {
      const error = new TypeError("The provided Login Page URL is invalid.");
      expect(() => new InteractionsSettings({ ...parameters, loginUrl })).toThrow(error);
    });

    it.each(invalidConsentUrls)("should throw when the provided Consent Page URL is invalid.", (consentUrl) => {
      const error = new TypeError("The provided Consent Page URL is invalid.");
      expect(() => new InteractionsSettings({ ...parameters, consentUrl })).toThrow(error);
    });

    it("should instantiate a new Interactions Settings.", () => {
      expect(new InteractionsSettings(parameters)).toStrictEqual<Partial<InteractionsSettings>>(
        expect.objectContaining<Partial<InteractionsSettings>>({
          accountSelectionUrl: new URL("https://provider.example.com/oidc/account-selection"),
          consentUrl: new URL("https://provider.example.com/oidc/consent"),
          errorUrl: new URL("https://provider.example.com/oidc/error"),
          loginUrl: new URL("https://provider.example.com/oidc/login"),
          registrationUrl: new URL("https://provider.example.com/oidc/registration"),
        }),
      );
    });
  });
});
