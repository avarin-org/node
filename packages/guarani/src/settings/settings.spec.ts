import { Buffer } from "node:buffer";
import { URL } from "node:url";

import { beforeEach, describe, expect, it } from "vitest";

import { DEFAULT_MINIMUM_MAX_AGE, DEFAULT_SESSION_COOKIE } from "../constants.ts";
import type { CookiesSettings } from "./cookies/cookies-settings.ts";
import type { InteractionsSettings } from "./interactions/interactions-settings.ts";
import type { SettingsParameters } from "./settings.parameters.ts";
import { Settings } from "./settings.ts";

const invalidParameters: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  [],
];

const invalidIssuers: any[] = [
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

const invalidSecretKeys: any[] = [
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

const invalidMinimumMaxAges: any[] = [
  undefined,
  null,
  true,
  1n,
  "a",
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  1.1,
  0,
  -1,
];

const invalidEnableAuthorizationResponseIssuerIdentifiers: any[] = [
  undefined,
  null,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  {},
  [],
];

const invalidScopes: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer,
  Buffer.alloc(0),
  () => 1,
  {},
  [],
  [undefined],
  [null],
  [true],
  [1],
  [1.2],
  [1n],
  [Symbol("a")],
  [Buffer],
  [Buffer.alloc(0)],
  [() => 1],
  [{}],
  [[]],
  [""],
  ["foo", "foo", "bar"],
];

const invalidIdTokenSignatureAlgorithms: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  [undefined],
  [null],
  [true],
  [1],
  [1.2],
  [1n],
  [Symbol("a")],
  [Buffer],
  [Buffer.alloc(1)],
  [() => 1],
  [{}],
  [[]],
  [""],
];

const invalidIdTokenKeyWrapAlgorithms: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  [undefined],
  [null],
  [true],
  [1],
  [1.2],
  [1n],
  [Symbol("a")],
  [Buffer],
  [Buffer.alloc(1)],
  [() => 1],
  [{}],
  [[]],
  [""],
];

const invalidIdTokenContentEncryptionAlgorithms: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  [undefined],
  [null],
  [true],
  [1],
  [1.2],
  [1n],
  [Symbol("a")],
  [Buffer],
  [Buffer.alloc(1)],
  [() => 1],
  [{}],
  [[]],
  [""],
];

const invalidUiLocales: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  [undefined],
  [null],
  [true],
  [1],
  [1.2],
  [1n],
  [Symbol("a")],
  [Buffer],
  [Buffer.alloc(1)],
  [() => 1],
  [{}],
  [[]],
  [""],
];

const invalidAcrValues: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  [undefined],
  [null],
  [true],
  [1],
  [1.2],
  [1n],
  [Symbol("a")],
  [Buffer],
  [Buffer.alloc(1)],
  [() => 1],
  [{}],
  [[]],
  [""],
];

const invalidInteractionsSettings: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  [],
];

const invalidCookiesSettings: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  [],
];

describe("Settings", () => {
  describe("constructor", () => {
    let parameters: SettingsParameters;

    beforeEach(() => {
      parameters = {
        acrValues: ["phr"],
        cookies: {
          session: "session",
        },
        enableAuthorizationResponseIssuerIdentifier: true,
        idTokenContentEncryptionAlgorithms: ["A128GCM"],
        idTokenKeyWrapAlgorithms: ["RSA-OAEP"],
        idTokenSignatureAlgorithms: ["ES256"],
        interactions: {
          accountSelectionUrl: "https://provider.example.com/oidc/account-selection",
          consentUrl: "https://provider.example.com/oidc/consent",
          errorUrl: "https://provider.example.com/oidc/error",
          loginUrl: "https://provider.example.com/oidc/login",
          registrationUrl: "https://provider.example.com/oidc/registration",
        },
        issuer: "https://provider.example.com",
        minimumMaxAge: 86_400,
        scopes: ["openid", "profile", "email", "phone", "address", "offline_access", "foo", "bar", "baz", "qux"],
        secretKey: "bdhUXyjiuMa-6KmAo1zzcOsurKmXek9so8PonsFV1pXQG5k1-fxrRQ6UgieKejMD",
        uiLocales: ["en"],
      };
    });

    it.each(invalidParameters)("should throw when the provided Settings Parameters is invalid.", (_parameters) => {
      const error = new TypeError("The provided Settings Parameters is invalid.");
      expect(() => new Settings(_parameters)).toThrow(error);
    });

    it.each(invalidIssuers)("should throw when the provided Issuer URL is invalid.", (issuer) => {
      const error = new TypeError("The provided Issuer URL is invalid.");
      expect(() => new Settings({ ...parameters, issuer })).toThrow(error);
    });

    it.each(invalidSecretKeys)("should throw when the provided Secret Key is invalid.", (secretKey) => {
      const error = new TypeError("The provided Secret Key is invalid.");
      expect(() => new Settings({ ...parameters, secretKey })).toThrow(error);
    });

    it.each(invalidMinimumMaxAges)("should throw when the provided Minimum Max Age is invalid.", (minimumMaxAge) => {
      const error = new TypeError("The provided Minimum Max Age is invalid.");
      expect(() => new Settings({ ...parameters, minimumMaxAge })).toThrow(error);
    });

    it.each(invalidEnableAuthorizationResponseIssuerIdentifiers)(
      "should throw when the provided Enable Authorization Response Issuer Identifier is invalid.",
      (enableAuthorizationResponseIssuerIdentifier) => {
        const error = new TypeError("The provided Enable Authorization Response Issuer Identifier is invalid.");
        expect(() => new Settings({ ...parameters, enableAuthorizationResponseIssuerIdentifier })).toThrow(error);
      },
    );

    it.each(invalidScopes)("should throw when the provided Scopes is invalid.", (scopes) => {
      const error = new TypeError("The provided Scopes is invalid.");
      expect(() => new Settings({ ...parameters, scopes })).toThrow(error);
    });

    it.each(invalidIdTokenSignatureAlgorithms)(
      "should throw when the provided ID Token Signature Algorithms is invalid.",
      (idTokenSignatureAlgorithms) => {
        const error = new TypeError("The provided ID Token Signature Algorithms is invalid.");
        expect(() => new Settings({ ...parameters, idTokenSignatureAlgorithms })).toThrow(error);
      },
    );

    it.each(invalidIdTokenKeyWrapAlgorithms)(
      "should throw when the provided ID Token Key Wrap Algorithms is invalid.",
      (idTokenKeyWrapAlgorithms) => {
        const error = new TypeError("The provided ID Token Key Wrap Algorithms is invalid.");
        expect(() => new Settings({ ...parameters, idTokenKeyWrapAlgorithms })).toThrow(error);
      },
    );

    it.each(invalidIdTokenContentEncryptionAlgorithms)(
      "should throw when the provided ID Token Content Encryption Algorithms is invalid.",
      (idTokenContentEncryptionAlgorithms) => {
        const error = new TypeError("The provided ID Token Content Encryption Algorithms is invalid.");
        expect(() => new Settings({ ...parameters, idTokenContentEncryptionAlgorithms })).toThrow(error);
      },
    );

    it.each(invalidUiLocales)("should throw when the provided UI Locales is invalid.", (uiLocales) => {
      const error = new TypeError("The provided UI Locales is invalid.");
      expect(() => new Settings({ ...parameters, uiLocales })).toThrow(error);
    });

    it.each(invalidAcrValues)(
      "should throw when the provided Authentication Context Class References is invalid.",
      (acrValues) => {
        const error = new TypeError("The provided Authentication Context Class References is invalid.");
        expect(() => new Settings({ ...parameters, acrValues })).toThrow(error);
      },
    );

    it.each(invalidInteractionsSettings)(
      "should throw when the provided Interactions Settings is invalid.",
      (interactions) => {
        const error = new TypeError("The provided Interactions Settings is invalid.");
        expect(() => new Settings({ ...parameters, interactions })).toThrow(error);
      },
    );

    it.each(invalidCookiesSettings)("should throw when the provided Cookies Settings is invalid.", (cookies) => {
      const error = new TypeError("The provided Cookies Settings is invalid.");
      expect(() => new Settings({ ...parameters, cookies })).toThrow(error);
    });

    it("should throw when not providing an ID Token Key Wrap Algorithm and providing an ID Token Content Encryption Algorithm.", () => {
      Reflect.deleteProperty(parameters, "idTokenKeyWrapAlgorithms");

      const error = new TypeError("Missing required ID Token Key Wrap Algorithms when using ID Token Encryption.");

      expect(() => new Settings(parameters)).toThrow(error);
    });

    it("should throw when not providing an ID Token Content Encryption Algorithm and providing an ID Token Key Wrap Algorithm.", () => {
      Reflect.deleteProperty(parameters, "idTokenContentEncryptionAlgorithms");

      const error = new TypeError(
        "Missing required ID Token Content Encryption Algorithms when using ID Token Encryption.",
      );

      expect(() => new Settings(parameters)).toThrow(error);
    });

    it("should instantiate a new Settings with the provided values.", () => {
      expect(new Settings(parameters)).toStrictEqual<Partial<Settings>>(
        expect.objectContaining<Partial<Settings>>({
          acrValues: ["phr"],
          cookies: expect.objectContaining<CookiesSettings>({
            session: "session",
          }),
          enableAuthorizationResponseIssuerIdentifier: true,
          idTokenContentEncryptionAlgorithms: ["A128GCM"],
          idTokenKeyWrapAlgorithms: ["RSA-OAEP"],
          idTokenSignatureAlgorithms: ["ES256"],
          interactions: expect.objectContaining<InteractionsSettings>({
            accountSelectionUrl: new URL("https://provider.example.com/oidc/account-selection"),
            consentUrl: new URL("https://provider.example.com/oidc/consent"),
            errorUrl: new URL("https://provider.example.com/oidc/error"),
            loginUrl: new URL("https://provider.example.com/oidc/login"),
            registrationUrl: new URL("https://provider.example.com/oidc/registration"),
          }),
          issuer: new URL("https://provider.example.com"),
          minimumMaxAge: 86_400,
          scopes: ["openid", "profile", "email", "phone", "address", "offline_access", "foo", "bar", "baz", "qux"],
          secretKey: "bdhUXyjiuMa-6KmAo1zzcOsurKmXek9so8PonsFV1pXQG5k1-fxrRQ6UgieKejMD",
          uiLocales: ["en"],
        }),
      );
    });

    it("should instantiate a new Settings with the default values.", () => {
      expect(
        new Settings({
          idTokenSignatureAlgorithms: ["ES256"],
          interactions: {
            accountSelectionUrl: "https://provider.example.com/oidc/account-selection",
            consentUrl: "https://provider.example.com/oidc/consent",
            errorUrl: "https://provider.example.com/oidc/error",
            loginUrl: "https://provider.example.com/oidc/login",
            registrationUrl: "https://provider.example.com/oidc/registration",
          },
          issuer: "https://provider.example.com",
          scopes: ["openid", "profile", "email", "phone", "address", "offline_access", "foo", "bar", "baz", "qux"],
          secretKey: "bdhUXyjiuMa-6KmAo1zzcOsurKmXek9so8PonsFV1pXQG5k1-fxrRQ6UgieKejMD",
        }),
      ).toStrictEqual<Partial<Settings>>(
        expect.objectContaining<Partial<Settings>>({
          acrValues: [],
          cookies: expect.objectContaining<CookiesSettings>({
            session: DEFAULT_SESSION_COOKIE,
          }),
          enableAuthorizationResponseIssuerIdentifier: false,
          idTokenContentEncryptionAlgorithms: [],
          idTokenKeyWrapAlgorithms: [],
          idTokenSignatureAlgorithms: ["ES256"],
          interactions: expect.objectContaining<InteractionsSettings>({
            accountSelectionUrl: new URL("https://provider.example.com/oidc/account-selection"),
            consentUrl: new URL("https://provider.example.com/oidc/consent"),
            errorUrl: new URL("https://provider.example.com/oidc/error"),
            loginUrl: new URL("https://provider.example.com/oidc/login"),
            registrationUrl: new URL("https://provider.example.com/oidc/registration"),
          }),
          issuer: new URL("https://provider.example.com"),
          minimumMaxAge: DEFAULT_MINIMUM_MAX_AGE,
          scopes: ["openid", "profile", "email", "phone", "address", "offline_access", "foo", "bar", "baz", "qux"],
          secretKey: "bdhUXyjiuMa-6KmAo1zzcOsurKmXek9so8PonsFV1pXQG5k1-fxrRQ6UgieKejMD",
          uiLocales: [],
        }),
      );
    });
  });
});
