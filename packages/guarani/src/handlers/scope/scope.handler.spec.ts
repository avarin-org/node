import { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { createMock } from "@golevelup/ts-vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { Client } from "../../entities/client.ts";
import { AccessDeniedError } from "../../errors/access-denied/access-denied.error.ts";
import { InvalidScopeError } from "../../errors/invalid-scope/invalid-scope.error.ts";
import { Logger } from "../../loggers/logger.ts";
import { Settings } from "../../settings/settings.ts";
import { ScopeHandler } from "./scope.handler.ts";

const requestedSupportedScopes: string[][][] = [
  [[]],
  [["foo"]],
  [["bar", "baz"]],
  [["foo", "bar", "baz"]],
  [["foo", "baz", "bar"]],
];

const requestedScopes: string[][][] = [[["foo"]], [["foo", "bar"]]];

describe("Scope Handler", () => {
  let handler: ScopeHandler;
  const container = new DependencyInjectionContainer();

  const loggerMock = createMock<Logger>();
  const settingsMock = createMock<Settings>({ scopes: ["foo", "bar", "baz", "qux"] });

  const client: Client = createMock<Client>({ id: "client_id", scopes: ["foo", "bar"] });

  beforeEach(() => {
    container.bind(Logger).toValue(loggerMock);
    container.bind(Settings).toValue(settingsMock);
    container.bind(ScopeHandler).toSelf().asSingleton();

    handler = container.resolve(ScopeHandler);
  });

  afterEach(() => {
    container.clear();
    vi.resetAllMocks();
  });

  describe("checkRequestedScopes()", () => {
    it("should throw when requesting an unsupported Scope.", () => {
      const error = new InvalidScopeError('Unsupported Scope "unknown".');
      expect(() => handler.checkRequestedScopes(["foo", "unknown", "qux"])).toThrow(error);

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[ScopeHandler] Unsupported Scope "unknown"',
        "572f1f77-cf6d-463e-9c87-7a81bd69b851",
        { requested_scopes: ["foo", "unknown", "qux"] },
        error,
      );
    });

    it.each(requestedSupportedScopes)("should not throw when requesting supported Scopes.", (scopes) => {
      expect(() => handler.checkRequestedScopes(scopes)).not.toThrow();
    });
  });

  describe("getAllowedScopes()", () => {
    it("should return the default Scopes of the Client when a Scope is not requested.", () => {
      expect(handler.getAllowedScopes(client, [])).toStrictEqual(client.scopes);

      expect(loggerMock.debug).toHaveBeenLastCalledWith(
        "[ScopeHandler] Completed getAllowedScopes()",
        "0b453fad-5cfd-4003-aa6d-93bbd8a6f7f9",
        { allowed_scopes: ["foo", "bar"], client, requested_scopes: [] },
      );
    });

    it("should throw when the Client requests a Scope it's not allowed to.", () => {
      const error = new AccessDeniedError('The Client is not allowed to request the Scope "qux".');
      expect(() => handler.getAllowedScopes(client, ["foo", "qux"])).toThrow(error);

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[ScopeHandler] The Client is not allowed to request the Scope "qux"',
        "345c0252-3622-460b-a940-9997c35fee38",
        { client, requested_scopes: ["foo", "qux"] },
        error,
      );
    });

    it.each(requestedScopes)("should return the Scope requested by the Client.", (scopes) => {
      expect(handler.getAllowedScopes(client, scopes)).toStrictEqual(scopes);

      expect(loggerMock.debug).toHaveBeenLastCalledWith(
        "[ScopeHandler] Completed getAllowedScopes()",
        "0ed273d8-04d3-40ac-b53b-5a8a00ba8034",
        { allowed_scopes: scopes, client, requested_scopes: scopes },
      );
    });
  });
});
