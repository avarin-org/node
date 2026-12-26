import { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { createMock } from "@golevelup/ts-vitest";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { DataAccess } from "../../../data-access/data-access.ts";
import { Display } from "../../../displays/display.ts";
import { ScopeHandler } from "../../../handlers/scope/scope.handler.ts";
import { Logger } from "../../../loggers/logger.ts";
import type { ResponseModeName } from "../../../response-modes/response-mode-name.type.ts";
import { ResponseMode } from "../../../response-modes/response-mode.ts";
import type { ResponseTypeName } from "../../../response-types/response-type-name.type.ts";
import { ResponseType } from "../../../response-types/response-type.ts";
import { Settings } from "../../../settings/settings.ts";
import { AuthorizationValidator } from "../authorization-validator.ts";
import { NoneAuthorizationValidator } from "./none.authorization-validator.ts";

describe("None Authorization Validator", () => {
  let validator: NoneAuthorizationValidator;
  const container = new DependencyInjectionContainer();

  const loggerMock = createMock<Logger>();
  const dataAccessMock = createMock<DataAccess>();
  const settingsMock = createMock<Settings>();
  const scopeHandlerMock = createMock<ScopeHandler>();
  const responseTypeMock = createMock<ResponseType>();
  const responseModeMock = createMock<ResponseMode>();
  const displayMock = createMock<Display>();

  beforeEach(() => {
    container.bind(Logger).toValue(loggerMock);
    container.bind(DataAccess).toValue(dataAccessMock);
    container.bind(Settings).toValue(settingsMock);
    container.bind(ScopeHandler).toValue(scopeHandlerMock);
    container.bind(ResponseType).toValue(responseTypeMock);
    container.bind(ResponseMode).toValue(responseModeMock);
    container.bind(Display).toValue(displayMock);
    container.bind(NoneAuthorizationValidator).toSelf().asSingleton();

    validator = container.resolve(NoneAuthorizationValidator);
  });

  afterEach(() => {
    container.clear();
  });

  describe("name", () => {
    it('should have "none" as its value.', () => {
      expect(validator.name).toBe<ResponseTypeName>("none");
    });
  });

  describe("forbiddenResponseModes", () => {
    it("should have an empty array as its value.", () => {
      expect(validator["forbiddenResponseModes"]).toStrictEqual<ResponseModeName[]>([]);
    });
  });

  describe("constructor", () => {
    it("should be an instance of the Authorization Validator.", () => {
      expect(Object.getPrototypeOf(NoneAuthorizationValidator)).toBe(AuthorizationValidator);
    });
  });
});
