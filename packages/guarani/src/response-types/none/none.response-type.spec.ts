import { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { createMock } from "@golevelup/ts-vitest";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import type { NoneAuthorizationContext } from "../../contexts/authorization/none/none.authorization-context.ts";
import { Logger } from "../../loggers/logger.ts";
import type { ResponseModeName } from "../../response-modes/response-mode-name.type.ts";
import type { NoneAuthorizationResponse } from "../../responses/authorization/none/none.authorization-response.ts";
import type { ResponseTypeName } from "../response-type-name.type.ts";
import { NoneResponseType } from "./none.response-type.ts";

describe("None Response Type", () => {
  let responseType: NoneResponseType;
  const container = new DependencyInjectionContainer();

  const loggerMock = createMock<Logger>();

  beforeEach(() => {
    container.bind(Logger).toValue(loggerMock);
    container.bind(NoneResponseType).toSelf().asSingleton();

    responseType = container.resolve(NoneResponseType);
  });

  afterEach(() => {
    container.clear();
  });

  describe("name", () => {
    it('should have "none" as its value.', () => {
      expect(responseType.name).toBe<ResponseTypeName>("none");
    });
  });

  describe("defaultResponseMode", () => {
    it('should have "query" as its value.', () => {
      expect(responseType.defaultResponseMode).toBe<ResponseModeName>("query");
    });
  });

  describe("forbiddenResponseModes", () => {
    it("should have [] as its value.", () => {
      expect(responseType.forbiddenResponseModes).toStrictEqual<ResponseModeName[]>([]);
    });
  });

  describe("createAuthorizationResponse()", () => {
    const context = {} as NoneAuthorizationContext;

    it("should return a None Authorization Response.", async () => {
      await expect(responseType.createAuthorizationResponse(context)).resolves.toStrictEqual<NoneAuthorizationResponse>(
        {},
      );
    });
  });
});
