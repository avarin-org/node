import { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { createMock } from "@golevelup/ts-vitest";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { Logger } from "../../loggers/logger.ts";
import type { PKCEName } from "../pkce-name.type.ts";
import { PlainPKCE } from "./plain.pkce.ts";

describe("Plain PKCE", () => {
  let pkce: PlainPKCE;
  const container = new DependencyInjectionContainer();

  const loggerMock = createMock<Logger>();

  beforeEach(() => {
    container.bind(Logger).toValue(loggerMock);
    container.bind(PlainPKCE).toSelf().asSingleton();

    pkce = container.resolve(PlainPKCE);
  });

  afterEach(() => {
    container.clear();
  });

  describe("name", () => {
    it('should have "plain" as its value.', () => {
      expect(pkce.name).toBe<PKCEName>("plain");
    });
  });

  describe("verify()", () => {
    it("should return false when comparing two different strings.", () => {
      expect(pkce.verify("abcxyz", "abc123")).toBe(false);
    });

    it("should return true when comparing the same strings.", () => {
      expect(pkce.verify("abcxyz", "abcxyz")).toBe(true);
    });
  });
});
