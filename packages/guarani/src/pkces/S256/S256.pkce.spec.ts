import { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { createMock } from "@golevelup/ts-vitest";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { Logger } from "../../loggers/logger.ts";
import type { PKCEName } from "../pkce-name.type.ts";
import { S256PKCE } from "./S256.pkce.ts";

describe("S256 PKCE", () => {
  let pkce: S256PKCE;
  const container = new DependencyInjectionContainer();

  const loggerMock = createMock<Logger>();

  beforeEach(() => {
    container.bind(Logger).toValue(loggerMock);
    container.bind(S256PKCE).toSelf().asSingleton();

    pkce = container.resolve(S256PKCE);
  });

  afterEach(() => {
    container.clear();
  });

  describe("name", () => {
    it('should have "S256" as its value.', () => {
      expect(pkce.name).toBe<PKCEName>("S256");
    });
  });

  describe("verify()", () => {
    it("should return false when comparing a Challenge to a different Verifier.", () => {
      expect(pkce.verify("8xJ5XjIsh0YabzxJ4JiXxZyg1aNiRdKgDwjLxm7ul20", "abc123")).toBe(false);
    });

    it("should return true when comparing a Challenge to its Verifier.", () => {
      expect(pkce.verify("8xJ5XjIsh0YabzxJ4JiXxZyg1aNiRdKgDwjLxm7ul20", "abcxyz")).toBe(true);
    });
  });
});
