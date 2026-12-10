import { Buffer } from "node:buffer";

import { describe, expect, it } from "vitest";

import { TokenNotRegisteredError } from "./token-not-registered.error.ts";

describe("Token Not Registered Error", () => {
  describe("constructor", () => {
    it("should instantiate a Token Not Registered Error with a class Token.", () => {
      const error = new TokenNotRegisteredError(Buffer);
      expect(error.message).toBe('The Token "Buffer" is not registered.');
    });

    it("should instantiate a Token Not Registered Error with a non-class Token.", () => {
      const error = new TokenNotRegisteredError(Symbol("Foo"));
      expect(error.message).toBe('The Token "Symbol(Foo)" is not registered.');
    });
  });
});
