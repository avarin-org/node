import { Buffer } from "node:buffer";

import { describe, expect, it } from "vitest";

import { LazyToken } from "../lazy-token/lazy-token.ts";
import type { InjectableToken } from "./injectable-token.ts";
import { isInjectableToken } from "./injectable-token.ts";

const invalidTokens: any[] = [undefined, null, true, 1, 1.2, 1n, Buffer.alloc(0), () => 1, {}, []];
const validTokens: InjectableToken[] = ["Buffer", Symbol("Buffer"), Buffer, new LazyToken(() => Buffer)];

describe("Injectable Token", () => {
  it.each(invalidTokens)("should return false when the provided Injectable Token is invalid.", (token) => {
    expect(isInjectableToken(token)).toBe(false);
  });

  it.each(validTokens)("should return true when the provided Injectable Token is valid.", (token) => {
    expect(isInjectableToken(token)).toBe(true);
  });
});
