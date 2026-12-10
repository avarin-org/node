import { Buffer } from "node:buffer";

import { describe, expect, it } from "vitest";

import type { InjectableToken } from "../../tokens/injectable-token/injectable-token.ts";
import { LazyToken } from "../../tokens/lazy-token/lazy-token.ts";
import { isTokenProvider } from "./token.provider.ts";

const invalidProviders: any[] = [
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
  [],
  {},
];

const invalidUseTokens: any[] = [undefined, null, true, 1, 1.2, 1n, () => 1, {}, []];

const useTokens: InjectableToken[] = ["Buffer", Symbol("Buffer"), Buffer, new LazyToken(() => Buffer)];

describe("Token Provider", () => {
  it.each(invalidProviders)("should return false when the provided Token Provider is invalid.", (provider) => {
    expect(isTokenProvider(provider)).toBe(false);
  });

  it.each(invalidUseTokens)(
    'should return false when the provided Token Provider "useToken" is invalid.',
    (useToken) => {
      expect(isTokenProvider({ useToken })).toBe(false);
    },
  );

  it.each(useTokens)("should return true when the provided Token Provider is valid.", (useToken) => {
    expect(isTokenProvider({ useToken })).toBe(true);
  });
});
