import { Buffer } from "node:buffer";

import { describe, expect, it } from "vitest";

import type { FactoryProvider } from "./factory.provider.ts";
import { isFactoryProvider } from "./factory.provider.ts";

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

const invalidUseFactories: any[] = [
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
  {},
  [],
];

const invalidInjects: any[] = [undefined, null, true, 1, 1.2, 1n, Buffer.alloc(0), () => 1, {}];

const providers: FactoryProvider<unknown>[] = [
  { inject: [], useFactory: () => 1 },
  { inject: ["ITEM"], useFactory: (item: string) => item.split(" ") },
  { inject: [{ token: "ITEM" }], useFactory: (item: string) => item.split(" ") },
];

describe("Factory Provider", () => {
  it.each(invalidProviders)("should return false when the provided Factory Provider is invalid.", (provider) => {
    expect(isFactoryProvider(provider)).toBe(false);
  });

  it.each(invalidUseFactories)(
    'should return false when the provided Factory Provider "useFactory" is invalid.',
    (useFactory) => {
      expect(isFactoryProvider({ useFactory })).toBe(false);
    },
  );

  it.each(invalidInjects)('should return false when the provided Factory Provider "inject" is invalid.', (inject) => {
    expect(isFactoryProvider({ inject, useFactory: () => 1 })).toBe(false);
  });

  it('should return false when the length of the Factory Provider "inject" does not match the argument length of "useFactory".', () => {
    expect(isFactoryProvider({ inject: ["ITEM"], useFactory: () => 1 })).toBe(false);
  });

  it.each(providers)("should return true when the provided Factory Provider is valid.", (provider) => {
    expect(isFactoryProvider(provider)).toBe(true);
  });
});
