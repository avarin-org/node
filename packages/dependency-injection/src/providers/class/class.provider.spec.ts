import { Buffer } from "node:buffer";

import { describe, expect, it } from "vitest";

import { isClassProvider } from "./class.provider.ts";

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

const invalidUseClasses: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer.alloc(0),
  () => 1,
  {},
  [],
];

describe("Class Provider", () => {
  it.each(invalidProviders)("should return false when the provided Class Provider is invalid.", (provider) => {
    expect(isClassProvider(provider)).toBe(false);
  });

  it.each(invalidUseClasses)(
    'should return false when the provided Class Provider "useClass" is invalid.',
    (useClass) => {
      expect(isClassProvider({ useClass })).toBe(false);
    },
  );

  it("should return true when the provided Class Provider is valid.", () => {
    expect(isClassProvider({ useClass: Buffer })).toBe(true);
  });
});
