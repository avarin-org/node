import { Buffer } from "node:buffer";

import { describe, expect, it } from "vitest";

import { isValueProvider } from "./value.provider.ts";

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
  { useValue: undefined },
];

const values: any[] = [null, true, 1, 1.2, 1n, "a", Symbol("a"), Buffer, Buffer.alloc(0), () => 1, {}, []];

describe("Value Provider", () => {
  it.each(invalidProviders)("should return false when the provided Value Provider is invalid.", (provider) => {
    expect(isValueProvider(provider)).toBe(false);
  });

  it.each(values)("should return true when the provided Value Provider is valid.", (useValue) => {
    expect(isValueProvider({ useValue })).toBe(true);
  });
});
