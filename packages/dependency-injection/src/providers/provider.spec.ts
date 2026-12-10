import { Buffer } from "node:buffer";

import { describe, expect, it } from "vitest";

import type { Provider } from "./provider.ts";
import { isProvider } from "./provider.ts";

const invalidProviders: Provider<unknown>[] = [
  { inject: [], useClass: Buffer, useFactory: () => 1 },
  { useClass: Buffer, useToken: Buffer },
  { useClass: Buffer, useValue: Buffer.alloc(0) },
  { inject: [], useFactory: () => 1, useToken: Buffer },
  { inject: [], useFactory: () => 1, useValue: Buffer.alloc(0) },
  { useToken: Buffer, useValue: Buffer.alloc(0) },
  { inject: [], useClass: Buffer, useFactory: () => 1, useToken: Buffer },
  { inject: [], useClass: Buffer, useFactory: () => 1, useValue: Buffer.alloc(0) },
  { useClass: Buffer, useToken: Buffer, useValue: Buffer.alloc(0) },
  { inject: [], useFactory: () => 1, useToken: Buffer, useValue: Buffer.alloc(0) },
  { inject: [], useClass: Buffer, useFactory: () => 1, useToken: Buffer, useValue: Buffer.alloc(0) },
];

const providers: Provider<unknown>[] = [
  { useClass: Buffer },
  { inject: [], useFactory: () => 1 },
  { useToken: Symbol("TOKEN") },
  { useValue: "Value" },
];

describe("Provider", () => {
  it.each(invalidProviders)('should return false when the provided Provider has multiple "use" items.', (provider) => {
    expect(isProvider(provider)).toBe(false);
  });

  it.each(providers)("should return true when the provided Provider is valid.", (provider) => {
    expect(isProvider(provider)).toBe(true);
  });
});
