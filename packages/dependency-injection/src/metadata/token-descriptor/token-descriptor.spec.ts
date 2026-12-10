import { Buffer } from "node:buffer";

import { afterEach, describe, expect, it } from "vitest";

import { LazyToken } from "../../tokens/lazy-token/lazy-token.ts";
import { PROP_TOKENS } from "../metadata-keys.ts";
import { TokenDescriptor } from "./token-descriptor.ts";

const invalidTokenDescriptors: any[] = [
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

const invalidTokens: any[] = [undefined, null, true, 1, 1.2, 1n, () => 1, {}, []];

const invalidMultiples: any[] = [
  undefined,
  null,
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

const invalidOptionals: any[] = [
  undefined,
  null,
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

const validTokenDescriptors: TokenDescriptor[] = [
  { token: "Buffer" },
  { token: Symbol("Buffer") },
  { token: Buffer },
  { token: new LazyToken(() => Buffer) },
  { multiple: true, token: "Buffer" },
  { multiple: true, token: Symbol("Buffer") },
  { multiple: true, token: Buffer },
  { multiple: true, token: new LazyToken(() => Buffer) },
  { multiple: false, token: "Buffer" },
  { multiple: false, token: Symbol("Buffer") },
  { multiple: false, token: Buffer },
  { multiple: false, token: new LazyToken(() => Buffer) },
  { optional: true, token: "Buffer" },
  { optional: true, token: Symbol("Buffer") },
  { optional: true, token: Buffer },
  { optional: true, token: new LazyToken(() => Buffer) },
  { optional: false, token: "Buffer" },
  { optional: false, token: Symbol("Buffer") },
  { optional: false, token: Buffer },
  { optional: false, token: new LazyToken(() => Buffer) },
  { multiple: true, optional: true, token: "Buffer" },
  { multiple: true, optional: false, token: "Buffer" },
  { multiple: true, optional: true, token: Symbol("Buffer") },
  { multiple: true, optional: false, token: Symbol("Buffer") },
  { multiple: true, optional: true, token: Buffer },
  { multiple: true, optional: false, token: Buffer },
  { multiple: true, optional: true, token: new LazyToken(() => Buffer) },
  { multiple: true, optional: false, token: new LazyToken(() => Buffer) },
  { multiple: false, optional: true, token: "Buffer" },
  { multiple: false, optional: false, token: "Buffer" },
  { multiple: false, optional: true, token: Symbol("Buffer") },
  { multiple: false, optional: false, token: Symbol("Buffer") },
  { multiple: false, optional: true, token: Buffer },
  { multiple: false, optional: false, token: Buffer },
  { multiple: false, optional: true, token: new LazyToken(() => Buffer) },
  { multiple: false, optional: false, token: new LazyToken(() => Buffer) },
];

describe("Token Descriptor", () => {
  describe("check()", () => {
    it.each(invalidTokenDescriptors)(
      "should return false when the provided Token Descriptor is invalid.",
      (descriptor) => {
        expect(TokenDescriptor.check(descriptor)).toBe(false);
      },
    );

    it.each(invalidTokens)('should return false when the provided Token Descriptor "token" is invalid.', (token) => {
      expect(TokenDescriptor.check({ token })).toBe(false);
    });

    it.each(invalidMultiples)(
      'should return false when the provided Token Descriptor "multiple" is invalid.',
      (multiple) => {
        expect(TokenDescriptor.check({ multiple, token: "Buffer" })).toBe(false);
      },
    );

    it.each(invalidOptionals)(
      'should return false when the provided Token Descriptor "optional" is invalid.',
      (optional) => {
        expect(TokenDescriptor.check({ optional, token: "Buffer" })).toBe(false);
      },
    );

    it.each(validTokenDescriptors)("should return true when the provided Token Descriptor is valid.", (descriptor) => {
      expect(TokenDescriptor.check(descriptor)).toBe(true);
    });
  });

  describe("getByTarget()", () => {
    class Foo {}

    afterEach(() => {
      Reflect.deleteMetadata(PROP_TOKENS, Foo);
    });

    it("should create a Token Descriptor Registry on the first access.", () => {
      expect(Reflect.getMetadata(PROP_TOKENS, Foo)).toBeUndefined();
      expect(TokenDescriptor.getByTarget(PROP_TOKENS, Foo)).toBeInstanceOf(Map);
    });

    it("should return an existing Token Descriptor Registry.", () => {
      expect(Reflect.getMetadata(PROP_TOKENS, Foo)).toBeUndefined();

      const tokenDescriptors = new Map<string | number | symbol, TokenDescriptor<Foo>>();
      Reflect.defineMetadata(PROP_TOKENS, tokenDescriptors, Foo);

      expect(TokenDescriptor.getByTarget(PROP_TOKENS, Foo)).toBe(tokenDescriptors);
    });
  });

  describe("set()", () => {
    class Foo {
      public readonly foo!: string;
    }

    afterEach(() => {
      Reflect.deleteMetadata(PROP_TOKENS, Foo);
    });

    it("should set a Token Descriptor in the Token Descriptor Registry of the target.", () => {
      TokenDescriptor.set(PROP_TOKENS, Foo, "foo", { token: "TOKEN" });

      expect(TokenDescriptor.getByTarget(PROP_TOKENS, Foo).get("foo")).toStrictEqual<Partial<TokenDescriptor<Foo>>>({
        token: "TOKEN",
      });
    });

    it("should update a Token Descriptor of the target.", () => {
      TokenDescriptor.set(PROP_TOKENS, Foo, "foo", { token: "TOKEN" });
      TokenDescriptor.set(PROP_TOKENS, Foo, "foo", { optional: true });

      expect(TokenDescriptor.getByTarget(PROP_TOKENS, Foo).get("foo")).toStrictEqual<Partial<TokenDescriptor<Foo>>>({
        optional: true,
        token: "TOKEN",
      });
    });
  });
});
