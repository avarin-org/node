import { Buffer } from "node:buffer";

import { beforeEach, describe, expect, it } from "vitest";

import type { ClassProvider } from "../../providers/class/class.provider.ts";
import type { FactoryProvider } from "../../providers/factory/factory.provider.ts";
import type { TokenProvider } from "../../providers/token/token.provider.ts";
import type { ValueProvider } from "../../providers/value/value.provider.ts";
import { Binding } from "../binding/binding.ts";
import { LifecycleBinding } from "../lifecycle/lifecycle.binding.ts";
import { ProviderBinding } from "./provider.ts";

describe("Provider Binding", () => {
  let binding: Binding<Buffer>;
  let providerBinding: ProviderBinding<Buffer>;

  beforeEach(() => {
    binding = new Binding<Buffer>(Symbol("TOKEN"));
    providerBinding = new ProviderBinding<Buffer>(binding);
  });

  describe("toClass()", () => {
    it("should bind a constructor as the Injectable Token's Provider.", () => {
      expect(providerBinding.toClass(Buffer)).toBeInstanceOf(LifecycleBinding);
      expect(binding.provider).toStrictEqual<ClassProvider<Buffer>>({ useClass: Buffer });
    });
  });

  describe("toFactory()", () => {
    it("should bind a factory as the Injectable Token's Provider.", () => {
      const factory = () => Buffer.alloc(0);

      expect(providerBinding.toFactory(factory, [])).toBeUndefined();
      expect(binding.provider).toStrictEqual<FactoryProvider<Buffer>>({ inject: [], useFactory: factory });
    });
  });

  describe("toToken()", () => {
    it("should bind an Injectable Token as the Injectable Token's Provider.", () => {
      expect(providerBinding.toToken("Buffer")).toBeInstanceOf(LifecycleBinding);
      expect(binding.provider).toStrictEqual<TokenProvider<Buffer>>({ useToken: "Buffer" });
    });
  });

  describe("toValue()", () => {
    it("should bind a value as the Injectable Token's Provider.", () => {
      expect(providerBinding.toValue(Buffer.alloc(0))).toBeUndefined();
      expect(binding.provider).toStrictEqual<ValueProvider<Buffer>>({ useValue: Buffer.alloc(0) });
    });
  });

  describe("toSelf()", () => {
    it("should throw when binding to itself if the Injectable Token is not a constructor.", () => {
      const error = new TypeError('The Token "Symbol(TOKEN)" is not a valid Constructor.');
      expect(() => providerBinding.toSelf()).toThrow(error);
    });

    it("should bind a constructor Token to itself.", () => {
      const selfBinding = new Binding<Buffer>(Buffer);
      const selfProviderBinding = new ProviderBinding<Buffer>(selfBinding);

      expect(selfProviderBinding.toSelf()).toBeInstanceOf(LifecycleBinding);
      expect(selfBinding.provider).toStrictEqual<ClassProvider<Buffer>>({ useClass: Buffer });
    });
  });
});
