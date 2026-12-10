import type { Buffer } from "node:buffer";

import { beforeEach, describe, expect, it } from "vitest";

import { Binding } from "../binding/binding.ts";
import { LifecycleBinding } from "./lifecycle.binding.ts";
import { Lifecycle } from "./lifecycle.enum.ts";

describe("Lifecycle Binding", () => {
  let binding: Binding<Buffer>;
  let lifecycleBinding: LifecycleBinding<Buffer>;

  beforeEach(() => {
    binding = new Binding<Buffer>(Symbol("TOKEN"));
    lifecycleBinding = new LifecycleBinding<Buffer>(binding);
  });

  describe("asRequest()", () => {
    it("should set the Lifecycle of the Injectable Token as Request.", () => {
      lifecycleBinding.asRequest();
      expect(binding.lifecycle).toBe(Lifecycle.Request);
    });
  });

  describe("asSingleton()", () => {
    it("should set the Lifecycle of the Injectable Token as Singleton.", () => {
      lifecycleBinding.asSingleton();
      expect(binding.lifecycle).toBe(Lifecycle.Singleton);
    });
  });

  describe("asTransient()", () => {
    it("should set the Lifecycle of the Injectable Token as Transient.", () => {
      lifecycleBinding.asTransient();
      expect(binding.lifecycle).toBe(Lifecycle.Transient);
    });
  });
});
