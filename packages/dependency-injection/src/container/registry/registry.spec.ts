import { beforeEach, describe, expect, it } from "vitest";

import { Binding } from "../../bindings/binding/binding.ts";
import { TokenNotRegisteredError } from "../../errors/token-not-registered/token-not-registered.error.ts";
import { Registry } from "./registry.ts";

describe("Registry", () => {
  let registry: Registry;

  beforeEach(() => {
    registry = new Registry();
  });

  describe("set()", () => {
    it("should add a Binding to the Registry.", () => {
      const binding = Object.assign(new Binding<string>("Foo"), { provider: { useValue: "foo" } });

      expect(registry["bindings"].has("Foo")).toBe(false);
      expect(registry["bindings"].get("Foo")).toBeUndefined();

      registry.set<string>("Foo", binding);

      expect(registry["bindings"].has("Foo")).toBe(true);
      expect(registry["bindings"].get("Foo")).toStrictEqual<Binding<string>[]>([binding]);
    });

    it("should add multiple Bindings under the same Injectable Token to the Registry.", () => {
      const binding1 = Object.assign(new Binding<string>("Foo"), { provider: { useValue: "foo" } });
      const binding2 = Object.assign(new Binding<string>("Foo"), { provider: { useValue: "bar" } });

      expect(registry["bindings"].has("Foo")).toBe(false);
      expect(registry["bindings"].get("Foo")).toBeUndefined();

      registry.set<string>("Foo", binding1);
      registry.set<string>("Foo", binding2);

      expect(registry["bindings"].has("Foo")).toBe(true);
      expect(registry["bindings"].get("Foo")).toStrictEqual<Binding<string>[]>([binding1, binding2]);
    });
  });

  describe("get()", () => {
    it("should throw when the requested Injectable Token is not registered.", () => {
      const error = new TokenNotRegisteredError("Foo");
      expect(() => registry.get<string>("Foo")).toThrow(error);
    });

    it("should return the only entry of an Injectable Token from the Registry.", () => {
      const binding = Object.assign(new Binding<string>("Foo"), { provider: { useValue: "foo" } });

      registry.set<string>("Foo", binding);

      expect(registry.get<string>("Foo")).toBe<Binding<string>>(binding);
    });

    it("should return the last entry of an Injectable Token from the Registry.", () => {
      const binding1 = Object.assign(new Binding<string>("Foo"), { provider: { useValue: "foo1" } });
      const binding2 = Object.assign(new Binding<string>("Foo"), { provider: { useValue: "foo2" } });

      registry.set<string>("Foo", binding1);
      registry.set<string>("Foo", binding2);

      expect(registry.get<string>("Foo")).toBe<Binding<string>>(binding2);
    });
  });

  describe("getAll()", () => {
    it("should reject when the requested Injectable Token is not registered.", () => {
      const error = new TokenNotRegisteredError("Foo");
      expect(() => registry.getAll<string>("Foo")).toThrow(error);
    });

    it("should return all the entries of an Injectable Token from the Registry.", () => {
      const binding1 = Object.assign(new Binding<string>("Foo"), { provider: { useValue: "foo1" } });
      const binding2 = Object.assign(new Binding<string>("Foo"), { provider: { useValue: "foo2" } });

      registry.set<string>("Foo", binding1);
      registry.set<string>("Foo", binding2);

      expect(registry.getAll<string>("Foo")).toStrictEqual<Binding<string>[]>([binding1, binding2]);
    });
  });

  describe("has()", () => {
    it("should return false when the provided Injectable Token is not registered.", () => {
      expect(registry.has<string>("Foo")).toBe(false);
    });

    it("should return true when the provided Injectable Token is registered.", () => {
      const binding = Object.assign(new Binding<string>("Foo"), { provider: { useValue: "foo1" } });
      registry.set<string>("Foo", binding);
      expect(registry.has<string>("Foo")).toBe(true);
    });
  });

  describe("delete()", () => {
    it("should remove an Injectable Token from the Registry.", () => {
      const binding = Object.assign(new Binding<string>("Foo"), { provider: { useValue: "foo" } });
      expect(registry.has<string>("Foo")).toBe(false);

      registry.set<string>("Foo", binding);
      expect(registry.has<string>("Foo")).toBe(true);

      registry.delete<string>("Foo");
      expect(registry.has<string>("Foo")).toBe(false);
    });
  });

  describe("clear()", () => {
    it("should remove an Injectable Token from the Registry.", () => {
      const binding1 = Object.assign(new Binding<string>("Foo"), { provider: { useValue: "foo" } });
      const binding2 = Object.assign(new Binding<string>("Bar"), { provider: { useValue: "foo" } });
      const binding3 = Object.assign(new Binding<string>("Baz"), { provider: { useValue: "foo" } });

      expect(registry.has<string>("Foo")).toBe(false);
      expect(registry.has<string>("Bar")).toBe(false);
      expect(registry.has<string>("Baz")).toBe(false);

      registry.set<string>("Foo", binding1);
      registry.set<string>("Bar", binding2);
      registry.set<string>("Baz", binding3);

      expect(registry.has<string>("Foo")).toBe(true);
      expect(registry.has<string>("Bar")).toBe(true);
      expect(registry.has<string>("Baz")).toBe(true);

      registry.clear();

      expect(registry.has<string>("Foo")).toBe(false);
      expect(registry.has<string>("Bar")).toBe(false);
      expect(registry.has<string>("Baz")).toBe(false);
    });
  });
});
