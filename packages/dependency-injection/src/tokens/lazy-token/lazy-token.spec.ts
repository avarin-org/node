import { describe, expect, it } from "vitest";

import { LazyToken } from "./lazy-token.ts";

class Foo {
  public constructor(public readonly foo: string) {}

  public print(): string {
    return this.foo;
  }
}

describe("Lazy Token", () => {
  describe("resolve()", () => {
    const lazyToken = new LazyToken(() => Foo);

    it("should resolve the Lazy Token into an instance of Foo.", () => {
      const foo = lazyToken.resolve(() => new Foo("foo"));

      expect(foo).toBeInstanceOf(Foo);
      expect(foo.print()).toBe("foo");
    });
  });

  describe("resolveAll()", () => {
    const lazyToken = new LazyToken(() => Foo);

    it("should resolve the Lazy Token into an instance of Foo.", () => {
      const fooCollection = lazyToken.resolveAll(() => [new Foo("foo"), new Foo("bar")]);

      expect(fooCollection).toHaveLength(2);
      expect(fooCollection).toSatisfy((items: Foo[]) => items.every((item) => item instanceof Foo));

      expect(fooCollection[0]!.print()).toBe("foo");
      expect(fooCollection[1]!.print()).toBe("bar");
    });
  });

  describe("toString()", () => {
    const lazyToken = new LazyToken(() => Foo);

    it("should return the string representation of the Lazy Token.", () => {
      expect(lazyToken.toString()).toBe("LazyToken(()=>Foo)");
    });
  });
});
