import { describe, expect, it } from "vitest";

import { PARAM_TOKENS, PROP_TOKENS } from "../../metadata/metadata-keys.ts";
import { TokenDescriptor } from "../../metadata/token-descriptor/token-descriptor.ts";
import { Optional } from "./optional.decorator.ts";

describe("@Optional()", () => {
  it("should set a Token Descriptor in the constructor.", () => {
    class Foo {
      public constructor(@Optional() public readonly foo: string) {}
    }

    expect(TokenDescriptor.getByTarget(PARAM_TOKENS, Foo).get(0)).toStrictEqual<Partial<TokenDescriptor>>({
      optional: true,
    });
  });

  it("should set a Token Descriptor in a static property.", () => {
    class Foo {
      @Optional()
      public static readonly foo: string;
    }

    expect(TokenDescriptor.getByTarget(PROP_TOKENS, Foo).get("foo")).toStrictEqual<Partial<TokenDescriptor>>({
      optional: true,
    });
  });

  it("should set a Token Descriptor in an instance property.", () => {
    class Foo {
      @Optional()
      public readonly foo!: string;
    }

    expect(TokenDescriptor.getByTarget(PROP_TOKENS, Foo.prototype).get("foo")).toStrictEqual<Partial<TokenDescriptor>>({
      optional: true,
    });
  });
});
