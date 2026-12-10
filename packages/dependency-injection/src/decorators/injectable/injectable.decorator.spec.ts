import { describe, expect, it } from "vitest";

import { PARAM_TYPES } from "../../metadata/metadata-keys.ts";
import type { TokenDescriptor } from "../../metadata/token-descriptor/token-descriptor.ts";
import { Injectable } from "./injectable.decorator.ts";

describe("@Injectable()", () => {
  it("should set an empty array when the decorated class has an empty constructor.", () => {
    @Injectable()
    class Foo {}

    expect(Reflect.getMetadata(PARAM_TYPES, Foo)).toStrictEqual<unknown[]>([]);
  });

  it("should set an array of Token Descriptors with the constructor's types.", () => {
    @Injectable()
    class Foo {
      public constructor(public readonly foo: string) {}
    }

    expect(Reflect.getMetadata(PARAM_TYPES, Foo)).toStrictEqual<TokenDescriptor[]>([
      { multiple: false, optional: false, token: String },
    ]);
  });
});
