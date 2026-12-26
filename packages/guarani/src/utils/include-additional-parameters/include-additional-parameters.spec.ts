import { describe, expect, it } from "vitest";

import { includeAdditionalParameters } from "./include-additional-parameters.ts";

describe("includeAdditionalParameters()", () => {
  it("should add the provided Parameters to the provided Object.", () => {
    const obj: NodeJS.Dict<unknown> = { bar: "bar", foo: "foo" };
    const augmentedObj: NodeJS.Dict<unknown> = includeAdditionalParameters(obj, { baz: "baz", qux: null });

    expect(obj).toStrictEqual<NodeJS.Dict<unknown>>({ bar: "bar", baz: "baz", foo: "foo" });
    expect(augmentedObj).toStrictEqual<NodeJS.Dict<unknown>>({ bar: "bar", baz: "baz", foo: "foo" });
  });
});
