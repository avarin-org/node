import { describe, expect, it } from "vitest";

import { Lifecycle } from "../lifecycle/lifecycle.enum.ts";
import { Binding } from "./binding.ts";

describe("Binding", () => {
  it("should create a Binding with default values.", () => {
    expect(new Binding("TOKEN")).toStrictEqual<Binding>(
      expect.objectContaining<Binding>({
        lifecycle: Lifecycle.Singleton,
        provider: Object.create(null),
        token: "TOKEN",
      }),
    );
  });
});
