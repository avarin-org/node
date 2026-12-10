/* istanbul ignore file */

import { Inject } from "../../../decorators/inject/inject.decorator.ts";
import { Injectable } from "../../../decorators/injectable/injectable.decorator.ts";
import { LazyInjectAll } from "../../../decorators/lazy-inject-all/lazy-inject-all.decorator.ts";
import { Optional } from "../../../decorators/optional/optional.decorator.ts";
import type { LazyInjectAllOptionalInterfaceStub } from "./lazy-inject-all-optional-interface.stub.ts";

@Injectable()
export class LazyInjectAllOptionalStub {
  @Optional()
  @LazyInjectAll(() => "LazyInjectAllOptionalInterface")
  public readonly lia1?: LazyInjectAllOptionalInterfaceStub[];

  public readonly lia2?: LazyInjectAllOptionalInterfaceStub[];

  public constructor(
    @Inject("Host") public readonly host: string,
    @Optional() @LazyInjectAll(() => "LazyInjectAllOptionalInterface") lia2?: LazyInjectAllOptionalInterfaceStub[],
  ) {
    if (typeof lia2 !== "undefined") {
      this.lia2 = lia2;
    }
  }
}
