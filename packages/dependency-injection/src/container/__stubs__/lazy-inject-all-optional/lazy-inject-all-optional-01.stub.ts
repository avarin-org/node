/* istanbul ignore file */

import { Inject } from "../../../decorators/inject/inject.decorator.ts";
import { Injectable } from "../../../decorators/injectable/injectable.decorator.ts";
import { LazyInject } from "../../../decorators/lazy-inject/lazy-inject.decorator.ts";
import { Optional } from "../../../decorators/optional/optional.decorator.ts";
import type { LazyInjectAllOptionalInterfaceStub } from "./lazy-inject-all-optional-interface.stub.ts";
import { LazyInjectAllOptionalStub } from "./lazy-inject-all-optional.stub.ts";

@Injectable()
export class LazyInjectAllOptional01Stub implements LazyInjectAllOptionalInterfaceStub {
  public readonly name: string = "lazy_class_all_optional_01";

  public readonly lcas?: LazyInjectAllOptionalStub;

  public constructor(
    @Inject("Host") public readonly host: string,
    @Optional() @LazyInject(() => LazyInjectAllOptionalStub) lcas?: LazyInjectAllOptionalStub,
  ) {
    if (typeof lcas !== "undefined") {
      this.lcas = lcas;
    }
  }
}
