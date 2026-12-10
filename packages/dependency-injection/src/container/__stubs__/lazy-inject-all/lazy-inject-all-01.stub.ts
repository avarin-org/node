/* istanbul ignore file */

import { Inject } from "../../../decorators/inject/inject.decorator.ts";
import { Injectable } from "../../../decorators/injectable/injectable.decorator.ts";
import { LazyInject } from "../../../decorators/lazy-inject/lazy-inject.decorator.ts";
import type { LazyInjectAllInterfaceStub } from "./lazy-inject-all-interface.stub.ts";
import { LazyInjectAllStub } from "./lazy-inject-all.stub.ts";

@Injectable()
export class LazyInjectAll01Stub implements LazyInjectAllInterfaceStub {
  public readonly name: string = "lazy_class_all_01";

  public constructor(
    @LazyInject(() => LazyInjectAllStub) public readonly lcas: LazyInjectAllStub,
    @Inject("Host") public readonly host: string,
  ) {}
}
