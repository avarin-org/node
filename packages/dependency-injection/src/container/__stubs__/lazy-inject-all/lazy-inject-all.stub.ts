/* istanbul ignore file */

import { Inject } from "../../../decorators/inject/inject.decorator.ts";
import { Injectable } from "../../../decorators/injectable/injectable.decorator.ts";
import { LazyInjectAll } from "../../../decorators/lazy-inject-all/lazy-inject-all.decorator.ts";
import type { LazyInjectAllInterfaceStub } from "./lazy-inject-all-interface.stub.ts";

@Injectable()
export class LazyInjectAllStub {
  @LazyInjectAll(() => "LazyInjectAllInterface")
  public readonly lia1!: LazyInjectAllInterfaceStub[];

  public constructor(
    @LazyInjectAll(() => "LazyInjectAllInterface") public readonly lia2: LazyInjectAllInterfaceStub[],
    @Inject("Host") public readonly host: string,
  ) {}
}
