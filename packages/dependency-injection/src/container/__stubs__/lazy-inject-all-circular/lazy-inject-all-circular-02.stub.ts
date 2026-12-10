// oxlint-disable import/no-cycle
/* istanbul ignore file */

import { Inject } from "../../../decorators/inject/inject.decorator.ts";
import { Injectable } from "../../../decorators/injectable/injectable.decorator.ts";
import { LazyInjectAll } from "../../../decorators/lazy-inject-all/lazy-inject-all.decorator.ts";
import { LazyInjectAllCircular01Stub } from "./lazy-inject-all-circular-01.stub.ts";

@Injectable()
export class LazyInjectAllCircular02Stub {
  @LazyInjectAll(() => LazyInjectAllCircular01Stub)
  public readonly l1!: LazyInjectAllCircular01Stub[];

  public constructor(@Inject("Host") public readonly host: string) {}
}
