// oxlint-disable import/no-cycle
/* istanbul ignore file */

import { Inject } from "../../../decorators/inject/inject.decorator.ts";
import { Injectable } from "../../../decorators/injectable/injectable.decorator.ts";
import { LazyInject } from "../../../decorators/lazy-inject/lazy-inject.decorator.ts";
import { LazyInjectCircular01Stub } from "./lazy-inject-circular-01.stub.ts";

@Injectable()
export class LazyInjectCircular02Stub {
  @LazyInject(() => LazyInjectCircular01Stub)
  public readonly l1!: LazyInjectCircular01Stub;

  public constructor(@Inject("Host") public readonly host: string) {}
}
