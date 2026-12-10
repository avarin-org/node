// oxlint-disable import/no-cycle
/* istanbul ignore file */

import { Inject } from "../../../decorators/inject/inject.decorator.ts";
import { Injectable } from "../../../decorators/injectable/injectable.decorator.ts";
import { LazyInject } from "../../../decorators/lazy-inject/lazy-inject.decorator.ts";
import { LazyInjectCircular02Stub } from "./lazy-inject-circular-02.stub.ts";

@Injectable()
export class LazyInjectCircular01Stub {
  public constructor(
    @LazyInject(() => LazyInjectCircular02Stub) public readonly l2: LazyInjectCircular02Stub,
    @Inject("Host") public readonly host: string,
  ) {}
}
