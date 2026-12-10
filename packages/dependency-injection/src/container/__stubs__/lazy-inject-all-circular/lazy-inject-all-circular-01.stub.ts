// oxlint-disable import/no-cycle
/* istanbul ignore file */

import { Inject } from "../../../decorators/inject/inject.decorator.ts";
import { Injectable } from "../../../decorators/injectable/injectable.decorator.ts";
import { LazyInjectAll } from "../../../decorators/lazy-inject-all/lazy-inject-all.decorator.ts";
import { LazyInjectAllCircular02Stub } from "./lazy-inject-all-circular-02.stub.ts";

@Injectable()
export class LazyInjectAllCircular01Stub {
  public constructor(
    @LazyInjectAll(() => LazyInjectAllCircular02Stub) public readonly l2: LazyInjectAllCircular02Stub[],
    @Inject("Host") public readonly host: string,
  ) {}
}
