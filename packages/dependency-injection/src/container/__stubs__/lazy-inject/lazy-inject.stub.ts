// oxlint-disable import/no-cycle
/* istanbul ignore file */

import { Injectable } from "../../../decorators/injectable/injectable.decorator.ts";
import { LazyInject } from "../../../decorators/lazy-inject/lazy-inject.decorator.ts";
import { LazyInject01Stub } from "./lazy-inject-01.stub.ts";
import { LazyInject02Stub } from "./lazy-inject-02.stub.ts";

@Injectable()
export class LazyInjectStub {
  @LazyInject(() => LazyInject01Stub)
  public readonly l1!: LazyInject01Stub;

  public constructor(@LazyInject(() => LazyInject02Stub) public readonly l2: LazyInject02Stub) {}
}
