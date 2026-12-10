// oxlint-disable import/no-cycle
/* istanbul ignore file */

import { Injectable } from "../../../decorators/injectable/injectable.decorator.ts";
import { LazyInject } from "../../../decorators/lazy-inject/lazy-inject.decorator.ts";
import { Optional } from "../../../decorators/optional/optional.decorator.ts";
import { LazyInjectOptional01Stub } from "./lazy-inject-optional-01.stub.ts";
import { LazyInjectOptional02Stub } from "./lazy-inject-optional-02.stub.ts";

@Injectable()
export class LazyInjectOptionalStub {
  @Optional()
  @LazyInject(() => LazyInjectOptional01Stub)
  public readonly l1?: LazyInjectOptional01Stub;

  public readonly l2?: LazyInjectOptional02Stub;

  public constructor(@Optional() @LazyInject(() => LazyInjectOptional02Stub) l2?: LazyInjectOptional02Stub) {
    if (typeof l2 !== "undefined") {
      this.l2 = l2;
    }
  }
}
