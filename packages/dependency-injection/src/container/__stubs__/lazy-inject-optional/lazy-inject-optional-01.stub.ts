// oxlint-disable import/no-cycle
/* istanbul ignore file */

import { Inject } from "../../../decorators/inject/inject.decorator.ts";
import { Injectable } from "../../../decorators/injectable/injectable.decorator.ts";
import { LazyInject } from "../../../decorators/lazy-inject/lazy-inject.decorator.ts";
import { Optional } from "../../../decorators/optional/optional.decorator.ts";
import { LazyInjectOptionalStub } from "./lazy-inject-optional.stub.ts";

@Injectable()
export class LazyInjectOptional01Stub {
  public readonly lcoi?: LazyInjectOptionalStub;

  public constructor(
    @Inject("Host") public readonly host: string,
    @Optional() @LazyInject(() => "Issuer") public readonly issuer: string,
    @Optional() @LazyInject(() => LazyInjectOptionalStub) lcoi?: LazyInjectOptionalStub,
  ) {
    if (typeof lcoi !== "undefined") {
      this.lcoi = lcoi;
    }
  }
}
