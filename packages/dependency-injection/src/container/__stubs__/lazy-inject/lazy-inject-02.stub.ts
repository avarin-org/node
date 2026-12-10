// oxlint-disable import/no-cycle
/* istanbul ignore file */

import { Inject } from "../../../decorators/inject/inject.decorator.ts";
import { Injectable } from "../../../decorators/injectable/injectable.decorator.ts";
import { LazyInject } from "../../../decorators/lazy-inject/lazy-inject.decorator.ts";
import { LazyInjectStub } from "./lazy-inject.stub.ts";

@Injectable()
export class LazyInject02Stub {
  @LazyInject(() => LazyInjectStub)
  public readonly lci!: LazyInjectStub;

  public constructor(@Inject("Host") public readonly host: string) {}
}
