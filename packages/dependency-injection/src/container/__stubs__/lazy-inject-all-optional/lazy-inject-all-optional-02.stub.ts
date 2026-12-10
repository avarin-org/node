/* istanbul ignore file */

import { Inject } from "../../../decorators/inject/inject.decorator.ts";
import { Injectable } from "../../../decorators/injectable/injectable.decorator.ts";
import { LazyInject } from "../../../decorators/lazy-inject/lazy-inject.decorator.ts";
import { Optional } from "../../../decorators/optional/optional.decorator.ts";
import type { LazyInjectAllOptionalInterfaceStub } from "./lazy-inject-all-optional-interface.stub.ts";
import { LazyInjectAllOptionalStub } from "./lazy-inject-all-optional.stub.ts";

@Injectable()
export class LazyInjectAllOptional02Stub implements LazyInjectAllOptionalInterfaceStub {
  @Optional()
  @LazyInject(() => LazyInjectAllOptionalStub)
  public readonly lcas?: LazyInjectAllOptionalStub;

  public readonly name: string = "lazy_class_all_optional_02";

  public constructor(@Inject("Host") public readonly host: string) {}
}
