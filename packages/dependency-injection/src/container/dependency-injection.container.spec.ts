import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { ProviderBinding } from "../bindings/provider/provider.ts";
import { InjectAll } from "../decorators/inject-all/inject-all.decorator.ts";
import { Inject } from "../decorators/inject/inject.decorator.ts";
import { Injectable } from "../decorators/injectable/injectable.decorator.ts";
import { Optional } from "../decorators/optional/optional.decorator.ts";
import { ResolutionError } from "../errors/resolution/resolution.error.ts";
import { TokenNotRegisteredError } from "../errors/token-not-registered/token-not-registered.error.ts";
import { LazyInjectAllCircular01Stub } from "./__stubs__/lazy-inject-all-circular/lazy-inject-all-circular-01.stub.ts";
import { LazyInjectAllCircular02Stub } from "./__stubs__/lazy-inject-all-circular/lazy-inject-all-circular-02.stub.ts";
import { LazyInjectAllOptionalStub } from "./__stubs__/lazy-inject-all-optional/lazy-inject-all-optional.stub.ts";
import { LazyInjectAll01Stub } from "./__stubs__/lazy-inject-all/lazy-inject-all-01.stub.ts";
import { LazyInjectAll02Stub } from "./__stubs__/lazy-inject-all/lazy-inject-all-02.stub.ts";
import type { LazyInjectAllInterfaceStub } from "./__stubs__/lazy-inject-all/lazy-inject-all-interface.stub.ts";
import { LazyInjectAllStub } from "./__stubs__/lazy-inject-all/lazy-inject-all.stub.ts";
import { LazyInjectCircular01Stub } from "./__stubs__/lazy-inject-circular/lazy-inject-circular-01.stub.ts";
import { LazyInjectCircular02Stub } from "./__stubs__/lazy-inject-circular/lazy-inject-circular-02.stub.ts";
import { LazyInjectOptionalStub } from "./__stubs__/lazy-inject-optional/lazy-inject-optional.stub.ts";
import { LazyInject01Stub } from "./__stubs__/lazy-inject/lazy-inject-01.stub.ts";
import { LazyInject02Stub } from "./__stubs__/lazy-inject/lazy-inject-02.stub.ts";
import { LazyInjectStub } from "./__stubs__/lazy-inject/lazy-inject.stub.ts";
import { DependencyInjectionContainer } from "./dependency-injection.container.ts";

const TOKEN = Symbol("TOKEN");

describe("Dependency Injection Container", () => {
  let container: DependencyInjectionContainer;

  beforeEach(() => {
    container = new DependencyInjectionContainer();
  });

  afterEach(() => {
    container.clear();
  });

  describe("bind()", () => {
    it("should register a Token at the Container.", () => {
      expect(container["registry"].has(TOKEN)).toBe(false);
      expect(container.bind(TOKEN)).toBeInstanceOf(ProviderBinding);
      expect(container["registry"].has(TOKEN)).toBe(true);
    });
  });

  describe("resolve()", () => {
    it("should throw when the requested Token is not registered at the Container.", () => {
      const error = new TokenNotRegisteredError(TOKEN);
      expect(() => container.resolve(TOKEN)).toThrow(error);
    });

    it("should throw when resolving a class not annotated with @Injectable().", () => {
      class Foo {}

      container.bind(Foo).toSelf().asSingleton();

      const error = new ResolutionError('Failed to resolve the dependencies of the class "Foo".');
      expect(() => container.resolve(Foo)).toThrow(error);
    });

    it("should resolve a class with no dependencies.", () => {
      @Injectable()
      class Foo {}

      container.bind(Foo).toSelf().asSingleton();
      const foo = container.resolve(Foo);
      expect(foo).toBeInstanceOf(Foo);
    });

    it("should resolve a class with constructor dependencies.", () => {
      @Injectable()
      class Foo {}

      abstract class AbstractBar {}

      @Injectable()
      class ConcreteBar extends AbstractBar {}

      @Injectable()
      class Baz {
        public constructor(
          public readonly foo: Foo,
          @Inject(AbstractBar) public readonly bar: ConcreteBar,
          @Inject("Issuer") public readonly issuer: string,
        ) {}
      }

      container.bind<string>("Issuer").toValue("https://example.com");
      container.bind(Foo).toSelf().asSingleton();
      container.bind(AbstractBar).toClass(ConcreteBar).asSingleton();
      container.bind(Baz).toSelf().asSingleton();

      const baz = container.resolve(Baz);

      expect(baz).toBeInstanceOf(Baz);
      expect(baz.foo).toBeInstanceOf(Foo);
      expect(baz.bar).toBeInstanceOf(AbstractBar);
      expect(baz.bar).toBeInstanceOf(ConcreteBar);
      expect(baz.issuer).toBe("https://example.com");
    });

    it("should resolve a class with instance property dependencies.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        @Inject(Foo)
        public readonly foo!: Foo;

        @Inject("Issuer")
        public readonly issuer!: string;

        public readonly bar: string = "bar";
      }

      container.bind<string>("Issuer").toValue("https://example.com");
      container.bind(Foo).toSelf().asSingleton();
      container.bind(Bar).toSelf().asSingleton();

      const bar = container.resolve(Bar);

      expect(bar).toBeInstanceOf(Bar);
      expect(bar.foo).toBeInstanceOf(Foo);
      expect(bar.bar).toBe("bar");
      expect(bar.issuer).toBe("https://example.com");
    });

    it("should resolve a class with static property dependencies.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        @Inject(Foo)
        public static readonly foo: Foo;

        @Inject("Issuer")
        public static readonly issuer: string;

        public static readonly bar: string = "bar";
      }

      container.bind<string>("Issuer").toValue("https://example.com");
      container.bind(Foo).toSelf().asSingleton();
      container.bind(Bar).toSelf().asSingleton();

      const bar = container.resolve(Bar);

      expect(bar).toBeInstanceOf(Bar);
      expect(Bar.foo).toBeInstanceOf(Foo);
      expect(Bar.bar).toBe("bar");
      expect(Bar.issuer).toBe("https://example.com");
    });

    it("should resolve a class with optional constructor dependencies.", () => {
      @Injectable()
      class Foo {}

      abstract class AbstractBar {}

      @Injectable()
      class ConcreteBar extends AbstractBar {}

      @Injectable()
      class Baz {
        public constructor(
          @Optional() public readonly foo: Foo,
          @Optional() @Inject(AbstractBar) public readonly bar: ConcreteBar,
          @Optional() @Inject("Issuer") public readonly issuer: string,
        ) {}
      }

      container.bind(Baz).toSelf().asSingleton();

      const baz = container.resolve(Baz);

      expect(baz).toBeInstanceOf(Baz);
      expect(baz.foo).toBeUndefined();
      expect(baz.bar).toBeUndefined();
      expect(baz.issuer).toBeUndefined();
    });

    it("should resolve a class with optional instance property dependencies.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        @Optional()
        @Inject(Foo)
        public readonly foo?: Foo;

        @Optional()
        @Inject("Issuer")
        public readonly issuer?: string;
      }

      container.bind(Bar).toSelf().asSingleton();

      const bar = container.resolve(Bar);

      expect(bar).toBeInstanceOf(Bar);
      expect(bar.foo).toBeUndefined();
      expect(bar.issuer).toBeUndefined();
    });

    it("should resolve a class with optional static property dependencies.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        @Optional()
        @Inject(Foo)
        public static readonly foo?: Foo;

        @Optional()
        @Inject("Issuer")
        public static readonly issuer?: string;
      }

      container.bind(Bar).toSelf().asSingleton();

      const bar = container.resolve(Bar);

      expect(bar).toBeInstanceOf(Bar);
      expect(Bar.foo).toBeUndefined();
      expect(Bar.issuer).toBeUndefined();
    });

    it("should resolve a class with an array as constructor dependency.", () => {
      abstract class Foo {}

      @Injectable()
      class Foo1 extends Foo {}

      @Injectable()
      class Foo2 extends Foo {}

      @Injectable()
      class Bar {
        public constructor(
          @InjectAll(Foo) public readonly foos: Foo[],
          @InjectAll("Issuer") public readonly issuers: string[],
        ) {}
      }

      container.bind<string>("Issuer").toValue("https://example.com");
      container.bind<string>("Issuer").toValue("https://example.org");

      container.bind(Foo).toClass(Foo1).asSingleton();
      container.bind(Foo).toClass(Foo2).asSingleton();

      container.bind(Bar).toSelf().asSingleton();

      const bar = container.resolve(Bar);

      expect(bar).toBeInstanceOf(Bar);
      expect(bar.foos).toStrictEqual<Foo[]>([expect.any(Foo1), expect.any(Foo2)]);
      expect(bar.issuers).toStrictEqual<string[]>(["https://example.com", "https://example.org"]);
    });

    it("should resolve a class with an array as instance property dependency.", () => {
      abstract class Foo {}

      @Injectable()
      class Foo1 extends Foo {}

      @Injectable()
      class Foo2 extends Foo {}

      @Injectable()
      class Bar {
        @InjectAll(Foo)
        public readonly foos!: Foo[];

        @InjectAll("Issuer")
        public readonly issuers!: string[];

        public readonly bar: string = "bar";
      }

      container.bind<string>("Issuer").toValue("https://example.com");
      container.bind<string>("Issuer").toValue("https://example.org");

      container.bind(Foo).toClass(Foo1).asSingleton();
      container.bind(Foo).toClass(Foo2).asSingleton();

      container.bind(Bar).toSelf().asSingleton();

      const bar = container.resolve(Bar);

      expect(bar).toBeInstanceOf(Bar);
      expect(bar.foos).toStrictEqual<Foo[]>([expect.any(Foo1), expect.any(Foo2)]);
      expect(bar.bar).toBe("bar");
      expect(bar.issuers).toStrictEqual<string[]>(["https://example.com", "https://example.org"]);
    });

    it("should resolve a class with an array as static property dependency.", () => {
      abstract class Foo {}

      @Injectable()
      class Foo1 extends Foo {}

      @Injectable()
      class Foo2 extends Foo {}

      @Injectable()
      class Bar {
        @InjectAll(Foo)
        public static readonly foos: Foo[];

        @InjectAll("Issuer")
        public static readonly issuers: string[];

        public static readonly bar: string = "bar";
      }

      container.bind<string>("Issuer").toValue("https://example.com");
      container.bind<string>("Issuer").toValue("https://example.org");

      container.bind(Foo).toClass(Foo1).asSingleton();
      container.bind(Foo).toClass(Foo2).asSingleton();

      container.bind(Bar).toSelf().asSingleton();

      const bar = container.resolve(Bar);

      expect(bar).toBeInstanceOf(Bar);
      expect(Bar.foos).toStrictEqual<Foo[]>([expect.any(Foo1), expect.any(Foo2)]);
      expect(Bar.bar).toBe("bar");
      expect(Bar.issuers).toStrictEqual<string[]>(["https://example.com", "https://example.org"]);
    });

    it("should resolve a class with an array as optional constructor dependency.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        public constructor(
          @Optional() @InjectAll(Foo) public readonly foos: Foo[],
          @Optional() @InjectAll("Issuer") public readonly issuers: string[],
        ) {}
      }

      container.bind(Bar).toSelf().asSingleton();

      const bar = container.resolve(Bar);

      expect(bar).toBeInstanceOf(Bar);
      expect(bar.foos).toBeUndefined();
      expect(bar.issuers).toBeUndefined();
    });

    it("should resolve a class with an array as optional instance property dependency.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        @Optional()
        @InjectAll(Foo)
        public readonly foos?: Foo[];

        @Optional()
        @InjectAll("Issuer")
        public readonly issuers?: string[];
      }

      container.bind(Bar).toSelf().asSingleton();

      const bar = container.resolve(Bar);

      expect(bar).toBeInstanceOf(Bar);
      expect(bar.foos).toBeUndefined();
      expect(bar.issuers).toBeUndefined();
    });

    it("should resolve a class with an array as optional static property dependency.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        @Optional()
        @InjectAll(Foo)
        public static readonly foos?: Foo[];

        @Optional()
        @InjectAll("Issuer")
        public static readonly issuers?: string[];
      }

      container.bind(Bar).toSelf().asSingleton();

      const bar = container.resolve(Bar);

      expect(bar).toBeInstanceOf(Bar);
      expect(Bar.foos).toBeUndefined();
      expect(Bar.issuers).toBeUndefined();
    });

    it("should resolve an abstract class Token.", () => {
      abstract class AbstractFoo {}

      @Injectable()
      class ConcreteFoo extends AbstractFoo {}

      container.bind(AbstractFoo).toClass(ConcreteFoo).asSingleton();

      const foo = container.resolve(AbstractFoo);

      expect(foo).toBeInstanceOf(AbstractFoo);
      expect(foo).toBeInstanceOf(ConcreteFoo);
    });

    it("should inject a dependency based on the provided Token over the inferred type.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {}

      @Injectable()
      class Baz {
        public constructor(@Inject(Bar) public readonly foo: Foo) {}
      }

      container.bind(Foo).toSelf().asSingleton();
      container.bind(Bar).toSelf().asSingleton();
      container.bind(Baz).toSelf().asSingleton();

      const baz = container.resolve(Baz);

      expect(baz).toBeInstanceOf(Baz);
      expect(baz.foo).toBeInstanceOf(Bar);
    });

    it("should resolve a class with circular dependencies with the @LazyInject() decorator.", () => {
      container.bind<string>("Host").toValue("https://example.com");
      container.bind(LazyInject01Stub).toSelf().asSingleton();
      container.bind(LazyInject02Stub).toSelf().asSingleton();
      container.bind(LazyInjectStub).toSelf().asSingleton();

      const lci = container.resolve(LazyInjectStub);

      expect(lci.l1).toBeInstanceOf(LazyInject01Stub);
      expect(lci.l1.lci).toBeInstanceOf(LazyInjectStub);
      expect(lci.l1.host).toBe("https://example.com");

      expect(lci.l2).toBeInstanceOf(LazyInject02Stub);
      expect(lci.l2.lci).toBeInstanceOf(LazyInjectStub);
      expect(lci.l2.host).toBe("https://example.com");
    });

    it("should resolve a class with optional circular dependencies with the @LazyInject() decorator.", () => {
      container.bind(LazyInjectOptionalStub).toSelf().asSingleton();

      const lcoi = container.resolve(LazyInjectOptionalStub);

      expect(lcoi.l1).toBeUndefined();
      expect(lcoi.l2).toBeUndefined();
    });

    it("should resolve a class with mutual circular dependencies with the @LazyInject() decorator.", () => {
      container.bind<string>("Host").toValue("https://example.com");
      container.bind(LazyInjectCircular01Stub).toSelf().asSingleton();
      container.bind(LazyInjectCircular02Stub).toSelf().asSingleton();

      const l1 = container.resolve(LazyInjectCircular01Stub);
      const l2 = container.resolve(LazyInjectCircular02Stub);

      expect(l1).toBeInstanceOf(LazyInjectCircular01Stub);
      expect(l1.l2).toBeInstanceOf(LazyInjectCircular02Stub);
      expect(l1.host).toBe("https://example.com");

      expect(l2).toBeInstanceOf(LazyInjectCircular02Stub);
      expect(l2.l1).toBeInstanceOf(LazyInjectCircular01Stub);
      expect(l2.host).toBe("https://example.com");
    });

    it("should resolve a class with circular dependencies with the @LazyInjectAll() decorator.", () => {
      container.bind<string>("Host").toValue("https://example.com");
      container.bind<LazyInjectAllInterfaceStub>("LazyInjectAllInterface").toClass(LazyInjectAll01Stub).asSingleton();
      container.bind<LazyInjectAllInterfaceStub>("LazyInjectAllInterface").toClass(LazyInjectAll02Stub).asSingleton();
      container.bind(LazyInjectAllStub).toSelf().asSingleton();

      const lcas = container.resolve(LazyInjectAllStub);

      expect(lcas.lia2).toHaveLength(2);
      expect(lcas.lia1).toHaveLength(2);

      expect(lcas.lia2).toStrictEqual<LazyInjectAllInterfaceStub[]>([
        expect.objectContaining<LazyInjectAllInterfaceStub>({
          host: "https://example.com",
          lcas,
          name: "lazy_class_all_01",
        }),
        expect.objectContaining<LazyInjectAllInterfaceStub>({
          host: "https://example.com",
          lcas,
          name: "lazy_class_all_02",
        }),
      ]);

      expect(lcas.lia1).toStrictEqual<LazyInjectAllInterfaceStub[]>([
        expect.objectContaining<LazyInjectAllInterfaceStub>({
          host: "https://example.com",
          lcas,
          name: "lazy_class_all_01",
        }),
        expect.objectContaining<LazyInjectAllInterfaceStub>({
          host: "https://example.com",
          lcas,
          name: "lazy_class_all_02",
        }),
      ]);

      expect(lcas.lia2[0]!.lcas).toStrictEqual<LazyInjectAllStub>(
        expect.objectContaining<LazyInjectAllStub>({
          host: "https://example.com",
          lia1: lcas.lia1,
          lia2: lcas.lia2,
        }),
      );

      expect(lcas.lia2[1]!.lcas).toStrictEqual<LazyInjectAllStub>(
        expect.objectContaining<LazyInjectAllStub>({
          host: "https://example.com",
          lia1: lcas.lia1,
          lia2: lcas.lia2,
        }),
      );

      expect(lcas.lia1[0]!.lcas).toStrictEqual<LazyInjectAllStub>(
        expect.objectContaining<LazyInjectAllStub>({
          host: "https://example.com",
          lia1: lcas.lia1,
          lia2: lcas.lia2,
        }),
      );

      expect(lcas.lia1[1]!.lcas).toStrictEqual<LazyInjectAllStub>(
        expect.objectContaining<LazyInjectAllStub>({
          host: "https://example.com",
          lia1: lcas.lia1,
          lia2: lcas.lia2,
        }),
      );
    });

    it("should resolve a class with optional circular dependencies with the @LazyInjectAll() decorator.", () => {
      container.bind<string>("Host").toValue("https://example.com");
      container.bind(LazyInjectAllOptionalStub).toSelf().asSingleton();

      const lcoi = container.resolve(LazyInjectAllOptionalStub);

      expect(lcoi.lia1).toBeUndefined();
      expect(lcoi.lia2).toBeUndefined();
    });

    it("should resolve a class with mutual circular dependencies with the @LazyInjectAll() decorator.", () => {
      container.bind<string>("Host").toValue("https://example.com");
      container.bind(LazyInjectAllCircular01Stub).toSelf().asSingleton();
      container.bind(LazyInjectAllCircular02Stub).toSelf().asSingleton();

      const l1 = container.resolve(LazyInjectAllCircular01Stub);
      const l2 = container.resolve(LazyInjectAllCircular02Stub);

      expect(l1).toBeInstanceOf(LazyInjectAllCircular01Stub);
      expect(l1.l2).toStrictEqual<LazyInjectAllCircular02Stub[]>([expect.any(LazyInjectAllCircular02Stub)]);
      expect(l1.host).toBe("https://example.com");

      expect(l2).toBeInstanceOf(LazyInjectAllCircular02Stub);
      expect(l2.l1).toStrictEqual<LazyInjectAllCircular01Stub[]>([expect.any(LazyInjectAllCircular01Stub)]);
      expect(l2.host).toBe("https://example.com");
    });

    it("should always resolve a Singleton Token to the same instance.", () => {
      @Injectable()
      class Foo {}

      container.bind(Foo).toSelf().asSingleton();
      expect(container["registry"]["bindings"].get(Foo)?.at(-1)?.singleton).toBeUndefined();

      const foo1 = container.resolve(Foo);
      expect(container["registry"]["bindings"].get(Foo)?.at(-1)?.singleton).toBe(foo1);

      const foo2 = container.resolve(Foo);
      expect(container["registry"]["bindings"].get(Foo)?.at(-1)?.singleton).toBe(foo2);

      expect(foo1).toBe(foo2);
    });

    it("should resolve a Request Token to the same instance on the same resolution chain.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        public constructor(public readonly foo: Foo) {}
      }

      @Injectable()
      class Baz {
        public constructor(public readonly foo: Foo) {}
      }

      @Injectable()
      class Qux {
        public constructor(
          public readonly bar: Bar,
          public readonly baz: Baz,
        ) {}
      }

      container.bind(Foo).toSelf().asRequest();
      container.bind(Bar).toSelf().asRequest();
      container.bind(Baz).toSelf().asRequest();
      container.bind(Qux).toSelf().asRequest();

      const qux1 = container.resolve(Qux);
      const qux2 = container.resolve(Qux);

      expect(qux1.bar.foo).toBeInstanceOf(Foo);
      expect(qux1.baz.foo).toBeInstanceOf(Foo);

      expect(qux2.bar.foo).toBeInstanceOf(Foo);
      expect(qux2.baz.foo).toBeInstanceOf(Foo);

      expect(qux1.bar.foo).toBe(qux1.baz.foo);
      expect(qux2.bar.foo).toBe(qux2.baz.foo);

      expect(qux1.bar.foo).not.toBe(qux2.bar.foo);
      expect(qux1.baz.foo).not.toBe(qux2.baz.foo);
    });

    it("should resolve a Transient Token to a new instance on every resolution.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        public constructor(public readonly foo: Foo) {}
      }

      @Injectable()
      class Baz {
        public constructor(public readonly foo: Foo) {}
      }

      @Injectable()
      class Qux {
        public constructor(
          public readonly bar: Bar,
          public readonly baz: Baz,
        ) {}
      }

      container.bind(Foo).toSelf().asTransient();
      container.bind(Bar).toSelf().asTransient();
      container.bind(Baz).toSelf().asTransient();
      container.bind(Qux).toSelf().asTransient();

      const qux1 = container.resolve(Qux);
      const qux2 = container.resolve(Qux);

      expect(qux1.bar.foo).toBeInstanceOf(Foo);
      expect(qux1.baz.foo).toBeInstanceOf(Foo);

      expect(qux2.bar.foo).toBeInstanceOf(Foo);
      expect(qux2.baz.foo).toBeInstanceOf(Foo);

      expect(qux1.bar.foo).not.toBe(qux1.baz.foo);
      expect(qux2.bar.foo).not.toBe(qux2.baz.foo);

      expect(qux1.bar.foo).not.toBe(qux2.bar.foo);
      expect(qux1.baz.foo).not.toBe(qux2.baz.foo);
    });

    it("should inject a Singleton dependency into a Request resolution.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        public constructor(public readonly foo: Foo) {}
      }

      container.bind(Foo).toSelf().asSingleton();
      container.bind(Bar).toSelf().asRequest();

      const bar1 = container.resolve(Bar);
      const bar2 = container.resolve(Bar);

      expect(bar1).not.toBe(bar2);
      expect(bar1.foo).toBe(bar2.foo);
    });

    it("should inject a Singleton dependency into a Transient resolution.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        public constructor(public readonly foo: Foo) {}
      }

      container.bind(Foo).toSelf().asSingleton();
      container.bind(Bar).toSelf().asTransient();

      const bar1 = container.resolve(Bar);
      const bar2 = container.resolve(Bar);

      expect(bar1).not.toBe(bar2);
      expect(bar1.foo).toBe(bar2.foo);
    });

    it("should inject a Request dependency into a Transient resolution.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        public constructor(public readonly foo: Foo) {}
      }

      @Injectable()
      class Baz {
        public constructor(
          public readonly foo: Foo,
          public readonly bar: Bar,
        ) {}
      }

      container.bind(Foo).toSelf().asRequest();
      container.bind(Bar).toSelf().asRequest();
      container.bind(Baz).toSelf().asTransient();

      const baz1 = container.resolve(Baz);
      const baz2 = container.resolve(Baz);

      expect(baz1).not.toBe(baz2);
      expect(baz1.foo).toBe(baz1.bar.foo);
      expect(baz1.foo).not.toBe(baz2.foo);
    });

    it("should resolve multiple value requests to the same value.", () => {
      @Injectable()
      class Foo {}

      container.bind(Foo).toValue(new Foo());

      expect(container.resolve(Foo)).toBeInstanceOf(Foo);

      const foo1 = container.resolve(Foo);
      const foo2 = container.resolve(Foo);

      expect(foo1).toBe(foo2);
    });

    it("should resolve multiple assignments to the last one.", () => {
      interface Foo {
        foo: () => string;
      }

      @Injectable()
      class Foo1 implements Foo {
        public foo(): string {
          return "foo1";
        }
      }

      @Injectable()
      class Foo2 implements Foo {
        public foo(): string {
          return "foo2";
        }
      }

      container.bind<Foo>("Foo").toClass(Foo1);
      container.bind<Foo>("Foo").toClass(Foo2);

      expect(container.resolve<Foo>("Foo")).toBeInstanceOf(Foo2);
    });

    it("should resolve a Factory Provider.", () => {
      container.bind<string>("Name").toValue("John Doe");
      container.bind<string>("Address").toValue("123 Main St");
      container.bind<string>("Address").toValue("456 Main St");

      container
        .bind<NodeJS.Dict<unknown>>("User")
        .toFactory(
          (name: string, addresses: string[], carModel?: string) => ({ addresses, carModel, name }),
          ["Name", { multiple: true, token: "Address" }, { optional: true, token: "CarModel" }],
        );

      expect(container.resolve<NodeJS.Dict<unknown>>("User")).toStrictEqual<NodeJS.Dict<unknown>>({
        addresses: ["123 Main St", "456 Main St"],
        carModel: undefined,
        name: "John Doe",
      });
    });

    it("should resolve a Token Provider.", () => {
      container.bind<string>("Issuer").toValue("https://example.com");
      container.bind<string>("NewIssuer").toToken("Issuer");

      expect(container.resolve<string>("NewIssuer")).toBe("https://example.com");
    });

    it("should resolve a Value Provider.", () => {
      container.bind<string>("Issuer").toValue("https://example.com");
      expect(container.resolve<string>("Issuer")).toBe("https://example.com");
    });
  });

  describe("resolveAll()", () => {
    it("should throw when the requested Token is not registered at the Container.", () => {
      const error = new TokenNotRegisteredError(TOKEN);
      expect(() => container.resolveAll(TOKEN)).toThrow(error);
    });

    it("should throw when resolving a class not annotated with @Injectable().", () => {
      class Foo {}

      container.bind(Foo).toSelf().asSingleton();

      const error = new ResolutionError('Failed to resolve the dependencies of the class "Foo".');
      expect(() => container.resolveAll(Foo)).toThrow(error);
    });

    it("should resolve a class with no dependencies.", () => {
      @Injectable()
      class Foo {}

      container.bind(Foo).toSelf().asSingleton();
      const foo = container.resolveAll(Foo);
      expect(foo).toStrictEqual<Foo[]>([expect.any(Foo)]);
    });

    it("should resolve a class with constructor dependencies.", () => {
      @Injectable()
      class Foo {}

      abstract class AbstractBar {}

      @Injectable()
      class ConcreteBar extends AbstractBar {}

      @Injectable()
      class Baz {
        public constructor(
          public readonly foo: Foo,
          @Inject(AbstractBar) public readonly bar: ConcreteBar,
          @Inject("Issuer") public readonly issuer: string,
        ) {}
      }

      container.bind<string>("Issuer").toValue("https://example.com");
      container.bind(Foo).toSelf().asSingleton();
      container.bind(AbstractBar).toClass(ConcreteBar).asSingleton();
      container.bind(Baz).toSelf().asSingleton();

      const baz = container.resolveAll(Baz);

      expect(baz).toStrictEqual<Baz[]>([expect.any(Baz)]);
      expect(baz[0]!.foo).toBeInstanceOf(Foo);
      expect(baz[0]!.bar).toBeInstanceOf(AbstractBar);
      expect(baz[0]!.bar).toBeInstanceOf(ConcreteBar);
      expect(baz[0]!.issuer).toBe("https://example.com");
    });

    it("should resolve a class with instance property dependencies.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        @Inject(Foo)
        public readonly foo!: Foo;

        @Inject("Issuer")
        public readonly issuer!: string;

        public readonly bar: string = "bar";
      }

      container.bind<string>("Issuer").toValue("https://example.com");
      container.bind(Foo).toSelf().asSingleton();
      container.bind(Bar).toSelf().asSingleton();

      const bar = container.resolveAll(Bar);

      expect(bar).toStrictEqual<Bar[]>([expect.any(Bar)]);
      expect(bar[0]!.foo).toBeInstanceOf(Foo);
      expect(bar[0]!.bar).toBe("bar");
      expect(bar[0]!.issuer).toBe("https://example.com");
    });

    it("should resolve a class with static property dependencies.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        @Inject(Foo)
        public static readonly foo: Foo;

        @Inject("Issuer")
        public static readonly issuer: string;

        public static readonly bar: string = "bar";
      }

      container.bind<string>("Issuer").toValue("https://example.com");
      container.bind(Foo).toSelf().asSingleton();
      container.bind(Bar).toSelf().asSingleton();

      const bar = container.resolveAll(Bar);

      expect(bar).toStrictEqual<Bar[]>([expect.any(Bar)]);
      expect(Bar.foo).toBeInstanceOf(Foo);
      expect(Bar.bar).toBe("bar");
      expect(Bar.issuer).toBe("https://example.com");
    });

    it("should resolve a class with optional constructor dependencies.", () => {
      @Injectable()
      class Foo {}

      abstract class AbstractBar {}

      @Injectable()
      class ConcreteBar extends AbstractBar {}

      @Injectable()
      class Baz {
        public constructor(
          @Optional() public readonly foo: Foo,
          @Optional() @Inject(AbstractBar) public readonly bar: ConcreteBar,
          @Optional() @Inject("Issuer") public readonly issuer: string,
        ) {}
      }

      container.bind(Baz).toSelf().asSingleton();

      const baz = container.resolveAll(Baz);

      expect(baz).toStrictEqual<Baz[]>([expect.any(Baz)]);
      expect(baz[0]!.foo).toBeUndefined();
      expect(baz[0]!.bar).toBeUndefined();
      expect(baz[0]!.issuer).toBeUndefined();
    });

    it("should resolve a class with optional instance property dependencies.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        @Optional()
        @Inject(Foo)
        public readonly foo?: Foo;

        @Optional()
        @Inject("Issuer")
        public readonly issuer?: string;
      }

      container.bind(Bar).toSelf().asSingleton();

      const bar = container.resolveAll(Bar);

      expect(bar).toStrictEqual<Bar[]>([expect.any(Bar)]);
      expect(bar[0]!.foo).toBeUndefined();
      expect(bar[0]!.issuer).toBeUndefined();
    });

    it("should resolve a class with optional static property dependencies.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        @Optional()
        @Inject(Foo)
        public static readonly foo?: Foo;

        @Optional()
        @Inject("Issuer")
        public static readonly issuer?: string;
      }

      container.bind(Bar).toSelf().asSingleton();

      const bar = container.resolveAll(Bar);

      expect(bar).toStrictEqual<Bar[]>([expect.any(Bar)]);
      expect(Bar.foo).toBeUndefined();
      expect(Bar.issuer).toBeUndefined();
    });

    it("should resolve a class with an array as constructor dependency.", () => {
      abstract class Foo {}

      @Injectable()
      class Foo1 extends Foo {}

      @Injectable()
      class Foo2 extends Foo {}

      @Injectable()
      class Bar {
        public constructor(
          @InjectAll(Foo) public readonly foos: Foo[],
          @InjectAll("Issuer") public readonly issuers: string[],
        ) {}
      }

      container.bind<string>("Issuer").toValue("https://example.com");
      container.bind<string>("Issuer").toValue("https://example.org");

      container.bind(Foo).toClass(Foo1).asSingleton();
      container.bind(Foo).toClass(Foo2).asSingleton();

      container.bind(Bar).toSelf().asSingleton();

      const bar = container.resolveAll(Bar);

      expect(bar).toStrictEqual<Bar[]>([expect.any(Bar)]);
      expect(bar[0]!.foos).toStrictEqual<Foo[]>([expect.any(Foo1), expect.any(Foo2)]);
      expect(bar[0]!.issuers).toStrictEqual<string[]>(["https://example.com", "https://example.org"]);
    });

    it("should resolve a class with an array as instance property dependency.", () => {
      abstract class Foo {}

      @Injectable()
      class Foo1 extends Foo {}

      @Injectable()
      class Foo2 extends Foo {}

      @Injectable()
      class Bar {
        @InjectAll(Foo)
        public readonly foos!: Foo[];

        @InjectAll("Issuer")
        public readonly issuers!: string[];

        public readonly bar: string = "bar";
      }

      container.bind<string>("Issuer").toValue("https://example.com");
      container.bind<string>("Issuer").toValue("https://example.org");

      container.bind(Foo).toClass(Foo1).asSingleton();
      container.bind(Foo).toClass(Foo2).asSingleton();

      container.bind(Bar).toSelf().asSingleton();

      const bar = container.resolveAll(Bar);

      expect(bar).toStrictEqual<Bar[]>([expect.any(Bar)]);
      expect(bar[0]!.foos).toStrictEqual<Foo[]>([expect.any(Foo1), expect.any(Foo2)]);
      expect(bar[0]!.bar).toBe("bar");
      expect(bar[0]!.issuers).toStrictEqual<string[]>(["https://example.com", "https://example.org"]);
    });

    it("should resolve a class with an array as static property dependency.", () => {
      abstract class Foo {}

      @Injectable()
      class Foo1 extends Foo {}

      @Injectable()
      class Foo2 extends Foo {}

      @Injectable()
      class Bar {
        @InjectAll(Foo)
        public static readonly foos: Foo[];

        @InjectAll("Issuer")
        public static readonly issuers: string[];

        public static readonly bar: string = "bar";
      }

      container.bind<string>("Issuer").toValue("https://example.com");
      container.bind<string>("Issuer").toValue("https://example.org");

      container.bind(Foo).toClass(Foo1).asSingleton();
      container.bind(Foo).toClass(Foo2).asSingleton();

      container.bind(Bar).toSelf().asSingleton();

      const bar = container.resolveAll(Bar);

      expect(bar).toStrictEqual<Bar[]>([expect.any(Bar)]);
      expect(Bar.foos).toStrictEqual<Foo[]>([expect.any(Foo1), expect.any(Foo2)]);
      expect(Bar.bar).toBe("bar");
      expect(Bar.issuers).toStrictEqual<string[]>(["https://example.com", "https://example.org"]);
    });

    it("should resolve a class with an array as optional constructor dependency.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        public constructor(
          @Optional() @InjectAll(Foo) public readonly foos: Foo[],
          @Optional() @InjectAll("Issuer") public readonly issuers: string[],
        ) {}
      }

      container.bind(Bar).toSelf().asSingleton();

      const bar = container.resolveAll(Bar);

      expect(bar).toStrictEqual<Bar[]>([expect.any(Bar)]);
      expect(bar[0]!.foos).toBeUndefined();
      expect(bar[0]!.issuers).toBeUndefined();
    });

    it("should resolve a class with an array as optional instance property dependency.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        @Optional()
        @InjectAll(Foo)
        public readonly foos?: Foo[];

        @Optional()
        @InjectAll("Issuer")
        public readonly issuers?: string[];
      }

      container.bind(Bar).toSelf().asSingleton();

      const bar = container.resolveAll(Bar);

      expect(bar).toStrictEqual<Bar[]>([expect.any(Bar)]);
      expect(bar[0]!.foos).toBeUndefined();
      expect(bar[0]!.issuers).toBeUndefined();
    });

    it("should resolve a class with an array as optional static property dependency.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        @Optional()
        @InjectAll(Foo)
        public static readonly foos?: Foo[];

        @Optional()
        @InjectAll("Issuer")
        public static readonly issuers?: string[];
      }

      container.bind(Bar).toSelf().asSingleton();

      const bar = container.resolveAll(Bar);

      expect(bar).toStrictEqual<Bar[]>([expect.any(Bar)]);
      expect(Bar.foos).toBeUndefined();
      expect(Bar.issuers).toBeUndefined();
    });

    it("should resolve an abstract class Token.", () => {
      abstract class AbstractFoo {}

      @Injectable()
      class ConcreteFoo extends AbstractFoo {}

      container.bind(AbstractFoo).toClass(ConcreteFoo).asSingleton();

      const foo = container.resolveAll(AbstractFoo);

      expect(foo).toStrictEqual<AbstractFoo[]>([expect.any(AbstractFoo)]);
      expect(foo).toStrictEqual<ConcreteFoo[]>([expect.any(ConcreteFoo)]);
    });

    it("should inject a dependency based on the provided Token over the inferred type.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {}

      @Injectable()
      class Baz {
        public constructor(@Inject(Bar) public readonly foo: Foo) {}
      }

      container.bind(Foo).toSelf().asSingleton();
      container.bind(Bar).toSelf().asSingleton();
      container.bind(Baz).toSelf().asSingleton();

      const baz = container.resolveAll(Baz);

      expect(baz).toStrictEqual<Baz[]>([expect.any(Baz)]);
      expect(baz[0]!.foo).toBeInstanceOf(Bar);
    });

    it("should resolve a class with circular dependencies with the @LazyInject() decorator.", () => {
      container.bind<string>("Host").toValue("https://example.com");
      container.bind(LazyInject01Stub).toSelf().asSingleton();
      container.bind(LazyInject02Stub).toSelf().asSingleton();
      container.bind(LazyInjectStub).toSelf().asSingleton();

      const lci = container.resolveAll(LazyInjectStub);

      expect(lci[0]!.l1).toBeInstanceOf(LazyInject01Stub);
      expect(lci[0]!.l1.lci).toBeInstanceOf(LazyInjectStub);
      expect(lci[0]!.l1.host).toBe("https://example.com");

      expect(lci[0]!.l2).toBeInstanceOf(LazyInject02Stub);
      expect(lci[0]!.l2.lci).toBeInstanceOf(LazyInjectStub);
      expect(lci[0]!.l2.host).toBe("https://example.com");
    });

    it("should resolve a class with optional circular dependencies with the @LazyInject() decorator.", () => {
      container.bind(LazyInjectOptionalStub).toSelf().asSingleton();

      const lcoi = container.resolveAll(LazyInjectOptionalStub);

      expect(lcoi[0]!.l1).toBeUndefined();
      expect(lcoi[0]!.l2).toBeUndefined();
    });

    it("should resolve a class with mutual circular dependencies with the @LazyInject() decorator.", () => {
      container.bind<string>("Host").toValue("https://example.com");
      container.bind(LazyInjectCircular01Stub).toSelf().asSingleton();
      container.bind(LazyInjectCircular02Stub).toSelf().asSingleton();

      const l1 = container.resolveAll(LazyInjectCircular01Stub);
      const l2 = container.resolveAll(LazyInjectCircular02Stub);

      expect(l1[0]!).toBeInstanceOf(LazyInjectCircular01Stub);
      expect(l1[0]!.l2).toBeInstanceOf(LazyInjectCircular02Stub);
      expect(l1[0]!.host).toBe("https://example.com");

      expect(l2[0]!).toBeInstanceOf(LazyInjectCircular02Stub);
      expect(l2[0]!.l1).toBeInstanceOf(LazyInjectCircular01Stub);
      expect(l2[0]!.host).toBe("https://example.com");
    });

    it("should resolve a class with circular dependencies with the @LazyInjectAll() decorator.", () => {
      container.bind<string>("Host").toValue("https://example.com");
      container.bind<LazyInjectAllInterfaceStub>("LazyInjectAllInterface").toClass(LazyInjectAll01Stub).asSingleton();
      container.bind<LazyInjectAllInterfaceStub>("LazyInjectAllInterface").toClass(LazyInjectAll02Stub).asSingleton();
      container.bind(LazyInjectAllStub).toSelf().asSingleton();

      const lcas = container.resolveAll(LazyInjectAllStub);

      expect(lcas[0]!.lia2).toHaveLength(2);
      expect(lcas[0]!.lia1).toHaveLength(2);

      expect(lcas[0]!.lia2).toStrictEqual<LazyInjectAllInterfaceStub[]>([
        expect.objectContaining<LazyInjectAllInterfaceStub>({
          host: "https://example.com",
          lcas: lcas[0]!,
          name: "lazy_class_all_01",
        }),
        expect.objectContaining<LazyInjectAllInterfaceStub>({
          host: "https://example.com",
          lcas: lcas[0]!,
          name: "lazy_class_all_02",
        }),
      ]);

      expect(lcas[0]!.lia1).toStrictEqual<LazyInjectAllInterfaceStub[]>([
        expect.objectContaining<LazyInjectAllInterfaceStub>({
          host: "https://example.com",
          lcas: lcas[0]!,
          name: "lazy_class_all_01",
        }),
        expect.objectContaining<LazyInjectAllInterfaceStub>({
          host: "https://example.com",
          lcas: lcas[0]!,
          name: "lazy_class_all_02",
        }),
      ]);

      expect(lcas[0]!.lia2[0]!.lcas).toStrictEqual<LazyInjectAllStub>(
        expect.objectContaining<LazyInjectAllStub>({
          host: "https://example.com",
          lia1: lcas[0]!.lia1,
          lia2: lcas[0]!.lia2,
        }),
      );

      expect(lcas[0]!.lia2[1]!.lcas).toStrictEqual<LazyInjectAllStub>(
        expect.objectContaining<LazyInjectAllStub>({
          host: "https://example.com",
          lia1: lcas[0]!.lia1,
          lia2: lcas[0]!.lia2,
        }),
      );

      expect(lcas[0]!.lia1[0]!.lcas).toStrictEqual<LazyInjectAllStub>(
        expect.objectContaining<LazyInjectAllStub>({
          host: "https://example.com",
          lia1: lcas[0]!.lia1,
          lia2: lcas[0]!.lia2,
        }),
      );

      expect(lcas[0]!.lia1[1]!.lcas).toStrictEqual<LazyInjectAllStub>(
        expect.objectContaining<LazyInjectAllStub>({
          host: "https://example.com",
          lia1: lcas[0]!.lia1,
          lia2: lcas[0]!.lia2,
        }),
      );
    });

    it("should resolve a class with optional circular dependencies with the @LazyInjectAll() decorator.", () => {
      container.bind<string>("Host").toValue("https://example.com");
      container.bind(LazyInjectAllOptionalStub).toSelf().asSingleton();

      const lcoi = container.resolveAll(LazyInjectAllOptionalStub);

      expect(lcoi[0]!.lia1).toBeUndefined();
      expect(lcoi[0]!.lia2).toBeUndefined();
    });

    it("should resolve a class with mutual circular dependencies with the @LazyInjectAll() decorator.", () => {
      container.bind<string>("Host").toValue("https://example.com");
      container.bind(LazyInjectAllCircular01Stub).toSelf().asSingleton();
      container.bind(LazyInjectAllCircular02Stub).toSelf().asSingleton();

      const l1 = container.resolveAll(LazyInjectAllCircular01Stub);
      const l2 = container.resolveAll(LazyInjectAllCircular02Stub);

      expect(l1[0]!).toBeInstanceOf(LazyInjectAllCircular01Stub);
      expect(l1[0]!.l2).toStrictEqual<LazyInjectAllCircular02Stub[]>([expect.any(LazyInjectAllCircular02Stub)]);
      expect(l1[0]!.host).toBe("https://example.com");

      expect(l2[0]!).toBeInstanceOf(LazyInjectAllCircular02Stub);
      expect(l2[0]!.l1).toStrictEqual<LazyInjectAllCircular01Stub[]>([expect.any(LazyInjectAllCircular01Stub)]);
      expect(l2[0]!.host).toBe("https://example.com");
    });

    it("should always resolve a Singleton Token to the same instance.", () => {
      @Injectable()
      class Foo {}

      container.bind(Foo).toSelf().asSingleton();
      expect(container["registry"]["bindings"].get(Foo)?.at(-1)?.singleton).toBeUndefined();

      const foo1 = container.resolveAll(Foo);
      expect(container["registry"]["bindings"].get(Foo)?.at(-1)?.singleton).toBe(foo1[0]!);

      const foo2 = container.resolveAll(Foo);
      expect(container["registry"]["bindings"].get(Foo)?.at(-1)?.singleton).toBe(foo2[0]!);

      expect(foo1[0]!).toBe(foo2[0]!);
    });

    it("should resolve a Request Token to the same instance on the same resolution chain.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        public constructor(public readonly foo: Foo) {}
      }

      @Injectable()
      class Baz {
        public constructor(public readonly foo: Foo) {}
      }

      @Injectable()
      class Qux {
        public constructor(
          public readonly bar: Bar,
          public readonly baz: Baz,
        ) {}
      }

      container.bind(Foo).toSelf().asRequest();
      container.bind(Bar).toSelf().asRequest();
      container.bind(Baz).toSelf().asRequest();
      container.bind(Qux).toSelf().asRequest();

      const qux1 = container.resolveAll(Qux);
      const qux2 = container.resolveAll(Qux);

      expect(qux1[0]!.bar.foo).toBeInstanceOf(Foo);
      expect(qux1[0]!.baz.foo).toBeInstanceOf(Foo);

      expect(qux2[0]!.bar.foo).toBeInstanceOf(Foo);
      expect(qux2[0]!.baz.foo).toBeInstanceOf(Foo);

      expect(qux1[0]!.bar.foo).toBe(qux1[0]!.baz.foo);
      expect(qux2[0]!.bar.foo).toBe(qux2[0]!.baz.foo);

      expect(qux1[0]!.bar.foo).not.toBe(qux2[0]!.bar.foo);
      expect(qux1[0]!.baz.foo).not.toBe(qux2[0]!.baz.foo);
    });

    it("should resolve a Transient Token to a new instance on every resolution.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        public constructor(public readonly foo: Foo) {}
      }

      @Injectable()
      class Baz {
        public constructor(public readonly foo: Foo) {}
      }

      @Injectable()
      class Qux {
        public constructor(
          public readonly bar: Bar,
          public readonly baz: Baz,
        ) {}
      }

      container.bind(Foo).toSelf().asTransient();
      container.bind(Bar).toSelf().asTransient();
      container.bind(Baz).toSelf().asTransient();
      container.bind(Qux).toSelf().asTransient();

      const qux1 = container.resolveAll(Qux);
      const qux2 = container.resolveAll(Qux);

      expect(qux1[0]!.bar.foo).toBeInstanceOf(Foo);
      expect(qux1[0]!.baz.foo).toBeInstanceOf(Foo);

      expect(qux2[0]!.bar.foo).toBeInstanceOf(Foo);
      expect(qux2[0]!.baz.foo).toBeInstanceOf(Foo);

      expect(qux1[0]!.bar.foo).not.toBe(qux1[0]!.baz.foo);
      expect(qux2[0]!.bar.foo).not.toBe(qux2[0]!.baz.foo);

      expect(qux1[0]!.bar.foo).not.toBe(qux2[0]!.bar.foo);
      expect(qux1[0]!.baz.foo).not.toBe(qux2[0]!.baz.foo);
    });

    it("should inject a Singleton dependency into a Request resolution.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        public constructor(public readonly foo: Foo) {}
      }

      container.bind(Foo).toSelf().asSingleton();
      container.bind(Bar).toSelf().asRequest();

      const bar1 = container.resolveAll(Bar);
      const bar2 = container.resolveAll(Bar);

      expect(bar1[0]!).not.toBe(bar2[0]!);
      expect(bar1[0]!.foo).toBe(bar2[0]!.foo);
    });

    it("should inject a Singleton dependency into a Transient resolution.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        public constructor(public readonly foo: Foo) {}
      }

      container.bind(Foo).toSelf().asSingleton();
      container.bind(Bar).toSelf().asTransient();

      const bar1 = container.resolveAll(Bar);
      const bar2 = container.resolveAll(Bar);

      expect(bar1[0]!).not.toBe(bar2[0]!);
      expect(bar1[0]!.foo).toBe(bar2[0]!.foo);
    });

    it("should inject a Request dependency into a Transient resolution.", () => {
      @Injectable()
      class Foo {}

      @Injectable()
      class Bar {
        public constructor(public readonly foo: Foo) {}
      }

      @Injectable()
      class Baz {
        public constructor(
          public readonly foo: Foo,
          public readonly bar: Bar,
        ) {}
      }

      container.bind(Foo).toSelf().asRequest();
      container.bind(Bar).toSelf().asRequest();
      container.bind(Baz).toSelf().asTransient();

      const baz1 = container.resolveAll(Baz);
      const baz2 = container.resolveAll(Baz);

      expect(baz1[0]!).not.toBe(baz2[0]!);
      expect(baz1[0]!.foo).toBe(baz1[0]!.bar.foo);
      expect(baz1[0]!.foo).not.toBe(baz2[0]!.foo);
    });

    it("should resolve multiple value requests to the same value.", () => {
      @Injectable()
      class Foo {}

      container.bind(Foo).toValue(new Foo());

      expect(container.resolveAll(Foo)).toStrictEqual<Foo[]>([expect.any(Foo)]);

      const foo1 = container.resolveAll(Foo);
      const foo2 = container.resolveAll(Foo);

      expect(foo1[0]!).toBe(foo2[0]!);
    });

    it("should resolve multiple assignments to an array of resolved values.", () => {
      interface Foo {
        foo: () => string;
      }

      @Injectable()
      class Foo1 implements Foo {
        public foo(): string {
          return "foo1";
        }
      }

      @Injectable()
      class Foo2 implements Foo {
        public foo(): string {
          return "foo2";
        }
      }

      container.bind<Foo>("Foo").toClass(Foo1);
      container.bind<Foo>("Foo").toClass(Foo2);

      expect(container.resolveAll<Foo>("Foo")).toStrictEqual<Foo[]>([expect.any(Foo1), expect.any(Foo2)]);
    });

    it("should resolve a Factory Provider.", () => {
      container.bind<string>("Name").toValue("John Doe");
      container.bind<string>("Address").toValue("123 Main St");
      container.bind<string>("Address").toValue("456 Main St");

      container
        .bind<NodeJS.Dict<unknown>>("User")
        .toFactory(
          (name: string, addresses: string[], carModel?: string) => ({ addresses, carModel, name }),
          ["Name", { multiple: true, token: "Address" }, { optional: true, token: "CarModel" }],
        );

      expect(container.resolveAll<NodeJS.Dict<unknown>>("User")).toStrictEqual<NodeJS.Dict<unknown>[]>([
        {
          addresses: ["123 Main St", "456 Main St"],
          carModel: undefined,
          name: "John Doe",
        },
      ]);
    });

    it("should resolve a Token Provider.", () => {
      container.bind<string>("Issuer").toValue("https://example.com");
      container.bind<string>("NewIssuer").toToken("Issuer");

      expect(container.resolveAll<string>("NewIssuer")).toStrictEqual<string[]>(["https://example.com"]);
    });

    it("should resolve a Value Provider.", () => {
      container.bind<string>("Issuer").toValue("https://example.com");
      expect(container.resolveAll<string>("Issuer")).toStrictEqual<string[]>(["https://example.com"]);
    });
  });

  describe("has()", () => {
    it("should return false when a Token is not registered at the Container.", () => {
      expect(container.has(TOKEN)).toBe(false);
    });

    it("should return true when a Token is registered at the Container.", () => {
      container.bind(TOKEN).toValue("TOKEN");
      expect(container.has(TOKEN)).toBe(true);
    });
  });

  describe("delete()", () => {
    it("should ignore when removing an unregistered Token from the Container.", () => {
      expect(() => container.delete(TOKEN)).not.toThrow();
      expect(container["registry"].has(TOKEN)).toBe(false);
    });

    it("should remove a Token from the Container.", () => {
      container.bind(TOKEN);
      expect(container["registry"].has(TOKEN)).toBe(true);

      container.delete(TOKEN);
      expect(container["registry"].has(TOKEN)).toBe(false);
    });
  });

  describe("clear()", () => {
    it("should remove all Tokens from the Container.", () => {
      container.bind("Foo").toValue("Foo");
      container.bind("Bar").toValue("Bar");
      container.bind("Baz").toValue("Baz");

      expect(container["registry"]["bindings"].size).toBe(3);
      container.clear();
      expect(container["registry"]["bindings"].size).toBe(0);
    });
  });
});
