import type { AbstractConstructor, Constructor } from "../types/types.ts";

// oxlint-disable-next-line typescript/no-namespace
export namespace Functions {
  /**
   * Checks if the provided data is a Class.
   *
   * @param data Data to be checked.
   * @returns Whether or not the provided data is a Class.
   */
  export function isClass<T>(data: unknown): data is AbstractConstructor<T> | Constructor<T> {
    return typeof data === "function" && "prototype" in data;
  }
}
