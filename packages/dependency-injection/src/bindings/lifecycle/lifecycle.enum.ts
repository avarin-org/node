/**
 * Scope of the resolution of a Token.
 */
export enum Lifecycle {
  /**
   * All requests of a single resolution chain will use the same instance.
   */
  Request = "Request",

  /**
   * All resolutions will use the same instance.
   *
   * _Note: This is the default Lifecycle when none is provided._
   */
  Singleton = "Singleton",

  /**
   * A new instance will be created on each resolution.
   */
  Transient = "Transient",
}
