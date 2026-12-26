import type { Login } from "../../entities/login.ts";

/**
 * Definition of the Login Repository.
 */
export interface LoginRepository {
  /**
   * Removes the provided Login.
   *
   * @param login Login to be removed.
   */
  remove: (login: Login) => Promise<void>;
}
