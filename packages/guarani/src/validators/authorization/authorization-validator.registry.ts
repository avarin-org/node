import type { Constructor } from "@avarin/primitives/types";

import type { ResponseTypeName } from "../../response-types/response-type-name.type.ts";
import type { AuthorizationValidator } from "./authorization-validator.ts";
import { CodeIdTokenTokenAuthorizationValidator } from "./code-id-token-token/code-id-token-token.authorization-validator.ts";
import { CodeIdTokenAuthorizationValidator } from "./code-id-token/code-id-token.authorization-validator.ts";
import { CodeTokenAuthorizationValidator } from "./code-token/code-token.authorization-validator.ts";
import { CodeAuthorizationValidator } from "./code/code.authorization-validator.ts";
import { IdTokenTokenAuthorizationValidator } from "./id-token-token/id-token-token.authorization-validator.ts";
import { IdTokenAuthorizationValidator } from "./id-token/id-token.authorization-validator.ts";
import { NoneAuthorizationValidator } from "./none/none.authorization-validator.ts";
import { TokenAuthorizationValidator } from "./token/token.authorization-validator.ts";

/**
 * Authorization Validator Registry of the Identity Provider.
 */
export const AUTHORIZATION_VALIDATOR_REGISTRY: Record<ResponseTypeName, Constructor<AuthorizationValidator>> = {
  code: CodeAuthorizationValidator,
  "code id_token": CodeIdTokenAuthorizationValidator,
  "code id_token token": CodeIdTokenTokenAuthorizationValidator,
  "code token": CodeTokenAuthorizationValidator,
  id_token: IdTokenAuthorizationValidator,
  "id_token token": IdTokenTokenAuthorizationValidator,
  none: NoneAuthorizationValidator,
  token: TokenAuthorizationValidator,
};
