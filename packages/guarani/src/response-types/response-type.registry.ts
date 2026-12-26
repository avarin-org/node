import type { Constructor } from "@avarin/primitives/types";

import { CodeIdTokenTokenResponseType } from "./code-id-token-token/code-id-token-token.response-type.ts";
import { CodeIdTokenResponseType } from "./code-id-token/code-id-token.response-type.ts";
import { CodeTokenResponseType } from "./code-token/code-token.response-type.ts";
import { CodeResponseType } from "./code/code.response-type.ts";
import { IdTokenTokenResponseType } from "./id-token-token/id-token-token.response-type.ts";
import { IdTokenResponseType } from "./id-token/id-token.response-type.ts";
import { NoneResponseType } from "./none/none.response-type.ts";
import type { ResponseTypeName } from "./response-type-name.type.ts";
import type { ResponseType } from "./response-type.ts";
import { TokenResponseType } from "./token/token.response-type.ts";

/**
 * Response Type Registry of the Identity Provider.
 */
export const RESPONSE_TYPE_REGISTRY: Record<ResponseTypeName, Constructor<ResponseType>> = {
  code: CodeResponseType,
  "code id_token": CodeIdTokenResponseType,
  "code id_token token": CodeIdTokenTokenResponseType,
  "code token": CodeTokenResponseType,
  id_token: IdTokenResponseType,
  "id_token token": IdTokenTokenResponseType,
  none: NoneResponseType,
  token: TokenResponseType,
};
