import type { Constructor } from "@avarin/primitives/types";

import { FormPostResponseMode } from "./form-post/form-post.response-mode.ts";
import { FragmentResponseMode } from "./fragment/fragment.response-mode.ts";
import { QueryResponseMode } from "./query/query.response-mode.ts";
import type { ResponseModeName } from "./response-mode-name.type.ts";
import type { ResponseMode } from "./response-mode.ts";

/**
 * Response Mode Registry of the Identity Provider.
 */
export const RESPONSE_MODE_REGISTRY: Record<ResponseModeName, Constructor<ResponseMode>> = {
  form_post: FormPostResponseMode,
  fragment: FragmentResponseMode,
  query: QueryResponseMode,
};
