import type { Constructor } from "@avarin/primitives/types";

import type { PKCEName } from "./pkce-name.type.ts";
import type { PKCE } from "./pkce.ts";
import { PlainPKCE } from "./plain/plain.pkce.ts";
import { S256PKCE } from "./S256/S256.pkce.ts";

/**
 * Proof Key for Code Exchange Registry.
 */
export const PKCE_REGISTRY: Record<PKCEName, Constructor<PKCE>> = {
  S256: S256PKCE,
  plain: PlainPKCE,
};
