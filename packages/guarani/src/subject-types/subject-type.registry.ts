import type { Constructor } from "@avarin/primitives/types";

import { PairwiseSubjectType } from "./pairwise/pairwise.subject-type.ts";
import { PublicSubjectType } from "./public/public.subject-type.ts";
import type { SubjectTypeName } from "./subject-type-name.type.ts";
import type { SubjectType } from "./subject-type.ts";

/**
 * Subject Type Registry of the Identity Provider.
 */
export const SUBJECT_TYPE_REGISTRY: Record<SubjectTypeName, Constructor<SubjectType>> = {
  pairwise: PairwiseSubjectType,
  public: PublicSubjectType,
};
