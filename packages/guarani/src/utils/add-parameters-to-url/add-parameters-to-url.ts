import type { ParsedUrlQueryInput } from "node:querystring";
import qs from "node:querystring";
import { URL } from "node:url";

import { Objects } from "@avarin/primitives/objects";
import { Strings } from "@avarin/primitives/strings";

/**
 * Populates the provided URL with the provided Parameters.
 *
 * @param url URL to be populated.
 * @param parameters Parameters used to populate the URL.
 * @param location Indicates if the Parameters will be placed at the query or the hash of the URL.
 * @returns Populated URL.
 */
export function addParametersToUrl<T extends ParsedUrlQueryInput>(
  url: string | URL,
  parameters: T,
  location: "search" | "hash",
): URL {
  const result = new URL(url);

  result[location] +=
    (Strings.isNonEmpty(result[location]) ? "&" : "") + qs.stringify(Objects.removeNullishValues(parameters));

  return result;
}
