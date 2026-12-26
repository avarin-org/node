import type { ParsedUrlQueryInput } from "node:querystring";
import { URL } from "node:url";

import { describe, expect, it } from "vitest";

import { addParametersToUrl } from "./add-parameters-to-url.ts";

const plainUrls: any[] = [
  "https://client.example.com/oidc/callback",
  new URL("https://client.example.com/oidc/callback"),
];

const queryUrls: any[] = [
  "https://client.example.com/oidc/callback?tenant=tenant",
  new URL("https://client.example.com/oidc/callback?tenant=tenant"),
];

const hashUrls: any[] = [
  "https://client.example.com/oidc/callback#tenant=tenant",
  new URL("https://client.example.com/oidc/callback#tenant=tenant"),
];

describe("addParametersToUrl()", () => {
  const parameters: ParsedUrlQueryInput = {
    var1: "string",
    var2: 123,
    var3: true,
    var4: null,
    var5: undefined,
  };

  it.each(plainUrls)("should add the Parameters to the Query of the URL.", (url) => {
    expect(addParametersToUrl(url, parameters, "search").href).toBe(
      "https://client.example.com/oidc/callback?var1=string&var2=123&var3=true",
    );
  });

  it.each(queryUrls)(
    "should add the Parameters to the Query of the URL while preserving previous Parameters.",
    (url) => {
      expect(addParametersToUrl(url, parameters, "search").href).toBe(
        "https://client.example.com/oidc/callback?tenant=tenant&var1=string&var2=123&var3=true",
      );
    },
  );

  it.each(plainUrls)("should add the Parameters to the Hash of the URL.", (url) => {
    expect(addParametersToUrl(url, parameters, "hash").href).toBe(
      "https://client.example.com/oidc/callback#var1=string&var2=123&var3=true",
    );
  });

  it.each(hashUrls)("should add the Parameters to the Hash of the URL while preserving previous Parameters.", (url) => {
    expect(addParametersToUrl(url, parameters, "hash").href).toBe(
      "https://client.example.com/oidc/callback#tenant=tenant&var1=string&var2=123&var3=true",
    );
  });
});
