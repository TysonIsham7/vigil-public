import { inspectUrl, UrlRejected } from "@vigil/core";
import { pinAddress, type AddressLookup } from "@vigil/netcheck";

const MAX_URL_LENGTH = 2048;

/**
 * Same address policy as the visitor fetch: http(s) only, no userinfo,
 * then a DNS pin that rejects private, loopback, link-local, and metadata targets.
 */
export async function assertPublicHttpUrl(input: string, lookup?: AddressLookup): Promise<URL> {
  if (typeof input !== "string" || input.length === 0 || input.length > MAX_URL_LENGTH || hasControlChar(input)) {
    throw new UrlRejected("URL is not allowed");
  }
  const url = inspectUrl(input);
  await pinAddress(url.hostname, lookup);
  return url;
}

function hasControlChar(input: string): boolean {
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code <= 31 || code === 127) return true;
  }
  return false;
}
