import { inspectUrl, UrlRejected } from "@vigil/core";
import { pinAddress, type AddressLookup } from "@vigil/netcheck";

const MAX_URL_LENGTH = 2048;

/** A host with no scheme is checked as https. An explicit scheme is left unchanged. */
export function normalizeVisitorUrl(input: string): string {
  const match = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(input);
  if (!match || match[1].includes(".")) return `https://${input}`;
  return input;
}

/**
 * Same address policy as the visitor fetch: http(s) only, no userinfo,
 * then a DNS pin that rejects private, loopback, link-local, and metadata targets.
 * A missing scheme is filled in before that policy runs.
 */
export async function assertPublicHttpUrl(input: string, lookup?: AddressLookup): Promise<URL> {
  if (typeof input !== "string" || hasControlChar(input)) throw new UrlRejected("URL is not allowed");
  const trimmed = input.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_URL_LENGTH) {
    throw new UrlRejected("URL is not allowed");
  }
  const url = inspectUrl(normalizeVisitorUrl(trimmed));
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
