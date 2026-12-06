import { readMozillaPem } from "@vigil/netcheck";
import { handle } from "./handle.js";

const server = {
  fetch(request: Request): Promise<Response> {
    return handle(request);
  },
};

export function caBundleReady(): boolean {
  try {
    return readMozillaPem().includes("BEGIN CERTIFICATE");
  } catch {
    return false;
  }
}

export default server;
