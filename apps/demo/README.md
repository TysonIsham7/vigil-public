# Vigil demo

A static page and one Node function. The sample button runs the same file scan as `vigil scan fixtures/vulnerable`. The URL box runs the visitor check (`scanUrl` with audience `visitor`). Nothing on the page uploads a file or executes the code it reads.

The visitor check is included because the scan core already refuses non-http(s) URLs, userinfo, metadata names, and private, loopback, and link-local addresses, including after DNS. This function adds three limits on top of that: a page budget of 8 seconds, a deadline of 18 seconds, and a per-instance rate limit of 10 requests a minute for one client and 30 a minute for the instance. Isolates do not share counters. No environment variables are required.

## Vercel project settings

Create a project from this repository and leave it as a preview. Do not point it at production.

| Setting | Value |
|---|---|
| Root Directory | `apps/demo` |
| Include source files outside the Root Directory | On |
| Framework Preset | Other |
| Node.js Version | 22.x, at least 22.23.4. The workspace `engines` field and this project setting choose Node 22. `vercel.json` does not set a function runtime. |
| Install Command | `sh -c 'if [ -f pnpm-lock.yaml ]; then pnpm install --frozen-lockfile; else pnpm install --frozen-lockfile --dir ../..; fi'` |
| Build Command | `node scripts/build.mjs` |
| Output Directory | `public` |
| Function | `api/scan.mjs` |
| Max Duration | 20 seconds |

`api/scan.mjs` is committed, so a deploy of this directory can see the function before the build runs. The build bundles `src/server.ts` to `api/scan.bundle.mjs`, which that file imports, and copies `fixtures/vulnerable` plus the pinned Mozilla CA file into this directory. `includeFiles` in `vercel.json` ships those copies with the function. They are build output and are not committed. Node 22 comes from the workspace `engines` field and the project Node.js version, not from a `runtime` key.

`vercel.json` sets the install command, build command, output directory, and the 20 second max duration. The install command works both when Vercel starts in `apps/demo` and when it starts at the workspace root.

Dashboard values override `vercel.json`. Set the table above in the project settings so they match the file. Leave the production deployment alone.

## What a reviewer sees

- **Scan the sample project** runs the bundled fixture through `collectFiles` and `scanFilesWithPrompt`, the same calls the command-line helper makes for a directory. The page shows the verdict (`block`), each finding, and `block_deploy` (`true`), then the readable report and the raw JSON.
- **Check URL** accepts a host or an http(s) URL. A host with no scheme is checked as https. Any other scheme is refused, and the address guard runs after that normalization. A refused address is not fetched.

`GET /api/scan` only lists the two actions. It does not scan.

## App hosting

From the repository root, `node server.mjs` builds the function bundle when it is missing, serves this page, and handles `POST /api/scan`. The listen port is `PORT` (3000 when unset). The same address guard, page budget, deadline, and rate limit run inside that request.

The published copy is the `host` directory. Its build is the scan bundle, this page, and `server.mjs`. Tests, fixtures, docs, and the pinned Mozilla CA file are not in that directory. The hosted process sets `VIGIL_CA=node` and reads Node's `tls.rootCertificates`. It writes the sample project at runtime from pieces, then scans that copy. The Vercel project for this demo stays the `apps/demo` directory and its own `vercel.json`.
