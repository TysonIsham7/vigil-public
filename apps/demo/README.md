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
| Node.js Version | 22.x, at least 22.23.4 (the workspace `engines` field rejects an older 22) |
| Install Command | `sh -c 'if [ -f pnpm-lock.yaml ]; then pnpm install --frozen-lockfile; else pnpm install --frozen-lockfile --dir ../..; fi'` |
| Build Command | `node scripts/build.mjs` |
| Output Directory | `public` |
| Function | `api/scan.mjs` |
| Function runtime | `nodejs22.x` |
| Max Duration | 20 seconds |

`vercel.json` sets the install command, build command, output directory, runtime, max duration, and the fixture plus CA bundle copied beside the function. The install command works both when Vercel starts in `apps/demo` and when it starts at the workspace root. The build bundles `src/server.ts` with esbuild, then copies `fixtures/vulnerable` and the pinned Mozilla CA file into this directory so the function can read them. Those copies are build output and are not committed.

Dashboard values override `vercel.json`. Set the table above in the project settings so they match the file. Leave the production deployment alone.

## What a reviewer sees

- **Scan the sample project** runs the bundled fixture through `collectFiles` and `scanFilesWithPrompt`, the same calls the command-line helper makes for a directory. The page shows the verdict (`block`), each finding, and `block_deploy` (`true`), then the readable report and the raw JSON.
- **Check URL** sends one http or https URL. A refused address returns the guard's error and does not fetch it.

`GET /api/scan` only lists the two actions. It does not scan.
