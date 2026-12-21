import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildReport } from "@vigil/core";
import { intermediatePems } from "@vigil/intel";
import { assessToolchain, dependencyFindings, gateDependencyReport, kernelFinding, kernelSharedFragFinding, manifestDependencies, parseDependencies, parseDockerImages, queryOsv, sharedHostFinding, trustStoreFindings, versionToken } from "../src/index.js";
import { ageInDays, registrationDate, selectRdapServer } from "../src/index.js";

const depsDir = join(import.meta.dirname, "../../../fixtures/deps");

describe("lockfiles and OSV", () => {
  const files = readdirSync(depsDir).map((name) => ({ name, content: readFileSync(join(depsDir, name), "utf8") }));
  const packages = parseDependencies(files);

  it("reads npm, PyPI, Go, Packagist, and the LiteLLM image pin", () => {
    expect(packages).toEqual(expect.arrayContaining([
      expect.objectContaining({ ecosystem: "npm", name: "left-pad", version: "1.3.0" }),
      expect.objectContaining({ ecosystem: "npm", name: "@scope/pkg", version: "2.0.1" }),
      expect.objectContaining({ ecosystem: "PyPI", name: "litellm", version: "1.107.0" }),
      expect.objectContaining({ ecosystem: "PyPI", name: "requests", version: "2.32.3" }),
      expect.objectContaining({ ecosystem: "PyPI", name: "litellm", version: "1.106.2" }),
      expect.objectContaining({ ecosystem: "Go", name: "golang.org/x/crypto", version: "v0.31.0" }),
      expect.objectContaining({ ecosystem: "Packagist", name: "vendor/pkg", version: "1.2.3" }),
    ]));
    expect(packages.some((pkg) => pkg.version.includes("go.mod"))).toBe(false);
  });

  it("blocks exact axios and MCP SDK pins", () => {
    const { findings } = dependencyFindings([
      { ecosystem: "npm", name: "axios", version: "1.14.1", source: "package-lock.json" },
      { ecosystem: "npm", name: "axios", version: "1.14.0", source: "package-lock.json" },
      { ecosystem: "npm", name: "@modelcontextprotocol/sdk", version: "1.31.0", source: "package-lock.json" },
      { ecosystem: "npm", name: "@modelcontextprotocol/sdk", version: "1.32.0", source: "package-lock.json" },
      { ecosystem: "npm", name: "litellm", version: "1.107.0", source: "requirements.txt" },
    ], { hits: [] });
    expect(findings.some((finding) => finding.id === "DEP_AXIOS_COMPROMISED" && finding.evidence === "axios@1.14.1")).toBe(true);
    expect(findings.some((finding) => finding.evidence === "axios@1.14.0")).toBe(false);
    expect(findings.some((finding) => finding.id === "DEP_MCP_SDK" && finding.evidence === "@modelcontextprotocol/sdk@1.31.0")).toBe(true);
    expect(findings.some((finding) => finding.evidence === "@modelcontextprotocol/sdk@1.32.0")).toBe(false);
    expect(findings.some((finding) => finding.id === "DEP_LITELLM_COMPROMISED")).toBe(true);
  });

  it("blocks exact React, Next.js, Vite, prefab-ui, and LiteLLM CVE pins", () => {
    const { findings } = dependencyFindings([
      { ecosystem: "npm", name: "react-server-dom-webpack", version: "19.2.8", source: "package-lock.json" },
      { ecosystem: "npm", name: "react-server-dom-webpack", version: "19.2.9", source: "package-lock.json" },
      { ecosystem: "npm", name: "next", version: "15.5.27", source: "package-lock.json" },
      { ecosystem: "npm", name: "next", version: "16.5.2", source: "package-lock.json" },
      { ecosystem: "npm", name: "vite", version: "6.4.5", source: "package-lock.json" },
      { ecosystem: "npm", name: "vite", version: "6.4.6", source: "package-lock.json" },
      { ecosystem: "PyPI", name: "prefab-ui", version: "0.20.2", source: "requirements.txt" },
      { ecosystem: "PyPI", name: "prefab-ui", version: "0.21.0", source: "requirements.txt" },
      { ecosystem: "PyPI", name: "litellm", version: "1.83.9", source: "requirements.txt" },
      { ecosystem: "PyPI", name: "litellm", version: "1.83.10", source: "requirements.txt" },
    ], { hits: [] });
    expect(findings.some((finding) => finding.id === "DEP_REACT_RSC" && finding.evidence === "react-server-dom-webpack@19.2.8")).toBe(true);
    expect(findings.some((finding) => finding.evidence === "react-server-dom-webpack@19.2.9")).toBe(false);
    expect(findings.some((finding) => finding.id === "DEP_NEXTJS" && finding.evidence === "next@15.5.27")).toBe(true);
    expect(findings.some((finding) => finding.evidence === "next@16.5.2")).toBe(false);
    expect(findings.some((finding) => finding.id === "DEP_VITE" && finding.evidence === "vite@6.4.5")).toBe(true);
    expect(findings.some((finding) => finding.evidence === "vite@6.4.6")).toBe(false);
    expect(findings.some((finding) => finding.id === "DEP_PREFAB_UI" && finding.evidence === "prefab-ui@0.20.2")).toBe(true);
    expect(findings.some((finding) => finding.evidence === "prefab-ui@0.21.0")).toBe(false);
    expect(findings.some((finding) => finding.id === "DEP_LITELLM_CVE_2026_40217" && finding.evidence === "litellm@1.83.9")).toBe(true);
    expect(findings.some((finding) => finding.id === "DEP_LITELLM_CVE_2026_40217" && finding.evidence === "litellm@1.83.10")).toBe(false);
    expect(findings.some((finding) => finding.id === "DEP_LITELLM_COMPROMISED" && finding.evidence === "litellm@1.83.9")).toBe(false);
  });

  it("blocks the exact LiteLLM pin and keeps OSV as a recommendation", () => {
    const { findings } = dependencyFindings(packages, {
      hits: [{ pkg: packages.find((pkg) => pkg.name === "requests")!, ids: ["PYSEC-1"], high: true }],
    });
    const litellm = findings.filter((finding) => finding.id === "DEP_LITELLM_COMPROMISED");
    expect(litellm.length).toBeGreaterThan(0);
    expect(litellm.every((finding) => finding.severity === "critical" && !finding.recommendationOnly)).toBe(true);
    expect(litellm[0]?.taxonomy.domain).toBe("emerging-tech");
    const osv = findings.find((finding) => finding.id === "DEP_OSV");
    expect(osv?.recommendationOnly).toBe(true);
    expect(osv?.severity).toBe("high");
  });

  it("fails open when OSV is down and still reports the local advisory", async () => {
    const fetchImpl: typeof fetch = async () => { throw new Error("down"); };
    const osv = await queryOsv(packages, fetchImpl);
    expect(osv.error).toMatch(/down/);
    const { findings, deps } = dependencyFindings(packages, osv);
    expect(findings.some((finding) => finding.id === "DEP_LITELLM_COMPROMISED")).toBe(true);
    expect(deps.some((dep) => dep.level === "unknown")).toBe(true);
  });

  it("keeps an exact version on an npm: alias", () => {
    const deps = manifestDependencies({
      name: "package.json",
      content: JSON.stringify({
        dependencies: {
          request: "npm:axios@1.14.1",
          old: "npm:axios@0.30.4",
          dropper: "npm:plain-crypto-js@4.2.0",
          ranged: "npm:axios@^1.14.0",
          scoped: "npm:@modelcontextprotocol/sdk@1.31.0",
        },
      }),
    });
    expect(deps).toEqual(expect.arrayContaining([
      expect.objectContaining({ name: "axios", version: "1.14.1", spec: "npm:axios@1.14.1" }),
      expect.objectContaining({ name: "axios", version: "0.30.4" }),
      expect.objectContaining({ name: "plain-crypto-js", version: "4.2.0" }),
      expect.objectContaining({ name: "axios", spec: "npm:axios@^1.14.0", version: null }),
      expect.objectContaining({ name: "@modelcontextprotocol/sdk", version: "1.31.0" }),
    ]));
    const report = gateDependencyReport({
      name: "package.json",
      content: JSON.stringify({ dependencies: { request: "npm:axios@1.14.1" } }),
    }, []);
    expect(report.findings.some((finding) => finding.id === "DEP_AXIOS_COMPROMISED" && finding.evidence === "axios@1.14.1")).toBe(true);
    expect(report.findings.some((finding) => finding.id === "DEP_RANGE")).toBe(false);
  });

  it("reads a lockfileVersion 1 tree and strips pnpm peer suffixes", () => {
    const v1 = parseDependencies([{
      name: "package-lock.json",
      content: JSON.stringify({
        lockfileVersion: 1,
        dependencies: {
          left: {
            version: "1.0.0",
            dependencies: { axios: { version: "0.30.4" } },
          },
        },
      }),
    }]);
    expect(v1).toEqual(expect.arrayContaining([
      expect.objectContaining({ name: "left", version: "1.0.0" }),
      expect.objectContaining({ name: "axios", version: "0.30.4" }),
    ]));
    const pnpm = parseDependencies([{
      name: "pnpm-lock.yaml",
      content: [
        "lockfileVersion: '9.0'",
        "",
        "packages:",
        "",
        "  axios@1.14.1(react@18.2.0):",
        "    resolution: {integrity: sha}",
        "",
        "  'axios@0.30.4(react@18.2.0(react-dom@18.2.0))':",
        "    resolution: {integrity: sha}",
        "",
      ].join("\n"),
    }]);
    expect(pnpm).toEqual(expect.arrayContaining([
      expect.objectContaining({ name: "axios", version: "1.14.1" }),
      expect.objectContaining({ name: "axios", version: "0.30.4" }),
    ]));
    expect(pnpm.some((pkg) => pkg.version.includes("("))).toBe(false);
    const report = gateDependencyReport(null, [{
      name: "pnpm-lock.yaml",
      content: "lockfileVersion: '9.0'\n\npackages:\n\n  axios@1.14.1(react@18.2.0):\n    resolution: {integrity: sha}\n",
    }]);
    expect(report.findings.some((finding) => finding.id === "DEP_AXIOS_COMPROMISED" && finding.evidence === "axios@1.14.1")).toBe(true);
  });

  it("chunks are not required to call the network for an empty set", async () => {
    let called = false;
    const osv = await queryOsv([], async () => { called = true; return new Response("{}"); });
    expect(called).toBe(false);
    expect(osv.hits).toEqual([]);
  });
});

describe("RDAP dates", () => {
  it("selects the longest matching zone and reads the registration event", () => {
    const base = selectRdapServer("example.co.uk", {
      services: [
        [["uk"], ["https://rdap.example/uk/"]],
        [["co.uk"], ["https://rdap.example/couk/"]],
      ],
    });
    expect(base).toBe("https://rdap.example/couk/");
    const registeredAt = registrationDate({ events: [{ eventAction: "registration", eventDate: "2026-10-01T00:00:00Z" }] });
    expect(ageInDays(registeredAt ?? "", new Date("2026-10-21T00:00:00Z"))).toBe(20);
  });
});

describe("doctor toolchain", () => {
  it("reports local curl and Go without a deploy block", () => {
    const findings = assessToolchain({
      curlVersion: "curl 8.5.0 (x86_64-pc-linux-gnu)",
      goVersion: "go version go1.22.2 linux/amd64",
      images: [
        { image: "golang:1.22.2", tag: "1.22.2", source: "Dockerfile", line: 1 },
        { image: "curlimages/curl:8.12.0", tag: "8.12.0", source: "Dockerfile", line: 2 },
      ],
    });
    expect(findings.some((finding) => finding.id === "TOOLCHAIN_CURL")).toBe(false);
    expect(findings.some((finding) => finding.id === "TOOLCHAIN_CURL_2026_12_09" && finding.recommendationOnly)).toBe(true);
    expect(findings.some((finding) => finding.id === "TOOLCHAIN_GO" && finding.recommendationOnly)).toBe(true);
    expect(findings.some((finding) => finding.id === "TOOLCHAIN_GO_2026_11_10" && finding.recommendationOnly)).toBe(true);
    expect(assessToolchain({ goVersion: "go version go1.27.3 linux/amd64" }).some((finding) => finding.id === "TOOLCHAIN_GO")).toBe(false);
    expect(assessToolchain({ goVersion: "go version go1.27.3 linux/amd64" }).find((finding) => finding.id === "TOOLCHAIN_GO_2026_11_10")).toMatchObject({ recommendationOnly: true, evidence: "1.27.3" });
    expect(assessToolchain({ goVersion: "go version go1.27.4 linux/amd64" }).some((finding) => finding.id === "TOOLCHAIN_GO_2026_11_10")).toBe(false);
    expect(assessToolchain({ goVersion: "go version go1.27.4 linux/amd64" }).some((finding) => finding.id === "TOOLCHAIN_GO_2026_12_08")).toBe(true);
    expect(assessToolchain({ goVersion: "go version go1.27.5 linux/amd64" }).some((finding) => finding.id === "TOOLCHAIN_GO_2026_12_08")).toBe(false);
    expect(assessToolchain({ goVersion: "go version go1.26.12 linux/amd64" }).some((finding) => finding.id === "TOOLCHAIN_GO_2026_12_08")).toBe(false);
    expect(assessToolchain({ goVersion: "go version go1.26.11 linux/amd64" }).some((finding) => finding.id === "TOOLCHAIN_GO_2026_11_10")).toBe(false);
    expect(assessToolchain({ images: [{ image: "golang:1.27.3", tag: "1.27.3", source: "Dockerfile", line: 1 }] }).some((finding) => finding.id === "TOOLCHAIN_IMAGE")).toBe(true);
    expect(assessToolchain({ images: [{ image: "golang:1.27.4", tag: "1.27.4", source: "Dockerfile", line: 1 }] }).some((finding) => finding.id === "TOOLCHAIN_IMAGE")).toBe(true);
    expect(assessToolchain({ images: [{ image: "golang:1.27.5", tag: "1.27.5", source: "Dockerfile", line: 1 }] }).some((finding) => finding.id === "TOOLCHAIN_IMAGE")).toBe(false);
    expect(findings.filter((finding) => finding.id === "TOOLCHAIN_IMAGE")).toHaveLength(2);
    expect(findings.every((finding) => finding.recommendationOnly)).toBe(true);
    expect(versionToken("8.12")).toBe("8.12.0");
    const nodeOld = assessToolchain({ nodeVersion: "v22.23.3" });
    const nodeOk = assessToolchain({ nodeVersion: "v22.23.4" });
    expect(nodeOld.some((finding) => finding.id === "TOOLCHAIN_NODE" && finding.recommendationOnly)).toBe(true);
    expect(nodeOld.find((finding) => finding.id === "TOOLCHAIN_NODE")?.evidence).toBe("22.23.3");
    expect(nodeOld.find((finding) => finding.id === "TOOLCHAIN_NODE")?.why).toMatch(/CVE-2026-111497/);
    expect(nodeOld.find((finding) => finding.id === "TOOLCHAIN_NODE")?.remediation.join(" ")).toMatch(/27 October 2026/);
    expect(nodeOk.some((finding) => finding.id === "TOOLCHAIN_NODE")).toBe(false);
    expect(assessToolchain({ nodeVersion: "v24.22.0" }).some((finding) => finding.id === "TOOLCHAIN_NODE")).toBe(true);
    expect(assessToolchain({ nodeVersion: "v26.12.1" }).some((finding) => finding.id === "TOOLCHAIN_NODE")).toBe(false);
    expect(assessToolchain({ nodeVersion: "v22.23.4" }).some((finding) => finding.id === "TOOLCHAIN_NODE_2026_12_09")).toBe(true);
    expect(assessToolchain({ nodeVersion: "v22.24.0" }).some((finding) => finding.id === "TOOLCHAIN_NODE_2026_12_09")).toBe(false);
    expect(assessToolchain({ nodeVersion: "v26.15.0" }).some((finding) => finding.id === "TOOLCHAIN_NODE_2026_12_09")).toBe(false);
    const node26 = assessToolchain({ nodeVersion: "v26.15.0" });
    expect(node26.some((finding) => finding.id === "TOOLCHAIN_NODE")).toBe(false);
    expect(node26.find((finding) => finding.id === "TOOLCHAIN_NODE_2026_12_17")).toMatchObject({ recommendationOnly: true, evidence: "26.15.0" });
    expect(assessToolchain({ nodeVersion: "v26.15.1" }).some((finding) => finding.id === "TOOLCHAIN_NODE_2026_12_17")).toBe(false);
    expect(assessToolchain({ nodeVersion: "v26.12.1" }).find((finding) => finding.id === "TOOLCHAIN_NODE_2026_12_17")?.evidence).toBe("26.12.1");
    expect(assessToolchain({ nodeVersion: "v22.23.3" }).some((finding) => finding.id === "TOOLCHAIN_NODE_2026_12_17")).toBe(false);
    expect(assessToolchain({ images: [{ image: "node:26.15.0", tag: "26.15.0", source: "Dockerfile", line: 1 }] }).some((finding) => finding.id === "TOOLCHAIN_NODE_2026_12_17")).toBe(false);
    expect(assessToolchain({ curlVersion: "curl 8.23.0" }).some((finding) => finding.id === "TOOLCHAIN_CURL")).toBe(false);
    expect(assessToolchain({ curlVersion: "curl 8.23.0" }).some((finding) => finding.id === "TOOLCHAIN_CURL_2026_12_09")).toBe(true);
    expect(assessToolchain({ curlVersion: "curl 8.24.0" }).some((finding) => finding.id === "TOOLCHAIN_CURL_2026_12_09")).toBe(false);
    const nginxOld = assessToolchain({ nginxVersion: "nginx version: nginx/1.31.6" });
    const nginxStable = assessToolchain({ nginxVersion: "nginx version: nginx/1.30.6" });
    expect(nginxOld.find((finding) => finding.id === "TOOLCHAIN_NGINX")?.recommendationOnly).toBe(true);
    expect(nginxOld.find((finding) => finding.id === "TOOLCHAIN_NGINX")?.evidence).toBe("1.31.6");
    expect(nginxStable.some((finding) => finding.id === "TOOLCHAIN_NGINX")).toBe(false);
  });

  it("reports nginx image tags without padding the floating 1.31 and 1.30 lines", () => {
    const parsed = parseDockerImages("Dockerfile", [
      "FROM nginx:1.31",
      "FROM nginx:1.31-alpine3.24",
      "FROM nginx:1.30",
      "FROM nginx:1.30-alpine",
      "FROM nginx:1.29",
      "FROM nginx:1.28",
      "FROM nginx:1.31.6-alpine3.21",
      "FROM localhost:5000/nginx:1.31.6",
      "FROM nginx:1.31.6@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "FROM nginx:1.31.7-alpine",
      "FROM nginxinc/nginx-prometheus-exporter:1.0.0",
      "FROM nginxinc/nginx-unprivileged:1.30.5",
    ].join("\n"));
    expect(parsed.find((image) => image.image.startsWith("localhost:"))?.tag).toBe("1.31.6");
    expect(parsed.find((image) => image.image.includes("@sha256"))?.tag).toBe("1.31.6");
    const flagged = assessToolchain({ images: parsed }).filter((finding) => finding.id === "TOOLCHAIN_IMAGE");
    expect(flagged.map((finding) => finding.evidence).sort()).toEqual([
      "localhost:5000/nginx:1.31.6",
      "nginx:1.28",
      "nginx:1.29",
      "nginx:1.31.6-alpine3.21",
      "nginx:1.31.6@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "nginx:1.31.7-alpine",
      "nginxinc/nginx-unprivileged:1.30.5",
    ]);
    expect(assessToolchain({ nginxVersion: "nginx version: nginx/1.31.10" }).find((finding) => finding.id === "TOOLCHAIN_NGINX_2026_12_09")).toMatchObject({ recommendationOnly: true, evidence: "1.31.10" });
    expect(assessToolchain({ nginxVersion: "nginx version: nginx/1.31.10" }).some((finding) => finding.id === "TOOLCHAIN_NGINX")).toBe(false);
    expect(assessToolchain({ nginxVersion: "nginx version: nginx/1.31.11" }).some((finding) => finding.id === "TOOLCHAIN_NGINX_2026_12_09")).toBe(false);
    expect(assessToolchain({ nginxVersion: "nginx version: nginx/1.30.9" }).some((finding) => finding.id === "TOOLCHAIN_NGINX_2026_12_09")).toBe(false);
    expect(assessToolchain({ nginxVersion: "nginx version: nginx/1.30.8" }).some((finding) => finding.id === "TOOLCHAIN_NGINX_2026_12_09")).toBe(true);
    expect(assessToolchain({ nginxVersion: "nginx version: nginx/1.31.6" }).filter((finding) => finding.id === "TOOLCHAIN_NGINX" || finding.id === "TOOLCHAIN_NGINX_2026_12_09")).toHaveLength(2);
    expect(flagged.every((finding) => finding.recommendationOnly)).toBe(true);
  });

  it("does not invent patch 0 for a floating Python image tag", () => {
    expect(versionToken("3.12")).toBe("3.12.0");
    const images = parseDockerImages("Dockerfile", [
      "FROM python:3.12",
      "FROM python:3.12-slim",
      "FROM ghcr.io/org/python:3.12",
      "FROM python:3.11",
      "FROM python:3.13",
      "FROM python:3.14",
      "FROM python:3.15",
      "FROM python:3.12.0",
      "FROM python:3.10",
      "FROM python:3.10-alpine",
    ].join("\n"));
    expect(images.map((image) => image.tag)).toEqual([
      "3.12", "3.12-slim", "3.12", "3.11", "3.13", "3.14", "3.15", "3.12.0", "3.10", "3.10-alpine",
    ]);
    const findings = assessToolchain({ images, pythonVersion: "Python 3.12" });
    const flagged = findings.filter((finding) => finding.id === "TOOLCHAIN_IMAGE" || finding.id === "TOOLCHAIN_PYTHON");
    expect(flagged.map((finding) => finding.evidence).sort()).toEqual(["python:3.10", "python:3.10-alpine", "python:3.12.0"]);
    expect(flagged.every((finding) => finding.severity === "high" && finding.recommendationOnly)).toBe(true);
    expect(assessToolchain({ pythonVersion: "Python 3.12.0" }).some((finding) => finding.id === "TOOLCHAIN_PYTHON" && finding.evidence === "3.12.0")).toBe(true);
    expect(assessToolchain({ pythonVersion: "Python 3.10" }).some((finding) => finding.id === "TOOLCHAIN_PYTHON" && finding.evidence === "3.10")).toBe(true);
    expect(buildReport({ findings, sourceType: "files", filesAnalyzed: 1, bytesAnalyzed: 0, intelVersion: "test" }).blockDeploy).toBe(false);
  });

  it("treats a pre-release of a fixed Python version as below that release", () => {
    const rc = assessToolchain({ pythonVersion: "Python 3.12.16rc1" });
    expect(rc.find((finding) => finding.id === "TOOLCHAIN_PYTHON")).toMatchObject({
      severity: "high",
      recommendationOnly: true,
      evidence: "3.12.16rc1",
    });
    expect(assessToolchain({ pythonVersion: "Python 3.15.2a1" }).find((finding) => finding.id === "TOOLCHAIN_PYTHON")?.evidence).toBe("3.15.2a1");
    expect(assessToolchain({ pythonVersion: "Python 3.12.16.dev1" }).find((finding) => finding.id === "TOOLCHAIN_PYTHON")?.evidence).toBe("3.12.16.dev1");
    expect(assessToolchain({ pythonVersion: "Python 3.12.16" }).some((finding) => finding.id === "TOOLCHAIN_PYTHON")).toBe(false);
    expect(assessToolchain({ pythonVersion: "Python 3.12.16+" }).some((finding) => finding.id === "TOOLCHAIN_PYTHON")).toBe(false);
    expect(assessToolchain({ pythonVersion: "Python 3.14.0a1" }).some((finding) => finding.id === "TOOLCHAIN_PYTHON" && finding.evidence === "3.14.0a1")).toBe(true);
    expect(buildReport({ findings: rc, sourceType: "files", filesAnalyzed: 0, bytesAnalyzed: 0, intelVersion: "test" }).blockDeploy).toBe(false);
  });

  it("keeps a Python image tag when a digest or registry port adds a colon", () => {
    const dockerfile = [
      "FROM python:3.12.15@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "FROM localhost:5000/python:3.12.15@sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
      "FROM localhost:5000/python:3.12.15",
      "FROM python:3.12.16",
    ].join("\n");
    const images = parseDockerImages("Dockerfile", dockerfile);
    expect(images.map((image) => image.tag)).toEqual(["3.12.15", "3.12.15", "3.12.15", "3.12.16"]);
    const findings = assessToolchain({ images }).filter((finding) => finding.id === "TOOLCHAIN_IMAGE");
    expect(findings).toHaveLength(3);
    expect(findings.every((finding) => finding.severity === "high" && finding.recommendationOnly)).toBe(true);
    expect(findings.map((finding) => finding.evidence)).toEqual([
      "python:3.12.15@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "localhost:5000/python:3.12.15@sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
      "localhost:5000/python:3.12.15",
    ]);
    expect(buildReport({ findings, sourceType: "files", filesAnalyzed: 1, bytesAnalyzed: 0, intelVersion: "test" }).blockDeploy).toBe(false);
  });

  it("skips a FROM platform flag and still reports python 3.12.15", () => {
    const digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const images = parseDockerImages("Dockerfile", [
      "FROM --platform=linux/amd64 python:3.12.15",
      "FROM --platform linux/amd64 python:3.12.15@" + `sha256:${digest}`,
      "FROM --platform=linux/amd64 python:3.12",
      "FROM --platform=linux/amd64 python:3.12.16 AS app",
      "FROM scratch",
    ].join("\n"));
    expect(images.map((image) => ({ image: image.image, tag: image.tag }))).toEqual([
      { image: "python:3.12.15", tag: "3.12.15" },
      { image: `python:3.12.15@sha256:${digest}`, tag: "3.12.15" },
      { image: "python:3.12", tag: "3.12" },
      { image: "python:3.12.16", tag: "3.12.16" },
    ]);
    const findings = assessToolchain({ images }).filter((finding) => finding.id === "TOOLCHAIN_IMAGE");
    expect(findings.map((finding) => finding.evidence)).toEqual([
      "python:3.12.15",
      `python:3.12.15@sha256:${digest}`,
    ]);
    expect(findings.every((finding) => finding.severity === "high" && finding.recommendationOnly)).toBe(true);
    expect(buildReport({ findings, sourceType: "files", filesAnalyzed: 1, bytesAnalyzed: 0, intelVersion: "test" }).blockDeploy).toBe(false);
  });

  it("reports an affected uname and a trust store that still has an eMudhra key", () => {
    const pem = intermediatePems()[0]?.pem ?? "";
    const findings = assessToolchain({
      kernelRelease: "Linux secret-host 6.12.94+ #1 SMP",
      kernelOs: "Linux",
      goVersion: "go version go1.27.3 linux/amd64",
      trustBundles: [{ label: "ca-certificates", pem }, { label: "node", pem: "not a certificate" }],
    });
    const kernel = findings.find((finding) => finding.id === "KERNEL_CVE_2026_99999");
    const trust = findings.find((finding) => finding.id === "TRUSTSTORE_EMUDHRA");
    expect(kernel?.recommendationOnly).toBe(true);
    expect(kernel?.evidence).toBe("6.12.94");
    expect(kernel?.taxonomy.domain).toBe("endpoint-device");
    expect(JSON.stringify(kernel)).not.toContain("secret-host");
    expect(trust?.file).toBe("(trust:ca-certificates)");
    expect(trust?.recommendationOnly).toBe(true);
    expect(JSON.stringify(trust)).not.toContain("BEGIN CERTIFICATE");
    expect(findings.some((finding) => finding.id === "TOOLCHAIN_GO")).toBe(false);
    expect(assessToolchain({ kernelRelease: "6.12.113", kernelOs: "Linux" }).some((finding) => finding.id === "KERNEL_CVE_2026_99999")).toBe(false);
    expect(findings.some((finding) => finding.id === "KERNEL_CVE_2026_46300")).toBe(false);
    const oldFrag = assessToolchain({ kernelRelease: "6.12.90", kernelOs: "Linux" }).find((finding) => finding.id === "KERNEL_CVE_2026_46300");
    expect(oldFrag).toMatchObject({ recommendationOnly: true, evidence: "6.12.90", taxonomy: { domain: "endpoint-device" } });
    expect(kernelSharedFragFinding("6.12.91")).toBeUndefined();
    expect(kernelSharedFragFinding("7.1.0")).toBeUndefined();
    const oldPip = assessToolchain({ pipVersion: "pip 24.0 from /usr/lib/python3/dist-packages/pip (python 3.12)", uvVersion: "uv 0.13.3" });
    expect(oldPip.find((finding) => finding.id === "TOOLCHAIN_PIP")).toMatchObject({ recommendationOnly: true, evidence: "24.0.0" });
    expect(oldPip.find((finding) => finding.id === "TOOLCHAIN_UV")).toMatchObject({ recommendationOnly: true, evidence: "0.13.3" });
    expect(JSON.stringify(oldPip)).not.toContain("/usr/lib");
    const currentPip = assessToolchain({ pipVersion: "pip 26.2.2 from /opt/pip", uvVersion: "uv 0.13.4" });
    expect(currentPip.some((finding) => finding.id === "TOOLCHAIN_PIP" || finding.id === "TOOLCHAIN_UV")).toBe(false);
    expect(assessToolchain({ kernelRelease: "24.6.0", kernelOs: "Darwin" }).some((finding) => finding.id === "KERNEL_CVE_2026_99999")).toBe(false);
    expect(trustStoreFindings([{ label: "certifi", pem: "" }])).toEqual([]);
    expect(kernelFinding("7.2.11")).toBeUndefined();
  });

  it("keeps the shared-host note informational", () => {
    const finding = sharedHostFinding();
    expect(finding.severity).toBe("informational");
    expect(finding.recommendationOnly).toBe(true);
    expect(finding.taxonomy.domain).toBe("cloud-hybrid");
    expect(finding.taxonomy.cis).toBeNull();
    const report = buildReport({
      findings: [finding],
      sourceType: "url",
      filesAnalyzed: 1,
      bytesAnalyzed: 1,
      intelVersion: "test",
    });
    expect(report.blockDeploy).toBe(false);
    expect(report.verdict).toBe("allow");
  });
});
