import { describe, expect, it } from "vitest";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { blockDeploy } from "@vigil/core";
import {
  classifyGroup,
  concludeKeyExchange,
  groupFromOpenSslText,
  inventoryPqc,
  keyExchangeFinding,
  observePqcKeyExchange,
  opensslSupportsHybridGroups,
} from "../src/index.js";

describe("post-quantum group names", () => {
  it("classifies final hybrids, the Kyber draft, and classical names", () => {
    expect(classifyGroup("X25519MLKEM768")).toBe("hybrid");
    expect(classifyGroup("x25519_mlkem768")).toBe("hybrid");
    expect(classifyGroup("SecP256r1MLKEM768")).toBe("hybrid");
    expect(classifyGroup("X25519Kyber768Draft00")).toBe("legacy-draft");
    expect(classifyGroup("X25519")).toBe("classical");
    expect(classifyGroup("prime256v1")).toBe("classical");
    expect(classifyGroup("P-256")).toBe("classical");
    expect(classifyGroup("")).toBe("unknown");
    expect(classifyGroup("X25519MLKEM1024")).toBe("unknown");
  });

  it("does not treat a missing name as a hybrid", async () => {
    const observed = await concludeKeyExchange({
      primaryNamedGroup: null,
      hybridGroups: [],
      probe: async () => {
        throw new Error("probe should not run");
      },
    });
    expect(observed.status).toBe("unknown");
    expect(observed.group).toBeNull();
    expect(observed.note).toMatch(/not guessing/);
    const finding = keyExchangeFinding(observed);
    expect(finding.severity).toBe("informational");
    expect(finding.confidence).toBe("low");
    expect(finding.recommendationOnly).toBe(true);
    expect(finding.id).toBe("TLS_PQC_KEY_EXCHANGE");
  });

  it("records a hybrid when the only offered group completes", async () => {
    const observed = await concludeKeyExchange({
      primaryNamedGroup: null,
      hybridGroups: ["X25519MLKEM768", "SecP256r1MLKEM768"],
      probe: async (group) => ({ completed: group === "X25519MLKEM768", namedGroup: null }),
    });
    expect(observed).toMatchObject({ status: "hybrid", group: "X25519MLKEM768", source: "probe" });
    const finding = keyExchangeFinding(observed);
    expect(finding.severity).toBe("informational");
    expect(finding.recommendationOnly).toBe(true);
    expect(finding.summary).toMatch(/X25519MLKEM768/);
    expect(finding.why).toMatch(/CNSA 2\.0/);
    expect(JSON.stringify(finding)).not.toMatch(/\bcompliant\b/i);
    expect(JSON.stringify(finding)).not.toMatch(/\bcertified\b/i);
    expect(blockDeploy([finding])).toBe(false);
  });

  it("keeps a classical group when hybrid-only handshakes do not complete", async () => {
    const observed = await concludeKeyExchange({
      primaryNamedGroup: "X25519",
      hybridGroups: ["X25519MLKEM768"],
      probe: async () => ({ completed: false, namedGroup: null }),
    });
    expect(observed.status).toBe("classical");
    expect(observed.group).toBe("X25519");
    expect(observed.note).toMatch(/did not complete/);
    expect(keyExchangeFinding(observed).severity).toBe("informational");
  });

  it("flags a draft hybrid name", async () => {
    const observed = await concludeKeyExchange({
      primaryNamedGroup: "X25519Kyber768Draft00",
      hybridGroups: ["X25519MLKEM768"],
      probe: async () => ({ completed: false, namedGroup: null }),
    });
    expect(observed.status).toBe("legacy-draft");
    expect(observed.group).toBe("X25519Kyber768Draft00");
    const finding = keyExchangeFinding(observed);
    expect(finding.severity).toBe("low");
    expect(finding.recommendationOnly).toBe(true);
    expect(finding.summary).toMatch(/X25519MLKEM768/);
  });

  it("reads an OpenSSL 3.5 group line and ignores older OpenSSL", () => {
    expect(groupFromOpenSslText("Negotiated TLS1.3 group: SecP256r1MLKEM768\n")).toBe("SecP256r1MLKEM768");
    expect(groupFromOpenSslText("Server Temp Key: X25519, 253 bits\n")).toBe("X25519");
    expect(opensslSupportsHybridGroups("OpenSSL 3.0.13 30 Jan 2024")).toBe(false);
    expect(opensslSupportsHybridGroups("OpenSSL 3.4.1 1 Jan 2025")).toBe(false);
    expect(opensslSupportsHybridGroups("OpenSSL 3.5.0 8 Apr 2025")).toBe(true);
    expect(opensslSupportsHybridGroups("LibreSSL 3.9.0")).toBe(false);
  });

  it("refuses a private, loopback, or metadata target before any dial", async () => {
    let dialed = false;
    const connect = async () => {
      dialed = true;
      return { completed: true, namedGroup: "X25519" };
    };
    await expect(observePqcKeyExchange("example.com", 443, {
      lookup: async () => ["127.0.0.1"],
      connect,
      opensslVersion: async () => "OpenSSL 3.5.1",
    })).rejects.toThrow(/not allowed/);
    await expect(observePqcKeyExchange("example.com", 443, {
      lookup: async () => ["10.1.1.1"],
      connect,
      opensslVersion: async () => "OpenSSL 3.5.1",
    })).rejects.toThrow(/not allowed/);
    await expect(observePqcKeyExchange("example.com", 443, {
      lookup: async () => ["169.254.169.254"],
      connect,
      opensslVersion: async () => "OpenSSL 3.5.1",
    })).rejects.toThrow(/not allowed/);
    await expect(observePqcKeyExchange("metadata.google.internal", 443, {
      connect,
      opensslVersion: async () => "OpenSSL 3.5.1",
    })).rejects.toThrow(/not allowed/);
    expect(dialed).toBe(false);
  });

  it("asks OpenSSL 3.5 only after the Node stack leaves the group unnamed", async () => {
    let opensslCalled = false;
    const calls: string[] = [];
    const observed = await observePqcKeyExchange("example.com", 443, {
      lookup: async () => ["203.0.113.10"],
      primary: { namedGroup: null },
      connect: async (input) => {
        calls.push(input.groups);
        expect(input.address).toBe("203.0.113.10");
        return { completed: false, namedGroup: null };
      },
      opensslVersion: async () => "OpenSSL 3.5.1 1 Jan 2026",
      opensslText: async (input) => {
        opensslCalled = true;
        expect(input.address).toBe("203.0.113.10");
        expect(input.groups).toContain("X25519MLKEM768");
        return "Negotiated TLS1.3 group: X25519MLKEM768\n";
      },
    });
    expect(observed).toMatchObject({ status: "hybrid", group: "X25519MLKEM768", source: "openssl" });
    expect(opensslCalled).toBe(true);
    expect(calls.every((group) => !group.includes(":"))).toBe(true);

    opensslCalled = false;
    const skipped = await observePqcKeyExchange("example.com", 443, {
      lookup: async () => ["203.0.113.10"],
      primary: { namedGroup: null },
      connect: async () => ({ completed: false, namedGroup: null }),
      opensslVersion: async () => "OpenSSL 3.0.13 30 Jan 2024",
      opensslText: async () => {
        opensslCalled = true;
        return "Server Temp Key: X25519, 253 bits";
      },
    });
    expect(opensslCalled).toBe(false);
    expect(skipped.status).toBe("unknown");
  });
});

describe("pqc inventory", () => {
  it("scans source text and does not run it", () => {
    const dir = mkdtempSync(join(tmpdir(), "vigil-pqc-"));
    writeFileSync(join(dir, "app.ts"), [
      'generateKeyPairSync("ec", { namedCurve: "prime256v1" });',
      'const group = "X25519MLKEM768";',
      'const classical = "X25519";',
      'crypto.createDiffieHellman(2048);',
      "const traversal = \"parse\";",
    ].join("\n"));
    writeFileSync(join(dir, "Kit.swift"), [
      "import CryptoKit",
      "let a = Curve25519.KeyAgreement.PrivateKey()",
      "let b = P256.Signing.PrivateKey()",
      "let c = MLKEM768()",
      "let d = XWing()",
    ].join("\n"));
    writeFileSync(join(dir, "main.go"), [
      'import "crypto/rsa"',
      'import "crypto/ecdsa"',
      'import "crypto/ed25519"',
      'import "crypto/ecdh"',
    ].join("\n"));
    writeFileSync(join(dir, "scan.py"), [
      "from cryptography.hazmat.primitives.asymmetric import rsa, ec",
      "ec.SECP256R1()",
      "ec.SECP384R1()",
    ].join("\n"));
    writeFileSync(join(dir, "lib.rs"), [
      "use x25519_dalek::PublicKey;",
      "use ed25519_dalek::Signature;",
      "use rsa::RsaPrivateKey;",
      "fn slh() { let _s = \"SLH-DSA\"; let _d = \"Dilithium2\"; }",
    ].join("\n"));
    writeFileSync(join(dir, "notes.md"), "RSA P-256 ML-KEM should not be scanned from markdown\n");
    writeFileSync(join(dir, "app.bundle.js"), "const bundled = \"RSA\";\n");
    const report = inventoryPqc(dir);
    expect(report.note).toMatch(/not a compliance claim/);
    expect(report.filesScanned).toBe(5);
    const algorithms = (file: string) => report.entries.filter((entry) => entry.file === file).map((entry) => entry.algorithm);
    expect(algorithms("app.ts")).toEqual(["P-256", "X25519MLKEM768", "X25519", "DH"]);
    expect(algorithms("Kit.swift")).toEqual(expect.arrayContaining(["Curve25519", "P-256", "ML-KEM", "X-Wing"]));
    expect(algorithms("main.go")).toEqual(expect.arrayContaining(["RSA", "ECDSA", "Ed25519", "ECDH"]));
    expect(algorithms("scan.py")).toEqual(expect.arrayContaining(["RSA", "P-256", "P-384"]));
    expect(algorithms("lib.rs")).toEqual(expect.arrayContaining(["X25519", "Ed25519", "RSA", "SLH-DSA", "Dilithium"]));
    expect(report.entries.some((entry) => entry.file === "notes.md" || entry.file === "app.bundle.js")).toBe(false);
    expect(report.entries.some((entry) => entry.match === "traversal" || entry.match === "parse")).toBe(false);
    const hybridLine = report.entries.find((entry) => entry.algorithm === "X25519MLKEM768");
    expect(report.entries.filter((entry) => entry.file === "app.ts" && entry.line === hybridLine?.line && entry.algorithm === "X25519")).toEqual([]);
  });

  it("reports this repository's P-256 certificates and hybrid group list", () => {
    const root = join(import.meta.dirname, "../../..");
    const report = inventoryPqc(root);
    expect(report.entries.some((entry) => entry.file.endsWith("apps/cli/src/agent-guard/cert.ts") && entry.algorithm === "P-256")).toBe(true);
    expect(report.entries.some((entry) => entry.file.endsWith("apps/cli/src/agent-guard/proxy.ts") && entry.algorithm === "X25519MLKEM768" && entry.family === "hybrid")).toBe(true);
    expect(report.entries.some((entry) => entry.file.endsWith("apps/cli/src/agent-guard/proxy.ts") && entry.algorithm === "X25519" && entry.family === "classical")).toBe(true);
    expect(JSON.stringify(report.note)).not.toMatch(/\bcompliant\b/i);
    expect(JSON.stringify(report.note)).not.toMatch(/\bcertified\b/i);
  });
});
