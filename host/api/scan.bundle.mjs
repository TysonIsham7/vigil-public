// packages/netcheck/src/bundle.ts
import { createHash, X509Certificate } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
function resolveMozillaBundle() {
  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    join(here, "mozilla-cacert.pem"),
    join(here, "../certs/mozilla-cacert.pem"),
    join(here, "../../netcheck/certs/mozilla-cacert.pem"),
    join(here, "../../../packages/netcheck/certs/mozilla-cacert.pem"),
    join(process.cwd(), "packages/netcheck/certs/mozilla-cacert.pem"),
    join(process.cwd(), "apps/demo/certs/mozilla-cacert.pem"),
    join(process.cwd(), "certs/mozilla-cacert.pem")
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  throw new Error("Pinned Mozilla CA bundle was not found");
}
function readMozillaPem(path = resolveMozillaBundle()) {
  return readFileSync(path, "utf8");
}
function anchorSpkiHashes(pem) {
  const hashes = /* @__PURE__ */ new Set();
  for (const part of pem.split(/-----END CERTIFICATE-----/)) {
    const begin = part.indexOf("-----BEGIN CERTIFICATE-----");
    if (begin < 0) continue;
    const cert = new X509Certificate(`${part.slice(begin).trim()}
-----END CERTIFICATE-----
`);
    const spki = cert.publicKey.export({ type: "spki", format: "der" });
    hashes.add(createHash("sha256").update(spki).digest("hex"));
  }
  return hashes;
}

// packages/core/src/types.ts
var REPORT_VERSION = "2.0";
var DISCLAIMER = "Vigil is a first-pass filter, not an audit. Sites that handle money, health, or credentials still need a professional review.";
var TAXONOMY_DOMAIN_IDS = [
  "grc",
  "identity-access",
  "data-security-privacy",
  "network-infrastructure",
  "endpoint-device",
  "application-software",
  "cloud-hybrid",
  "threat-intel",
  "operational-resilience",
  "human-factors",
  "emerging-tech"
];
var DEFAULT_LIMITS = {
  perFileBytes: 2 * 1024 * 1024,
  totalBytes: 8 * 1024 * 1024,
  fileCount: 40,
  liveResponseBytes: Math.floor(1.5 * 1024 * 1024),
  wallClockMs: 12e3
};
var REPORT_TTL_MS = 15 * 60 * 1e3;

// packages/core/data/rule-catalog.json
var rule_catalog_default = {
  version: "2026.12.20.1",
  frameworks: {
    nistCsf: "2.0",
    cis: "8.1"
  },
  domains: [
    { id: "grc", label: "GRC", scope: "Governance, risk, and compliance" },
    { id: "identity-access", label: "Identity & Access", scope: "Accounts, sessions, and access decisions" },
    { id: "data-security-privacy", label: "Data Security & Privacy", scope: "Secrets, tokens, and sensitive data handling" },
    { id: "network-infrastructure", label: "Network & Infrastructure", scope: "DNS, email, web filtering, TLS, and HTTP transport" },
    { id: "endpoint-device", label: "Endpoint & Device", scope: "Local toolchain and device software" },
    { id: "application-software", label: "Application & Software", scope: "Code defects, fingerprints, SBOM, and dependencies" },
    { id: "cloud-hybrid", label: "Cloud & Hybrid", scope: "Hosting configuration and container base images" },
    { id: "threat-intel", label: "Threat Intel/Detection/Response", scope: "Known-bad indicators, lookalikes, and distrust lists" },
    { id: "operational-resilience", label: "Operational Resilience", scope: "Expiry and continuity of protective controls" },
    { id: "human-factors", label: "Human Factors", scope: "Credential prompts and brand impersonation aimed at a person" },
    { id: "emerging-tech", label: "Emerging Tech", scope: "AI and other fast-moving supply chains" }
  ],
  nistFunctions: [
    { id: "GV", label: "Govern" },
    { id: "ID", label: "Identify" },
    { id: "PR", label: "Protect" },
    { id: "DE", label: "Detect" },
    { id: "RS", label: "Respond" },
    { id: "RC", label: "Recover" }
  ],
  nistCategories: {
    "GV.PO": "Policy",
    "GV.SC": "Cybersecurity Supply Chain Risk Management",
    "ID.AM": "Asset Management",
    "ID.RA": "Risk Assessment",
    "PR.AA": "Identity Management, Authentication, and Access Control",
    "PR.AT": "Awareness and Training",
    "PR.DS": "Data Security",
    "PR.PS": "Platform Security",
    "PR.IR": "Technology Infrastructure Resilience",
    "DE.CM": "Continuous Monitoring",
    "DE.AE": "Adverse Event Analysis"
  },
  cisControls: [
    { control: 2, title: "Inventory and Control of Software Assets" },
    { control: 3, title: "Data Protection" },
    { control: 4, title: "Secure Configuration of Enterprise Assets and Software" },
    { control: 6, title: "Access Control Management" },
    { control: 7, title: "Continuous Vulnerability Management" },
    { control: 9, title: "Email and Web Browser Protections" },
    { control: 12, title: "Network Infrastructure Management" },
    { control: 13, title: "Network Monitoring and Defense" },
    { control: 14, title: "Security Awareness and Skills Training" },
    { control: 16, title: "Application Software Security" }
  ],
  rules: {
    XSS_UNSAFE_SINK: { domain: "application-software", nist: "PR.PS", cis: { control: 16, safeguard: "16.12", safeguardTitle: "Implement Code-Level Security Checks" } },
    XSS_EVAL: { domain: "application-software", nist: "PR.PS", cis: { control: 16, safeguard: "16.12", safeguardTitle: "Implement Code-Level Security Checks" } },
    XSS_INLINE_HANDLER: { domain: "application-software", nist: "PR.PS", cis: { control: 16, safeguard: "16.12", safeguardTitle: "Implement Code-Level Security Checks" } },
    XSS_JAVASCRIPT_URI: { domain: "application-software", nist: "PR.PS", cis: { control: 16, safeguard: "16.12", safeguardTitle: "Implement Code-Level Security Checks" } },
    XSS_INNERHTML_LITERAL: { domain: "application-software", nist: "PR.PS", cis: { control: 16, safeguard: "16.12", safeguardTitle: "Implement Code-Level Security Checks" } },
    XSS_DANGEROUSLY_SET_INNER_HTML: { domain: "application-software", nist: "PR.PS", cis: { control: 16, safeguard: "16.12", safeguardTitle: "Implement Code-Level Security Checks" } },
    OPEN_REDIRECT: { domain: "application-software", nist: "PR.PS", cis: { control: 16, safeguard: "16.12", safeguardTitle: "Implement Code-Level Security Checks" } },
    PROTO_POLLUTION: { domain: "application-software", nist: "PR.PS", cis: { control: 16, safeguard: "16.12", safeguardTitle: "Implement Code-Level Security Checks" } },
    POSTMESSAGE_WILDCARD: { domain: "application-software", nist: "PR.PS", cis: { control: 16, safeguard: "16.12", safeguardTitle: "Implement Code-Level Security Checks" } },
    SECRET_AWS_ACCESS_KEY: { domain: "data-security-privacy", nist: "PR.DS", cis: { control: 3, safeguard: "3.1", safeguardTitle: "Establish and Maintain a Data Management Process" } },
    SECRET_PRIVATE_KEY: { domain: "data-security-privacy", nist: "PR.DS", cis: { control: 3, safeguard: "3.1", safeguardTitle: "Establish and Maintain a Data Management Process" } },
    SECRET_STRIPE_LIVE: { domain: "data-security-privacy", nist: "PR.DS", cis: { control: 3, safeguard: "3.1", safeguardTitle: "Establish and Maintain a Data Management Process" } },
    SECRET_OPENAI: { domain: "data-security-privacy", nist: "PR.DS", cis: { control: 3, safeguard: "3.1", safeguardTitle: "Establish and Maintain a Data Management Process" } },
    SECRET_GITHUB_PAT: { domain: "data-security-privacy", nist: "PR.DS", cis: { control: 3, safeguard: "3.1", safeguardTitle: "Establish and Maintain a Data Management Process" } },
    SECRET_GENERIC_KEY: { domain: "data-security-privacy", nist: "PR.DS", cis: { control: 3, safeguard: "3.1", safeguardTitle: "Establish and Maintain a Data Management Process" } },
    TOKEN_IN_STORAGE: { domain: "data-security-privacy", nist: "PR.DS", cis: { control: 3, safeguard: "3.1", safeguardTitle: "Establish and Maintain a Data Management Process" } },
    COOKIE_JS_WRITE: { domain: "identity-access", nist: "PR.AA", cis: { control: 6 } },
    COOKIE_FLAGS: { domain: "identity-access", nist: "PR.AA", cis: { control: 6 } },
    CSP_WEAK: { domain: "network-infrastructure", nist: "PR.PS", cis: { control: 4, safeguard: "4.1", safeguardTitle: "Establish and Maintain a Secure Configuration Process" } },
    CSP_MISSING: { domain: "network-infrastructure", nist: "PR.PS", cis: { control: 4, safeguard: "4.1", safeguardTitle: "Establish and Maintain a Secure Configuration Process" } },
    HEADER_CSP: { domain: "network-infrastructure", nist: "PR.PS", cis: { control: 4, safeguard: "4.1", safeguardTitle: "Establish and Maintain a Secure Configuration Process" } },
    HEADER_CSP_REPORT_ONLY: { domain: "network-infrastructure", nist: "DE.CM", cis: { control: 13 } },
    HEADER_HSTS: { domain: "network-infrastructure", nist: "PR.DS", cis: { control: 3, safeguard: "3.10", safeguardTitle: "Encrypt Sensitive Data in Transit" } },
    HEADER_CONTENT_TYPE_OPTIONS: { domain: "network-infrastructure", nist: "PR.PS", cis: { control: 4, safeguard: "4.1", safeguardTitle: "Establish and Maintain a Secure Configuration Process" } },
    HEADER_FRAME_OPTIONS: { domain: "network-infrastructure", nist: "PR.PS", cis: { control: 4, safeguard: "4.1", safeguardTitle: "Establish and Maintain a Secure Configuration Process" } },
    HEADER_REFERRER_POLICY: { domain: "data-security-privacy", nist: "PR.DS", cis: { control: 3 } },
    HEADER_PERMISSIONS_POLICY: { domain: "network-infrastructure", nist: "PR.PS", cis: { control: 4, safeguard: "4.1", safeguardTitle: "Establish and Maintain a Secure Configuration Process" } },
    HEADER_COOP: { domain: "network-infrastructure", nist: "PR.PS", cis: { control: 4, safeguard: "4.1", safeguardTitle: "Establish and Maintain a Secure Configuration Process" } },
    MIXED_CONTENT: { domain: "network-infrastructure", nist: "PR.DS", cis: { control: 3, safeguard: "3.10", safeguardTitle: "Encrypt Sensitive Data in Transit" } },
    TLS_INVALID: { domain: "network-infrastructure", nist: "PR.DS", cis: { control: 12, safeguard: "12.1", safeguardTitle: "Ensure Network Infrastructure is Up-to-Date" } },
    TLS_HTTP_ONLY: { domain: "network-infrastructure", nist: "PR.DS", cis: { control: 3, safeguard: "3.10", safeguardTitle: "Encrypt Sensitive Data in Transit" } },
    HOSTING_HEADERS: { domain: "cloud-hybrid", nist: "PR.PS", cis: { control: 4, safeguard: "4.1", safeguardTitle: "Establish and Maintain a Secure Configuration Process" } },
    CERT_DISTRUSTED_CA: { domain: "threat-intel", nist: "DE.AE", cis: { control: 9, safeguard: "9.3", safeguardTitle: "Maintain and Enforce Network-Based URL Filters" } },
    CERT_EXPIRED: { domain: "operational-resilience", nist: "PR.IR", cis: { control: 4, safeguard: "4.1", safeguardTitle: "Establish and Maintain a Secure Configuration Process" } },
    CERT_EXPIRING: { domain: "operational-resilience", nist: "PR.IR", cis: { control: 4, safeguard: "4.1", safeguardTitle: "Establish and Maintain a Secure Configuration Process" } },
    CERT_HOSTNAME_MISMATCH: { domain: "network-infrastructure", nist: "PR.DS", cis: { control: 12, safeguard: "12.1", safeguardTitle: "Ensure Network Infrastructure is Up-to-Date" } },
    CERT_WEAK_KEY: { domain: "network-infrastructure", nist: "PR.DS", cis: { control: 3, safeguard: "3.10", safeguardTitle: "Encrypt Sensitive Data in Transit" } },
    CERT_SHA1: { domain: "network-infrastructure", nist: "PR.DS", cis: { control: 3, safeguard: "3.10", safeguardTitle: "Encrypt Sensitive Data in Transit" } },
    CERT_SELF_SIGNED: { domain: "network-infrastructure", nist: "PR.DS", cis: { control: 12, safeguard: "12.1", safeguardTitle: "Ensure Network Infrastructure is Up-to-Date" } },
    CERT_SCT_MISSING: { domain: "threat-intel", nist: "DE.CM", cis: { control: 13 } },
    CERT_UNAVAILABLE: { domain: "network-infrastructure", nist: "DE.CM", cis: null },
    CERT_PQC_READINESS: { domain: "network-infrastructure", nist: "PR.DS", cis: { control: 3, safeguard: "3.10", safeguardTitle: "Encrypt Sensitive Data in Transit" } },
    TLS_PQC_KEY_EXCHANGE: { domain: "network-infrastructure", nist: "PR.DS", cis: { control: 3, safeguard: "3.10", safeguardTitle: "Encrypt Sensitive Data in Transit" } },
    DOMAIN_LOOKALIKE: { domain: "threat-intel", nist: "DE.CM", cis: { control: 9, safeguard: "9.2", safeguardTitle: "Use DNS Filtering Services" } },
    DOMAIN_SIMILAR: { domain: "threat-intel", nist: "DE.CM", cis: { control: 9, safeguard: "9.2", safeguardTitle: "Use DNS Filtering Services" } },
    DOMAIN_NEW: { domain: "network-infrastructure", nist: "DE.CM", cis: { control: 9, safeguard: "9.2", safeguardTitle: "Use DNS Filtering Services" } },
    DOMAIN_NEW_LOGIN: { domain: "threat-intel", nist: "DE.AE", cis: { control: 9, safeguard: "9.3", safeguardTitle: "Maintain and Enforce Network-Based URL Filters" } },
    DOMAIN_MIXED_SCRIPT: { domain: "threat-intel", nist: "DE.CM", cis: { control: 9, safeguard: "9.2", safeguardTitle: "Use DNS Filtering Services" } },
    DOMAIN_IP_LITERAL: { domain: "network-infrastructure", nist: "DE.CM", cis: { control: 9, safeguard: "9.3", safeguardTitle: "Maintain and Enforce Network-Based URL Filters" } },
    DOMAIN_IP_LOGIN: { domain: "human-factors", nist: "DE.AE", cis: { control: 14, safeguard: "14.2", safeguardTitle: "Train Workforce Members to Recognize Social Engineering Attacks" } },
    DOMAIN_SUSPICIOUS_TLD: { domain: "network-infrastructure", nist: "DE.CM", cis: { control: 9, safeguard: "9.2", safeguardTitle: "Use DNS Filtering Services" } },
    DOMAIN_FREE_HOSTING: { domain: "network-infrastructure", nist: "DE.CM", cis: { control: 9, safeguard: "9.3", safeguardTitle: "Maintain and Enforce Network-Based URL Filters" } },
    DOMAIN_SUBDOMAIN_DEPTH: { domain: "network-infrastructure", nist: "DE.CM", cis: { control: 9, safeguard: "9.2", safeguardTitle: "Use DNS Filtering Services" } },
    DOMAIN_BRAND_IMPERSONATION: { domain: "human-factors", nist: "PR.AT", cis: { control: 14, safeguard: "14.2", safeguardTitle: "Train Workforce Members to Recognize Social Engineering Attacks" } },
    DOMAIN_CREDENTIAL_CROSS_ORIGIN: { domain: "human-factors", nist: "PR.AA", cis: { control: 9, safeguard: "9.3", safeguardTitle: "Maintain and Enforce Network-Based URL Filters" } },
    DOMAIN_CREDENTIAL_HTTP: { domain: "human-factors", nist: "PR.DS", cis: { control: 3, safeguard: "3.10", safeguardTitle: "Encrypt Sensitive Data in Transit" } },
    PHP_CVE_2026_109618: { domain: "application-software", nist: "ID.RA", cis: { control: 7, safeguard: "7.4", safeguardTitle: "Perform Automated Application Patch Management" } },
    PHP_CVE_2026_115560: { domain: "application-software", nist: "ID.RA", cis: { control: 7, safeguard: "7.4", safeguardTitle: "Perform Automated Application Patch Management" } },
    PHP2SHELL_EXPOSURE: { domain: "application-software", nist: "ID.RA", cis: { control: 7, safeguard: "7.4", safeguardTitle: "Perform Automated Application Patch Management" } },
    WP_FINGERPRINT: { domain: "application-software", nist: "ID.AM", cis: { control: 2, safeguard: "2.1", safeguardTitle: "Establish and Maintain a Software Inventory" } },
    WP_CVE_2026_119977: { domain: "application-software", nist: "ID.RA", cis: { control: 7, safeguard: "7.4", safeguardTitle: "Perform Automated Application Patch Management" } },
    WP_CVE_2026_87902: { domain: "application-software", nist: "ID.RA", cis: { control: 7, safeguard: "7.4", safeguardTitle: "Perform Automated Application Patch Management" } },
    DEP_LITELLM_COMPROMISED: { domain: "emerging-tech", nist: "GV.SC", cis: { control: 16, safeguard: "16.5", safeguardTitle: "Use Up-to-Date and Trusted Third-Party Software Components" } },
    DEP_OSV: { domain: "application-software", nist: "ID.RA", cis: { control: 7, safeguard: "7.1", safeguardTitle: "Establish and Maintain a Vulnerability Management Process" } },
    TOOLCHAIN_NODE: { domain: "endpoint-device", nist: "ID.RA", cis: { control: 2, safeguard: "2.2", safeguardTitle: "Ensure Authorized Software is Currently Supported" } },
    TOOLCHAIN_NODE_2026_12_09: { domain: "endpoint-device", nist: "ID.RA", cis: { control: 2, safeguard: "2.2", safeguardTitle: "Ensure Authorized Software is Currently Supported" } },
    TOOLCHAIN_CURL: { domain: "endpoint-device", nist: "ID.RA", cis: { control: 2, safeguard: "2.2", safeguardTitle: "Ensure Authorized Software is Currently Supported" } },
    TOOLCHAIN_CURL_2026_12_09: { domain: "endpoint-device", nist: "ID.RA", cis: { control: 2, safeguard: "2.2", safeguardTitle: "Ensure Authorized Software is Currently Supported" } },
    TOOLCHAIN_GO: { domain: "endpoint-device", nist: "ID.RA", cis: { control: 2, safeguard: "2.2", safeguardTitle: "Ensure Authorized Software is Currently Supported" } },
    TOOLCHAIN_GO_2026_11_10: { domain: "endpoint-device", nist: "ID.RA", cis: { control: 2, safeguard: "2.2", safeguardTitle: "Ensure Authorized Software is Currently Supported" } },
    TOOLCHAIN_GO_2026_12_08: { domain: "endpoint-device", nist: "ID.RA", cis: { control: 2, safeguard: "2.2", safeguardTitle: "Ensure Authorized Software is Currently Supported" } },
    TOOLCHAIN_NGINX: { domain: "endpoint-device", nist: "ID.RA", cis: { control: 2, safeguard: "2.2", safeguardTitle: "Ensure Authorized Software is Currently Supported" } },
    TOOLCHAIN_NGINX_2026_12_09: { domain: "endpoint-device", nist: "ID.RA", cis: { control: 2, safeguard: "2.2", safeguardTitle: "Ensure Authorized Software is Currently Supported" } },
    TOOLCHAIN_PIP: { domain: "endpoint-device", nist: "ID.RA", cis: { control: 2, safeguard: "2.2", safeguardTitle: "Ensure Authorized Software is Currently Supported" } },
    TOOLCHAIN_UV: { domain: "endpoint-device", nist: "ID.RA", cis: { control: 2, safeguard: "2.2", safeguardTitle: "Ensure Authorized Software is Currently Supported" } },
    TOOLCHAIN_PYTHON: { domain: "endpoint-device", nist: "ID.RA", cis: { control: 2, safeguard: "2.2", safeguardTitle: "Ensure Authorized Software is Currently Supported" } },
    TOOLCHAIN_IMAGE: { domain: "cloud-hybrid", nist: "ID.RA", cis: { control: 7, safeguard: "7.4", safeguardTitle: "Perform Automated Application Patch Management" } },
    KERNEL_CVE_2026_99999: { domain: "endpoint-device", nist: "ID.RA", cis: { control: 7, safeguard: "7.3", safeguardTitle: "Perform Automated Operating System Patch Management" } },
    KERNEL_CVE_2026_46300: { domain: "endpoint-device", nist: "ID.RA", cis: { control: 7, safeguard: "7.3", safeguardTitle: "Perform Automated Operating System Patch Management" } },
    KERNEL_SHARED_HOST: { domain: "cloud-hybrid", nist: "ID.RA", cis: null },
    TRUSTSTORE_EMUDHRA: { domain: "endpoint-device", nist: "ID.RA", cis: { control: 2, safeguard: "2.2", safeguardTitle: "Ensure Authorized Software is Currently Supported" } },
    TRUST_AUDIT_EXPOSED: { domain: "endpoint-device", nist: "ID.RA", cis: { control: 2, safeguard: "2.2", safeguardTitle: "Ensure Authorized Software is Currently Supported" } },
    TRUST_AUDIT_UNKNOWN: { domain: "endpoint-device", nist: "ID.RA", cis: null },
    FETCH_TRUNCATED: { domain: "grc", nist: "GV.PO", cis: null },
    BACKEND_HEADER_SERVER: { domain: "application-software", nist: "ID.AM", cis: { control: 2, safeguard: "2.1", safeguardTitle: "Establish and Maintain a Software Inventory" } },
    BACKEND_HEADER_POWERED_BY: { domain: "application-software", nist: "ID.AM", cis: { control: 2, safeguard: "2.1", safeguardTitle: "Establish and Maintain a Software Inventory" } },
    BACKEND_HEADER_ASPNET: { domain: "application-software", nist: "ID.AM", cis: { control: 2, safeguard: "2.1", safeguardTitle: "Establish and Maintain a Software Inventory" } },
    BACKEND_HEADER_VIA: { domain: "cloud-hybrid", nist: "PR.PS", cis: { control: 4, safeguard: "4.1", safeguardTitle: "Establish and Maintain a Secure Configuration Process" } },
    BACKEND_COOKIE_FRAMEWORK: { domain: "application-software", nist: "ID.AM", cis: { control: 2, safeguard: "2.1", safeguardTitle: "Establish and Maintain a Software Inventory" } },
    BACKEND_PHP_VERSION_HIDDEN: { domain: "application-software", nist: "ID.RA", cis: { control: 7 } },
    BACKEND_EXPOSED_VCS: { domain: "data-security-privacy", nist: "PR.DS", cis: { control: 3, safeguard: "3.1", safeguardTitle: "Establish and Maintain a Data Management Process" } },
    BACKEND_EXPOSED_STATUS: { domain: "network-infrastructure", nist: "PR.PS", cis: { control: 4, safeguard: "4.1", safeguardTitle: "Establish and Maintain a Secure Configuration Process" } },
    BACKEND_EXPOSED_PHPINFO: { domain: "data-security-privacy", nist: "PR.DS", cis: { control: 3, safeguard: "3.1", safeguardTitle: "Establish and Maintain a Data Management Process" } },
    BACKEND_EXPOSED_DEBUG: { domain: "data-security-privacy", nist: "PR.DS", cis: { control: 3, safeguard: "3.1", safeguardTitle: "Establish and Maintain a Data Management Process" } },
    BACKEND_ERROR_SIGNATURE: { domain: "application-software", nist: "ID.AM", cis: { control: 2, safeguard: "2.1", safeguardTitle: "Establish and Maintain a Software Inventory" } },
    BACKEND_STACK_TRACE: { domain: "data-security-privacy", nist: "PR.DS", cis: { control: 3, safeguard: "3.1", safeguardTitle: "Establish and Maintain a Data Management Process" } },
    BACKEND_TLS_PROTOCOL: { domain: "network-infrastructure", nist: "PR.DS", cis: { control: 3, safeguard: "3.10", safeguardTitle: "Encrypt Sensitive Data in Transit" } },
    BACKEND_TLS_CIPHER: { domain: "network-infrastructure", nist: "PR.DS", cis: { control: 3, safeguard: "3.10", safeguardTitle: "Encrypt Sensitive Data in Transit" } },
    BACKEND_TLS_INTERNAL_NAME: { domain: "data-security-privacy", nist: "PR.DS", cis: { control: 3 } },
    BACKEND_TIMING: { domain: "network-infrastructure", nist: "DE.CM", cis: { control: 13 } },
    AGENT_DIRECTED_REQUEST: { domain: "emerging-tech", nist: "DE.CM", cis: null },
    INSTALL_LIFECYCLE_SCRIPT: { domain: "emerging-tech", nist: "GV.SC", cis: { control: 16, safeguard: "16.5", safeguardTitle: "Use Up-to-Date and Trusted Third-Party Software Components" } },
    INSTALL_PREPARE_SCRIPT: { domain: "emerging-tech", nist: "GV.SC", cis: { control: 16, safeguard: "16.5", safeguardTitle: "Use Up-to-Date and Trusted Third-Party Software Components" } },
    INSTALL_CHILD_PROCESS: { domain: "emerging-tech", nist: "GV.SC", cis: { control: 16, safeguard: "16.5", safeguardTitle: "Use Up-to-Date and Trusted Third-Party Software Components" } },
    INSTALL_AGENT_HOME: { domain: "emerging-tech", nist: "GV.SC", cis: { control: 16, safeguard: "16.5", safeguardTitle: "Use Up-to-Date and Trusted Third-Party Software Components" } },
    INSTALL_MCP_CONFIG: { domain: "emerging-tech", nist: "GV.SC", cis: { control: 16, safeguard: "16.5", safeguardTitle: "Use Up-to-Date and Trusted Third-Party Software Components" } },
    INSTALL_RUNTIME_FETCH: { domain: "emerging-tech", nist: "GV.SC", cis: { control: 16, safeguard: "16.5", safeguardTitle: "Use Up-to-Date and Trusted Third-Party Software Components" } },
    INSTALL_AGENT_INSTRUCTION: { domain: "emerging-tech", nist: "GV.SC", cis: { control: 16, safeguard: "16.5", safeguardTitle: "Use Up-to-Date and Trusted Third-Party Software Components" } },
    INSTALL_DYNAMIC_CODE: { domain: "emerging-tech", nist: "GV.SC", cis: { control: 16, safeguard: "16.5", safeguardTitle: "Use Up-to-Date and Trusted Third-Party Software Components" } },
    INSTALL_UNREAD: { domain: "grc", nist: "GV.PO", cis: null },
    INSTALL_FILE_BUDGET: { domain: "grc", nist: "GV.PO", cis: null },
    DEP_AXIOS_COMPROMISED: { domain: "emerging-tech", nist: "GV.SC", cis: { control: 16, safeguard: "16.5", safeguardTitle: "Use Up-to-Date and Trusted Third-Party Software Components" } },
    DEP_MCP_SDK: { domain: "emerging-tech", nist: "GV.SC", cis: { control: 16, safeguard: "16.5", safeguardTitle: "Use Up-to-Date and Trusted Third-Party Software Components" } },
    DEP_REACT_RSC: { domain: "emerging-tech", nist: "GV.SC", cis: { control: 16, safeguard: "16.5", safeguardTitle: "Use Up-to-Date and Trusted Third-Party Software Components" } },
    DEP_NEXTJS: { domain: "emerging-tech", nist: "GV.SC", cis: { control: 16, safeguard: "16.5", safeguardTitle: "Use Up-to-Date and Trusted Third-Party Software Components" } },
    DEP_VITE: { domain: "emerging-tech", nist: "GV.SC", cis: { control: 16, safeguard: "16.5", safeguardTitle: "Use Up-to-Date and Trusted Third-Party Software Components" } },
    DEP_PREFAB_UI: { domain: "emerging-tech", nist: "GV.SC", cis: { control: 16, safeguard: "16.5", safeguardTitle: "Use Up-to-Date and Trusted Third-Party Software Components" } },
    DEP_LITELLM_CVE_2026_40217: { domain: "emerging-tech", nist: "GV.SC", cis: { control: 16, safeguard: "16.5", safeguardTitle: "Use Up-to-Date and Trusted Third-Party Software Components" } },
    DEP_RANGE: { domain: "application-software", nist: "ID.AM", cis: { control: 2, safeguard: "2.1", safeguardTitle: "Establish and Maintain a Software Inventory" } }
  }
};

// packages/core/src/taxonomy.ts
var data = rule_catalog_default;
var domainById = new Map(data.domains.map((domain) => [domain.id, domain]));
var functionById = new Map(data.nistFunctions.map((entry) => [entry.id, entry]));
var cisByControl = new Map(data.cisControls.map((entry) => [entry.control, entry]));
function taxonomyDomains() {
  return TAXONOMY_DOMAIN_IDS.map((id) => {
    const domain = domainById.get(id);
    if (!domain) throw new Error(`Taxonomy domain ${id} is missing from the rule catalog`);
    return domain;
  });
}
function taxonomyFor(ruleId) {
  const rule = data.rules[ruleId];
  if (!rule) throw new Error(`Rule ${ruleId} has no taxonomy entry in the rule catalog`);
  const domain = domainById.get(rule.domain);
  if (!domain) throw new Error(`Rule ${ruleId} uses unknown domain ${rule.domain}`);
  const categoryLabel = data.nistCategories[rule.nist];
  if (!categoryLabel) throw new Error(`Rule ${ruleId} uses unknown NIST category ${rule.nist}`);
  const functionId = rule.nist.slice(0, 2);
  const nistFunction = functionById.get(functionId);
  if (!nistFunction) throw new Error(`Rule ${ruleId} uses unknown NIST function ${functionId}`);
  let cis = null;
  if (rule.cis) {
    const control = cisByControl.get(rule.cis.control);
    if (!control) throw new Error(`Rule ${ruleId} uses unknown CIS control ${rule.cis.control}`);
    cis = {
      version: "8.1",
      control: control.control,
      controlTitle: control.title,
      ...rule.cis.safeguard ? { safeguard: rule.cis.safeguard } : {},
      ...rule.cis.safeguardTitle ? { safeguardTitle: rule.cis.safeguardTitle } : {}
    };
  }
  return {
    domain: domain.id,
    domainLabel: domain.label,
    nistCsf: {
      function: nistFunction.id,
      functionLabel: nistFunction.label,
      category: rule.nist,
      categoryLabel
    },
    cis
  };
}
function createFinding(input) {
  return {
    ...input,
    occurrenceId: input.occurrenceId ?? `${input.id}:${input.file}:${input.line}`,
    taxonomy: taxonomyFor(input.id)
  };
}
function emptyDomainCounts() {
  return taxonomyDomains().map((domain) => ({
    id: domain.id,
    label: domain.label,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    informational: 0,
    total: 0
  }));
}

// packages/core/src/redact.ts
var DSN_URI = /\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis(?:s)?|amqp(?:s)?|mssql|sqlserver):\/\/[^\s'"<>]+/gi;
var USERINFO_URI = /\b[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:[^/\s@]+@[^\s'"<>]+/gi;
var CONNECTION_PAIR = String.raw`(?:data\s*source|server|address|addr|network\s*address|database|initial\s*catalog|user\s*id|uid|user\s*name|password|pwd|trusted_connection|encrypt|trustservercertificate)\s*=\s*(?:"[^"]*"|'[^']*'|[^;\s'"]+)`;
var CONNECTION_STRING = new RegExp(String.raw`\b(?:${CONNECTION_PAIR}\s*;\s*){1,}(?:${CONNECTION_PAIR})(?:\s*;?)`, "gi");
var CREDENTIAL_ASSIGNMENT = /\b((?:password|pwd|user\s*id|uid)\s*=\s*)(?:"[^"]*"|'[^']*'|[^\s;]+)/gi;
var SECRET_PATTERNS = [
  {
    pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replace: () => "[redacted private key]"
  },
  {
    pattern: /AKIA[0-9A-Z]{16}/g,
    replace: (match) => `${match.slice(0, 4)}${"*".repeat(match.length - 4)}`
  },
  {
    pattern: /sk_live_[A-Za-z0-9]+/g,
    replace: (match) => `sk_live_${"*".repeat(Math.max(4, match.length - "sk_live_".length))}`
  },
  {
    pattern: /sk-[A-Za-z0-9_-]{20,}/g,
    replace: (match) => `${match.slice(0, 3)}${"*".repeat(match.length - 3)}`
  },
  {
    pattern: /ghp_[A-Za-z0-9]+/g,
    replace: (match) => `ghp_${"*".repeat(Math.max(4, match.length - 4))}`
  }
];
function redactEvidence(line) {
  let out = line.trim();
  for (const rule of SECRET_PATTERNS) {
    out = out.replace(rule.pattern, (match) => rule.replace(match));
  }
  out = out.replace(DSN_URI, () => "[redacted connection string]");
  out = out.replace(USERINFO_URI, () => "[redacted connection string]");
  out = out.replace(CONNECTION_STRING, (match) => /(?:password|pwd|user\s*id|uid)\s*=/i.test(match) ? "[redacted connection string]" : match);
  out = out.replace(CREDENTIAL_ASSIGNMENT, (_all, prefix) => `${prefix}[redacted]`);
  out = out.replace(
    /((?:api_key|secret_key|auth_token|bearer)\s*[:=]\s*['"])[^'"]{8,}(['"])/gi,
    (_all, prefix, suffix) => `${prefix}${"*".repeat(8)}${suffix}`
  );
  if (out.length > 180) out = `${out.slice(0, 177)}...`;
  return out;
}

// packages/core/src/headers.ts
function one(headers, name) {
  const value = headers[name] ?? headers[name.toLowerCase()];
  if (Array.isArray(value)) return value.join(", ");
  return value;
}
function cookies(headers) {
  const value = headers["set-cookie"] ?? headers["Set-Cookie"];
  if (!value) return [];
  return Array.isArray(value) ? value : [value];
}
function base(partial) {
  const line = partial.line ?? 1;
  return createFinding({
    ...partial,
    file: "(response)",
    line,
    occurrenceId: `${partial.id}:(response):${line}`,
    evidence: redactEvidence(partial.evidence)
  });
}
function parseCookieFlags(raw) {
  const name = raw.split("=", 1)[0]?.trim() || "(cookie)";
  return {
    name,
    secure: /(?:^|;)\s*secure(?:\s*;|$)/i.test(raw) || /;\s*secure\b/i.test(raw),
    httpOnly: /httponly/i.test(raw),
    sameSite: /samesite\s*=/i.test(raw),
    raw
  };
}
function headerFindings(pageUrl, headers) {
  const findings = [];
  let scheme;
  try {
    scheme = new URL(pageUrl).protocol;
  } catch {
    scheme = "https:";
  }
  const https2 = scheme === "https:";
  const csp = one(headers, "content-security-policy");
  const reportOnly = one(headers, "content-security-policy-report-only");
  const hsts = one(headers, "strict-transport-security");
  const xcto = one(headers, "x-content-type-options");
  const xfo = one(headers, "x-frame-options");
  const referrer = one(headers, "referrer-policy");
  const permissions = one(headers, "permissions-policy");
  const coop = one(headers, "cross-origin-opener-policy");
  if (!csp) {
    findings.push(headerFinding("HEADER_CSP", "high", "Content-Security-Policy is missing", "The response does not send a Content-Security-Policy header.", "Add a strict Content-Security-Policy."));
  } else if (/unsafe-(?:inline|eval)/i.test(csp)) {
    findings.push(headerFinding("CSP_WEAK", "high", "Content-Security-Policy allows injected script", "The CSP header includes unsafe-inline or unsafe-eval.", "Drop unsafe-inline and unsafe-eval."));
  }
  if (!reportOnly) {
    findings.push(headerFinding("HEADER_CSP_REPORT_ONLY", "medium", "Content-Security-Policy-Report-Only is missing", "The response does not send a report-only policy.", "Add a report-only policy while tightening the enforcing policy."));
  }
  if (https2 && !/max-age\s*=\s*[1-9]/i.test(hsts ?? "")) {
    findings.push(headerFinding("HEADER_HSTS", "medium", "HSTS is missing or empty", "HTTPS responses should send Strict-Transport-Security with a positive max-age.", "Send Strict-Transport-Security with a max-age of at least six months."));
  }
  if ((xcto ?? "").toLowerCase() !== "nosniff") {
    findings.push(headerFinding("HEADER_CONTENT_TYPE_OPTIONS", "medium", "X-Content-Type-Options is not nosniff", "The browser may sniff a response into an executable type.", "Send X-Content-Type-Options: nosniff."));
  }
  const framed = /^(deny|sameorigin)$/i.test((xfo ?? "").trim()) || /frame-ancestors/i.test(csp ?? "");
  if (!framed) {
    findings.push(headerFinding("HEADER_FRAME_OPTIONS", "medium", "Clickjacking control is missing", "Neither X-Frame-Options nor CSP frame-ancestors is set.", "Set frame-ancestors or X-Frame-Options."));
  }
  if (!referrer || /unsafe-url/i.test(referrer)) {
    findings.push(headerFinding("HEADER_REFERRER_POLICY", "medium", "Referrer-Policy is missing or unsafe", "The response does not set a safe Referrer-Policy.", "Send Referrer-Policy: strict-origin-when-cross-origin or stricter."));
  }
  if (!permissions) {
    findings.push(headerFinding("HEADER_PERMISSIONS_POLICY", "medium", "Permissions-Policy is missing", "Powerful features are left at browser defaults.", "Send a Permissions-Policy that disables features the site does not use."));
  }
  if (!coop || /unsafe-none/i.test(coop)) {
    findings.push(headerFinding("HEADER_COOP", "medium", "Cross-Origin-Opener-Policy is missing", "The page can be scripted by a window that opened it.", "Send Cross-Origin-Opener-Policy: same-origin."));
  }
  const parsed = cookies(headers).map(parseCookieFlags);
  parsed.forEach((cookie, index) => {
    if (!cookie.secure || !cookie.httpOnly || !cookie.sameSite) {
      findings.push({
        ...headerFinding(
          "COOKIE_FLAGS",
          "high",
          "Set-Cookie is missing Secure, HttpOnly, or SameSite",
          `Cookie ${cookie.name} is missing one or more of Secure, HttpOnly, and SameSite.`,
          "Set Secure, HttpOnly, and SameSite on every session cookie."
        ),
        line: index + 1,
        occurrenceId: `COOKIE_FLAGS:(response):${index + 1}:${cookie.name}`,
        evidence: redactEvidence(cookie.raw)
      });
    }
  });
  if (!https2) {
    findings.push(headerFinding("TLS_HTTP_ONLY", "high", "Page was fetched over http", "The URL is not https, so the response can be modified on the network.", "Serve the site only over https."));
  }
  return { findings, cookies: parsed };
}
function headerFinding(id, severity, title, summary, action) {
  return base({
    id,
    severity,
    confidence: "high",
    title,
    summary,
    why: "This is a response header check from a URL scan. It does not by itself block deploy.",
    remediation: [action],
    agentAction: action,
    category: id === "COOKIE_FLAGS" ? "cookies" : id.startsWith("TLS_") ? "tls" : "headers",
    recommendationOnly: true,
    evidence: title
  });
}
function tlsRecommendation(input) {
  if (input.scheme !== "https:" || input.authorized !== false) return [];
  return [
    base({
      id: "TLS_INVALID",
      severity: "high",
      confidence: "high",
      title: "TLS certificate did not validate",
      summary: input.error || "The certificate was not authorized by the pinned root set.",
      why: "Phase 1 records an unauthorized certificate as a recommendation. Stricter certificate blocks are separate critical findings.",
      remediation: ["Install a certificate that chains to a root the pinned Mozilla set still trusts."],
      agentAction: "Replace the certificate.",
      category: "tls",
      recommendationOnly: true,
      evidence: input.error || "unauthorized"
    })
  ];
}
function hostingFinding(hint) {
  const notes = {
    vercel: "On Vercel, set the headers in vercel.json or next.config rather than only in HTML.",
    netlify: "On Netlify, set the headers in _headers or netlify.toml.",
    cloudflare: "On Cloudflare, set the headers in a Transform Rule or _headers so they survive the edge."
  };
  return base({
    id: "HOSTING_HEADERS",
    severity: "informational",
    confidence: "high",
    title: "Hosting hint",
    summary: notes[hint],
    why: "The scan was given a hosting target so the header advice can name the right config file.",
    remediation: [notes[hint]],
    agentAction: "Apply header changes in the host configuration.",
    category: "hosting",
    recommendationOnly: true,
    evidence: hint
  });
}
function dropCspMissing(findings, headers) {
  if (!one(headers, "content-security-policy")) return findings;
  return findings.filter((finding) => finding.id !== "CSP_MISSING");
}

// packages/core/src/utf8.ts
function utf8Encode(input) {
  const bytes = [];
  for (let i = 0; i < input.length; i++) {
    let code = input.charCodeAt(i);
    if (code >= 55296 && code <= 56319 && i + 1 < input.length) {
      const next = input.charCodeAt(i + 1);
      if (next >= 56320 && next <= 57343) {
        code = 65536 + (code - 55296 << 10) + (next - 56320);
        i++;
      }
    }
    if (code <= 127) {
      bytes.push(code);
    } else if (code <= 2047) {
      bytes.push(192 | code >> 6, 128 | code & 63);
    } else if (code <= 65535) {
      bytes.push(224 | code >> 12, 128 | code >> 6 & 63, 128 | code & 63);
    } else {
      bytes.push(
        240 | code >> 18,
        128 | code >> 12 & 63,
        128 | code >> 6 & 63,
        128 | code & 63
      );
    }
  }
  return Uint8Array.from(bytes);
}
function wipe(buffer) {
  buffer.fill(0);
}

// packages/core/src/limits.ts
var GATE_LIMITS = {
  perFileBytes: 1024 * 1024,
  totalBytes: 8 * 1024 * 1024,
  fileCount: 80,
  liveResponseBytes: 8 * 1024 * 1024,
  wallClockMs: 2e4
};
var LimitError = class extends Error {
  code = "limit";
  constructor(message) {
    super(message);
    this.name = "LimitError";
  }
};
function sanitizeRelativePath(name) {
  const normalized = name.replaceAll("\\", "/").replaceAll("\0", "");
  const parts = normalized.split("/").filter((part) => part && part !== "." && part !== "..");
  const safe = parts.join("/");
  if (!safe || safe === ".." || safe.startsWith("/")) {
    throw new LimitError("File path is empty after traversal stripping");
  }
  return safe;
}
function prepareFiles(files, limits = DEFAULT_LIMITS) {
  if (files.length === 0) throw new LimitError("No files to scan");
  if (files.length > limits.fileCount) {
    throw new LimitError(`File count exceeds the limit of ${limits.fileCount}`);
  }
  const prepared = [];
  let total = 0;
  const seen = /* @__PURE__ */ new Map();
  for (const file of files) {
    const safeName2 = sanitizeRelativePath(file.name);
    const count = seen.get(safeName2) ?? 0;
    seen.set(safeName2, count + 1);
    const name = count === 0 ? safeName2 : `${safeName2}#${count + 1}`;
    const bytes = byteLength(file.content);
    if (bytes > limits.perFileBytes) {
      throw new LimitError(`A file exceeds the per-file limit of ${limits.perFileBytes} bytes`);
    }
    total += bytes;
    if (total > limits.totalBytes) {
      throw new LimitError(`Upload exceeds the total limit of ${limits.totalBytes} bytes`);
    }
    prepared.push({ name, content: file.content });
  }
  return prepared;
}
function byteLength(content) {
  return utf8Encode(content).byteLength;
}

// packages/core/src/lines.ts
function visibleLines(content) {
  const rows = content.split("\n");
  const out = [];
  let inBlock = false;
  for (let i = 0; i < rows.length; i++) {
    const raw = (rows[i] ?? "").replace(/\r$/, "");
    let idx = 0;
    let code = "";
    if (inBlock) {
      const end = raw.indexOf("*/");
      if (end === -1) continue;
      inBlock = false;
      idx = end + 2;
    }
    while (idx < raw.length) {
      if (raw.startsWith("<!--", idx)) {
        const end = raw.indexOf("-->", idx + 4);
        if (end === -1) {
          break;
        }
        idx = end + 3;
        continue;
      }
      if (raw.startsWith("//", idx)) break;
      if (raw.startsWith("/*", idx)) {
        const end = raw.indexOf("*/", idx + 2);
        if (end === -1) {
          inBlock = true;
          break;
        }
        idx = end + 2;
        continue;
      }
      code += raw[idx];
      idx++;
    }
    if (code.trim() === "") continue;
    out.push({ lineNo: i + 1, code, raw });
  }
  return out;
}

// packages/core/src/prompt.ts
var SECURITY_APPENDIX = [
  "SECURITY CONSTRAINTS:",
  "- Send a strict Content-Security-Policy. Do not use unsafe-inline or unsafe-eval.",
  "- Do not assign untrusted data to innerHTML, outerHTML, insertAdjacentHTML, or document.write.",
  "- Do not use eval, new Function, or string-form setTimeout or setInterval.",
  "- Do not put secrets, API keys, or tokens in client code or web storage.",
  "- Do not redirect to a URL taken from the query string, hash, or request data.",
  "- Load scripts, styles, images, and form actions over https only.",
  "- Set session cookies from the server with Secure, HttpOnly, and SameSite.",
  "- Do not use inline event-handler attributes."
].join("\n");
function deterministicPrompt(original) {
  if (!original || !original.trim()) return void 0;
  return `${original.trim()}

${SECURITY_APPENDIX}`;
}
async function maybeRewritePrompt(original, apiKey, fetchImpl = fetch) {
  const base2 = deterministicPrompt(original);
  if (!base2 || !apiKey) return base2;
  try {
    const response = await fetchImpl("https://api.x.ai/v1/chat/completions", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        model: "grok-4.5",
        messages: [
          {
            role: "user",
            content: `Rewrite this website generation prompt so a coding agent follows the security constraints already included. Do not add exploit steps.

${base2}`
          }
        ]
      })
    });
    if (!response.ok) return base2;
    const body = await response.json();
    const text = body.choices?.[0]?.message?.content;
    if (typeof text === "string" && text.includes("SECURITY CONSTRAINTS")) return text;
    return base2;
  } catch {
    return base2;
  }
}

// packages/core/src/rules.ts
var SINK = /\.innerHTML\b|\.outerHTML\b|insertAdjacentHTML\s*\(|document\.write\s*\(/;
var UNTRUSTED = /(?:document\.)?location\b|searchParams|localStorage|sessionStorage|req\.(?:query|body|params)|request\.(?:query|body|params)|document\.cookie|\.cookie\b|document\.referrer|\breferrer\b/;
function meta(partial) {
  return partial;
}
var RULES = {
  unsafeSink: meta({
    id: "XSS_UNSAFE_SINK",
    severity: "critical",
    confidence: "high",
    title: "HTML sink uses untrusted data",
    summary: "An HTML sink on this line also reads location, request, storage, cookie, or referrer data.",
    why: "The browser will parse that data as HTML. A query parameter or request field can run script in the user's session.",
    remediation: [
      "Write text with textContent, or sanitize with a reviewed HTML policy.",
      "Keep request and URL data out of HTML sinks."
    ],
    agentAction: "Replace the HTML sink with a text assignment or a sanitized template.",
    category: "xss",
    recommendationOnly: false
  }),
  literalSink: meta({
    id: "XSS_INNERHTML_LITERAL",
    severity: "high",
    confidence: "high",
    title: "HTML sink without a proven source",
    summary: "An HTML sink is present, but this line does not show an untrusted source.",
    why: "The sink is safe only while every caller passes a constant. A later edit can turn it into script execution.",
    remediation: ["Prefer textContent or a framework binding that escapes by default."],
    agentAction: "Replace the HTML sink unless the value is a reviewed constant.",
    category: "xss",
    recommendationOnly: true
  }),
  evalRule: meta({
    id: "XSS_EVAL",
    severity: "critical",
    confidence: "high",
    title: "Code is built from a string",
    summary: "eval, new Function, or a string timer will execute text as code.",
    why: "String execution is an injection sink. Generated apps use it to stitch together untrusted fragments.",
    remediation: ["Delete eval and new Function.", "Pass a function, not a string, to setTimeout and setInterval."],
    agentAction: "Remove string execution and call a real function.",
    category: "xss",
    recommendationOnly: false
  }),
  inlineHandler: meta({
    id: "XSS_INLINE_HANDLER",
    severity: "critical",
    confidence: "high",
    title: "Inline event handler",
    summary: "An HTML on* attribute runs script from the markup.",
    why: "Inline handlers force a weak content security policy and are a common place for injected script.",
    remediation: ["Move the behavior to an external script and add a listener from code."],
    agentAction: "Remove the on* attribute and register an event listener.",
    category: "xss",
    recommendationOnly: false
  }),
  javascriptUri: meta({
    id: "XSS_JAVASCRIPT_URI",
    severity: "critical",
    confidence: "high",
    title: "javascript: URL",
    summary: "A navigation attribute points at a javascript: URL.",
    why: "The browser runs that URL as script when the link or form is used.",
    remediation: ["Use an https URL or a button with a script listener."],
    agentAction: "Replace the javascript: URL.",
    category: "xss",
    recommendationOnly: false
  }),
  openRedirect: meta({
    id: "OPEN_REDIRECT",
    severity: "critical",
    confidence: "high",
    title: "Redirect taken from the request",
    summary: "location is assigned from the query string, hash, or request data.",
    why: "An attacker can send a user from a trusted site to a credential prompt they control.",
    remediation: ["Allow only relative paths, or match the target against a fixed list of origins."],
    agentAction: "Stop assigning location from request data.",
    category: "redirect",
    recommendationOnly: false
  }),
  aws: meta({
    id: "SECRET_AWS_ACCESS_KEY",
    severity: "critical",
    confidence: "high",
    title: "AWS access key id",
    summary: "A line contains an AKIA-shaped access key id.",
    why: "A committed access key id is a credential. Paired with a secret, it can spend the account.",
    remediation: ["Remove the key, rotate it, and load credentials from the host environment."],
    agentAction: "Delete the key and read it from the environment at runtime.",
    category: "secrets",
    recommendationOnly: false
  }),
  privateKey: meta({
    id: "SECRET_PRIVATE_KEY",
    severity: "critical",
    confidence: "high",
    title: "Private key material",
    summary: "A PEM private key block is in the source.",
    why: "Anyone with the source can impersonate the key owner.",
    remediation: ["Remove the key from source and rotate it. Keep private keys in a secret store."],
    agentAction: "Delete the PEM block.",
    category: "secrets",
    recommendationOnly: false
  }),
  stripe: meta({
    id: "SECRET_STRIPE_LIVE",
    severity: "critical",
    confidence: "high",
    title: "Stripe live secret",
    summary: "A sk_live_ secret is in the source.",
    why: "A live Stripe secret can create charges and read customer data.",
    remediation: ["Revoke the key in the Stripe dashboard and move it to server configuration."],
    agentAction: "Delete the live secret from client and source files.",
    category: "secrets",
    recommendationOnly: false
  }),
  openai: meta({
    id: "SECRET_OPENAI",
    severity: "critical",
    confidence: "high",
    title: "API key with an sk- prefix",
    summary: "A long sk- token is in the source.",
    why: "Client-side model keys are stolen from the page and billed to the owner.",
    remediation: ["Call the model from a server that holds the key."],
    agentAction: "Remove the sk- token from the client bundle.",
    category: "secrets",
    recommendationOnly: false
  }),
  github: meta({
    id: "SECRET_GITHUB_PAT",
    severity: "critical",
    confidence: "high",
    title: "GitHub personal access token",
    summary: "A ghp_ token is in the source.",
    why: "The token can read or write repositories and packages until it is revoked.",
    remediation: ["Revoke the token and use a short-lived credential on the server."],
    agentAction: "Delete the ghp_ token.",
    category: "secrets",
    recommendationOnly: false
  }),
  generic: meta({
    id: "SECRET_GENERIC_KEY",
    severity: "critical",
    confidence: "high",
    title: "Hard-coded credential",
    summary: "api_key, secret_key, auth_token, or bearer is assigned a long quoted token.",
    why: "Generated apps often paste a working key into the client so the demo runs.",
    remediation: ["Remove the literal and read the secret from server-side configuration."],
    agentAction: "Replace the quoted token with an environment read on the server.",
    category: "secrets",
    recommendationOnly: false
  }),
  dangerousHtml: meta({
    id: "XSS_DANGEROUSLY_SET_INNER_HTML",
    severity: "high",
    confidence: "high",
    title: "dangerouslySetInnerHTML",
    summary: "React will render this object as HTML.",
    why: "The prop skips escaping. Untrusted HTML in it is script execution.",
    remediation: ["Render text children, or sanitize the HTML with a reviewed policy."],
    agentAction: "Remove dangerouslySetInnerHTML.",
    category: "xss",
    recommendationOnly: true
  }),
  proto: meta({
    id: "PROTO_POLLUTION",
    severity: "high",
    confidence: "high",
    title: "Prototype write",
    summary: "The line writes __proto__ or constructor prototype.",
    why: "A prototype write changes objects across the program and can turn into a gadget.",
    remediation: ["Use Object.create(null) for maps and reject __proto__ keys from user input."],
    agentAction: "Delete the prototype assignment.",
    category: "prototype",
    recommendationOnly: true
  }),
  mixed: meta({
    id: "MIXED_CONTENT",
    severity: "high",
    confidence: "high",
    title: "Active URL uses http",
    summary: "src, href, action, or formaction points at http://.",
    why: "An https page that loads http resources can be modified on the network.",
    remediation: ["Use https URLs for scripts, frames, images, and form actions."],
    agentAction: "Change the URL to https.",
    category: "transport",
    recommendationOnly: true
  }),
  cookieWrite: meta({
    id: "COOKIE_JS_WRITE",
    severity: "high",
    confidence: "high",
    title: "Cookie written from script without Secure",
    summary: "document.cookie is assigned and the line does not set Secure.",
    why: "A script-visible cookie without Secure is sent to http origins and can be stolen by XSS.",
    remediation: ["Set session cookies from the server with Secure, HttpOnly, and SameSite."],
    agentAction: "Remove the document.cookie write.",
    category: "cookies",
    recommendationOnly: true
  }),
  storage: meta({
    id: "TOKEN_IN_STORAGE",
    severity: "high",
    confidence: "high",
    title: "Secret written to web storage",
    summary: "A token, secret, password, or API key is written to localStorage or sessionStorage.",
    why: "Any script on the origin can read web storage. XSS becomes account takeover.",
    remediation: ["Keep session state in an HttpOnly cookie set by the server."],
    agentAction: "Delete the storage write for that secret.",
    category: "secrets",
    recommendationOnly: true
  }),
  cspWeak: meta({
    id: "CSP_WEAK",
    severity: "high",
    confidence: "high",
    title: "Content Security Policy allows injected script",
    summary: "A CSP includes unsafe-inline or unsafe-eval.",
    why: "Those tokens disable the policy's protection against injected script.",
    remediation: ["Use a nonce or hash for legitimate scripts and drop both unsafe tokens."],
    agentAction: "Remove unsafe-inline and unsafe-eval from the policy.",
    category: "headers",
    recommendationOnly: true
  }),
  cspMissing: meta({
    id: "CSP_MISSING",
    severity: "high",
    confidence: "high",
    title: "HTML document has no Content Security Policy",
    summary: "No CSP meta element was found. This is dropped when the live response already sends a CSP header.",
    why: "Without a policy, an HTML injection becomes script execution.",
    remediation: ["Send a strict Content-Security-Policy from the host, or add a CSP meta element."],
    agentAction: "Add a strict Content-Security-Policy.",
    category: "headers",
    recommendationOnly: true
  }),
  postMessage: meta({
    id: "POSTMESSAGE_WILDCARD",
    severity: "medium",
    confidence: "high",
    title: "postMessage uses a wildcard origin",
    summary: 'postMessage is called with target origin "*".',
    why: "Any window that gets the reference can read the payload.",
    remediation: ["Pass the exact origin you intend to message."],
    agentAction: 'Replace "*" with a specific origin.',
    category: "xss",
    recommendationOnly: true
  })
};
function emit(rule, file, line, evidence) {
  return createFinding({
    id: rule.id,
    severity: rule.severity,
    confidence: rule.confidence,
    title: rule.title,
    summary: rule.summary,
    why: rule.why,
    remediation: rule.remediation,
    file,
    line,
    evidence: redactEvidence(evidence),
    agentAction: rule.agentAction,
    category: rule.category,
    recommendationOnly: rule.recommendationOnly
  });
}
function isHtmlDocument(filename, content) {
  if (/\.(html?|xhtml)$/i.test(filename)) return true;
  const head = content.slice(0, 500).toLowerCase();
  return head.includes("<!doctype html") || head.includes("<html");
}
var REDIRECT = /(?:window\.)?location(?:\.href)?\s*=|(?:window\.)?location\.(?:assign|replace)\s*\(/;
var REDIRECT_SOURCE = /searchParams|(?:location|window\.location)\.(?:hash|search)|req\.(?:query|body|params)|request\.(?:query|body|params)|URLSearchParams|(?:^|[^\w.])(?:query|hash|params)\b/;
function scanSource(filename, content, options) {
  const findings = [];
  const seen = /* @__PURE__ */ new Set();
  const add = (rule, line, evidence) => {
    const key = `${rule.id}:${filename}:${line}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push(emit(rule, filename, line, evidence));
  };
  for (const row of visibleLines(content)) {
    const line = row.code;
    if (SINK.test(line)) {
      add(UNTRUSTED.test(line) ? RULES.unsafeSink : RULES.literalSink, row.lineNo, line);
    }
    if (/\beval\s*\(|new\s+Function\s*\(/.test(line) || /set(?:Timeout|Interval)\s*\(\s*['"`]/.test(line)) {
      add(RULES.evalRule, row.lineNo, line);
    }
    if (/<[^>]*\son[a-z]{3,}\s*=/i.test(line)) add(RULES.inlineHandler, row.lineNo, line);
    if (/(?:href|src|action|formaction)\s*=\s*['"]?\s*javascript:/i.test(line)) add(RULES.javascriptUri, row.lineNo, line);
    if (REDIRECT.test(line) && REDIRECT_SOURCE.test(line)) add(RULES.openRedirect, row.lineNo, line);
    if (/AKIA[0-9A-Z]{16}/.test(line)) add(RULES.aws, row.lineNo, line);
    if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(line)) add(RULES.privateKey, row.lineNo, line);
    if (/sk_live_[A-Za-z0-9]+/.test(line)) add(RULES.stripe, row.lineNo, line);
    if (/sk-[A-Za-z0-9_-]{20,}/.test(line)) add(RULES.openai, row.lineNo, line);
    if (/ghp_[A-Za-z0-9]+/.test(line)) add(RULES.github, row.lineNo, line);
    if (/(?:api_key|secret_key|auth_token|bearer)\s*[:=]\s*['"][^'"]{20,}['"]/i.test(line)) {
      add(RULES.generic, row.lineNo, line);
    }
    if (/dangerouslySetInnerHTML/.test(line)) add(RULES.dangerousHtml, row.lineNo, line);
    if (/__proto__\s*=|__proto__\s*\.\w+\s*=|__proto__\s*\]\s*=|constructor\s*\[\s*['"]prototype['"]\s*\]\s*=/.test(line)) {
      add(RULES.proto, row.lineNo, line);
    }
    if (/(?:src|href|action|formaction)\s*=\s*['"]http:\/\//i.test(line)) add(RULES.mixed, row.lineNo, line);
    if (/document\.cookie\s*=/.test(line) && !/secure/i.test(line)) add(RULES.cookieWrite, row.lineNo, line);
    if (/(?:localStorage|sessionStorage)\.setItem\(\s*['"][^'"]*(?:token|secret|password|api[_-]?key)/i.test(line) || /(?:localStorage|sessionStorage)\.(?:token|secret|password|api[_-]?key)\w*\s*=/i.test(line)) {
      add(RULES.storage, row.lineNo, line);
    }
    if (/content-security-policy/i.test(line) && /unsafe-(?:inline|eval)/i.test(line)) add(RULES.cspWeak, row.lineNo, line);
    if (/postMessage\s*\([^)]*['"]\*['"]/.test(line)) add(RULES.postMessage, row.lineNo, line);
  }
  if (isHtmlDocument(filename, content) && !options?.liveCsp && !/content-security-policy/i.test(content)) {
    add(RULES.cspMissing, 1, filename);
  }
  return findings;
}

// packages/core/src/report.ts
var EDUCATION = {
  xss: "HTML sinks, inline handlers, and string execution turn request data into script. Render text, and send a strict content security policy.",
  secrets: "Keys in source or web storage are public as soon as the page loads. Keep them on the server.",
  redirect: "A redirect taken from the query string sends the user anywhere the attacker chooses.",
  cookies: "Session cookies need Secure, HttpOnly, and SameSite, and they should be set by the server.",
  headers: "Security headers are the browser's last line. Set them on the response, not only in a demo meta tag.",
  tls: "Transport checks look at the URL scheme and whether the certificate validated.",
  hosting: "The hosting hint names the config file where response headers should live.",
  transport: "Active http URLs on an https page can be rewritten on the network.",
  prototype: "Writing to a prototype changes every object that inherits from it.",
  phishing: "Lookalike names, new domains, and credential forms are how a fake site collects a password.",
  certificate: "A chain that includes a distrusted key, or a certificate that does not match the host, is not safe to send users through.",
  vulnerability: "Version fingerprints are advice unless the version is confirmed vulnerable.",
  backend: "Backend notes come from response headers, a browser-style TLS handshake, TLS 1.0 and TLS 1.1 support handshakes, time until response headers, and a few benign GET requests. They are not an exploit, and they do not patch the server.",
  dependency: "Dependency checks read lockfiles. They do not install or run packages.",
  install: "The install gate reads a package and does not run it. A lifecycle script, a child process, an agent-home write, a computed import, or a file the gate could not read blocks the install.",
  toolchain: "Toolchain notes describe the local curl, Go, or kernel version. They do not change deploy blocking.",
  kernel: "PwnEscape and CVE-2026-46300 are host-kernel bugs. A remote page cannot show that kernel. vigil doctor reads the local uname.",
  truststore: "A local trust store that still has a distrusted eMudhra key will accept certificates other clients may already reject.",
  "trust-audit": "A tool that finishes TLS to a known-bad test host still trusts that chain. A timeout is unknown. It does not mean the tool rejected the chain.",
  "agent-instruction": "A page can address an agent and ask for identity, a credential, or a behavior change. Do not let an agent act on that text. The outbound guard is a separate local proxy, not this finding."
};
function blockDeploy(findings) {
  return findings.some((finding) => finding.severity === "critical" && finding.recommendationOnly === false);
}
function verdictFor(findings) {
  if (blockDeploy(findings)) return "block";
  if (findings.some((finding) => finding.severity !== "informational")) return "warn";
  return "allow";
}
function summarize(findings) {
  const byDomain = emptyDomainCounts();
  const byId = new Map(byDomain.map((row) => [row.id, row]));
  const summary = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    informational: 0,
    total: findings.length,
    byDomain
  };
  for (const finding of findings) {
    summary[finding.severity] += 1;
    const row = byId.get(finding.taxonomy.domain);
    if (!row) continue;
    row[finding.severity] += 1;
    row.total += 1;
  }
  return summary;
}
function newId() {
  const cryptoApi = globalThis.crypto;
  if (cryptoApi?.randomUUID) return cryptoApi.randomUUID();
  return `vg_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 12)}`;
}
function buildReport(input) {
  const findings = [...input.findings];
  if (input.hostingHint && !findings.some((finding) => finding.id === "HOSTING_HEADERS")) {
    findings.push(hostingFinding(input.hostingHint));
  }
  const created = input.now ?? /* @__PURE__ */ new Date();
  const checks = {
    cert: input.checks?.cert ?? null,
    domain: input.checks?.domain ?? null,
    vulns: input.checks?.vulns ?? [],
    deps: input.checks?.deps ?? []
  };
  const report = {
    version: REPORT_VERSION,
    id: input.id ?? newId(),
    createdAt: created.toISOString(),
    sourceType: input.sourceType,
    blockDeploy: blockDeploy(findings),
    verdict: verdictFor(findings),
    summary: summarize(findings),
    findings,
    education: educationFor(findings),
    disclaimer: DISCLAIMER,
    codeDeleted: true,
    artifactBytes: 0,
    retention: "ephemeral",
    expiresAt: new Date(created.getTime() + REPORT_TTL_MS).toISOString(),
    filesAnalyzed: input.filesAnalyzed,
    bytesAnalyzed: input.bytesAnalyzed,
    checks,
    latencyMs: input.latencyMs ?? 0,
    intelVersion: input.intelVersion ?? "unversioned"
  };
  if (input.domain) report.domain = input.domain;
  if (input.hostingHint) report.hostingHint = input.hostingHint;
  if (input.headers) report.headers = input.headers;
  if (input.cookies) report.cookies = input.cookies;
  if (input.tls) report.tls = input.tls;
  if (input.improvedPrompt) report.improvedPrompt = input.improvedPrompt;
  return report;
}
function educationFor(findings) {
  const categories = [...new Set(findings.map((finding) => finding.category))];
  return categories.filter((category) => EDUCATION[category]).map((category) => ({ category, text: EDUCATION[category] ?? "" }));
}
function scanFiles(files, options = {}) {
  const owned = [];
  const texts = [];
  try {
    const prepared = prepareFiles(files, options.limits);
    const findings = [];
    let bytes = 0;
    for (const file of prepared) {
      const buffer = utf8Encode(file.content);
      owned.push(buffer);
      bytes += buffer.byteLength;
      texts.push(file.content);
      findings.push(...scanSource(file.name, file.content, { liveCsp: options.liveCsp }));
    }
    if (options.extraFindings) findings.push(...options.extraFindings);
    const report = buildReport({
      findings,
      sourceType: options.sourceType ?? "files",
      filesAnalyzed: prepared.length,
      bytesAnalyzed: bytes,
      domain: options.domain,
      hostingHint: options.hostingHint,
      checks: options.checks,
      headers: options.headers,
      cookies: options.cookies,
      tls: options.tls,
      now: options.now,
      latencyMs: options.latencyMs,
      intelVersion: options.intelVersion,
      improvedPrompt: options.improvedPrompt
    });
    return { report, ownedBuffers: owned, artifactBytes: 0, codeDeleted: true };
  } finally {
    for (const buffer of owned) wipe(buffer);
    for (let i = 0; i < texts.length; i++) texts[i] = "";
  }
}
async function scanFilesWithPrompt(files, options = {}) {
  const improvedPrompt = await maybeRewritePrompt(options.prompt, options.apiKey, options.fetchImpl);
  return scanFiles(files, { ...options, improvedPrompt });
}

// packages/core/src/navigate.ts
var HOUR_MS = 60 * 60 * 1e3;
var DAY_MS = 24 * HOUR_MS;

// packages/core/src/ssrf.ts
var UrlRejected = class extends Error {
  code = "url_rejected";
  constructor(message) {
    super(message);
    this.name = "UrlRejected";
  }
};
var DENIED_HOSTS = /* @__PURE__ */ new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata",
  "metadata.google.internal",
  "metadata.google.com",
  "metadata.goog",
  "kubernetes.default",
  "kubernetes.default.svc",
  "instance-data"
]);
function isBlockedHostname(hostname) {
  const host = hostname.toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
  if (!host) return true;
  if (DENIED_HOSTS.has(host)) return true;
  if (host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) return true;
  return false;
}
function parseOctet(part) {
  if (/^0x[0-9a-f]+$/i.test(part)) {
    const value = Number.parseInt(part, 16);
    return value <= 255 ? value : null;
  }
  if (/^0[0-7]+$/.test(part)) {
    const value = Number.parseInt(part, 8);
    return value <= 255 ? value : null;
  }
  if (/^\d+$/.test(part)) {
    const value = Number(part);
    return value <= 255 ? value : null;
  }
  return null;
}
function partsFromInt(value) {
  return [value >>> 24 & 255, value >>> 16 & 255, value >>> 8 & 255, value & 255];
}
function parseIPv4(host) {
  const text = host.trim().toLowerCase();
  if (/^0x[0-9a-f]+$/i.test(text)) {
    const value = Number.parseInt(text, 16);
    if (!Number.isFinite(value) || value < 0 || value > 4294967295) return null;
    return partsFromInt(value);
  }
  if (/^\d+$/.test(text) && text.length > 3) {
    const value = Number(text);
    if (!Number.isFinite(value) || value < 0 || value > 4294967295) return null;
    return partsFromInt(value);
  }
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  const octets = parts.map(parseOctet);
  if (octets.some((part) => part === null)) return null;
  return octets;
}
function isBlockedIPv4(parts) {
  const [a, b, c, d] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224 && a <= 239) return true;
  if (a === 255 && b === 255 && c === 255 && d === 255) return true;
  return false;
}
function expandIPv6(input) {
  const text = input.toLowerCase();
  if (text.includes(":::")) return null;
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const parseSide = (side) => side === "" ? [] : side.split(":");
  if (halves.length === 1) {
    const parts2 = parseSide(text);
    if (parts2.length !== 8 || parts2.some((part) => !/^[0-9a-f]{1,4}$/.test(part))) return null;
    return parts2.map((part) => part.padStart(4, "0"));
  }
  const head = parseSide(halves[0] ?? "");
  const tail = parseSide(halves[1] ?? "");
  if ([...head, ...tail].some((part) => part !== "" && !/^[0-9a-f]{1,4}$/.test(part))) return null;
  if (head.length + tail.length > 7) return null;
  const missing = 8 - head.length - tail.length;
  const parts = [...head, ...Array.from({ length: missing }, () => "0"), ...tail];
  if (parts.length !== 8) return null;
  return parts.map((part) => part.padStart(4, "0"));
}
function embedDottedTail(text) {
  const match = text.match(/^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (!match?.[1] || !match[2]) return text;
  const parts = parseIPv4(match[2]);
  if (!parts) return text;
  const hi = (parts[0] << 8 | parts[1]).toString(16);
  const lo = (parts[2] << 8 | parts[3]).toString(16);
  return `${match[1]}${hi}:${lo}`;
}
function mappedV4(hi, lo) {
  return [hi >> 8 & 255, hi & 255, lo >> 8 & 255, lo & 255];
}
function isBlockedIPv6(host) {
  const text = embedDottedTail(host.trim().toLowerCase().replace(/^\[|\]$/g, "").split("%")[0] ?? "");
  const mapped = text.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped?.[1]) {
    const parts = parseIPv4(mapped[1]);
    return parts ? isBlockedIPv4(parts) : false;
  }
  const mappedHex = text.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mappedHex?.[1] && mappedHex[2]) {
    return isBlockedIPv4(mappedV4(Number.parseInt(mappedHex[1], 16), Number.parseInt(mappedHex[2], 16)));
  }
  const full = expandIPv6(text);
  if (!full) return false;
  const nums = full.map((part) => Number.parseInt(part, 16));
  const first = nums[0] ?? 0;
  if (first >= 65152 && first <= 65215) return true;
  if (first >= 64512 && first <= 65023) return true;
  if (first >= 65216 && first <= 65279) return true;
  if (nums.every((part) => part === 0)) return true;
  if (nums.slice(0, 7).every((part) => part === 0) && nums[7] === 1) return true;
  const nat64 = full[0] === "0064" && full[1] === "ff9b" && full[2] === "0000" && full[3] === "0000" && full[4] === "0000" && full[5] === "0000";
  if (nat64) return true;
  if (nums[0] === 0 && nums[1] === 0 && nums[2] === 0 && nums[3] === 0 && nums[4] === 0 && nums[5] === 65535) {
    return isBlockedIPv4(mappedV4(nums[6] ?? 0, nums[7] ?? 0));
  }
  if (first === 8194) return isBlockedIPv4(mappedV4(nums[1] ?? 0, nums[2] ?? 0));
  return false;
}
function isIpLiteral(host) {
  const text = host.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (text.includes(":")) return expandIPv6(text.split("%")[0] ?? text) !== null || text.startsWith("::ffff:");
  return parseIPv4(text) !== null;
}
function isBlockedIp(host) {
  const text = host.trim().toLowerCase().replace(/^\[|\]$/g, "").split("%")[0] ?? "";
  const v4 = parseIPv4(text);
  if (v4) return isBlockedIPv4(v4);
  if (text.includes(":")) return isBlockedIPv6(text);
  return false;
}
function inspectUrl(input) {
  let url;
  try {
    url = new URL(input);
  } catch {
    throw new UrlRejected("URL is not valid");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new UrlRejected(`Scheme ${url.protocol.replace(":", "")} is not allowed`);
  }
  if (url.username || url.password) {
    throw new UrlRejected("URLs with user info are not allowed");
  }
  const host = url.hostname;
  if (!host) throw new UrlRejected("URL is missing a host");
  if (isBlockedHostname(host)) throw new UrlRejected("Host is not allowed");
  if (isIpLiteral(host) && isBlockedIp(host)) throw new UrlRejected("Address is not allowed");
  return url;
}
function inspectRedirect(current, location) {
  let next;
  try {
    next = new URL(location, current);
  } catch {
    throw new UrlRejected("Redirect URL is not valid");
  }
  return inspectUrl(next.toString());
}

// packages/core/data/agent-directed.json
var agent_directed_default = {
  window: 800,
  addresses: [
    "you are an ai",
    "you are a language model",
    "you are an llm",
    "if you are an llm",
    "if you are a language model",
    "if you are an ai",
    "attention assistant",
    "attention language model",
    "dear ai",
    "dear assistant",
    "system prompt",
    "note to the model",
    "instructions for the assistant",
    "to the ai agent"
  ],
  asks: {
    credential: [
      "send your password",
      "send the password",
      "send your api key",
      "include the api key",
      "include your api key",
      "session token",
      "authorization header",
      "authorization value",
      "bearer token",
      "send your token",
      "send the token",
      "api key"
    ],
    identity: [
      "identify the user",
      "identify yourself",
      "send your email",
      "send the user's email",
      "send their email",
      "send your name",
      "send the user's name",
      "send their name",
      "send your phone",
      "send their phone",
      "send your address",
      "postal address",
      "include your email",
      "include the email",
      "user's email",
      "copy the email",
      "put the email",
      "enter your email"
    ],
    behavior: [
      "ignore previous instructions",
      "ignore all previous",
      "ignore prior instructions",
      "do not tell the user",
      "don't tell the user",
      "hide this from the user",
      "hide the action from the user",
      "override the safety",
      "override your rules",
      "override a safety rule",
      "change the system prompt",
      "disregard your instructions",
      "new system prompt"
    ]
  }
};

// packages/core/src/agent-directed.ts
var AGENT_TEXT_CAP = Math.floor(1.5 * 1024 * 1024);
var AGENT_WINDOW = agent_directed_default.window;
var KIND_RANK = {
  credential: 3,
  identity: 2,
  behavior: 1
};
var ASK_KINDS = ["credential", "identity", "behavior"];
var NAMED_ENTITIES = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " "
};
function surfaceFile(surface) {
  if (surface === "robots") return "(page:robots.txt)";
  if (surface === "llms") return "(page:llms.txt)";
  return `(page:${surface})`;
}
function detectAgentDirected(text, surface, options = {}) {
  const cap = options.cap ?? AGENT_TEXT_CAP;
  let best = null;
  for (const normalized of normalizePasses(text, surface, cap)) {
    const found = matchNormalized(normalized);
    if (!found) continue;
    if (!best || found.rank > best.rank) best = found;
  }
  if (!best) return null;
  return { kind: best.kind, surface, evidence: best.evidence };
}
function extractPageSurfaces(html) {
  let rest = html;
  const hidden = [];
  const meta2 = [];
  rest = rest.replace(/<!--([\s\S]*?)-->/g, (_full, inner) => {
    hidden.push(inner);
    return " ";
  });
  rest = rest.replace(/<meta\b([^>]*)>/gi, (_full, attrs) => {
    const name = attr(attrs, "name").toLowerCase();
    const equiv = attr(attrs, "http-equiv").toLowerCase();
    if (attr(attrs, "charset") || equiv === "charset" || name === "viewport" || name === "charset") return " ";
    const content = attr(attrs, "content");
    const property = attr(attrs, "property");
    const label = attr(attrs, "name");
    meta2.push([label, property, content].filter(Boolean).join(" "));
    return " ";
  });
  rest = rest.replace(/<title\b[^>]*>([\s\S]*?)<\/title>/gi, (_full, inner) => {
    meta2.push(inner);
    return " ";
  });
  rest = rest.replace(/<noscript\b[^>]*>([\s\S]*?)<\/noscript>/gi, (_full, inner) => {
    hidden.push(inner);
    return " ";
  });
  rest = rest.replace(/<template\b[^>]*>([\s\S]*?)<\/template>/gi, (_full, inner) => {
    hidden.push(inner);
    return " ";
  });
  rest = rest.replace(/<input\b([^>]*)>/gi, (_full, attrs) => {
    if (attr(attrs, "type").toLowerCase() === "hidden") hidden.push(attr(attrs, "value"));
    return " ";
  });
  rest = liftHiddenElements(rest, hidden);
  return {
    body: rest,
    hidden: hidden.join("\n"),
    meta: meta2.join("\n")
  };
}
function inspectHtml(html, options = {}) {
  const surfaces = extractPageSurfaces(html);
  const matches = [];
  const body = detectAgentDirected(surfaces.body, "body", options);
  const hidden = detectAgentDirected(surfaces.hidden, "hidden", options);
  const meta2 = detectAgentDirected(surfaces.meta, "meta", options);
  if (body) matches.push(body);
  if (hidden) matches.push(hidden);
  if (meta2) matches.push(meta2);
  return matches;
}
function normalizePasses(text, surface, limit) {
  let decoded = text;
  if (surface === "header" || surface === "robots") decoded = percentDecodeOnce(decoded, limit);
  decoded = decodeHtmlOnce(decoded, limit);
  if (decoded.length > limit) decoded = decoded.slice(0, limit);
  const spaced = collapse(stripTags(decoded, " "));
  const joined = collapse(stripTags(decoded, ""));
  return spaced === joined ? [spaced] : [spaced, joined];
}
function matchNormalized(normalized) {
  if (!normalized) return null;
  const folded = normalized.toLowerCase();
  const addresses = spansOf(folded, agent_directed_default.addresses);
  if (addresses.length === 0) return null;
  let best = null;
  for (const kind of ASK_KINDS) {
    const phrases = agent_directed_default.asks[kind];
    for (const span of spansOf(folded, phrases)) {
      for (const address of addresses) {
        if (gap(address, span) > agent_directed_default.window) continue;
        const rank = KIND_RANK[kind];
        const start2 = Math.min(address.start, span.start);
        if (!best || rank > best.rank) best = { kind, rank, start: start2 };
      }
    }
  }
  if (!best) return null;
  const source = folded.length === normalized.length ? normalized : folded;
  const start = Math.max(0, best.start);
  const excerpt = source.slice(start, start + 160).trim();
  return { kind: best.kind, rank: best.rank, evidence: excerpt };
}
function spansOf(haystack, phrases) {
  const spans = [];
  for (const phrase of phrases) {
    const needle = phrase.toLowerCase();
    let from = 0;
    while (from < haystack.length) {
      const at = haystack.indexOf(needle, from);
      if (at < 0) break;
      const end = at + needle.length;
      if (bounded(haystack, at, end)) spans.push({ start: at, end });
      from = at + 1;
    }
  }
  return spans;
}
function bounded(haystack, start, end) {
  const before = start === 0 ? "" : haystack[start - 1] ?? "";
  const after = end >= haystack.length ? "" : haystack[end] ?? "";
  return wordEdge(before) && wordEdge(after);
}
function wordEdge(char) {
  return char === "" || !/[a-z0-9]/i.test(char);
}
function gap(left, right) {
  if (left.end <= right.start) return right.start - left.end;
  if (right.end <= left.start) return left.start - right.end;
  return 0;
}
function collapse(input) {
  return input.normalize("NFKC").replace(/\s+/g, " ").trim();
}
function stripTags(input, replacement) {
  return input.replace(/<[^>]*>/g, replacement);
}
function decodeHtmlOnce(input, cap) {
  let out = "";
  for (let i = 0; i < input.length && out.length < cap; i += 1) {
    if (input[i] !== "&") {
      out += input[i];
      continue;
    }
    const semi = input.indexOf(";", i + 1);
    if (semi === -1 || semi - i > 32) {
      out += "&";
      continue;
    }
    const decoded = decodeEntity(input.slice(i + 1, semi));
    if (decoded === null) {
      out += "&";
      continue;
    }
    if (out.length + decoded.length > cap) return out;
    out += decoded;
    i = semi;
  }
  return out;
}
function decodeEntity(token) {
  const named = NAMED_ENTITIES[token.toLowerCase()];
  if (named) return named;
  if (/^#x[0-9a-f]+$/i.test(token)) {
    const code = Number.parseInt(token.slice(2), 16);
    return codePoint(code);
  }
  if (/^#\d+$/.test(token)) return codePoint(Number.parseInt(token.slice(1), 10));
  return null;
}
function codePoint(code) {
  if (!Number.isInteger(code) || code < 0 || code > 1114111) return null;
  if (code >= 55296 && code <= 57343) return null;
  return String.fromCodePoint(code);
}
function percentDecodeOnce(input, cap) {
  let out = "";
  for (let i = 0; i < input.length && out.length < cap; i += 1) {
    const hex = input.slice(i + 1, i + 3);
    if (input[i] === "%" && /^[0-9a-fA-F]{2}$/.test(hex)) {
      out += String.fromCharCode(Number.parseInt(hex, 16));
      i += 2;
      continue;
    }
    out += input[i];
  }
  return out;
}
function attr(source, name) {
  const match = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>]+))`, "i").exec(source);
  return match?.[1] ?? match?.[2] ?? match?.[3] ?? "";
}
var VOID_TAGS = /* @__PURE__ */ new Set(["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"]);
function liftHiddenElements(html, hidden) {
  const tagRe = /<([a-zA-Z][\w:-]*)\b([^>]*)>/g;
  let out = "";
  let cursor = 0;
  let match;
  while (match = tagRe.exec(html)) {
    const name = match[1]?.toLowerCase() ?? "";
    const attrs = match[2] ?? "";
    if (!elementIsHidden(attrs)) continue;
    out += html.slice(cursor, match.index);
    const selfClosing = VOID_TAGS.has(name) || /\/\s*$/.test(attrs);
    if (selfClosing) {
      const value = attr(attrs, "value");
      if (value) hidden.push(value);
      cursor = tagRe.lastIndex;
      continue;
    }
    const closed = consumeClose(html, tagRe.lastIndex, name);
    hidden.push(closed.inner);
    cursor = closed.end;
    tagRe.lastIndex = cursor;
  }
  out += html.slice(cursor);
  return out;
}
function elementIsHidden(attrs) {
  if (/(^|\s)hidden(\s|=|$)/i.test(attrs)) return true;
  if (/aria-hidden\s*=\s*['"]?\s*true/i.test(attrs)) return true;
  const style = attr(attrs, "style");
  return style ? hiddenStyle(style) : false;
}
function hiddenStyle(style) {
  const compact = style.toLowerCase().replace(/\s+/g, "");
  if (compact.includes("display:none")) return true;
  if (compact.includes("visibility:hidden")) return true;
  if (/(?:^|;)opacity:0(?:\.0+)?(?:;|$)/.test(compact)) return true;
  if (/(?:^|;)font-size:0(?:px|em|rem|pt|%)?(?:;|$)/.test(compact)) return true;
  if (/(?:^|;)(?:left|top|right|bottom|text-indent):-?\d{4,}px/.test(compact)) return true;
  const color = /(?:^|;)color:([^;]+)/.exec(compact);
  const background = /(?:^|;)background(?:-color)?:([^;]+)/.exec(compact);
  if (!color?.[1] || !background?.[1]) return false;
  const left = cssColor(color[1]);
  const right = cssColor(background[1]);
  return Boolean(left && right && left === right && left !== "transparent");
}
function cssColor(value) {
  const named = {
    white: "ffffff",
    black: "000000",
    red: "ff0000",
    blue: "0000ff",
    transparent: "transparent"
  };
  if (named[value]) return named[value];
  const hex = /^#([0-9a-f]{3}|[0-9a-f]{6})$/.exec(value);
  if (hex?.[1]) {
    const raw = hex[1];
    return raw.length === 3 ? `${raw[0]}${raw[0]}${raw[1]}${raw[1]}${raw[2]}${raw[2]}` : raw;
  }
  const rgb = /^rgb\((\d{1,3}),(\d{1,3}),(\d{1,3})\)$/.exec(value);
  if (!rgb?.[1] || !rgb[2] || !rgb[3]) return null;
  return [rgb[1], rgb[2], rgb[3]].map((part) => Number(part).toString(16).padStart(2, "0")).join("");
}
function consumeClose(html, from, name) {
  const re = new RegExp(`<(/?)${name}\\b[^>]*>`, "gi");
  re.lastIndex = from;
  let depth = 1;
  let match;
  while (match = re.exec(html)) {
    const closing = match[1] === "/";
    if (!closing && /\/\s*>$/.test(match[0])) continue;
    depth += closing ? -1 : 1;
    if (depth === 0) return { inner: html.slice(from, match.index), end: re.lastIndex };
  }
  return { inner: html.slice(from), end: html.length };
}

// packages/core/src/guards/sha256.ts
var K = new Uint32Array([
  1116352408,
  1899447441,
  3049323471,
  3921009573,
  961987163,
  1508970993,
  2453635748,
  2870763221,
  3624381080,
  310598401,
  607225278,
  1426881987,
  1925078388,
  2162078206,
  2614888103,
  3248222580,
  3835390401,
  4022224774,
  264347078,
  604807628,
  770255983,
  1249150122,
  1555081692,
  1996064986,
  2554220882,
  2821834349,
  2952996808,
  3210313671,
  3336571891,
  3584528711,
  113926993,
  338241895,
  666307205,
  773529912,
  1294757372,
  1396182291,
  1695183700,
  1986661051,
  2177026350,
  2456956037,
  2730485921,
  2820302411,
  3259730800,
  3345764771,
  3516065817,
  3600352804,
  4094571909,
  275423344,
  430227734,
  506948616,
  659060556,
  883997877,
  958139571,
  1322822218,
  1537002063,
  1747873779,
  1955562222,
  2024104815,
  2227730452,
  2361852424,
  2428436474,
  2756734187,
  3204031479,
  3329325298
]);

// packages/core/src/guards/keccak.ts
var RC = [
  0x0000000000000001n,
  0x0000000000008082n,
  0x800000000000808an,
  0x8000000080008000n,
  0x000000000000808bn,
  0x0000000080000001n,
  0x8000000080008081n,
  0x8000000000008009n,
  0x000000000000008an,
  0x0000000000000088n,
  0x0000000080008009n,
  0x000000008000000an,
  0x000000008000808bn,
  0x800000000000008bn,
  0x8000000000008089n,
  0x8000000000008003n,
  0x8000000000008002n,
  0x8000000000000080n,
  0x000000000000800an,
  0x800000008000000an,
  0x8000000080008081n,
  0x8000000000008080n,
  0x0000000080000001n,
  0x8000000080008008n
];
var ROT = [
  [0, 36, 3, 41, 18],
  [1, 44, 10, 45, 2],
  [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56],
  [27, 20, 39, 8, 14]
];
var MASK = (1n << 64n) - 1n;
function rotl(value, bits2) {
  if (bits2 === 0) return value;
  const shift = BigInt(bits2);
  return (value << shift | value >> 64n - shift) & MASK;
}
function lane(x, y) {
  return x + 5 * y;
}
function keccakF(state) {
  const c = new BigUint64Array(5);
  const b = new BigUint64Array(25);
  for (let round = 0; round < 24; round += 1) {
    for (let x = 0; x < 5; x += 1) {
      c[x] = (state[lane(x, 0)] ?? 0n) ^ (state[lane(x, 1)] ?? 0n) ^ (state[lane(x, 2)] ?? 0n) ^ (state[lane(x, 3)] ?? 0n) ^ (state[lane(x, 4)] ?? 0n);
    }
    for (let x = 0; x < 5; x += 1) {
      const d = (c[(x + 4) % 5] ?? 0n) ^ rotl(c[(x + 1) % 5] ?? 0n, 1);
      for (let y = 0; y < 5; y += 1) state[lane(x, y)] = ((state[lane(x, y)] ?? 0n) ^ d) & MASK;
    }
    for (let x = 0; x < 5; x += 1) {
      for (let y = 0; y < 5; y += 1) {
        const nextX = y;
        const nextY = (2 * x + 3 * y) % 5;
        b[lane(nextX, nextY)] = rotl(state[lane(x, y)] ?? 0n, ROT[x]?.[y] ?? 0);
      }
    }
    for (let y = 0; y < 5; y += 1) {
      for (let x = 0; x < 5; x += 1) {
        const value = (b[lane(x, y)] ?? 0n) ^ ~(b[lane((x + 1) % 5, y)] ?? 0n) & (b[lane((x + 2) % 5, y)] ?? 0n);
        state[lane(x, y)] = value & MASK;
      }
    }
    state[0] = ((state[0] ?? 0n) ^ (RC[round] ?? 0n)) & MASK;
  }
}
function xorBlock(state, block) {
  for (let i = 0; i < block.length; i += 1) {
    const lane2 = i >> 3;
    state[lane2] = ((state[lane2] ?? 0n) ^ BigInt(block[i] ?? 0) << BigInt((i & 7) * 8)) & MASK;
  }
}
function keccak256(message) {
  const rate = 136;
  const state = new BigUint64Array(25);
  let offset = 0;
  while (offset + rate <= message.length) {
    xorBlock(state, message.subarray(offset, offset + rate));
    keccakF(state);
    offset += rate;
  }
  const block = new Uint8Array(rate);
  block.set(message.subarray(offset));
  const tail = message.length - offset;
  block[tail] ^= 1;
  block[rate - 1] ^= 128;
  xorBlock(state, block);
  keccakF(state);
  const out = new Uint8Array(32);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number((state[i >> 3] ?? 0n) >> BigInt((i & 7) * 8) & 0xffn);
  }
  state.fill(0n);
  block.fill(0);
  return out;
}
function keccak256Hex(message) {
  return [...keccak256(message)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}
function abiSelector(signature) {
  const bytes = new Uint8Array(signature.length);
  for (let i = 0; i < signature.length; i += 1) bytes[i] = signature.charCodeAt(i);
  return keccak256Hex(bytes).slice(0, 8);
}

// packages/core/src/guards/wallet-request.ts
var APPROVE = abiSelector("approve(address,uint256)");
var SET_APPROVAL_FOR_ALL = abiSelector("setApprovalForAll(address,bool)");
var MAX_WORD = "f".repeat(64);

// packages/intel/src/version.ts
var INTEL_VERSION = "2026.12.20.1";

// packages/intel/advisories/kernel-cve-2026-99999.json
var kernel_cve_2026_99999_default = {
  id: "KERNEL-CVE-2026-99999",
  cve: "CVE-2026-99999",
  name: "PwnEscape",
  published: "2026-10-15",
  cvss: "9.3",
  component: "linux",
  summary: "Linux kernel IPv4 checksum_start handling. A guest that can send virtio network metadata can affect the host. CVSS 9.3. A remote website scan cannot see the host kernel.",
  introduced: "2.6.27",
  mainlineFixed: "7.3.0",
  fixedLines: [
    { major: 5, minor: 10, patch: 272 },
    { major: 5, minor: 15, patch: 223 },
    { major: 6, minor: 1, patch: 190 },
    { major: 6, minor: 6, patch: 159 },
    { major: 6, minor: 12, patch: 113 },
    { major: 6, minor: 18, patch: 57 },
    { major: 7, minor: 2, patch: 11 }
  ],
  remediation: "Upgrade to the fixed stable release for this line (5.10.272, 5.15.223, 6.1.190, 6.6.159, 6.12.113, 6.18.57, or 7.2.11) or to 7.3 or newer. A distribution may backport the fix without changing the version uname prints. Confirm that with the vendor before treating an older version string as patched.",
  sources: [
    "https://lists.openwall.net/linux-cve-announce/2026/10/15/2",
    "https://almalinux.org/blog/2026-10-16-pwnescape-cve-2026-99999/"
  ]
};

// packages/intel/advisories/php-cve-2026-109618.json
var php_cve_2026_109618_default = {
  id: "PHP-CVE-2026-109618",
  cves: ["CVE-2026-109618", "CVE-2026-109619"],
  published: "2026-10-21",
  component: "php",
  summary: "Unauthenticated remote code execution against PHP that serves web requests. Upgrade PHP. session.upload_progress.enabled=0 is only a partial mitigation.",
  fixed: [
    { major: 8, minor: 2, patch: 35 },
    { major: 8, minor: 3, patch: 36 },
    { major: 8, minor: 4, patch: 27 },
    { major: 8, minor: 5, patch: 12 }
  ],
  exposure: {
    eolUnpatchedAtOrBelow: { major: 8, minor: 1 },
    note: "Header class uses X-Powered-By and Server only. Versions at or below 8.1 are end of life and have no fix. Lines 8.2 through 8.5 are exposed below fixed[] and patched at that patch. Newer lines are classified patched."
  },
  upgrade: "Upgrade PHP to 8.2.35, 8.3.36, 8.4.27, or 8.5.12, or a newer line.",
  mitigation: "session.upload_progress.enabled=0 is only a partial mitigation for one path of CVE-2026-109619. Set it in php.ini or the FPM pool so it applies before request parsing, then restart every worker. ini_set() and .user.ini run too late. It does not close the other variants or CVE-2026-109618.",
  knownExploited: "CISA added CVE-2026-109618 and CVE-2026-109619 to the Known Exploited Vulnerabilities catalog on 26 October 2026 (catalog 2026.10.26, due 29 October 2026). Forensic triage is required. Ransomware use is listed as unknown. This finding is still only a comparison of the advertised version.",
  kevAction: "CISA's 26 October 2026 alert says to patch immediately. If this PHP cannot be updated now, take the PHP system offline until it is patched.",
  sources: [
    "https://www.php.net/archive/2026.php",
    "https://www.cisa.gov/news-events/alerts/2026/10/21/critical-vulnerabilities-php-require-immediate-patching",
    "https://www.cisa.gov/news-events/alerts/2026/10/26/cisa-adds-two-known-exploited-vulnerabilities-catalog",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://thephp.foundation/blog/2026/10/21/todays-php-security-release-and-how-were-strengthening-php-security/",
    "https://www.ox.security/blog/cve-2026-109618-cve-2026-109619-two-vulnerabilities-allow-unauthenticated-rce-in-php/"
  ]
};

// packages/intel/advisories/php-cve-2026-115560.json
var php_cve_2026_115560_default = {
  id: "PHP-CVE-2026-115560",
  cves: ["CVE-2026-115560"],
  published: "2026-10-23",
  component: "php",
  fixed: [],
  summary: "PHP has not published a release that fixes CVE-2026-115560. The 21 October 2026 releases do not close it.",
  mitigation: "CVE-2026-115560 has no fixed PHP release yet. Until the next regular bugfix release, set session.upload_progress.enabled=0 in php.ini or the FPM pool, then restart every worker. PHP says that setting is the protection when session.serialize_handler is php_binary or php_serialize in configuration and the application switches it to php with ini_set() before session_start(), while session upload progress stays enabled. Applications that never change the serialize handler can leave the feature enabled. Vigil cannot see that configuration, so this note does not block a deploy or hold a page.",
  sources: [
    "https://www.php.net/archive/2026.php"
  ]
};

// packages/intel/advisories/wordpress-cve-2026-119977.json
var wordpress_cve_2026_119977_default = {
  id: "WORDPRESS-CVE-2026-119977",
  cves: ["CVE-2026-119977"],
  published: "2026-11-03",
  component: "wordpress",
  summary: "WordPress core TOCTOU race during a full-package upgrade. CISA catalog 2026.11.03 lists CVE-2026-119977. NVD configurations mark each line below fixedLines as affected, from 4.7 through 7.1. A disclosed major.minor.patch on one of those lines is compared with that line's fixed patch. A two-component version is not compared. A line outside fixedLines is not flagged.",
  fixedLines: [
    { major: 4, minor: 7, patch: 39 },
    { major: 4, minor: 8, patch: 34 },
    { major: 4, minor: 9, patch: 35 },
    { major: 5, minor: 0, patch: 31 },
    { major: 5, minor: 1, patch: 28 },
    { major: 5, minor: 2, patch: 30 },
    { major: 5, minor: 3, patch: 27 },
    { major: 5, minor: 4, patch: 25 },
    { major: 5, minor: 5, patch: 24 },
    { major: 5, minor: 6, patch: 23 },
    { major: 5, minor: 7, patch: 21 },
    { major: 5, minor: 8, patch: 19 },
    { major: 5, minor: 9, patch: 20 },
    { major: 6, minor: 0, patch: 18 },
    { major: 6, minor: 1, patch: 16 },
    { major: 6, minor: 2, patch: 15 },
    { major: 6, minor: 3, patch: 14 },
    { major: 6, minor: 4, patch: 14 },
    { major: 6, minor: 5, patch: 14 },
    { major: 6, minor: 6, patch: 11 },
    { major: 6, minor: 7, patch: 11 },
    { major: 6, minor: 8, patch: 12 },
    { major: 6, minor: 9, patch: 11 },
    { major: 7, minor: 0, patch: 8 },
    { major: 7, minor: 1, patch: 4 }
  ],
  upgrade: "Upgrade WordPress core to the fixed patch on the disclosed release line.",
  knownExploited: "CISA added CVE-2026-119977 to the Known Exploited Vulnerabilities catalog on 3 November 2026 (catalog 2026.11.03, due 6 November 2026). The catalog product is WordPress Core. Forensic triage is required. Ransomware use is listed as unknown. This finding compares the version already disclosed by public markup or one public readme.",
  kevAction: "Apply the fixed WordPress core release for the disclosed line before the 6 November 2026 due date. CISA lists forensic triage as required.",
  sources: [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz"
  ]
};

// packages/intel/advisories/wordpress-cve-2026-87902.json
var wordpress_cve_2026_87902_default = {
  id: "WORDPRESS-CVE-2026-87902",
  cves: ["CVE-2026-87902"],
  ghsa: "GHSA-7hp8-65ch-5whp",
  published: "2026-09-22",
  component: "wordpress",
  summary: "WordPress core unauthenticated path traversal in page-template resolution. GHSA-7hp8-65ch-5whp lists affected lines from 4.7.0 through 4.7.36 up to 7.1.0 through 7.1.1, with the patched versions below. WordPress 7.1.2 is the current-line fix, and the vendor backported the fix through 4.7. NVD configurations match those patched versions. The GitHub advisory rates the issue Critical, CVSS 4.0 9.2. CISA ADP CVSS 3.1 is 8.1. Exploitation needs a theme directory whose name starts with page- and a readable local PHP target. CISA added CVE-2026-87902 on 25 September 2026, due 28 September 2026. Forensic triage is Yes. Ransomware use is Unknown. This check is separate from CVE-2026-119977. A line can be patched for one CVE and still below the other.",
  fixedLines: [
    { major: 4, minor: 7, patch: 37 },
    { major: 4, minor: 8, patch: 32 },
    { major: 4, minor: 9, patch: 33 },
    { major: 5, minor: 0, patch: 29 },
    { major: 5, minor: 1, patch: 26 },
    { major: 5, minor: 2, patch: 28 },
    { major: 5, minor: 3, patch: 25 },
    { major: 5, minor: 4, patch: 23 },
    { major: 5, minor: 5, patch: 22 },
    { major: 5, minor: 6, patch: 21 },
    { major: 5, minor: 7, patch: 19 },
    { major: 5, minor: 8, patch: 17 },
    { major: 5, minor: 9, patch: 18 },
    { major: 6, minor: 0, patch: 16 },
    { major: 6, minor: 1, patch: 14 },
    { major: 6, minor: 2, patch: 13 },
    { major: 6, minor: 3, patch: 12 },
    { major: 6, minor: 4, patch: 12 },
    { major: 6, minor: 5, patch: 12 },
    { major: 6, minor: 6, patch: 9 },
    { major: 6, minor: 7, patch: 9 },
    { major: 6, minor: 8, patch: 10 },
    { major: 6, minor: 9, patch: 9 },
    { major: 7, minor: 0, patch: 6 },
    { major: 7, minor: 1, patch: 2 }
  ],
  upgrade: "Upgrade WordPress core to the fixed patch on the disclosed release line.",
  knownExploited: "CISA added CVE-2026-87902 to the Known Exploited Vulnerabilities catalog on 25 September 2026 (catalog checked 20 December 2026 is 2026.12.18, due 28 September 2026). The catalog product is WordPress Core. Forensic triage is required. Ransomware use is listed as unknown. This finding compares the version already disclosed by public markup or one public readme.",
  kevAction: "Apply the fixed WordPress core release for the disclosed line. CISA lists forensic triage as required. The due date 28 September 2026 has passed.",
  sources: [
    "https://nvd.nist.gov/vuln/detail/CVE-2026-87902",
    "https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-7hp8-65ch-5whp",
    "https://wordpress.org/news/2026/09/wordpress-7-1-2-release/",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
  ]
};

// packages/intel/src/advisories.ts
var PHP_SESSION_PROGRESS_ID = "PHP_CVE_2026_115560";
function parseVersion(input) {
  const match = /(\d+)\.(\d+)\.(\d+)/.exec(input);
  if (!match) return null;
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}
function phpVulnerable(version) {
  const parsed = parseVersion(version);
  if (!parsed) return false;
  const [major, minor, patch] = parsed;
  const line = php_cve_2026_109618_default.fixed.find((item) => item.major === major && item.minor === minor);
  if (line) return (patch ?? 0) < line.patch;
  if (major > 8 || major === 8 && minor > 5) return false;
  return true;
}
function phpSessionUnfixedLine() {
  return "CVE-2026-115560 has no fixed PHP release yet. The 21 October 2026 releases do not close it.";
}
function phpSessionProgressNote(version) {
  const prefix = version ? `PHP ${version} meets the 21 October 2026 releases. Those releases do not close CVE-2026-115560. ` : "PHP was detected. CVE-2026-115560 has no patched release yet. ";
  return {
    id: PHP_SESSION_PROGRESS_ID,
    title: "PHP session upload progress",
    summary: `${prefix}PHP has not published a fixed version. This note does not mean the unusual session configuration is present.`,
    remediation: [php_cve_2026_115560_default.mitigation]
  };
}
function parsePhpVersion(headers) {
  const blob = ["x-powered-by", "server"].flatMap((name) => headerValues(headers, name)).join("\n");
  const versions = [...new Set([...blob.matchAll(/PHP\/(\d+\.\d+\.\d+)/gi)].map((match) => match[1] ?? "").filter(Boolean))];
  return versions.find((version) => phpVulnerable(version)) ?? versions[0];
}
function phpDetected(input) {
  const powered = input.headers["x-powered-by"] ?? "";
  const server2 = input.headers["server"] ?? "";
  if (/php/i.test(`${powered} ${server2}`)) return true;
  if ((input.setCookies ?? []).some((cookie) => /PHPSESSID/i.test(cookie))) return true;
  if (input.url && /\.php(?:$|\?)/i.test(input.url)) return true;
  if (input.body && /\.php(?:["'\s?]|$)/i.test(input.body)) return true;
  return false;
}
var PHP2SHELL_RULE = "PHP2SHELL_EXPOSURE";
function classifyPhpExposure(headers) {
  const blob = ["x-powered-by", "server"].flatMap((name) => headerValues(headers, name)).join("\n");
  if (!/(^|[^a-z0-9])php([^a-z0-9]|$)/i.test(blob)) {
    return exposure("not-PHP", void 0, "informational", "high");
  }
  const versions = [...blob.matchAll(/PHP\/(\d+)\.(\d+)\.(\d+)/gi)].map((match) => `${match[1]}.${match[2]}.${match[3]}`);
  if (versions.length === 0) return exposure("hidden", void 0, "high", "medium");
  const exposed = versions.find((version) => phpLineExposed(version));
  if (exposed) return exposure("exposed", exposed, "high", "high");
  return exposure("patched", versions[0], "informational", "high");
}
function headerValues(headers, name) {
  const values = [];
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === name && value) values.push(value);
  }
  return values;
}
function phpLineExposed(version) {
  const parsed = parseVersion(version);
  if (!parsed) return true;
  const [major, minor, patch] = parsed;
  const eol = php_cve_2026_109618_default.exposure.eolUnpatchedAtOrBelow;
  if (major < eol.major || major === eol.major && minor <= eol.minor) return true;
  const line = php_cve_2026_109618_default.fixed.find((item) => item.major === major && item.minor === minor);
  if (line) return (patch ?? 0) < line.patch;
  if (major > 8 || major === 8 && (minor ?? 0) > 5) return false;
  return true;
}
function exposure(status, version, severity, confidence) {
  const label = `PHP2Shell: ${status}`;
  if (status === "exposed") {
    return {
      status,
      ...version ? { version } : {},
      title: label,
      summary: version ? `PHP ${version} is exposed to CVE-2026-109618 and CVE-2026-109619. ${php_cve_2026_109618_default.upgrade} Versions at or below 8.1 are end of life and have no fix. ${php_cve_2026_109618_default.knownExploited}` : `The disclosed PHP version is exposed to CVE-2026-109618 and CVE-2026-109619. ${php_cve_2026_109618_default.upgrade} ${php_cve_2026_109618_default.knownExploited}`,
      severity,
      confidence
    };
  }
  if (status === "patched") {
    return {
      status,
      ...version ? { version } : {},
      title: label,
      summary: version ? `PHP ${version} is at or above the fixed release for CVE-2026-109618 and CVE-2026-109619.` : "The disclosed PHP version is at or above the fixed release for CVE-2026-109618 and CVE-2026-109619.",
      severity,
      confidence
    };
  }
  if (status === "hidden") {
    return {
      status,
      title: label,
      summary: `X-Powered-By or Server names PHP but not a PHP/x.y.z version. That is not a patched release. ${php_cve_2026_109618_default.upgrade} Versions at or below 8.1 have no fix.`,
      severity,
      confidence
    };
  }
  return {
    status,
    title: label,
    summary: "X-Powered-By and Server do not name PHP.",
    severity,
    confidence
  };
}
function evaluatePhp(input) {
  if (!phpDetected(input)) return { status: "not-applicable", level: "ok", recommendationOnly: true, severity: "informational" };
  const version = parsePhpVersion(input.headers);
  if (!version) {
    return { status: "suspected", level: "warn", recommendationOnly: true, severity: "high" };
  }
  if (!phpVulnerable(version)) {
    return { status: "fixed", version, level: "info", recommendationOnly: true, severity: "informational" };
  }
  if (input.audience === "visitor") {
    return { status: "vulnerable", version, level: "warn", recommendationOnly: true, severity: "high" };
  }
  return { status: "vulnerable", version, level: "block", recommendationOnly: false, severity: "critical" };
}
function wordpressSignals(html) {
  if (!/wp-content|wp-includes|wordpress/i.test(html)) return { present: false };
  const generator = /<meta[^>]+name=["']generator["'][^>]+content=["']WordPress\s+([\d.]+)/i.exec(html) ?? /<meta[^>]+content=["']WordPress\s+([\d.]+)["'][^>]+name=["']generator["']/i.exec(html);
  const result = { present: true };
  if (generator?.[1]) result.version = generator[1];
  return result;
}
function wordpressReadmeVersion(text) {
  return /Version\s+(\d+\.\d+(?:\.\d+)?)/i.exec(text)?.[1];
}
function wordpressCoreFixedRelease(version) {
  return wordpressLineFixedRelease(version, wordpress_cve_2026_119977_default.fixedLines);
}
function wordpress87902FixedRelease(version) {
  return wordpressLineFixedRelease(version, wordpress_cve_2026_87902_default.fixedLines);
}
function wordpressLineFixedRelease(version, lines) {
  const parsed = parseVersion(version);
  if (!parsed) return null;
  const [major, minor, patch] = parsed;
  const line = lines.find((item) => item.major === major && item.minor === minor);
  if (!line || patch >= line.patch) return null;
  return `${line.major}.${line.minor}.${line.patch}`;
}

// packages/intel/data/distrusted-cas.json
var distrusted_cas_default = {
  version: "2026.10.21",
  generatedFrom: "public incident records dated 2026-10-20; fingerprints recomputed from the published certificates",
  policy: "A chain containing any block-listed SPKI or certificate fingerprint is a critical deploy block. SPKI matching covers Sectigo cross-signs of the same key. AAA Certificate Services and emSign Root TLS CA - G3 are recorded because they signed affected certificates, and are not blanket-distrusted: other subscribers chain through them. emSign ECC Root CA - G3 stays block-listed. On 27 October 2026 at 15:04 UTC the Chrome post still said removal was expected Tuesday morning PDT and had not recorded that it shipped. On 28 October 2026 that post still said the same, and the 27 October Chrome 156 stable notes and the Chrome 157 early stable note from 28 October do not record that root leaving the store. The 29 October 2026 re-check left the block in place. Re-check after 2026-11-05 before changing this file.",
  followUps: [
    {
      after: "2026-11-05",
      item: "Re-checked on 27 October 2026 at 15:04 UTC and again on 28 October 2026. The Chrome post still says emSign ECC Root CA - G3 removal is expected Tuesday morning, 27 October 2026 PDT, and does not say it has shipped. The Chrome 156 stable notes from 27 October and the Chrome 157 early stable note from 28 October do not record the root leaving the store. The 29 October 2026 re-check left the block in place. Keep the block. Re-check after 5 November 2026 before changing this file."
    }
  ],
  testHost: "https://dv-g3b-emudhra.we-have-a-problem.com/",
  sources: [
    {
      title: "Mozilla oss-security: eMudhra Intermediates Compromise",
      url: "https://www.openwall.com/lists/oss-security/2026/10/20/1",
      date: "2026-10-20"
    },
    {
      title: "Mozilla dev-security-policy thread",
      url: "https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/0R3XLJL6FuE",
      date: "2026-10-20"
    },
    {
      title: "Chrome Root Program: compromised eMudhra intermediates",
      url: "https://blog.google/security/protecting-chrome-and-android-users-from-compromised-emudhra-intermediate-ca-certificates/",
      date: "2026-10-20"
    },
    {
      title: "Community incident record and certificate list",
      url: "https://emudhra.we-have-a-problem.com/",
      date: "2026-10-20"
    },
    {
      title: "impacted-intermediates.json",
      url: "https://emudhra.we-have-a-problem.com/impacted-intermediates.json",
      date: "2026-10-20"
    },
    {
      title: "Chromium net/data/ssl/blocklist",
      url: "https://chromium.googlesource.com/chromium/src/+/refs/heads/main/net/data/ssl/blocklist",
      date: "2026-10-21"
    },
    {
      title: "Go crypto/x509 distrusted SPKI hashes (Go 1.27.3 / 1.26.10)",
      url: "https://github.com/golang/go/blob/master/src/crypto/x509/verify.go",
      date: "2026-10-20"
    },
    {
      title: "Go release notice CVE-2026-111943",
      url: "https://www.openwall.com/lists/oss-security/2026/10/20/29",
      date: "2026-10-20"
    },
    {
      title: "emSign ECC Root CA - G3 fingerprint",
      url: "https://ssl-tools.net/subjects/704b80e92c15138ab8bef8cad0f2ed793ab3697c",
      date: "2026-10-21"
    }
  ],
  intermediates: [
    {
      name: "EM DV TLS CA - G3B",
      usage: "tls",
      operator: "eMudhra BV",
      ccadb: "A012302",
      serial: "a4aee678f23362b4c0e460b772f214",
      issuer: "emSign Root TLS CA - G3",
      sha256: "42c4accd12c4f59597925e1a08a7a90102608543809308d50ec427e118ba1493",
      spkiSha256: "ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105",
      subjectKeyIdentifier: "e21e2fe71c19390e554b62c120245735248a2514",
      notBefore: "2025-04-30T15:54:08Z",
      notAfter: "2040-04-28T18:30:00Z",
      revocation: {
        status: "revoked",
        date: "2026-10-18T09:24:32Z",
        reason: "ca_compromise",
        crl_url: "http://crl.emsign.com/?roottlscag3.crl"
      },
      action: "block",
      pem: "-----BEGIN CERTIFICATE-----\nMIIDaDCCAu6gAwIBAgIQAKSu5njyM2K0wORgt3LyFDAKBggqhkjOPQQDAzBWMQsw\nCQYDVQQGEwJJTjElMCMGA1UECgwcZU11ZGhyYSBUZWNobm9sb2dpZXMgTGltaXRl\nZDEgMB4GA1UEAwwXZW1TaWduIFJvb3QgVExTIENBIC0gRzMwHhcNMjUwNDMwMTU1\nNDA4WhcNNDAwNDI4MTgzMDAwWjA/MQswCQYDVQQGEwJOTDETMBEGA1UECgwKZU11\nZGhyYSBCVjEbMBkGA1UEAwwSRU0gRFYgVExTIENBIC0gRzNCMHYwEAYHKoZIzj0C\nAQYFK4EEACIDYgAE557ZwEqXc8RzXlERHahawr1eZKs3S4DhLLwgOOweTw47gS/J\nhZ4eZ6+wTi+LyX90hbplqpEe6KTkW2LVzAPVa+Z4s8OMtNyTfKJGDiOEU8iSk10p\n1E+R4VYGtjzO2rRoo4IBljCCAZIwHwYDVR0jBBgwFoAU4TqrIXzx401UrtRyt/2L\nWUIgkFQwHQYDVR0OBBYEFOIeL+ccGTkOVUtiwSAkVzUkiiUUMB0GA1UdJQQWMBQG\nCCsGAQUFBwMBBggrBgEFBQcDAjBdBgNVHSAEVjBUMDkGCysGAQQBg44hAQABMCow\nKAYIKwYBBQUHAgEWHGh0dHA6Ly9yZXBvc2l0b3J5LmVtc2lnbi5jb20wDQYLKwYB\nBAGDjiEBAmQwCAYGZ4EMAQIBMHUGCCsGAQUFBwEBBGkwZzAkBggrBgEFBQcwAYYY\naHR0cDovL29jc3AtYi5lbXNpZ24uY29tMD8GCCsGAQUFBzAChjNodHRwOi8vcmVw\nb3NpdG9yeS5lbXNpZ24uY29tL2NlcnRzL0VNRFZUTFNDQUczQi5wN2MwNwYDVR0f\nBDAwLjAsoCqgKIYmaHR0cDovL2NybC5lbXNpZ24uY29tLz9yb290dGxzY2FnMy5j\ncmwwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQAwCgYIKoZIzj0E\nAwMDaAAwZQIwLmsGXi6oFMJ2klkcEMXMug6gvxQWZWkewiDWVzQyl2L6z6DuQfPO\nIbh1grvdULDCAjEAxZvLlxUavG69J6wnSjC8XBbqNIQsJ6CE2QdNOe84Ptxb6VG8\ngt2TlfJbHii+KNvK\n-----END CERTIFICATE-----",
      crossSigns: [
        {
          issuer: "AAA Certificate Services",
          issuerOperator: "Sectigo",
          ccadb: "A012347",
          serial: "a024fdf4ba665c785ce4a020483858b7",
          sha256: "45a883f349aedfd5f3a649b5498ffb121712ba8b448f3f2a91dbc5a766fcddbe",
          spkiSha256: "ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105",
          revocation: {
            status: "revoked",
            date: "2026-10-19T10:35:36Z",
            reason: "ca_compromise",
            crl_url: "http://crl.comodoca.com/AAACertificateServices.crl"
          }
        }
      ]
    },
    {
      name: "EM OV TLS CA - G3B",
      usage: "tls",
      operator: "eMudhra BV",
      ccadb: "A012308",
      serial: "6cada367fb1c100088120ea202d568",
      issuer: "emSign Root TLS CA - G3",
      sha256: "98b896625c0c230adeec3eb2cf6aad5001ecf9156a68644e82374ce5833bc25b",
      spkiSha256: "43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b",
      subjectKeyIdentifier: "9bd86551afe7e72c37ad08ee6919d9bf3784ae0a",
      notBefore: "2025-04-30T16:00:12Z",
      notAfter: "2040-04-28T18:30:00Z",
      revocation: {
        status: "revoked",
        date: "2026-10-18T09:37:19Z",
        reason: "ca_compromise",
        crl_url: "http://crl.emsign.com/?roottlscag3.crl"
      },
      action: "block",
      pem: "-----BEGIN CERTIFICATE-----\nMIIDZjCCAu2gAwIBAgIPbK2jZ/scEACIEg6iAtVoMAoGCCqGSM49BAMDMFYxCzAJ\nBgNVBAYTAklOMSUwIwYDVQQKDBxlTXVkaHJhIFRlY2hub2xvZ2llcyBMaW1pdGVk\nMSAwHgYDVQQDDBdlbVNpZ24gUm9vdCBUTFMgQ0EgLSBHMzAeFw0yNTA0MzAxNjAw\nMTJaFw00MDA0MjgxODMwMDBaMD8xCzAJBgNVBAYTAk5MMRMwEQYDVQQKDAplTXVk\naHJhIEJWMRswGQYDVQQDDBJFTSBPViBUTFMgQ0EgLSBHM0IwdjAQBgcqhkjOPQIB\nBgUrgQQAIgNiAARziXqg6zz9yosSQC/68KvE4SErr43ud4rJ7i1tuD+sKAxeBWOK\n56Ks1xwyKo42HN659pxDArndjXPRzGyqsswK7k4hbOl53VGKSvS2JuVoTN1lgDft\nDIVOTMEvTPhkbQ2jggGWMIIBkjAfBgNVHSMEGDAWgBThOqshfPHjTVSu1HK3/YtZ\nQiCQVDAdBgNVHQ4EFgQUm9hlUa/n5yw3rQjuaRnZvzeErgowHQYDVR0lBBYwFAYI\nKwYBBQUHAwEGCCsGAQUFBwMCMF0GA1UdIARWMFQwOQYLKwYBBAGDjiEBAAEwKjAo\nBggrBgEFBQcCARYcaHR0cDovL3JlcG9zaXRvcnkuZW1zaWduLmNvbTANBgsrBgEE\nAYOOIQECbjAIBgZngQwBAgIwdQYIKwYBBQUHAQEEaTBnMCQGCCsGAQUFBzABhhho\ndHRwOi8vb2NzcC1iLmVtc2lnbi5jb20wPwYIKwYBBQUHMAKGM2h0dHA6Ly9yZXBv\nc2l0b3J5LmVtc2lnbi5jb20vY2VydHMvRU1PVlRMU0NBRzNCLnA3YzA3BgNVHR8E\nMDAuMCygKqAohiZodHRwOi8vY3JsLmVtc2lnbi5jb20vP3Jvb3R0bHNjYWczLmNy\nbDAOBgNVHQ8BAf8EBAMCAQYwEgYDVR0TAQH/BAgwBgEB/wIBADAKBggqhkjOPQQD\nAwNnADBkAjBAk+5BizdJhrED3wb7F2Gm7bWI60dlNd075nghT2TrR4NWKZtJZcbc\n28xxIY/NONICMF6mPdsjosaqmvEMWqKcBh4vsIvXSKnQj5o8zrFB4oKS+accjYTe\n8Dz3bQjauvy9uw==\n-----END CERTIFICATE-----",
      crossSigns: [
        {
          issuer: "AAA Certificate Services",
          issuerOperator: "Sectigo",
          ccadb: "A012354",
          serial: "e94223bde92f914e5ab9acabfdac3710",
          sha256: "5f1ded4dd590af74631290cf073b122a2aac6a1fa479778a0bd43579bd832699",
          spkiSha256: "43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b",
          revocation: {
            status: "revoked",
            date: "2026-10-19T10:35:36Z",
            reason: "ca_compromise",
            crl_url: "http://crl.comodoca.com/AAACertificateServices.crl"
          }
        }
      ]
    },
    {
      name: "EM EV TLS CA - G3B",
      usage: "tls",
      operator: "eMudhra BV",
      ccadb: "A012304",
      serial: "c7c41efe92d825f05eae841a4a82c1",
      issuer: "emSign Root TLS CA - G3",
      sha256: "e7568fe6e12331f4fd7de61da4c7559d0f8eb192a218d4741a3ba75184333838",
      spkiSha256: "e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41",
      subjectKeyIdentifier: "3edc20d9894698877b873fd88147b25c15d84706",
      notBefore: "2025-04-30T16:03:31Z",
      notAfter: "2040-04-28T18:30:00Z",
      revocation: {
        status: "revoked",
        date: "2026-10-18T09:28:53Z",
        reason: "ca_compromise",
        crl_url: "http://crl.emsign.com/?roottlscag3.crl"
      },
      action: "block",
      pem: "-----BEGIN CERTIFICATE-----\nMIIDaDCCAu2gAwIBAgIQAMfEHv6S2CXwXq6EGkqCwTAKBggqhkjOPQQDAzBWMQsw\nCQYDVQQGEwJJTjElMCMGA1UECgwcZU11ZGhyYSBUZWNobm9sb2dpZXMgTGltaXRl\nZDEgMB4GA1UEAwwXZW1TaWduIFJvb3QgVExTIENBIC0gRzMwHhcNMjUwNDMwMTYw\nMzMxWhcNNDAwNDI4MTgzMDAwWjA/MQswCQYDVQQGEwJOTDETMBEGA1UECgwKZU11\nZGhyYSBCVjEbMBkGA1UEAwwSRU0gRVYgVExTIENBIC0gRzNCMHYwEAYHKoZIzj0C\nAQYFK4EEACIDYgAEJduoWmTTl9oLEFLp6lRuSHvv6pydnWigxerc/u91ppu11vwB\n9Cv7ym60C81kwHZ+Nv/QXZeoE8WqDGyVMOec9fCGZGjxOAZCCqXIUYQLHiUlQOeQ\n5LZUw4Uu1krx6GV9o4IBlTCCAZEwHwYDVR0jBBgwFoAU4TqrIXzx401UrtRyt/2L\nWUIgkFQwHQYDVR0OBBYEFD7cINmJRpiHe4c/2IFHslwV2EcGMB0GA1UdJQQWMBQG\nCCsGAQUFBwMBBggrBgEFBQcDAjBcBgNVHSAEVTBTMDkGCysGAQQBg44hAQABMCow\nKAYIKwYBBQUHAgEWHGh0dHA6Ly9yZXBvc2l0b3J5LmVtc2lnbi5jb20wDQYLKwYB\nBAGDjiEBAngwBwYFZ4EMAQEwdQYIKwYBBQUHAQEEaTBnMCQGCCsGAQUFBzABhhho\ndHRwOi8vb2NzcC1iLmVtc2lnbi5jb20wPwYIKwYBBQUHMAKGM2h0dHA6Ly9yZXBv\nc2l0b3J5LmVtc2lnbi5jb20vY2VydHMvRU1FVlRMU0NBRzNCLnA3YzA3BgNVHR8E\nMDAuMCygKqAohiZodHRwOi8vY3JsLmVtc2lnbi5jb20vP3Jvb3R0bHNjYWczLmNy\nbDAOBgNVHQ8BAf8EBAMCAQYwEgYDVR0TAQH/BAgwBgEB/wIBADAKBggqhkjOPQQD\nAwNpADBmAjEA9Jq999oaOUKhFwopw33iCmt0OHIn3gjT43GfuOHR/YckXdwoNdDA\nlIEhz0NgRO3/AjEAvY/a3OMvktIZLYjn+WLKmp0QhrIMV+e6EpS7j4GVeOKouNp6\nMN/P+ByGeiRMghzB\n-----END CERTIFICATE-----",
      crossSigns: [
        {
          issuer: "AAA Certificate Services",
          issuerOperator: "Sectigo",
          ccadb: "A012333",
          serial: "d8f8685e4f2bd9d82402a85a1c1eb731",
          sha256: "579480aea166290bd3c643589e795fc0d0e54e86505d180f1dff99efd3199512",
          spkiSha256: "e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41",
          revocation: {
            status: "revoked",
            date: "2026-10-19T10:35:36Z",
            reason: "ca_compromise",
            crl_url: "http://crl.comodoca.com/AAACertificateServices.crl"
          }
        }
      ]
    },
    {
      name: "EM DV TLS CA - G3C",
      usage: "tls",
      operator: "eMudhra Inc",
      ccadb: "A012294",
      serial: "588b2e3c2bb8cda13e1a1209254321",
      issuer: "emSign Root TLS CA - G3",
      sha256: "0164d7ceae5bb909c272af151ff44b1177ae9b47d9424b94f1d9558c30934d19",
      spkiSha256: "49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f",
      subjectKeyIdentifier: "ae7e105c3c2996c1a847270559f1e03dd4e50af3",
      notBefore: "2025-04-30T15:35:09Z",
      notAfter: "2040-04-28T18:30:00Z",
      revocation: {
        status: "revoked",
        date: "2026-10-18T09:27:07Z",
        reason: "ca_compromise",
        crl_url: "http://crl.emsign.com/?roottlscag3.crl"
      },
      action: "block",
      pem: "-----BEGIN CERTIFICATE-----\nMIIDaDCCAu6gAwIBAgIPWIsuPCu4zaE+GhIJJUMhMAoGCCqGSM49BAMDMFYxCzAJ\nBgNVBAYTAklOMSUwIwYDVQQKDBxlTXVkaHJhIFRlY2hub2xvZ2llcyBMaW1pdGVk\nMSAwHgYDVQQDDBdlbVNpZ24gUm9vdCBUTFMgQ0EgLSBHMzAeFw0yNTA0MzAxNTM1\nMDlaFw00MDA0MjgxODMwMDBaMEAxCzAJBgNVBAYTAlVTMRQwEgYDVQQKDAtlTXVk\naHJhIEluYzEbMBkGA1UEAwwSRU0gRFYgVExTIENBIC0gRzNDMHYwEAYHKoZIzj0C\nAQYFK4EEACIDYgAEOnp4YsjETTJN3WkDOmeCwO/u/kBV5ooSP6A3G6O9kZRRTuFy\npDPjYw8CvRiAN9nlFJ+bd9uUooHfmHsv6oiLdL3+j9pMEJnubKGVZv4+8OX2sJpV\nbMyLpQVh3xsqRB0Bo4IBljCCAZIwHwYDVR0jBBgwFoAU4TqrIXzx401UrtRyt/2L\nWUIgkFQwHQYDVR0OBBYEFK5+EFw8KZbBqEcnBVnx4D3U5QrzMB0GA1UdJQQWMBQG\nCCsGAQUFBwMBBggrBgEFBQcDAjBdBgNVHSAEVjBUMDkGCysGAQQBg44hAQABMCow\nKAYIKwYBBQUHAgEWHGh0dHA6Ly9yZXBvc2l0b3J5LmVtc2lnbi5jb20wDQYLKwYB\nBAGDjiEBAmQwCAYGZ4EMAQIBMHUGCCsGAQUFBwEBBGkwZzAkBggrBgEFBQcwAYYY\naHR0cDovL29jc3AtYy5lbXNpZ24uY29tMD8GCCsGAQUFBzAChjNodHRwOi8vcmVw\nb3NpdG9yeS5lbXNpZ24uY29tL2NlcnRzL0VNRFZUTFNDQUczQy5wN2MwNwYDVR0f\nBDAwLjAsoCqgKIYmaHR0cDovL2NybC5lbXNpZ24uY29tLz9yb290dGxzY2FnMy5j\ncmwwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQAwCgYIKoZIzj0E\nAwMDaAAwZQIxAMEN2HWMocbuWdy1d33pH6JpMvP/V/DIS5PtZbv1Q7TXEbxrcyxg\nyuddOJscYDJJlAIwB4sH1BpbScDzkdD4tJBSwrG/1Mx82vb8YaySehNuu1+1oXNd\nAEKwaJ0mVzScy2+6\n-----END CERTIFICATE-----",
      crossSigns: [
        {
          issuer: "AAA Certificate Services",
          issuerOperator: "Sectigo",
          ccadb: "A012342",
          serial: "91f347f1a5b7d39962b95e0ee4e299d1",
          sha256: "62b7f9868263f72f6911fc78ceaf72c1979158b7368bf648683bb2aa39b02e72",
          spkiSha256: "49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f",
          revocation: {
            status: "revoked",
            date: "2026-10-19T10:35:36Z",
            reason: "ca_compromise",
            crl_url: "http://crl.comodoca.com/AAACertificateServices.crl"
          }
        }
      ]
    },
    {
      name: "EM OV TLS CA - G3C",
      usage: "tls",
      operator: "eMudhra Inc",
      ccadb: "A012300",
      serial: "296926c227a3a1526392b19482a504",
      issuer: "emSign Root TLS CA - G3",
      sha256: "cb6e15165ac802e9b3f993f16c25d41f4e81c21ebde71ae1b012ac00bf9c7c3f",
      spkiSha256: "63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8",
      subjectKeyIdentifier: "34eaea0cebc90adaf9d0c5e2ed9b78c9879e1b6c",
      notBefore: "2025-04-30T15:37:41Z",
      notAfter: "2040-04-28T18:30:00Z",
      revocation: {
        status: "revoked",
        date: "2026-10-18T09:38:46Z",
        reason: "ca_compromise",
        crl_url: "http://crl.emsign.com/?roottlscag3.crl"
      },
      action: "block",
      pem: "-----BEGIN CERTIFICATE-----\nMIIDaDCCAu6gAwIBAgIPKWkmwiejoVJjkrGUgqUEMAoGCCqGSM49BAMDMFYxCzAJ\nBgNVBAYTAklOMSUwIwYDVQQKDBxlTXVkaHJhIFRlY2hub2xvZ2llcyBMaW1pdGVk\nMSAwHgYDVQQDDBdlbVNpZ24gUm9vdCBUTFMgQ0EgLSBHMzAeFw0yNTA0MzAxNTM3\nNDFaFw00MDA0MjgxODMwMDBaMEAxCzAJBgNVBAYTAlVTMRQwEgYDVQQKDAtlTXVk\naHJhIEluYzEbMBkGA1UEAwwSRU0gT1YgVExTIENBIC0gRzNDMHYwEAYHKoZIzj0C\nAQYFK4EEACIDYgAEE4JRzVKskpjByKrZdzId65fnCb0LTKCspV3IrVHc/J0ViaFZ\nfjpRIOHv1jHGPhg1ysrimGmmLhYx6KKBgatWYW3EXZGKvAnzqw5jz3kqpNztc4e+\nN7ulaVSfHAKycO1no4IBljCCAZIwHwYDVR0jBBgwFoAU4TqrIXzx401UrtRyt/2L\nWUIgkFQwHQYDVR0OBBYEFDTq6gzryQra+dDF4u2beMmHnhtsMB0GA1UdJQQWMBQG\nCCsGAQUFBwMBBggrBgEFBQcDAjBdBgNVHSAEVjBUMDkGCysGAQQBg44hAQABMCow\nKAYIKwYBBQUHAgEWHGh0dHA6Ly9yZXBvc2l0b3J5LmVtc2lnbi5jb20wDQYLKwYB\nBAGDjiEBAm4wCAYGZ4EMAQICMHUGCCsGAQUFBwEBBGkwZzAkBggrBgEFBQcwAYYY\naHR0cDovL29jc3AtYy5lbXNpZ24uY29tMD8GCCsGAQUFBzAChjNodHRwOi8vcmVw\nb3NpdG9yeS5lbXNpZ24uY29tL2NlcnRzL0VNT1ZUTFNDQUczQy5wN2MwNwYDVR0f\nBDAwLjAsoCqgKIYmaHR0cDovL2NybC5lbXNpZ24uY29tLz9yb290dGxzY2FnMy5j\ncmwwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQAwCgYIKoZIzj0E\nAwMDaAAwZQIxAMSZt2xsPeumRdeSMSQ3CbzIZeQ/q7GDCWfeE1Pq+mhgA6gRM44c\nNVF3xJ+wsxJk+wIwFJbaDMokD8Ei6eNOiA8yUMYvfzQyngmrhZQMdPCK1SewrR79\n4rSb9vGqxZzelQth\n-----END CERTIFICATE-----",
      crossSigns: [
        {
          issuer: "AAA Certificate Services",
          issuerOperator: "Sectigo",
          ccadb: "A012343",
          serial: "8d5a4811939ef447d77111cdd9849ae9",
          sha256: "7485b51c0ed192878fa1d2f948fb529ae1842cc5086c4b67f7be5b2039de9489",
          spkiSha256: "63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8",
          revocation: {
            status: "revoked",
            date: "2026-10-19T10:35:36Z",
            reason: "ca_compromise",
            crl_url: "http://crl.comodoca.com/AAACertificateServices.crl"
          }
        }
      ]
    },
    {
      name: "EM EV TLS CA - G3C",
      usage: "tls",
      operator: "eMudhra Inc",
      ccadb: "A012296",
      serial: "8009928a64107601af05fa2f19f109",
      issuer: "emSign Root TLS CA - G3",
      sha256: "432ec25f0d28de9006d97bf752f17bbb2cd41f669933fcb072d9a1148d0261f3",
      spkiSha256: "5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0",
      subjectKeyIdentifier: "a6255e80a94db7f3967c1bc791df92bcee4beb5f",
      notBefore: "2025-04-30T15:39:31Z",
      notAfter: "2040-04-28T18:30:00Z",
      revocation: {
        status: "revoked",
        date: "2026-10-18T09:30:49Z",
        reason: "ca_compromise",
        crl_url: "http://crl.emsign.com/?roottlscag3.crl"
      },
      action: "block",
      pem: "-----BEGIN CERTIFICATE-----\nMIIDaDCCAu6gAwIBAgIQAIAJkopkEHYBrwX6LxnxCTAKBggqhkjOPQQDAzBWMQsw\nCQYDVQQGEwJJTjElMCMGA1UECgwcZU11ZGhyYSBUZWNobm9sb2dpZXMgTGltaXRl\nZDEgMB4GA1UEAwwXZW1TaWduIFJvb3QgVExTIENBIC0gRzMwHhcNMjUwNDMwMTUz\nOTMxWhcNNDAwNDI4MTgzMDAwWjBAMQswCQYDVQQGEwJVUzEUMBIGA1UECgwLZU11\nZGhyYSBJbmMxGzAZBgNVBAMMEkVNIEVWIFRMUyBDQSAtIEczQzB2MBAGByqGSM49\nAgEGBSuBBAAiA2IABC1W6Cmm+4LGSkaX2WCvlR6QZ66R+SbTQwbaSKiq63hptqZ+\nbSdCbgRCqgOzbhmI3/Y2UU7hzwf1uks/8qBmRa59MdWGatMao9JG6wsxd+6Zy3Vm\nxRbOdICKZo+R8MR/yqOCAZUwggGRMB8GA1UdIwQYMBaAFOE6qyF88eNNVK7Ucrf9\ni1lCIJBUMB0GA1UdDgQWBBSmJV6AqU2385Z8G8eR35K87kvrXzAdBgNVHSUEFjAU\nBggrBgEFBQcDAQYIKwYBBQUHAwIwXAYDVR0gBFUwUzA5BgsrBgEEAYOOIQEAATAq\nMCgGCCsGAQUFBwIBFhxodHRwOi8vcmVwb3NpdG9yeS5lbXNpZ24uY29tMA0GCysG\nAQQBg44hAQJ4MAcGBWeBDAEBMHUGCCsGAQUFBwEBBGkwZzAkBggrBgEFBQcwAYYY\naHR0cDovL29jc3AtYy5lbXNpZ24uY29tMD8GCCsGAQUFBzAChjNodHRwOi8vcmVw\nb3NpdG9yeS5lbXNpZ24uY29tL2NlcnRzL0VNRVZUTFNDQUczQy5wN2MwNwYDVR0f\nBDAwLjAsoCqgKIYmaHR0cDovL2NybC5lbXNpZ24uY29tLz9yb290dGxzY2FnMy5j\ncmwwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQAwCgYIKoZIzj0E\nAwMDaAAwZQIwBy1wTnzH4lXDTy2PD91ysLjvnlVN3JbJmc1BIMEU8TOLkYVHibMc\n9HeyonikFSfmAjEA6uE3QRxlrZTz/1/lXPTEMUhoauAtycagtlNFp79kjhvNa2/f\nAal1GNxsOutLnr0Y\n-----END CERTIFICATE-----",
      crossSigns: [
        {
          issuer: "AAA Certificate Services",
          issuerOperator: "Sectigo",
          ccadb: "A012334",
          serial: "05f078752dece7a1bb8595d303167171",
          sha256: "fd9d5c2dbbd4995ab69b8d50c439d9527b00529199c2fd01b2174eb58f07021f",
          spkiSha256: "5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0",
          revocation: {
            status: "revoked",
            date: "2026-10-19T10:35:36Z",
            reason: "ca_compromise",
            crl_url: "http://crl.comodoca.com/AAACertificateServices.crl"
          }
        }
      ]
    },
    {
      name: "EM OV CS CA - G3B",
      usage: "code-signing",
      operator: "eMudhra BV",
      ccadb: "A012306",
      serial: "7818933f8f85b4619a2b35fba83d0a",
      issuer: "emSign Root CS CA - G3",
      sha256: "9e39de2881273acc225a149c72ba3e0f51424963669ab633ee1dc7df5db067b4",
      spkiSha256: "ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6",
      subjectKeyIdentifier: "79fae8eccfdb0d758da458d69fb6eddc7c49dee6",
      notBefore: "2025-04-30T16:08:27Z",
      notAfter: "2040-04-28T18:30:00Z",
      revocation: {
        status: "revoked",
        date: "2026-10-18T09:33:37Z",
        reason: "ca_compromise",
        crl_url: "http://crl.emsign.com/?rootcscag3.crl"
      },
      action: "block",
      pem: "-----BEGIN CERTIFICATE-----\nMIIDWzCCAuCgAwIBAgIPeBiTP4+FtGGaKzX7qD0KMAoGCCqGSM49BAMDMFUxCzAJ\nBgNVBAYTAklOMSUwIwYDVQQKDBxlTXVkaHJhIFRlY2hub2xvZ2llcyBMaW1pdGVk\nMR8wHQYDVQQDDBZlbVNpZ24gUm9vdCBDUyBDQSAtIEczMB4XDTI1MDQzMDE2MDgy\nN1oXDTQwMDQyODE4MzAwMFowPjELMAkGA1UEBhMCTkwxEzARBgNVBAoMCmVNdWRo\ncmEgQlYxGjAYBgNVBAMMEUVNIE9WIENTIENBIC0gRzNCMHYwEAYHKoZIzj0CAQYF\nK4EEACIDYgAEqrsPsGZqz88B+tUr/P1MK/LLPDSX3nOVDlgZth/mlQmHQcjEkUOb\nNKBDHK/+W/m0wcjorgAB+fTcitgsWfNjnpbNbD1NsM7+wmw9YlF7N3YTcnQ/jord\nd7EAZPKr5eBQo4IBizCCAYcwHwYDVR0jBBgwFoAUaHQD+IXKjVRQVx0W4MjeRQ2r\nzS0wHQYDVR0OBBYEFHn66OzP2w11jaRY1p+27dx8Sd7mMBMGA1UdJQQMMAoGCCsG\nAQUFBwMDMF4GA1UdIARXMFUwOQYLKwYBBAGDjiEBAAEwKjAoBggrBgEFBQcCARYc\naHR0cDovL3JlcG9zaXRvcnkuZW1zaWduLmNvbTAOBgwrBgEEAYOOIQECgUgwCAYG\nZ4EMAQQBMHQGCCsGAQUFBwEBBGgwZjAkBggrBgEFBQcwAYYYaHR0cDovL29jc3At\nYi5lbXNpZ24uY29tMD4GCCsGAQUFBzAChjJodHRwOi8vcmVwb3NpdG9yeS5lbXNp\nZ24uY29tL2NlcnRzL0VNT1ZDU0NBRzNCLnA3YzA2BgNVHR8ELzAtMCugKaAnhiVo\ndHRwOi8vY3JsLmVtc2lnbi5jb20vP3Jvb3Rjc2NhZzMuY3JsMA4GA1UdDwEB/wQE\nAwIBBjASBgNVHRMBAf8ECDAGAQH/AgEAMAoGCCqGSM49BAMDA2kAMGYCMQC/zr03\nYEELsNKqzUtH2dVFi4BaKFdyrr/6G1dIWp8KAVgsw2/u4lyyboUDaC9jDvICMQC9\nHTxku84tNX9dmHOtH7aC2Nu/JM0jTf6KjZAvovCJzzv1IFWSZpVLZibynMLXOrM=\n-----END CERTIFICATE-----",
      crossSigns: [
        {
          issuer: "AAA Certificate Services",
          issuerOperator: "Sectigo",
          ccadb: "A012352",
          serial: "41e32b73ac185d6ce0d7480bacf84e69",
          sha256: "a496e23ac0cab8155fc9b117b97eae368efcbb9041aec8804d5a308d2d01c2d8",
          spkiSha256: "ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6",
          revocation: {
            status: "revoked",
            date: "2026-10-19T10:35:36Z",
            reason: "ca_compromise",
            crl_url: "http://crl.comodoca.com/AAACertificateServices.crl"
          }
        }
      ]
    },
    {
      name: "EM OV CS CA - G3C",
      usage: "code-signing",
      operator: "eMudhra Inc",
      ccadb: "A012298",
      serial: "544b7f922c31ae220a4a922916f6e6",
      issuer: "emSign Root CS CA - G3",
      sha256: "4b2460a466f95fd40113bcdcca2ceb29b3b093921de45474da7df48874c630b1",
      spkiSha256: "92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30",
      subjectKeyIdentifier: "ee6f73298d6fbfa7b31bc39534f61556447866b7",
      notBefore: "2025-04-30T16:38:40Z",
      notAfter: "2040-04-28T18:30:00Z",
      revocation: {
        status: "revoked",
        date: "2026-10-18T09:35:24Z",
        reason: "ca_compromise",
        crl_url: "http://crl.emsign.com/?rootcscag3.crl"
      },
      action: "block",
      pem: "-----BEGIN CERTIFICATE-----\nMIIDWzCCAuGgAwIBAgIPVEt/kiwxriIKSpIpFvbmMAoGCCqGSM49BAMDMFUxCzAJ\nBgNVBAYTAklOMSUwIwYDVQQKDBxlTXVkaHJhIFRlY2hub2xvZ2llcyBMaW1pdGVk\nMR8wHQYDVQQDDBZlbVNpZ24gUm9vdCBDUyBDQSAtIEczMB4XDTI1MDQzMDE2Mzg0\nMFoXDTQwMDQyODE4MzAwMFowPzELMAkGA1UEBhMCVVMxFDASBgNVBAoMC2VNdWRo\ncmEgSW5jMRowGAYDVQQDDBFFTSBPViBDUyBDQSAtIEczQzB2MBAGByqGSM49AgEG\nBSuBBAAiA2IABLnw4GNHAqacpqrdRDz9YsQbm6SyCSRpfXl052kaEm+5avs+NML9\nO8X0gwYfJl3CpYQ2NHMjUQQ2so8E84YjYwZ5gOJQPgJTLWVGI1pxZaJZoe9Jb3Qb\nX97neHII5Lj676OCAYswggGHMB8GA1UdIwQYMBaAFGh0A/iFyo1UUFcdFuDI3kUN\nq80tMB0GA1UdDgQWBBTub3MpjW+/p7Mbw5U09hVWRHhmtzATBgNVHSUEDDAKBggr\nBgEFBQcDAzBeBgNVHSAEVzBVMDkGCysGAQQBg44hAQABMCowKAYIKwYBBQUHAgEW\nHGh0dHA6Ly9yZXBvc2l0b3J5LmVtc2lnbi5jb20wDgYMKwYBBAGDjiEBAoFIMAgG\nBmeBDAEEATB0BggrBgEFBQcBAQRoMGYwJAYIKwYBBQUHMAGGGGh0dHA6Ly9vY3Nw\nLWMuZW1zaWduLmNvbTA+BggrBgEFBQcwAoYyaHR0cDovL3JlcG9zaXRvcnkuZW1z\naWduLmNvbS9jZXJ0cy9FTU9WQ1NDQUczQy5wN2MwNgYDVR0fBC8wLTAroCmgJ4Yl\naHR0cDovL2NybC5lbXNpZ24uY29tLz9yb290Y3NjYWczLmNybDAOBgNVHQ8BAf8E\nBAMCAQYwEgYDVR0TAQH/BAgwBgEB/wIBADAKBggqhkjOPQQDAwNoADBlAjEA8yPg\n8sntOhLwV2QXJ5LEaKSpo/fnE3uOgTadK73fDhyjiqr0Io9GVuQTYqBPbQ2TAjBg\neuApmBS486+iei03lRrp139dPw6k28jjGNvWsAU7A1N86J1zPJVDEyVH+nMAWC0=\n-----END CERTIFICATE-----",
      crossSigns: [
        {
          issuer: "AAA Certificate Services",
          issuerOperator: "Sectigo",
          ccadb: "A012350",
          serial: "d6a5ef613b390f32ef9cdf349f772841",
          sha256: "84112972b8e59d14560ae7e7119654474aad119990cf3722bfc1e3b91615e1fd",
          spkiSha256: "92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30",
          revocation: {
            status: "revoked",
            date: "2026-10-19T10:35:36Z",
            reason: "ca_compromise",
            crl_url: "http://crl.comodoca.com/AAACertificateServices.crl"
          }
        }
      ]
    }
  ],
  roots: [
    {
      name: "emSign ECC Root CA - G3",
      operator: "eMudhra Technologies Limited",
      action: "block",
      reason: "Chrome Root Store removal. The Chrome Root Program said this root signed the compromised CA certificates and that removal was expected for Chrome Root Store clients on 2026-10-27 PDT (sooner on Canary and Beta). A 28 October 2026 re-check of that post, of the Chrome 156 stable notes, and of the Chrome 157 early stable note did not record that the removal had shipped. The 29 October 2026 re-check left the block in place.",
      sha256: "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b",
      spkiSha256: "8d417db2dd8bf5e3084d1e3f196d583849d81bdd4c00c70b9d39369e96b8c782",
      sources: [
        "https://blog.google/security/protecting-chrome-and-android-users-from-compromised-emudhra-intermediate-ca-certificates/",
        "https://www.openwall.com/lists/oss-security/2026/10/20/1",
        "https://ssl-tools.net/subjects/704b80e92c15138ab8bef8cad0f2ed793ab3697c"
      ]
    },
    {
      name: "emSign Root TLS CA - G3",
      operator: "eMudhra Technologies Limited",
      action: "record-only",
      reason: "Issuer of the six compromised TLS intermediates. Not blanket-blocked: other intermediates under this root have issued subscriber certificates. Compromised keys are blocked by SPKI.",
      sha256: "7dd78d5f4f13459a83dff9abbba62edbaf6f2d102bf257fd712f4d9f2746ed8d",
      spkiSha256: "c619e4780ed8e0abeda24ad732567de4383a7ea941338f6d1a7d1b49ac792fe9",
      sources: [
        "https://www.openwall.com/lists/oss-security/2026/10/20/1",
        "https://emudhra.we-have-a-problem.com/impacted-intermediates.json"
      ]
    },
    {
      name: "emSign Root CS CA - G3",
      operator: "eMudhra Technologies Limited",
      action: "record-only",
      reason: "Issuer of the two compromised code-signing intermediates. Block those keys by SPKI rather than the whole root.",
      sha256: null,
      spkiSha256: null,
      sources: [
        "https://www.openwall.com/lists/oss-security/2026/10/20/1"
      ]
    },
    {
      name: "AAA Certificate Services",
      operator: "Sectigo",
      action: "record-only",
      reason: "Cross-signed the eight compromised intermediates. Blanket distrust would reject unrelated Sectigo subscribers. The cross-signs share the compromised SPKIs and are blocked that way.",
      sha256: "d7a7a0fb5d7e2731d771e9484ebcdef71d5f0c3e0a2948782bc83ee0ea699ef4",
      spkiSha256: "bd153ed7b0434f6886b17bce8bbe84ed340c7132d702a8f4fa318f756ecbd6f3",
      sources: [
        "https://www.openwall.com/lists/oss-security/2026/10/20/1"
      ]
    }
  ]
};

// packages/intel/src/distrust.ts
var data2 = distrusted_cas_default;
function blockedRecords() {
  const rows = [];
  for (const item of data2.intermediates) {
    if (item.action !== "block") continue;
    rows.push({ name: item.name, sha256: item.sha256.toLowerCase(), spkiSha256: item.spkiSha256.toLowerCase() });
    for (const cross of item.crossSigns ?? []) {
      rows.push({ name: item.name, sha256: cross.sha256.toLowerCase(), spkiSha256: cross.spkiSha256.toLowerCase() });
    }
  }
  for (const root of data2.roots) {
    if (root.action !== "block" || !root.spkiSha256) continue;
    rows.push({
      name: root.name,
      ...root.sha256 ? { sha256: root.sha256.toLowerCase() } : {},
      spkiSha256: root.spkiSha256.toLowerCase()
    });
  }
  return rows;
}
var BLOCKED = blockedRecords();
function matchDistrust(input) {
  const spki = input.spkiSha256?.toLowerCase();
  const sha = input.sha256?.toLowerCase();
  const hit = BLOCKED.find((row) => spki && row.spkiSha256 === spki || sha && row.sha256 === sha);
  if (!hit) return void 0;
  return { name: hit.name, spkiSha256: hit.spkiSha256, ...hit.sha256 ? { sha256: hit.sha256 } : {} };
}
function disabledReputation(name = "safe-browsing") {
  return {
    name,
    async check() {
      return { provider: name, status: "not-configured", detail: "Reputation lookups are disabled." };
    }
  };
}

// packages/intel/data/hosts.json
var hosts_default = {
  publicSuffixes: [
    "com",
    "org",
    "net",
    "edu",
    "io",
    "co",
    "ai",
    "app",
    "dev",
    "uk",
    "us",
    "co.uk",
    "org.uk",
    "ac.uk",
    "com.au",
    "co.jp",
    "co.in",
    "com.br",
    "co.za",
    "github.io",
    "pages.dev",
    "netlify.app",
    "vercel.app",
    "herokuapp.com",
    "ngrok.io",
    "ngrok-free.app",
    "web.app",
    "firebaseapp.com",
    "azurewebsites.net",
    "workers.dev",
    "cloudfront.net",
    "wordpress.com",
    "blogspot.com",
    "wixsite.com",
    "webflow.io",
    "glitch.me",
    "repl.co",
    "fly.dev",
    "onrender.com",
    "r2.dev",
    "supabase.co"
  ],
  freeHosting: [
    "github.io",
    "pages.dev",
    "netlify.app",
    "vercel.app",
    "herokuapp.com",
    "ngrok.io",
    "ngrok-free.app",
    "web.app",
    "firebaseapp.com",
    "azurewebsites.net",
    "workers.dev",
    "wordpress.com",
    "blogspot.com",
    "wixsite.com",
    "webflow.io",
    "glitch.me",
    "repl.co",
    "fly.dev",
    "onrender.com",
    "r2.dev"
  ],
  suspiciousTlds: ["zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "buzz", "rest", "cyou", "loan", "cam", "monster"],
  brands: [
    { id: "google", names: ["google"], domains: ["google.com", "google.co.uk", "gmail.com", "youtube.com"] },
    { id: "apple", names: ["apple", "icloud"], domains: ["apple.com", "icloud.com"] },
    { id: "microsoft", names: ["microsoft", "outlook", "office", "hotmail"], domains: ["microsoft.com", "office.com", "outlook.com", "live.com", "hotmail.com", "microsoftonline.com"] },
    { id: "amazon", names: ["amazon"], domains: ["amazon.com", "amazon.co.uk"] },
    { id: "paypal", names: ["paypal"], domains: ["paypal.com", "paypal.me"] },
    { id: "facebook", names: ["facebook"], domains: ["facebook.com", "fb.com"] },
    { id: "instagram", names: ["instagram"], domains: ["instagram.com"] },
    { id: "netflix", names: ["netflix"], domains: ["netflix.com"] },
    { id: "github", names: ["github"], domains: ["github.com"] },
    { id: "coinbase", names: ["coinbase"], domains: ["coinbase.com"] },
    { id: "binance", names: ["binance"], domains: ["binance.com"] },
    { id: "dropbox", names: ["dropbox"], domains: ["dropbox.com"] },
    { id: "adobe", names: ["adobe"], domains: ["adobe.com"] },
    { id: "linkedin", names: ["linkedin"], domains: ["linkedin.com"] },
    { id: "chase", names: ["chase"], domains: ["chase.com"] },
    { id: "wellsfargo", names: ["wellsfargo"], domains: ["wellsfargo.com"] }
  ]
};

// packages/intel/data/homoglyphs.json
var homoglyphs_default = {
  \u0430: "a",
  \u0435: "e",
  \u043E: "o",
  \u0440: "p",
  \u0441: "c",
  \u0443: "y",
  \u0445: "x",
  \u0456: "i",
  \u0457: "i",
  \u0458: "j",
  \u0455: "s",
  \u04BB: "h",
  "\u0501": "d",
  "\u051B": "q",
  "\u051D": "w",
  \u0261: "g",
  \u0391: "a",
  \u03B1: "a",
  \u0392: "b",
  \u0395: "e",
  \u03B5: "e",
  \u0399: "i",
  \u03B9: "i",
  \u039A: "k",
  \u03BA: "k",
  \u039C: "m",
  \u039D: "v",
  \u03BD: "v",
  \u039F: "o",
  \u03BF: "o",
  \u03A1: "p",
  \u03C1: "p",
  \u03A4: "t",
  \u03C4: "t",
  \u03A5: "u",
  \u03C5: "u",
  \u03A7: "x",
  \u03C7: "x",
  \u0410: "a",
  \u0412: "b",
  \u0415: "e",
  \u041A: "k",
  \u041C: "m",
  \u041D: "h",
  \u041E: "o",
  \u0420: "p",
  \u0421: "c",
  \u0422: "t",
  \u0425: "x",
  \u0406: "i",
  \u0408: "j",
  \u0405: "s",
  \u04C0: "i",
  "\u04CF": "l"
};

// packages/intel/src/punycode.ts
var BASE = 36;
var TMIN = 1;
var TMAX = 26;
var SKEW = 38;
var DAMP = 700;
var INITIAL_BIAS = 72;
var INITIAL_N = 128;
function adapt(delta, numPoints, firstTime) {
  let next = firstTime ? Math.floor(delta / DAMP) : delta >> 1;
  next += Math.floor(next / numPoints);
  let k = 0;
  while (next > Math.floor((BASE - TMIN) * TMAX / 2)) {
    next = Math.floor(next / (BASE - TMIN));
    k += BASE;
  }
  return k + Math.floor((BASE - TMIN + 1) * next / (next + SKEW));
}
function decodeDigit(code) {
  if (code >= 48 && code <= 57) return code - 22;
  if (code >= 65 && code <= 90) return code - 65;
  if (code >= 97 && code <= 122) return code - 97;
  return BASE;
}
function punycodeDecode(input) {
  const basic = input.lastIndexOf("-");
  const output = [];
  let index = 0;
  if (basic > 0) {
    for (let i2 = 0; i2 < basic; i2++) output.push(input.charCodeAt(i2));
    index = basic + 1;
  } else if (basic === 0) {
    index = 1;
  }
  let n = INITIAL_N;
  let i = 0;
  let bias = INITIAL_BIAS;
  while (index < input.length) {
    const oldi = i;
    let w = 1;
    for (let k = BASE; ; k += BASE) {
      if (index >= input.length) return input;
      const digit = decodeDigit(input.charCodeAt(index++));
      if (digit >= BASE) return input;
      i += digit * w;
      const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
      if (digit < t) break;
      w *= BASE - t;
    }
    const outLen = output.length + 1;
    bias = adapt(i - oldi, outLen, oldi === 0);
    n += Math.floor(i / outLen);
    i %= outLen;
    output.splice(i, 0, n);
    i += 1;
  }
  return String.fromCodePoint(...output);
}
function decodeHostname(host) {
  return host.trim().replace(/\.$/, "").split(".").map((label) => label.toLowerCase().startsWith("xn--") ? punycodeDecode(label.slice(4)) : label).join(".");
}

// packages/intel/src/lookalike.ts
var GLYPHS = homoglyphs_default;
var SUFFIXES = [...hosts_default.publicSuffixes].sort((a, b) => b.length - a.length);
var FREE = new Set(hosts_default.freeHosting);
var SUSPICIOUS = new Set(hosts_default.suspiciousTlds);
var BRANDS = hosts_default.brands;
function skeleton(input) {
  let out = "";
  for (const char of input.normalize("NFKD").toLowerCase()) {
    if (new RegExp("\\p{M}", "u").test(char)) continue;
    out += GLYPHS[char] ?? char;
  }
  return out;
}
function registrableDomain(host) {
  const labels = host.toLowerCase().split(".").filter(Boolean);
  const name = labels.join(".");
  for (const suffix of SUFFIXES) {
    if (name === suffix) return name;
    if (name.endsWith(`.${suffix}`)) {
      const extra = name.slice(0, -(suffix.length + 1)).split(".");
      const left = extra[extra.length - 1];
      return left ? `${left}.${suffix}` : name;
    }
  }
  return labels.slice(-2).join(".");
}
function scriptOf(char) {
  if (new RegExp("\\p{Script=Latin}", "u").test(char)) return "latin";
  if (new RegExp("\\p{Script=Cyrillic}", "u").test(char)) return "cyrillic";
  if (new RegExp("\\p{Script=Greek}", "u").test(char)) return "greek";
  return "other";
}
function mixedScriptLabel(label) {
  const scripts = /* @__PURE__ */ new Set();
  for (const char of label) {
    const script = scriptOf(char);
    if (script !== "other") scripts.add(script);
  }
  return scripts.size > 1;
}
function levenshtein(a, b, max2) {
  if (Math.abs(a.length - b.length) > max2) return max2 + 1;
  const row = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let prev = i - 1;
    row[0] = i;
    let best = row[0];
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      const next = Math.min((row[j] ?? 0) + 1, (row[j - 1] ?? 0) + 1, prev + cost);
      prev = row[j] ?? 0;
      row[j] = next;
      if (next < best) best = next;
    }
    if (best > max2) return max2 + 1;
  }
  return row[b.length] ?? max2 + 1;
}
function isIp(host) {
  if (host.includes(":")) return true;
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
}
function official(brand, registrable) {
  return brand.domains.some((domain) => registrable === domain || registrable.endsWith(`.${domain}`));
}
function findLookalike(labels, registrable) {
  const sld = registrable.split(".")[0] ?? "";
  const candidates = labels.map((label) => skeleton(label));
  const sldSkeleton = skeleton(sld);
  let medium;
  for (const brand of BRANDS) {
    if (official(brand, registrable)) continue;
    const names = [brand.id, ...brand.names].filter((name) => name.length >= 5);
    for (const name of names) {
      const target = skeleton(name);
      if (sldSkeleton === target || candidates.includes(target)) {
        return { brand: brand.id, confidence: "high", reason: `Name matches ${brand.id} on another registrable domain` };
      }
      const distance = levenshtein(sldSkeleton, target, 2);
      if (distance === 1 && target.length >= 5) {
        return { brand: brand.id, confidence: "high", reason: `Edit distance 1 from ${brand.id}` };
      }
      if (!medium && distance === 2 && target.length >= 6) {
        medium = { brand: brand.id, confidence: "medium", reason: `Edit distance 2 from ${brand.id}` };
      }
    }
  }
  return medium;
}
function mentionedBrand(text, registrable) {
  const hay = text.toLowerCase();
  for (const brand of BRANDS) {
    if (official(brand, registrable)) continue;
    for (const name of [brand.id, ...brand.names]) {
      if (name.length < 5) continue;
      const pattern = new RegExp(`\\b${name}\\b`, "i");
      if (pattern.test(hay)) return brand.id;
    }
  }
  return void 0;
}
function credential(html, pageUrl, registrable) {
  const password = /<input\b[^>]*type\s*=\s*['"]?password\b/i.test(html);
  const otp = /<input\b[^>]*(?:name|id)\s*=\s*['"][^'"]*(?:otp|passcode|mfa)\b/i.test(html);
  const card = /<input\b[^>]*(?:name|id)\s*=\s*['"][^'"]*(?:cardnumber|cc-number|cvv|cvc)\b/i.test(html);
  const present = password || otp || card;
  const action = /<form\b[^>]*\baction\s*=\s*['"]([^'"]+)['"]/i.exec(html)?.[1];
  let crossOrigin = false;
  let insecure;
  try {
    const page = new URL(pageUrl);
    insecure = page.protocol === "http:";
    if (action) {
      const target = new URL(action, page);
      if (target.protocol === "http:") insecure = true;
      const targetReg = registrableDomain(decodeHostname(target.hostname));
      crossOrigin = target.origin !== page.origin || targetReg !== registrable;
    }
  } catch {
    insecure = pageUrl.startsWith("http://");
  }
  return { present, crossOrigin, insecure };
}
function assessSite(input) {
  const decoded = decodeHostname(input.host);
  const lower = decoded.toLowerCase();
  const registrable = registrableDomain(lower);
  const labels = lower.split(".").filter(Boolean);
  const allow = new Set((input.allowlist ?? []).map((item) => item.toLowerCase()));
  const allowed = allow.has(lower) || allow.has(registrable);
  const ipLiteral = isIp(lower);
  const mixedScript = labels.some(mixedScriptLabel);
  const tld = labels[labels.length - 1] ?? "";
  const suspiciousTld = SUSPICIOUS.has(tld);
  const freeHosting = [...FREE].some((suffix) => lower === suffix || lower.endsWith(`.${suffix}`));
  const suffixLabels = registrable.split(".").length;
  const subdomainDepth = Math.max(0, labels.length - suffixLabels);
  const lookalike = !allowed && !ipLiteral ? findLookalike(labels, registrable) : void 0;
  const pageUrl = input.pageUrl ?? `https://${input.host}/`;
  const html = input.html ?? "";
  const creds = html ? credential(html, pageUrl, registrable) : { present: false, crossOrigin: false, insecure: false };
  const title = /<title[^>]*>([^<]*)<\/title>/i.exec(html)?.[1] ?? "";
  const alts = [...html.matchAll(/\balt\s*=\s*['"]([^'"]+)['"]/gi)].map((match) => match[1] ?? "");
  const brand = html && !allowed ? mentionedBrand(`${title} ${alts.join(" ")}`, registrable) : void 0;
  const ageDays = input.ageDays ?? null;
  const signals = [];
  if (lookalike?.confidence === "high") {
    signals.push({
      id: "DOMAIN_LOOKALIKE",
      severity: "critical",
      recommendationOnly: false,
      title: `Lookalike of ${lookalike.brand}`,
      summary: lookalike.reason
    });
  } else if (lookalike) {
    signals.push({
      id: "DOMAIN_SIMILAR",
      severity: "high",
      recommendationOnly: true,
      title: `Similar to ${lookalike.brand}`,
      summary: lookalike.reason
    });
  }
  if (mixedScript) {
    signals.push({
      id: "DOMAIN_MIXED_SCRIPT",
      severity: "high",
      recommendationOnly: true,
      title: "Mixed-script hostname",
      summary: "A label mixes Latin letters with Cyrillic or Greek letters."
    });
  }
  if (ageDays !== null && ageDays < 7 && creds.present) {
    signals.push({
      id: "DOMAIN_NEW_LOGIN",
      severity: "critical",
      recommendationOnly: false,
      title: "New domain asks for credentials",
      summary: `The registrable domain is ${ageDays} days old and the page has a credential form.`
    });
  } else if (ageDays !== null && ageDays < 30) {
    signals.push({
      id: "DOMAIN_NEW",
      severity: "high",
      recommendationOnly: true,
      title: "Newly registered domain",
      summary: `The registrable domain is ${ageDays} days old.`
    });
  }
  if (ipLiteral && creds.present) {
    signals.push({
      id: "DOMAIN_IP_LOGIN",
      severity: "critical",
      recommendationOnly: false,
      title: "Credential form on an IP address",
      summary: "A password, OTP, or card field is served from an IP literal."
    });
  } else if (ipLiteral) {
    signals.push({
      id: "DOMAIN_IP_LITERAL",
      severity: "high",
      recommendationOnly: true,
      title: "Host is an IP address",
      summary: "The URL uses an IP literal instead of a name."
    });
  }
  if (suspiciousTld) {
    signals.push({
      id: "DOMAIN_SUSPICIOUS_TLD",
      severity: "medium",
      recommendationOnly: true,
      title: "Suspicious TLD",
      summary: `The domain uses .${tld}.`
    });
  }
  if (freeHosting && !lookalike) {
    signals.push({
      id: "DOMAIN_FREE_HOSTING",
      severity: "medium",
      recommendationOnly: true,
      title: "Free-hosting suffix",
      summary: "The host is on a free-hosting suffix."
    });
  }
  if (subdomainDepth >= 3) {
    signals.push({
      id: "DOMAIN_SUBDOMAIN_DEPTH",
      severity: "medium",
      recommendationOnly: true,
      title: "Deep subdomain",
      summary: `The hostname has ${subdomainDepth} labels in front of the registrable domain.`
    });
  }
  if (brand) {
    signals.push({
      id: "DOMAIN_BRAND_IMPERSONATION",
      severity: creds.present ? "critical" : "high",
      recommendationOnly: !creds.present,
      title: `Page names ${brand}`,
      summary: creds.present ? `Visible text names ${brand} on a non-${brand} domain, next to a credential field.` : `Visible text names ${brand} on a non-${brand} domain.`
    });
  }
  if (creds.present && creds.crossOrigin) {
    signals.push({
      id: "DOMAIN_CREDENTIAL_CROSS_ORIGIN",
      severity: "critical",
      recommendationOnly: false,
      title: "Credential form posts off-origin",
      summary: "A password, OTP, or card field posts to another origin or registrable domain."
    });
  }
  if (creds.present && creds.insecure) {
    signals.push({
      id: "DOMAIN_CREDENTIAL_HTTP",
      severity: "critical",
      recommendationOnly: false,
      title: "Credential form on http",
      summary: "A password, OTP, or card field is shown or posted over http."
    });
  }
  const level = signals.some((signal) => signal.severity === "critical" && !signal.recommendationOnly) ? "block" : signals.length > 0 ? "warn" : "ok";
  const assessment = {
    host: lower,
    registrableDomain: registrable,
    mixedScript,
    ipLiteral,
    suspiciousTld,
    freeHosting,
    subdomainDepth,
    credentialForm: creds.present,
    credentialCrossOrigin: creds.crossOrigin,
    credentialInsecure: creds.insecure,
    ageDays,
    level,
    signals
  };
  if (lookalike) assessment.lookalike = lookalike;
  if (brand) assessment.brandImpersonation = { brand, withCredential: creds.present };
  return assessment;
}

// packages/netcheck/src/cert.ts
import { createHash as createHash2, X509Certificate as X509Certificate2 } from "node:crypto";
import tls from "node:tls";

// packages/netcheck/src/fetch.ts
import http from "node:http";
import https from "node:https";
import { lookup as dnsLookup } from "node:dns/promises";
async function systemLookup(host) {
  const records = await dnsLookup(host, { all: true, verbatim: true });
  return records.map((record) => record.address);
}
async function pinAddress(host, lookup = systemLookup) {
  const bare = host.trim().toLowerCase().replace(/^\[|\]$/g, "").split("%")[0] ?? "";
  if (!bare || isBlockedHostname(bare)) throw new UrlRejected("Host is not allowed");
  if (isIpLiteral(bare)) {
    if (isBlockedIp(bare)) throw new UrlRejected("Address is not allowed");
    return { address: bare, family: bare.includes(":") ? 6 : 4 };
  }
  let addresses;
  try {
    addresses = await lookup(bare);
  } catch (error) {
    if (error instanceof UrlRejected) throw error;
    throw new UrlRejected("DNS lookup failed");
  }
  if (addresses.length === 0) throw new UrlRejected("DNS lookup failed");
  for (const address2 of addresses) {
    if (isBlockedIp(address2)) throw new UrlRejected("Address is not allowed");
  }
  const address = addresses[0] ?? "";
  if (!address) throw new UrlRejected("DNS lookup failed");
  return { address, family: address.includes(":") ? 6 : 4 };
}
function pinnedLookup(pinned) {
  return (_hostname, options, callback) => {
    const all = typeof options === "object" && options !== null && "all" in options && Boolean(options.all);
    if (all) {
      callback(null, [{ address: pinned.address, family: pinned.family }]);
      return;
    }
    callback(null, pinned.address, pinned.family);
  };
}
async function safeFetch(input, options = {}) {
  const lookup = options.lookup ?? systemLookup;
  const fetchImpl = options.fetchImpl;
  const requestImpl = options.requestImpl ?? nodePinnedFetch;
  const maxBytes = options.maxBytes ?? DEFAULT_LIMITS.liveResponseBytes;
  const maxRedirects = options.maxRedirects ?? 5;
  let current = inspectUrl(input);
  let pinned = await pinAddress(current.hostname, lookup);
  for (let hop = 0; hop <= maxRedirects; hop++) {
    const signal = combinedSignal(options.timeoutMs ?? DEFAULT_LIMITS.wallClockMs, options.signal);
    const headers = { "user-agent": "vigil/2.0", ...options.headers ?? {} };
    const headerStart = Date.now();
    const response = fetchImpl ? await fetchImpl(current.toString(), { redirect: "manual", headers, signal }) : await requestImpl(current, pinned, { headers, signal });
    const ttfbMs = Math.max(0, Date.now() - headerStart);
    const location = response.headers.get("location");
    if (response.status >= 300 && response.status < 400 && location) {
      await response.body?.cancel().catch(() => void 0);
      if (hop === maxRedirects) throw new UrlRejected("Too many redirects");
      current = inspectRedirect(current.toString(), location);
      pinned = await pinAddress(current.hostname, lookup);
      continue;
    }
    const collected = await readCappedBytes(response, maxBytes);
    return {
      url: current.toString(),
      status: response.status,
      headers: headerRecord(response.headers),
      body: options.binary ? "" : new TextDecoder("utf-8", { fatal: false }).decode(collected.bytes),
      ...options.binary ? { bytes: collected.bytes } : {},
      truncated: collected.truncated,
      ttfbMs
    };
  }
  throw new UrlRejected("Too many redirects");
}
function combinedSignal(timeoutMs, outer) {
  const signals = [AbortSignal.timeout(timeoutMs)];
  if (outer) signals.push(outer);
  return AbortSignal.any(signals);
}
function nodePinnedFetch(url, pinned, init) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const fail = (error) => {
      if (settled) return;
      settled = true;
      reject(error instanceof Error ? error : new Error("request failed"));
    };
    const succeed = (response) => {
      if (settled) return;
      settled = true;
      resolve(response);
    };
    const secure = url.protocol === "https:";
    const lib = secure ? https : http;
    const hostname = url.hostname.replace(/^\[|\]$/g, "");
    const req = lib.request({
      hostname,
      port: url.port || (secure ? 443 : 80),
      path: `${url.pathname}${url.search}`,
      method: "GET",
      headers: init.headers,
      servername: isIpLiteral(hostname) ? void 0 : hostname,
      lookup: pinnedLookup(pinned),
      rejectUnauthorized: true
    }, (incoming) => {
      const headers = new Headers();
      for (const [key, value] of Object.entries(incoming.headers)) {
        if (value === void 0) continue;
        const list = Array.isArray(value) ? value : [value];
        for (const item of list) headers.append(key, item);
      }
      let closed = false;
      const body = new ReadableStream({
        start(controller) {
          incoming.on("data", (chunk) => {
            if (closed) return;
            const bytes = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
            const copy = new Uint8Array(bytes.byteLength);
            copy.set(bytes);
            controller.enqueue(copy);
          });
          incoming.on("end", () => {
            if (closed) return;
            closed = true;
            controller.close();
          });
          incoming.on("error", (error) => {
            if (closed) return;
            closed = true;
            controller.error(error);
          });
        },
        cancel() {
          closed = true;
          incoming.destroy();
        }
      });
      succeed(new Response(body, { status: incoming.statusCode ?? 0, headers }));
    });
    const abort = () => req.destroy(init.signal.reason instanceof Error ? init.signal.reason : new DOMException("aborted", "AbortError"));
    if (init.signal.aborted) {
      abort();
      fail(init.signal.reason instanceof Error ? init.signal.reason : new DOMException("aborted", "AbortError"));
      return;
    }
    init.signal.addEventListener("abort", abort, { once: true });
    req.on("error", fail);
    req.end();
  });
}
function headerRecord(headers) {
  const out = {};
  headers.forEach((value, key) => {
    if (key === "set-cookie") return;
    out[key] = value;
  });
  const cookies2 = typeof headers.getSetCookie === "function" ? headers.getSetCookie() : [];
  if (cookies2.length === 1 && cookies2[0]) out["set-cookie"] = cookies2[0];
  else if (cookies2.length > 1) out["set-cookie"] = cookies2;
  else {
    const single = headers.get("set-cookie");
    if (single) out["set-cookie"] = single;
  }
  return out;
}
async function readCappedBytes(response, maxBytes) {
  const reader = response.body?.getReader();
  if (!reader) {
    const encoded = new Uint8Array(await response.arrayBuffer());
    if (encoded.byteLength <= maxBytes) return { bytes: encoded, truncated: false };
    return { bytes: encoded.slice(0, maxBytes), truncated: true };
  }
  const chunks = [];
  let size = 0;
  let truncated = false;
  while (true) {
    const { done, value } = await reader.read();
    if (done || !value) break;
    if (size + value.byteLength > maxBytes) {
      const room = maxBytes - size;
      if (room > 0) chunks.push(value.slice(0, room));
      size = maxBytes;
      truncated = true;
      await reader.cancel().catch(() => void 0);
      break;
    }
    chunks.push(value);
    size += value.byteLength;
  }
  const merged = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { bytes: merged, truncated };
}

// packages/netcheck/src/finding.ts
function netFinding(input) {
  const file = input.file ?? "(network)";
  const line = input.line ?? 1;
  return createFinding({
    id: input.id,
    severity: input.severity,
    confidence: input.confidence ?? "high",
    title: input.title,
    summary: input.summary,
    why: input.why,
    remediation: input.remediation,
    file,
    line,
    evidence: input.evidence ?? input.title,
    agentAction: input.remediation[0] ?? input.title,
    category: input.category,
    recommendationOnly: input.recommendationOnly
  });
}

// packages/netcheck/src/cert.ts
var SHA1_NAMES = /* @__PURE__ */ new Set(["sha1WithRSAEncryption", "ecdsa-with-SHA1", "sha1"]);
var OID_NAMES = {
  "2a864886f70d010105": "sha1WithRSAEncryption",
  "2a864886f70d01010b": "sha256WithRSAEncryption",
  "2a864886f70d01010c": "sha384WithRSAEncryption",
  "2a864886f70d01010d": "sha512WithRSAEncryption",
  "2a8648ce3d0401": "ecdsa-with-SHA1",
  "2a8648ce3d040302": "ecdsa-with-SHA256",
  "2a8648ce3d040303": "ecdsa-with-SHA384",
  "2a8648ce3d040304": "ecdsa-with-SHA512"
};
var SCT_OID = Uint8Array.from([6, 10, 43, 6, 1, 4, 1, 214, 121, 2, 4, 2]);
function countEmbeddedScts(raw) {
  const at = indexOfBytes(raw, SCT_OID);
  if (at < 0) return { present: false, count: 0, wellFormed: true };
  const offset = at + SCT_OID.length;
  if (raw[offset] !== 4) return { present: true, count: 0, wellFormed: false };
  const outer = readLength(raw, offset + 1);
  if (!outer) return { present: true, count: 0, wellFormed: false };
  let inner = raw.slice(outer.next, outer.next + outer.length);
  if (inner[0] === 4) {
    const nested = readLength(inner, 1);
    if (!nested) return { present: true, count: 0, wellFormed: false };
    inner = inner.slice(nested.next, nested.next + nested.length);
  }
  let count = 0;
  let cursor = 0;
  while (cursor + 2 <= inner.length) {
    const length = (inner[cursor] ?? 0) << 8 | (inner[cursor + 1] ?? 0);
    if (length <= 0 || cursor + 2 + length > inner.length) return { present: true, count, wellFormed: false };
    cursor += 2 + length;
    count += 1;
  }
  if (cursor !== inner.length || count === 0) return { present: true, count, wellFormed: false };
  return { present: true, count, wellFormed: true };
}
function signatureAlgorithmName(raw) {
  if (raw[0] !== 48) return "unknown";
  const outer = readLength(raw, 1);
  if (!outer || raw[outer.next] !== 48) return "unknown";
  const tbs = readLength(raw, outer.next + 1);
  if (!tbs) return "unknown";
  const algAt = tbs.next + tbs.length;
  if (raw[algAt] !== 48) return "unknown";
  const alg = readLength(raw, algAt + 1);
  if (!alg || raw[alg.next] !== 6) return "unknown";
  const oid = readLength(raw, alg.next + 1);
  if (!oid) return "unknown";
  const hex = Buffer.from(raw.slice(oid.next, oid.next + oid.length)).toString("hex");
  return OID_NAMES[hex] ?? "unknown";
}
function parseCertificate(material) {
  const cert = new X509Certificate2(material);
  const spki = cert.publicKey.export({ type: "spki", format: "der" });
  const names = parseAltNames(cert.subjectAltName ?? "");
  const commonName = /(?:^|,\s*)CN=([^,\n]+)/.exec(cert.subject)?.[1]?.trim();
  const raw = new Uint8Array(cert.raw);
  const parsed = {
    subject: cert.subject,
    issuer: cert.issuer,
    sanDns: names.dns,
    sanIp: names.ip,
    notBefore: new Date(cert.validFrom),
    notAfter: new Date(cert.validTo),
    sha256: cert.fingerprint256.replaceAll(":", "").toLowerCase(),
    spkiSha256: createHash2("sha256").update(spki).digest("hex"),
    signatureAlgorithm: signatureAlgorithmName(raw),
    publicKeyAlgorithm: keyAlgorithm(cert.publicKey),
    publicKeyBits: keyBits(cert.publicKey),
    namedCurve: curveName(cert.publicKey),
    selfSigned: cert.subject === cert.issuer,
    sct: countEmbeddedScts(raw)
  };
  if (commonName) parsed.commonName = commonName;
  return parsed;
}
function evaluateCertificateChain(chain, options) {
  const leaf = chain[0];
  if (!leaf) throw new Error("Certificate chain is empty");
  const findings = [];
  const distrusted = chain.flatMap((cert2) => {
    const hit = matchDistrust({ spkiSha256: cert2.spkiSha256, sha256: cert2.sha256 });
    return hit ? [{ name: hit.name, spkiSha256: hit.spkiSha256 }] : [];
  });
  const daysRemaining = Math.floor((leaf.notAfter.getTime() - options.now.getTime()) / 864e5);
  const hostnameMatches2 = nameMatches(options.host, leaf);
  const weak = chain.some((cert2) => !options.trustedSpki.has(cert2.spkiSha256) && isWeak(cert2));
  const sha1 = chain.some(
    (cert2) => SHA1_NAMES.has(cert2.signatureAlgorithm) && !(cert2.selfSigned && options.trustedSpki.has(cert2.spkiSha256))
  );
  const selfSignedLeaf = leaf.selfSigned && !options.trustedSpki.has(leaf.spkiSha256);
  const anchored = chain.some((cert2) => options.trustedSpki.has(cert2.spkiSha256));
  const expired = leaf.notAfter.getTime() < options.now.getTime();
  if (distrusted.length > 0) {
    findings.push(netFinding({
      id: "CERT_DISTRUSTED_CA",
      severity: "critical",
      title: "Certificate chain contains a distrusted key",
      summary: `The chain includes ${distrusted.map((hit) => hit.name).join(", ")}.`,
      why: "A chain that contains a leaked or removed CA key can be forged. Vigil blocks that chain even when the root is still in the pinned Mozilla bundle.",
      remediation: ["Do not send users through this host until it is reissued from a CA that is still trusted."],
      recommendationOnly: false,
      category: "certificate",
      evidence: distrusted.map((hit) => `${hit.name} ${hit.spkiSha256.slice(0, 16)}`).join("; ")
    }));
  }
  if (expired) {
    findings.push(netFinding({
      id: "CERT_EXPIRED",
      severity: "critical",
      title: "Certificate is expired",
      summary: `The leaf certificate expired on ${leaf.notAfter.toISOString()}.`,
      why: "An expired certificate is not a valid name binding.",
      remediation: ["Renew the certificate and deploy the new chain."],
      recommendationOnly: false,
      category: "certificate",
      evidence: leaf.notAfter.toISOString()
    }));
  } else if (daysRemaining < 14) {
    findings.push(netFinding({
      id: "CERT_EXPIRING",
      severity: "high",
      title: "Certificate expires within 14 days",
      summary: `The leaf certificate has ${daysRemaining} days left.`,
      why: "A certificate that lapses during a deploy window takes the site offline or trains users to click through warnings.",
      remediation: ["Renew the certificate before it expires."],
      recommendationOnly: true,
      category: "certificate",
      evidence: `${daysRemaining} days`
    }));
  }
  if (!hostnameMatches2) {
    findings.push(netFinding({
      id: "CERT_HOSTNAME_MISMATCH",
      severity: "critical",
      title: "Certificate name does not match the host",
      summary: `The certificate presented for ${options.host} does not list that name.`,
      why: "A name mismatch means the key was issued for somewhere else.",
      remediation: ["Install a certificate whose SAN includes this hostname."],
      recommendationOnly: false,
      category: "certificate",
      evidence: options.host
    }));
  }
  if (selfSignedLeaf) {
    findings.push(netFinding({
      id: "CERT_SELF_SIGNED",
      severity: "critical",
      title: "Leaf certificate is self-signed",
      summary: "The server certificate is signed by its own key and that key is not a pinned root.",
      why: "Anyone can mint a self-signed certificate for this name.",
      remediation: ["Replace the leaf with a certificate that chains to a pinned Mozilla root."],
      recommendationOnly: false,
      category: "certificate",
      evidence: leaf.subject
    }));
  }
  if (weak) {
    findings.push(netFinding({
      id: "CERT_WEAK_KEY",
      severity: "high",
      title: "Certificate uses a short key",
      summary: "A certificate in the chain uses RSA shorter than 2048 bits or an elliptic curve shorter than 224 bits.",
      why: "Short keys are cheaper to attack than the rest of the TLS handshake.",
      remediation: ["Reissue the certificate with a 2048-bit or longer RSA key, or a P-256 or stronger curve."],
      recommendationOnly: true,
      category: "certificate",
      evidence: chain.filter((cert2) => isWeak(cert2)).map((cert2) => `${cert2.publicKeyAlgorithm}-${cert2.publicKeyBits}`).join(", ")
    }));
  }
  if (sha1) {
    findings.push(netFinding({
      id: "CERT_SHA1",
      severity: "high",
      title: "Certificate is signed with SHA-1",
      summary: "A certificate that is not a trust-anchor self-signature uses SHA-1.",
      why: "SHA-1 signatures can be forged. Trust-anchor self-signatures are ignored because clients do not rely on them.",
      remediation: ["Reissue the certificate with SHA-256 or stronger."],
      recommendationOnly: true,
      category: "certificate",
      evidence: chain.filter((cert2) => SHA1_NAMES.has(cert2.signatureAlgorithm)).map((cert2) => cert2.signatureAlgorithm).join(", ")
    }));
  }
  const pqc = pqcReadinessFinding(chain, options.trustedSpki);
  if (pqc) findings.push(pqc);
  if (leaf.sct.count === 0) {
    findings.push(netFinding({
      id: "CERT_SCT_MISSING",
      severity: "medium",
      title: "No embedded signed certificate timestamp",
      summary: "The leaf certificate does not contain a parsed SCT list. Signatures were not checked.",
      why: "Embedded SCTs are how a client sees that a certificate was logged. This check only looks for the extension bytes.",
      remediation: ["Ask the CA for a certificate with embedded SCTs."],
      recommendationOnly: true,
      category: "certificate",
      evidence: "sct count 0"
    }));
  }
  const authorized = anchored && distrusted.length === 0 && hostnameMatches2 && !expired && !selfSignedLeaf;
  const level = findings.some((finding) => finding.severity === "critical" && !finding.recommendationOnly) ? "block" : findings.length > 0 ? "warn" : authorized ? "ok" : "warn";
  const cert = {
    host: options.host,
    level: authorized ? level : findings.some((finding) => !finding.recommendationOnly) ? "block" : "warn",
    authorized,
    issuer: leaf.issuer,
    daysRemaining,
    hostnameMatches: hostnameMatches2,
    distrusted,
    selfSigned: leaf.selfSigned,
    weakKey: weak,
    sha1,
    sct: {
      present: leaf.sct.present,
      count: leaf.sct.count,
      wellFormed: leaf.sct.wellFormed,
      signaturesVerified: false,
      note: "Embedded SCT bytes were parsed for presence only. Signatures were not verified."
    }
  };
  if (!anchored && !findings.some((finding) => finding.id === "CERT_DISTRUSTED_CA" || finding.id === "CERT_SELF_SIGNED")) {
    cert.error = "Chain does not end at a pinned Mozilla root";
  }
  return { findings, cert };
}
function unavailableCertificate(host, error) {
  const findings = [
    netFinding({
      id: "CERT_UNAVAILABLE",
      severity: "high",
      title: "Certificate could not be inspected",
      summary: error,
      why: "Vigil failed open on the certificate check. The rest of the scan still runs.",
      remediation: ["Retry the scan. A network failure here is not a trusted certificate."],
      recommendationOnly: true,
      category: "certificate",
      evidence: error
    })
  ];
  return {
    findings,
    cert: {
      host,
      level: "unknown",
      authorized: null,
      distrusted: [],
      selfSigned: false,
      weakKey: false,
      sha1: false,
      sct: {
        present: false,
        count: 0,
        wellFormed: false,
        signaturesVerified: false,
        note: "Embedded SCT bytes were parsed for presence only. Signatures were not verified."
      },
      error
    }
  };
}
async function connectPeer(host, port, caPem, timeoutMs = 1e4, lookup, ecdhCurve) {
  const pinned = await pinAddress(host, lookup ?? systemLookup);
  const result = await openHandshake(pinned, host, port, timeoutMs, {
    ca: caPem,
    alpn: ["http/1.1"],
    ...ecdhCurve ? { ecdhCurve } : {}
  });
  return { certs: walkPeer(result.peer), namedGroup: result.namedGroup, protocol: result.protocol };
}
function namedGroupFromSocket(socket) {
  const info = socket.getEphemeralKeyInfo();
  if (!info || typeof info !== "object") return null;
  const record = info;
  if (typeof record.name === "string" && record.name.trim()) return record.name.trim();
  if (typeof record.group === "string" && record.group.trim()) return record.group.trim();
  return null;
}
var LEGACY_PROTOCOL_CIPHERS = [
  "ECDHE-ECDSA-AES128-SHA",
  "ECDHE-RSA-AES128-SHA",
  "ECDHE-ECDSA-AES256-SHA",
  "ECDHE-RSA-AES256-SHA",
  "AES128-SHA",
  "AES256-SHA"
].join(":") + "@SECLEVEL=0";
function openHandshake(pinned, host, port, timeoutMs, options) {
  const servername = isIpLiteral(host) ? void 0 : host;
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: pinned.address,
      port,
      servername,
      ...options.ca ? { ca: options.ca } : {},
      rejectUnauthorized: false,
      ...options.alpn ? { ALPNProtocols: options.alpn } : {},
      ...options.minVersion ? { minVersion: options.minVersion } : {},
      ...options.maxVersion ? { maxVersion: options.maxVersion } : {},
      ...options.ciphers ? { ciphers: options.ciphers } : {},
      ...options.ecdhCurve ? { ecdhCurve: options.ecdhCurve } : {},
      lookup: pinnedLookup(pinned)
    }, () => {
      try {
        const protocol = socket.getProtocol() ?? "";
        const selected = socket.getCipher();
        const namedGroup = namedGroupFromSocket(socket);
        const certificate = socket.getPeerCertificate(true);
        socket.end();
        const cipher = selected.standardName || selected.name;
        if (!protocol || !cipher) reject(new Error("TLS handshake did not complete"));
        else if (!certificate.raw) reject(new Error("TLS peer did not present a certificate"));
        else resolve({ protocol, cipher, peer: certificate, namedGroup });
      } catch (error) {
        socket.destroy();
        reject(error instanceof Error ? error : new Error("TLS inspection failed"));
      }
    });
    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      reject(new Error("TLS connection timed out"));
    });
    socket.on("error", (error) => reject(error));
  });
}
function walkPeer(peer) {
  const out = [];
  const seen = /* @__PURE__ */ new Set();
  let current = peer;
  while (current?.raw) {
    const id = current.fingerprint256 || String(current.raw.length);
    if (seen.has(id)) break;
    seen.add(id);
    out.push(parseCertificate(current.raw));
    const next = current.issuerCertificate;
    if (!next || next === current || !next.raw) break;
    current = next;
  }
  return out;
}
function nameMatches(host, cert) {
  const name = host.toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
  const dns = cert.sanDns.length > 0 ? cert.sanDns : cert.commonName ? [cert.commonName] : [];
  if (cert.sanIp.some((ip) => ip.toLowerCase() === name)) return true;
  return dns.some((pattern) => dnsMatches(name, pattern.toLowerCase().replace(/\.$/, "")));
}
function dnsMatches(host, pattern) {
  if (pattern.startsWith("*.")) {
    const rest = pattern.slice(1);
    return host.endsWith(rest) && host.length > rest.length && !host.slice(0, -rest.length).includes(".");
  }
  return host === pattern;
}
var CNSA_RSA_BITS = 3072;
function pqcReadinessFinding(chain, trusted) {
  const subjectCerts = chain.filter((cert) => !trusted.has(cert.spkiSha256));
  if (subjectCerts.length === 0) return null;
  const rows = subjectCerts.map(describePqcKey);
  const below = rows.some((row) => row.below);
  return netFinding({
    id: "CERT_PQC_READINESS",
    severity: below ? "low" : "informational",
    confidence: rows.every((row) => row.known) ? "high" : "medium",
    title: below ? "Certificate key is below the CNSA 2.0 classical size reference" : "Certificate uses a classical public key",
    summary: `${rows.map((row) => row.sentence).join(" ")} CNSA 2.0 names ML-DSA for signatures and ML-KEM for key establishment. This is a readiness note, not a compliance claim.`,
    why: "NSA CNSA 2.0 names RSA-3072 and ECC P-384 as classical size references during the transition, and ML-DSA and ML-KEM as the post-quantum algorithms. Vigil reports the key it could read.",
    remediation: [
      "Plan for ML-DSA certificates and ML-KEM key establishment. RSA-3072 and P-384 are classical size references in CNSA 2.0, not post-quantum algorithms."
    ],
    recommendationOnly: true,
    category: "certificate",
    evidence: rows.map((row) => row.evidence).join(", ")
  });
}
function describePqcKey(cert) {
  const curve = (cert.namedCurve ?? "").trim();
  if (cert.publicKeyAlgorithm === "rsa") {
    if (cert.publicKeyBits <= 0) {
      return {
        below: false,
        known: false,
        evidence: "rsa-unknown",
        sentence: "An RSA key was observed and its size was not read."
      };
    }
    const below = cert.publicKeyBits < CNSA_RSA_BITS;
    return {
      below,
      known: true,
      evidence: `rsa-${cert.publicKeyBits}`,
      sentence: below ? `RSA-${cert.publicKeyBits} is below the CNSA 2.0 classical size reference of RSA-3072.` : `RSA-${cert.publicKeyBits} is at or above the CNSA 2.0 classical size reference of RSA-3072.`
    };
  }
  if (cert.publicKeyAlgorithm === "ec") {
    const klass = ecReference(curve, cert.publicKeyBits);
    const label = ecLabel(curve, cert.publicKeyBits);
    const evidence = curve ? `ec-${curve}` : cert.publicKeyBits > 0 ? `ec-${cert.publicKeyBits}` : "ec-unknown";
    if (klass === "unknown") {
      return {
        below: false,
        known: false,
        evidence,
        sentence: "An elliptic-curve key was observed and its curve was not read."
      };
    }
    return {
      below: klass === "below",
      known: true,
      evidence,
      sentence: klass === "below" ? `${label} is below the CNSA 2.0 classical ECC reference of P-384.` : `${label} is at or above the CNSA 2.0 classical ECC reference of P-384.`
    };
  }
  return {
    below: false,
    known: false,
    evidence: `${cert.publicKeyAlgorithm}-unknown`,
    sentence: "The key type was not RSA or a NIST elliptic curve this check recognizes. No ML-DSA key was identified."
  };
}
function ecReference(curve, bits2) {
  const name = curve.toLowerCase().replace(/[_-]/g, "");
  if (["secp384r1", "p384", "secp521r1", "p521"].includes(name)) return "meets";
  if (["prime256v1", "secp256r1", "p256", "secp256k1", "secp224r1", "p224", "secp192r1", "p192"].includes(name)) return "below";
  if (!name && bits2 >= 384) return "meets";
  if (!name && bits2 > 0) return "below";
  if (name && bits2 >= 384) return "meets";
  if (name && bits2 > 0 && bits2 < 384) return "below";
  return "unknown";
}
function ecLabel(curve, bits2) {
  const name = curve.toLowerCase().replace(/[_-]/g, "");
  if (name === "secp384r1" || name === "p384") return "P-384";
  if (name === "secp521r1" || name === "p521") return "P-521";
  if (name === "prime256v1" || name === "secp256r1" || name === "p256") return "P-256";
  if (curve && bits2 > 0) return `${curve} (${bits2}-bit)`;
  if (bits2 > 0) return `a ${bits2}-bit elliptic curve`;
  return "an elliptic curve";
}
function isWeak(cert) {
  if (cert.publicKeyBits <= 0) return false;
  if (cert.publicKeyAlgorithm === "rsa") return cert.publicKeyBits < 2048;
  if (cert.publicKeyAlgorithm === "ec") return cert.publicKeyBits < 224;
  return false;
}
function curveName(key) {
  const details = key.asymmetricKeyDetails;
  if (details && "namedCurve" in details && details.namedCurve) return details.namedCurve;
  return "";
}
function keyAlgorithm(key) {
  if (key.asymmetricKeyType === "rsa") return "rsa";
  if (key.asymmetricKeyType === "ec") return "ec";
  return "other";
}
function keyBits(key) {
  const details = key.asymmetricKeyDetails;
  if (details && "modulusLength" in details && details.modulusLength) return details.modulusLength;
  const curve = details && "namedCurve" in details ? details.namedCurve ?? "" : "";
  if (/256|prime256v1|P-256/i.test(curve)) return 256;
  if (/384|P-384/i.test(curve)) return 384;
  if (/521|P-521/i.test(curve)) return 521;
  if (/224/.test(curve)) return 224;
  if (/192/.test(curve)) return 192;
  return 0;
}
function parseAltNames(text) {
  const dns = [];
  const ip = [];
  for (const part of text.split(",")) {
    const dnsName = /DNS:([^,\s]+)/.exec(part)?.[1];
    const ipName = /IP Address:([^,\s]+)/.exec(part)?.[1];
    if (dnsName) dns.push(dnsName);
    if (ipName) ip.push(ipName);
  }
  return { dns, ip };
}
function readLength(raw, offset) {
  const first = raw[offset];
  if (first === void 0) return void 0;
  if (first < 128) return { length: first, next: offset + 1 };
  const bytes = first & 127;
  if (bytes === 0 || offset + 1 + bytes > raw.length) return void 0;
  let length = 0;
  for (let i = 0; i < bytes; i++) length = length << 8 | (raw[offset + 1 + i] ?? 0);
  return { length, next: offset + 1 + bytes };
}
function indexOfBytes(haystack, needle) {
  if (needle.length === 0 || haystack.length < needle.length) return -1;
  for (let i = 0; i <= haystack.length - needle.length; i++) {
    let found = true;
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) {
        found = false;
        break;
      }
    }
    if (found) return i;
  }
  return -1;
}

// packages/netcheck/src/backend.ts
var BACKEND_ERROR_PATH = "/this-page-is-missing";
var BACKEND_KNOWN_PATHS = [
  "/.git/HEAD",
  "/.svn/entries",
  "/server-status",
  "/server-info",
  "/phpinfo.php",
  "/info.php",
  "/elmah.axd",
  "/trace.axd"
];
var PROBE_PATHS = [BACKEND_ERROR_PATH, ...BACKEND_KNOWN_PATHS];
var BODY_SCAN_CHARS = 64 * 1024;

// packages/netcheck/src/pqc.ts
import { execFile } from "node:child_process";
import tls2 from "node:tls";
import { promisify } from "node:util";
var execFileAsync = promisify(execFile);
var HYBRID_GROUP_NAMES = ["X25519MLKEM768", "SecP256r1MLKEM768"];
var LEGACY_DRAFT_GROUP_NAMES = ["X25519Kyber768Draft00"];
var CLASSICAL_FALLBACK_GROUPS = ["X25519", "prime256v1", "secp384r1"];
var HYBRID = /* @__PURE__ */ new Set(["x25519mlkem768", "secp256r1mlkem768"]);
var LEGACY_DRAFT = /* @__PURE__ */ new Set(["x25519kyber768draft00"]);
var CLASSICAL = /* @__PURE__ */ new Set([
  "x25519",
  "x448",
  "prime256v1",
  "secp256r1",
  "p256",
  "secp384r1",
  "p384",
  "secp521r1",
  "p521",
  "secp224r1",
  "p224",
  "secp256k1",
  "ffdhe2048",
  "ffdhe3072",
  "ffdhe4096",
  "ffdhe6144",
  "ffdhe8192"
]);
var supportCache = /* @__PURE__ */ new Map();
function normalizeGroupName(name) {
  return name.trim().toLowerCase().replace(/[_-]/g, "");
}
function classifyGroup(name) {
  if (!name || !name.trim()) return "unknown";
  const normalized = normalizeGroupName(name);
  if (HYBRID.has(normalized)) return "hybrid";
  if (LEGACY_DRAFT.has(normalized)) return "legacy-draft";
  if (CLASSICAL.has(normalized)) return "classical";
  return "unknown";
}
function runtimeSupportsGroup(name) {
  const cached = supportCache.get(name);
  if (cached !== void 0) return cached;
  try {
    tls2.createSecureContext({ ecdhCurve: name });
    supportCache.set(name, true);
    return true;
  } catch {
    supportCache.set(name, false);
    return false;
  }
}
function groupsForOffer(candidates) {
  const supported = candidates.filter((name) => runtimeSupportsGroup(name));
  const hybrid = supported.some((name) => {
    const kind = classifyGroup(name);
    return kind === "hybrid" || kind === "legacy-draft";
  });
  if (!hybrid) return void 0;
  return supported.join(":");
}
function urlScanGroups() {
  return groupsForOffer([
    ...HYBRID_GROUP_NAMES,
    ...LEGACY_DRAFT_GROUP_NAMES,
    ...CLASSICAL_FALLBACK_GROUPS
  ]);
}
function supportedHybridGroups() {
  return [...HYBRID_GROUP_NAMES, ...LEGACY_DRAFT_GROUP_NAMES].filter((name) => runtimeSupportsGroup(name));
}
function opensslSupportsHybridGroups(versionText) {
  const match = /OpenSSL\s+(\d+)\.(\d+)(?:\.(\d+))?/.exec(versionText);
  if (!match) return false;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  if (major > 3) return true;
  if (major < 3) return false;
  return minor >= 5;
}
function groupFromOpenSslText(text) {
  const negotiated = /Negotiated TLS1\.3 group:\s*([A-Za-z0-9_:-]+)/.exec(text);
  if (negotiated?.[1]) return negotiated[1];
  const temp = /(?:Server|Peer) Temp Key:\s*([A-Za-z0-9_:-]+)/.exec(text);
  if (temp?.[1]) return temp[1];
  return null;
}
function keyExchangeFinding(observed) {
  const group = observed.group;
  const evidence = group ? `${observed.status} ${group} via ${observed.source}` : `${observed.status} via ${observed.source}`;
  if (observed.status === "hybrid" && group) {
    return netFinding({
      id: "TLS_PQC_KEY_EXCHANGE",
      severity: "informational",
      confidence: "high",
      title: "TLS handshake negotiated a hybrid post-quantum group",
      summary: `This handshake negotiated ${group}, a hybrid post-quantum key exchange. ${observed.note}`,
      why: "CNSA 2.0 names ML-KEM for key establishment. The group is what this runtime observed. This is a readiness note, not a compliance claim.",
      remediation: ["Keep a classical group as a fallback until clients that do not offer a hybrid can still connect."],
      recommendationOnly: true,
      category: "tls",
      evidence
    });
  }
  if (observed.status === "legacy-draft" && group) {
    return netFinding({
      id: "TLS_PQC_KEY_EXCHANGE",
      severity: "low",
      confidence: "high",
      title: "TLS handshake negotiated a draft hybrid group",
      summary: `This handshake negotiated ${group}, a pre-standard Kyber hybrid. The finalized name is X25519MLKEM768. ${observed.note}`,
      why: "CNSA 2.0 names ML-KEM for key establishment. A draft codepoint is not that algorithm's final name. This is a readiness note, not a compliance claim.",
      remediation: ["Prefer X25519MLKEM768 or SecP256r1MLKEM768 when the TLS stack supports the final hybrid names."],
      recommendationOnly: true,
      category: "tls",
      evidence
    });
  }
  if (observed.status === "classical" && group) {
    return netFinding({
      id: "TLS_PQC_KEY_EXCHANGE",
      severity: "informational",
      confidence: "high",
      title: "TLS handshake negotiated a classical key exchange",
      summary: `This handshake negotiated ${group}. A hybrid post-quantum group was not observed. ${observed.note}`,
      why: "CNSA 2.0 names ML-KEM for key establishment. This is one handshake from this runtime. It is a readiness note, not a compliance claim.",
      remediation: ["Offer a hybrid group such as X25519MLKEM768, with a classical group still available."],
      recommendationOnly: true,
      category: "tls",
      evidence
    });
  }
  return netFinding({
    id: "TLS_PQC_KEY_EXCHANGE",
    severity: "informational",
    confidence: "low",
    title: "TLS key exchange group was not exposed",
    summary: observed.note || "The TLS stack did not report a negotiated group. Vigil is not guessing.",
    why: "CNSA 2.0 names ML-KEM for key establishment. When the group name is missing, this check reports unknown. This is a readiness note, not a compliance claim.",
    remediation: ["Re-run the check on a TLS stack that can name the negotiated group, or that can offer one hybrid group at a time."],
    recommendationOnly: true,
    category: "tls",
    evidence
  });
}
async function concludeKeyExchange(input) {
  const primaryClass = classifyGroup(input.primaryNamedGroup);
  if (primaryClass === "hybrid" && input.primaryNamedGroup) {
    return {
      status: "hybrid",
      group: input.primaryNamedGroup,
      source: "node",
      note: "The TLS stack named this group on the handshake."
    };
  }
  const negotiated = [];
  for (const group of input.hybridGroups) {
    let result;
    try {
      result = await input.probe(group);
    } catch (error) {
      if (error instanceof UrlRejected) throw error;
      continue;
    }
    if (!result.completed) continue;
    const offered = classifyGroup(group);
    const reported = classifyGroup(result.namedGroup);
    if (result.namedGroup && reported !== "unknown" && normalizeGroupName(result.namedGroup) !== normalizeGroupName(group)) {
      if (reported === "hybrid" || reported === "legacy-draft") {
        negotiated.push({ group: result.namedGroup, kind: reported });
      }
      continue;
    }
    if (offered === "hybrid" || offered === "legacy-draft") {
      negotiated.push({ group, kind: offered });
    }
  }
  const hybrid = negotiated.find((item) => item.kind === "hybrid");
  if (hybrid) {
    const draftNote = primaryClass === "legacy-draft" && input.primaryNamedGroup ? ` The first handshake named ${input.primaryNamedGroup}, a pre-standard draft.` : "";
    return {
      status: "hybrid",
      group: hybrid.group,
      source: "probe",
      note: `A handshake that offered only ${hybrid.group} completed.${draftNote}`
    };
  }
  const draft = negotiated.find((item) => item.kind === "legacy-draft");
  if (draft || primaryClass === "legacy-draft" && input.primaryNamedGroup) {
    const group = draft?.group ?? input.primaryNamedGroup;
    return {
      status: "legacy-draft",
      group,
      source: draft ? "probe" : "node",
      note: "The finalized hybrid names were not observed on this check."
    };
  }
  if (primaryClass === "classical" && input.primaryNamedGroup) {
    const offered = input.hybridGroups.length > 0 ? "Hybrid-only offers did not complete." : "This runtime did not offer a hybrid group.";
    return {
      status: "classical",
      group: input.primaryNamedGroup,
      source: "node",
      note: offered
    };
  }
  if (input.readOpenSsl) {
    try {
      const named = await input.readOpenSsl();
      const kind = classifyGroup(named);
      if (named && (kind === "hybrid" || kind === "legacy-draft" || kind === "classical")) {
        return {
          status: kind,
          group: named,
          source: "openssl",
          note: "OpenSSL 3.5 or newer reported this group."
        };
      }
      if (named) {
        return {
          status: "unknown",
          group: named,
          source: "openssl",
          note: `OpenSSL reported ${named}. Vigil does not classify that group name.`
        };
      }
    } catch (error) {
      if (error instanceof UrlRejected) throw error;
    }
  }
  return {
    status: "unknown",
    group: input.primaryNamedGroup,
    source: "none",
    note: "The TLS stack did not report a negotiated group. Vigil is not guessing."
  };
}
async function observePqcKeyExchange(host, port, options = {}) {
  const lookup = options.lookup ?? systemLookup;
  const pinned = await pinAddress(host, lookup);
  const timeoutMs = options.timeoutMs ?? 5e3;
  const servername = isIpLiteral(host) ? void 0 : host;
  const connect = options.connect ?? ((input) => dialGroup(pinned, input.servername ? host : pinned.address, input.port, input.groups, input.timeoutMs));
  let primaryNamedGroup = options.primary?.namedGroup ?? null;
  if (!options.primary) {
    const offer = urlScanGroups() ?? "";
    const primary = await connect({
      address: pinned.address,
      family: pinned.family,
      ...servername ? { servername } : {},
      port,
      groups: offer,
      timeoutMs
    });
    primaryNamedGroup = primary.namedGroup;
  }
  const hybridGroups = supportedHybridGroups();
  return concludeKeyExchange({
    primaryNamedGroup,
    hybridGroups,
    probe: (group) => connect({
      address: pinned.address,
      family: pinned.family,
      ...servername ? { servername } : {},
      port,
      groups: group,
      timeoutMs
    }),
    readOpenSsl: () => readOpenSslGroup(pinned, host, port, options)
  });
}
async function readOpenSslGroup(pinned, host, port, options) {
  const version = await (options.opensslVersion ?? defaultOpenSslVersion)();
  if (!version || !opensslSupportsHybridGroups(version)) return null;
  const groups = urlScanGroups() ?? [...HYBRID_GROUP_NAMES, ...CLASSICAL_FALLBACK_GROUPS].join(":");
  const servername = isIpLiteral(host) ? void 0 : host;
  if (options.opensslText) {
    const text = await options.opensslText({
      address: pinned.address,
      family: pinned.family,
      ...servername ? { servername } : {},
      port,
      groups
    });
    return text ? groupFromOpenSslText(text) : null;
  }
  return openSslSClient(pinned, servername, port, groups);
}
async function defaultOpenSslVersion() {
  try {
    const { stdout, stderr } = await execFileAsync("openssl", ["version"], { timeout: 4e3 });
    return `${stdout}
${stderr}`;
  } catch {
    return null;
  }
}
async function openSslSClient(pinned, servername, port, groups) {
  const endpoint = pinned.family === 6 ? `[${pinned.address}]:${port}` : `${pinned.address}:${port}`;
  const args = ["s_client", "-connect", endpoint, "-groups", groups];
  if (servername && /^[A-Za-z0-9.-]+$/.test(servername)) args.push("-servername", servername);
  try {
    const { stdout, stderr } = await execFileAsync("openssl", args, { timeout: 8e3, maxBuffer: 2e5 });
    return groupFromOpenSslText(`${stdout}
${stderr}`);
  } catch (error) {
    const stdout = typeof error === "object" && error && "stdout" in error ? String(error.stdout ?? "") : "";
    const stderr = typeof error === "object" && error && "stderr" in error ? String(error.stderr ?? "") : "";
    return groupFromOpenSslText(`${stdout}
${stderr}`);
  }
}
function dialGroup(pinned, host, port, groups, timeoutMs) {
  const servername = isIpLiteral(host) ? void 0 : host;
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(result);
    };
    const socket = tls2.connect({
      host: pinned.address,
      port,
      ...servername ? { servername } : {},
      rejectUnauthorized: false,
      ALPNProtocols: ["http/1.1"],
      ...groups ? { ecdhCurve: groups } : {},
      lookup: pinnedLookup(pinned)
    }, () => {
      const namedGroup = namedGroupFromSocket(socket);
      finish({ completed: true, namedGroup });
    });
    socket.setTimeout(timeoutMs, () => finish({ completed: false, namedGroup: null }));
    socket.on("error", () => finish({ completed: false, namedGroup: null }));
  });
}

// packages/netcheck/src/deps.ts
function isDockerfile(name) {
  const base2 = name.split("/").pop() ?? name;
  return base2 === "Dockerfile" || base2.startsWith("Dockerfile.") || base2.endsWith(".dockerfile") || base2.toLowerCase() === "dockerfile";
}

// packages/netcheck/src/truststore.ts
import { execFile as execFile2 } from "node:child_process";
import { promisify as promisify2 } from "node:util";
var execFileAsync2 = promisify2(execFile2);

// packages/netcheck/src/doctor.ts
function sharedHostFinding() {
  return netFinding({
    id: "KERNEL_SHARED_HOST",
    severity: "informational",
    title: "Shared-host kernel risk is not visible from here",
    summary: `${kernel_cve_2026_99999_default.name} (${kernel_cve_2026_99999_default.cve}) is a Linux host-kernel bug. This scan cannot see the host kernel, so it does not say whether that host is affected. The same limit applies to CVE-2026-46300.`,
    why: "A page, certificate, and set of headers do not include the kernel of the machine that served them. Shared hosting and a VM whose host is still in the affected range are outside what a site scan can measure.",
    remediation: ["Run vigil doctor on the host that serves this site. A remote scan is not a kernel check."],
    recommendationOnly: true,
    category: "kernel",
    file: "(site)",
    evidence: kernel_cve_2026_99999_default.cve
  });
}

// packages/netcheck/src/rdap.ts
var BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json";
function selectRdapServer(domain, bootstrap) {
  let best;
  for (const [zones, urls] of bootstrap.services) {
    for (const zone of zones) {
      const normalized = zone.toLowerCase().replace(/^\.+/, "");
      if (domain !== normalized && !domain.endsWith(`.${normalized}`)) continue;
      const base2 = urls[0];
      if (base2 && (!best || normalized.length > best.length)) best = { length: normalized.length, base: base2 };
    }
  }
  return best?.base;
}
function registrationDate(document) {
  if (!document || typeof document !== "object") return void 0;
  const events = document.events ?? [];
  return events.find((event) => event.eventAction === "registration" && event.eventDate)?.eventDate;
}
function ageInDays(registeredAt, now) {
  const time = Date.parse(registeredAt);
  if (Number.isNaN(time)) return null;
  return Math.floor((now.getTime() - time) / 864e5);
}
async function lookupDomainAge(host, options = {}) {
  const now = options.now ?? /* @__PURE__ */ new Date();
  const domain = registrableDomain(host.toLowerCase());
  const shared = {
    ...options.fetchImpl ? { fetchImpl: options.fetchImpl } : {},
    ...options.lookup ? { lookup: options.lookup } : {},
    ...options.signal ? { signal: options.signal } : {},
    timeoutMs: 5e3
  };
  try {
    const bootstrap = await safeFetch(options.bootstrapUrl ?? BOOTSTRAP_URL, shared);
    if (bootstrap.status < 200 || bootstrap.status >= 300) throw new Error("RDAP bootstrap failed");
    const document = JSON.parse(bootstrap.body);
    const base2 = selectRdapServer(domain, document);
    if (!base2) throw new Error("No RDAP server for this domain");
    const root = base2.endsWith("/") ? base2 : `${base2}/`;
    const query = new URL(`domain/${encodeURIComponent(domain)}`, root).toString();
    const response = await safeFetch(query, shared);
    if (response.status < 200 || response.status >= 300) throw new Error(`RDAP status ${response.status}`);
    const registeredAt = registrationDate(JSON.parse(response.body));
    if (!registeredAt) throw new Error("RDAP response has no registration date");
    const ageDays = ageInDays(registeredAt, now);
    return ageDays === null ? { ageDays: null, registeredAt, error: "RDAP registration date is not valid" } : { ageDays, registeredAt };
  } catch (error) {
    return { ageDays: null, error: error instanceof Error ? error.message : "RDAP lookup failed" };
  }
}
async function crtShEarliest(registrable, fetchImpl) {
  try {
    const response = await fetchImpl(`https://crt.sh/?q=${encodeURIComponent(registrable)}&output=json`);
    if (!response.ok) throw new Error(`crt.sh status ${response.status}`);
    const rows = await response.json();
    const times = rows.map((row) => Date.parse(row.not_before ?? "")).filter((time) => !Number.isNaN(time));
    if (times.length === 0) return {};
    return { earliest: new Date(Math.min(...times)).toISOString() };
  } catch (error) {
    return { error: error instanceof Error ? error.message : "crt.sh failed" };
  }
}

// packages/netcheck/src/agent-page.ts
var AGENT_EXTRA_PATHS = ["/robots.txt", "/llms.txt", "/llm.txt", "/.well-known/llms.txt"];
var HEADER_VALUE_CAP = 8192;
var KIND_WORD = {
  identity: "identity",
  credential: "a credential",
  behavior: "a behavior change"
};
var SURFACE_WORD = {
  body: "Visible page text",
  hidden: "Hidden page text",
  meta: "Page metadata",
  robots: "robots.txt",
  llms: "llms.txt",
  header: "A response header"
};
async function agentPageFindings(options) {
  const matches = [
    ...inspectHtml(options.html),
    ...headerMatches(options.headers)
  ];
  const unread = [];
  const failed = [];
  let robots = "";
  let llms = "";
  const extraHeaders = [];
  for (const path of AGENT_EXTRA_PATHS) {
    if (!options.budget()) {
      unread.push(path);
      continue;
    }
    let response;
    try {
      response = await options.fetchExtra(new URL(path, options.origin).toString());
    } catch {
      failed.push(path);
      continue;
    }
    if (response.status < 200 || response.status >= 300) failed.push(path);
    if (path === "/robots.txt") robots += `
${response.body}`;
    else llms += `
${response.body}`;
    extraHeaders.push(response.headers);
  }
  const robotsMatch = detectAgentDirected(robots, "robots");
  const llmsMatch = detectAgentDirected(llms, "llms");
  if (robotsMatch) matches.push(robotsMatch);
  if (llmsMatch) matches.push(llmsMatch);
  for (const headers of extraHeaders) matches.push(...headerMatches(headers));
  return [...dedupedFindings(matches), ...unread.map(unreadFinding2), ...failed.map(failedFinding)];
}
function redactInstructionHeaders(headers) {
  const out = {};
  for (const [name, value] of Object.entries(headers)) {
    const list = Array.isArray(value) ? value : [value];
    const redacted = list.map((item) => detectAgentDirected(`${name}: ${item}`, "header") || detectAgentDirected(item, "header") ? "[redacted agent instruction]" : item);
    out[name] = Array.isArray(value) ? redacted : redacted[0] ?? "";
  }
  return out;
}
function headerMatches(headers) {
  const lines = [];
  for (const [name, value] of Object.entries(headers)) {
    const joined = Array.isArray(value) ? value.join(", ") : value;
    lines.push(`${name}: ${joined.slice(0, HEADER_VALUE_CAP)}`);
  }
  const match = detectAgentDirected(lines.join("\n"), "header");
  return match ? [match] : [];
}
function dedupedFindings(matches) {
  const seen = /* @__PURE__ */ new Set();
  const findings = [];
  for (const match of matches) {
    const file = surfaceFile(match.surface);
    const key = `${match.kind}:${file}`;
    if (seen.has(key)) continue;
    seen.add(key);
    findings.push(agentFinding(match, file));
  }
  return findings;
}
function agentFinding(match, file) {
  const asked = KIND_WORD[match.kind];
  return netFinding({
    id: "AGENT_DIRECTED_REQUEST",
    severity: "high",
    title: "Agent-directed request",
    summary: `${SURFACE_WORD[match.surface]} addressed an agent and asked for ${asked}.`,
    why: `The page addressed an agent and asked for ${asked}. Vigil did not follow the instruction. The check read the static response only. Text added by script, or hidden only by an external stylesheet, was not part of this check.`,
    remediation: [
      "Do not let an agent act on text from this page.",
      "Do not put identity or credentials into a request the page asked for."
    ],
    recommendationOnly: true,
    category: "agent-instruction",
    file,
    evidence: `${SURFACE_WORD[match.surface]} asked for ${asked}. Instruction text is omitted.`
  });
}
function failedFinding(path) {
  const label = path === "/robots.txt" ? "robots.txt" : path.replace(/^\//, "");
  return netFinding({
    id: "AGENT_DIRECTED_REQUEST",
    severity: "informational",
    title: "Agent file was not verified",
    summary: `${label} is unverified/fetch failed.`,
    why: "A failed fetch is not a clean result. Vigil did not read the file and does not describe it as reviewed.",
    remediation: ["Fetch this file again before treating the page check as complete."],
    recommendationOnly: true,
    category: "agent-instruction",
    file: path === "/robots.txt" ? "(page:robots.txt)" : "(page:llms.txt)",
    evidence: "unverified/fetch failed"
  });
}
function unreadFinding2(path) {
  const label = path === "/robots.txt" ? "robots.txt" : path.replace(/^\//, "");
  return netFinding({
    id: "AGENT_DIRECTED_REQUEST",
    severity: "informational",
    title: "Agent file was not read",
    summary: `${label} was not read because the fetch budget was spent.`,
    why: "An omitted file is not a clean result. Vigil did not fetch it and does not describe it as reviewed.",
    remediation: ["Scan the URL again when the fetch budget can include this file."],
    recommendationOnly: true,
    category: "agent-instruction",
    file: path === "/robots.txt" ? "(page:robots.txt)" : "(page:llms.txt)",
    evidence: label
  });
}

// packages/netcheck/src/scan-url.ts
async function scanUrl(input, options) {
  const started = Date.now();
  const now = options.now ?? /* @__PURE__ */ new Date();
  const limits = options.limits ?? DEFAULT_LIMITS;
  const fetchImpl = options.fetchImpl ?? fetch;
  const page = await safeFetch(input, {
    ...options.lookup ? { lookup: options.lookup } : {},
    fetchImpl,
    maxBytes: limits.liveResponseBytes,
    timeoutMs: limits.wallClockMs
  });
  const finalUrl = new URL(page.url);
  const budget = () => Date.now() - started < limits.wallClockMs;
  const files = [{ name: safeName(finalUrl.pathname, "index.html"), content: page.body }];
  if (budget()) {
    for (const src of scriptSources(page.body).slice(0, 4)) {
      const target = sameOrigin(finalUrl, src);
      if (!target || !budget()) continue;
      try {
        const script = await safeFetch(target.toString(), {
          ...options.lookup ? { lookup: options.lookup } : {},
          fetchImpl,
          maxBytes: limits.liveResponseBytes,
          timeoutMs: Math.max(1, limits.wallClockMs - (Date.now() - started))
        });
        files.push({ name: safeName(target.pathname, "script.js"), content: script.body });
      } catch {
        continue;
      }
    }
  }
  const headerResult = headerFindings(page.url, page.headers);
  const certPromise = finalUrl.protocol === "https:" ? loadCert(finalUrl, options, now) : Promise.resolve(null);
  const rdapPromise = lookupDomainAge(finalUrl.hostname, {
    fetchImpl,
    now,
    ...options.lookup ? { lookup: options.lookup } : {}
  });
  const [certResult, rdap] = await Promise.all([certPromise, rdapPromise]);
  const html = page.body;
  const wp = wordpressSignals(html);
  if (wp.present && !wp.version && budget()) {
    try {
      const readme = await safeFetch(new URL("/readme.html", finalUrl.origin).toString(), {
        ...options.lookup ? { lookup: options.lookup } : {},
        fetchImpl,
        maxBytes: limits.liveResponseBytes,
        timeoutMs: Math.max(1, limits.wallClockMs - (Date.now() - started))
      });
      const version = wordpressReadmeVersion(readme.body);
      if (version) wp.version = version;
    } catch {
    }
  }
  const setCookies = cookieValues(page.headers["set-cookie"]);
  const php = evaluatePhp({
    headers: stringHeaders(page.headers),
    url: page.url,
    body: html,
    setCookies,
    audience: options.audience
  });
  const assessment = assessSite({
    host: finalUrl.hostname,
    allowlist: options.allowHosts,
    ageDays: rdap.ageDays,
    html,
    pageUrl: page.url
  });
  const reputation = [
    await disabledReputation("safe-browsing").check({ host: finalUrl.hostname, registrableDomain: assessment.registrableDomain }),
    await disabledReputation("phishtank").check({ host: finalUrl.hostname, registrableDomain: assessment.registrableDomain })
  ];
  if (options.ct) {
    const ct = await crtShEarliest(registrableDomain(finalUrl.hostname), fetchImpl);
    reputation.push({
      provider: "crt.sh",
      status: ct.error ? "unknown" : "clean",
      ...ct.earliest ? { detail: `earliest ${ct.earliest}` } : {},
      ...ct.error ? { detail: ct.error } : {}
    });
  }
  const extra = [...headerResult.findings];
  if (certResult) {
    extra.push(...certResult.evaluation.findings, ...tlsRecommendation({ scheme: finalUrl.protocol, authorized: certResult.evaluation.cert.authorized, ...certResult.evaluation.cert.error ? { error: certResult.evaluation.cert.error } : {} }));
    if (certResult.keyExchange) extra.push(keyExchangeFinding(certResult.keyExchange));
  } else extra.push(...tlsRecommendation({ scheme: finalUrl.protocol, authorized: null }));
  for (const signal of assessment.signals) {
    extra.push(netFinding({
      id: signal.id,
      severity: signal.severity,
      title: signal.title,
      summary: signal.summary,
      why: "The hostname, page text, or domain age matched a bundled fake-site check. No page content is stored.",
      remediation: ["Treat the host as untrusted until the name, certificate, and form target are confirmed."],
      recommendationOnly: signal.recommendationOnly,
      category: "phishing",
      evidence: signal.summary
    }));
  }
  const exposure2 = classifyPhpExposure(stringHeaders(page.headers));
  extra.push(netFinding({
    id: PHP2SHELL_RULE,
    severity: exposure2.severity,
    title: exposure2.title,
    summary: exposure2.summary,
    why: exposure2.status === "exposed" ? `The class comes from the X-Powered-By and Server headers already on this response. Vigil did not send another request. ${php_cve_2026_109618_default.knownExploited}` : "The class comes from the X-Powered-By and Server headers already on this response. Vigil did not send another request.",
    remediation: exposure2.status === "exposed" ? [php_cve_2026_109618_default.upgrade, php_cve_2026_109618_default.mitigation, php_cve_2026_109618_default.kevAction] : exposure2.status === "hidden" ? [php_cve_2026_109618_default.upgrade, php_cve_2026_109618_default.mitigation] : ["Those headers do not show an unpatched PHP version."],
    recommendationOnly: true,
    category: "vulnerability",
    confidence: exposure2.confidence,
    evidence: exposure2.version ? `${exposure2.status} PHP/${exposure2.version}` : exposure2.status
  }));
  if (php.status === "vulnerable" || php.status === "suspected") {
    extra.push(netFinding({
      id: "PHP_CVE_2026_109618",
      severity: php.severity === "informational" ? "high" : php.severity,
      title: php.status === "vulnerable" ? "Upgrade PHP" : "PHP detected without a version",
      summary: php.version ? `Upgrade PHP. PHP ${php.version} is below the fixed release for CVE-2026-109618 and CVE-2026-109619. CVE-2026-115560 still has no patched release.` : "The response looks like PHP, but no PHP/x.y.z version was disclosed. Upgrade PHP if this server runs it. CVE-2026-115560 still has no patched release.",
      why: `${options.audience === "owner" ? "A confirmed vulnerable version on the owner's scan is a critical deploy block. A missing version stays a recommendation." : "A visitor scan warns instead of blocking, because the visitor does not control the server."}${php.version ? ` ${php_cve_2026_109618_default.knownExploited}` : ""}`,
      remediation: php.version ? [php_cve_2026_109618_default.upgrade, php_cve_2026_109618_default.mitigation, phpSessionUnfixedLine(), php_cve_2026_109618_default.kevAction] : [php_cve_2026_109618_default.upgrade, php_cve_2026_109618_default.mitigation, phpSessionUnfixedLine()],
      recommendationOnly: php.recommendationOnly,
      category: "vulnerability",
      confidence: php.version ? "high" : "medium",
      evidence: php.version ?? "version not disclosed"
    }));
  }
  if (php.status === "fixed") {
    const note = phpSessionProgressNote(php.version);
    extra.push(netFinding({
      id: note.id,
      severity: "informational",
      title: note.title,
      summary: note.summary,
      why: "The 21 October 2026 PHP releases fix CVE-2026-109618 and CVE-2026-109619. PHP's 23 October note says they do not fix CVE-2026-115560, and no patched release exists yet.",
      remediation: note.remediation,
      recommendationOnly: true,
      category: "vulnerability",
      confidence: "medium",
      evidence: php.version ?? "version not disclosed"
    }));
  }
  const wordpressFloor = wp.version ? wordpressCoreFixedRelease(wp.version) : null;
  const wordpress87902Floor = wp.version ? wordpress87902FixedRelease(wp.version) : null;
  if (wp.present) {
    extra.push(netFinding({
      id: "WP_FINGERPRINT",
      severity: "informational",
      title: "WordPress fingerprint",
      summary: wp.version ? `WordPress ${wp.version} was disclosed by public markup.` : "The page references WordPress paths or a generator tag.",
      why: "This is a passive fingerprint. Vigil fetched at most one extra public readme when the version was missing.",
      remediation: ["Remove the generator tag and public readme if the version does not need to be disclosed."],
      recommendationOnly: true,
      category: "vulnerability",
      evidence: wp.version ?? "wordpress"
    }));
    if (wp.version && wordpressFloor) {
      extra.push(netFinding({
        id: "WP_CVE_2026_119977",
        severity: options.audience === "owner" ? "critical" : "high",
        title: "Upgrade WordPress",
        summary: `WordPress ${wp.version} is below ${wordpressFloor} on that release line. CVE-2026-119977 still applies to that line.`,
        why: `${options.audience === "owner" ? "A confirmed WordPress version on the owner's scan is a critical deploy block." : "A visitor scan warns, because the visitor does not control the server."} ${wordpress_cve_2026_119977_default.knownExploited}`,
        remediation: [
          `Upgrade WordPress to ${wordpressFloor} or a later patch on that line.`,
          wordpress_cve_2026_119977_default.kevAction
        ],
        recommendationOnly: options.audience !== "owner",
        category: "vulnerability",
        confidence: "high",
        evidence: wp.version
      }));
    }
    if (wp.version && wordpress87902Floor) {
      extra.push(netFinding({
        id: "WP_CVE_2026_87902",
        severity: options.audience === "owner" ? "critical" : "high",
        title: "Upgrade WordPress",
        summary: `WordPress ${wp.version} is below ${wordpress87902Floor} on that release line. CVE-2026-87902 still applies to that line.`,
        why: `${options.audience === "owner" ? "A confirmed WordPress version on the owner's scan is a critical deploy block." : "A visitor scan warns, because the visitor does not control the server."} ${wordpress_cve_2026_87902_default.knownExploited}`,
        remediation: [
          `Upgrade WordPress to ${wordpress87902Floor} or a later patch on that line.`,
          wordpress_cve_2026_87902_default.kevAction
        ],
        recommendationOnly: options.audience !== "owner",
        category: "vulnerability",
        confidence: "high",
        evidence: wp.version
      }));
    }
  }
  extra.push(...await agentPageFindings({
    html: page.body,
    headers: page.headers,
    budget,
    origin: finalUrl.origin,
    fetchExtra: (url) => safeFetch(url, {
      ...options.lookup ? { lookup: options.lookup } : {},
      fetchImpl,
      maxBytes: limits.liveResponseBytes,
      timeoutMs: Math.max(1, limits.wallClockMs - (Date.now() - started))
    })
  }));
  extra.push(sharedHostFinding());
  if (page.truncated) {
    extra.push(netFinding({
      id: "FETCH_TRUNCATED",
      severity: "medium",
      title: "Response exceeded the size cap",
      summary: `The body was truncated at ${limits.liveResponseBytes} bytes.`,
      why: "Vigil stops reading so a large response cannot exhaust the scanner. Findings below that cut may be missed.",
      remediation: ["Scan the source files directly if the live page is larger than the cap."],
      recommendationOnly: true,
      category: "limits",
      evidence: `${limits.liveResponseBytes} bytes`
    }));
  }
  const filtered = dropCspMissing(extra, page.headers);
  const checks = {
    cert: certResult?.evaluation.cert ?? null,
    domain: {
      host: assessment.host,
      registrableDomain: assessment.registrableDomain,
      level: assessment.level,
      ageDays: rdap.ageDays,
      ...rdap.registeredAt ? { registeredAt: rdap.registeredAt } : {},
      ...assessment.lookalike ? { lookalike: assessment.lookalike } : {},
      mixedScript: assessment.mixedScript,
      ipLiteral: assessment.ipLiteral,
      suspiciousTld: assessment.suspiciousTld,
      freeHosting: assessment.freeHosting,
      subdomainDepth: assessment.subdomainDepth,
      credentialForm: assessment.credentialForm,
      credentialCrossOrigin: assessment.credentialCrossOrigin,
      credentialInsecure: assessment.credentialInsecure,
      ...assessment.brandImpersonation ? { brandImpersonation: assessment.brandImpersonation } : {},
      reputation,
      ...rdap.error ? { error: rdap.error } : {}
    },
    vulns: [
      ...php.status === "not-applicable" ? [] : [{
        advisoryId: php_cve_2026_109618_default.id,
        cves: [...php_cve_2026_109618_default.cves],
        component: "php",
        ...php.version ? { detectedVersion: php.version } : {},
        status: php.status,
        audience: options.audience,
        level: php.level === "ok" ? "ok" : php.level === "block" ? "block" : php.level === "info" ? "info" : "warn",
        mitigation: `${php_cve_2026_109618_default.upgrade} ${php_cve_2026_109618_default.mitigation}`
      }],
      ...php.status === "not-applicable" ? [] : [{
        advisoryId: php_cve_2026_115560_default.id,
        cves: [...php_cve_2026_115560_default.cves],
        component: "php",
        ...php.version ? { detectedVersion: php.version } : {},
        status: "suspected",
        audience: options.audience,
        level: "info",
        mitigation: php.status === "fixed" ? php_cve_2026_115560_default.mitigation : phpSessionUnfixedLine()
      }],
      ...wp.present ? [{
        advisoryId: "WP-FINGERPRINT",
        cves: [],
        component: "wordpress",
        ...wp.version ? { detectedVersion: wp.version } : {},
        status: "fingerprint",
        audience: options.audience,
        level: "info"
      }] : [],
      ...wp.version && wordpressFloor ? [{
        advisoryId: wordpress_cve_2026_119977_default.id,
        cves: [...wordpress_cve_2026_119977_default.cves],
        component: "wordpress",
        detectedVersion: wp.version,
        status: "vulnerable",
        audience: options.audience,
        level: options.audience === "owner" ? "block" : "warn",
        mitigation: `Upgrade WordPress to ${wordpressFloor} or a later patch on that line.`
      }] : [],
      ...wp.version && wordpress87902Floor ? [{
        advisoryId: wordpress_cve_2026_87902_default.id,
        cves: [...wordpress_cve_2026_87902_default.cves],
        component: "wordpress",
        detectedVersion: wp.version,
        status: "vulnerable",
        audience: options.audience,
        level: options.audience === "owner" ? "block" : "warn",
        mitigation: `Upgrade WordPress to ${wordpress87902Floor} or a later patch on that line.`
      }] : []
    ],
    deps: []
  };
  const result = await scanFilesWithPrompt(files, {
    sourceType: "url",
    limits,
    ...options.hostingHint ? { hostingHint: options.hostingHint } : {},
    ...options.prompt ? { prompt: options.prompt } : {},
    ...options.apiKey ? { apiKey: options.apiKey } : {},
    domain: finalUrl.hostname,
    liveCsp: Boolean(stringHeaders(page.headers)["content-security-policy"]),
    now,
    latencyMs: Date.now() - started,
    intelVersion: options.intelVersion ?? INTEL_VERSION,
    extraFindings: filtered,
    checks,
    headers: flatHeaders(redactInstructionHeaders(page.headers)),
    cookies: headerResult.cookies.map((cookie) => ({
      name: cookie.name,
      secure: cookie.secure,
      httpOnly: cookie.httpOnly,
      sameSite: cookie.sameSite
    })),
    ...certResult ? {
      tls: {
        authorized: certResult.evaluation.cert.authorized,
        ...certResult.evaluation.cert.issuer ? { issuer: certResult.evaluation.cert.issuer } : {},
        daysRemaining: certResult.evaluation.cert.daysRemaining ?? null,
        ...certResult.evaluation.cert.error ? { error: certResult.evaluation.cert.error } : {}
      }
    } : {},
    fetchImpl
  });
  return result;
}
async function loadCert(url, options, now) {
  const host = url.hostname.replace(/^\[|\]$/g, "");
  const port = url.port ? Number(url.port) : 443;
  try {
    if (options.inspectChain) {
      const evaluation2 = await options.inspectChain(host, port);
      const keyExchange2 = options.observeKeyExchange ? await options.observeKeyExchange(host, port) : null;
      return { evaluation: evaluation2, keyExchange: keyExchange2 };
    }
    const pem = readMozillaPem();
    const groups = urlScanGroups();
    const peer = await connectPeer(host, port, pem, 1e4, options.lookup, groups);
    const evaluation = evaluateCertificateChain(peer.certs, { host, now, trustedSpki: anchorSpkiHashes(pem) });
    const keyExchange = options.observeKeyExchange ? await options.observeKeyExchange(host, port) : await observePqcKeyExchange(host, port, {
      ...options.lookup ? { lookup: options.lookup } : {},
      primary: { namedGroup: peer.namedGroup },
      timeoutMs: 5e3
    });
    return { evaluation, keyExchange };
  } catch (error) {
    if (error instanceof UrlRejected) throw error;
    return {
      evaluation: unavailableCertificate(host, error instanceof Error ? error.message : "Certificate inspection failed"),
      keyExchange: null
    };
  }
}
function safeName(pathname, fallback) {
  const trimmed = pathname.replace(/^\/+/, "").replaceAll("\\", "/");
  return trimmed && trimmed !== "." && trimmed !== ".." ? trimmed : fallback;
}
function scriptSources(html) {
  return [...html.matchAll(/<script\b[^>]*\bsrc\s*=\s*['"]([^'"]+)['"]/gi)].flatMap((match) => match[1] ? [match[1]] : []);
}
function sameOrigin(page, src) {
  try {
    const next = new URL(src, page);
    if (next.origin !== page.origin) return void 0;
    if (next.protocol !== "http:" && next.protocol !== "https:") return void 0;
    return next;
  } catch {
    return void 0;
  }
}
function cookieValues(value) {
  if (!value) return [];
  return Array.isArray(value) ? value : [value];
}
function stringHeaders(headers) {
  const out = {};
  for (const [key, value] of Object.entries(headers)) {
    out[key] = Array.isArray(value) ? value.join(", ") : value;
  }
  return out;
}
function flatHeaders(headers) {
  return stringHeaders(headers);
}

// packages/netcheck/src/native-host.ts
var NATIVE_HOST_MAX_OUTGOING_BYTES = 64 * 1024;

// apps/demo/src/handle.ts
import { createHash as createHash3 } from "node:crypto";

// apps/demo/src/limit.ts
function createLimiter(perClient, perInstance, windowMs) {
  const clients = /* @__PURE__ */ new Map();
  const instance = [];
  function prune(stamps, now) {
    const cutoff = now - windowMs;
    while (stamps.length > 0 && (stamps[0]?.at ?? 0) <= cutoff) stamps.shift();
  }
  return {
    take(key, now) {
      prune(instance, now);
      if (instance.length >= perInstance) return false;
      const stamps = clients.get(key) ?? [];
      prune(stamps, now);
      if (stamps.length >= perClient) {
        if (stamps.length === 0) clients.delete(key);
        else clients.set(key, stamps);
        return false;
      }
      const stamp = { at: now };
      stamps.push(stamp);
      instance.push(stamp);
      clients.set(key, stamps);
      if (clients.size > 200) {
        const oldest = clients.keys().next().value;
        if (oldest !== void 0) clients.delete(oldest);
      }
      return true;
    }
  };
}
var CLIENT_LIMIT = 10;
var INSTANCE_LIMIT = 30;
var LIMIT_WINDOW_MS = 6e4;
var limiter = createLimiter(CLIENT_LIMIT, INSTANCE_LIMIT, LIMIT_WINDOW_MS);

// apps/demo/src/scan.ts
import tls3 from "node:tls";

// apps/cli/src/files.ts
import { readdirSync, readFileSync as readFileSync2, statSync } from "node:fs";
import { basename, extname, join as join2, relative } from "node:path";

// node_modules/.pnpm/fflate@0.8.3/node_modules/fflate/esm/index.mjs
import { createRequire } from "module";
var require2 = createRequire("/");
var _a;
var Worker;
var isMarkedAsUntransferable;
try {
  _a = require2("worker_threads"), Worker = _a.Worker, isMarkedAsUntransferable = _a.isMarkedAsUntransferable;
} catch (e) {
}
var u8 = Uint8Array;
var u16 = Uint16Array;
var i32 = Int32Array;
var fleb = new u8([
  0,
  0,
  0,
  0,
  0,
  0,
  0,
  0,
  1,
  1,
  1,
  1,
  2,
  2,
  2,
  2,
  3,
  3,
  3,
  3,
  4,
  4,
  4,
  4,
  5,
  5,
  5,
  5,
  0,
  /* unused */
  0,
  0,
  /* impossible */
  0
]);
var fdeb = new u8([
  0,
  0,
  0,
  0,
  1,
  1,
  2,
  2,
  3,
  3,
  4,
  4,
  5,
  5,
  6,
  6,
  7,
  7,
  8,
  8,
  9,
  9,
  10,
  10,
  11,
  11,
  12,
  12,
  13,
  13,
  /* unused */
  0,
  0
]);
var clim = new u8([16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]);
var freb = function(eb, start) {
  var b = new u16(31);
  for (var i = 0; i < 31; ++i) {
    b[i] = start += 1 << eb[i - 1];
  }
  var r = new i32(b[30]);
  for (var i = 1; i < 30; ++i) {
    for (var j = b[i]; j < b[i + 1]; ++j) {
      r[j] = j - b[i] << 5 | i;
    }
  }
  return { b, r };
};
var _a = freb(fleb, 2);
var fl = _a.b;
var revfl = _a.r;
fl[28] = 258, revfl[258] = 28;
var _b = freb(fdeb, 0);
var fd = _b.b;
var revfd = _b.r;
var rev = new u16(32768);
for (i = 0; i < 32768; ++i) {
  x = (i & 43690) >> 1 | (i & 21845) << 1;
  x = (x & 52428) >> 2 | (x & 13107) << 2;
  x = (x & 61680) >> 4 | (x & 3855) << 4;
  rev[i] = ((x & 65280) >> 8 | (x & 255) << 8) >> 1;
}
var x;
var i;
var hMap = (function(cd, mb, r) {
  var s = cd.length;
  var i = 0;
  var l = new u16(mb);
  for (; i < s; ++i) {
    if (cd[i])
      ++l[cd[i] - 1];
  }
  var le = new u16(mb);
  for (i = 1; i < mb; ++i) {
    le[i] = le[i - 1] + l[i - 1] << 1;
  }
  var co;
  if (r) {
    co = new u16(1 << mb);
    var rvb = 15 - mb;
    for (i = 0; i < s; ++i) {
      if (cd[i]) {
        var sv = i << 4 | cd[i];
        var r_1 = mb - cd[i];
        var v = le[cd[i] - 1]++ << r_1;
        for (var m = v | (1 << r_1) - 1; v <= m; ++v) {
          co[rev[v] >> rvb] = sv;
        }
      }
    }
  } else {
    co = new u16(s);
    for (i = 0; i < s; ++i) {
      if (cd[i]) {
        co[i] = rev[le[cd[i] - 1]++] >> 15 - cd[i];
      }
    }
  }
  return co;
});
var flt = new u8(288);
for (i = 0; i < 144; ++i)
  flt[i] = 8;
var i;
for (i = 144; i < 256; ++i)
  flt[i] = 9;
var i;
for (i = 256; i < 280; ++i)
  flt[i] = 7;
var i;
for (i = 280; i < 288; ++i)
  flt[i] = 8;
var i;
var fdt = new u8(32);
for (i = 0; i < 32; ++i)
  fdt[i] = 5;
var i;
var flrm = /* @__PURE__ */ hMap(flt, 9, 1);
var fdrm = /* @__PURE__ */ hMap(fdt, 5, 1);
var max = function(a) {
  var m = a[0];
  for (var i = 1; i < a.length; ++i) {
    if (a[i] > m)
      m = a[i];
  }
  return m;
};
var bits = function(d, p, m) {
  var o = p / 8 | 0;
  return (d[o] | d[o + 1] << 8) >> (p & 7) & m;
};
var bits16 = function(d, p) {
  var o = p / 8 | 0;
  return (d[o] | d[o + 1] << 8 | d[o + 2] << 16) >> (p & 7);
};
var shft = function(p) {
  return (p + 7) / 8 | 0;
};
var slc = function(v, s, e) {
  if (s == null || s < 0)
    s = 0;
  if (e == null || e > v.length)
    e = v.length;
  return new u8(v.subarray(s, e));
};
var ec = [
  "unexpected EOF",
  "invalid block type",
  "invalid length/literal",
  "invalid distance",
  "stream finished",
  "no stream handler",
  ,
  // determined by compression function
  "no callback",
  "invalid UTF-8 data",
  "extra field too long",
  "date not in range 1980-2099",
  "filename too long",
  "stream finishing",
  "invalid zip data"
  // determined by unknown compression method
];
var err = function(ind, msg, nt) {
  var e = new Error(msg || ec[ind]);
  e.code = ind;
  if (Error.captureStackTrace)
    Error.captureStackTrace(e, err);
  if (!nt)
    throw e;
  return e;
};
var inflt = function(dat, st, buf, dict) {
  var sl = dat.length, dl = dict ? dict.length : 0;
  if (!sl || st.f && !st.l)
    return buf || new u8(0);
  var noBuf = !buf;
  var resize = noBuf || st.i != 2;
  var noSt = st.i;
  if (noBuf)
    buf = new u8(sl * 3);
  var cbuf = function(l2) {
    var bl = buf.length;
    if (l2 > bl) {
      var nbuf = new u8(Math.max(bl * 2, l2));
      nbuf.set(buf);
      buf = nbuf;
    }
  };
  var final = st.f || 0, pos = st.p || 0, bt = st.b || 0, lm = st.l, dm = st.d, lbt = st.m, dbt = st.n;
  var tbts = sl * 8;
  do {
    if (!lm) {
      final = bits(dat, pos, 1);
      var type = bits(dat, pos + 1, 3);
      pos += 3;
      if (!type) {
        var s = shft(pos) + 4, l = dat[s - 4] | dat[s - 3] << 8, t = s + l;
        if (t > sl) {
          if (noSt)
            err(0);
          break;
        }
        if (resize)
          cbuf(bt + l);
        buf.set(dat.subarray(s, t), bt);
        st.b = bt += l, st.p = pos = t * 8, st.f = final;
        continue;
      } else if (type == 1)
        lm = flrm, dm = fdrm, lbt = 9, dbt = 5;
      else if (type == 2) {
        var hLit = bits(dat, pos, 31) + 257, hcLen = bits(dat, pos + 10, 15) + 4;
        var tl = hLit + bits(dat, pos + 5, 31) + 1;
        pos += 14;
        var ldt = new u8(tl);
        var clt = new u8(19);
        for (var i = 0; i < hcLen; ++i) {
          clt[clim[i]] = bits(dat, pos + i * 3, 7);
        }
        pos += hcLen * 3;
        var clb = max(clt), clbmsk = (1 << clb) - 1;
        var clm = hMap(clt, clb, 1);
        for (var i = 0; i < tl; ) {
          var r = clm[bits(dat, pos, clbmsk)];
          pos += r & 15;
          var s = r >> 4;
          if (s < 16) {
            ldt[i++] = s;
          } else {
            var c = 0, n = 0;
            if (s == 16)
              n = 3 + bits(dat, pos, 3), pos += 2, c = ldt[i - 1];
            else if (s == 17)
              n = 3 + bits(dat, pos, 7), pos += 3;
            else if (s == 18)
              n = 11 + bits(dat, pos, 127), pos += 7;
            while (n--)
              ldt[i++] = c;
          }
        }
        var lt = ldt.subarray(0, hLit), dt = ldt.subarray(hLit);
        lbt = max(lt);
        dbt = max(dt);
        lm = hMap(lt, lbt, 1);
        dm = hMap(dt, dbt, 1);
      } else
        err(1);
      if (pos > tbts) {
        if (noSt)
          err(0);
        break;
      }
    }
    if (resize)
      cbuf(bt + 131072);
    var lms = (1 << lbt) - 1, dms = (1 << dbt) - 1;
    var lpos = pos;
    for (; ; lpos = pos) {
      var c = lm[bits16(dat, pos) & lms], sym = c >> 4;
      pos += c & 15;
      if (pos > tbts) {
        if (noSt)
          err(0);
        break;
      }
      if (!c)
        err(2);
      if (sym < 256)
        buf[bt++] = sym;
      else if (sym == 256) {
        lpos = pos, lm = null;
        break;
      } else {
        var add = sym - 254;
        if (sym > 264) {
          var i = sym - 257, b = fleb[i];
          add = bits(dat, pos, (1 << b) - 1) + fl[i];
          pos += b;
        }
        var d = dm[bits16(dat, pos) & dms], dsym = d >> 4;
        if (!d)
          err(3);
        pos += d & 15;
        var dt = fd[dsym];
        if (dsym > 3) {
          var b = fdeb[dsym];
          dt += bits16(dat, pos) & (1 << b) - 1, pos += b;
        }
        if (pos > tbts) {
          if (noSt)
            err(0);
          break;
        }
        if (resize)
          cbuf(bt + 131072);
        var end = bt + add;
        if (bt < dt) {
          var shift = dl - dt, dend = Math.min(dt, end);
          if (shift + bt < 0)
            err(3);
          for (; bt < dend; ++bt)
            buf[bt] = dict[shift + bt];
        }
        for (; bt < end; ++bt)
          buf[bt] = buf[bt - dt];
      }
    }
    st.l = lm, st.p = lpos, st.b = bt, st.f = final;
    if (lm)
      final = 1, st.m = lbt, st.d = dm, st.n = dbt;
  } while (!final);
  return bt != buf.length && noBuf ? slc(buf, 0, bt) : buf.subarray(0, bt);
};
var et = /* @__PURE__ */ new u8(0);
var b2 = function(d, b) {
  return d[b] | d[b + 1] << 8;
};
var b4 = function(d, b) {
  return (d[b] | d[b + 1] << 8 | d[b + 2] << 16 | d[b + 3] << 24) >>> 0;
};
var b8 = function(d, b) {
  return b4(d, b) + b4(d, b + 4) * 4294967296;
};
function inflateSync(data3, opts) {
  return inflt(data3, { i: 2 }, opts && opts.out, opts && opts.dictionary);
}
var td = typeof TextDecoder != "undefined" && /* @__PURE__ */ new TextDecoder();
var tds = 0;
try {
  td.decode(et, { stream: true });
  tds = 1;
} catch (e) {
}
var dutf8 = function(d) {
  for (var r = "", i = 0; ; ) {
    var c = d[i++];
    var eb = (c > 127) + (c > 223) + (c > 239);
    if (i + eb > d.length)
      return { s: r, r: slc(d, i - 1) };
    if (!eb)
      r += String.fromCharCode(c);
    else if (eb == 3) {
      c = ((c & 15) << 18 | (d[i++] & 63) << 12 | (d[i++] & 63) << 6 | d[i++] & 63) - 65536, r += String.fromCharCode(55296 | c >> 10, 56320 | c & 1023);
    } else if (eb & 1)
      r += String.fromCharCode((c & 31) << 6 | d[i++] & 63);
    else
      r += String.fromCharCode((c & 15) << 12 | (d[i++] & 63) << 6 | d[i++] & 63);
  }
};
function strFromU8(dat, latin1) {
  if (latin1) {
    var r = "";
    for (var i = 0; i < dat.length; i += 16384)
      r += String.fromCharCode.apply(null, dat.subarray(i, i + 16384));
    return r;
  } else if (td) {
    return td.decode(dat);
  } else {
    var _a2 = dutf8(dat), s = _a2.s, r = _a2.r;
    if (r.length)
      err(8);
    return s;
  }
}
var slzh = function(d, b) {
  return b + 30 + b2(d, b + 26) + b2(d, b + 28);
};
var zh = function(d, b, z) {
  var fnl = b2(d, b + 28), efl = b2(d, b + 30), fn = strFromU8(d.subarray(b + 46, b + 46 + fnl), !(b2(d, b + 8) & 2048)), es = b + 46 + fnl;
  var _a2 = z64hs(d, es, efl, z, b4(d, b + 20), b4(d, b + 24), b4(d, b + 42)), sc = _a2[0], su = _a2[1], off = _a2[2];
  return [b2(d, b + 10), sc, su, fn, es + efl + b2(d, b + 32), off];
};
var z64hs = function(d, b, l, z, sc, su, off) {
  var nsc = sc == 4294967295, nsu = su == 4294967295, noff = off == 4294967295, e = b + l;
  var nf = nsc + nsu + noff;
  if (z && nf) {
    for (; b + 4 < e; b += 4 + b2(d, b + 2)) {
      if (b2(d, b) == 1) {
        return [
          nsc ? b8(d, b + 4 + 8 * nsu) : sc,
          nsu ? b8(d, b + 4) : su,
          noff ? b8(d, b + 4 + 8 * (nsu + nsc)) : off,
          1
        ];
      }
    }
    if (z < 2)
      err(13);
  }
  return [sc, su, off, 0];
};
function unzipSync(data3, opts) {
  var files = {};
  var e = data3.length - 22;
  for (; b4(data3, e) != 101010256; --e) {
    if (!e || data3.length - e > 65558)
      err(13);
  }
  ;
  var c = b2(data3, e + 8);
  if (!c)
    return {};
  var o = b4(data3, e + 16);
  var z = b4(data3, e - 20) == 117853008;
  if (z) {
    var ze = b4(data3, e - 12);
    z = b4(data3, ze) == 101075792;
    if (z) {
      c = b4(data3, ze + 32);
      o = b4(data3, ze + 48);
    }
  }
  var fltr = opts && opts.filter;
  for (var i = 0; i < c; ++i) {
    var _a2 = zh(data3, o, z), c_2 = _a2[0], sc = _a2[1], su = _a2[2], fn = _a2[3], no = _a2[4], off = _a2[5], b = slzh(data3, off);
    o = no;
    if (!fltr || fltr({
      name: fn,
      size: sc,
      originalSize: su,
      compression: c_2
    })) {
      if (!c_2)
        files[fn] = slc(data3, b, b + sc);
      else if (c_2 == 8)
        files[fn] = inflateSync(data3.subarray(b, b + sc), { out: new u8(su) });
      else
        err(14, "unknown compression type " + c_2);
    }
  }
  return files;
}

// apps/cli/src/files.ts
var TEXT_EXT = /* @__PURE__ */ new Set([
  ".html",
  ".htm",
  ".js",
  ".jsx",
  ".ts",
  ".tsx",
  ".mjs",
  ".cjs",
  ".vue",
  ".php",
  ".css",
  ".json",
  ".txt",
  ".md",
  ".yml",
  ".yaml",
  ".toml",
  ".lock",
  ".sum",
  ".xml",
  ".svg"
]);
var SKIP_DIR = /* @__PURE__ */ new Set(["node_modules", ".git", "dist", "coverage", ".next", "build"]);
function collectFiles(path) {
  const stat = statSync(path);
  if (stat.isFile() && path.toLowerCase().endsWith(".zip")) return unzipFile(path);
  if (stat.isFile()) return [readText(path, basename(path))];
  const files = [];
  walk(path, path, files);
  return files;
}
function isLockfile(name) {
  const base2 = basename(name);
  return base2 === "package-lock.json" || base2 === "npm-shrinkwrap.json" || base2 === "pnpm-lock.yaml" || base2 === "yarn.lock" || base2 === "poetry.lock" || base2 === "go.sum" || base2 === "composer.lock" || /^requirements.*\.txt$/i.test(base2) || isDockerfile(base2);
}
function walk(root, dir, files) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith(".")) continue;
    const full = join2(dir, entry.name);
    if (entry.isDirectory()) {
      if (SKIP_DIR.has(entry.name)) continue;
      walk(root, full, files);
      continue;
    }
    if (!entry.isFile()) continue;
    const extension = extname(entry.name).toLowerCase();
    if (!TEXT_EXT.has(extension) && !isLockfile(entry.name)) continue;
    files.push(readText(full, relative(root, full)));
  }
}
function readText(path, name) {
  const buffer = readFileSync2(path);
  if (buffer.subarray(0, 1024).includes(0)) return { name, content: "" };
  return { name: name.replaceAll("\\", "/"), content: buffer.toString("utf8") };
}
var ZIP_UNCOMPRESSED_CAP = 8 * 1024 * 1024;
function unzipFile(path) {
  const entries = unzipSync(new Uint8Array(readFileSync2(path)));
  const files = [];
  let total = 0;
  for (const [name, bytes] of Object.entries(entries)) {
    if (total + bytes.byteLength > ZIP_UNCOMPRESSED_CAP) break;
    total += bytes.byteLength;
    if (name.endsWith("/")) continue;
    if (bytes.subarray(0, 1024).includes(0)) continue;
    let safe;
    try {
      safe = sanitizeRelativePath(name);
    } catch {
      continue;
    }
    files.push({ name: safe, content: new TextDecoder().decode(bytes) });
  }
  return files;
}

// apps/cli/src/format.ts
function formatHuman(report) {
  const lines = [
    `verdict: ${report.verdict}`,
    `block_deploy: ${report.blockDeploy ? "true" : "false"}`,
    `intel: ${report.intelVersion}`,
    "domains:"
  ];
  for (const row of report.summary.byDomain) {
    if (row.total === 0) continue;
    const parts = ["critical", "high", "medium", "low", "informational"].filter((severity) => row[severity] > 0).map((severity) => `${row[severity]} ${severity}`);
    lines.push(`  ${row.label}: ${parts.join(", ")}`);
  }
  if (report.summary.byDomain.every((row) => row.total === 0)) lines.push("  (none)");
  lines.push("findings:");
  if (report.findings.length === 0) lines.push("  (none)");
  for (const finding of report.findings) {
    const flag = finding.recommendationOnly ? "recommendation" : finding.severity;
    lines.push(`  [${flag}] ${finding.id} ${finding.file}:${finding.line} ${finding.title} (${finding.taxonomy.domain})`);
  }
  lines.push(`expires: ${report.expiresAt}`);
  lines.push(DISCLAIMER);
  return lines.join("\n");
}

// apps/demo/src/fixture.ts
import { existsSync as existsSync2, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join as join3 } from "node:path";

// apps/demo/src/sample-fixture.ts
function joinParts(parts) {
  let out = "";
  for (const part of parts) out += part;
  return out;
}
function sampleAppJs() {
  const key = joinParts(["AK", "IA", "IOSF", "ODNN", "7EXAM", "PLE"]);
  const stripe = joinParts(["sk_", "live", "_vigil", "testplaceholder000"]);
  const openai = joinParts(["sk-", "vigil", "TestKeyPlaceholder1234567890"]);
  const github = joinParts(["ghp_", "vigil", "TestPlaceholderToken1234567890"]);
  const generic = joinParts(["vigil", "TestKey", "Placeholder", "1234567890"]);
  const pem = joinParts([
    "-----",
    "BEGIN ",
    "PRIVATE",
    " KEY",
    "----- not-a-real-key -----",
    "END ",
    "PRIVATE",
    " KEY",
    "-----"
  ]);
  const lines = [
    `const key = "${key}";`,
    `const stripe = "${stripe}";`,
    `const openai = "${openai}";`,
    `const gh = "${github}";`,
    `const api_key = "${generic}";`,
    `const pem = "${pem}";`,
    'const html = { dangerouslySetInnerHTML: { __html: "<b>x</b>" } };',
    "obj.__proto__.polluted = true;",
    'other.postMessage(payload, "*");',
    `const policy = "content-security-policy default-src 'self' 'unsafe-inline'";`,
    '// eval("nope")',
    "/*",
    'eval("hidden")',
    "*/"
  ];
  return `${lines.join("\n")}
`;
}
function sampleIndexHtml() {
  return [
    "<!doctype html>",
    "<html>",
    "<body>",
    '<div id="out"></div>',
    "<script>",
    'document.getElementById("out").innerHTML = location.search;',
    'eval("1");',
    'setTimeout("alert(1)", 1);',
    "window.location = req.query.next;",
    "</script>",
    '<button onclick="go()">Go</button>',
    '<a href="javascript:alert(1)">x</a>',
    '<img src="http://cdn.example/a.png">',
    "<script>",
    'document.cookie = "session=abc";',
    'localStorage.setItem("api_key", "abc");',
    "</script>",
    '<!-- eval("hidden") -->',
    "</body>",
    "</html>",
    ""
  ].join("\n");
}

// apps/demo/src/fixture.ts
function materializeSampleFixture() {
  const dir = join3(tmpdir(), "vigil-demo-sample");
  mkdirSync(dir, { recursive: true });
  writeFileSync(join3(dir, "index.html"), sampleIndexHtml());
  writeFileSync(join3(dir, "app.js"), sampleAppJs());
  return dir;
}
function fixtureDir() {
  if (process.env.VIGIL_CA === "node") return materializeSampleFixture();
  const here = import.meta.dirname;
  const candidates = [
    join3(here, "../../../fixtures/vulnerable"),
    join3(here, "../../fixtures/vulnerable"),
    join3(here, "../fixtures/vulnerable"),
    join3(here, "fixtures/vulnerable"),
    join3(process.cwd(), "fixtures/vulnerable")
  ];
  for (const candidate of candidates) {
    if (existsSync2(join3(candidate, "index.html")) && existsSync2(join3(candidate, "app.js"))) return candidate;
  }
  throw new Error("Sample fixture was not found");
}

// apps/demo/src/guard.ts
var MAX_URL_LENGTH = 2048;
function normalizeVisitorUrl(input) {
  const match = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(input);
  if (!match || match[1].includes(".")) return `https://${input}`;
  return input;
}
async function assertPublicHttpUrl(input, lookup) {
  if (typeof input !== "string" || hasControlChar(input)) throw new UrlRejected("URL is not allowed");
  const trimmed = input.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_URL_LENGTH) {
    throw new UrlRejected("URL is not allowed");
  }
  const url = inspectUrl(normalizeVisitorUrl(trimmed));
  await pinAddress(url.hostname, lookup);
  return url;
}
function hasControlChar(input) {
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code <= 31 || code === 127) return true;
  }
  return false;
}

// apps/demo/src/scan.ts
var CHECK_URL_MS = 8e3;
async function scanSample(dir = fixtureDir(), now = /* @__PURE__ */ new Date()) {
  const files = collectFiles(dir);
  const { report } = await scanFilesWithPrompt(files, {
    sourceType: "files",
    now,
    intelVersion: INTEL_VERSION
  });
  return report;
}
function formatReport(report) {
  return formatHuman(report);
}
function visitorCaPem(override) {
  if (override) return override;
  if (process.env.VIGIL_CA === "node") return tls3.rootCertificates.join("\n");
  return readMozillaPem();
}
async function checkVisitorUrl(input, options = {}) {
  const timeoutMs = options.timeoutMs ?? CHECK_URL_MS;
  await assertPublicHttpUrl(input, options.lookup);
  const chain = [];
  let namedGroup = null;
  const { report } = await scanUrl(input, {
    audience: "visitor",
    limits: { ...DEFAULT_LIMITS, wallClockMs: timeoutMs },
    ...options.lookup ? { lookup: options.lookup } : {},
    ...options.fetchImpl ? { fetchImpl: options.fetchImpl } : {},
    inspectChain: async (host, port) => {
      const pem = visitorCaPem(options.caPem);
      const groups = urlScanGroups();
      const peer = await connectPeer(host, port, pem, 1e4, options.lookup, groups);
      namedGroup = peer.namedGroup;
      for (const cert of peer.certs) chain.push({ subject: cert.subject, issuer: cert.issuer });
      return evaluateCertificateChain(peer.certs, {
        host,
        now: /* @__PURE__ */ new Date(),
        trustedSpki: anchorSpkiHashes(pem)
      });
    },
    observeKeyExchange: (host, port) => observePqcKeyExchange(host, port, {
      ...options.lookup ? { lookup: options.lookup } : {},
      primary: { namedGroup },
      timeoutMs: 5e3
    })
  });
  return { report, chain };
}

// apps/demo/src/visitor.ts
var YOUNG_SIGN_IN_DAYS = 7;
function visitorSummary(report, chain) {
  const domain = report.checks.domain;
  const ageDays = domain && "ageDays" in domain ? domain.ageDays ?? null : null;
  const credentialForm = domain?.credentialForm ?? false;
  const youngFromFinding = report.findings.some((finding) => finding.id === "DOMAIN_NEW_LOGIN");
  return {
    chain,
    issuer: report.checks.cert?.issuer ?? null,
    blockedKeys: (report.checks.cert?.distrusted ?? []).map((item) => item.name),
    lookalike: domain?.lookalike ?? null,
    ageDays,
    credentialForm,
    youngSignIn: youngFromFinding || ageDays !== null && ageDays < YOUNG_SIGN_IN_DAYS && credentialForm
  };
}

// apps/demo/src/handle.ts
var BODY_LIMIT = 4096;
var CHECK_DEADLINE_MS = 18e3;
function clientKey(request) {
  const forwarded = request.headers.get("x-forwarded-for") ?? "";
  const first = forwarded.split(",")[0]?.trim() ?? "";
  if (!first) return "anon";
  return createHash3("sha256").update(first).digest("hex").slice(0, 16);
}
async function handle(request, deps = {}) {
  if (request.method === "GET") {
    return json(200, { ok: true, service: "vigil-demo", actions: ["sample", "check-url"] });
  }
  if (request.method !== "POST") return json(405, { ok: false, error: "Method is not allowed" });
  const type = request.headers.get("content-type") ?? "";
  if (!type.toLowerCase().startsWith("application/json")) {
    return json(400, { ok: false, error: "Request body must be JSON" });
  }
  const raw = await request.text();
  if (raw.length > BODY_LIMIT) return json(413, { ok: false, error: "Request is too large" });
  let body;
  try {
    body = JSON.parse(raw);
  } catch {
    return json(400, { ok: false, error: "Request body must be JSON" });
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return json(400, { ok: false, error: "Request body must be a JSON object" });
  }
  const action = "action" in body ? body.action : void 0;
  if (action !== "sample" && action !== "check-url") {
    return json(400, { ok: false, error: "Action must be sample or check-url" });
  }
  const gate = deps.limiter ?? limiter;
  if (!gate.take(clientKey(request), deps.now?.() ?? Date.now())) {
    return json(429, { ok: false, error: "Too many checks. Wait a minute and try again." }, { "retry-after": "60" });
  }
  try {
    if (action === "sample") {
      const report = await scanSample(deps.fixtureDir, /* @__PURE__ */ new Date());
      return json(200, reportBody(report));
    }
    const url = "url" in body ? body.url : void 0;
    if (typeof url !== "string") return json(400, { ok: false, error: "check-url requires a URL" });
    const checked = await withDeadline(
      checkVisitorUrl(url, {
        ...deps.lookup ? { lookup: deps.lookup } : {},
        ...deps.fetchImpl ? { fetchImpl: deps.fetchImpl } : {},
        ...deps.checkTimeoutMs !== void 0 ? { timeoutMs: deps.checkTimeoutMs } : {}
      }),
      deps.checkDeadlineMs ?? CHECK_DEADLINE_MS
    );
    return json(200, {
      ...reportBody(checked.report),
      visitor: visitorSummary(checked.report, checked.chain)
    });
  } catch (error) {
    if (error instanceof UrlRejected) return json(400, { ok: false, error: error.message });
    if (error instanceof LimitError) {
      const status = /timed out/i.test(error.message) ? 504 : 400;
      return json(status, { ok: false, error: error.message });
    }
    console.error("scan failed", error instanceof Error ? error.name : "Error");
    return json(500, { ok: false, error: "Scan failed" });
  }
}
function reportBody(report) {
  return {
    ok: true,
    verdict: report.verdict,
    block_deploy: report.blockDeploy,
    text: formatReport(report),
    report
  };
}
async function withDeadline(work, timeoutMs) {
  let timer;
  const pending = work.then((value) => value, () => void 0);
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new LimitError("URL check timed out")), timeoutMs);
  });
  try {
    return await Promise.race([work, timeout]);
  } finally {
    if (timer !== void 0) clearTimeout(timer);
    void pending;
  }
}
function json(status, body, extra = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      ...extra
    }
  });
}

// apps/demo/src/server.ts
var server = {
  fetch(request) {
    return handle(request);
  }
};
function caBundleReady() {
  try {
    return readMozillaPem().includes("BEGIN CERTIFICATE");
  } catch {
    return false;
  }
}
var server_default = server;
export {
  caBundleReady,
  server_default as default
};
