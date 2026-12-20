import type { Report } from "@vigil/core";

export interface ChainLink {
  subject: string;
  issuer: string;
}

export interface VisitorSummary {
  chain: ChainLink[];
  issuer: string | null;
  blockedKeys: string[];
  lookalike: { brand: string; confidence: string; reason: string } | null;
  ageDays: number | null;
  credentialForm: boolean;
  youngSignIn: boolean;
}

/** Same seven-day login rule as DOMAIN_NEW_LOGIN. */
const YOUNG_SIGN_IN_DAYS = 7;

export function visitorSummary(report: Report, chain: ChainLink[]): VisitorSummary {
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
    youngSignIn: youngFromFinding || (ageDays !== null && ageDays < YOUNG_SIGN_IN_DAYS && credentialForm),
  };
}
