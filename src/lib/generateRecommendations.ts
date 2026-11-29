import { Finding, FindingRule } from "../types/firewall";

export interface RecommendationsResult {
  summary: string;
  recommendations: string[];
}

export function generateRecommendations(
  findings: Finding[]
): RecommendationsResult {
  if (findings.length === 0) {
    return {
      summary:
        "No findings were detected. Review the configuration manually to confirm intended exposure.",
      recommendations: [
        "Validate that all published services are intentional.",
        "Confirm source and service restrictions align with policy.",
      ],
    };
  }

  const criticalCount = findings.filter((f) => f.severity === "critical").length;
  const highCount = findings.filter((f) => f.severity === "high").length;
  const mediumCount = findings.filter((f) => f.severity === "medium").length;

  // Prefer the explicit rule; fall back to the id pattern for findings built elsewhere.
  const matches = (f: Finding, rule: FindingRule) =>
    f.rule ? f.rule === rule : rule === "unlinked" ? f.id.startsWith("unlinked-") : f.id.includes(`-${rule}-`);

  const vdomsFor = (rule: FindingRule) =>
    [...new Set(findings.filter((f) => matches(f, rule) && f.vdom).map((f) => f.vdom as string))].sort();

  const inVdoms = (rule: FindingRule) => {
    const vdoms = vdomsFor(rule);
    return vdoms.length > 0 ? ` (VDOM${vdoms.length > 1 ? "s" : ""}: ${vdoms.join(", ")})` : "";
  };

  const anySource = findings.some((f) => matches(f, "any-source"));
  const broadService = findings.some((f) => matches(f, "broad-service"));
  const unused = findings.some((f) => matches(f, "unlinked"));
  const wan = findings.some((f) => matches(f, "wan-published"));

  const recommendations: string[] = [];

  if (anySource) {
    recommendations.push(
      "Restrict published services that are exposed to ANY source. Limit access to trusted networks or specific external IP ranges." + inVdoms("any-source")
    );
  }

  if (broadService) {
    recommendations.push(
      "Reduce broad service exposure. Replace ALL services with only the required ports and protocols." + inVdoms("broad-service")
    );
  }

  if (unused) {
    recommendations.push(
      "Review published objects with no linked accepting policy and remove the ones that are no longer needed." + inVdoms("unlinked")
    );
  }

  if (wan) {
    recommendations.push(
      "Review all internet-facing services to ensure exposure is intentional and properly restricted." + inVdoms("wan-published")
    );
  }

  recommendations.push(
    "Review order: check ANY-source exposure, then broad services, then objects without linked policies."
  );

  return {
    summary: `This configuration has ${findings.length} finding(s), including ${criticalCount} critical, ${highCount} high, and ${mediumCount} medium severity issues.`,
    recommendations,
  };
}
