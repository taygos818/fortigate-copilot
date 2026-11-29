import { AnalysisResult } from "../types/firewall";
import { parseConfigTree } from "../parsers/configTree";
import { parsePolicies } from "../parsers/parsePolicies";
import { parseVips } from "../parsers/parseVips";
import { parseVirtualServers } from "../parsers/parseVirtualServers";
import { parseScopedAddressGroups } from "../parsers/parseAddressGroups";
import { parseScopedWanInterfaces } from "../parsers/parseInterfaces";
import { linkPublishedServices } from "./linkPublishedServices";
import { checkPublishedServiceFindings } from "../checks/checkPublishedServiceFindings";
import { calculateRiskScore } from "./riskScore";
import { generateRecommendations } from "./generateRecommendations";

export function analyzeFortiGateConfig(configText: string): AnalysisResult {
  const tree = parseConfigTree(configText);

  const policies = parsePolicies(tree);
  const vips = parseVips(tree);
  const virtualServers = parseVirtualServers(tree);
  // Groups and WAN names are kept per VDOM so that same-named objects in
  // different VDOMs never resolve to each other.
  const groupsByVdom = parseScopedAddressGroups(tree);
  const wanInterfacesByVdom = parseScopedWanInterfaces(tree);

  const linkedPublishedServices = linkPublishedServices(policies, vips, virtualServers, undefined, { groupsByVdom });
  const findings = checkPublishedServiceFindings(linkedPublishedServices, { groupsByVdom, wanInterfacesByVdom });
  const risk = calculateRiskScore(findings);
  const recommendations = generateRecommendations(findings);

  return {
    summary: {
      vendor: "fortigate",
      policyCount: policies.length,
      vipCount: vips.length,
      virtualServerCount: virtualServers.length,
      linkedPublishedServiceCount: linkedPublishedServices.length,
      riskScore: risk.score,
    },
    policies,
    vips,
    virtualServers,
    linkedPublishedServices,
    findings,
    recommendations,
  };
}
