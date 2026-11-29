import test from "node:test";
import assert from "node:assert/strict";
import { analyzeFortiGateConfig } from "../src/lib/analyzeFortiGateConfig";
import { AnalysisResult } from "../src/types/firewall";

/*
 * VDOM isolation. In a multi-VDOM backup every VDOM has its own object
 * namespace: the same VIP name, policy ID, group name or zone name can exist
 * in more than one VDOM and refer to different things.
 */

function service(result: AnalysisResult, name: string, vdom?: string) {
  const found = result.linkedPublishedServices.find(
    (candidate) => candidate.objectName === name && candidate.vdom === vdom
  );
  assert.ok(found, `expected a published service named ${name} in VDOM ${vdom ?? "(none)"}`);
  return found;
}

function findingIds(result: AnalysisResult, rule: string) {
  return result.findings
    .filter((finding) => finding.rule === rule)
    .map((finding) => `${finding.vdom ?? ""}|${finding.relatedObjectNames?.[0]}|${finding.policyIds?.join(",")}`)
    .sort();
}

const COLLISION_CONFIG = `config vdom
edit root
next
edit customer-b
next
end
config global
config system interface
edit "wan1"
set vdom "root"
set role wan
next
edit "port5"
set vdom "customer-b"
set role lan
next
edit "port6"
set vdom "customer-b"
set role lan
next
end
end
config vdom
edit root
config system zone
edit "EDGE"
set interface "wan1"
next
end
config firewall addrgrp
edit "SRC-GRP"
set member "all"
next
end
config firewall vipgrp
edit "PUB-GRP"
set interface "any"
set member "WEB"
next
end
config firewall vip
edit "WEB"
set extip 203.0.113.10
set extintf "wan1"
set mappedip "10.1.0.10"
next
edit "ROOT-ONLY"
set extip 203.0.113.11
set extintf "wan1"
set mappedip "10.1.0.11"
next
end
config firewall policy
edit 10
set srcintf "EDGE"
set dstintf "port1"
set srcaddr "SRC-GRP"
set dstaddr "PUB-GRP"
set service "ALL"
set action accept
next
end
next
edit customer-b
config system zone
edit "EDGE"
set interface "port5"
next
end
config firewall addrgrp
edit "SRC-GRP"
set member "PARTNER-NET"
next
end
config firewall vipgrp
edit "PUB-GRP"
set interface "any"
set member "WEB"
next
end
config firewall vip
edit "WEB"
set extip 198.51.100.10
set extintf "port5"
set mappedip "10.2.0.10"
next
end
config firewall policy
edit 10
set srcintf "EDGE"
set dstintf "port6"
set srcaddr "SRC-GRP"
set dstaddr "PUB-GRP"
set service "ALL"
set action accept
next
edit 20
set srcintf "EDGE"
set dstintf "port6"
set srcaddr "PARTNER-NET"
set dstaddr "ROOT-ONLY"
set service "HTTPS"
set action accept
next
end
next
end`;

test("duplicate VIP names and policy IDs stay separate per VDOM", () => {
  const result = analyzeFortiGateConfig(COLLISION_CONFIG);

  const rootWeb = service(result, "WEB", "root");
  const customerWeb = service(result, "WEB", "customer-b");

  assert.deepEqual(rootWeb.linkedPolicyIds, [10]);
  assert.deepEqual(customerWeb.linkedPolicyIds, [10]);
  assert.equal(rootWeb.linkedPolicies[0].vdom, "root");
  assert.equal(customerWeb.linkedPolicies[0].vdom, "customer-b");
  assert.deepEqual(customerWeb.internalTargets, ["10.2.0.10"]);

  // Same VIP name and same policy ID: one broad-service finding per VDOM.
  assert.deepEqual(findingIds(result, "broad-service"), ["customer-b|WEB|10", "root|WEB|10"]);
  assert.equal(new Set(result.findings.map((finding) => finding.id)).size, result.findings.length);
});

test("groups resolve inside their own VDOM", () => {
  const result = analyzeFortiGateConfig(COLLISION_CONFIG);

  // root's SRC-GRP contains `all`; customer-b's SRC-GRP does not.
  assert.deepEqual(findingIds(result, "any-source"), ["root|WEB|10"]);
  assert.deepEqual(service(result, "WEB", "customer-b").linkedVia, { 10: ["PUB-GRP"] });
});

test("interface and zone names are scoped to their VDOM", () => {
  const result = analyzeFortiGateConfig(COLLISION_CONFIG);

  // root's EDGE zone holds wan1; customer-b's EDGE zone holds a LAN port.
  assert.deepEqual(findingIds(result, "wan-published"), ["root|WEB|10"]);
});

test("policies do not link to a VIP defined only in another VDOM", () => {
  const result = analyzeFortiGateConfig(COLLISION_CONFIG);

  // customer-b policy 20 names ROOT-ONLY, which exists only in root.
  assert.deepEqual(service(result, "ROOT-ONLY", "root").linkedPolicyIds, []);
  assert.ok(result.findings.some((finding) => finding.rule === "unlinked" && finding.vdom === "root"));
});

test("single-VDOM exports keep their existing finding IDs", () => {
  const result = analyzeFortiGateConfig(`config firewall vip
edit "WEB"
set extip 203.0.113.10
set extintf "wan1"
set mappedip "10.1.0.10"
next
end
config firewall policy
edit 1
set srcintf "wan1"
set dstintf "port1"
set srcaddr "all"
set dstaddr "WEB"
set service "ALL"
set action accept
next
end`);

  assert.equal(service(result, "WEB").vdom, undefined);
  assert.deepEqual(result.findings.map((finding) => finding.id).sort(), [
    "vip-any-source-WEB-1",
    "vip-broad-service-WEB-1",
    "vip-wan-published-WEB-1",
  ]);
});
