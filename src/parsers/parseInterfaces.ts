import {
  ConfigTree,
  allValues,
  findEntries,
  findScopedEntries,
  findScopedSections,
  findSections,
  firstValue,
  nestedEntries,
  parseConfigTree,
  vdomKey,
} from "./configTree";

/**
 * Interface names commonly used for internet-facing links. They are a
 * fallback for configurations that do not include `config system interface`.
 */
export const DEFAULT_WAN_NAMES = ["wan", "wan1", "wan2", "internet", "external", "outside"];

/**
 * Names a policy or VIP can use to mean an internet-facing interface:
 * the default names above, interfaces with `set role wan`, zones that contain
 * one of those interfaces, and SD-WAN (`virtual-wan-link` and SD-WAN zones).
 */
export function parseWanInterfaces(config: string | ConfigTree): Set<string> {
  const tree = typeof config === "string" ? parseConfigTree(config) : config;
  const wan = new Set(DEFAULT_WAN_NAMES);

  for (const entry of findEntries(tree, "system interface")) {
    if (firstValue(entry, "role")?.toLowerCase() === "wan") {
      wan.add(entry.name.toLowerCase());
    }
  }

  for (const section of [...findSections(tree, "system sdwan"), ...findSections(tree, "system virtual-wan-link")]) {
    const status = section.settings.status?.[0]?.toLowerCase();

    if (status === "disable") {
      continue;
    }

    wan.add("virtual-wan-link");

    for (const sectionEntry of section.entries) {
      for (const zone of nestedEntries(sectionEntry, "zone")) {
        wan.add(zone.name.toLowerCase());
      }
    }

    // Members of an SD-WAN bundle are internet-facing even without a role.
    for (const sectionEntry of section.entries) {
      for (const member of nestedEntries(sectionEntry, "members")) {
        const name = firstValue(member, "interface");
        if (name) wan.add(name.toLowerCase());
      }
    }
  }

  for (const entry of findEntries(tree, "system zone")) {
    if (allValues(entry, "interface").some((name) => wan.has(name.toLowerCase()))) {
      wan.add(entry.name.toLowerCase());
    }
  }

  return wan;
}

/**
 * WAN-facing names per VDOM (keyed by vdomKey). Interface roles, zones and
 * SD-WAN names are resolved inside each VDOM, so a zone called EDGE that holds
 * a WAN link in one VDOM does not make a same-named LAN zone in another VDOM
 * look internet-facing.
 *
 * In a multi-VDOM backup, interfaces are defined under `config global` and
 * assigned with `set vdom`. Single-VDOM exports also carry `set vdom "root"`
 * on interfaces, but their policies have no VDOM, so there everything shares
 * one scope.
 */
export function parseScopedWanInterfaces(config: string | ConfigTree): Map<string, Set<string>> {
  const tree = typeof config === "string" ? parseConfigTree(config) : config;
  const multiVdom = isMultiVdom(tree);
  const byVdom = new Map<string, Set<string>>();

  const scope = (vdom: string | undefined) => {
    const key = multiVdom ? vdomKey(vdom) : "";
    let set = byVdom.get(key);
    if (!set) {
      set = new Set(DEFAULT_WAN_NAMES);
      byVdom.set(key, set);
    }
    return set;
  };

  scope(undefined);

  for (const { vdom, entry } of findScopedEntries(tree, "system interface")) {
    if (firstValue(entry, "role")?.toLowerCase() === "wan") {
      scope(firstValue(entry, "vdom") ?? vdom).add(entry.name.toLowerCase());
    }
  }

  const sdwanSections = [
    ...findScopedSections(tree, "system sdwan"),
    ...findScopedSections(tree, "system virtual-wan-link"),
  ];

  for (const { vdom, section } of sdwanSections) {
    if (section.settings.status?.[0]?.toLowerCase() === "disable") {
      continue;
    }

    const wan = scope(vdom);
    wan.add("virtual-wan-link");

    for (const sectionEntry of section.entries) {
      for (const zone of nestedEntries(sectionEntry, "zone")) {
        wan.add(zone.name.toLowerCase());
      }
      for (const member of nestedEntries(sectionEntry, "members")) {
        const name = firstValue(member, "interface");
        if (name) wan.add(name.toLowerCase());
      }
    }
  }

  for (const { vdom, entry } of findScopedEntries(tree, "system zone")) {
    const wan = scope(vdom);
    if (allValues(entry, "interface").some((name) => wan.has(name.toLowerCase()))) {
      wan.add(entry.name.toLowerCase());
    }
  }

  return byVdom;
}

/** True when the configuration wraps its objects in `config vdom` / `edit <vdom>` blocks. */
export function isMultiVdom(tree: ConfigTree): boolean {
  return tree.sections.some((section) => section.path === "vdom" && section.entries.some((entry) => entry.sections.length > 0));
}
