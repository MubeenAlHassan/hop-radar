import {
  classifyNode,
  DEVICE_CATEGORIES,
  isLocallyAdministeredMac,
  type DeviceCategory,
  type DeviceClassification,
  type TopologyNode,
} from '@hop-radar/parser';

export type DeviceOverrideMap = Record<string, DeviceCategory>;

const STORAGE_KEY = 'hopradar.deviceOverrides.v1';

const VALID_OVERRIDE_CATEGORIES = new Set<DeviceCategory>(
  DEVICE_CATEGORIES.filter((c) => c !== 'origin' && c !== 'silent_hop'),
);

/**
 * Resolves the stable localStorage override key for a node:
 * 1. Globally administered MAC address (`mac:AA:BB:CC:DD:EE:FF`)
 * 2. IP address (`ip:192.168.1.10`) when MAC is absent or locally administered / randomized
 * 3. Node ID fallback (`node:<id>`)
 */
export function getDeviceOverrideKey(node: TopologyNode): string | null {
  if (node.isOrigin || node.roles.silentHop) return null;
  if (node.mac?.address && !isLocallyAdministeredMac(node.mac.address)) {
    return `mac:${node.mac.address.trim().toUpperCase()}`;
  }
  if (node.ip) {
    return `ip:${node.ip.trim().toLowerCase()}`;
  }
  return `node:${node.id}`;
}

export function loadDeviceOverrides(): DeviceOverrideMap {
  if (typeof window === 'undefined' || !window.localStorage) return {};
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    const out: DeviceOverrideMap = {};
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof v === 'string' && VALID_OVERRIDE_CATEGORIES.has(v as DeviceCategory)) {
        out[k] = v as DeviceCategory;
      }
    }
    return out;
  } catch {
    return {};
  }
}

export function saveDeviceOverrides(overrides: DeviceOverrideMap): void {
  if (typeof window === 'undefined' || !window.localStorage) return;
  try {
    if (Object.keys(overrides).length === 0) {
      window.localStorage.removeItem(STORAGE_KEY);
    } else {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(overrides));
    }
  } catch {
    // Ignore storage quota or private-mode errors
  }
}

export interface EffectiveDeviceInfo {
  category: DeviceCategory;
  classification: DeviceClassification;
  isOverridden: boolean;
  overrideKey: string | null;
}

export function getEffectiveDeviceInfo(
  node: TopologyNode,
  overrides: DeviceOverrideMap = {},
): EffectiveDeviceInfo {
  const classification = classifyNode(node);
  const overrideKey = getDeviceOverrideKey(node);
  if (overrideKey && overrides[overrideKey]) {
    return {
      category: overrides[overrideKey],
      classification,
      isOverridden: true,
      overrideKey,
    };
  }
  return {
    category: classification.category,
    classification,
    isOverridden: false,
    overrideKey,
  };
}
