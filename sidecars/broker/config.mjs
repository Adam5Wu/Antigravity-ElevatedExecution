import fs from 'node:fs';
import { resolveOwnSidecarDataDir } from '../../shared/js/dataDir.mjs';

const DEFAULT_SECONDS = 300;

export function resolveDataDir() {
  return resolveOwnSidecarDataDir({ pluginId: 'elevated-exec', sidecarName: 'broker' });
}

// Integer 0..86400 (number or digit string), else null.
export function parseStrictTimeoutSeconds(raw) {
  let val = null;
  if (typeof raw === 'number') {
    val = raw;
  } else if (typeof raw === 'string' && /^\d+$/.test(raw.trim())) {
    val = Number(raw.trim());
  }
  return Number.isInteger(val) && val >= 0 && val <= 86400 ? val : null;
}

function parseStrictPositiveInt(raw, fallback) {
  let val = null;
  if (typeof raw === 'number') {
    val = raw;
  } else if (typeof raw === 'string' && /^\d+$/.test(raw.trim())) {
    val = Number(raw.trim());
  }
  return Number.isSafeInteger(val) && val >= 1 ? val : fallback;
}

// Explicit option wins over the environment value; both fall back on anything invalid.
export function resolveRotateThreshold(optionVal, envVal, fallback) {
  if (optionVal !== undefined && optionVal !== null) {
    return parseStrictPositiveInt(optionVal, fallback);
  }
  if (envVal !== undefined && envVal !== null && String(envVal).trim() !== '') {
    return parseStrictPositiveInt(envVal, fallback);
  }
  return fallback;
}

export function normalizeConfig(raw) {
  const obj = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  return {
    click1TimeoutSeconds: parseStrictTimeoutSeconds(obj.click1TimeoutSeconds) ?? DEFAULT_SECONDS,
    reminderIntervalSeconds: parseStrictTimeoutSeconds(obj.reminderIntervalSeconds) ?? DEFAULT_SECONDS,
  };
}

export function loadConfig(configPath) {
  try {
    return normalizeConfig(JSON.parse(fs.readFileSync(configPath, 'utf8')));
  } catch {
    // Missing or corrupt config falls back to defaults
    return normalizeConfig(null);
  }
}
