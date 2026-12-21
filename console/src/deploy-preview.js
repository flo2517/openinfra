// Deploy preview for the console (ADR-063 §2, §5, the Stage C1 deploy page).
// The page prepares a deployment and shows exactly what would be signed. It
// never signs and holds no key. A wallet or the local CLI signs, and the signer
// decodes the same call for itself (the console's text is not trusted).
//
// The encoder is injected (the SDK's schedule_workload encoder once its browser
// entry exists). This module only validates the form, builds the summary a
// person reads, and returns the encoded call's hex for the signer to compare.

const HEX_32 = /^[0-9a-fA-F]{64}$/;
export const MAX_LOCATORS = 2;
export const MAX_LOCATOR_BYTES = 128;
const encoder = new TextEncoder();

// validateDeployForm turns the page's raw form values into the encoder's
// ScheduleParams. Returns { ok: true, params } or { ok: false, errors }.
// Every bound is checked here, before any encoder runs.
export function validateDeployForm(form) {
  const errors = [];
  const specHashHex = String(form.specHashHex ?? '').replace(/^0x/, '');
  if (!HEX_32.test(specHashHex)) errors.push('le hash de spécification doit faire 32 octets (64 caractères hexadécimaux)');
  const cpu = toNonNegativeInt(form.cpuMillicores);
  if (cpu === null || cpu === 0) errors.push('CPU : un nombre entier de millicores supérieur à 0');
  const ramMB = toNonNegativeBigInt(form.ramMB);
  if (ramMB === null || ramMB === 0n) errors.push('RAM : un nombre entier de Mo supérieur à 0');
  const storageGB = toNonNegativeBigInt(form.storageGB);
  if (storageGB === null) errors.push('stockage : un nombre entier de Go');
  const duration = toNonNegativeInt(form.durationBlocks);
  if (duration === null || duration === 0) errors.push('durée : un nombre entier de blocs supérieur à 0');
  const minReputationBps = toNonNegativeInt(form.minReputationBps ?? 0);
  if (minReputationBps === null || minReputationBps > 10_000) errors.push('réputation minimale : entre 0 et 10000 points de base');
  const locators = Array.isArray(form.locators) ? form.locators : [];
  if (locators.length > MAX_LOCATORS) errors.push(`au plus ${MAX_LOCATORS} localisateurs de livraison`);
  for (const locator of locators) {
    if (encoder.encode(locator).length > MAX_LOCATOR_BYTES) errors.push(`un localisateur dépasse ${MAX_LOCATOR_BYTES} octets`);
  }
  if (errors.length) return { ok: false, errors };
  return {
    ok: true,
    params: {
      specHashHex,
      profile: Number(form.profile ?? 0),
      cpuMillicores: cpu,
      ramMB,
      storageGB,
      zone: String(form.zone ?? ''),
      minReputationBps,
      requiresVM: Boolean(form.requiresVM),
      durationBlocks: duration,
      locators: [...locators],
    },
  };
}

// summarize returns the lines a person reads before signing: the module and call,
// and every argument in plain terms. It is built from the validated params, not
// from the encoder's output, so a mismatch shows up when the signer decodes.
export function summarize(params) {
  return [
    'Appel : Scheduling::schedule_workload',
    `Spécification (hash) : ${params.specHashHex}`,
    `Profil : ${params.profile}`,
    `CPU : ${params.cpuMillicores} millicores`,
    `RAM : ${params.ramMB} Mo`,
    `Stockage : ${params.storageGB} Go`,
    `Zone : ${params.zone || '(toute zone)'}`,
    `Réputation minimale : ${params.minReputationBps} points de base`,
    `Machine virtuelle requise : ${params.requiresVM ? 'oui' : 'non'}`,
    `Durée : ${params.durationBlocks} blocs`,
    `Localisateurs de livraison : ${params.locators.length ? params.locators.join(', ') : '(aucun)'}`,
  ];
}

// preview builds the summary and the encoded call for a validated form. The
// encoder is passed in, so this module keeps no encoder of its own.
export function preview(form, encodeScheduleWorkload) {
  const validated = validateDeployForm(form);
  if (!validated.ok) return validated;
  const callBytes = encodeScheduleWorkload(validated.params);
  return {
    ok: true,
    summary: summarize(validated.params),
    callHex: toHex(callBytes),
  };
}

function toHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function toNonNegativeInt(value) {
  const n = typeof value === 'string' && value.trim() !== '' ? Number(value) : value;
  return Number.isSafeInteger(n) && n >= 0 ? n : null;
}

function toNonNegativeBigInt(value) {
  try {
    const big = typeof value === 'bigint' ? value : BigInt(String(value ?? '').trim() || 'x');
    return big >= 0n ? big : null;
  } catch {
    return null;
  }
}
