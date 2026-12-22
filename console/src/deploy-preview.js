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
// Wire widths of the schedule_workload arguments (CR5). A value outside its width
// is refused here: the encoder writes each number into its fixed width and drops
// the high bytes without an error, so the page must never let one reach it.
export const MAX_U32 = 0xffff_ffffn;
export const MAX_U64 = 0xffff_ffff_ffff_ffffn;
export const MAX_ZONE_BYTES = 64;
const encoder = new TextEncoder();

// validateDeployForm turns the page's raw form values into the encoder's
// ScheduleParams. Returns { ok: true, params } or { ok: false, errors }.
// Every bound is checked here, before any encoder runs.
export function validateDeployForm(form) {
  const errors = [];
  const specHashHex = String(form.specHashHex ?? '').replace(/^0x/, '');
  if (!HEX_32.test(specHashHex)) errors.push('le hash de spécification doit faire 32 octets (64 caractères hexadécimaux)');
  const cpu = toNonNegativeBigInt(form.cpuMillicores);
  if (cpu === null || cpu === 0n || cpu > MAX_U32) errors.push('CPU : un nombre entier de millicores entre 1 et 4294967295');
  const ramMB = toNonNegativeBigInt(form.ramMB);
  if (ramMB === null || ramMB === 0n || ramMB > MAX_U64) errors.push('RAM : un nombre entier de Mo supérieur à 0 et tenant sur 64 bits');
  const storageGB = toNonNegativeBigInt(form.storageGB);
  if (storageGB === null || storageGB > MAX_U64) errors.push('stockage : un nombre entier de Go tenant sur 64 bits');
  const duration = toNonNegativeBigInt(form.durationBlocks);
  if (duration === null || duration === 0n || duration > MAX_U32) errors.push('durée : un nombre entier de blocs entre 1 et 4294967295');
  const minReputationBps = toNonNegativeInt(form.minReputationBps ?? 0);
  if (minReputationBps === null || minReputationBps > 10_000) errors.push('réputation minimale : entre 0 et 10000 points de base');
  const locators = Array.isArray(form.locators) ? form.locators : [];
  if (locators.length > MAX_LOCATORS) errors.push(`au plus ${MAX_LOCATORS} localisateurs de livraison`);
  for (const locator of locators) {
    if (encoder.encode(locator).length > MAX_LOCATOR_BYTES) errors.push(`un localisateur dépasse ${MAX_LOCATOR_BYTES} octets`);
  }
  const zone = String(form.zone ?? '');
  if (encoder.encode(zone).length > MAX_ZONE_BYTES) errors.push(`la zone dépasse ${MAX_ZONE_BYTES} octets`);
  if (errors.length) return { ok: false, errors };
  return {
    ok: true,
    params: {
      specHashHex,
      profile: Number(form.profile ?? 0),
      cpuMillicores: Number(cpu),
      ramMB,
      storageGB,
      zone,
      minReputationBps,
      requiresVM: Boolean(form.requiresVM),
      durationBlocks: Number(duration),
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
