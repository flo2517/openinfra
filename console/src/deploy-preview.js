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
import { visibleText } from './visible-text.js';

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
  const profile = toNonNegativeInt(form.profile ?? 0);
  if (profile === null || profile > 255) errors.push('profil : un entier entre 0 et 255');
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
      profile,
      cpuMillicores: Number(cpu),
      ramMB,
      storageGB,
      gpuCount: 0, // the form offers no GPU yet (ADR-054)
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
  const show = visibleText;
  return [
    'Appel : Scheduling::schedule_workload',
    `Spécification (hash) : ${show(params.specHashHex)}`,
    `Profil : ${params.profile}`,
    `CPU : ${params.cpuMillicores} millicores`,
    `RAM : ${params.ramMB} Mo`,
    `Stockage : ${params.storageGB} Go`,
    `GPU : ${params.gpuCount}`,
    `Zone : ${params.zone ? show(params.zone) : '(toute zone)'}`,
    `Réputation minimale : ${params.minReputationBps} points de base`,
    `Machine virtuelle requise : ${params.requiresVM ? 'oui' : 'non'}`,
    `Durée : ${params.durationBlocks} blocs`,
    `Localisateurs de livraison : ${params.locators.length ? params.locators.map(show).join(', ') : '(aucun)'}`,
  ];
}

// preview builds the summary and the encoded call for a validated form. The
// encoder is passed in, so this module keeps no encoder of its own.
export function preview(form, encodeScheduleWorkload) {
  const validated = validateDeployForm(form);
  if (!validated.ok) return validated;
  const callBytes = encodeScheduleWorkload(validated.params);
  // CR5: the summary shows what the bytes say, not what the form says. The bytes
  // are decoded back, and a mismatch with the validated form refuses the preview.
  let decoded;
  try {
    decoded = decodeScheduleWorkload(callBytes);
  } catch (error) {
    return { ok: false, errors: [`l'appel encodé ne se relit pas : ${error.message}`] };
  }
  if (!sameParams(decoded, validated.params)) {
    return { ok: false, errors: ['l’appel encodé ne correspond pas au formulaire : aucun aperçu affiché'] };
  }
  return {
    ok: true,
    summary: summarize(decoded),
    callHex: toHex(callBytes),
  };
}

// decodeScheduleWorkload reads the bytes of Scheduling::schedule_workload (pallet 19,
// call 0) back into the page's parameter shape. It fails closed on truncation, on a
// wrong pallet or call index, and on trailing bytes.
export function decodeScheduleWorkload(bytes) {
  const reader = new ByteReader(bytes);
  if (reader.u8() !== 19 || reader.u8() !== 0) throw new Error('mauvais module ou mauvais appel');
  const specHashHex = toHex(reader.take(32));
  const profile = reader.u8();
  const cpuMillicores = reader.u32();
  const ramMB = reader.u64();
  const storageGB = reader.u64();
  const gpuCount = reader.u8();
  const zoneBytes = reader.take(reader.compact());
  const minReputationBps = reader.u16();
  const vmByte = reader.u8();
  if (vmByte > 1) throw new Error('booléen invalide');
  const requiresVM = vmByte === 1;
  const durationBlocks = reader.u32();
  if (reader.u8() !== 2) throw new Error('version de spécification inattendue'); // SPEC_VERSION_V2, fixed by the SDK
  const count = reader.compact();
  const locators = [];
  for (let i = 0; i < count; i += 1) {
    const item = reader.take(MAX_LOCATOR_FIELD);
    let end = item.length;
    while (end > 0 && item[end - 1] === 0) end -= 1;
    locators.push(new TextDecoder('utf-8', { fatal: true }).decode(item.subarray(0, end)));
  }
  reader.end();
  return {
    specHashHex,
    profile,
    cpuMillicores,
    ramMB,
    storageGB,
    gpuCount,
    zone: new TextDecoder('utf-8', { fatal: true }).decode(zoneBytes),
    minReputationBps,
    requiresVM,
    durationBlocks,
    locators,
  };
}

const MAX_LOCATOR_FIELD = 128;

function sameParams(a, b) {
  return a.specHashHex === b.specHashHex
    && a.profile === b.profile
    && a.cpuMillicores === b.cpuMillicores
    && a.ramMB === b.ramMB
    && a.storageGB === b.storageGB
    && a.gpuCount === b.gpuCount
    && a.zone === b.zone
    && a.minReputationBps === b.minReputationBps
    && a.requiresVM === b.requiresVM
    && a.durationBlocks === b.durationBlocks
    && a.locators.length === b.locators.length
    && a.locators.every((locator, i) => locator === b.locators[i]);
}

class ByteReader {
  constructor(bytes) {
    this.bytes = bytes;
    this.pos = 0;
  }

  take(n) {
    if (!Number.isSafeInteger(n) || n < 0 || this.pos + n > this.bytes.length) throw new Error('appel tronqué');
    const out = this.bytes.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  u8() {
    return this.take(1)[0];
  }

  u16() {
    const b = this.take(2);
    return b[0] | (b[1] << 8);
  }

  u32() {
    const b = this.take(4);
    return (b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0;
  }

  u64() {
    const b = this.take(8);
    let v = 0n;
    for (let i = 7; i >= 0; i -= 1) v = (v << 8n) | BigInt(b[i]);
    return v;
  }

  // SCALE compact, single- and two- and four-byte modes only; the big-integer mode
  // is never used for a length here, so it is refused.
  compact() {
    const first = this.bytes[this.pos];
    const mode = first & 3;
    if (mode === 0) return this.u8() >> 2;
    if (mode === 1) return (this.u8() | (this.u8() << 8)) >> 2;
    if (mode === 2) return this.u32() >>> 2;
    throw new Error('longueur non prise en charge');
  }

  end() {
    if (this.pos !== this.bytes.length) throw new Error('octets en trop');
  }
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
