// Pure view-model for the finalized-head status line (ADR-063 §4, §14).
// No DOM, no network: the light client feeds it, the page renders it.
//
// Rules from the ADR:
//  - Every value says which source produced it. Stage C0 has exactly one
//    source, the in-browser light client, so the label is fixed here.
//  - A stale head is shown as stale, never as an empty or successful result.
//  - Nothing is claimed about a value before a finalized head has been seen.

export const SOURCE_LIGHT_CLIENT = 'light-client';

// A finalized head older than this is reported as stale. Finality on the
// dev chain lands every few seconds, so two minutes means the client is stuck.
export const DEFAULT_MAX_AGE_MS = 120_000;

// Parses a finalized header from chain_subscribeFinalizedHeads. The number
// arrives as a 0x-prefixed hex string. Returns null for anything malformed,
// so a hostile or broken peer cannot produce a fake head.
export function parseFinalizedHeader(header) {
  if (!header || typeof header !== 'object') return null;
  const raw = header.number;
  if (typeof raw !== 'string' || !/^0x[0-9a-fA-F]{1,16}$/.test(raw)) return null;
  const number = Number.parseInt(raw.slice(2), 16);
  if (!Number.isSafeInteger(number)) return null;
  return { number };
}

// describeStatus turns the client's last observation into what the page shows.
// `last` is { number, seenAtMs } or null; `nowMs` is the current time.
export function describeStatus(last, nowMs, maxAgeMs = DEFAULT_MAX_AGE_MS) {
  if (!last) {
    return { state: 'connecting', source: SOURCE_LIGHT_CLIENT, text: 'Connexion au réseau en cours. Aucune tête finalisée reçue.' };
  }
  const ageMs = nowMs - last.seenAtMs;
  if (ageMs > maxAgeMs) {
    return {
      state: 'stale',
      source: SOURCE_LIGHT_CLIENT,
      number: last.number,
      text: `Tête finalisée #${last.number} périmée (reçue il y a ${Math.round(ageMs / 1000)} s). Les données affichées peuvent ne pas être à jour.`,
    };
  }
  return {
    state: 'live',
    source: SOURCE_LIGHT_CLIENT,
    number: last.number,
    text: `Tête finalisée #${last.number} (source : client léger dans le navigateur).`,
  };
}
