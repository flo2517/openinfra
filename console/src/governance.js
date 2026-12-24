// Governance history (ADR-049 amendment 7): the live proposals and the ended ones of
// pallet Governance, read at the finalized head with the light client. Spec 41 only:
// on any other spec_version the page says the history is not available (readGovernance).
//
// Storage, from blockchain/pallets/governance/src/lib.rs (spec 41):
//   Proposals:           u32 -> Proposal   (Blake2_128Concat, key = id as u32 LE)
//   EndedProposals:      (bool, u32) -> EndedProposal   (approved, id; two rings of MaxEndedProposals)
//   EndedProposalCount:  bool -> u32       (ended approved / ended never approved)
//   RuntimeSince:        BlockNumber       (value, absent when no upgrade has this pallet)
//
// Field names and the stage and outcome words are the control plane's
// (control-plane/internal/blockchainbridge/governance*.go, dashboard/governance.go).
// One difference, stated on the page: the voting period is a runtime constant that the
// console cannot read yet (it needs the metadata), so a proposal that is not approved is
// shown as "voting or closed" instead of one of the two.

import { ScaleReader, hexToBytes } from './scale.js';
import { twox128, blake2_128 } from './hash.js';
import { toHex } from './storage-keys.js';
import { VERIFIED_SPEC_VERSIONS } from './verified-runtime.js';

export const GOVERNANCE = 'Governance';
// The pallet exists from this spec_version on. A version is read only when the shared verified
// list (verified-runtime.js) names it too, so a later version is admitted by that list, not here.
export const GOVERNANCE_FIRST_SPEC = 41;
export const GOVERNANCE_SPEC = GOVERNANCE_FIRST_SPEC;

export function governanceSupported(specVersion) {
  return Number.isInteger(specVersion) && specVersion >= GOVERNANCE_FIRST_SPEC && VERIFIED_SPEC_VERSIONS.includes(specVersion);
}
const PAGE_SIZE = 50;
const MAX_PAGES = 40;
const encoder = new TextEncoder();

// sp_runtime::DispatchError variants, in order; Token, Arithmetic and Transactional carry an inner enum.
const DISPATCH_ERROR = [
  'Other', 'CannotLookup', 'BadOrigin', 'Module', 'ConsumerRemaining', 'NoProviders', 'TooManyConsumers',
  'Token', 'Arithmetic', 'Transactional', 'Exhausted', 'Corruption', 'Unavailable', 'RootNotAllowed', 'Trie',
];
const TOKEN_ERROR = ['FundsUnavailable', 'OnlyProvider', 'BelowMinimum', 'CannotCreate', 'UnknownAsset', 'Frozen', 'Unsupported', 'CannotCreateHold', 'NotExpendable', 'Blocked'];
const ARITHMETIC_ERROR = ['Underflow', 'Overflow', 'DivisionByZero'];
const TRANSACTIONAL_ERROR = ['LimitReached', 'NoLayer'];

function itemPrefix(item) {
  const out = new Uint8Array(32);
  out.set(twox128(encoder.encode(GOVERNANCE)), 0);
  out.set(twox128(encoder.encode(item)), 16);
  return out;
}

// The storage key prefix of one item, as the state RPC takes it (0x-prefixed hex).
export function governancePrefixHex(item) {
  return '0x' + toHex(itemPrefix(item));
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

function u32Le(value) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, true);
  return out;
}

// Blake2_128Concat: prefix ++ blake2_128(key) ++ key.
function mapKey(item, keyBytes) {
  return '0x' + toHex(concat(itemPrefix(item), blake2_128(keyBytes), keyBytes));
}

export function proposalKey(id) {
  return mapKey('Proposals', u32Le(id));
}

export function endedKey(approved, id) {
  return mapKey('EndedProposals', concat(new Uint8Array([approved ? 1 : 0]), u32Le(id)));
}

export function endedCountKey(approved) {
  return mapKey('EndedProposalCount', new Uint8Array([approved ? 1 : 0]));
}

// DispatchError: returns the name and the number of bytes it used. A module error is the
// pallet index, then four bytes whose first is the error's index. Its name is not known
// to the console (it needs the metadata), so it is shown with the two indices.
function decodeDispatchError(reader) {
  const [kind] = reader.take(1);
  const name = DISPATCH_ERROR[kind];
  if (name === undefined) throw new Error(`DispatchError inconnue : ${kind}`);
  switch (name) {
    case 'Module': {
      const [pallet] = reader.take(1);
      const [code] = reader.take(1);
      reader.take(3);
      return `Module(pallet ${pallet}, erreur ${code})`;
    }
    case 'Token':
      return inner(reader, name, TOKEN_ERROR);
    case 'Arithmetic':
      return inner(reader, name, ARITHMETIC_ERROR);
    case 'Transactional':
      return inner(reader, name, TRANSACTIONAL_ERROR);
    default:
      return name;
  }
}

function inner(reader, name, names) {
  const [index] = reader.take(1);
  return index < names.length ? `${name}.${names[index]}` : `${name} erreur ${index}`;
}

// Proposal<AccountId, u32, H256, ...>: proposer ++ call (Vec<u8>) ++ call_hash ++ created_at ++
// status (0 Voting | 1 Approved{executable_at, expires_at}) ++ votes (Vec<(AccountId, bool)>).
export function decodeGovernanceProposal(bytes) {
  const r = new ScaleReader(bytes);
  const proposer = toHex(r.take(32));
  const call = r.take(compactLength(r));
  const callHash = toHex(r.take(32));
  const createdAt = r.u32();
  const [status] = r.take(1);
  let approved = false;
  let executableAt = 0;
  let expiresAt = 0;
  if (status === 1) {
    approved = true;
    executableAt = r.u32();
    expiresAt = r.u32();
  } else if (status !== 0) {
    throw new Error(`statut de proposition inconnu : ${status}`);
  }
  const voteCount = compactLength(r);
  const votes = [];
  for (let i = 0; i < voteCount; i++) {
    const validator = toHex(r.take(32));
    const [approve] = r.take(1);
    if (approve > 1) throw new Error('vote : booléen invalide');
    votes.push({ validator, approve: approve === 1 });
  }
  r.end();
  return { proposer, call: toHex(call), callHash, createdAt, approved, executableAt, expiresAt, votes };
}

// EndedProposal<u32, H256>: proposal_id ++ call_index ++ call_hash ++ outcome ++ approvals ++
// rejections ++ created_at ++ ended_at. Outcome: 0 Executed{as_root} | 1 Failed{as_root, error} |
// 2 Expired | 3 Outdated.
export function decodeEndedProposal(bytes, approved) {
  const r = new ScaleReader(bytes);
  const proposalId = r.u32();
  const callIndex = toHex(r.take(2));
  const callHash = toHex(r.take(32));
  const [outcome] = r.take(1);
  let result = { outcome: '', asRoot: false, error: '' };
  if (outcome === 0 || outcome === 1) {
    const [asRoot] = r.take(1);
    if (asRoot > 1) throw new Error('as_root : booléen invalide');
    result.asRoot = asRoot === 1;
    if (outcome === 0) {
      result.outcome = 'executed';
    } else {
      result.outcome = 'failed';
      result.error = decodeDispatchError(r);
    }
  } else if (outcome === 2) {
    result.outcome = 'expired';
  } else if (outcome === 3) {
    result.outcome = 'outdated';
  } else {
    throw new Error(`issue de proposition inconnue : ${outcome}`);
  }
  const approvals = r.u32();
  const rejections = r.u32();
  const createdAt = r.u32();
  const endedAt = r.u32();
  r.end();
  return { proposalId, callIndex, callHash, approved, ...result, approvals, rejections, createdAt, endedAt };
}

// A SCALE compact length, bounded by the bytes left (a longer claim is refused).
function compactLength(reader) {
  const n = reader.compact();
  if (n > reader.bytes.length - reader.offset) throw new Error('longueur hors du contenu');
  return n;
}

// The stage of a live proposal, with the control plane's rules and words. `next` is the block
// that could include a call now. A proposal that is not approved is "voting or closed": the
// voting deadline is the runtime's VotingPeriod, which the console cannot read yet.
export function governanceStage(live, { stale, block }) {
  const next = block + 1;
  if (stale) return 'outdated';
  if (!live.approved) return 'voting-or-closed';
  if (next >= live.expiresAt) return 'closed';
  if (next < live.executableAt) return 'timelocked';
  return 'executable';
}

async function listKeys(rpc, item) {
  const prefix = governancePrefixHex(item);
  const keys = [];
  let startKey = null;
  for (let page = 0; page < MAX_PAGES; page++) {
    const batch = await rpc('state_getKeysPaged', [prefix, PAGE_SIZE, startKey]);
    if (!Array.isArray(batch) || batch.length === 0) return { keys, truncated: false };
    keys.push(...batch);
    startKey = batch[batch.length - 1];
    if (batch.length < PAGE_SIZE) return { keys, truncated: false };
  }
  return { keys, truncated: true };
}

async function readValue(rpc, key) {
  const value = await rpc('state_getStorage', [key]);
  if (value === null || value === undefined) return null;
  return hexToBytes(value);
}

// readGovernance reads the history through a pinned rpc (pinFinalized). `request` is the raw
// rpc for the one call that is not pinned. The result is one of:
//   { status: 'unavailable', specVersion }          on any spec but GOVERNANCE_SPEC;
//   { status: 'ok', specVersion, block, live, ended, endedTotal, truncated }.
export async function readGovernance(rpc, block) {
  const version = await rpc('state_getRuntimeVersion', []);
  const specVersion = version && version.specVersion;
  if (!governanceSupported(specVersion)) return { status: 'unavailable', specVersion };

  const sinceBytes = await readValue(rpc, mapStorageValueKey('RuntimeSince'));
  const upgraded = sinceBytes !== null;
  const runtimeSince = upgraded ? new ScaleReader(sinceBytes).u32() : 0;

  const liveKeys = await listKeys(rpc, 'Proposals');
  const live = [];
  for (const key of liveKeys.keys) {
    const id = new DataView(hexToBytes(key).slice(48, 52).buffer).getUint32(0, true);
    const bytes = await readValue(rpc, key);
    if (bytes === null) throw new Error(`Governance.Proposals[${id}] listé sans valeur`);
    const proposal = decodeGovernanceProposal(bytes);
    const stale = upgraded && proposal.createdAt <= runtimeSince;
    live.push({ id, ...proposal, stage: governanceStage(proposal, { stale, block }) });
  }
  live.sort((a, b) => b.id - a.id);

  const endedKeys = await listKeys(rpc, 'EndedProposals');
  const ended = [];
  for (const key of endedKeys.keys) {
    const bytes = hexToBytes(key);
    const approved = bytes[48] === 1;
    const value = await readValue(rpc, key);
    if (value === null) throw new Error('Governance.EndedProposals listé sans valeur');
    ended.push(decodeEndedProposal(value, approved));
  }
  ended.sort((a, b) => b.endedAt - a.endedAt || b.proposalId - a.proposalId);

  let endedTotal = 0;
  for (const approved of [false, true]) {
    const count = await readValue(rpc, endedCountKey(approved));
    if (count !== null) endedTotal += new ScaleReader(count).u32();
  }

  return {
    status: 'ok',
    specVersion,
    block,
    live,
    ended,
    endedTotal,
    truncated: liveKeys.truncated || endedKeys.truncated,
  };
}

// A plain StorageValue key (no map): prefix only.
function mapStorageValueKey(item) {
  return '0x' + toHex(itemPrefix(item));
}

// finalizedNumber returns the number of the pinned block, for the stage rules.
export async function finalizedNumber(request, hash) {
  const header = await request('chain_getHeader', [hash]);
  if (!header || typeof header.number !== 'string' || !/^0x[0-9a-f]+$/.test(header.number)) {
    throw new Error('en-tête finalisé invalide');
  }
  const n = Number.parseInt(header.number, 16);
  if (!Number.isSafeInteger(n)) throw new Error('numéro de bloc hors limite');
  return n;
}

// clearsGovernance says whether rows read earlier must go: the chain is no longer spec 41, or its
// spec is unknown (CR22). The page is outside the runtime gate, so the head check calls this.
export function clearsGovernance(specVersion) {
  return !governanceSupported(specVersion);
}
