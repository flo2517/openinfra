// Read-only view of one provider account (ADR-063 stage C0, issue #347, console
// provider part): its bond, its reputation vector and its reward points. Nothing is
// signed; the page shows what the chain holds at one finalized block.
//
// Layouts follow the pallets (checked against the runtime sources):
//   ProviderRegistry::ProviderBonds(account) -> BondRecord { stake u64,
//       status: Active | Exiting { available_at u32 } }   (variant 0 / 1)
//   Reputation::ReputationVectors(account) -> ReputationVector { compute, storage,
//       network, availability, reliability, global : u32 }
//   Rewards::RewardBalances(account) -> RewardPoints = u64
// Fail closed: an unknown status variant, a truncated value or trailing bytes throw,
// so the page says the shape is unknown instead of showing a partial record.

import { ScaleReader, hexToBytes } from './scale.js';
import { blake2Concat, toHex } from './storage-keys.js';

export const PROVIDER_REGISTRY = 'ProviderRegistry';
export const REPUTATION = 'Reputation';
export const REWARDS = 'Rewards';

const ACTIVE = 0;
const EXITING = 1;

// accountBytes reads a 32-byte account from hex, with or without 0x.
export function accountBytes(value) {
  const text = String(value ?? '').trim().replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]{64}$/.test(text)) throw new Error('32 octets en hexadécimal attendus');
  return hexToBytes('0x' + text);
}

export function bondKey(account) {
  return '0x' + toHex(blake2Concat(PROVIDER_REGISTRY, 'ProviderBonds', account));
}

export function reputationKey(account) {
  return '0x' + toHex(blake2Concat(REPUTATION, 'ReputationVectors', account));
}

export function rewardsKey(account) {
  return '0x' + toHex(blake2Concat(REWARDS, 'RewardBalances', account));
}

// decodeBond reads a BondRecord. The stake is a u64 (the runtime's balance type).
export function decodeBond(bytes) {
  const reader = new ScaleReader(bytes);
  const stake = reader.u64();
  const variant = reader.take(1)[0];
  let status;
  let availableAt = null;
  if (variant === ACTIVE) {
    status = 'active';
  } else if (variant === EXITING) {
    status = 'exiting';
    availableAt = reader.u32();
  } else {
    throw new Error(`statut de caution inconnu (${variant})`);
  }
  reader.end();
  return { stake, status, availableAt };
}

// decodeReputation reads a ReputationVector: six u32 scores in field order.
export function decodeReputation(bytes) {
  const reader = new ScaleReader(bytes);
  const vector = {
    compute: reader.u32(),
    storage: reader.u32(),
    network: reader.u32(),
    availability: reader.u32(),
    reliability: reader.u32(),
    global: reader.u32(),
  };
  reader.end();
  return vector;
}

// decodeRewards reads RewardPoints, a u64.
export function decodeRewards(bytes) {
  const reader = new ScaleReader(bytes);
  const points = reader.u64();
  reader.end();
  return points;
}

// readProviderAccount reads the three records of one account through rpc(method, params),
// which must already be pinned to the finalized block. A missing record is null.
export async function readProviderAccount(rpc, account) {
  const fetch = async (key) => {
    const raw = await rpc('state_getStorage', [key]);
    return raw === null || raw === undefined ? null : hexToBytes(raw);
  };
  const [bond, reputation, rewards] = await Promise.all([
    fetch(bondKey(account)),
    fetch(reputationKey(account)),
    fetch(rewardsKey(account)),
  ]);
  return {
    bond: bond === null ? null : decodeBond(bond),
    reputation: reputation === null ? null : decodeReputation(reputation),
    rewards: rewards === null ? null : decodeRewards(rewards),
  };
}
