// Fixtures are the bytes the runtime 38 metadata gives for these values (checked with
// the polkadot.js type registry built from sdk/metadata/runtime-metadata.hex).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decodeMembership, decodeSlots, membershipKey, networksKey, readNetwork } from '../src/mesh.js';
import { hexToBytes } from '../src/scale.js';

const TENANT = new Uint8Array(32).fill(0x11);
const TAG = new Uint8Array(32).fill(0x22);
const MEMBERSHIP_HEX = '0x' + '11'.repeat(32) + '22'.repeat(32) + '03' + '01' + '33'.repeat(32) + 'f401000000000000';
const SLOTS_HEX = '0x0800' + '01' + '0700000000000000'; // [free, lease 7]: compact 2, None, Some(7)

test('a membership decodes field by field in the pallet order', () => {
  const m = decodeMembership(hexToBytes(MEMBERSHIP_HEX));
  assert.equal(m.consumer, '11'.repeat(32));
  assert.equal(m.networkTag, '22'.repeat(32));
  assert.equal(m.slot, 3);
  assert.equal(m.wgPublicKey, '33'.repeat(32));
  assert.equal(m.deposit, 500n);
});

test('a membership without a published key decodes as no key', () => {
  const noKey = '0x' + '11'.repeat(32) + '22'.repeat(32) + '03' + '00' + 'f401000000000000';
  assert.equal(decodeMembership(hexToBytes(noKey)).wgPublicKey, null);
});

test('slots decode: a free slot and a held one', () => {
  assert.deepEqual(decodeSlots(hexToBytes(SLOTS_HEX)), [null, 7n]);
});

test('a truncated membership, a bad option tag, and trailing bytes all throw', () => {
  const full = hexToBytes(MEMBERSHIP_HEX);
  assert.throws(() => decodeMembership(full.subarray(0, full.length - 1)));
  assert.throws(() => decodeMembership(new Uint8Array([...full, 0])));
  assert.throws(() => decodeSlots(hexToBytes('0x0102')));
  assert.throws(() => decodeSlots(hexToBytes('0x0800' + '02' + '0700000000000000')));
});

test('a network too large for a u8 slot is refused before any item is read', () => {
  // compact mode 1 for 256 items: (256 << 2) | 1 = 0x0401, little-endian bytes 01 04
  assert.throws(() => decodeSlots(hexToBytes('0x0104')), /trop de créneaux/);
});

test('keys: the network key and the membership key have the pallet prefix', () => {
  const k = networksKey(TENANT, TAG);
  assert.equal(k.length, 32 + (16 + 32) + (16 + 32));
  assert.equal(membershipKey(7n).length, 32 + 16 + 8);
  assert.throws(() => membershipKey(-1n));
  assert.throws(() => networksKey(new Uint8Array(31), TAG));
});

function hexOf(bytes) {
  return '0x' + Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function fakeChain({ slots, membership }) {
  return async (method, params) => {
    if (method !== 'state_getStorage') throw new Error('unexpected ' + method);
    const key = params[0];
    if (key === hexOf(networksKey(TENANT, TAG))) return slots;
    if (key === hexOf(membershipKey(7n))) return membership;
    return null;
  };
}

test('readNetwork: a free network is empty; a held slot with no record is absent', async () => {
  const empty = await readNetwork(fakeChain({ slots: null, membership: null }), TENANT, TAG);
  assert.equal(empty.empty, true);
  const absent = await readNetwork(fakeChain({ slots: SLOTS_HEX, membership: null }), TENANT, TAG);
  assert.equal(absent.members[0].status, 'absent');
});

test('readNetwork: a record that agrees is ok; one that disagrees is refused, not shown as a member', async () => {
  const ok = await readNetwork(fakeChain({ slots: SLOTS_HEX, membership: null }), TENANT, TAG);
  assert.equal(ok.members.length, 1);
  // The record for lease 7 says slot 3; the network holds lease 7 in slot 1, so it disagrees.
  const bad = await readNetwork(fakeChain({ slots: SLOTS_HEX, membership: MEMBERSHIP_HEX }), TENANT, TAG);
  assert.equal(bad.members[0].status, 'incohérent');
});

// Real chain records (dev chain, runtime 38), read at finalized block 877 of the suite 99 replay:
// the Networks entry for tenant 0xa16e…/tag 71f0…, and the Membership of lease 4294967298.
test('real chain records: the network value and the membership value decode as the chain shows them', () => {
  const tag = '71f0f411310e0f7f8929d98facb38ba5979a63663c1a5841793e6114f8a5f4b0';
  const tenant = '3bac6a45a80fbfc18b0517c2dfd49a2d75146c10cc0b830e59a868890c93cbf4';
  const slots = decodeSlots(hexToBytes('0x08010200000001000000010300000001000000'));
  assert.deepEqual(slots, [4294967298n, 4294967299n]);
  const m = decodeMembership(hexToBytes('0x3bac6a45a80fbfc18b0517c2dfd49a2d75146c10cc0b830e59a868890c93cbf471f0f411310e0f7f8929d98facb38ba5979a63663c1a5841793e6114f8a5f4b00001730766eec4ed09e5451b15c311e180c35a759cdb9141a3132c97d21326ba085c0a00000000000000'));
  assert.equal(m.consumer, tenant);
  assert.equal(m.networkTag, tag);
  assert.equal(m.slot, 0);
  assert.equal(m.wgPublicKey, '730766eec4ed09e5451b15c311e180c35a759cdb9141a3132c97d21326ba085c');
  assert.equal(m.deposit, 10n);
  const hex = (b) => Buffer.from(b).toString('hex');
  assert.equal(hex(networksKey(hexToBytes('0x' + tenant), hexToBytes('0x' + tag))),
    'a16e0a1f66c55f8fe22f81e05ba3bbeb720645a519371eb29e7e2d4480ebb9efb63d6216bd2fe066f664a58ad40543493bac6a45a80fbfc18b0517c2dfd49a2d75146c10cc0b830e59a868890c93cbf4589e6c269c7f7754e353b2052ef4660071f0f411310e0f7f8929d98facb38ba5979a63663c1a5841793e6114f8a5f4b0');
  assert.equal(hex(membershipKey(4294967298n)),
    'a16e0a1f66c55f8fe22f81e05ba3bbeb9242e332229399c7e119cbdb29105af04cae835a62d441da9ba9f3043e07366e0200000001000000');
});
