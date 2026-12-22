// SS58 addresses (Substrate, prefix 42). A node takes an account in this form for
// system_accountNextIndex and refuses a hex account ("Base 58 requirement is
// violated"). The address is the prefix byte, the 32-byte key and the first two
// bytes of blake2b-512("SS58PRE" || prefix || key), all in base58.

import { createHash } from "node:crypto";

export const GENERIC_PREFIX = 42;
const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export class SS58Error extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SS58Error";
  }
}

function checksum(payload: Uint8Array): Uint8Array {
  const digest = createHash("blake2b512").update(Buffer.concat([Buffer.from("SS58PRE"), Buffer.from(payload)])).digest();
  return Uint8Array.from(digest.subarray(0, 2));
}

function b58encode(data: Uint8Array): string {
  let zeros = 0;
  while (zeros < data.length && data[zeros] === 0) zeros++;
  let n = BigInt("0x" + (Buffer.from(data).toString("hex") || "0"));
  let out = "";
  while (n > 0n) {
    out = ALPHABET[Number(n % 58n)] + out;
    n /= 58n;
  }
  return ALPHABET[0].repeat(zeros) + out;
}

function b58decode(text: string): Uint8Array {
  let n = 0n;
  for (const ch of text) {
    const digit = ALPHABET.indexOf(ch);
    if (digit < 0) throw new SS58Error(`not base58: ${text}`);
    n = n * 58n + BigInt(digit);
  }
  let zeros = 0;
  while (zeros < text.length && text[zeros] === ALPHABET[0]) zeros++;
  let hex = n === 0n ? "" : n.toString(16);
  if (hex.length % 2 === 1) hex = "0" + hex;
  return Uint8Array.from([...new Array<number>(zeros).fill(0), ...Buffer.from(hex, "hex")]);
}

/** The SS58 address of a 32-byte account under a one-byte network prefix. */
export function ss58Encode(account: Uint8Array, prefix: number = GENERIC_PREFIX): string {
  if (account.length !== 32) throw new SS58Error("an account is 32 bytes");
  const payload = Uint8Array.from([prefix, ...account]);
  return b58encode(Uint8Array.from([...payload, ...checksum(payload)]));
}

/** The 32-byte account in an SS58 address; refuses a bad checksum, length or prefix. */
export function ss58Decode(address: string, prefix: number = GENERIC_PREFIX): Uint8Array {
  const raw = b58decode(address);
  if (raw.length !== 35) throw new SS58Error("an SS58 address with a 32-byte account is 35 bytes before base58");
  if (raw[0] !== prefix) throw new SS58Error(`the address has prefix ${raw[0]}, expected ${prefix}`);
  const expected = checksum(raw.subarray(0, 33));
  if (raw[33] !== expected[0] || raw[34] !== expected[1]) throw new SS58Error("the SS58 checksum does not match");
  return raw.slice(1, 33);
}
