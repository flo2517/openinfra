// Minimal SCALE reader for the two pallet-resource-market value types.
// Little-endian, compact length prefixes, Vec/BoundedVec as compact length + items.
// Every read is bounds-checked: a truncated or oversized value throws instead of
// returning a partial result (fail closed).

export class ScaleReader {
  constructor(bytes) {
    this.bytes = bytes;
    this.offset = 0;
  }

  take(n) {
    if (this.offset + n > this.bytes.length) throw new Error('SCALE: value truncated');
    const out = this.bytes.subarray(this.offset, this.offset + n);
    this.offset += n;
    return out;
  }

  u32() {
    const b = this.take(4);
    return (b[0] | (b[1] << 8) | (b[2] << 16)) + b[3] * 0x1000000;
  }

  // u64 as BigInt: on-chain balances and capacities can exceed 2^53.
  u64() {
    const b = this.take(8);
    let value = 0n;
    for (let i = 7; i >= 0; i--) value = (value << 8n) | BigInt(b[i]);
    return value;
  }

  bool() {
    const [byte] = this.take(1);
    if (byte === 0) return false;
    if (byte === 1) return true;
    throw new Error('SCALE: bool byte is neither 0 nor 1');
  }

  compact() {
    const [first] = this.take(1);
    const mode = first & 0b11;
    if (mode === 0) return first >> 2;
    if (mode === 1) {
      const [second] = this.take(1);
      return ((first | (second << 8)) >> 2);
    }
    if (mode === 2) {
      const rest = this.take(3);
      return (first | (rest[0] << 8) | (rest[1] << 16) | (rest[2] << 24)) >>> 2;
    }
    throw new Error('SCALE: big-integer compact is not supported here');
  }

  // Vec<u8> / BoundedVec<u8>. `max` is the pallet's bound: a longer value is refused.
  bytesVec(max) {
    const length = this.compact();
    if (max !== undefined && length > max) throw new Error(`SCALE: vector of ${length} exceeds bound ${max}`);
    return this.take(length).slice();
  }

  end() {
    if (this.offset !== this.bytes.length) throw new Error('SCALE: trailing bytes after value');
  }
}

export function hexToBytes(hex) {
  const clean = hex.replace(/^0x/, '');
  if (!/^([0-9a-fA-F]{2})*$/.test(clean)) throw new Error('not an even-length hex string');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}
