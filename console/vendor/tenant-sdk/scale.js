// SCALE compact integer encoding (parity-scale-codec), matching the Go
// bridge's compactUint and the runtime's codec. Values up to 2^536 are
// supported; the Go side stops at u64, and the vectors cover that range.
import { concat } from "./bytes.js";
export function compact(value) {
    if (value < 0n) {
        throw new RangeError("compact encodes unsigned values only");
    }
    if (value < 1n << 6n) {
        return Uint8Array.of(Number(value << 2n));
    }
    if (value < 1n << 14n) {
        const encoded = Number((value << 2n) | 1n);
        return Uint8Array.of(encoded & 0xff, encoded >> 8);
    }
    if (value < 1n << 30n) {
        const encoded = Number((value << 2n) | 2n);
        return Uint8Array.of(encoded & 0xff, (encoded >> 8) & 0xff, (encoded >> 16) & 0xff, encoded >>> 24);
    }
    // Big-integer mode: a length prefix, then the value little-endian with no
    // trailing zero bytes, and at least four bytes.
    const bytes = [];
    let rest = value;
    while (rest > 0n) {
        bytes.push(Number(rest & 0xffn));
        rest >>= 8n;
    }
    while (bytes.length < 4) {
        bytes.push(0);
    }
    return concat(Uint8Array.of(((bytes.length - 4) << 2) | 3), Uint8Array.from(bytes));
}
