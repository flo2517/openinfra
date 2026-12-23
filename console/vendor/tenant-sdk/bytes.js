// Byte helpers shared by the encoders. Browser-safe: no Node API, no Buffer
// (the console runs these in the browser). Strict: a bad hex string is an
// error, never silently truncated.
const HEX = /^[0-9a-fA-F]*$/;
export function toHex(bytes) {
    let out = "";
    for (const b of bytes) {
        out += b.toString(16).padStart(2, "0");
    }
    return out;
}
/** Parses hex with an even length and only hex digits; anything else throws. */
export function fromHex(hex) {
    if (hex.length % 2 !== 0) {
        throw new RangeError("hex string has an odd length");
    }
    if (!HEX.test(hex)) {
        throw new RangeError("hex string has a character that is not a hex digit");
    }
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
        out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
    }
    return out;
}
export function concat(...parts) {
    const total = parts.reduce((n, p) => n + p.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }
    return out;
}
/**
 * Refuses a number that is not an integer within [min, max], naming the field.
 * Non-integers, NaN, infinities and unsafe integers are refused too: the
 * DataView writers below would otherwise wrap them into a different value.
 */
export function checkedInteger(name, value, min, max) {
    if (!Number.isSafeInteger(value) || value < min || value > max) {
        throw new RangeError(`${name} must be an integer from ${min} to ${max}, got ${value}`);
    }
    return value;
}
/** The bigint form of checkedInteger. */
export function checkedBigInt(name, value, min, max) {
    if (typeof value !== "bigint" || value < min || value > max) {
        throw new RangeError(`${name} must be an integer from ${min} to ${max}, got ${String(value)}`);
    }
    return value;
}
export function u16le(name, value) {
    const out = new Uint8Array(2);
    new DataView(out.buffer).setUint16(0, checkedInteger(name, value, 0, 0xffff), true);
    return out;
}
export function u32le(name, value) {
    const out = new Uint8Array(4);
    new DataView(out.buffer).setUint32(0, checkedInteger(name, value, 0, 0xffffffff), true);
    return out;
}
export function u64le(name, value) {
    const out = new Uint8Array(8);
    new DataView(out.buffer).setBigUint64(0, checkedBigInt(name, value, 0n, (1n << 64n) - 1n), true);
    return out;
}
