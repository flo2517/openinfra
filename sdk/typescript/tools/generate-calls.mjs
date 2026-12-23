#!/usr/bin/env node
// Generates src/generated/calls.generated.ts from sdk/metadata/tenant-call-types.json
// (ADR-062 §5). The type graph comes from blockchain/tools/tenant-codegen, which
// reads the committed runtime metadata. Run from sdk/typescript:
//   node tools/generate-calls.mjs
// CI runs it and fails when the output differs from the committed file.

import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const graph = JSON.parse(readFileSync(join(here, "..", "..", "metadata", "tenant-call-types.json"), "utf8"));
const types = graph.types;

// The calls the SDK encodes, looked up by pallet and call name.
const WANTED = [
  ["Scheduling", "schedule_workload"],
  ["Scheduling", "abandon_unstarted_lease"],
  ["Scheduling", "cancel_unstarted_lease"],
  ["Scheduling", "confirm_deployed"],
  ["Scheduling", "set_on_chain_scheduling"],
  ["Scheduling", "confirm_deployed_by_provider"],
  ["Lease", "create_lease"],
  ["Lease", "activate_lease"],
  ["Lease", "expire_lease"],
  ["Lease", "dispute_lease"],
  ["Lease", "resolve_lease_dispute"],
  ["Lease", "request_completion"],
];

// An enum whose variants carry no data is one byte: the variant index.
const isUnitEnum = (t) => t.kind === "variant" && t.variants.every((v) => v.fields.length === 0);
const enumMembers = (t) => t.variants.map((v) => v.index).join(" | ");

const PRIMITIVE_TS = {
  bool: "boolean", u8: "number", u16: "number", u32: "number", u64: "bigint", u128: "bigint",
};
const PRIMITIVE_WIDTH = { u8: 1, u16: 2, u32: 4, u64: 8, u128: 16 };

const camel = (name) => name.replace(/_([a-z0-9])/g, (_, c) => c.toUpperCase());
const pascal = (name) => {
  const c = camel(name);
  return c[0].toUpperCase() + c.slice(1);
};
const isU8 = (id) => types[id].kind === "primitive" && types[id].name === "u8";

// A composite with only unnamed fields is a wrapper: one field is its value,
// several are a tuple. A composite with named fields is an object.
const isWrapper = (t) => t.kind === "composite" && t.fields.length > 0 && t.fields.every((f) => f.name === "");
const isUnit = (t) => t.kind === "composite" && t.fields.length === 0;

function typeName(id) {
  const t = types[id];
  if (!t) throw new Error(`type ${id} is not in the graph`);
  switch (t.kind) {
    case "primitive":
      if (!PRIMITIVE_TS[t.name]) throw new Error(`primitive ${t.name} is not supported`);
      return PRIMITIVE_TS[t.name];
    case "compact":
      return types[t.of].kind === "primitive" && PRIMITIVE_TS[types[t.of].name] === "bigint" ? "bigint" : "number";
    case "array":
    case "sequence":
      return isU8(t.of) ? "Uint8Array" : `${typeName(t.of)}[]`;
    case "variant":
      if (!isUnitEnum(t)) throw new Error(`enum ${t.path} has data-carrying variants, not supported`);
      return enumMembers(t);
    case "composite":
      if (isUnit(t)) return "null";
      if (isWrapper(t)) {
        return t.fields.length === 1 ? typeName(t.fields[0].type) : `[${t.fields.map((f) => typeName(f.type)).join(", ")}]`;
      }
      return `Args${id}`;
    default:
      throw new Error(`type kind ${t.kind} is not supported by the generator`);
  }
}

// An encoder body turns the TypeScript value `value` into bytes.
function encoderBody(id, value, label) {
  const t = types[id];
  switch (t.kind) {
    case "primitive": {
      if (t.name === "bool") return `Uint8Array.of(${value} ? 1 : 0)`;
      const width = PRIMITIVE_WIDTH[t.name];
      if (!width) throw new Error(`primitive ${t.name} is not supported`);
      return `leBytes(${value}, ${width}, ${JSON.stringify(label)})`;
    }
    case "compact":
      return `compact(checkedCompact(${JSON.stringify(label)}, ${value}))`;
    case "variant":
      if (!isUnitEnum(t)) throw new Error(`enum ${t.path} has data-carrying variants, not supported`);
      return `Uint8Array.of(checkedVariant(${JSON.stringify(label)}, ${value}, [${t.variants.map((v) => v.index).join(", ")}]))`;
    case "array":
      if (isU8(t.of)) return `fixedBytes(${value}, ${t.len})`;
      return `concatAll(${value}.map((item: ${typeName(t.of)}) => ${encoderBody(t.of, "item", label + "[]")}))`;
    case "sequence":
      if (isU8(t.of)) return `concatAll([compact(BigInt(${value}.length)), ${value}])`;
      return `concatAll([compact(BigInt(${value}.length)), concatAll(${value}.map((item: ${typeName(t.of)}) => ${encoderBody(t.of, "item", label + "[]")}))])`;
    case "composite":
      if (isUnit(t)) return "new Uint8Array(0)";
      if (isWrapper(t)) {
        if (t.fields.length === 1) return encoderBody(t.fields[0].type, value, label);
        return `concatAll([${t.fields.map((f, i) => encoderBody(f.type, `${value}[${i}]`, `${label}.${i}`)).join(", ")}])`;
      }
      return `concatAll([${t.fields.map((f) => encoderBody(f.type, `${value}.${camel(f.name)}`, `${label}.${camel(f.name)}`)).join(", ")}])`;
    default:
      throw new Error(`type kind ${t.kind} is not supported by the generator`);
  }
}

const out = [];
out.push("// Generated by sdk/typescript/tools/generate-calls.mjs from sdk/metadata/tenant-call-types.json.");
out.push("// Do not edit by hand. Regenerate with: node tools/generate-calls.mjs");
out.push("");
out.push('import { compact } from "../scale.js";');
out.push('import { concat } from "../bytes.js";');
out.push("");
out.push("function leBytes(value: number | bigint, width: number, name: string): Uint8Array {");
out.push("  // Refused before any byte is written: a fractional, unsafe, negative or oversized value");
out.push("  // would otherwise wrap into a different argument.");
out.push("  if (typeof value === \"number\" && !Number.isSafeInteger(value)) {");
out.push("    throw new RangeError(`${name} must be a safe integer, got ${value}`);");
out.push("  }");
out.push("  const max = (1n << BigInt(8 * width)) - 1n;");
out.push("  const big = BigInt(value);");
out.push("  if (big < 0n || big > max) throw new RangeError(`${name} must be an integer from 0 to ${max}, got ${big}`);");
out.push("  const bytes = new Uint8Array(width);");
out.push("  let rest = big;");
out.push("  for (let i = 0; i < width; i++) {");
out.push("    bytes[i] = Number(rest & 0xffn);");
out.push("    rest >>= 8n;");
out.push("  }");
out.push("  return bytes;");
out.push("}");
out.push("");
out.push("function fixedBytes(value: Uint8Array, length: number): Uint8Array {");
out.push("  if (value.length !== length) throw new RangeError(`expected ${length} bytes, got ${value.length}`);");
out.push("  return value;");
out.push("}");
out.push("");
out.push("function concatAll(parts: Uint8Array[]): Uint8Array {");
out.push("  return concat(...parts);");
out.push("}");
out.push("");
out.push("// A compact argument is a non-negative integer; anything else is refused before it is encoded.");
out.push("export function checkedCompact(name: string, value: number | bigint): bigint {");
out.push("  if (typeof value === \"number\" && !Number.isSafeInteger(value)) {");
out.push("    throw new RangeError(`${name} must be a safe integer, got ${value}`);");
out.push("  }");
out.push("  const big = BigInt(value);");
out.push("  if (big < 0n) throw new RangeError(`${name} must be at least 0, got ${big}`);");
out.push("  return big;");
out.push("}");
out.push("");
out.push("// A unit enum argument is one of its variant indices; any other value is refused.");
out.push("export function checkedVariant(name: string, value: number, members: number[]): number {");
out.push("  if (!members.includes(value)) throw new RangeError(`${name} must be one of ${members.join(\", \")}, got ${value}`);");
out.push("  return value;");
out.push("}");
out.push("");

// Named composites reached from a call's arguments get an interface and an encoder.
const emitted = new Set();
function emitNested(id) {
  const t = types[id];
  if (t.kind === "composite" && !isWrapper(t) && !isUnit(t)) {
    if (emitted.has(id)) return;
    emitted.add(id);
    for (const f of t.fields) emitNested(f.type);
    out.push(`export interface Args${id} {`);
    for (const f of t.fields) out.push(`  ${camel(f.name)}: ${typeName(f.type)};`);
    out.push("}");
    out.push("");
    out.push(`export function encodeArgs${id}(value: Args${id}): Uint8Array {`);
    out.push(`  return ${encoderBody(id, "value", "value")};`);
    out.push("}");
    out.push("");
  } else if (t.kind === "composite") {
    for (const f of t.fields) emitNested(f.type);
  } else if (t.kind === "array" || t.kind === "sequence" || t.kind === "compact") {
    emitNested(t.of);
  }
}

const calls = WANTED.map(([palletName, callName]) => {
  const call = graph.calls.find((c) => c.pallet === palletName && c.name === callName);
  if (!call) throw new Error(`${palletName}::${callName} is not in the type graph`);
  return { palletName, call };
});
for (const { call } of calls) for (const arg of call.args) emitNested(arg.type);

for (const { palletName, call } of calls) {
  const fnName = `encode${pascal(palletName)}${pascal(call.name)}Call`;
  const params = call.args.map((a) => `${camel(a.name)}: ${typeName(a.type)}`).join("; ");
  out.push(`/** ${palletName}::${call.name}: pallet ${call.pallet_index}, call ${call.index}. */`);
  out.push(`export function ${fnName}(args: { ${params} }): Uint8Array {`);
  out.push("  return concatAll([");
  out.push(`    Uint8Array.of(${call.pallet_index}, ${call.index}),`);
  for (const arg of call.args) out.push(`    ${encoderBody(arg.type, `args.${camel(arg.name)}`, camel(arg.name))},`);
  out.push("  ]);");
  out.push("}");
  out.push("");
}

mkdirSync(join(here, "..", "src", "generated"), { recursive: true });
writeFileSync(join(here, "..", "src", "generated", "calls.generated.ts"), out.join("\n") + "\n");
console.log("wrote src/generated/calls.generated.ts");

// The runtime's declared spec and transaction versions, read by tenant-codegen --version
// from the System pallet's Version constant (sdk/metadata/runtime-version.json).
const version = JSON.parse(readFileSync(join(here, "..", "..", "metadata", "runtime-version.json"), "utf8"));
const versionOut = [
  "// Generated by tools/generate-calls.mjs from sdk/metadata/runtime-version.json. Do not edit.",
  "// The runtime's declared versions (read from its metadata, ADR-062 §5). The preflight",
  "// refuses to sign against any other pair.",
  "",
  `export const SPEC_VERSION = ${version.spec_version};`,
  `export const TRANSACTION_VERSION = ${version.transaction_version};`,
  "",
];
writeFileSync(join(here, "..", "src", "generated", "runtimeVersion.generated.ts"), versionOut.join("\n"));
console.log("wrote src/generated/runtimeVersion.generated.ts");
