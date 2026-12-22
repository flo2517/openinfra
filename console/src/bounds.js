// Pallet-resource-market bounds, from blockchain/runtime/src/lib.rs
// (MaxCapabilitiesLen = 256, MaxZoneLen = 64, the Config of pallet_resource_market).
// The layout check against the runtime (a CI step, after #465) will fail if these drift.
export const RESOURCE_MARKET_BOUNDS = Object.freeze({ maxCapabilitiesLen: 256, maxZoneLen: 64 });
