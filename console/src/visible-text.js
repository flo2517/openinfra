// visibleText makes chain or form text safe to read on screen (CR6). Control
// characters, bidirectional overrides and isolates, and line or paragraph
// separators are replaced by a visible \u{XXXX} escape, so a provider's zone or a
// typed value cannot reorder a line or start a new one. The page shows the escape
// where the character was; the signed bytes are not changed. Zero-width characters
// are escaped too (CR15), so a value cannot hide text from the reader.
const HIDDEN = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\u2028\u2029\u200b-\u200d\u2060\ufeff]/gu;

export function visibleText(text) {
  return String(text).replace(HIDDEN, (ch) => `\\u{${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}}`);
}
