// visibleText makes chain or form text safe to read on screen (CR6). Control
// characters, bidirectional overrides and isolates, and line or paragraph
// separators are replaced by a visible \u{XXXX} escape, so a provider's zone or a
// typed value cannot reorder a line or start a new one. The page shows the escape
// where the character was; the signed bytes are not changed.
const HIDDEN = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\u2028\u2029]/gu;

export function visibleText(text) {
  return String(text).replace(HIDDEN, (ch) => `\\u{${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}}`);
}
