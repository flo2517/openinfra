#!/usr/bin/env bash
# ADR-048 §5 (issue #242 step 5)'s CI denylist: fail the build when a
# NIST P-256/P-384/P-521 curve is USED in source or configuration.
#
# The identifiers this script hunts are ADR-048 §5's list, in the
# spellings code actually uses:
#
#   - Go: elliptic.P256/P384/P521, ecdh.P256/P384/P521,
#     tls.CurveP256/CurveP384/CurveP521. ADR-048 §5's fourth Go entry
#     ("ecdsa.GenerateKey called with any NIST curve") needs no separate
#     pattern: crypto/ecdsa only accepts curves from crypto/elliptic, so
#     every such call names its curve through elliptic.P256()/P384()/
#     P521() (or crypto/ecdh's equivalents) and is caught by those.
#   - generic curve names (openssl / openssl-conf spellings, matched
#     case-insensitively): secp256r1, prime256v1, secp384r1, secp521r1.
#     secp256k1 is deliberately NOT listed: ADR-048's Out of scope
#     section keeps MultiSignature::Ecdsa (secp256k1) unaffected.
#   - Rust/webpki signature schemes: PKCS_ECDSA_P256/P384/P521,
#     ECDSA_NISTP256/384/521 (webpki spells the handshake schemes
#     ECDSA_NISTP256_SHA256 and friends; the prefix match covers them).
#   - direct Rust crate dependencies in Cargo.toml: p256, p384, p521
#     (transitive copies inside libraries are tolerated per ADR-048 §5
#     -- lockfiles are excluded from the scan for exactly that reason).
#   - JOSE algorithm names: ES256, ES384, ES512 (the WebAuthn/passkey
#     route ADR-048 §1's "Future identities" paragraph rules out).
#
# Comments are stripped before matching, per language: the rule's own
# words (an ADR citation explaining that tls.CurveP256 is prohibited, a
# test asserting a curve is absent in prose) are not usage and must not
# fail the build -- only code/config positions are. Two comment syntaxes
# are handled (issue #260 item 3):
#
#   - "//" line comments AND "/* */" block comments for the C-family
#     languages (Go, Rust, JS, .proto). Block comments may span lines and
#     nest (Rust allows /* /* */ */); the stripper preserves line
#     structure, so reported line numbers stay true.
#   - "#" comments for shell, YAML, TOML, Dockerfiles and Makefiles.
#
# JSON has no comment syntax at all and is scanned raw -- a "//" inside a
# JSON string is therefore harmless there, unlike in the "#" languages.
# Trade-off that stays, stated honestly: string literals are NOT tracked,
# so a "//", "/*" or "#" inside a string (a URL, a shell ${var#prefix}
# expansion) truncates the rest of that line from matching -- a documented
# false negative. Tracking quotes would misfire on Rust lifetimes ('a),
# Go raw strings and JS template literals, so the honest trade-off beats
# a clever stripper; code after such a construct on the same line is rare,
# and none of the identifiers above ever appears inside a URL.
#
# Excluded, per ADR-048 §5 ("documentation and lockfiles excluded") and
# for hygiene: docs/ and every *.md, lockfiles (Cargo.lock, go.sum, ...)
# -- the extension whitelist below simply never selects them -- plus VCS/
# build/analysis output (.git, target, node_modules, graphify-out),
# testdata/ fixtures (deliberately non-compliant test material lives
# there, outside compiled code), and this script itself (its pattern
# list is the one place the identifiers must appear).
#
# Scanned file types (issue #260 item 3 widened the list to close the
# partial-coverage gap vs ADR-048 §5): *.go, *.rs, *.sh, *.bash, *.yml,
# *.yaml, *.toml, Dockerfile*, *.dockerfile, *.proto, *.json, *.js and
# Makefile.
#
# Usage:
#   check-no-nist-curves.sh [--self-test] [path ...]
#
# With no path, scans the repository root. --self-test proves the
# control in both directions on generated fixtures (every listed
# identifier in code position must FAIL; secp256k1, X25519 and comments
# documenting the prohibition must PASS), which is ADR-048 "Tests
# required" #5's fixture half. Exit status: 0 clean, 1 violation(s)
# found (or a self-test failure).
set -euo pipefail

script_path=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)

# Case-sensitive usage identifiers (code spellings). No trailing \b on
# the webpki schemes: ECDSA_NISTP256_SHA256 has no word boundary between
# "256" and "_SHA256". No trailing \b on the Go selectors either --
# harmless there, consistent here.
cs_pattern='(elliptic|ecdh)\.P(256|384|521)|tls\.CurveP(256|384|521)|PKCS_ECDSA_P(256|384|521)|ECDSA_NISTP(256|384|521)|\bES(256|384|512)\b'
# Case-insensitive generic curve names. Leading \b only, no trailing one:
# rustls's secp256r1MLKEM768 hybrid group name contains "secp256r1"
# without a trailing boundary, and it is a NIST-curve reference too.
ci_pattern='\b(secp256r1|prime256v1|secp384r1|secp521r1)'
# Cargo.toml direct dependencies on the p256/p384/p521 crates, both
# spellings: table entries (`p256 = ...` under [dependencies] or
# [workspace.dependencies]) and targeted tables ([dependencies.p256]).
toml_pattern='^[[:space:]]*(\[dependencies\.(p256|p384|p521)\]|\[workspace\.dependencies\.(p256|p384|p521)\]|(p256|p384|p521)[[:space:]]*=)'

# strip_comments <file>: the file's contents with comment payloads
# removed, line structure (and therefore line numbers) preserved.
#
# The C-family branch runs an awk state machine over "//" + "/* */"
# (nested block comments included, Rust-style): it emits one output line
# per input line with comment payloads blanked, so grep -n's line numbers
# still point at the right source line. Strings are deliberately not
# tracked -- see the header's false-negative note. The case switch runs
# on the file's BASENAME: a bare pattern like "Makefile" or "Dockerfile*"
# must match every directory's file of that name, not just one spelled
# as the whole path.
strip_comments() {
  local file=$1 base
  base=${file##*/}
  case "$base" in
    *.go | *.rs | *.js | *.proto)
      # Line comments (//, ///, //! included -- the first "//" ends the
      # line) and block comments (/* */, nestable, multi-line).
      awk '
        {
          out = ""
          i = 1
          n = length($0)
          while (i <= n) {
            two = substr($0, i, 2)
            if (inblock) {
              if (two == "/*") { depth++; i += 2 }
              else if (two == "*/") { depth--; i += 2; if (depth == 0) inblock = 0 }
              else { i++ }
            } else if (two == "//") {
              i = n + 1 # the rest of the line is a line comment
            } else if (two == "/*") {
              inblock = 1; depth = 1; i += 2
            } else {
              out = out substr($0, i, 1)
              i++
            }
          }
          print out
        }
      ' "$file"
      ;;
    *.sh | *.bash | *.yml | *.yaml | *.toml | Dockerfile* | *.dockerfile | Makefile)
      # Hash comments.
      sed -E 's@#.*$@@' "$file"
      ;;
    *.json)
      # JSON has no comment syntax; scanned raw (a "//" inside a JSON
      # string is harmless here -- see the header).
      cat "$file"
      ;;
    *)
      cat "$file"
      ;;
  esac
}

# scan <path>...: report every violation under the given paths (default:
# repository root). Prints "file:line: content" lines and exits 1 when
# anything matched.
scan() {
  local targets=("$@")
  if [[ ${#targets[@]} -eq 0 ]]; then
    targets=("$repo_root")
  fi

  local violations=0
  local file
  while IFS= read -r file; do
    # This script's own pattern list is the one place the identifiers
    # must appear; skip it regardless of how the targets were spelled.
    if [[ "$file" == "$script_path" ]]; then
      continue
    fi
    local stripped
    stripped=$(strip_comments "$file")
    [[ -z "$stripped" ]] && continue

    local pattern="$cs_pattern"
    [[ "$file" == *.toml ]] && pattern="$toml_pattern"

    local hits
    hits=$(grep -nE "$pattern" <<<"$stripped" || true)
    if [[ -n "$hits" ]]; then
      local line_no content
      while IFS=: read -r line_no content; do
        printf '%s:%s: %s\n' "$file" "$line_no" "$content"
        violations=$((violations + 1))
      done <<<"$hits"
    fi

    # Generic curve names: case-insensitive pass, on every file type
    # (openssl invocations, conf files, code, configs).
    hits=$(grep -niE "$ci_pattern" <<<"$stripped" || true)
    if [[ -n "$hits" ]]; then
      local line_no content
      while IFS=: read -r line_no content; do
        printf '%s:%s: %s\n' "$file" "$line_no" "$content"
        violations=$((violations + 1))
      done <<<"$hits"
    fi
  done < <(
    find "${targets[@]}" \
      \( -name .git -o -name target -o -name node_modules -o -name graphify-out \
         -o -name testdata -o -name docs \) -prune -o \
      -type f \( -name '*.go' -o -name '*.rs' -o -name '*.sh' -o -name '*.bash' \
         -o -name '*.yml' -o -name '*.yaml' -o -name '*.toml' \
         -o -name 'Dockerfile*' -o -name '*.dockerfile' -o -name '*.proto' \
         -o -name '*.json' -o -name '*.js' -o -name 'Makefile' \) -print
  )

  if [[ $violations -gt 0 ]]; then
    echo "" >&2
    echo "ADR-048 §5 denylist: $violations violation(s) above -- NIST P-256/P-384/P-521" >&2
    echo "usage is prohibited (docs/adr/048-no-nist-p256.md). Only a new accepted ADR" >&2
    echo "can make an exception; an implementation change never can." >&2
    return 1
  fi
  echo "ADR-048 §5 denylist: clean -- no prohibited NIST curve usage found."
  return 0
}

# self_test: prove the control fails on generated fixtures containing
# each listed identifier, and passes on material that must stay legal.
# Fixtures live in a temp directory outside the repository, so they are
# never part of any scan of the tree itself.
self_test() {
  local tmp failures=0
  tmp=$(mktemp -d)
  # shellcheck disable=SC2064  # expand $tmp now, on purpose
  trap "rm -rf '$tmp'" RETURN

  local id fixture
  local -a identifiers=(
    'elliptic.P256()' 'elliptic.P384()' 'elliptic.P521()'
    'ecdh.P256()' 'ecdh.P384()' 'ecdh.P521()'
    'tls.CurveP256' 'tls.CurveP384' 'tls.CurveP521'
    'ECDSA_NISTP256_SHA256' 'ECDSA_NISTP384_SHA384' 'ECDSA_NISTP521_SHA512'
    'PKCS_ECDSA_P256_SHA256' 'PKCS_ECDSA_P384_SHA384'
    'ES256' 'ES384' 'ES512'
  )
  local -a generic_ids=(
    'secp256r1' 'prime256v1' 'secp384r1' 'secp521r1' 'SECP256R1'
    'secp256r1MLKEM768'
  )

  # Every listed identifier, in code position, must FAIL the scan.
  for id in "${identifiers[@]}" "${generic_ids[@]}"; do
    fixture="$tmp/forbidden-$RANDOM.go"
    printf 'package main\n\nvar x = "%s"\n' "$id" >"$fixture"
    if scan "$tmp" >/dev/null 2>&1; then
      echo "SELF-TEST FAIL: scanner accepted a fixture containing '$id'" >&2
      failures=$((failures + 1))
    fi
    rm -f "$fixture"
  done

  # A direct Cargo.toml dependency on a p256/p384/p521 crate must FAIL.
  for id in p256 p384 p521; do
    fixture="$tmp/Cargo-$RANDOM.toml"
    printf '[dependencies]\n%s = { version = "0.1", default-features = false }\n' "$id" >"$fixture"
    if scan "$tmp" >/dev/null 2>&1; then
      echo "SELF-TEST FAIL: scanner accepted a Cargo.toml depending on '$id'" >&2
      failures=$((failures + 1))
    fi
    rm -f "$fixture"
  done

  # Issue #260 item 3's widened coverage: a forbidden identifier in code
  # position in each newly scanned file type must FAIL (|.delimiter: the
  # contents contain colons). The Makefile gets its own loop because
  # find selects files named exactly "Makefile" -- no suffix fits.
  local -a new_type_forbidden=(
    "forbidden-$RANDOM.js|const curve = \"secp256r1\";"
    "forbidden-$RANDOM.json|{ \"curve\": \"prime256v1\" }"
    "forbidden-$RANDOM.proto|string curve = \"secp256r1\";"
    "forbidden-$RANDOM.rs|const CURVE: &str = \"secp384r1\";"
  )
  local entry type_name type_content
  for entry in "${new_type_forbidden[@]}"; do
    type_name=${entry%%|*}
    type_content=${entry#*|}
    printf '%s\n' "$type_content" >"$tmp/$type_name"
    if scan "$tmp" >/dev/null 2>&1; then
      echo "SELF-TEST FAIL: scanner accepted a $type_name fixture containing '$type_content'" >&2
      failures=$((failures + 1))
    fi
    rm -f "$tmp/$type_name"
  done
  printf 'CURVE := prime256v1\n' >"$tmp/Makefile"
  if scan "$tmp" >/dev/null 2>&1; then
    echo "SELF-TEST FAIL: scanner accepted a Makefile containing 'prime256v1'" >&2
    failures=$((failures + 1))
  fi
  rm -f "$tmp/Makefile"

  # Material that must stay legal must PASS: secp256k1 (ADR-048's Out of
  # scope section), the allowed curve family, and comments documenting
  # the prohibition (the rule's own words are not usage) -- in every
  # comment syntax the stripper handles: "//" line comments, multi-line
  # "/* */" block comments (including nested ones, Rust-style, issue
  # #260 item 3), and "#" hash comments.
  local -a legal_files=(
    "legal-kx.go:package main\n\nimport \"crypto/tls\"\n\nvar prefs = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}\n"
    "legal-k1.rs:// MultiSignature::Ecdsa is secp256k1, not P-256: ADR-048 Out of scope.\nfn f() -> u32 { 0 }\n"
    "legal-comment.go:// ADR-048 prohibits elliptic.P256(), tls.CurveP256, secp256r1,\n// prime256v1, ECDSA_NISTP256_SHA256 and ES256; none may be used.\npackage main\n"
    "legal-comment.sh:# generate-dev-certs.sh: the pre-#242 stack used rsa:3072 and\n# prime256v1-style NIST curves nowhere; ADR-048 keeps it that way.\ntrue\n"
    "legal-block.go:package main\n\nvar y = 2 /* a block comment naming secp384r1 */ + 3\nvar z = 4\n"
    "legal-block.rs:/*\n * ADR-048 §1 prohibits secp256r1 and elliptic.P256() here:\n * a Rust block comment documenting the ban must not trip the\n * denylist (issue #260 item 3: block-comment stripping).\n */\nfn f2() -> u32 { 0 }\n"
    "legal-nested.rs:/* outer\n * /* inner /* deeper: secp521r1 stays commented */\n * back to outer, ECDSA_NISTP384_SHA384 too\n */\nfn g() -> u32 { 1 }\n"
    "legal-comment.js:// ADR-048: no secp256r1 in code.\n/* nor ECDSA_NISTP256_SHA256 in blocks. */\nexport const curve = \"x25519\";\n"
    "legal-comment.proto:// ADR-048 §1 prohibits prime256v1.\n/* and ES256 credentials. */\nsyntax = \"proto3\";\n"
    "Makefile:# ADR-048: the dev PKI is Ed25519; no prime256v1 anywhere.\ncurve := x25519\n"
  )
  local name content
  for entry in "${legal_files[@]}"; do
    name=${entry%%:*}
    content=${entry#*:}
    printf '%b' "$content" >"$tmp/$name"
  done
  if ! scan "$tmp"; then
    echo "SELF-TEST FAIL: scanner rejected material that must stay legal (see above)" >&2
    failures=$((failures + 1))
  fi
  rm -f "$tmp"/legal-* "$tmp/Makefile"

  if [[ $failures -gt 0 ]]; then
    echo "SELF-TEST FAIL: $failures failure(s)" >&2
    return 1
  fi
  echo "ADR-048 §5 denylist self-test: all fixtures behaved as required."
  return 0
}

if [[ "${1:-}" == "--self-test" ]]; then
  self_test
  exit $?
fi

scan "$@"
