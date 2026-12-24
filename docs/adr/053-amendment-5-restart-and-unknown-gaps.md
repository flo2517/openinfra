# ADR-053 Amendment 5: restarts, positions and gaps of unknown size

## Status

Proposed (Refs #343, #58). Not accepted: it waits for the security read of the branch
claude/ow1b-logs-sg51, which is where the code is.

## Decision

- A restarted container resumes from its own last sealed line: the Docker time of that line, the
  count of sealed lines at that time and a hash of the last one, read from a positions file written
  before each batch is sealed. Lines before the position are not offered again.
- A position that is missing, truncated, belongs to another container, or does not match is
  declared as one gap of unknown size. The gap takes one reserved sequence number and carries the
  unknown-count marker: `dropped_records` = u64::MAX (Rust `UNKNOWN_DROPPED`, Go `UnknownDropped`).
  No counted gap carries that value; a count is at most one below it.
- The reader does not print a number for an unknown gap. It prints "an unknown number of lines may
  be missing" between the times of the verified records on either side of it, or before or after
  the one side that exists. No time is stored in the gap itself, so the layout is unchanged.
- A session reserves sequence numbers in blocks of 256 in its stream's marker before issuing them,
  so after a kill the next start declares the reserved range as an unknown gap. A clean stop, or the
  drain bound, writes the exact count of lines offered.
