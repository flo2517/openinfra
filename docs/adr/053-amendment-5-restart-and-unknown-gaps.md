# ADR-053 Amendment 5: restarts, positions and gaps of unknown size

## Status

Accepted on 2026-12-25 by the owner, who answered yes to the question put to him in the project chat
(Refs #343, #58). The text describes the code in the tenant log wiring change.

## Decision

### Positions

- A position is a line's Docker time, the count of lines at that time in its container and stream,
  and a hash of the line. It is kept per container and stream while the session lives: the last
  line passed on, not the last line sealed.
- A positions file is written before each batch is sealed. It holds the positions before and after
  the batch, the sequence number the batch ends at, and whether the batch holds a line without its
  Docker time. A file that matches neither the recorded state nor a batch is unknown.
- A batch holding a line without its Docker time records the positions after it as unknown. The
  positions before the batch stay known. A restart of such a stream declares a gap.

### Restarts

- A cut stream (the stream fails, or ends while the container still runs) is not sealed and no gap is
  declared for it. The stream reopens from the last line passed on. A line is written at most once,
  and no line is skipped.
- A reopen waits 500 ms, doubling to 30 s. The wait goes back to 500 ms after a stream delivers lines.
  There is no limit on the number of reopens while the container runs.
- A failed reopen declares nothing. A clean end declares a gap only when the last position was not
  reached.
- A state read that fails is a retry. Only "no such container" or a container that has stopped ends
  the pump.
- A reopen after a line without its Docker time resumes after the last known position. Without any
  known position, the reopen starts from the clock now, and a gap of unknown size is declared.
- A session restart seeds the last line from its restart position. A container with a history but
  without known positions restarts with a gap.

### Gaps

- A position that is missing, truncated, belongs to another container, or does not match is
  declared as one gap of unknown size. The gap takes one reserved sequence number and carries the
  unknown-count marker: `dropped_records` = u64::MAX (Rust `UNKNOWN_DROPPED`, Go `UnknownDropped`).
  No counted gap carries that value; a count is at most one below it.
- A stop that comes while the pump waits to reopen declares a gap on each stream. So does a stop that
  cuts a still-running stream when its grace ends. The lines Docker still held are not read.
- A refused unknown gap while the stream is frozen stays open, and the next hole declares it as
  unknown. The shutdown marker is then not exact.
- The reader does not print a number for an unknown gap. It prints "an unknown number of lines may
  be missing" between the times of the verified records on either side of it, or before or after
  the one side that exists. No time is stored in the gap itself, so the layout is unchanged.
- A session reserves sequence numbers in blocks of 256 in its stream's marker before issuing them,
  so after a kill the next start declares the reserved range as an unknown gap. A clean stop, or the
  drain bound, writes the exact count of lines offered.

### Restarts of the Agent and cuts

- A line without its Docker time may be written twice after a cut, because the position is only
  advanced by lines that carry a time.
- When the Agent restarts, it tells the log session again about every container that was running
  before the restart, so containers already running at the start are recorded, not skipped.
