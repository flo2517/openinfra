//! Container stdout/stderr capture into a lease buffer, ADR-053 §4 (Refs #343).
//!
//! Two layers:
//!
//! - [`pump_container_logs`] takes any stream of [`LogFrame`]s, splits the
//!   bytes into lines per stream, and pushes each line into a
//!   [`LeaseBuffer`]. It has no Docker dependency and is the unit under test.
//! - [`container_log_frames`] adapts bollard's `logs` API into that stream.
//!
//! Nothing in the deploy path calls this module yet. Starting a capture after
//! a container is confirmed running touches the deploy and lease confirmation
//! flow, so it is a separate, reviewed change.
//!
//! Log content is never written to `tracing`: ADR-053 §4 forbids it.

use agent_core::observation::{LeaseBuffer, ObservationError, Stream};
use bollard::container::{LogOutput, LogsOptions};
use bollard::Docker;
use futures_util::stream::BoxStream;
use futures_util::{StreamExt, TryStreamExt};

/// One chunk of container output, as bollard delivers it: bytes, not lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFrame {
    pub stream: Stream,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PumpSummary {
    /// Lines pushed into the buffer.
    pub lines_pushed: u64,
    /// Lines refused as oversized. Each one is already a gap record in the buffer.
    pub lines_refused: u64,
    /// True when the lease went terminal and the pump stopped early.
    pub stopped_by_termination: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum LogCaptureError {
    #[error("log source failed: {0}")]
    Source(String),
    #[error("observation buffer rejected a record: {0}")]
    Buffer(#[from] ObservationError),
    #[error("max_line_bytes must be between 1 and the buffer's byte cap")]
    InvalidLineLimit,
}

pub use agent_core::observation::DockerTime;

/// Reads one RFC 3339 timestamp, as the logs API writes it with timestamps on; `None` when the text
/// is not one.
pub fn parse_docker_time(text: &str) -> Option<DockerTime> {
    let parsed = chrono::DateTime::parse_from_rfc3339(text).ok()?;
    Some(DockerTime {
        seconds: parsed.timestamp(),
        nanos: parsed.timestamp_subsec_nanos(),
    })
}

/// The longest text read as a possible timestamp before the line is taken as message text.
const HEADER_MAX: usize = 64;

/// One complete line and the Docker time it was stamped with, when it had one.
type SplitLine = (Option<DockerTime>, Vec<u8>);

/// Splits one stream's byte chunks into lines. A line longer than
/// `max_line_bytes` is cut there, so a single line can never exceed the cap.
///
/// With timestamps on, each line starts with `<RFC 3339 time> `. That prefix is read into the
/// line's [`DockerTime`] and is not part of the line. Text that is not a timestamp is kept as it was.
#[derive(Debug)]
struct LineSplitter {
    partial: Vec<u8>,
    max_line_bytes: usize,
    /// True at the start of a line, while its timestamp may still be read.
    header_mode: bool,
    header: Vec<u8>,
    stamp: Option<DockerTime>,
}

impl LineSplitter {
    fn new(max_line_bytes: usize) -> Self {
        Self {
            partial: Vec::new(),
            max_line_bytes,
            header_mode: true,
            header: Vec::new(),
            stamp: None,
        }
    }

    fn feed(&mut self, chunk: &[u8], out: &mut Vec<SplitLine>) {
        for &byte in chunk {
            self.byte(byte, out);
        }
    }

    fn byte(&mut self, byte: u8, out: &mut Vec<SplitLine>) {
        if self.header_mode {
            if byte == b' ' {
                let text = String::from_utf8_lossy(&self.header).into_owned();
                if let Some(time) = parse_docker_time(&text) {
                    self.stamp = Some(time);
                    self.header.clear();
                    self.header_mode = false;
                    return;
                }
                self.release_header(out);
            } else if byte == b'\n' || self.header.len() >= HEADER_MAX {
                self.release_header(out);
            } else {
                self.header.push(byte);
                return;
            }
        }
        self.plain(byte, out);
    }

    /// Text read as a possible timestamp that was not one is message text after all.
    fn release_header(&mut self, out: &mut Vec<SplitLine>) {
        self.header_mode = false;
        let header = std::mem::take(&mut self.header);
        for byte in header {
            self.plain(byte, out);
        }
    }

    fn plain(&mut self, byte: u8, out: &mut Vec<SplitLine>) {
        if byte == b'\n' {
            if self.partial.last() == Some(&b'\r') {
                self.partial.pop();
            }
            out.push((self.stamp.take(), std::mem::take(&mut self.partial)));
            self.header_mode = true;
        } else {
            self.partial.push(byte);
            if self.partial.len() >= self.max_line_bytes {
                // Every piece of a cut line carries the line's time, so a long line never reads as
                // unstamped (SG52). The stamp is cleared only at the line's end.
                out.push((self.stamp, std::mem::take(&mut self.partial)));
                self.header_mode = false;
            }
        }
    }

    fn finish(&mut self, out: &mut Vec<SplitLine>) {
        if self.header_mode && !self.header.is_empty() {
            self.release_header(out);
        }
        if !self.partial.is_empty() {
            out.push((self.stamp.take(), std::mem::take(&mut self.partial)));
        }
    }
}

fn stream_index(stream: Stream) -> usize {
    match stream {
        Stream::Stdout => 0,
        Stream::Stderr => 1,
        // Container frames only carry the two log streams; metrics never pass
        // through this splitter. Index 2 exists so the match is total.
        Stream::Metrics => 2,
    }
}

/// Reads frames until the stream ends or the lease terminates, pushing complete
/// lines into `buffer`. `now_ms` supplies the receive time for each line.
///
/// An oversized line is refused by the buffer, which records a gap, and the
/// pump carries on. A terminated buffer stops the pump with `Ok`. Any other
/// error is returned, and lines already pushed stay in the buffer.
pub async fn pump_container_logs<S, F>(
    buffer: &mut LeaseBuffer,
    frames: S,
    max_line_bytes: usize,
    now_ms: F,
) -> Result<PumpSummary, LogCaptureError>
where
    S: futures_util::Stream<Item = Result<LogFrame, LogCaptureError>> + Unpin,
    F: Fn() -> u64,
{
    let byte_cap = buffer.byte_cap();
    pump_container_logs_into(
        |stream, at, _stamp, line| buffer.push(stream, at, line),
        byte_cap,
        frames,
        max_line_bytes,
        now_ms,
    )
    .await
}

/// The same pump, pushing each line through `push` instead of a buffer it owns, so a caller can
/// drain the records while the pump runs (the live log session locks a shared buffer per line).
/// `byte_cap` is the buffer's cap, checked against the line limit as the buffer version does.
/// `push` also gets the line's Docker time, when the frames carried one.
pub async fn pump_container_logs_into<S, F, P>(
    mut push: P,
    byte_cap: usize,
    mut frames: S,
    max_line_bytes: usize,
    now_ms: F,
) -> Result<PumpSummary, LogCaptureError>
where
    S: futures_util::Stream<Item = Result<LogFrame, LogCaptureError>> + Unpin,
    F: Fn() -> u64,
    P: FnMut(Stream, u64, Option<DockerTime>, Vec<u8>) -> Result<u64, ObservationError>,
{
    if max_line_bytes == 0 || max_line_bytes > byte_cap {
        return Err(LogCaptureError::InvalidLineLimit);
    }
    let mut splitters = [
        LineSplitter::new(max_line_bytes),
        LineSplitter::new(max_line_bytes),
        LineSplitter::new(max_line_bytes),
    ];
    let mut summary = PumpSummary::default();

    while let Some(frame) = frames.next().await {
        let frame = frame?;
        let mut lines = Vec::new();
        splitters[stream_index(frame.stream)].feed(&frame.bytes, &mut lines);
        if push_lines(&mut push, frame.stream, lines, &now_ms, &mut summary)? {
            return Ok(summary);
        }
    }

    for stream in [Stream::Stdout, Stream::Stderr] {
        let mut lines = Vec::new();
        splitters[stream_index(stream)].finish(&mut lines);
        if push_lines(&mut push, stream, lines, &now_ms, &mut summary)? {
            return Ok(summary);
        }
    }
    Ok(summary)
}

/// Returns `Ok(true)` when the lease terminated and the pump must stop.
fn push_lines<F: Fn() -> u64, P>(
    push: &mut P,
    stream: Stream,
    lines: Vec<SplitLine>,
    now_ms: &F,
    summary: &mut PumpSummary,
) -> Result<bool, LogCaptureError>
where
    P: FnMut(Stream, u64, Option<DockerTime>, Vec<u8>) -> Result<u64, ObservationError>,
{
    for (stamp, line) in lines {
        match push(stream, now_ms(), stamp, line) {
            Ok(_) => summary.lines_pushed += 1,
            Err(ObservationError::RecordTooLarge { .. }) => summary.lines_refused += 1,
            Err(ObservationError::Terminated) => {
                summary.stopped_by_termination = true;
                return Ok(true);
            }
            Err(other) => return Err(other.into()),
        }
    }
    Ok(false)
}

/// Follows a container's stdout and stderr through bollard's logs API, with Docker's timestamp on
/// each line (SG52). `since` is a Unix time in seconds (0 for all of the log). Only the two output
/// streams are mapped; stdin and console frames are dropped.
pub fn container_log_frames<'a>(
    docker: &'a Docker,
    container_id: &'a str,
    since: i64,
) -> BoxStream<'a, Result<LogFrame, LogCaptureError>> {
    let options = LogsOptions::<String> {
        follow: true,
        stdout: true,
        stderr: true,
        timestamps: true,
        since,
        ..Default::default()
    };
    docker
        .logs(container_id, Some(options))
        .try_filter_map(|output| async move {
            Ok(match output {
                LogOutput::StdOut { message } => Some(LogFrame {
                    stream: Stream::Stdout,
                    bytes: message.to_vec(),
                }),
                LogOutput::StdErr { message } => Some(LogFrame {
                    stream: Stream::Stderr,
                    bytes: message.to_vec(),
                }),
                _ => None,
            })
        })
        .map_err(|err| LogCaptureError::Source(err.to_string()))
        .boxed()
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_core::observation::BufferLimits;
    use futures_util::stream;

    fn buffer(max_bytes: usize) -> LeaseBuffer {
        LeaseBuffer::new(
            "lease-a",
            BufferLimits {
                max_bytes,
                max_age_ms: 60_000,
            },
        )
        .unwrap()
    }

    fn frame(stream: Stream, bytes: &[u8]) -> Result<LogFrame, LogCaptureError> {
        Ok(LogFrame {
            stream,
            bytes: bytes.to_vec(),
        })
    }

    fn lines_of(buf: &mut LeaseBuffer) -> Vec<(Stream, String)> {
        buf.take_records()
            .into_iter()
            .map(|r| (r.stream, String::from_utf8(r.payload).unwrap()))
            .collect()
    }

    #[tokio::test]
    async fn splits_lines_per_stream_and_strips_crlf() {
        let mut buf = buffer(1_000);
        let frames = stream::iter(vec![
            frame(Stream::Stdout, b"one\ntwo\r\n"),
            frame(Stream::Stderr, b"err\n"),
        ]);
        let summary = pump_container_logs(&mut buf, frames, 100, || 0)
            .await
            .unwrap();
        assert_eq!(summary.lines_pushed, 3);
        assert_eq!(summary.lines_refused, 0);
        assert_eq!(
            lines_of(&mut buf),
            vec![
                (Stream::Stdout, "one".to_string()),
                (Stream::Stdout, "two".to_string()),
                (Stream::Stderr, "err".to_string()),
            ]
        );
    }

    /// Runs the pump with `push` recording each line's Docker time, in order.
    async fn stamped_lines(
        frames: Vec<Result<LogFrame, LogCaptureError>>,
        max_line_bytes: usize,
    ) -> Vec<(Option<DockerTime>, String)> {
        let mut out = Vec::new();
        pump_container_logs_into(
            |_stream, _at, stamp, line| {
                out.push((stamp, String::from_utf8(line).unwrap()));
                Ok(0)
            },
            1_000,
            stream::iter(frames),
            max_line_bytes,
            || 0,
        )
        .await
        .unwrap();
        out
    }

    #[tokio::test]
    async fn docker_timestamps_are_read_off_each_line() {
        let lines = stamped_lines(
            vec![frame(
                Stream::Stdout,
                b"2026-12-24T14:00:00.5Z first\n2026-12-24T14:00:01Z second\r\n",
            )],
            100,
        )
        .await;
        assert_eq!(
            lines,
            vec![
                (
                    Some(DockerTime {
                        seconds: 1_798_120_800,
                        nanos: 500_000_000,
                    }),
                    "first".to_string()
                ),
                (
                    Some(DockerTime {
                        seconds: 1_798_120_801,
                        nanos: 0,
                    }),
                    "second".to_string()
                ),
            ]
        );
    }

    #[tokio::test]
    async fn a_timestamp_split_across_frames_is_read_whole() {
        let lines = stamped_lines(
            vec![
                frame(Stream::Stdout, b"2026-12-24T14:00:0"),
                frame(Stream::Stdout, b"0Z hel"),
                frame(Stream::Stdout, b"lo\n"),
            ],
            100,
        )
        .await;
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].1, "hello");
        assert!(lines[0].0.is_some());
    }

    #[tokio::test]
    async fn text_that_is_not_a_timestamp_is_kept_as_it_was() {
        let lines = stamped_lines(
            vec![frame(Stream::Stdout, b"hello world\n2026 x\nno-newline")],
            100,
        )
        .await;
        assert_eq!(
            lines,
            vec![
                (None, "hello world".to_string()),
                (None, "2026 x".to_string()),
                (None, "no-newline".to_string()),
            ]
        );
    }

    #[tokio::test]
    async fn a_cut_line_keeps_its_time_on_every_piece() {
        let lines = stamped_lines(
            vec![frame(Stream::Stdout, b"2026-12-24T14:00:00Z abcdef\n")],
            4,
        )
        .await;
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].1, "abcd");
        assert_eq!(lines[1].1, "ef");
        assert!(lines[0].0.is_some());
        assert_eq!(lines[0].0, lines[1].0, "a long line is never unstamped");
    }

    #[tokio::test]
    async fn a_line_split_across_frames_is_joined() {
        let mut buf = buffer(1_000);
        let frames = stream::iter(vec![
            frame(Stream::Stdout, b"hel"),
            frame(Stream::Stdout, b"lo\n"),
        ]);
        pump_container_logs(&mut buf, frames, 100, || 0)
            .await
            .unwrap();
        assert_eq!(
            lines_of(&mut buf),
            vec![(Stream::Stdout, "hello".to_string())]
        );
    }

    #[tokio::test]
    async fn trailing_partial_line_is_flushed_at_end() {
        let mut buf = buffer(1_000);
        let frames = stream::iter(vec![frame(Stream::Stdout, b"no newline")]);
        pump_container_logs(&mut buf, frames, 100, || 0)
            .await
            .unwrap();
        assert_eq!(
            lines_of(&mut buf),
            vec![(Stream::Stdout, "no newline".to_string())]
        );
    }

    #[tokio::test]
    async fn overlong_line_is_cut_at_the_line_limit() {
        let mut buf = buffer(1_000);
        let frames = stream::iter(vec![frame(Stream::Stdout, b"abcdefgh\n")]);
        pump_container_logs(&mut buf, frames, 3, || 0)
            .await
            .unwrap();
        assert_eq!(
            lines_of(&mut buf),
            vec![
                (Stream::Stdout, "abc".to_string()),
                (Stream::Stdout, "def".to_string()),
                (Stream::Stdout, "gh".to_string()),
            ]
        );
    }

    #[tokio::test]
    async fn source_error_is_returned_and_earlier_lines_are_kept() {
        let mut buf = buffer(1_000);
        let frames = stream::iter(vec![
            frame(Stream::Stdout, b"first\n"),
            Err(LogCaptureError::Source("socket closed".into())),
        ]);
        let err = pump_container_logs(&mut buf, frames, 100, || 0)
            .await
            .unwrap_err();
        assert!(matches!(err, LogCaptureError::Source(_)));
        assert_eq!(
            lines_of(&mut buf),
            vec![(Stream::Stdout, "first".to_string())]
        );
    }

    #[tokio::test]
    async fn terminated_lease_stops_the_pump_with_ok() {
        let mut buf = buffer(1_000);
        buf.terminate();
        let frames = stream::iter(vec![frame(Stream::Stdout, b"late\n")]);
        let summary = pump_container_logs(&mut buf, frames, 100, || 0)
            .await
            .unwrap();
        assert!(summary.stopped_by_termination);
        assert_eq!(summary.lines_pushed, 0);
    }

    #[tokio::test]
    async fn line_limit_above_buffer_cap_is_rejected() {
        let mut buf = buffer(4);
        let frames = stream::iter(vec![frame(Stream::Stdout, b"x\n")]);
        let err = pump_container_logs(&mut buf, frames, 5, || 0)
            .await
            .unwrap_err();
        assert!(matches!(err, LogCaptureError::InvalidLineLimit));
    }

    #[tokio::test]
    async fn zero_line_limit_is_rejected() {
        let mut buf = buffer(10);
        let frames = stream::iter(Vec::<Result<LogFrame, LogCaptureError>>::new());
        let err = pump_container_logs(&mut buf, frames, 0, || 0)
            .await
            .unwrap_err();
        assert!(matches!(err, LogCaptureError::InvalidLineLimit));
    }
}
