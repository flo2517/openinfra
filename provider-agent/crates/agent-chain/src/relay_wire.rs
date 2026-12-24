//! The Agent's side of the ingress relay socket (ADR-069 Amendment 5, section 3a).
//!
//! Each message is a u32 big-endian length, then JSON: the same frames the relay reads in
//! `control-plane/internal/ingressrelay/agent.go`. A set line carries the lease's route; a remove
//! names the lease and the gateway whose line ends (LH25). The relay refuses a line with no
//! expiry or no container port, so this writer refuses them too, before anything is sent.

use serde::{Deserialize, Serialize};

/// One route the Agent gives the relay: where the container listens and which gateway may use it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayLine {
    pub lease: u64,
    pub host_port: String,
    pub container: String,
    pub container_id: String,
    pub container_port: u16,
    pub genesis: [u8; 32],
    pub provider: [u8; 32],
    pub gateway: [u8; 32],
    pub gateway_key: [u8; 32],
    pub digest: [u8; 32],
    /// The declaration's not_after in Unix seconds. Zero is refused: a line must end.
    pub expires: i64,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RelayWireError {
    #[error("the host:port is empty")]
    EmptyHostPort,
    #[error("the container port is zero")]
    ZeroContainerPort,
    #[error("the line has no expiry")]
    NoExpiry,
    #[error("the frame is larger than the relay accepts")]
    TooLarge,
}

#[derive(Serialize)]
struct WireLine<'a> {
    lease: u64,
    host_port: &'a str,
    container: &'a str,
    container_id: &'a str,
    container_port: u16,
    genesis: String,
    provider: String,
    gateway: String,
    gateway_key: String,
    digest: String,
    expires: i64,
}

#[derive(Serialize)]
struct SetMessage<'a> {
    op: &'static str,
    line: WireLine<'a>,
}

#[derive(Serialize)]
struct RemoveMessage {
    op: &'static str,
    lease: u64,
    gateway: String,
}

/// The largest JSON the relay reads in one frame (RW1). Above it the relay drops the whole link.
pub const MAX_RELAY_FRAME: usize = 8 << 10;
/// The longest host:port the relay accepts (RW1).
pub const MAX_HOST_PORT: usize = 64;

fn frame(json: &[u8]) -> Result<Vec<u8>, RelayWireError> {
    if json.len() > MAX_RELAY_FRAME {
        return Err(RelayWireError::TooLarge);
    }
    let len = u32::try_from(json.len()).map_err(|_| RelayWireError::TooLarge)?;
    let mut out = Vec::with_capacity(4 + json.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(json);
    Ok(out)
}

/// The frame that sets or replaces one route. Refuses a line the relay would refuse.
pub fn set_frame(line: &RelayLine) -> Result<Vec<u8>, RelayWireError> {
    if line.host_port.is_empty() || line.host_port.len() > MAX_HOST_PORT {
        return Err(RelayWireError::EmptyHostPort);
    }
    if line.container_port == 0 {
        return Err(RelayWireError::ZeroContainerPort);
    }
    // RW3: an end at or below zero is no end at all.
    if line.expires <= 0 {
        return Err(RelayWireError::NoExpiry);
    }
    let message = SetMessage {
        op: "set",
        line: WireLine {
            lease: line.lease,
            host_port: &line.host_port,
            container: &line.container,
            container_id: &line.container_id,
            container_port: line.container_port,
            genesis: hex::encode(line.genesis),
            provider: hex::encode(line.provider),
            gateway: hex::encode(line.gateway),
            gateway_key: hex::encode(line.gateway_key),
            digest: hex::encode(line.digest),
            expires: line.expires,
        },
    };
    frame(&serde_json::to_vec(&message).expect("a set message always serialises"))
}

/// The frame that ends one gateway's line of a lease (and only that line).
pub fn remove_frame(lease: u64, gateway: &[u8; 32]) -> Result<Vec<u8>, RelayWireError> {
    let message = RemoveMessage {
        op: "remove",
        lease,
        gateway: hex::encode(gateway),
    };
    frame(&serde_json::to_vec(&message).expect("a remove message always serialises"))
}

/// The relay's question before it passes a connection on (section 9b).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Check {
    op: String,
    pub id: u64,
    // The relay leaves out a zero.
    #[serde(default)]
    pub lease: u64,
    pub container_id: String,
    pub container_addr: String,
}

/// The JSON of one frame from the relay, which only sends checks.
pub fn parse_check(json: &[u8]) -> Option<Check> {
    let check: Check = serde_json::from_slice(json).ok()?;
    (check.op == "check").then_some(check)
}

#[derive(Serialize)]
struct CheckedMessage {
    op: &'static str,
    id: u64,
    ok: bool,
}

/// The frame that answers a check.
pub fn checked_frame(id: u64, ok: bool) -> Vec<u8> {
    let message = CheckedMessage {
        op: "checked",
        id,
        ok,
    };
    frame(&serde_json::to_vec(&message).expect("an answer always serialises"))
        .expect("an answer is far under the frame limit")
}

/// The relay's ask for a challenge answer (ADR-069 Amendment 6). Byte fields are hex on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerRequest {
    pub id: u64,
    pub lease: u64,
    pub gateway: [u8; 32],
    pub expires: u64,
    pub msg: Vec<u8>,
    pub sig: [u8; 64],
}

/// The most a challenge message may be: the fixed part and a full host:port.
pub const MAX_CHALLENGE_MESSAGE: usize = 146 + 64;

#[derive(Deserialize)]
struct AnswerWire {
    id: u64,
    #[serde(default)]
    lease: u64,
    gateway: String,
    #[serde(default)]
    expires: u64,
    msg: String,
    sig: String,
}

/// The JSON of one answer request. `None` for any other op, or a field of the wrong size.
pub fn parse_answer(json: &[u8]) -> Option<AnswerRequest> {
    #[derive(Deserialize)]
    struct Op {
        op: String,
    }
    if serde_json::from_slice::<Op>(json).ok()?.op != "answer" {
        return None;
    }
    let wire: AnswerWire = serde_json::from_slice(json).ok()?;
    let gateway: [u8; 32] = hex::decode(&wire.gateway).ok()?.try_into().ok()?;
    let msg = hex::decode(&wire.msg).ok()?;
    if msg.is_empty() || msg.len() > MAX_CHALLENGE_MESSAGE {
        return None;
    }
    let sig: [u8; 64] = hex::decode(&wire.sig).ok()?.try_into().ok()?;
    Some(AnswerRequest {
        id: wire.id,
        lease: wire.lease,
        gateway,
        expires: wire.expires,
        msg,
        sig,
    })
}

/// The op and id of any frame from the relay, so an op this Agent does not know can be answered
/// (ADR-069 Amendment 6, point 8). `None` when the frame is not JSON with an op.
pub fn envelope(json: &[u8]) -> Option<(String, u64)> {
    #[derive(Deserialize)]
    struct Env {
        op: String,
        #[serde(default)]
        id: u64,
    }
    let env: Env = serde_json::from_slice(json).ok()?;
    Some((env.op, env.id))
}

#[derive(Serialize)]
struct AnsweredMessage {
    op: &'static str,
    id: u64,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    answer: Option<String>,
}

/// The frame that answers a challenge: `ok` with the answer in hex, or `ok: false` with no answer.
pub fn answered_frame(id: u64, answer: Option<&[u8]>) -> Vec<u8> {
    let encoded = |answer: Option<&[u8]>| {
        let message = AnsweredMessage {
            op: "answered",
            id,
            ok: answer.is_some(),
            answer: answer.map(hex::encode),
        };
        frame(&serde_json::to_vec(&message).expect("an answer always serialises"))
    };
    // CG3: an answer too large for one frame is refused with ok: false, and the link stays open.
    match encoded(answer) {
        Ok(bytes) => bytes,
        Err(_) => encoded(None).expect("a refusal is far under the frame limit"),
    }
}

/// The relay's ask for the provider's key statement (statement-wire.md, section 4). The relay has
/// verified the gateway's signature; the Agent serves the statement for a lease it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatementRequest {
    pub id: u64,
    pub lease: u64,
    pub gateway: [u8; 32],
    pub expires: u64,
}

#[derive(Deserialize)]
struct StatementWire {
    id: u64,
    #[serde(default)]
    lease: u64,
    gateway: String,
    #[serde(default)]
    expires: u64,
}

/// The JSON of one statement request. `None` for any other op, or a gateway that is not 32 bytes.
pub fn parse_statement(json: &[u8]) -> Option<StatementRequest> {
    #[derive(Deserialize)]
    struct Op {
        op: String,
    }
    if serde_json::from_slice::<Op>(json).ok()?.op != "statement" {
        return None;
    }
    let wire: StatementWire = serde_json::from_slice(json).ok()?;
    let gateway: [u8; 32] = hex::decode(&wire.gateway).ok()?.try_into().ok()?;
    Some(StatementRequest {
        id: wire.id,
        lease: wire.lease,
        gateway,
        expires: wire.expires,
    })
}

/// The largest statement reply the relay reads: the 5,389-byte statement in hex and its JSON.
pub const STATEMENT_REPLY_MAX: usize = 12 * 1024;

#[derive(Serialize)]
struct StatementMessage {
    op: &'static str,
    id: u64,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    statement: Option<String>,
}

/// The frame that answers a statement request: `ok` with the statement in hex, or `ok: false`.
/// It is longer than the relay frame limit, so it is framed here, under STATEMENT_REPLY_MAX.
pub fn statement_frame(id: u64, statement: Option<&[u8]>) -> Vec<u8> {
    let message = StatementMessage {
        op: "statement",
        id,
        ok: statement.is_some(),
        statement: statement.map(hex::encode),
    };
    let body = serde_json::to_vec(&message).expect("a statement reply always serialises");
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CG3: an answer over the frame limit is refused with ok: false, not a panic.
    #[test]
    fn an_answer_too_large_for_a_frame_is_refused_not_panicked() {
        let big = vec![7u8; 4691];
        let v = body(&answered_frame(3, Some(&big)));
        assert_eq!(
            (v["op"].as_str(), v["id"].as_u64(), v["ok"].as_bool()),
            (Some("answered"), Some(3), Some(false))
        );
        assert!(v.get("answer").is_none());
    }

    fn line() -> RelayLine {
        RelayLine {
            lease: 7,
            host_port: "10.0.0.5:30080".into(),
            container: "web".into(),
            container_id: "abc123".into(),
            container_port: 8080,
            genesis: [1; 32],
            provider: [2; 32],
            gateway: [3; 32],
            gateway_key: [4; 32],
            digest: [5; 32],
            expires: 1_900_000_000,
        }
    }

    fn body(frame: &[u8]) -> serde_json::Value {
        let len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
        assert_eq!(
            len,
            frame.len() - 4,
            "the length prefix is the JSON's length"
        );
        serde_json::from_slice(&frame[4..]).unwrap()
    }

    #[test]
    fn a_set_frame_carries_every_field_the_relay_reads() {
        let v = body(&set_frame(&line()).unwrap());
        assert_eq!(v["op"], "set");
        let l = &v["line"];
        assert_eq!(l["lease"], 7);
        assert_eq!(l["host_port"], "10.0.0.5:30080");
        assert_eq!(l["container_port"], 8080);
        assert_eq!(l["genesis"], hex::encode([1u8; 32]));
        assert_eq!(l["gateway_key"], hex::encode([4u8; 32]));
        assert_eq!(l["digest"], hex::encode([5u8; 32]));
        assert_eq!(l["expires"], 1_900_000_000);
    }

    #[test]
    fn a_line_the_relay_would_refuse_is_not_sent() {
        let mut no_end = line();
        no_end.expires = 0;
        assert_eq!(set_frame(&no_end), Err(RelayWireError::NoExpiry));
        let mut no_port = line();
        no_port.container_port = 0;
        assert_eq!(set_frame(&no_port), Err(RelayWireError::ZeroContainerPort));
        let mut no_host = line();
        no_host.host_port.clear();
        assert_eq!(set_frame(&no_host), Err(RelayWireError::EmptyHostPort));
    }

    #[test]
    fn a_remove_frame_names_the_lease_and_the_gateway() {
        let v = body(&remove_frame(7, &[3; 32]).unwrap());
        assert_eq!(v["op"], "remove");
        assert_eq!(v["lease"], 7);
        assert_eq!(v["gateway"], hex::encode([3u8; 32]));
    }
}

#[cfg(test)]
mod shared_vector_tests {
    use super::*;

    /// The frames the relay side wrote (testdata/relay-frames-v1.json, on the relay branch): the
    /// Agent must write the same bytes for the same values.
    #[test]
    fn the_shared_set_and_remove_frames_are_written_byte_for_byte() {
        let v: serde_json::Value =
            serde_json::from_slice(include_bytes!("../testdata/relay-frames-go.json")).unwrap();
        let body: serde_json::Value =
            serde_json::from_str(v["set_body_json"].as_str().unwrap()).unwrap();
        let l = &body["line"];
        let key32 = |k: &str| -> [u8; 32] {
            hex::decode(l[k].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap()
        };
        let line = RelayLine {
            lease: l["lease"].as_u64().unwrap(),
            host_port: l["host_port"].as_str().unwrap().into(),
            container: l["container"].as_str().unwrap().into(),
            container_id: l["container_id"].as_str().unwrap().into(),
            container_port: l["container_port"].as_u64().unwrap() as u16,
            genesis: key32("genesis"),
            provider: key32("provider"),
            gateway: key32("gateway"),
            gateway_key: key32("gateway_key"),
            digest: key32("digest"),
            expires: l["expires"].as_i64().unwrap(),
        };
        assert_eq!(
            hex::encode(set_frame(&line).unwrap()),
            v["set_frame_hex"].as_str().unwrap(),
            "the set frame is the relay's byte for byte"
        );

        let remove = hex::decode(v["remove_frame_hex"].as_str().unwrap()).unwrap();
        let rbody: serde_json::Value = serde_json::from_slice(&remove[4..]).unwrap();
        let gateway: [u8; 32] = hex::decode(rbody["gateway"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            hex::encode(remove_frame(rbody["lease"].as_u64().unwrap(), &gateway).unwrap()),
            v["remove_frame_hex"].as_str().unwrap(),
            "the remove frame is the relay's byte for byte"
        );

        let check = hex::decode(v["check_frame_hex"].as_str().unwrap()).unwrap();
        let check = parse_check(&check[4..]).expect("the relay's check is read");
        assert_eq!((check.id, check.lease), (1, 9));
        assert_eq!(check.container_addr, v["container"].as_str().unwrap());
    }

    #[test]
    fn a_statement_request_parses_and_its_reply_is_length_framed() {
        let json = serde_json::json!({
            "op": "statement", "id": 4, "lease": 9,
            "gateway": hex::encode([3u8; 32]), "expires": 130,
        })
        .to_string();
        let req = parse_statement(json.as_bytes()).expect("a statement request");
        assert_eq!(
            (req.id, req.lease, req.gateway, req.expires),
            (4, 9, [3; 32], 130)
        );
        assert!(
            parse_statement(br#"{"op":"answer","id":4}"#).is_none(),
            "another op is not a statement"
        );
        let statement = vec![0xab; 5389];
        let reply = statement_frame(4, Some(&statement));
        let length = u32::from_be_bytes(reply[..4].try_into().unwrap()) as usize;
        assert_eq!(length, reply.len() - 4);
        assert!(
            reply.len() - 4 <= STATEMENT_REPLY_MAX,
            "the reply fits its cap"
        );
        let refused: serde_json::Value =
            serde_json::from_slice(&statement_frame(5, None)[4..]).unwrap();
        assert_eq!(refused["ok"], false);
    }
}
