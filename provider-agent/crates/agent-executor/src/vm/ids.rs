//! ADR-079 amendment 1 (per-VM ids): every VM slot runs as its own numeric uid and gid, so a
//! compromised VMM cannot signal, connect to, or read the files of another VM. The operator
//! reserves a range for the VMs (`OPENINFRA_AGENT_VM_ID_RANGE=START-END`, no default). Slot N
//! runs as START+N, for both uid and gid.
//!
//! The Agent refuses to start the VM backend when the range is too small for the slots, starts
//! below `FIRST_SAFE_ID` or includes the nobody ids, or overlaps a user, a group, or a
//! subordinate range already in use on the host.

use std::path::Path;

use crate::ExecutorError;

/// Ids below this belong to the system. The VM range never starts there.
pub const FIRST_SAFE_ID: u32 = 1000;

/// `nobody` and the overflow id: never handed to a VM.
const RESERVED_IDS: [u32; 2] = [65534, 65535];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdRange {
    pub start: u32,
    pub end: u32,
}

impl IdRange {
    /// Parses `START-END`, both inclusive.
    pub fn parse(text: &str) -> Result<Self, ExecutorError> {
        let refused = |why: &str| {
            ExecutorError::InvalidRequest(format!(
                "the VM backend is refused: OPENINFRA_AGENT_VM_ID_RANGE {text:?} {why}; use START-END with START of at least {FIRST_SAFE_ID}"
            ))
        };
        let (start, end) = text
            .trim()
            .split_once('-')
            .ok_or_else(|| refused("is not START-END"))?;
        let start: u32 = start
            .trim()
            .parse()
            .map_err(|_| refused("has a start that is not a number"))?;
        let end: u32 = end
            .trim()
            .parse()
            .map_err(|_| refused("has an end that is not a number"))?;
        if start > end {
            return Err(refused("ends before it starts"));
        }
        if start < FIRST_SAFE_ID {
            return Err(refused("starts inside the system ids"));
        }
        if RESERVED_IDS.iter().any(|id| (start..=end).contains(id)) {
            return Err(refused("includes the nobody ids"));
        }
        Ok(Self { start, end })
    }

    /// How many ids the range holds.
    pub fn count(&self) -> u64 {
        u64::from(self.end - self.start) + 1
    }

    /// The uid and gid of the VM in `slot`.
    pub fn owner_for_slot(&self, slot: u32) -> Result<(u32, u32), ExecutorError> {
        let id = u64::from(self.start) + u64::from(slot);
        if id > u64::from(self.end) {
            return Err(ExecutorError::InvalidRequest(format!(
                "VM slot {slot} is outside the id range {}-{}",
                self.start, self.end
            )));
        }
        let id = id as u32;
        Ok((id, id))
    }

    /// Refuses a range too small to give each slot its own id.
    pub fn check_holds(&self, slots: u64) -> Result<(), ExecutorError> {
        if self.count() < slots {
            return Err(ExecutorError::InvalidRequest(format!(
                "the VM backend is refused: the id range {}-{} holds {} ids, fewer than the {slots} VM slots",
                self.start,
                self.end,
                self.count()
            )));
        }
        Ok(())
    }

    /// Refuses the range if any id in it is already a user, a group, or inside a subordinate
    /// range. The inputs are the text of `/etc/passwd`, `/etc/group`, `/etc/subuid` and
    /// `/etc/subgid`.
    pub fn check_free(
        &self,
        passwd: &str,
        group: &str,
        subuid: &str,
        subgid: &str,
    ) -> Result<(), ExecutorError> {
        let mut taken: Vec<(u32, u32, String)> = Vec::new();
        for (file, text, id_field) in [("passwd", passwd, 2usize), ("group", group, 2usize)] {
            for line in text.lines() {
                let fields: Vec<&str> = line.split(':').collect();
                if let Some(id) = fields.get(id_field).and_then(|f| f.parse::<u32>().ok()) {
                    taken.push((id, id, format!("{file} entry {}", fields[0])));
                }
            }
        }
        for (file, text) in [("subuid", subuid), ("subgid", subgid)] {
            for line in text.lines() {
                let fields: Vec<&str> = line.split(':').collect();
                if let (Some(first), Some(count)) = (
                    fields.get(1).and_then(|f| f.parse::<u32>().ok()),
                    fields.get(2).and_then(|f| f.parse::<u32>().ok()),
                ) {
                    if count > 0 {
                        taken.push((
                            first,
                            first.saturating_add(count - 1),
                            format!("{file} range of {}", fields[0]),
                        ));
                    }
                }
            }
        }
        for (first, last, owner) in taken {
            if first <= self.end && last >= self.start {
                return Err(ExecutorError::InvalidRequest(format!(
                    "the VM backend is refused: the id range {}-{} overlaps {owner} ({first}-{last})",
                    self.start, self.end
                )));
            }
        }
        Ok(())
    }
}

/// Reads the host's account files and refuses an overlap. A missing subordinate-id file counts
/// as empty; a missing passwd or group file is an error, since the check cannot run without them.
pub fn check_free_on_host(range: &IdRange) -> Result<(), ExecutorError> {
    let read = |path: &str| {
        std::fs::read_to_string(Path::new(path)).map_err(|error| {
            ExecutorError::Engine(format!("reading {path} to check the VM id range: {error}"))
        })
    };
    let read_optional = |path: &str| std::fs::read_to_string(Path::new(path)).unwrap_or_default();
    range.check_free(
        &read("/etc/passwd")?,
        &read("/etc/group")?,
        &read_optional("/etc/subuid"),
        &read_optional("/etc/subgid"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_range_parses_and_names_the_owner_of_each_slot() {
        let range = IdRange::parse("200000-200007").expect("parses");
        assert_eq!(range.count(), 8);
        assert_eq!(range.owner_for_slot(0).expect("slot 0"), (200000, 200000));
        assert_eq!(range.owner_for_slot(7).expect("slot 7"), (200007, 200007));
        assert!(
            range.owner_for_slot(8).is_err(),
            "slot past the range is refused"
        );
    }

    #[test]
    fn a_malformed_or_unsafe_range_is_refused() {
        for text in [
            "",
            "200000",
            "200010-200000",
            "abc-200000",
            "500-600",
            "0-10",
            "65500-65600",
        ] {
            assert!(IdRange::parse(text).is_err(), "{text:?} must be refused");
        }
    }

    #[test]
    fn a_range_too_small_for_the_slots_is_refused() {
        let range = IdRange::parse("200000-200007").expect("parses");
        assert!(range.check_holds(8).is_ok());
        assert!(range.check_holds(9).is_err());
    }

    #[test]
    fn an_overlap_with_a_user_a_group_or_a_subordinate_range_is_refused() {
        let range = IdRange::parse("200000-200007").expect("parses");
        let passwd =
            "root:x:0:0:root:/root:/bin/bash\nalice:x:200003:200003::/home/alice:/bin/sh\n";
        let group = "root:x:0:\n";
        let subuid = "";
        let subgid = "";
        assert!(
            range.check_free(passwd, group, subuid, subgid).is_err(),
            "a user inside the range"
        );

        let passwd = "root:x:0:0:root:/root:/bin/bash\n";
        let group = "kvm:x:200005:\n";
        assert!(
            range.check_free(passwd, group, subuid, subgid).is_err(),
            "a group inside the range"
        );

        let group = "root:x:0:\n";
        let subuid = "dockremap:100000:65536\n";
        let range_overlapping_subuid = IdRange::parse("200000-200007").expect("parses");
        assert!(
            range_overlapping_subuid
                .check_free(passwd, group, "app:199999:10\n", subgid)
                .is_err(),
            "a subordinate uid range that reaches into the range"
        );
        assert!(
            range.check_free(passwd, group, subuid, subgid).is_ok(),
            "an unused range is accepted"
        );
    }
}
