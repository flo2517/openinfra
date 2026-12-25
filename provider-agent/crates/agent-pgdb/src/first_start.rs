//! The first-start decision (design revision 2, FS3 and FS4). Pure: it reads what the Agent's own record says
//! and what the volume's marker says, and decides. Nothing here deletes anything; the caller acts on the answer.
//! Where the state is unclear the answer is a refusal, and the volume is kept.

/// The completion marker, as the helper read it from the volume's root (outside PGDATA, FS5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkerRead {
    /// The helper answered and there is no marker file.
    Absent,
    /// The marker file is there and carries this genesis and lease.
    Matches,
    /// The marker file is there and carries something else.
    Other,
    /// The helper could not answer (time-out, unreadable mount, or an empty answer).
    Unknown,
}

/// The Agent's own record of a database's setup (FS3, FS4): written before the setup run, completed after the
/// marker. It carries the genesis and the lease, not the lease number alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupRecord {
    pub complete: bool,
    pub genesis: [u8; 32],
    pub lease: u64,
}

/// What the start does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstStart {
    /// The database is complete: serve it.
    Serve,
    /// Run the setup. `wipe` is true only when the Agent's record says a setup began and the marker is confirmed
    /// absent: then the data directory may be emptied first.
    Setup { wipe: bool },
    /// Keep the volume and refuse; say why.
    Refuse(&'static str),
}

/// The marker's 64 bytes: the genesis hash, the lease number (big-endian), then zeros.
pub fn marker_bytes(genesis: &[u8; 32], lease: u64) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(genesis);
    out[32..40].copy_from_slice(&lease.to_be_bytes());
    out
}

/// Reads a marker's bytes against the expected genesis and lease. Anything not exactly the marker is `Other`.
pub fn marker_read(bytes: &[u8], genesis: &[u8; 32], lease: u64) -> MarkerRead {
    if bytes.len() == 64 && bytes == marker_bytes(genesis, lease) {
        MarkerRead::Matches
    } else {
        MarkerRead::Other
    }
}

/// FS3 and FS4: the decision of a start that has no serving container yet.
pub fn first_start(
    record: Option<SetupRecord>,
    genesis: &[u8; 32],
    lease: u64,
    marker: MarkerRead,
    data_present: bool,
) -> FirstStart {
    let Some(record) = record else {
        // No record: nothing of the Agent's own says a setup began. Data here is never wiped.
        return if data_present {
            FirstStart::Refuse("the data directory has no setup record: kept, not wiped")
        } else {
            FirstStart::Setup { wipe: false }
        };
    };
    if &record.genesis != genesis || record.lease != lease {
        return FirstStart::Refuse("the setup record names another database: kept");
    }
    match (record.complete, marker) {
        (_, MarkerRead::Other) => FirstStart::Refuse("the marker names another database: kept"),
        (_, MarkerRead::Unknown) => FirstStart::Refuse("the marker could not be read: kept"),
        // A crash after the marker and before the record says complete: the marker decides.
        (_, MarkerRead::Matches) => FirstStart::Serve,
        (true, MarkerRead::Absent) => {
            FirstStart::Refuse("the record says complete but the marker is gone: kept")
        }
        // A setup began, the marker is confirmed absent: the setup is run again, the data wiped if there is any.
        (false, MarkerRead::Absent) => FirstStart::Setup { wipe: data_present },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENESIS: [u8; 32] = [7u8; 32];
    const OTHER: [u8; 32] = [8u8; 32];

    fn started() -> Option<SetupRecord> {
        Some(SetupRecord {
            complete: false,
            genesis: GENESIS,
            lease: 5,
        })
    }
    fn complete() -> Option<SetupRecord> {
        Some(SetupRecord {
            complete: true,
            genesis: GENESIS,
            lease: 5,
        })
    }

    #[test]
    fn a_fresh_volume_is_set_up() {
        assert_eq!(
            first_start(None, &GENESIS, 5, MarkerRead::Absent, false),
            FirstStart::Setup { wipe: false }
        );
    }

    #[test]
    fn data_with_no_record_is_kept_never_wiped() {
        // A crash before the record was written, or a directory the Agent did not make: refuse.
        assert!(matches!(
            first_start(None, &GENESIS, 5, MarkerRead::Absent, true),
            FirstStart::Refuse(_)
        ));
    }

    #[test]
    fn a_crash_during_setup_with_the_marker_absent_is_set_up_again_and_wiped() {
        assert_eq!(
            first_start(started(), &GENESIS, 5, MarkerRead::Absent, true),
            FirstStart::Setup { wipe: true }
        );
    }

    #[test]
    fn a_crash_during_setup_with_an_empty_directory_is_set_up_without_a_wipe() {
        assert_eq!(
            first_start(started(), &GENESIS, 5, MarkerRead::Absent, false),
            FirstStart::Setup { wipe: false }
        );
    }

    #[test]
    fn a_crash_after_the_marker_before_the_record_says_complete_serves() {
        assert_eq!(
            first_start(started(), &GENESIS, 5, MarkerRead::Matches, true),
            FirstStart::Serve
        );
    }

    #[test]
    fn a_complete_database_with_its_marker_serves() {
        assert_eq!(
            first_start(complete(), &GENESIS, 5, MarkerRead::Matches, true),
            FirstStart::Serve
        );
    }

    #[test]
    fn a_complete_record_with_no_marker_is_kept_not_set_up_again() {
        assert!(matches!(
            first_start(complete(), &GENESIS, 5, MarkerRead::Absent, true),
            FirstStart::Refuse(_)
        ));
    }

    #[test]
    fn an_unreadable_marker_is_kept_whatever_the_record_says() {
        assert!(matches!(
            first_start(started(), &GENESIS, 5, MarkerRead::Unknown, true),
            FirstStart::Refuse(_)
        ));
        assert!(matches!(
            first_start(complete(), &GENESIS, 5, MarkerRead::Unknown, true),
            FirstStart::Refuse(_)
        ));
    }

    #[test]
    fn a_record_or_marker_for_another_genesis_or_lease_is_kept() {
        let other_genesis = Some(SetupRecord {
            complete: false,
            genesis: OTHER,
            lease: 5,
        });
        assert!(matches!(
            first_start(other_genesis, &GENESIS, 5, MarkerRead::Absent, true),
            FirstStart::Refuse(_)
        ));
        assert!(matches!(
            first_start(started(), &GENESIS, 6, MarkerRead::Absent, true),
            FirstStart::Refuse(_)
        ));
        assert!(matches!(
            first_start(started(), &GENESIS, 5, MarkerRead::Other, true),
            FirstStart::Refuse(_)
        ));
    }

    #[test]
    fn a_record_with_no_directory_is_set_up_again_without_a_wipe() {
        // FS4: after a permitted wipe the record goes back to "setup started"; the next start sets up again.
        assert_eq!(
            first_start(started(), &GENESIS, 5, MarkerRead::Absent, false),
            FirstStart::Setup { wipe: false }
        );
    }

    #[test]
    fn the_marker_is_64_bytes_and_reads_back_only_for_its_own_genesis_and_lease() {
        let bytes = marker_bytes(&GENESIS, 5);
        assert_eq!(bytes.len(), 64);
        assert_eq!(marker_read(&bytes, &GENESIS, 5), MarkerRead::Matches);
        assert_eq!(marker_read(&bytes, &GENESIS, 6), MarkerRead::Other);
        assert_eq!(marker_read(&bytes, &OTHER, 5), MarkerRead::Other);
        assert_eq!(marker_read(&bytes[..63], &GENESIS, 5), MarkerRead::Other);
    }
}
