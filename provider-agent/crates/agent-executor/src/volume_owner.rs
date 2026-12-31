//! The owner of a new tenant volume: the image's own user, so that an image which does not run as root
//! can write to its own volume. Only a volume the Agent has just created and that no container has
//! received yet is changed; a kept volume, or one restored from a snapshot, is never touched.

/// The highest uid or gid this change will hand a volume to. Ids come from the customer's image.
pub const MAX_OWNER_ID: u32 = 65_534;

/// A numeric owner for a volume's top directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeOwner {
    pub uid: u32,
    pub gid: u32,
}

/// What the image's configured `User` says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfiguredUser<'a> {
    /// No `User`: the image runs as root, so the volume stays as Docker made it.
    Unset,
    /// A numeric uid, with a numeric gid (0 when the image names no group).
    Numeric { uid: u32, gid: u32 },
    /// A user name, whose uid and gid are read from the image's `/etc/passwd`.
    Named { user: &'a str },
    /// A form this change does not read, such as `name:group`: the volume stays as Docker made it.
    Unsupported,
}

/// Reads an image's configured `User` (`uid`, `uid:gid`, `name`), as Docker stores it.
pub fn configured_user(spec: &str) -> ConfiguredUser<'_> {
    let spec = spec.trim();
    if spec.is_empty() {
        return ConfiguredUser::Unset;
    }
    match spec.split_once(':') {
        None => match spec.parse::<u32>() {
            Ok(uid) => ConfiguredUser::Numeric { uid, gid: 0 },
            Err(_) => ConfiguredUser::Named { user: spec },
        },
        Some((user, group)) => match (user.parse::<u32>(), group.parse::<u32>()) {
            (Ok(uid), Ok(gid)) => ConfiguredUser::Numeric { uid, gid },
            _ => ConfiguredUser::Unsupported,
        },
    }
}

/// Whether an owner may be given to a volume. Uid 0 is root, which already owns it.
pub fn within_bounds(owner: VolumeOwner) -> bool {
    (1..=MAX_OWNER_ID).contains(&owner.uid) && owner.gid <= MAX_OWNER_ID
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_user_is_root() {
        assert_eq!(configured_user(""), ConfiguredUser::Unset);
        assert_eq!(configured_user("  "), ConfiguredUser::Unset);
    }

    #[test]
    fn a_numeric_uid_without_a_group_takes_gid_zero() {
        // An image with `USER 1001` and no group runs with gid 0.
        assert_eq!(
            configured_user("1001"),
            ConfiguredUser::Numeric { uid: 1001, gid: 0 }
        );
    }

    #[test]
    fn a_numeric_uid_and_gid_are_both_read() {
        assert_eq!(
            configured_user("1001:1002"),
            ConfiguredUser::Numeric {
                uid: 1001,
                gid: 1002
            }
        );
    }

    #[test]
    fn a_name_is_read_from_the_image() {
        assert_eq!(
            configured_user("nginx"),
            ConfiguredUser::Named { user: "nginx" }
        );
    }

    #[test]
    fn a_name_with_a_group_is_not_read() {
        assert_eq!(configured_user("nginx:www"), ConfiguredUser::Unsupported);
        assert_eq!(configured_user("1001:www"), ConfiguredUser::Unsupported);
    }

    #[test]
    fn root_and_out_of_range_ids_change_nothing() {
        assert!(!within_bounds(VolumeOwner { uid: 0, gid: 0 }));
        assert!(!within_bounds(VolumeOwner {
            uid: 65_535,
            gid: 0
        }));
        assert!(!within_bounds(VolumeOwner {
            uid: 1001,
            gid: 65_535
        }));
        assert!(within_bounds(VolumeOwner { uid: 1, gid: 0 }));
        assert!(within_bounds(VolumeOwner { uid: 101, gid: 101 }));
    }
}
