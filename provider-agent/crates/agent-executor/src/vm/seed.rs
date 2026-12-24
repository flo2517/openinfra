//! The per-VM guest seed: a small read-only ISO 9660 image labelled `CIDATA` that
//! cloud-init's NoCloud source reads. It carries only the guest's network
//! configuration (address, gateway, DNS for its tap), an instance id that is the VM's
//! own name, and an empty user-data document. Names are written as Joliet entries
//! (UTF-16BE) so that `network-config` and `user-data` keep their names; the plain
//! ISO 9660 names are only placeholders the Joliet entries stand in for.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::Path;

const SECTOR: usize = 2048;
const PVD_SECTOR: usize = 16;
const PVD_ROOT_SECTOR: u32 = 19;
const JOLIET_ROOT_SECTOR: u32 = 20;
/// Sectors 21 to 24 hold path tables, which this writer leaves empty; the kernel
/// walks the directory records instead.
const FIRST_DATA_SECTOR: u32 = 25;
const LABEL: &str = "CIDATA";
/// Most files one seed holds; one directory sector must fit every record.
const MAX_FILES: usize = 8;
const MAX_NAME_BYTES: usize = 64;

/// The address this guest gets on its tap, and the DNS servers it is told about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestNetwork {
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Ipv4Addr,
    pub dns: Vec<Ipv4Addr>,
}

impl GuestNetwork {
    /// Refuses a prefix that is not a usable subnet for one guest (`/8` to `/30`).
    pub fn validate(&self) -> Result<(), String> {
        if !(8..=30).contains(&self.prefix) {
            return Err(format!(
                "guest prefix /{} is outside /8 to /30",
                self.prefix
            ));
        }
        if self.dns.len() > 4 {
            return Err("at most four DNS servers are given to a guest".to_string());
        }
        Ok(())
    }

    /// The cloud-init network-config, version 2, for the guest's one interface.
    pub fn network_config(&self) -> String {
        let mut text = format!(
            "version: 2\nethernets:\n  guest0:\n    match:\n      name: \"en*\"\n    addresses:\n      - {}/{}\n    gateway4: {}\n",
            self.address, self.prefix, self.gateway
        );
        if !self.dns.is_empty() {
            let servers: Vec<String> = self.dns.iter().map(|ip| ip.to_string()).collect();
            text.push_str(&format!(
                "    nameservers:\n      addresses: [{}]\n",
                servers.join(", ")
            ));
        }
        text
    }
}

/// The meta-data document: the instance id is the VM's own name and nothing about the host.
pub fn meta_data(instance_id: &str) -> String {
    format!("instance-id: {instance_id}\n")
}

/// The user-data document: an empty cloud-config, so cloud-init has its required file.
pub const EMPTY_USER_DATA: &str = "#cloud-config\n";

/// Writes the seed to `path`, which must not exist yet. The file is read-only (0400).
pub fn write_seed(path: &Path, files: &[(&str, &[u8])]) -> io::Result<()> {
    write_seed_for(path, files, None)
}

/// As `write_seed`, and when `owner` is given the file goes to that account through its
/// descriptor before anything is written (VH10).
pub fn write_seed_for(
    path: &Path,
    files: &[(&str, &[u8])],
    owner: Option<(u32, u32)>,
) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let image = build_image(files)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    if let Some((uid, gid)) = owner {
        super::disk::hand_over_fd(&file, uid, gid, 0o400)?;
    }
    file.write_all(&image)?;
    file.sync_all()
}

/// Builds the image bytes for `files` (name, contents) in the root directory.
pub fn build_image(files: &[(&str, &[u8])]) -> io::Result<Vec<u8>> {
    if files.is_empty() || files.len() > MAX_FILES {
        return Err(invalid("a seed holds one to eight files"));
    }
    for (name, _) in files {
        if name.is_empty() || name.len() > MAX_NAME_BYTES || !name.is_ascii() || name.contains('/')
        {
            return Err(invalid(
                "a seed file name is ASCII, without '/', up to 64 bytes",
            ));
        }
    }

    // Each file starts at the next free sector after the previous one.
    let mut extents = Vec::with_capacity(files.len());
    let mut next = FIRST_DATA_SECTOR;
    for (_, contents) in files {
        extents.push(next);
        next += sectors_for(contents.len());
    }
    let total_sectors = next;

    let mut image = vec![0u8; PVD_SECTOR * SECTOR];
    image.extend(volume_descriptor(1, total_sectors, PVD_ROOT_SECTOR, None));
    image.extend(volume_descriptor(
        2,
        total_sectors,
        JOLIET_ROOT_SECTOR,
        Some(*b"%/E"),
    ));
    image.extend(terminator());
    // Sectors 19 (PVD root), 20 (Joliet root), 21 to 24 (empty path tables).
    image.extend(directory(
        PVD_ROOT_SECTOR,
        files
            .iter()
            .enumerate()
            .map(|(index, (_, contents))| {
                (
                    format!("F{index:07}.;1").into_bytes(),
                    extents[index],
                    contents.len(),
                )
            })
            .collect(),
    )?);
    image.extend(directory(
        JOLIET_ROOT_SECTOR,
        files
            .iter()
            .enumerate()
            .map(|(index, (name, contents))| {
                (
                    name.encode_utf16().flat_map(u16::to_be_bytes).collect(),
                    extents[index],
                    contents.len(),
                )
            })
            .collect(),
    )?);
    image.extend(vec![0u8; (FIRST_DATA_SECTOR as usize - 21) * SECTOR]);
    for (index, (_, contents)) in files.iter().enumerate() {
        debug_assert_eq!(image.len(), extents[index] as usize * SECTOR);
        image.extend_from_slice(contents);
        let padding = sectors_for(contents.len()) as usize * SECTOR - contents.len();
        image.extend(vec![0u8; padding]);
    }
    debug_assert_eq!(image.len(), total_sectors as usize * SECTOR);
    Ok(image)
}

fn sectors_for(len: usize) -> u32 {
    len.div_ceil(SECTOR) as u32
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.to_string())
}

fn both_u32(value: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&value.to_le_bytes());
    out[4..8].copy_from_slice(&value.to_be_bytes());
    out
}

fn both_u16(value: u16) -> [u8; 4] {
    let mut out = [0u8; 4];
    out[0..2].copy_from_slice(&value.to_le_bytes());
    out[2..4].copy_from_slice(&value.to_be_bytes());
    out
}

/// One directory record. A record's length is even, so an odd-length header gets a pad byte.
fn record(extent: u32, len: u32, is_dir: bool, name: &[u8]) -> Vec<u8> {
    let pad = usize::from((33 + name.len()) % 2 == 1);
    let total = 33 + name.len() + pad;
    let mut out = Vec::with_capacity(total);
    out.push(total as u8);
    out.push(0);
    out.extend_from_slice(&both_u32(extent));
    out.extend_from_slice(&both_u32(len));
    out.extend_from_slice(&[0u8; 7]);
    out.push(if is_dir { 2 } else { 0 });
    out.push(0);
    out.push(0);
    out.extend_from_slice(&both_u16(1));
    out.push(name.len() as u8);
    out.extend_from_slice(name);
    if pad == 1 {
        out.push(0);
    }
    out
}

/// A directory sector: `.`, `..`, then one record per file.
fn directory(sector: u32, files: Vec<(Vec<u8>, u32, usize)>) -> io::Result<Vec<u8>> {
    let mut block = Vec::with_capacity(SECTOR);
    block.extend(record(sector, SECTOR as u32, true, &[0x00]));
    block.extend(record(sector, SECTOR as u32, true, &[0x01]));
    for (name, extent, len) in files {
        block.extend(record(extent, len as u32, false, &name));
    }
    if block.len() > SECTOR {
        return Err(invalid("the seed's directory does not fit one sector"));
    }
    block.resize(SECTOR, 0);
    Ok(block)
}

fn volume_descriptor(
    kind: u8,
    total_sectors: u32,
    root_sector: u32,
    escape: Option<[u8; 3]>,
) -> Vec<u8> {
    let mut s = vec![0u8; SECTOR];
    s[0] = kind;
    s[1..6].copy_from_slice(b"CD001");
    s[6] = 1;
    s[8..40].fill(b' ');
    if escape.is_some() {
        // Joliet volume identifiers are UCS-2 (UTF-16BE), space-filled.
        for offset in (40..72).step_by(2) {
            s[offset] = 0x00;
            s[offset + 1] = b' ';
        }
        for (index, unit) in LABEL.encode_utf16().enumerate() {
            s[40 + index * 2..42 + index * 2].copy_from_slice(&unit.to_be_bytes());
        }
    } else {
        s[40..72].fill(b' ');
        s[40..40 + LABEL.len()].copy_from_slice(LABEL.as_bytes());
    }
    s[80..88].copy_from_slice(&both_u32(total_sectors));
    if let Some(escape) = escape {
        s[88..91].copy_from_slice(&escape);
    }
    s[120..124].copy_from_slice(&both_u16(1));
    s[124..128].copy_from_slice(&both_u16(1));
    s[128..132].copy_from_slice(&both_u16(SECTOR as u16));
    // Path tables: size 0, locations 0.
    s[156..190].copy_from_slice(&record(root_sector, SECTOR as u32, true, &[0x00]));
    for range in [
        190..318,
        318..446,
        446..574,
        574..702,
        702..739,
        739..776,
        776..813,
    ] {
        s[range].fill(b' ');
    }
    for start in [813, 830, 847, 864] {
        s[start..start + 16].copy_from_slice(b"0000000000000000");
        s[start + 16] = 0;
    }
    s[881] = 1;
    s
}

fn terminator() -> Vec<u8> {
    let mut s = vec![0u8; SECTOR];
    s[0] = 255;
    s[1..6].copy_from_slice(b"CD001");
    s[6] = 1;
    s
}

/// The cloud-init network-config and meta-data for one VM, ready to write with `write_seed`.
pub fn network_seed_files(
    instance_id: &str,
    network: &GuestNetwork,
) -> Result<Vec<(&'static str, Vec<u8>)>, String> {
    network.validate()?;
    Ok(vec![
        ("meta-data", meta_data(instance_id).into_bytes()),
        ("user-data", EMPTY_USER_DATA.as_bytes().to_vec()),
        ("network-config", network.network_config().into_bytes()),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network() -> GuestNetwork {
        GuestNetwork {
            address: Ipv4Addr::new(10, 0, 0, 2),
            prefix: 24,
            gateway: Ipv4Addr::new(10, 0, 0, 1),
            dns: vec![Ipv4Addr::new(1, 1, 1, 1)],
        }
    }

    #[test]
    fn the_network_config_names_the_address_gateway_and_dns() {
        let text = network().network_config();
        assert!(text.starts_with("version: 2\n"), "{text}");
        assert!(text.contains("- 10.0.0.2/24"), "{text}");
        assert!(text.contains("gateway4: 10.0.0.1"), "{text}");
        assert!(text.contains("addresses: [1.1.1.1]"), "{text}");
    }

    #[test]
    fn a_prefix_outside_slash_8_to_30_is_refused() {
        let mut bad = network();
        bad.prefix = 31;
        assert!(bad.validate().is_err());
        bad.prefix = 7;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn the_seed_has_the_cidata_label_and_joliet_entries_for_each_file() {
        let files = network_seed_files("wl-test", &network()).expect("files");
        let borrowed: Vec<(&str, &[u8])> = files.iter().map(|(n, c)| (*n, c.as_slice())).collect();
        let image = build_image(&borrowed).expect("image");
        assert_eq!(image.len() % SECTOR, 0);
        assert_eq!(&image[16 * SECTOR + 1..16 * SECTOR + 6], b"CD001");
        assert_eq!(&image[16 * SECTOR + 40..16 * SECTOR + 46], b"CIDATA");
        let joliet_label: Vec<u8> = "CIDATA".encode_utf16().flat_map(u16::to_be_bytes).collect();
        assert_eq!(
            &image[17 * SECTOR + 40..17 * SECTOR + 52],
            joliet_label.as_slice()
        );
        assert_eq!(&image[17 * SECTOR + 88..17 * SECTOR + 91], b"%/E");
        let joliet_name: Vec<u8> = "network-config"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        let root = &image[20 * SECTOR..21 * SECTOR];
        assert!(root
            .windows(joliet_name.len())
            .any(|w| w == joliet_name.as_slice()));
    }

    #[test]
    fn each_file_is_read_back_from_its_own_extent() {
        let files = network_seed_files("wl-test", &network()).expect("files");
        let borrowed: Vec<(&str, &[u8])> = files.iter().map(|(n, c)| (*n, c.as_slice())).collect();
        let image = build_image(&borrowed).expect("image");
        let mut sector = FIRST_DATA_SECTOR as usize;
        for (_, contents) in &borrowed {
            let start = sector * SECTOR;
            assert_eq!(&image[start..start + contents.len()], *contents);
            sector += contents.len().div_ceil(SECTOR);
        }
        assert_eq!(sector * SECTOR, image.len());
    }

    #[test]
    fn a_seed_file_is_created_read_only_and_never_overwrites() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("seed.iso");
        write_seed(&path, &[("user-data", b"#cloud-config\n")]).expect("write");
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o400);
        assert!(write_seed(&path, &[("user-data", b"x")]).is_err());
    }

    /// Writes a seed for the mount check (run with --ignored, then mount it read-only).
    #[test]
    #[ignore = "writes /tmp/seed-check/seed.iso for a manual mount check"]
    fn write_a_seed_for_the_mount_check() {
        let dir = Path::new("/tmp/seed-check");
        std::fs::create_dir_all(dir).expect("dir");
        let path = dir.join("seed.iso");
        let _ = std::fs::remove_file(&path);
        let files = network_seed_files("wl-mount-check", &network()).expect("files");
        let borrowed: Vec<(&str, &[u8])> = files.iter().map(|(n, c)| (*n, c.as_slice())).collect();
        write_seed(&path, &borrowed).expect("write");
    }
}
