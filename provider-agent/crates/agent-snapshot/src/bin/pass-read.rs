//! Test bridge: runs one snapshot pass over a named Docker volume with the real Docker
//! runtime. While the workload's containers are paused, it copies the volume's files
//! into an output directory, then resumes them.
//!
//! Usage: pass-read <state file> <volume name> <workload id> <output dir> [--read-delay-ms N]
//!
//! The copy is written to `<output dir>.partial` and renamed to the output directory
//! only when the pass publishes. The output directory must not exist yet.
//!
//! Exit: 0 when the pass published its copy; 3 when the pass refused or failed (the
//! reason goes to stderr; no output directory is created).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use agent_core::gate::Gate;
use agent_snapshot::docker::{pause_record_path, DockerRuntime};
use agent_snapshot::pause::{
    read_in_one_moment, Flush, PauseRecord, VolumeRef, DEFAULT_PAUSE_CEILING,
};

/// Flushes the volume's filesystem before the read, as the pass requires.
struct SyncFlush;

impl Flush for SyncFlush {
    fn flush(&self, _volume: &Path) -> std::io::Result<()> {
        let status = Command::new("sync").status()?;
        if status.success() {
            Ok(())
        } else {
            Err(std::io::Error::other("sync failed"))
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 && args.len() != 7 {
        eprintln!("usage: pass-read <state file> <volume name> <workload id> <output dir> [--read-delay-ms N]");
        std::process::exit(2);
    }
    let read_delay = if args.len() == 7 {
        if args[5] != "--read-delay-ms" {
            eprintln!("unknown option {}", args[5]);
            std::process::exit(2);
        }
        Duration::from_millis(args[6].parse().expect("read delay in ms"))
    } else {
        Duration::ZERO
    };
    let state = PathBuf::from(&args[1]);
    let (volume_name, workload_id) = (args[2].as_str(), args[3].as_str());
    let out_dir = PathBuf::from(&args[4]);

    let gate = Gate::new();
    let rt = match DockerRuntime::connect(gate.clone()) {
        Ok(rt) => rt,
        Err(error) => {
            eprintln!("docker: {error}");
            std::process::exit(3);
        }
    };
    let volume = match rt.resolve_volume(volume_name) {
        Ok(path) => path,
        Err(error) => {
            eprintln!("volume {volume_name}: {error}");
            std::process::exit(3);
        }
    };
    if out_dir.exists() {
        eprintln!("output directory {} already exists", out_dir.display());
        std::process::exit(2);
    }
    let partial = PathBuf::from(format!("{}.partial", out_dir.display()));
    let _ = std::fs::remove_dir_all(&partial);
    if let Err(error) = std::fs::create_dir_all(&partial) {
        eprintln!("create {}: {error}", partial.display());
        std::process::exit(3);
    }
    let record = PauseRecord::new(pause_record_path(&state));
    let copy_from = volume.clone();
    let copy_to = partial.clone();
    let result = read_in_one_moment(
        &rt,
        &SyncFlush,
        &gate,
        &record,
        VolumeRef {
            name: volume_name,
            path: &volume,
            workload_id,
        },
        DEFAULT_PAUSE_CEILING,
        || -> Result<(), String> {
            std::thread::sleep(read_delay);
            let status = Command::new("cp")
                .arg("-a")
                .arg(format!("{}/.", copy_from.display()))
                .arg(&copy_to)
                .status()
                .map_err(|e| e.to_string())?;
            if status.success() {
                Ok(())
            } else {
                Err("cp of the volume failed".into())
            }
        },
    );
    match result {
        Ok(()) => {
            if let Err(error) = std::fs::rename(&partial, &out_dir) {
                eprintln!("publish {}: {error}", out_dir.display());
                std::process::exit(3);
            }
            println!("pass published its copy of {volume_name}");
        }
        Err(error) => {
            let _ = std::fs::remove_dir_all(&partial);
            eprintln!("pass refused or failed: {error}");
            std::process::exit(3);
        }
    }
}
