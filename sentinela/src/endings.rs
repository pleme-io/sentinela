//! How each command that held the host build lock ended, for whoever waits for
//! it: one small file for each, and only the newest are kept.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Ending {
    pub name: String,
    /// Seconds since 1970.
    pub ended_at: u64,
    pub waited_seconds: u64,
    pub ran_seconds: u64,
    pub code: u8,
}

pub fn place(lock: &Path) -> PathBuf {
    let mut dir = lock.as_os_str().to_owned();
    dir.push(".ended");
    PathBuf::from(dir)
}

/// Write it down and let go of all but the newest `keep`.
///
/// # Errors
/// When the directory can not be written to.
pub fn tell(lock: &Path, ending: &Ending, keep: u32) -> io::Result<()> {
    if keep == 0 {
        return Ok(());
    }
    let dir = place(lock);
    fs::create_dir_all(&dir)?;
    // Every account of the machine ends its commands here.
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o777));
    let name = format!("{:012}-{:010}", ending.ended_at, std::process::id());
    let unnamed = dir.join([".", &name].concat());
    fs::write(&unnamed, serde_json::to_vec(ending)?)?;
    fs::set_permissions(&unnamed, fs::Permissions::from_mode(0o644))?;
    fs::rename(&unnamed, dir.join(&name))?;
    let mut told: Vec<PathBuf> = fs::read_dir(&dir)?
        .filter_map(Result::ok)
        .filter(|entry| !entry.file_name().to_string_lossy().starts_with('.'))
        .map(|entry| entry.path())
        .collect();
    told.sort();
    let old = told.len().saturating_sub(usize::try_from(keep).unwrap_or(usize::MAX));
    for path in &told[..old] {
        let _ = fs::remove_file(path);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ending(name: &str, ended_at: u64) -> Ending {
        Ending { name: name.to_owned(), ended_at, waited_seconds: 7, ran_seconds: 60, code: 1 }
    }

    fn told(lock: &Path) -> Vec<Ending> {
        let mut all: Vec<Ending> = fs::read_dir(place(lock))
            .map(|dir| {
                dir.filter_map(Result::ok)
                    .map(|entry| serde_json::from_slice(&fs::read(entry.path()).unwrap()).unwrap())
                    .collect()
            })
            .unwrap_or_default();
        all.sort_by_key(|one| one.ended_at);
        all
    }

    #[test]
    fn a_job_that_held_the_door_says_how_it_ended() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("door.lock");
        tell(&lock, &ending("gate", 100), 2).unwrap();
        assert_eq!(told(&lock), [ending("gate", 100)]);
        tell(&lock, &ending("landing", 200), 2).unwrap();
        tell(&lock, &ending("night", 300), 2).unwrap();
        assert_eq!(told(&lock), [ending("landing", 200), ending("night", 300)], "the newest are kept");
    }

    #[test]
    fn a_host_that_keeps_none_writes_none() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("door.lock");
        tell(&lock, &ending("gate", 100), 0).unwrap();
        assert!(!place(&lock).exists());
    }
}
