//! Who is next at a lock: the one that has waited longest.
//!
//! A waiter keeps a file in one directory for as long as it waits, named by
//! when it came, and holds a lock on it. The kernel lets that lock go however
//! the waiter ends, so a place nobody stands in is passed over and cleared.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use fs4::fs_std::FileExt;

static TAKEN: AtomicU32 = AtomicU32::new(0);

/// One place in the line, held until it is dropped.
#[derive(Debug)]
pub struct Turn {
    line: PathBuf,
    name: String,
    _held: File,
}

impl Turn {
    /// Stand at the end of the line for `lock`.
    ///
    /// # Errors
    /// When the line can not be written to.
    pub fn take(lock: &Path) -> io::Result<Self> {
        let mut line = lock.as_os_str().to_owned();
        line.push(".line");
        let line = PathBuf::from(line);
        fs::create_dir_all(&line)?;
        // Every account of the machine stands in the same line.
        let _ = fs::set_permissions(&line, fs::Permissions::from_mode(0o777));
        let came = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos());
        let nth = TAKEN.fetch_add(1, Ordering::Relaxed);
        let name = format!("{came:024}-{:010}-{nth:06}", std::process::id());
        // It is locked before it has the name the others read.
        let unnamed = line.join([".", &name].concat());
        let held = File::create(&unnamed)?;
        FileExt::try_lock_exclusive(&held)?;
        fs::rename(&unnamed, line.join(&name))?;
        Ok(Self {
            line,
            name,
            _held: held,
        })
    }

    /// How many that still wait came before.
    ///
    /// # Errors
    /// When the line can not be read.
    pub fn before(&self) -> io::Result<usize> {
        let mut waiting = 0;
        for entry in fs::read_dir(&self.line)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str().filter(|name| !name.starts_with('.')) else {
                continue;
            };
            if name >= self.name.as_str() {
                continue;
            }
            let Ok(other) = File::open(entry.path()) else {
                continue;
            };
            if FileExt::try_lock_shared(&other).is_ok() {
                let _ = fs::remove_file(entry.path());
            } else {
                waiting += 1;
            }
        }
        Ok(waiting)
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.line.join(&self.name));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_line_is_in_the_order_they_came_and_a_place_nobody_stands_in_is_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("host.lock");
        let first = Turn::take(&lock).unwrap();
        let second = Turn::take(&lock).unwrap();
        let third = Turn::take(&lock).unwrap();
        let before = |turn: &Turn| turn.before().unwrap();
        assert_eq!([before(&first), before(&second), before(&third)], [0, 1, 2]);

        drop(second);
        assert_eq!(before(&third), 1);

        let gone = first.line.join(&first.name);
        fs::write(first.line.join("000000000000000000000000-0-0"), "").unwrap();
        assert_eq!(before(&third), 1, "a place nobody holds counts for nothing");
        drop(first);
        assert!(!gone.exists());
        assert_eq!(before(&third), 0);
        assert_eq!(fs::read_dir(&third.line).unwrap().count(), 1);
    }
}
