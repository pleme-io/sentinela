//! A command with an end: stopped when its time is up, or when the machine
//! runs short of memory.

use std::os::unix::process::CommandExt;
use std::process::{Command, ExitStatus};
use std::time::{Duration, Instant};

/// How a bounded command ended.
#[derive(Debug)]
pub enum End {
    Itself(ExitStatus),
    /// Stopped: its time was over.
    OutOfTime,
    /// Stopped: only this much was free, in MiB.
    OutOfMemory(u64),
}

/// Run `command` for at most `at_most`, and only while `available` is not
/// under `floor_mib`. It leads its own process group, so a stop reaches all it
/// started; an unreadable memory stops nothing.
///
/// # Errors
/// When the command can not be started or waited for.
pub fn run(
    mut command: Command,
    at_most: Duration,
    floor_mib: u64,
    poll: Duration,
    available: &dyn Fn() -> Option<u64>,
) -> std::io::Result<End> {
    let mut child = command.process_group(0).spawn()?;
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(End::Itself(status));
        }
        let stop = if start.elapsed() >= at_most {
            Some(End::OutOfTime)
        } else {
            available().filter(|free| *free < floor_mib).map(End::OutOfMemory)
        };
        if let Some(end) = stop {
            tsunagu::exec::kill_process_group(&child);
            child.wait()?;
            return Ok(end);
        }
        std::thread::sleep(poll);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::real_env::tests::fork_free;

    const MS: Duration = Duration::from_millis(10);

    fn sh(script: &str) -> Command {
        let mut c = Command::new("sh");
        c.args(["-c", script]);
        c
    }

    #[test]
    fn a_command_that_ends_in_time_keeps_its_own_code() {
        let _fork_free = fork_free();
        let end = run(sh("exit 7"), Duration::from_secs(30), 0, MS, &|| Some(0)).unwrap();
        assert!(matches!(end, End::Itself(s) if s.code() == Some(7)), "{end:?}");
    }

    #[test]
    fn a_command_over_its_time_is_stopped_with_all_it_started() {
        let _fork_free = fork_free();
        let dir = tempfile::tempdir().unwrap();
        let mark = dir.path().join("still-here");
        let script = format!("(sleep 1; touch {}) & wait", mark.display());
        let end = run(sh(&script), MS * 10, 0, MS, &|| None).unwrap();
        assert!(matches!(end, End::OutOfTime), "{end:?}");
        std::thread::sleep(Duration::from_millis(1500));
        assert!(!mark.exists(), "what it started went on");
    }

    #[test]
    fn a_command_is_stopped_when_memory_runs_short_and_not_when_it_can_not_be_read() {
        let _fork_free = fork_free();
        let end = run(sh("sleep 30"), Duration::from_secs(30), 100, MS, &|| Some(99)).unwrap();
        assert!(matches!(end, End::OutOfMemory(99)), "{end:?}");
        let end = run(sh("sleep 0.1"), Duration::from_secs(30), 100, MS, &|| None).unwrap();
        assert!(matches!(end, End::Itself(s) if s.success()), "{end:?}");
    }
}
