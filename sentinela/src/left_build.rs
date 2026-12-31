//! A build that an earlier process of this daemon started and left behind.
//! The build leads its own process group, so a restart of the service does not
//! reach it, and it then competes with the build the new process starts. Only
//! the `build` verb is matched: a switch outlives its daemon on purpose.

use std::process::Command;

#[derive(Debug, PartialEq, Eq)]
pub struct LeftBuild {
    pub group: u32,
    pub command: String,
}

fn words<'a>(line: &'a str) -> Option<(u32, u32, u32, &'a str)> {
    let mut rest = line.trim_start();
    let mut next = || {
        let end = rest.find(char::is_whitespace)?;
        let (word, tail) = rest.split_at(end);
        rest = tail.trim_start();
        word.parse::<u32>().ok()
    };
    let (pid, parent, group) = (next()?, next()?, next()?);
    Some((pid, parent, group, rest.trim_end()))
}

pub fn left_builds(ps: &str, binary: &str, flake_url: &str) -> Vec<LeftBuild> {
    if flake_url.is_empty() || binary.is_empty() {
        return Vec::new();
    }
    let name = binary.rsplit('/').next().unwrap_or(binary);
    let ours = [flake_url, "/"].concat();
    ps.lines()
        .filter_map(words)
        .filter(|(pid, parent, group, _)| *parent == 1 && pid == group && *pid > 1)
        .filter(|(_, _, _, command)| {
            let argv: Vec<&str> = command.split_whitespace().collect();
            argv.windows(4).any(|w| {
                w[0].rsplit('/').next() == Some(name)
                    && w[1] == "build"
                    && w[2] == "--flake"
                    && w[3].starts_with(&ours)
            })
        })
        .map(|(_, _, group, command)| LeftBuild {
            group,
            command: command.to_owned(),
        })
        .collect()
}

pub fn stop_left_builds(binary: &str, flake_url: &str) {
    let ps = match Command::new("ps")
        .args(["-axww", "-o", "pid=,ppid=,pgid=,command="])
        .output()
    {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        Ok(out) => {
            tracing::warn!(status = %out.status, "gitops: could not look for a build left behind");
            return;
        }
        Err(e) => {
            tracing::warn!(error = %e, "gitops: could not look for a build left behind");
            return;
        }
    };
    for left in left_builds(&ps, binary, flake_url) {
        let group = ["-", &left.group.to_string()].concat();
        let stopped = Command::new("/bin/kill")
            .args(["-TERM", "--", &group])
            .status()
            .is_ok_and(|s| s.success());
        tracing::warn!(
            group = left.group,
            stopped,
            command = %left.command,
            "gitops: a build an earlier daemon left behind was asked to stop"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "github:pleme-io/nix";

    fn groups(ps: &str) -> Vec<u32> {
        left_builds(ps, "darwin-rebuild", URL)
            .into_iter()
            .map(|b| b.group)
            .collect()
    }

    #[test]
    fn a_build_whose_daemon_is_gone_is_found() {
        assert_eq!(
            groups("82493     1 82493 /nix/store/x-bash/bin/bash /run/current-system/sw/bin/darwin-rebuild build --flake github:pleme-io/nix/01c87c8#ryn -L\n"),
            [82493]
        );
    }

    #[test]
    fn everything_else_is_left_alone() {
        for (what, line) in [
            ("a build with a living daemon", "38438 83975 38438 bash /sw/bin/darwin-rebuild build --flake github:pleme-io/nix/e122abe#ryn"),
            ("a switch", "91142 1 91142 bash /sw/bin/darwin-rebuild switch --flake github:pleme-io/nix/e122abe#ryn"),
            ("a person's local build", "100 1 100 bash /sw/bin/darwin-rebuild build --flake .#ryn"),
            ("another flake with our name in front", "101 1 101 bash /sw/bin/darwin-rebuild build --flake github:pleme-io/nix-other/abc#ryn"),
            ("a member of someone else's group", "102 1 99 bash /sw/bin/darwin-rebuild build --flake github:pleme-io/nix/abc#ryn"),
            ("a search for the words", "103 1 103 grep darwin-rebuild build"),
            ("a line that is no process", "PID PPID PGID COMMAND"),
        ] {
            assert_eq!(groups(line), Vec::<u32>::new(), "{what}");
        }
    }

    #[test]
    fn no_flake_url_matches_nothing() {
        let line = "1000 1 1000 bash /sw/bin/darwin-rebuild build --flake /x#ryn";
        assert_eq!(left_builds(line, "darwin-rebuild", ""), Vec::new());
    }
}
