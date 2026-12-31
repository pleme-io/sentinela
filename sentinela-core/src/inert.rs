//! Repository paths no machine is built from. A HEAD that differs from the
//! deployed revision only below them needs no evaluation and no build.

/// A directory of the repository, relative to its root and ending in `/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InertPath(String);

impl InertPath {
    /// Read one configured entry.
    ///
    /// # Errors
    /// Names the entry when it is not a plain directory below the root. An
    /// entry such as `/` or `../` would call every change inert.
    pub fn parse(entry: &str) -> Result<Self, String> {
        let plain = entry.strip_suffix('/').is_some_and(|dir| {
            dir.split('/').all(|part| {
                !matches!(part, "" | "." | "..") && !part.contains(['*', '?', '\\'])
            })
        });
        if plain {
            Ok(Self(entry.to_owned()))
        } else {
            Err([
                "inert path `",
                entry,
                "` is not a directory below the repository root, spelled like `docs/`",
            ]
            .concat())
        }
    }

    fn covers(&self, path: &str) -> bool {
        path.len() > self.0.len() && path.starts_with(&self.0)
    }
}

/// Whether every changed path lies below an inert directory. No changed path
/// at all is not a yes: the caller then builds as it always did.
#[must_use]
pub fn only_inert(changed: &[String], inert: &[InertPath]) -> bool {
    !changed.is_empty()
        && changed
            .iter()
            .all(|path| inert.iter().any(|dir| dir.covers(path)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn docs() -> Vec<InertPath> {
        vec![InertPath::parse("docs/").unwrap()]
    }

    fn changed(paths: &[&str]) -> Vec<String> {
        paths.iter().map(|p| (*p).to_owned()).collect()
    }

    #[test]
    fn a_change_below_an_inert_directory_is_inert_and_any_other_is_not() {
        assert!(only_inert(&changed(&["docs/a.md", "docs/b/c.md"]), &docs()));
        for other in ["flake.lock", "docs", "docs.nix", "nodes/docs/a.md", "documents/a.md"] {
            assert!(!only_inert(&changed(&["docs/a.md", other]), &docs()), "{other}");
        }
    }

    #[test]
    fn no_changed_path_or_no_inert_directory_is_never_a_yes() {
        assert!(!only_inert(&[], &docs()));
        assert!(!only_inert(&changed(&["docs/a.md"]), &[]));
    }

    #[test]
    fn an_entry_that_would_cover_everything_is_refused_by_name() {
        for bad in ["", "/", "docs", "/docs/", "../", "./", "docs/../", "docs//", "*/"] {
            assert!(InertPath::parse(bad).unwrap_err().contains(bad), "{bad}");
        }
        assert!(InertPath::parse("docs/knowledge/").is_ok());
    }
}
