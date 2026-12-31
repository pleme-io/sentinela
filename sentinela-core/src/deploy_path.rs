use crate::Rev;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt;

const STORE_DIR: &str = "/nix/store/";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorePath(String);

impl StorePath {
    pub fn parse(text: &str) -> Result<Self, PathRefusal> {
        let refuse = || PathRefusal::NotAStorePath(text.to_owned());
        let rest = text.strip_prefix(STORE_DIR).ok_or_else(refuse)?;
        let (hash, name) = rest.split_once('-').ok_or_else(refuse)?;
        let hash_ok = hash.len() == 32 && hash.bytes().all(|b| b.is_ascii_alphanumeric());
        let name_ok = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-._?=".contains(&b));
        if hash_ok && name_ok {
            Ok(Self(text.to_owned()))
        } else {
            Err(refuse())
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.0[STORE_DIR.len() + 33..]
    }
}

impl fmt::Display for StorePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathRefusal {
    #[error("no store-path manifest is published for {0}")]
    NoManifest(String),
    #[error("the store-path manifest is unreadable: {0}")]
    Unreadable(String),
    #[error("the manifest names revision {found}, not {wanted}")]
    RevMismatch { wanted: String, found: String },
    #[error("the manifest for {rev} has no entry for {node}")]
    NoEntry { rev: String, node: String },
    #[error("{0:?} is not a store path")]
    NotAStorePath(String),
    #[error("{path} is not a toplevel of {node}")]
    ForeignToplevel { path: String, node: String },
    #[error("{path} could not be realised: {why}")]
    Unrealisable { path: String, why: String },
    #[error("nothing is armed on this node")]
    NothingArmed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Armed {
    pub path: StorePath,
    pub rev: Rev,
}

pub fn armed_of(text: &str) -> Result<Armed, PathRefusal> {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let path = StorePath::parse(lines.next().ok_or(PathRefusal::NothingArmed)?)?;
    let said = lines
        .next()
        .ok_or_else(|| PathRefusal::Unreadable("the armed system names no revision".to_owned()))?;
    let rev = Rev::parse(said).map_err(|e| PathRefusal::Unreadable(e.to_string()))?;
    Ok(Armed { path, rev })
}

pub fn armed_for(armed: Armed, wanted: &Rev) -> Result<StorePath, PathRefusal> {
    if &armed.rev == wanted {
        Ok(armed.path)
    } else {
        Err(PathRefusal::RevMismatch {
            wanted: wanted.as_str().to_owned(),
            found: armed.rev.as_str().to_owned(),
        })
    }
}

#[derive(Deserialize)]
struct Manifest {
    rev: String,
    paths: BTreeMap<String, String>,
}

pub fn path_for(note: &str, rev: &Rev, node: &str) -> Result<StorePath, PathRefusal> {
    let manifest: Manifest =
        serde_json::from_str(note.trim()).map_err(|e| PathRefusal::Unreadable(e.to_string()))?;
    let found = Rev::parse(&manifest.rev).map_err(|e| PathRefusal::Unreadable(e.to_string()))?;
    if &found != rev {
        return Err(PathRefusal::RevMismatch {
            wanted: rev.as_str().to_owned(),
            found: found.as_str().to_owned(),
        });
    }
    let entry = manifest.paths.get(node).ok_or_else(|| PathRefusal::NoEntry {
        rev: rev.as_str().to_owned(),
        node: node.to_owned(),
    })?;
    StorePath::parse(entry)
}

pub fn nixos_toplevel_of(path: &StorePath, node: &str) -> Result<(), PathRefusal> {
    let prefix = ["nixos-system-", node, "-"].concat();
    if path.name().starts_with(&prefix) {
        Ok(())
    } else {
        Err(PathRefusal::ForeignToplevel {
            path: path.as_str().to_owned(),
            node: node.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RIO: &str = "/nix/store/qrlp7654nqjjfirjc7rvhjh2idlnwlly-nixos-system-rio-25.11.20260630.b6018f8";
    const PLO: &str = "/nix/store/0000000000000000000000000000000a-nixos-system-plo-25.11.20260630.b6018f8";

    fn rev(c: char) -> Rev {
        Rev::parse(&c.to_string().repeat(40)).unwrap()
    }

    fn note(r: &Rev) -> String {
        format!(r#"{{"paths":{{"plo":"{PLO}","rio":"{RIO}"}},"rev":"{}"}}"#, r.as_str())
    }

    #[test]
    fn the_manifest_names_this_nodes_toplevel_at_this_revision() {
        let a = rev('a');
        let got = path_for(&note(&a), &a, "rio").unwrap();
        assert_eq!(got.as_str(), RIO);
        assert_eq!(got.name(), "nixos-system-rio-25.11.20260630.b6018f8");
        assert_eq!(path_for(&note(&a), &a, "plo").unwrap().as_str(), PLO);
    }

    #[test]
    fn a_manifest_for_another_revision_is_refused() {
        let wanted = rev('a');
        let other = rev('b');
        assert_eq!(
            path_for(&note(&other), &wanted, "rio"),
            Err(PathRefusal::RevMismatch {
                wanted: wanted.as_str().to_owned(),
                found: other.as_str().to_owned(),
            })
        );
    }

    #[test]
    fn a_manifest_without_this_node_is_no_entry() {
        let a = rev('a');
        assert!(matches!(path_for(&note(&a), &a, "cid"), Err(PathRefusal::NoEntry { .. })));
    }

    #[test]
    fn an_unreadable_manifest_or_revision_is_refused_not_guessed() {
        let a = rev('a');
        assert!(matches!(path_for("", &a, "rio"), Err(PathRefusal::Unreadable(_))));
        assert!(matches!(path_for("{\"rev\":\"a\"}", &a, "rio"), Err(PathRefusal::Unreadable(_))));
        let short = format!(r#"{{"rev":"abc","paths":{{"rio":"{RIO}"}}}}"#);
        assert!(matches!(path_for(&short, &a, "rio"), Err(PathRefusal::Unreadable(_))));
    }

    #[test]
    fn an_entry_that_is_not_a_store_path_is_refused() {
        let a = rev('a');
        for bad in [
            "/tmp/x",
            "/nix/store/short-nixos-system-rio",
            "/nix/store/qrlp7654nqjjfirjc7rvhjh2idlnwlly-",
            "/nix/store/qrlp7654nqjjfirjc7rvhjh2idlnwlly-x/../../etc",
            "/nix/store/qrlp7654nqjjfirjc7rvhjh2idlnwlly-a b",
        ] {
            let text = format!(r#"{{"rev":"{}","paths":{{"rio":"{bad}"}}}}"#, a.as_str());
            assert_eq!(
                path_for(&text, &a, "rio"),
                Err(PathRefusal::NotAStorePath(bad.to_owned())),
                "{bad}"
            );
        }
    }

    #[test]
    fn an_armed_file_names_a_system_and_its_revision() {
        let a = rev('a');
        let got = armed_of(&format!("{RIO}\n{}\n", a.as_str())).unwrap();
        assert_eq!((got.path.as_str(), &got.rev), (RIO, &a));
        assert_eq!(armed_for(got, &a).unwrap().as_str(), RIO);
    }

    #[test]
    fn an_armed_file_with_a_hole_in_it_is_refused_by_the_hole() {
        let a = rev('a');
        assert_eq!(armed_of(""), Err(PathRefusal::NothingArmed));
        assert_eq!(armed_of(" \n\n"), Err(PathRefusal::NothingArmed));
        assert!(matches!(armed_of(RIO), Err(PathRefusal::Unreadable(_))));
        assert!(matches!(armed_of(&format!("{RIO}\nabc")), Err(PathRefusal::Unreadable(_))));
        assert_eq!(
            armed_of(&format!("/tmp/x\n{}", a.as_str())),
            Err(PathRefusal::NotAStorePath("/tmp/x".to_owned()))
        );
    }

    #[test]
    fn a_system_armed_for_another_revision_is_refused() {
        let (wanted, other) = (rev('a'), rev('b'));
        let armed = armed_of(&format!("{RIO}\n{}", other.as_str())).unwrap();
        assert_eq!(
            armed_for(armed, &wanted),
            Err(PathRefusal::RevMismatch {
                wanted: wanted.as_str().to_owned(),
                found: other.as_str().to_owned(),
            })
        );
    }

    #[test]
    fn a_nixos_toplevel_must_name_this_node() {
        let rio = StorePath::parse(RIO).unwrap();
        assert_eq!(nixos_toplevel_of(&rio, "rio"), Ok(()));
        assert!(nixos_toplevel_of(&rio, "plo").is_err());
        assert!(nixos_toplevel_of(&rio, "ri").is_err());
    }
}
