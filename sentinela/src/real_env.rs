//! The production [`GitopsEnv`] — pure Rust, typed `Command`, **no
//! shell**. Every impure action the daemon takes lives here behind the
//! trait the FSM is pure over. The three impure verbs (`git ls-remote`,
//! `darwin-rebuild build`, `darwin-rebuild switch`) are typed argv, and
//! the receipt chain is a content-addressed JSON file written atomically.
//!
//! The pure decision helpers (`inject_token`, `parse_ls_remote`,
//! `parse_generation`, the flake-ref + refspec builders) are separated
//! out and unit-tested — the `Command`-executing methods are thin
//! wrappers over them. No `format!` of any argv (fleet TYPED-EMISSION
//! ban): argv pieces are `concat`'d or built with typed builders.

use sentinela_config::{DeploySourceConfig, SentinelaConfig};
use sentinela_core::{CheckResult, CheckState};
use sentinela_core::{
    BuildProgress, EnvError, Generation, GitopsEnv, HealthProbe, Heartbeat, PlanOutcome,
    PathRefusal, PlanVerdict, ProbeCheck, ProbeFault, ProbeReading, RebuildDriver, ReceiptChain,
    Rev, StorePath,
};
use std::fs::File;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};
use tsunagu::exec::{BoundedRun, OnTimeout, PollAction, Progress};
use url::Url;

use crate::turns::Turn;

/// The nix system profile whose generation number a switch advances.
const SYSTEM_PROFILE: &str = "/nix/var/nix/profiles/system";
/// The closure the machine is running (NixOS and nix-darwin both keep it).
const RUNNING_SYSTEM: &str = "/run/current-system";

/// How much of a failing probe's output survives into its evidence. A probe
/// runs every round of a probation, and its evidence lands in the heartbeat
/// and — on a rollback — the append-only chain; the diagnosis is at the end.
const PROBE_TAIL_BYTES: usize = 1024;
/// `darwin-rebuild` from the running system (root, no sudo needed under
/// the launchd daemon).

/// The one machine-wide rebuild lock — THE SAME absolute path `fleet
/// rebuild` uses (`pleme-io/fleet/src/commands/rebuild.rs`), so an
/// operator rebuild and the daemon's switch serialize against each other
/// instead of racing activation state (the sops-nix `/run/secrets.d`
/// generation-cleanup race fleet's lock documents).
///
/// ── ★ ABSOLUTE ON PURPOSE — `temp_dir()` SERIALIZES NOTHING ────────────
/// macOS gives every user a per-user `$TMPDIR`, so `temp_dir()` resolves a
/// DIFFERENT file per user and the "shared" lock serializes one user's
/// shell sessions only. The root daemon's launchd job sets no `TMPDIR`, so
/// it resolved yet another path — the exact race this lock exists to close
/// was running with no contention at all (measured on ryn 2026-08-02, fully
/// documented in fleet's `REBUILD_LOCK_PATH`). `/tmp` is the one
/// machine-wide writable directory; `/private/tmp` is mode `1777` (sticky,
/// world-writable), so both root and the operator can create and open this
/// file and neither can unlink the other's.
const REBUILD_LOCK_PATH: &str = sentinela_config::LEGACY_REBUILD_LOCK_PATH;

/// The production environment. Owns the config; the receipt chain lives
/// at `<state_dir>/receipts.json`.
pub struct RealEnv {
    cfg: SentinelaConfig,
    realised: std::sync::Mutex<Option<(Rev, StorePath)>>,
    short_since: std::sync::Mutex<Option<u64>>,
    /// The place of this loop's own build in the line for the build lock.
    place: std::sync::Mutex<Option<Turn>>,
}

impl RealEnv {
    /// Build from the loaded config.
    #[must_use]
    pub fn new(cfg: SentinelaConfig) -> Self {
        Self {
            cfg,
            realised: std::sync::Mutex::new(None),
            short_since: std::sync::Mutex::new(None),
            place: std::sync::Mutex::new(None),
        }
    }

    /// Where the receipt chain lives. **YAML**, and now named so.
    ///
    /// ── ★ THE FILENAME USED TO LIE, AND IT MISLED A CAREFUL READER ────────
    /// This returned `receipts.json` while [`Self::persist_chain`] serialises
    /// with `serde_yaml` — the heartbeat beside it is genuine JSON, so two
    /// files in one directory disagreed about what `.json` means. Verified on
    /// cid 2026-08-05: the live file begins `- seq: 0` / `  rev: …`, i.e. YAML.
    ///
    /// Not cosmetic. During a 2026-08-05 audit an agent reasoned from the
    /// extension that `fleet`'s chain reader must be broken (a bare
    /// `kind:`/`rev:` prefix scan cannot match JSON), reported it as a likely
    /// silent failure — and was wrong. The parser was right; the NAME was
    /// wrong. Anyone pointing a JSON parser at it gets a hard failure on a file
    /// that has been YAML since inception.
    fn receipts_path(&self) -> PathBuf {
        Path::new(&self.cfg.state_dir).join("receipts.yaml")
    }

    /// The pre-2026-08-05 path — `receipts.json`, containing YAML.
    ///
    /// Read-only, and never deleted by this daemon. The chain is hash-linked
    /// (`prev_hash`), so it is the only durable record that this node's deploys
    /// are what they claim to be; silently unlinking it would destroy an audit
    /// trail to tidy a filename. [`Self::load_chain`] falls back to it and
    /// [`Self::persist_chain`] writes only the canonical path, so the first
    /// save after an upgrade migrates the content forward and leaves the
    /// original for an operator to remove deliberately.
    fn legacy_receipts_path(&self) -> PathBuf {
        Path::new(&self.cfg.state_dir).join("receipts.json")
    }

    /// The liveness pulse, beside the chain. Separate file on purpose: it
    /// is rewritten every tick (the chain is append-only and rarely
    /// changes), and a reader that only wants "is this loop alive" must
    /// not have to parse a chain that reached 31 MB on ryn.
    pub fn heartbeat_path(&self) -> PathBuf {
        Path::new(&self.cfg.state_dir).join("heartbeat.json")
    }

    /// Read the last published pulse, if any. `None` means no heartbeat
    /// has ever been written — which a reader must treat as "cannot tell",
    /// never as healthy.
    pub fn load_heartbeat(&self) -> Option<Heartbeat> {
        let raw = std::fs::read_to_string(self.heartbeat_path()).ok()?;
        serde_json::from_str(&raw).ok()
    }

    /// The `<flake_url>/<rev>#<hostname>` flake ref for a rev-pinned build.
    fn flake_ref(&self, rev: &Rev) -> String {
        [
            &self.cfg.flake_url,
            "/",
            rev.as_str(),
            "#",
            &self.cfg.hostname,
        ]
        .concat()
    }

    /// The probe URL — **never carries a credential**.
    ///
    /// ── ★ THE CREDENTIAL LEFT THE URL (2026-08-17) ────────────────────────
    /// This used to return `https://x-access-token:<PAT>@github.com/...`, and
    /// that one decision leaked the token to two places at once:
    ///
    /// 1. **argv.** The URL is an argument to `ls-remote`, `clone` and
    ///    `fetch`, and argv is world-readable via `ps` on every tick — ~98k
    ///    probes over 68 days on this fleet.
    /// 2. **disk, permanently.** `git clone --bare <url>` writes the remote
    ///    URL verbatim into the mirror's `config`. Measured on ryn: the PAT
    ///    sat in `/var/log/pleme-gitops/ancestry.git/config` at mode 0644
    ///    root:wheel, in a *log* directory, written 2026-08-03 and unchanged
    ///    for 14 days — outliving any rotation of the source secret, because
    ///    nothing rewrites a mirror that already exists.
    ///
    /// The credential now travels via [`Self::apply_git_auth`] instead. Note
    /// the honest tier: this moves the secret from **world-readable** (argv +
    /// a 0644 file) to **same-uid-or-root** (the child's environment). That is
    /// mitigation, not unrepresentability — a root-capable reader still sees
    /// it, and the only structural fix is a credential the process never holds
    /// in plaintext at all.
    fn probe_url(&self) -> String {
        self.cfg.rev_probe.git_url.clone()
    }

    /// The configured token, if one is readable and non-empty.
    ///
    /// A missing/unreadable token file yields `None` → the git call runs
    /// unauthenticated. Public repos still resolve; private ones fail closed
    /// at the probe, which is the correct direction.
    fn probe_token(&self) -> Option<String> {
        let tf = self.cfg.rev_probe.token_file.as_ref()?;
        let raw = std::fs::read_to_string(tf).ok()?;
        let t = raw.trim();
        if t.is_empty() { None } else { Some(t.to_owned()) }
    }

    /// Whether the ancestry mirror can be trusted as-is.
    ///
    /// Two conditions, and a failure of either means "re-clone", never
    /// "carry on":
    ///
    /// 1. **It is a real bare repository.** `git rev-parse --git-dir` is the
    ///    question; `Path::exists()` is not. A clone killed mid-transfer
    ///    leaves a directory that passes the second and fails the first.
    /// 2. **Its stored remote URL carries no credential.** `git clone --bare
    ///    <url-with-userinfo>` persists that URL into `config`, so every
    ///    mirror created before the credential moved to a header still holds
    ///    a live PAT at mode 0644 — measured on ryn, unchanged for 14 days.
    ///    Nothing else in the loop ever rewrites an existing mirror, so
    ///    without this arm no future tick would ever clean it.
    ///
    /// 3. **It is still small.** Past `mirror_max_pack_files` it is cloned
    ///    anew. On rio 2026-12-25 it held 99 GB in 3,970 files: every fetch
    ///    started git's own upkeep in the background, `run_git` ended that
    ///    with the rest of the group, and its half-written pack stayed.
    ///
    /// Deliberately conservative: any error reading the config counts as
    /// unusable. Re-cloning costs one tick; trusting a mirror we could not
    /// inspect costs the guarantee the caller is about to relax.
    fn mirror_is_usable(&self, mirror: &Path) -> bool {
        if !mirror.exists() {
            return false;
        }
        let valid_repo = self
            .run_git(
                {
                    let mut c = Command::new("git");
                    c.arg("--git-dir").arg(mirror).arg("rev-parse").arg("--git-dir");
                    c
                },
                EnvError::AncestryFailed,
            )
            .is_ok_and(|o| o.status.success());
        if !valid_repo {
            return false;
        }
        let most = self.cfg.mirror_max_pack_files;
        if most > 0
            && std::fs::read_dir(mirror.join("objects/pack")).is_ok_and(|d| d.count() > most)
        {
            return false;
        }
        // Read the config directly rather than shelling out again: this runs
        // on every ancestry call and the file is a few hundred bytes.
        match std::fs::read_to_string(mirror.join("config")) {
            Ok(cfg) => !cfg.contains('@') || !cfg.contains("url = http"),
            Err(_) => false,
        }
    }

    /// Attach HTTP basic auth to a git subprocess **without** putting it in
    /// argv or in any on-disk config.
    ///
    /// Uses git's environment-variable config form (`GIT_CONFIG_COUNT` /
    /// `GIT_CONFIG_KEY_<n>` / `GIT_CONFIG_VALUE_<n>`), which git applies as if
    /// the key had been passed with `-c` — but an env var is not in argv, so
    /// it never appears in `ps`, and it is not written to `.git/config`, so a
    /// cloned mirror cannot persist it.
    ///
    /// Basic, not Bearer: measured against github.com 2026-08-17, the git
    /// smart-HTTP endpoint returns **401 for `Authorization: Bearer <valid>`**
    /// and 200 for `Basic base64("x-access-token:<valid>")`. The Bearer form
    /// is the REST-API plane's, not the git plane's.
    fn apply_git_auth(&self, cmd: &mut Command) {
        let Some(token) = self.probe_token() else {
            return;
        };
        let mut header = String::from("Authorization: Basic ");
        header.push_str(&base64_std(
            ["x-access-token:", token.as_str()].concat().as_bytes(),
        ));
        cmd.env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "http.extraHeader")
            .env("GIT_CONFIG_VALUE_0", &header);
        // Best-effort scrub of our own copies. Not `zeroize`: taking that
        // dependency means a `gen build` regeneration and the D2 freshness
        // tie, for a buffer whose lifetime is one exec. Labelled best-effort
        // rather than claimed as zeroization.
        scrub(header);
        scrub(token);
    }

    /// The ancestry mirror, cloned if unusable and fetched now — the shared
    /// first half of [`GitopsEnv::is_ancestor`] and [`GitopsEnv::candidates`].
    /// Fail-closed: any error is the caller's error variant's business, and
    /// both callers read an error as "do not relax the rule".
    fn sync_mirror(&self) -> Result<PathBuf, EnvError> {
        let url = self.probe_url();
        let mirror = Path::new(&self.cfg.state_dir).join("ancestry.git");

        // ── ★ `.exists()` ASKS THE WRONG QUESTION ─────────────────────────
        // The invariant is "is a valid bare repo carrying no credential",
        // not "is a directory". `git clone` CREATES the target before it is a
        // repository, so a clone killed by the `git_timeout_seconds` deadline
        // — or by any `kill -9` during the first cold clone on a fresh node —
        // leaves a path that satisfies `.exists()` forever. Every later tick
        // then skips the clone, fetches into a non-repository, and returns
        // `AncestryFailed`.
        //
        // The blast radius is why this is worth a validation rather than a
        // comment: BOTH starvation escapes route through `is_ancestor` (the
        // deferral escape at fsm.rs:509/514 and `try_land_last_good` at
        // fsm.rs:620/624), and both fail closed on `Err`. So a poisoned
        // mirror disables both at once while the daemon keeps ticking, keeps
        // publishing a fresh heartbeat, and keeps printing CONVERGED. That is
        // the rio-2026-08-05 shape — a loop that cannot make progress while
        // every liveness surface reads green.
        //
        // Validating also makes it SELF-HEALING, which a rename-only fix does
        // not: a mirror poisoned before this shipped is repaired on the next
        // tick, with no operator action, on every node.
        //
        // The credential half is the same predicate for the same reason.
        // Until today the clone URL carried `x-access-token:<PAT>@`, which
        // `git clone --bare` persists verbatim into the mirror's config; the
        // fix that stopped NEW mirrors leaking does nothing for the ones
        // already on disk, because nothing ever rewrites an existing mirror.
        // Folding it in here means one tick repairs both, fleet-wide.
        if !self.mirror_is_usable(&mirror) {
            let staging = Path::new(&self.cfg.state_dir).join("ancestry.git.new");
            let _ = std::fs::remove_dir_all(&staging);
            let out = self.run_git({ let mut c = Command::new("git");
                c.arg("clone")
                .arg("--bare")
                .arg("--filter=blob:none")
                .arg(&url)
                .arg(&staging);
                self.apply_git_auth(&mut c);c }, EnvError::AncestryFailed)?;
            if !out.status.success() {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(EnvError::AncestryFailed(
                    String::from_utf8_lossy(&out.stderr).trim().to_owned(),
                ));
            }
            // Clone into a sibling and rename, so a kill during the clone can
            // never leave a half-built directory at the live path again.
            // `rename` onto a non-empty directory is ENOTEMPTY, so the old
            // one goes first — it is already known-unusable at this point.
            let _ = std::fs::remove_dir_all(&mirror);
            if let Err(e) = std::fs::rename(&staging, &mirror) {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(EnvError::AncestryFailed(e.to_string()));
            }
        }

        // Fetch both revs explicitly. A branch fetch is not enough: the rev
        // we built may already have been superseded, and on a force-push it
        // may be unreachable from any ref at all — which is exactly the case
        // that must answer "not an ancestor" rather than error out into a
        // retry loop.
        // The most network-exposed call in the whole tick: an actual object
        // transfer from a remote we do not control. Bounded like the rest.
        self.fetch_into_mirror(&mirror, &self.cfg.rev_probe.branch, "probe")?;
        Ok(mirror)
    }

    fn fetch_into_mirror(&self, mirror: &Path, branch: &str, local: &str) -> Result<(), EnvError> {
        let fetch = self.run_git(
            {
                let mut c = Command::new("git");
                c.arg("--git-dir")
                    .arg(mirror)
                    .args(["-c", "gc.auto=0", "-c", "maintenance.auto=false"])
                    .args(["-c", "fetch.unpackLimit=1"])
                    .arg("fetch")
                    .arg("--quiet")
                    .arg(self.probe_url())
                    .arg(format!("+refs/heads/{branch}:refs/heads/{local}"));
                self.apply_git_auth(&mut c);
                c
            },
            EnvError::AncestryFailed,
        )?;
        if !fetch.status.success() {
            return Err(EnvError::AncestryFailed(
                String::from_utf8_lossy(&fetch.stderr).trim().to_owned(),
            ));
        }
        Ok(())
    }

    /// The driver for this node's configured rebuild tool.
    ///
    /// Constructed per call rather than stored: it borrows the config, and a
    /// driver is a zero-cost dispatch wrapper, not a resource. Selection is
    /// the typed `RebuildTool` sum plus, for sui, `SuiMode`: `subprocess` runs
    /// the `sui` CLI through the same bounded shell driver, `embedded` runs
    /// sui-orchestrate in this process. `preflight` refuses `embedded` on a
    /// binary built without the `sui-driver` feature.
    fn driver(&self) -> Result<Box<dyn RebuildDriver + '_>, EnvError> {
        match self.cfg.rebuild_tool {
            sentinela_config::RebuildTool::DarwinRebuild
            | sentinela_config::RebuildTool::NixosRebuild => Ok(Box::new(ShellDriver { env: self })),
            sentinela_config::RebuildTool::Sui => match self.cfg.sui.mode {
                sentinela_config::SuiMode::Subprocess => Ok(Box::new(ShellDriver { env: self })),
                sentinela_config::SuiMode::Embedded => self.sui_driver(),
            },
        }
    }

    /// The sui driver, when this binary was built with it.
    ///
    /// A build WITHOUT the `sui-driver` feature refuses the selection rather
    /// than silently falling back to the shell: a node whose config asks for
    /// the in-process driver and quietly gets the subprocess one would report
    /// success while carrying exactly the wedge class it opted out of. The
    /// same reasoning as `preflight` refusing a sui/remote-ref pairing —
    /// fail loudly at the boundary, never behind a green heartbeat.
    #[cfg(feature = "sui-driver")]
    fn sui_driver(&self) -> Result<Box<dyn RebuildDriver + '_>, EnvError> {
        Ok(Box::new(SuiDriver))
    }

    #[cfg(not(feature = "sui-driver"))]
    #[allow(clippy::unnecessary_wraps, clippy::unused_self)]
    fn sui_driver(&self) -> Result<Box<dyn RebuildDriver + '_>, EnvError> {
        Err(EnvError::ToolMissing {
            tool: "sui (built without the `sui-driver` feature)".to_owned(),
        })
    }

    /// Where the rebuild tool is run from. See [`Self::run_rebuild`]
    /// — this is load-bearing, not incidental.
    fn rebuild_cwd(&self) -> &Path {
        Path::new(&self.cfg.state_dir)
    }

    /// Takes the flake ref as a STRING, not a `Rev`: the driver seam speaks
    /// refs, and building one from a rev is `RealEnv`'s job (it owns the
    /// flake_url and hostname), not the driver's.
    fn run_rebuild_ref(&self, verb: &str, flake_ref: &str) -> Result<std::process::Output, EnvError> {
        let mut cmd = Command::new(self.cfg.rebuild_binary());
        for word in rebuild_argv(
            self.cfg.rebuild_tool,
            verb,
            flake_ref,
            &self.cfg.extra_rebuild_args,
        ) {
            cmd.arg(word);
        }
        // ── ★ THE REBUILD MUST RUN FROM A WRITABLE DIRECTORY ──────────────
        // `darwin-rebuild` appends `--no-link` for every action EXCEPT
        // `build`, so `build` alone drops a `./result` symlink into the
        // process's cwd. A launchd daemon with no `WorkingDirectory` key
        // inherits cwd `/` — the read-only macOS system volume — so the
        // build succeeds and then dies placing the symlink:
        //     error: creating symlink '/result.tmp-79472-16807'
        //       -> '/nix/store/…-darwin-system-25.11…': Read-only file system
        //
        // MEASURED on ryn 2026-08-02: the closure built correctly and was
        // byte-identical to the generation a manual `nix run .#rebuild` had
        // just activated. Only placing the symlink failed — so this reads as
        // "build failed" in the receipt chain while the build was in fact
        // fine, which is why it survived so long undiagnosed.
        //
        // Passing `--no-link` ourselves is NOT an option: darwin-rebuild's
        // argument parser ends in a catch-all that rejects anything it does
        // not recognize (`unknown option '--no-link'`, exit 1), and it does
        // not forward that flag. Anchoring cwd is the fix, and it belongs
        // HERE rather than in the launchd plist so the daemon is correct
        // under every launcher — plist, `sentinela run` by hand, a test
        // harness — instead of only the one plist we happen to ship.
        self.anchor_activation(&mut cmd);
        // ── ★ DETACH: THE SWITCH OUTLIVES US ON PURPOSE ──────────────────
        // We are a launchd job, and the activation we spawn will reach
        // nix-darwin's "setting up launchd services" step, which for a
        // generation that changes OUR OWN plist does:
        //     launchctl unload <our plist>   # kills this job's process tree
        //     cp -f <new plist> ...          # never reached
        //     launchctl load -w <new plist>  # never reached
        // As a CHILD of that job, darwin-rebuild is killed mid-activation —
        // so the machine is left half-switched, the plist is never
        // replaced, and the daemon is never re-bootstrapped. It stays down
        // silently until someone runs `launchctl bootstrap` by hand.
        //
        // OBSERVED on ryn 2026-08-02: stderr ends abruptly at
        // "user defaults..." — the step immediately before launchd
        // services — with 15 `daemon started` entries recording the
        // restart loop that produced. sentinela could never deploy a
        // generation that updated sentinela.
        //
        // Its own process group takes the child out of the tree launchd
        // reaps, so the activation runs to completion and the new plist is
        // installed even though we die partway through. We lose only the
        // receipt for that tick: the next start re-probes, sees the rev is
        // still not the last ACTIVATED one, and converges again — this
        // time without a plist change, so it survives and attests. One
        // extra cycle, self-healing, instead of a wedged loop.
        //
        // (Both the cwd anchor above and this detach live in
        // `anchor_activation`, shared with `rollback_to`: a rollback is an
        // activation too, and one that restores an older plist hits exactly
        // the same self-unload.)

        // ── ★ CAPTURE TO A FILE, NEVER A PIPE — `output()` DEADLOCKS HERE ─
        // `Command::output()` reads stdout/stderr to EOF and only then
        // reaps. EOF arrives when the LAST holder of the write end closes
        // it — not when our direct child exits. Combined with the
        // `process_group(0)` above, that is a permanent hang: darwin-rebuild
        // spawns grandchildren (nix, the activation scripts) which inherit
        // the pipe, and detaching means they routinely outlive it. The
        // direct child exits, becomes a zombie we never reap because we are
        // still in the read, and `poll()` waits for an EOF that no longer
        // has anyone to deliver it. There is no timeout anywhere in
        // `output()`, so the tick never ends: no receipt, no cooldown, no
        // retry, and a heartbeat frozen at `in_flight` forever.
        //
        // DIAGNOSED on cid 2026-08-04 from a live `sample(1)` of the wedged
        // daemon:
        //     Sentinela::tick → run_rebuild → Command::output
        //       → read_output → poll
        // with the direct child a zombie and zero nix build activity. It
        // reads exactly like a slow build from the outside, which is why it
        // survived: the operator-visible signal — "building, in_flight" —
        // is identical to health.
        //
        // A file has no EOF contract to wait on. `wait()` returns when the
        // direct child exits, no matter how many descendants still hold the
        // descriptor, and a grandchild appending afterwards is harmless. The
        // capture also keeps the failure text, which plain inheritance
        // (writing straight to the daemon log) would have cost us.
        // A build has mutated nothing, so a hung one is killed outright. A
        // switch may be mid-activation, where killing is the damage — see
        // `OnTimeout`.
        let (timeout, on_timeout) = match verb {
            "switch" => self.activation_bound(),
            _ => (
                std::time::Duration::from_secs(self.cfg.build_timeout_seconds),
                OnTimeout::KillGroup,
            ),
        };
        // ── ★ AN ABSENT REBUILD BINARY IS `ToolMissing`, NOT `BuildFailed` ──
        // `BoundedRun::run` ends in `cmd.spawn()?`
        // (`tsunagu-0.1.4/src/exec.rs:178`), so a rebuild tool that is not on
        // disk arrives here as an ordinary `io::Error` with
        // `ErrorKind::NotFound`. Collapsing that into `BuildFailed` is exactly
        // the defect `exec_err` was written for on 2026-08-05 — it was applied
        // to the four `git` sites and NOT to this one, which is the site the
        // daemon exists to drive. A structural fault would have been retried
        // on the cooldown cadence forever, indistinguishable in the receipt
        // chain from a red HEAD.
        //
        // The split must stay narrow: `OnTimeout` returns `ErrorKind::TimedOut`
        // through this same `Result`, and a hang IS a build failure — it must
        // keep feeding the cooldown + `land_last_good_after_failures` machinery
        // rather than being relabelled a broken installation.
        // ── ★ SILENCE IS THE ONLY SIGNAL THAT SEPARATES STUCK FROM SLOW ──
        // The deadline above is generous by design, and a wedge exploits
        // exactly that: it costs the FULL bound to notice, every tick.
        // Measured on cid 2026-08-11 — four ticks, 5400s each, while the tree
        // was provably idle (zero /nix/store writes, no nix process, a `jq`
        // holding at 89 minutes for an EOF nothing would send). The wedge sat
        // inside `darwin-rebuild`'s own `nix build --json … | jq -r` command
        // substitution, a level BELOW anything handed to BoundedRun — so it
        // can only be detected here, never prevented.
        //
        // Only the build verb gets it. A `switch` is `OnTimeout::Abandon`
        // precisely because it may be mid-activation, and a silence-kill is
        // still a kill — the one place where killing is the damage.
        let silence = std::time::Duration::from_secs(self.cfg.build_silence_seconds);
        // Bound to a local: the builder borrows this path, and splitting the
        // chain across `let`s (below) means the temporary would otherwise die
        // at the end of this statement while still borrowed.
        let capture_path = self.rebuild_capture_path(verb);
        let run = BoundedRun::new(&capture_path)
            .timeout(timeout)
            .on_timeout(on_timeout);
        let run = if verb == "switch" || silence.is_zero() {
            run
        } else {
            run.silent_after(silence)
        };
        // The stronger signal: nix reports its own failures with an `error:`
        // line, so a rebuild that has printed one and then stopped moving is
        // wedged, not slow. Same switch-verb exclusion and for the same
        // reason — a silence-kill mid-activation is the damage.
        let err_quiet = std::time::Duration::from_secs(self.cfg.build_error_quiet_seconds);
        let run = if verb == "switch" || err_quiet.is_zero() {
            run
        } else {
            run.error_wedge("error:", err_quiet)
        };
        let stall = std::time::Duration::from_secs(self.cfg.build_stall_seconds);
        let ran = if verb == "switch" || stall.is_zero() {
            run.run(cmd)
        } else {
            let mut watch = StallWatch::new(stall);
            let path = PathBuf::from(&self.cfg.build_stall_path);
            run.run_observed(cmd, &mut |p: &Progress| {
                watch.observe(p.elapsed, store_mark(&path))
            })
        };
        ran.map_err(|e| {
            stalled_build(verb, &e).unwrap_or_else(|| {
                exec_err(self.cfg.rebuild_binary(), &e, |msg| {
                    Self::rebuild_err(verb, msg)
                })
            })
        })
    }

    /// Anchor an activating subprocess: a writable cwd and its own process
    /// group. See the two ★ blocks in [`Self::run_rebuild_ref`] for why each
    /// is load-bearing. Shared by the switch and the rollback, which are the
    /// two activations this daemon starts.
    fn anchor_activation(&self, cmd: &mut Command) {
        cmd.current_dir(self.rebuild_cwd());
        cmd.process_group(0);
    }

    /// The bound every activation runs under: the switch deadline, and
    /// `Abandon` rather than a kill — a half-activated machine is worse than
    /// a slow one, for a rollback exactly as for a switch.
    fn activation_bound(&self) -> (std::time::Duration, OnTimeout) {
        (
            std::time::Duration::from_secs(self.cfg.switch_timeout_seconds),
            OnTimeout::Abandon,
        )
    }

    /// Where one rebuild's merged output is captured. Per-verb rather than
    /// per-run: the file is consumed and deleted at the end of the call, and
    /// a stable name means a crash leaves exactly one inspectable artifact
    /// instead of accumulating them in the state dir forever.
    /// Where one git invocation's output is captured — one file, reused,
    /// because these are short and only the last failure is interesting.
    fn git_capture_path(&self) -> PathBuf {
        Path::new(&self.cfg.state_dir).join("git.out")
    }

    /// Run a git command under the SAME bound the rebuild already uses.
    ///
    /// ── ★ THE TICK WAS BOUNDED EVERYWHERE EXCEPT ITS NETWORK CALLS ──
    /// `run_rebuild` has driven `BoundedRun` since 0.1.10, and the receipt
    /// above this impl block says the primitive was lifted into
    /// `tsunagu::exec` precisely so "a fix reaches the fleet instead of one
    /// daemon". These four git call sites — `ls-remote` in `probe_head`,
    /// and the `fetch` + two `merge-base`/`rev-parse` calls in the ancestry
    /// check — were left on a bare `Command::output()`, which has no
    /// deadline anywhere in it.
    ///
    /// `ls-remote` and `fetch` talk to the NETWORK. A stalled transfer
    /// there wedges the tick with no receipt, no cooldown and no retry —
    /// the same permanent wedge `build_timeout_seconds` was added to
    /// prevent, arriving by the one path in the tick that had no bound.
    /// git's own `http.lowSpeedLimit` is unset by default, so nothing
    /// underneath was catching it either.
    ///
    /// `OnTimeout::KillGroup`: git mutates nothing we depend on here
    /// (`ls-remote` is a read; `fetch` writes only the throwaway mirror),
    /// so a hung one is killed outright — the opposite of a mid-activation
    /// switch, which is why that one is `Abandon`.
    fn run_git(&self, mut cmd: Command, err: fn(String) -> EnvError) -> Result<Output, EnvError> {
        cmd.process_group(0);
        let capture = self.git_capture_path();
        // `separate_streams` is load-bearing, not a preference: tsunagu's
        // DEFAULT capture is merged, and it delivers the merged tail in
        // `Output::stderr` with `stdout` left EMPTY. `probe_head` parses
        // `out.stdout` for the ls-remote line, so the merged mode would have
        // silently broken head probing while every call still "succeeded" —
        // the reason tsunagu 0.1.5 added the mode at all ("the merged-only
        // contract excluded most of the fleet"). Hence the 0.1.4 -> 0.1.5
        // bump that ships with this change.
        let mut run = BoundedRun::new(&capture).separate_streams();
        if self.cfg.git_timeout_seconds > 0 {
            run = run
                .timeout(std::time::Duration::from_secs(self.cfg.git_timeout_seconds))
                .on_timeout(OnTimeout::KillGroup);
        }
        run.run(cmd).map_err(|e| exec_err("git", &e, err))
    }

    /// See `evaluate_apart_seconds`. Nothing it does is a verdict.
    fn evaluate_apart(&self, flake_ref: &str) {
        let bound = std::time::Duration::from_secs(self.cfg.evaluate_apart_seconds);
        let argv = evaluation_argv(self.cfg.rebuild_tool, flake_ref, &self.cfg.extra_rebuild_args);
        let Some(argv) = argv.filter(|_| !bound.is_zero()) else {
            return;
        };
        let mut cmd = Command::new("nix");
        cmd.args(argv);
        self.anchor_activation(&mut cmd);
        let start = std::time::Instant::now();
        let ran = BoundedRun::new(&self.rebuild_capture_path("evaluate"))
            .timeout(bound)
            .on_timeout(OnTimeout::KillGroup)
            .run(cmd);
        let seconds = start.elapsed().as_secs();
        match ran {
            Ok(out) if out.status.success() => {
                tracing::info!(seconds, "evaluated apart from the build");
                let root = &self.cfg.evaluation_root;
                if !root.is_empty() {
                    if let Err(error) = keep_evaluation(Path::new(root), &out) {
                        tracing::warn!(%error, %root, "the evaluation has no GC root; a collection can take it before the build");
                    }
                }
            }
            Ok(out) => tracing::warn!(seconds, status = %out.status, "evaluation apart failed; the build evaluates"),
            Err(error) => tracing::warn!(seconds, %error, "evaluation apart failed; the build evaluates"),
        }
    }

    fn rebuild_capture_path(&self, verb: &str) -> PathBuf {
        Path::new(&self.cfg.state_dir).join(format!("rebuild-{verb}.out"))
    }

    /// The verb's error constructor — `switch` and `build` failures are
    /// distinct outcomes and must not be collapsed.
    fn rebuild_err(verb: &str, msg: String) -> EnvError {
        match verb {
            "switch" => EnvError::SwitchFailed(msg),
            _ => EnvError::BuildFailed(msg),
        }
    }
}

// ── ★ THE BOUNDED-SUBPROCESS PRIMITIVE NOW LIVES IN tsunagu ──────────
// `OnTimeout`, `run_captured`, the process-GROUP kill and the tail bound
// were authored here, but nothing about them is sentinela-specific: six
// pleme-io components shell out to something slow with no bound (forge,
// kindling, fleet, gen, sui, and this). They are now
// `tsunagu::exec::BoundedRun`, and this file is consumer #1 rather than
// the owner — so a fix reaches the fleet instead of one daemon.
//
// tsunagu was already the daemon-lifecycle library and already
// feature-gates axum so CLI consumers can take it, which is why the
// primitive went there rather than into a new repo.

impl GitopsEnv for RealEnv {
    fn probe_head(&self) -> Result<Option<Rev>, EnvError> {
        if let DeploySourceConfig::Armed { file } = &self.cfg.deploy_source {
            return match read_armed(Path::new(file)) {
                Ok(a) => Ok(Some(a.rev)),
                Err(PathRefusal::NothingArmed) => {
                    Ok(self.load_chain()?.last_activated_rev().cloned())
                }
                Err(why) => Err(EnvError::ProbeFailed(why.to_string())),
            };
        }
        let url = self.probe_url();
        let refspec = ["refs/heads/", self.cfg.rev_probe.branch.as_str()].concat();
        let out = self.run_git({ let mut c = Command::new("git");
            c.arg("ls-remote")
            .arg(&url)
            .arg(&refspec);
            self.apply_git_auth(&mut c);c }, EnvError::ProbeFailed)?;
        if !out.status.success() {
            return Err(EnvError::ProbeFailed(
                String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            ));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        Ok(parse_ls_remote(&stdout))
    }

    fn is_ancestor(&self, ancestor: &Rev, descendant: &Rev) -> Result<bool, EnvError> {
        // ── ★ ANSWERED FROM A LOCAL MIRROR, FAIL-CLOSED THROUGHOUT ────────
        // `git ls-remote` cannot answer ancestry — it returns ref tips, not
        // history — so this keeps a bare mirror under the state dir and asks
        // `merge-base --is-ancestor` there. The mirror is a cache, never a
        // source of truth: it is re-fetched every call, because a stale
        // mirror answering "not an ancestor" merely defers (safe) while a
        // stale mirror answering "ancestor" would activate on a fact we did
        // not verify — so the failure directions are deliberately unequal.
        //
        // EVERY exit that is not a definite yes is a no. An unanswerable
        // question must read as "do not activate", never as "probably fine":
        // the whole point of the caller is that it is about to relax the
        // strictest safety rule the loop has.
        let mirror = self.sync_mirror()?;

        // `--is-ancestor` is exit-code-only: 0 = yes, 1 = no, anything else
        // (including a rev this mirror has never heard of) is an ERROR and
        // must not be read as either answer.
        let out = self.run_git({ let mut c = Command::new("git");
            c.arg("--git-dir")
            .arg(&mirror)
            .arg("merge-base")
            .arg("--is-ancestor")
            .arg(ancestor.as_str())
            .arg(descendant.as_str());
            // The mirror is a PROMISOR remote (`--filter=blob:none` sets
            // `promisor = true` — confirmed in ryn's mirror config), so a
            // walk here may lazily fetch a missing object. This was the one
            // git call without auth, and it used to work by accident: the
            // credential was embedded in the stored remote URL. Now that the
            // URL is clean, an unauthenticated lazy fetch against a private
            // repo would exit non-0/1 → AncestryFailed → both starvation
            // escapes down, silently.
            self.apply_git_auth(&mut c);c }, EnvError::AncestryFailed)?;
        match out.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(EnvError::AncestryFailed(
                String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            )),
        }
    }

    fn changed_paths(&self, from: &Rev, to: &Rev) -> Result<Vec<String>, EnvError> {
        let mirror = self.sync_mirror()?;
        let out = self.run_git({ let mut c = Command::new("git");
            c.arg("--git-dir")
            .arg(&mirror)
            .args(["diff-tree", "-r", "-z", "--name-only", "--no-renames"])
            .arg(from.as_str())
            .arg(to.as_str());
            self.apply_git_auth(&mut c);c }, EnvError::DiffFailed)?;
        if !out.status.success() {
            return Err(EnvError::DiffFailed(
                String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout)
            .split_terminator('\0')
            .map(str::to_owned)
            .collect())
    }

    fn build(&self, rev: &Rev) -> Result<(), EnvError> {
        let _host = self.build_guard_of_the_loop()?;
        match self.deploy_target(rev) {
            DeployTarget::StorePath(path) => {
                self.remember(rev, path);
                return Ok(());
            }
            DeployTarget::Held(why) => {
                self.leave_the_line();
                return Err(EnvError::BuildBusy(["armed: ", &why.to_string()].concat()));
            }
            DeployTarget::Flake { .. } => {}
        }
        self.room_to_build(available_mib())?;
        // Through the driver seam, not `run_rebuild` directly: this is the
        // one axis an in-process sui driver replaces, and everything else in
        // this impl (probe, chain, generation read) stays shared.
        let driver = self.driver()?;
        let flake_ref = self.flake_ref(rev);
        if !driver.reports_progress() {
            return driver.build(&flake_ref);
        }
        // M3: republish the in-flight pulse as each derivation lands, so
        // "which drv is it on, and when did it last advance" is answerable
        // without waiting for the tick to resolve. Progress reporting is
        // best-effort by contract — a heartbeat write that fails costs a
        // progress update, never the build.
        let mut sink = |p: BuildProgress| {
            let beat = Heartbeat {
                at_unix_ms: p.at_unix_ms,
                outcome: "building".to_owned(),
                phase: sentinela_core::Phase::InFlight,
                head_rev: Some(rev.clone()),
                poll_seconds: self.cfg.poll_seconds,
                budget_seconds: None,
                in_flight: Some(p),
                verification: None,
                probe_error: None,
                busy: None,
            };
            let _ = self.write_heartbeat(&beat);
        };
        driver.build_streaming(&flake_ref, &mut sink)
    }

    fn switch(&self, rev: &Rev) -> Result<Generation, EnvError> {
        // ── ★ THE MACHINE-WIDE REBUILD LOCK, TAKEN ONLY FOR THE SWITCH ──
        // An operator `fleet rebuild` holds `/tmp/fleet-rebuild.lock` for
        // its whole build+switch, so a daemon switch and an operator switch
        // must serialize: two concurrent activations raced on sops-nix's
        // `/run/secrets.d/<generation>/` cleanup (the receipt fleet's lock
        // documents). Fail-fast on contention — the FSM defers the tick and
        // retries on its bounded cadence instead of this process blocking.
        //
        // HONEST RESIDUAL: the flock dies with us. If the launchd job is
        // killed mid-switch (its own plist changing, the one path where
        // `run_rebuild` detaches the child), the lock drops while the
        // detached activation is still running — a window an operator switch
        // could race. Rare (only on plist-changing generations), and the
        // next tick re-converges; documented rather than engineered around,
        // because fixing it would require holding the lock in a child we
        // deliberately orphan.
        let _lock = self.switch_guard()?;
        let path = match self.remembered(rev) {
            Some(p) => Some(p),
            None => match self.deploy_target(rev) {
                DeployTarget::StorePath(p) => Some(p),
                DeployTarget::Flake { .. } => None,
                DeployTarget::Held(why) => {
                    return Err(EnvError::SwitchBusy(["armed: ", &why.to_string()].concat()));
                }
            },
        };
        if let Some(path) = path {
            self.run_activation(
                &path_switch_steps(ActivationPlatform::current(), &path),
                "switch",
                EnvError::SwitchFailed,
            )?;
            return Ok(current_generation().unwrap_or(Generation(0)));
        }
        self.driver()?.switch(&self.flake_ref(rev))?;
        // Read the new generation from the system profile symlink; a
        // parse miss is non-fatal (the switch succeeded) — record 0.
        Ok(current_generation().unwrap_or(Generation(0)))
    }

    fn load_chain(&self) -> Result<ReceiptChain, EnvError> {
        // Canonical path first, then the legacy one. A node upgrading across
        // this change MUST keep its chain: an empty chain reads as "never
        // deployed" — the startup banner reports a freshly-enrolled node, and
        // the failure/deferral streaks the starvation escapes count on reset to
        // zero. Losing it would not merely lose history, it would change what
        // the daemon does next.
        for path in [self.receipts_path(), self.legacy_receipts_path()] {
            match std::fs::read_to_string(&path) {
                Ok(s) => {
                    return serde_yaml::from_str(&s)
                        .map_err(|e| EnvError::ReceiptIo(e.to_string()));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(EnvError::ReceiptIo(e.to_string())),
            }
        }
        Ok(ReceiptChain::new())
    }

    fn persist_chain(&self, chain: &ReceiptChain) -> Result<(), EnvError> {
        let path = self.receipts_path();
        let body = serde_yaml::to_string(chain).map_err(|e| EnvError::ReceiptIo(e.to_string()))?;
        // Atomic: write a temp sibling then rename, so a crash never
        // leaves a half-written chain. (The heartbeat's own tmp below keeps
        // `.json.tmp` — that file genuinely IS JSON.)
        let tmp = path.with_extension("yaml.tmp");
        std::fs::write(&tmp, body.as_bytes()).map_err(|e| EnvError::ReceiptIo(e.to_string()))?;
        std::fs::rename(&tmp, &path).map_err(|e| EnvError::ReceiptIo(e.to_string()))?;
        Ok(())
    }

    fn now_unix_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }

    fn write_heartbeat(&self, beat: &Heartbeat) -> Result<(), EnvError> {
        let path = self.heartbeat_path();
        let body =
            serde_json::to_string_pretty(beat).map_err(|e| EnvError::HeartbeatIo(e.to_string()))?;
        // Same atomic write-then-rename as the chain: a reader must never
        // catch a half-written pulse and conclude the loop is broken.
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, body.as_bytes()).map_err(|e| EnvError::HeartbeatIo(e.to_string()))?;
        std::fs::rename(&tmp, &path).map_err(|e| EnvError::HeartbeatIo(e.to_string()))?;
        Ok(())
    }

    fn current_generation(&self) -> Option<Generation> {
        current_generation()
    }

    fn run_health_probe(&self, probe: &HealthProbe) -> Result<(), ProbeFault> {
        match self.read_probe(probe) {
            ProbeReading::Matched => Ok(()),
            ProbeReading::Unmatched { evidence } => Err(ProbeFault::Failed(evidence)),
            ProbeReading::Unreadable { reason } => Err(ProbeFault::Failed(reason)),
            ProbeReading::TimedOut { reason } => Err(ProbeFault::TimedOut(reason)),
        }
    }

    fn read_probe(&self, probe: &HealthProbe) -> ProbeReading {
        match &probe.check {
            ProbeCheck::Command {
                argv,
                expect_exit,
                timeout_seconds,
            } => {
                let Some((program, args)) = argv.split_first() else {
                    return ProbeReading::Unreadable {
                        reason: "empty argv".to_owned(),
                    };
                };
                // argv, never a shell string — the config layer already
                // refused anything but an absolute program path.
                let mut cmd = Command::new(program);
                cmd.args(args).stdin(Stdio::null());
                // Its own group, so a timed-out probe is killed with every
                // child it spawned rather than leaving them behind.
                cmd.process_group(0);
                let capture = Path::new(&self.cfg.state_dir).join("probe.out");
                let run = BoundedRun::new(&capture)
                    .timeout(std::time::Duration::from_secs(*timeout_seconds))
                    .on_timeout(OnTimeout::KillGroup)
                    .tail_bytes(PROBE_TAIL_BYTES);
                match run.run(cmd) {
                    Ok(out) => {
                        let tail = String::from_utf8_lossy(&out.stderr);
                        match out.status.code() {
                            Some(c) if c == *expect_exit => ProbeReading::Matched,
                            Some(c) => ProbeReading::Unmatched {
                                evidence: probe_evidence(Some(c), *expect_exit, tail.trim()),
                            },
                            None => ProbeReading::Unreadable {
                                reason: probe_evidence(None, *expect_exit, tail.trim()),
                            },
                        }
                    }
                    // A probe that cannot start is a FAILING probe: its
                    // absence may be exactly what the new generation broke.
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        ProbeReading::Unreadable {
                            reason: ["not found: ", program].concat(),
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => ProbeReading::TimedOut {
                        reason: e.to_string(),
                    },
                    Err(e) => ProbeReading::Unreadable {
                        reason: e.to_string(),
                    },
                }
            }
        }
    }

    fn rollback_to(&self, generation: Generation) -> Result<Generation, EnvError> {
        // Same machine-wide lock as a switch: an operator rebuild in flight
        // must not have its activation raced by ours, and a busy lock is a
        // deferral the FSM retries rather than a failure.
        let _lock = self.switch_guard()?;
        let link = generation_link(generation);
        if std::fs::symlink_metadata(&link).is_err() {
            return Err(EnvError::RollbackFailed(
                [&link, " no longer exists — was it garbage-collected?"].concat(),
            ));
        }
        self.run_activation(
            &rollback_steps(ActivationPlatform::current(), generation),
            "rollback",
            EnvError::RollbackFailed,
        )?;
        // Every step exiting 0 is not the proof; the machine running the
        // restored generation is.
        match current_generation() {
            Some(g) if g == generation => Ok(g),
            found => Err(EnvError::RollbackFailed(
                [
                    "the rollback steps succeeded, but generation ",
                    &generation.to_string(),
                    " is not running (found: ",
                    &found.map_or_else(|| "none".to_owned(), |g| g.to_string()),
                    ")",
                ]
                .concat(),
            )),
        }
    }

    fn candidates(&self, since: Option<&Rev>, head: &Rev, limit: usize) -> Result<Vec<Rev>, EnvError> {
        let mirror = self.sync_mirror().map_err(|e| EnvError::HistoryFailed(e.to_string()))?;
        let mut c = Command::new("git");
        c.arg("--git-dir")
            .arg(&mirror)
            .arg("rev-list")
            .arg("--first-parent")
            .arg(["--max-count=", &limit.to_string()].concat());
        match since {
            // `--ancestry-path` keeps only descendants of `since`: nothing
            // older than what this node runs is ever offered, and a HEAD that
            // does not descend from it offers nothing at all.
            Some(since) => {
                c.arg("--ancestry-path")
                    .arg([since.as_str(), "..", head.as_str()].concat());
            }
            None => {
                c.arg(head.as_str());
            }
        }
        self.apply_git_auth(&mut c);
        let out = self.run_git(c, EnvError::HistoryFailed)?;
        if !out.status.success() {
            return Err(EnvError::HistoryFailed(
                String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| Rev::parse(l).ok())
            .collect())
    }

    fn check_results(&self, rev: &Rev) -> Result<Vec<CheckResult>, EnvError> {
        let Some((owner, repo)) = github_slug(&self.cfg.rev_probe.git_url) else {
            return Err(EnvError::ChecksUnavailable(
                ["not a github.com repository: ", &self.cfg.rev_probe.git_url].concat(),
            ));
        };
        let base = [
            "https://api.github.com/repos/",
            &owner,
            "/",
            &repo,
            "/commits/",
            rev.as_str(),
        ]
        .concat();
        let runs = self.github_get(&[base.as_str(), "/check-runs?per_page=100"].concat())?;
        let statuses = self.github_get(&[base.as_str(), "/status?per_page=100"].concat())?;
        let mut results = parse_check_runs(&runs);
        results.extend(parse_statuses(&statuses));
        Ok(results)
    }

    fn plan(&self, rev: &Rev) -> Result<PlanVerdict, EnvError> {
        if !self.cfg.planner.enabled {
            return Ok(PlanVerdict::Proceed { key: None });
        }
        let out = self.run_planner(rev, &["plan"], self.cfg.planner.timeout_seconds)?;
        if !out.status.success() {
            return Err(EnvError::PlannerBlind(
                String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            ));
        }
        parse_plan(&String::from_utf8_lossy(&out.stdout))
    }

    fn planning_budget_seconds(&self) -> Option<u64> {
        self.cfg
            .planner
            .enabled
            .then(|| self.cfg.planner.timeout_seconds.max(1))
    }

    fn build_budget_seconds(&self) -> Option<u64> {
        build_budget(self.cfg.build_timeout_seconds, self.cfg.poll_seconds)
    }

    fn record_plan(&self, key: &str, outcome: PlanOutcome, why: &str) {
        if !self.cfg.planner.enabled {
            return;
        }
        let word = match outcome {
            PlanOutcome::Activated => "activated",
            PlanOutcome::Failed => "failed",
        };
        let why: String = why.chars().take(400).collect();
        match self.run_planner_with(&["record", key, word, &why], 120) {
            Ok(out) if out.status.success() => {}
            Ok(out) => tracing::warn!(
                stderr = %String::from_utf8_lossy(&out.stderr).trim(),
                "sentinela: kirikae could not record the outcome"
            ),
            Err(e) => tracing::warn!(error = %e, "sentinela: kirikae could not record the outcome"),
        }
    }
}

impl RealEnv {
    /// What a switch said about itself; `Err` carries its words. See
    /// `switch_ignores_units`.
    fn switch_verdict(&self, out: &std::process::Output) -> Result<(), String> {
        if out.status.success() {
            return Ok(());
        }
        let said = String::from_utf8_lossy(&out.stderr);
        match sentinela_core::only_ignored_units_failed(&said, &self.cfg.switch_ignores_units) {
            Some(units) => {
                tracing::warn!(units = %units.join(", "), "switched; the failed units do not count");
                Ok(())
            }
            None => Err(said.trim().to_owned()),
        }
    }

    fn run_activation(
        &self,
        steps: &[RollbackStep],
        capture: &str,
        err: fn(String) -> EnvError,
    ) -> Result<(), EnvError> {
        for step in steps {
            let Some((program, args)) = step.argv.split_first() else {
                continue;
            };
            let mut cmd = Command::new(program);
            cmd.args(args);
            cmd.envs(step.env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
            self.anchor_activation(&mut cmd);
            let capture = self.rebuild_capture_path(capture);
            let (timeout, on_timeout) = self.activation_bound();
            let out = BoundedRun::new(&capture)
                .timeout(timeout)
                .on_timeout(on_timeout)
                .run(cmd)
                .map_err(|e| exec_err(program, &e, err))?;
            self.switch_verdict(&out)
                .map_err(|said| err([program.as_str(), ": ", &said].concat()))?;
        }
        Ok(())
    }

    fn deploy_target(&self, rev: &Rev) -> DeployTarget {
        let target = deploy_target(&self.cfg.deploy_source, |source| {
            let path = match source {
                PathSource::Manifest(manifest_ref) => self.manifest_path(manifest_ref, rev)?,
                PathSource::Armed(file) => self.armed_path(Path::new(file), rev)?,
            };
            self.realise(&path)?;
            Ok(path)
        });
        if let DeployTarget::Flake { fallback: Some(why) } = &target {
            tracing::warn!(rev = %rev, reason = %why, "sentinela: no store path to deploy, evaluating the flake");
        }
        target
    }

    fn remember(&self, rev: &Rev, path: StorePath) {
        if let Ok(mut slot) = self.realised.lock() {
            *slot = Some((rev.clone(), path));
        }
    }

    fn remembered(&self, rev: &Rev) -> Option<StorePath> {
        let slot = self.realised.lock().ok()?;
        slot.as_ref().filter(|(r, _)| r == rev).map(|(_, p)| p.clone())
    }

    fn armed_path(&self, file: &Path, rev: &Rev) -> Result<StorePath, PathRefusal> {
        let path = sentinela_core::armed_for(read_armed(file)?, rev)?;
        if ActivationPlatform::current() == ActivationPlatform::Nixos {
            sentinela_core::nixos_toplevel_of(&path, &self.cfg.hostname)?;
        }
        Ok(path)
    }

    fn manifest_path(&self, manifest_ref: &str, rev: &Rev) -> Result<StorePath, PathRefusal> {
        let unreadable = |e: EnvError| PathRefusal::NoManifest(e.to_string());
        let mirror = self.sync_mirror().map_err(unreadable)?;
        let fetch = self
            .run_git(
                {
                    let mut c = Command::new("git");
                    c.arg("--git-dir")
                        .arg(&mirror)
                        .arg("fetch")
                        .arg("--quiet")
                        .arg(self.probe_url())
                        .arg(["+", manifest_ref, ":", manifest_ref].concat());
                    self.apply_git_auth(&mut c);
                    c
                },
                EnvError::ProbeFailed,
            )
            .map_err(unreadable)?;
        if !fetch.status.success() {
            return Err(PathRefusal::NoManifest(
                String::from_utf8_lossy(&fetch.stderr).trim().to_owned(),
            ));
        }
        let note = self
            .run_git(
                {
                    let mut c = Command::new("git");
                    c.arg("--git-dir")
                        .arg(&mirror)
                        .arg("notes")
                        .arg("--ref")
                        .arg(manifest_ref)
                        .arg("show")
                        .arg(rev.as_str());
                    self.apply_git_auth(&mut c);
                    c
                },
                EnvError::ProbeFailed,
            )
            .map_err(unreadable)?;
        if !note.status.success() {
            return Err(PathRefusal::NoManifest(rev.as_str().to_owned()));
        }
        let path = sentinela_core::deploy_path_for(
            &String::from_utf8_lossy(&note.stdout),
            rev,
            &self.cfg.hostname,
        )?;
        if ActivationPlatform::current() == ActivationPlatform::Nixos {
            sentinela_core::nixos_toplevel_of(&path, &self.cfg.hostname)?;
        }
        Ok(path)
    }

    fn realise(&self, path: &StorePath) -> Result<(), PathRefusal> {
        let refuse = |why: String| PathRefusal::Unrealisable {
            path: path.as_str().to_owned(),
            why,
        };
        let mut cmd = Command::new("nix-store");
        cmd.arg("--realise").arg(path.as_str()).env("NIX_REMOTE", "daemon");
        cmd.current_dir(self.rebuild_cwd());
        cmd.process_group(0);
        let out = BoundedRun::new(&self.rebuild_capture_path("realise"))
            .timeout(std::time::Duration::from_secs(self.cfg.build_timeout_seconds))
            .on_timeout(OnTimeout::KillGroup)
            .run(cmd)
            .map_err(|e| refuse(e.to_string()))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(refuse(String::from_utf8_lossy(&out.stderr).trim().to_owned()))
        }
    }

    pub fn hand_switch(&self, rev: &Rev, announce: &mut dyn FnMut(&str)) -> Result<Generation, EnvError> {
        self.refuse_off_branch(rev)?;
        let _host = self.build_guard_waiting(
            std::time::Duration::from_secs(self.cfg.hand_switch.lock_wait_seconds),
            std::time::Duration::from_secs(5),
            "hand_switch.lock_wait_seconds",
            announce,
        )?;
        announce(&format!("building {rev} under the host build lock"));
        self.driver()?.build(&self.flake_ref(rev))?;
        announce(&format!("switching to {rev}"));
        self.switch(rev)
    }

    fn refuse_off_branch(&self, rev: &Rev) -> Result<(), EnvError> {
        let branch = &self.cfg.hand_switch.require_on_branch;
        let mirror = self.sync_mirror()?;
        self.fetch_into_mirror(&mirror, branch, "hand-switch-base")?;
        let out = self.run_git(
            {
                let mut c = Command::new("git");
                c.arg("--git-dir")
                    .arg(&mirror)
                    .arg("merge-base")
                    .arg("--is-ancestor")
                    .arg(rev.as_str())
                    .arg("refs/heads/hand-switch-base");
                self.apply_git_auth(&mut c);
                c
            },
            EnvError::AncestryFailed,
        )?;
        match out.status.code() {
            Some(0) => Ok(()),
            Some(1) => Err(EnvError::HandSwitchRefused(format!("{rev} is not on {branch}"))),
            _ => Err(EnvError::HandSwitchRefused(format!(
                "{rev} is not on {branch}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))),
        }
    }

    fn build_guard_waiting(
        &self,
        wait: std::time::Duration,
        poll: std::time::Duration,
        bound: &str,
        announce: &mut dyn FnMut(&str),
    ) -> Result<Option<File>, EnvError> {
        self.guard_waiting(wait, poll, bound, announce, &|| Company::Alone, &mut || None)
    }

    fn guard_waiting(
        &self,
        wait: std::time::Duration,
        poll: std::time::Duration,
        bound: &str,
        announce: &mut dyn FnMut(&str),
        company: &dyn Fn() -> Company,
        aside: &mut dyn FnMut() -> Option<File>,
    ) -> Result<Option<File>, EnvError> {
        let start = std::time::Instant::now();
        let mut last_holder = String::new();
        let turn = self.stand_in_line();
        loop {
            match self.build_guard_at(turn.as_ref(), company()) {
                Err(EnvError::BuildBusy(holder)) => {
                    if let Some(place) = aside() {
                        return Ok(Some(place));
                    }
                    if start.elapsed() >= wait {
                        return Err(EnvError::BuildBusy(format!(
                            "{holder}; waited {}s, the bound set by {bound}",
                            wait.as_secs()
                        )));
                    }
                    if holder != last_holder {
                        announce(&format!(
                            "waiting up to {}s for the host build lock, held by {holder}",
                            wait.as_secs()
                        ));
                        last_holder = holder;
                    }
                    std::thread::sleep(poll);
                }
                other => return other,
            }
        }
    }

    #[cfg(test)]
    fn hold_build_lock(
        &self,
        name: &str,
        need_mib: Option<u64>,
        wait: std::time::Duration,
        announce: &mut dyn FnMut(&str),
    ) -> Result<Option<File>, EnvError> {
        self.hold_a_place(name, need_mib, None, wait, announce).map(|place| place._held)
    }

    /// Take the host build lock for a command that is not this loop's, waiting
    /// at most `wait`. One that says it is small and ends within `at_most` need
    /// not wait for its turn.
    ///
    /// # Errors
    /// [`EnvError::BuildBusy`] naming the holder when the wait ran out.
    pub fn hold_a_place(
        &self,
        name: &str,
        need_mib: Option<u64>,
        at_most: Option<std::time::Duration>,
        wait: std::time::Duration,
        announce: &mut dyn FnMut(&str),
    ) -> Result<Place, EnvError> {
        let need = need_mib.unwrap_or(self.cfg.build_lock.beside_need_mib);
        let mut beside_the_line = false;
        let mut held = self.guard_waiting(
            wait,
            std::time::Duration::from_secs(1),
            "--wait-seconds",
            announce,
            &|| Company::Beside { need, available: available_mib() },
            &mut || {
                let place = self.short_place(need, at_most?, available_mib());
                beside_the_line = place.is_some();
                place
            },
        )?;
        if let Some(file) = &mut held {
            stamp_holder(file, &[name, NEEDS, &need.to_string(), " MiB"].concat());
        }
        Ok(Place { _held: held, beside_the_line })
    }

    fn short_seat(&self) -> PathBuf {
        PathBuf::from([&self.cfg.build_lock.path, ".short"].concat())
    }

    /// The one place outside the line. Only beside holders that said what they
    /// need: one that holds the lock alone, and one that waits to, meet no new
    /// neighbour. Beside nobody when the loop's own build could not start
    /// either: it may stand at the front and wait for memory.
    fn short_place(
        &self,
        need: u64,
        at_most: std::time::Duration,
        available: Option<u64>,
    ) -> Option<File> {
        let short = &self.cfg.build_lock.short;
        let fits = self.cfg.build_lock.enabled
            && need <= short.max_need_mib
            && at_most.as_secs() <= short.max_seconds
            && available.is_some_and(|free| free >= need.saturating_add(short.reserve_mib));
        let holders: Vec<String> = self.seats().iter().filter_map(|seat| held_by(seat)).collect();
        let loop_waits = memory_hold(available, &self.cfg.build_memory, 0).is_some();
        (fits && (!holders.is_empty() || loop_waits) && holders.iter().all(|who| needs(who).is_some()))
            .then(|| acquire_switch_lock(&self.short_seat()).ok())
            .flatten()
    }

    /// Who holds the host build lock now, and since when; `None` when it is
    /// free or this host declares none.
    #[must_use]
    pub fn build_lock_holder(&self) -> Option<String> {
        if !self.cfg.build_lock.enabled {
            return None;
        }
        let holders: Vec<String> = self
            .seats()
            .iter()
            .chain(std::iter::once(&self.short_seat()))
            .filter_map(|seat| held_by(seat))
            .collect();
        (!holders.is_empty()).then(|| holders.join("; "))
    }

    /// The lock itself, then one file beside it for each further seat.
    fn seats(&self) -> Vec<PathBuf> {
        let lock = &self.cfg.build_lock;
        std::iter::once(PathBuf::from(&lock.path))
            .chain((2..=lock.seats).map(|n| PathBuf::from([&lock.path, ".", &n.to_string()].concat())))
            .collect()
    }

    fn take_a_seat(&self, company: Company) -> Result<Option<File>, EnvError> {
        let lock = &self.cfg.build_lock;
        if !lock.enabled {
            return Ok(None);
        }
        let seats = self.seats();
        let held: Vec<(&PathBuf, String)> =
            seats.iter().filter_map(|seat| held_by(seat).map(|who| (seat, who))).collect();
        if !held.is_empty() {
            let holders = held.iter().map(|(_, who)| who.as_str()).collect::<Vec<_>>().join("; ");
            let busy = |why: &str| Err(EnvError::BuildBusy([&holders, why].concat()));
            let Company::Beside { need, available } = company else {
                return busy("");
            };
            if held.len() == seats.len() {
                return busy("");
            }
            if need > 0 && available.is_none_or(|free| free < need) {
                return busy(&format!("; {need} MiB must be free to start beside it"));
            }
            let promised: u64 =
                held.iter().map(|(_, who)| needs(who).unwrap_or(lock.beside_need_mib)).sum();
            if lock.budget_mib > 0 && promised.saturating_add(need) > lock.budget_mib {
                return busy(&format!(
                    "; {promised} of {} MiB are promised and this one needs {need}",
                    lock.budget_mib
                ));
            }
            let settle = std::time::Duration::from_secs(lock.beside_after_seconds);
            let grown = held.iter().all(|(seat, _)| {
                fs_age(seat).is_some_and(|age| age >= settle)
            });
            if !grown {
                return busy(&format!("; it has {}s to grow first", lock.beside_after_seconds));
            }
        }
        if let (Company::Alone, Some(who)) = (company, held_by(&self.short_seat())) {
            return Err(EnvError::BuildBusy(who));
        }
        let mut why = EnvError::BuildBusy("nobody yet".to_owned());
        for seat in seats.iter().filter(|seat| !held.iter().any(|(taken, _)| taken == seat)) {
            match acquire_switch_lock(seat) {
                Ok(file) => return Ok(Some(file)),
                Err(EnvError::SwitchBusy(holder)) => why = EnvError::BuildBusy(holder),
                Err(other) => return Err(other),
            }
        }
        Err(why)
    }

    /// A line that can not be written to is no reason to build nothing.
    fn stand_in_line(&self) -> Option<Turn> {
        let lock = &self.cfg.build_lock;
        (lock.enabled && lock.in_order)
            .then(|| Turn::take(Path::new(&lock.path)))
            .and_then(Result::ok)
    }

    fn build_guard_at(
        &self,
        turn: Option<&Turn>,
        company: Company,
    ) -> Result<Option<File>, EnvError> {
        let before = turn.and_then(|turn| turn.before().ok()).unwrap_or(0);
        if before == 0 {
            return self.take_a_seat(company);
        }
        let holder = self.build_lock_holder().unwrap_or_else(|| "nobody yet".to_owned());
        Err(EnvError::BuildBusy(format!("{holder}, with {before} before this one")))
    }

    /// The loop asks once a tick and does not wait, so it keeps its place from
    /// one tick to the next. [`Self::leave_the_line`] gives it up.
    fn build_guard_of_the_loop(&self) -> Result<Option<File>, EnvError> {
        let mut place = self.place.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if place.is_none() {
            *place = self.stand_in_line();
        }
        self.build_guard_at(place.as_ref(), Company::Alone)
    }

    /// The loop's turn is used up when its build starts. One that came to the
    /// front and found too little memory is still the next.
    fn room_to_build(&self, available: Option<u64>) -> Result<(), EnvError> {
        self.memory_guard(available)?;
        self.leave_the_line();
        Ok(())
    }

    /// After a tick that waits for no build lock: a place kept by a loop with
    /// nothing to build would hold up everybody behind it.
    pub fn leave_the_line(&self) {
        *self.place.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    #[cfg(test)]
    fn build_guard(&self) -> Result<Option<File>, EnvError> {
        self.take_a_seat(Company::Alone)
    }

    fn memory_guard(&self, available: Option<u64>) -> Result<(), EnvError> {
        let now = self.now_unix_ms();
        let Ok(mut since) = self.short_since.lock() else {
            return Ok(());
        };
        let waited = since.map_or(0, |at| now.saturating_sub(at));
        match memory_hold(available, &self.cfg.build_memory, waited) {
            Some(why) => {
                since.get_or_insert(now);
                Err(EnvError::BuildBusy(why))
            }
            None => {
                *since = None;
                Ok(())
            }
        }
    }

    fn switch_guard(&self) -> Result<Option<File>, EnvError> {
        let path = Path::new(&self.cfg.switch_lock.path);
        if self.cfg.switch_lock.hold {
            acquire_switch_lock(path).map(Some)
        } else {
            probe_switch_lock(path).map(|()| None)
        }
    }

    fn planner_env(&self, rev: Option<&Rev>) -> Vec<(&'static str, String)> {
        let kind = match self.cfg.rebuild_tool {
            sentinela_config::RebuildTool::DarwinRebuild => "darwin",
            _ => "nixos",
        };
        let mut env = vec![
            ("KIRIKAE_HOST", self.cfg.hostname.clone()),
            ("KIRIKAE_KIND", kind.to_owned()),
            (
                "KIRIKAE_HISTORY",
                Path::new(&self.cfg.state_dir)
                    .join("kirikae.jsonl")
                    .to_string_lossy()
                    .into_owned(),
            ),
            (
                "KIRIKAE_BACKOFF_BASE_S",
                self.cfg.planner.backoff_base_seconds.to_string(),
            ),
            (
                "KIRIKAE_BACKOFF_CAP_S",
                self.cfg.planner.backoff_cap_seconds.to_string(),
            ),
        ];
        if let Some(rev) = rev {
            env.push((
                "KIRIKAE_FLAKE",
                [self.cfg.flake_url.as_str(), "/", rev.as_str()].concat(),
            ));
        }
        env
    }

    fn run_planner(&self, rev: &Rev, args: &[&str], timeout_seconds: u64) -> Result<Output, EnvError> {
        self.run_planner_env(self.planner_env(Some(rev)), args, timeout_seconds)
    }

    fn run_planner_with(&self, args: &[&str], timeout_seconds: u64) -> Result<Output, EnvError> {
        self.run_planner_env(self.planner_env(None), args, timeout_seconds)
    }

    fn run_planner_env(
        &self,
        env: Vec<(&'static str, String)>,
        args: &[&str],
        timeout_seconds: u64,
    ) -> Result<Output, EnvError> {
        let mut cmd = Command::new(&self.cfg.planner.command);
        cmd.args(args).current_dir(self.rebuild_cwd());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let capture = Path::new(&self.cfg.state_dir).join("kirikae.out");
        let mut run = BoundedRun::new(&capture).separate_streams();
        if timeout_seconds > 0 {
            run = run
                .timeout(std::time::Duration::from_secs(timeout_seconds))
                .on_timeout(OnTimeout::KillGroup);
        }
        run.run(cmd)
            .map_err(|e| exec_err(&self.cfg.planner.command, &e, EnvError::PlannerBlind))
    }
}

fn parse_plan(stdout: &str) -> Result<PlanVerdict, EnvError> {
    let line = stdout
        .lines()
        .rev()
        .find(|l| l.trim_start().starts_with('{'))
        .ok_or_else(|| EnvError::PlannerBlind(["no plan in: ", stdout.trim()].concat()))?;
    let v: serde_json::Value =
        serde_json::from_str(line).map_err(|e| EnvError::PlannerBlind(e.to_string()))?;
    let key = v.get("key").and_then(serde_json::Value::as_str).map(str::to_owned);
    match v.get("action").and_then(serde_json::Value::as_str) {
        Some("hold") => Ok(PlanVerdict::Hold {
            why: v
                .get("why")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("held")
                .to_owned(),
            until_unix_ms: v.get("until_ms").and_then(serde_json::Value::as_u64).unwrap_or(0),
        }),
        Some(_) => Ok(PlanVerdict::Proceed { key }),
        None => Err(EnvError::PlannerBlind(["a plan with no action: ", line].concat())),
    }
}

impl RealEnv {
    /// GET one GitHub REST resource as JSON.
    ///
    /// curl, no shell, and the token never in argv: the request's headers
    /// travel as a curl config on stdin (`--config -`). A non-200 answer is
    /// [`EnvError::ChecksUnavailable`] naming the status, so a rejected token
    /// (401) or a token without the Checks / Commit statuses read permission
    /// (403) reads as blind, never as "no checks".
    fn github_get(&self, url: &str) -> Result<serde_json::Value, EnvError> {
        let mut config = String::from("header = \"Accept: application/vnd.github+json\"\n");
        if let Some(token) = self.probe_token() {
            config.push_str("header = \"Authorization: Bearer ");
            config.push_str(&token);
            config.push_str("\"\n");
            scrub(token);
        }
        let mut child = Command::new("curl")
            .args(["-sS", "-m", "20", "--config", "-", "-w", "\n%{http_code}", url])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| exec_err("curl", &e, EnvError::ChecksUnavailable))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(config.as_bytes());
        }
        scrub(config);
        let out = child
            .wait_with_output()
            .map_err(|e| EnvError::ChecksUnavailable(e.to_string()))?;
        let text = String::from_utf8_lossy(&out.stdout);
        let (body, code) = text.rsplit_once('\n').unwrap_or(("", text.as_ref()));
        forge_answer(code.trim(), body, String::from_utf8_lossy(&out.stderr).trim())
    }
}

/// Turn one GitHub answer into JSON or the reason it is not one.
fn forge_answer(code: &str, body: &str, stderr: &str) -> Result<serde_json::Value, EnvError> {
    match code {
        "200" => serde_json::from_str(body).map_err(|e| {
            EnvError::ChecksUnavailable(["unreadable answer from GitHub: ", &e.to_string()].concat())
        }),
        "000" | "" => Err(EnvError::ChecksUnavailable(
            ["GitHub unreachable: ", stderr].concat(),
        )),
        "401" => Err(EnvError::ChecksUnavailable(
            "GitHub rejected the token (401)".to_owned(),
        )),
        "403" | "404" => Err(EnvError::ChecksUnavailable(
            [
                "GitHub answered ",
                code,
                ": the token cannot read this repository's checks (it needs Checks: read and Commit statuses: read)",
            ]
            .concat(),
        )),
        other => Err(EnvError::ChecksUnavailable(["GitHub answered ", other].concat())),
    }
}

/// `(owner, repo)` of a github.com git URL (`https://github.com/o/r(.git)`).
fn github_slug(git_url: &str) -> Option<(String, String)> {
    let u = Url::parse(git_url).ok()?;
    if u.host_str()? != "github.com" {
        return None;
    }
    let mut segs = u.path_segments()?;
    let owner = segs.next()?.to_owned();
    let repo = segs.next()?.trim_end_matches(".git").to_owned();
    (!owner.is_empty() && !repo.is_empty()).then_some((owner, repo))
}

/// Check runs, the newest run per name (a re-run supersedes the run it
/// repeats). Only a completed `success` is success.
fn parse_check_runs(v: &serde_json::Value) -> Vec<CheckResult> {
    let mut newest: Vec<(u64, CheckResult)> = Vec::new();
    for run in v.get("check_runs").and_then(|r| r.as_array()).into_iter().flatten() {
        let Some(name) = run.get("name").and_then(|n| n.as_str()) else {
            continue;
        };
        let id = run.get("id").and_then(serde_json::Value::as_u64).unwrap_or(0);
        let state = match (
            run.get("status").and_then(|s| s.as_str()),
            run.get("conclusion").and_then(|c| c.as_str()),
        ) {
            (Some("completed"), Some("success")) => CheckState::Success,
            (Some("completed"), _) => CheckState::Failed,
            _ => CheckState::Pending,
        };
        let result = CheckResult {
            name: name.to_owned(),
            state,
        };
        match newest.iter_mut().find(|(_, r)| r.name == name) {
            Some(slot) if slot.0 < id => *slot = (id, result),
            Some(_) => {}
            None => newest.push((id, result)),
        }
    }
    newest.into_iter().map(|(_, r)| r).collect()
}

/// Commit statuses (the combined view: the latest per context).
fn parse_statuses(v: &serde_json::Value) -> Vec<CheckResult> {
    v.get("statuses")
        .and_then(|s| s.as_array())
        .into_iter()
        .flatten()
        .filter_map(|st| {
            let name = st.get("context")?.as_str()?.to_owned();
            let state = match st.get("state")?.as_str()? {
                "success" => CheckState::Success,
                "pending" => CheckState::Pending,
                _ => CheckState::Failed,
            };
            Some(CheckResult { name, state })
        })
        .collect()
}

/// Which activation mechanics a rollback uses. The PLATFORM decides, not the
/// rebuild tool: re-activating a generation that already exists involves no
/// build, and a node driving sui still activates like its OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActivationPlatform {
    Darwin,
    Nixos,
}

impl ActivationPlatform {
    fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::Darwin
        } else {
            Self::Nixos
        }
    }
}

/// `/nix/var/nix/profiles/system-<N>-link` — the generation's own root.
fn generation_link(generation: Generation) -> String {
    [SYSTEM_PROFILE, "-", &generation.0.to_string(), "-link"].concat()
}

/// The argv sequence that re-activates `generation`, run in order.
///
/// ── ★ EVERY BINARY COMES FROM THE GENERATION BEING RESTORED ─────────────
/// Not from `/run/current-system`: that is the generation that just failed
/// its probation, and whatever broke it may be the very tool a rollback would
/// call. The previous generation is the one known to have worked.
///
/// - **Darwin** — that generation's own `darwin-rebuild --switch-generation N`,
///   which is `darwin-rebuild --rollback` pinned to an exact generation:
///   `nix-env -p system --switch-generation N`, then `<gen>/activate` (with
///   the legacy `activate-user` handling the script already carries). Exact
///   rather than `--rollback`, which means "the generation before the current
///   one" and would be wrong if anything else switched in between.
/// - **NixOS** — what `nixos-rebuild switch --rollback` does, pinned the same
///   way: `nix-env -p system --switch-generation N`, then that generation's
///   `bin/switch-to-configuration switch`.
fn rollback_steps(platform: ActivationPlatform, generation: Generation) -> Vec<RollbackStep> {
    let link = generation_link(generation);
    let n = generation.0.to_string();
    let step = |argv: Vec<String>| RollbackStep { argv, env: Vec::new() };
    match platform {
        ActivationPlatform::Darwin => vec![step(vec![
            [&link, "/sw/bin/darwin-rebuild"].concat(),
            "--switch-generation".to_owned(),
            n,
        ])],
        ActivationPlatform::Nixos => vec![
            step(vec![
                [&link, "/sw/bin/nix-env"].concat(),
                "-p".to_owned(),
                SYSTEM_PROFILE.to_owned(),
                "--switch-generation".to_owned(),
                n,
            ]),
            // ★ NIXOS_NO_CHECK=1: skip `system.preSwitchChecks` for this
            // activation only. The generation being restored already ran here
            // and passed its checks on the way in; a check that guards FORWARD
            // moves (plo's engenho restart gate holds any switch that changes
            // engenho-daemon's unit) would otherwise refuse the one switch that
            // undoes a bad engenho bump, leaving the node on the broken
            // generation in `rollbackFailed`.
            RollbackStep {
                argv: vec![
                    [&link, "/bin/switch-to-configuration"].concat(),
                    "switch".to_owned(),
                ],
                env: vec![("NIXOS_NO_CHECK".to_owned(), "1".to_owned())],
            },
        ],
    }
}

fn path_switch_steps(platform: ActivationPlatform, path: &StorePath) -> Vec<RollbackStep> {
    let top = path.as_str();
    let step = |argv: Vec<String>| RollbackStep { argv, env: Vec::new() };
    let set_profile = step(vec![
        [top, "/sw/bin/nix-env"].concat(),
        "-p".to_owned(),
        SYSTEM_PROFILE.to_owned(),
        "--set".to_owned(),
        top.to_owned(),
    ]);
    let activate = match platform {
        ActivationPlatform::Darwin => step(vec![[top, "/activate"].concat()]),
        ActivationPlatform::Nixos => step(vec![
            [top, "/bin/switch-to-configuration"].concat(),
            "switch".to_owned(),
        ]),
    };
    vec![set_profile, activate]
}

fn meminfo_available_mib(text: &str) -> Option<u64> {
    let line = text.lines().find_map(|l| l.strip_prefix("MemAvailable:"))?;
    let kib: u64 = line.split_whitespace().next()?.parse().ok()?;
    Some(kib / 1024)
}

pub fn available_mib() -> Option<u64> {
    meminfo_available_mib(&std::fs::read_to_string("/proc/meminfo").ok()?)
}

fn memory_hold(
    available: Option<u64>,
    cfg: &sentinela_config::BuildMemoryConfig,
    waited_ms: u64,
) -> Option<String> {
    let free = available?;
    if free >= cfg.need_mib || waited_ms >= cfg.max_wait_seconds.saturating_mul(1000) {
        return None;
    }
    Some(
        [
            "memory: ",
            &free.to_string(),
            " MiB free, a build here waits for ",
            &cfg.need_mib.to_string(),
        ]
        .concat(),
    )
}

#[derive(Debug, PartialEq, Eq)]
enum DeployTarget {
    Flake { fallback: Option<PathRefusal> },
    StorePath(StorePath),
    Held(PathRefusal),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathSource<'a> {
    Manifest(&'a str),
    Armed(&'a str),
}

fn deploy_target(
    source: &DeploySourceConfig,
    resolve: impl FnOnce(PathSource<'_>) -> Result<StorePath, PathRefusal>,
) -> DeployTarget {
    match source {
        DeploySourceConfig::Flake => DeployTarget::Flake { fallback: None },
        DeploySourceConfig::StorePath { manifest_ref } => {
            match resolve(PathSource::Manifest(manifest_ref)) {
                Ok(path) => DeployTarget::StorePath(path),
                Err(why) => DeployTarget::Flake { fallback: Some(why) },
            }
        }
        DeploySourceConfig::Armed { file } => match resolve(PathSource::Armed(file)) {
            Ok(path) => DeployTarget::StorePath(path),
            Err(why) => DeployTarget::Held(why),
        },
    }
}

fn read_armed(file: &Path) -> Result<sentinela_core::Armed, PathRefusal> {
    match std::fs::read_to_string(file) {
        Ok(text) => sentinela_core::armed_of(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(PathRefusal::NothingArmed),
        Err(e) => Err(PathRefusal::Unreadable(e.to_string())),
    }
}

/// One subprocess of a rollback: its argv and the environment it adds.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RollbackStep {
    argv: Vec<String>,
    env: Vec<(String, String)>,
}

/// The generation whose closure RUNS: the profile's own generation when its
/// closure is the running one, else the newest generation that holds the
/// running closure, else `None` (a closure no generation holds is not
/// reported as one).
///
/// `target_of` resolves a generation link to its store path; `running` is
/// `/run/current-system` resolved the same way. Pure so the failed-rollback
/// case (profile flipped, activation failed) is provable without a machine.
fn running_generation(
    profile: Generation,
    running: &str,
    target_of: impl Fn(Generation) -> Option<String>,
    generations: &[Generation],
) -> Option<Generation> {
    if target_of(profile).as_deref() == Some(running) {
        return Some(profile);
    }
    generations
        .iter()
        .copied()
        .filter(|g| target_of(*g).as_deref() == Some(running))
        .max_by_key(|g| g.0)
}

/// A failing probe's evidence: what it exited with, what was expected, and
/// the tail of what it printed.
fn probe_evidence(code: Option<i32>, expected: i32, tail: &str) -> String {
    let status = match code {
        Some(c) => ["exit ", &c.to_string()].concat(),
        None => "killed by a signal".to_owned(),
    };
    let mut e = [&status, " (expected ", &expected.to_string(), ")"].concat();
    if !tail.is_empty() {
        e.push_str(": ");
        e.push_str(tail);
    }
    e
}

// ── pure decision helpers (unit-tested; the impure methods wrap these) ──

/// The full argv (everything after the binary) for one rebuild invocation.
///
/// ── ★ THE TOOL OWNS ITS SHAPE; THIS FUNCTION ONLY COMPOSES IT ───────────
/// `run_rebuild` used to hardcode `cmd.arg(verb)` as the first word, which
/// silently assumed every rebuild tool IS the rebuild command. That is true of
/// `darwin-rebuild` and `nixos-rebuild` and false of `sui`, whose verb lives at
/// `sui system rebuild <verb>`. Lifting the prefix onto
/// [`RebuildTool::argv_prefix`] means a tool with a different shape is
/// *expressible* rather than merely unimplemented — and pulling the whole argv
/// out as a pure function means it is observable, which a `Command`'s argv is
/// not (the same reason `rebuild_cwd`'s test is honest about its scope).
///
/// `extra_rebuild_args` stay LAST, exactly where the old code put them.
fn rebuild_argv(
    tool: sentinela_config::RebuildTool,
    verb: &str,
    flake_ref: &str,
    extra: &[String],
) -> Vec<String> {
    let mut argv: Vec<String> = tool.argv_prefix().iter().map(|w| (*w).to_owned()).collect();
    argv.push(verb.to_owned());
    argv.push("--flake".to_owned());
    argv.push(flake_ref.to_owned());
    argv.extend(extra.iter().cloned());
    argv
}

/// Points `root` at the derivation `ran` printed last, in place of the one
/// before. A `BoundedRun` returns what both streams printed as stderr.
/// nix's evaluation cache answers the build with this path without looking if
/// it is still in the store, so a collection between the two fails the build
/// with "don't know how to build these paths".
fn keep_evaluation(root: &Path, ran: &std::process::Output) -> std::io::Result<()> {
    let printed = String::from_utf8_lossy(&ran.stderr);
    let drv = printed
        .lines()
        .rev()
        .find(|line| line.starts_with('/') && line.ends_with(".drv"))
        .ok_or_else(|| std::io::Error::other("the evaluation printed no derivation"))?;
    let next = root.with_extension("next");
    match std::fs::remove_file(&next) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    std::os::unix::fs::symlink(drv, &next)?;
    std::fs::rename(&next, root)
}

/// The nix command that evaluates what `tool` would build from `flake_ref`
/// (`<url>#<host>`) and builds nothing. `None` for a tool that runs no nix.
fn evaluation_argv(
    tool: sentinela_config::RebuildTool,
    flake_ref: &str,
    extra: &[String],
) -> Option<Vec<String>> {
    use sentinela_config::RebuildTool;
    let (url, host) = flake_ref.split_once('#')?;
    let attr = match tool {
        RebuildTool::DarwinRebuild => ["darwinConfigurations.", host, ".system"].concat(),
        RebuildTool::NixosRebuild => {
            ["nixosConfigurations.", host, ".config.system.build.toplevel"].concat()
        }
        RebuildTool::Sui => return None,
    };
    let mut argv: Vec<String> =
        ["--extra-experimental-features", "nix-command flakes", "path-info", "--derivation"]
            .map(str::to_owned)
            .into();
    // The other extra arguments belong to the rebuild tool.
    for option in extra.windows(3).filter(|words| words[0] == "--option") {
        argv.extend(option.iter().cloned());
    }
    argv.push([url, "#", &attr].concat());
    Some(argv)
}

/// Acquire the machine-wide rebuild lock, fail-fast.
///
/// Returns the locked file — holding it serializes [`GitopsEnv::switch`]
/// against an operator `fleet rebuild` (both sides open the same
/// `/tmp/fleet-rebuild.lock`). Returns [`EnvError::SwitchBusy`] naming the
/// current holder when another process already owns it.
///
/// ── ★ FAIL-FAST ON PURPOSE, NEVER A BLOCKING `lock_exclusive` ──────────
/// Fleet blocks indefinitely here because the waiter is a human operator
/// who wants to know the other party will finish. The daemon is a LOOP: a
/// tick that blocks until an operator's multi-minute rebuild finishes would
/// publish no liveness pulse for the whole hold — the one failure shape
/// this codebase refuses to reintroduce (see `Phase`/`InFlight` in the core
/// and the gate's `STALE_AFTER_POLLS`). So the daemon takes the lock only
/// if it is free, and the FSM turns a busy lock into a bounded deferral
/// (`TickOutcome::SwitchDeferred`) that stands aside and retries.
///
/// The `build` verb deliberately does NOT take this lock: it is pure nix
/// store work (already serialized by the store's own locking), and holding
/// it across a half-hour build would block the operator for no safety gain.
/// Classify a failure to *launch* a subprocess.
///
/// ── ★ ONE CLASSIFIER, NOT A CONDITIONAL AT EVERY EXEC SITE ─────────────
/// `ErrorKind::NotFound` from `Command::output()` means the BINARY does not
/// exist — a structural fault that no retry can clear — while every other
/// `io::Error` is an ordinary runtime failure belonging to whichever variant
/// the caller already uses. Four call sites need that split (the head probe
/// and the three git invocations behind the ancestry check), so it is a
/// function rather than four copies of the same `if`.
///
/// The `fallback` is passed as the caller's own constructor so each site
/// keeps its existing semantics unchanged — only the ENOENT case is lifted
/// out. See [`EnvError::ToolMissing`] for the rio measurement that motivated
/// separating them at all.
pub(crate) const STALL_MARKER: &str = "made no store progress for";

pub(crate) const NIX_INTERRUPTED: &str = "error: interrupted by the user";

#[derive(Debug)]
pub(crate) struct StallWatch {
    bound: std::time::Duration,
    mark: Option<SystemTime>,
    moved_at: std::time::Duration,
}

impl StallWatch {
    pub(crate) fn new(bound: std::time::Duration) -> Self {
        Self {
            bound,
            mark: None,
            moved_at: std::time::Duration::ZERO,
        }
    }

    pub(crate) fn observe(&mut self, elapsed: std::time::Duration, mark: Option<SystemTime>) -> PollAction {
        if mark.is_none() || mark != self.mark {
            self.mark = mark;
            self.moved_at = elapsed;
            return PollAction::Continue;
        }
        if elapsed.saturating_sub(self.moved_at) >= self.bound {
            return PollAction::KillGroup(
                [STALL_MARKER, " ", &self.bound.as_secs().to_string(), "s"].concat(),
            );
        }
        PollAction::Continue
    }
}

pub(crate) fn build_budget(timeout_seconds: u64, poll_seconds: u64) -> Option<u64> {
    (timeout_seconds > 0).then(|| timeout_seconds.saturating_add(poll_seconds.max(1)))
}

fn store_mark(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

pub(crate) fn interruption_of(code: Option<i32>, tail: &str) -> Option<sentinela_core::Interruption> {
    match code {
        None | Some(129 | 130 | 137 | 143) => Some(sentinela_core::Interruption::Signal),
        Some(_) if tail.contains(NIX_INTERRUPTED) => Some(sentinela_core::Interruption::Signal),
        Some(_) => None,
    }
}

pub(crate) fn build_failure(code: Option<i32>, tail: String) -> EnvError {
    match interruption_of(code, &tail) {
        Some(cause) => EnvError::BuildInterrupted { cause, detail: tail },
        None => EnvError::BuildFailed(tail),
    }
}

pub(crate) fn stalled_build(verb: &str, e: &std::io::Error) -> Option<EnvError> {
    let msg = e.to_string();
    (verb != "switch"
        && msg.contains(tsunagu::exec::OBSERVER_MARKER)
        && msg.contains(STALL_MARKER))
    .then(|| EnvError::BuildInterrupted {
        cause: sentinela_core::Interruption::Stalled,
        detail: msg,
    })
}

fn exec_err(tool: &str, e: &std::io::Error, fallback: impl FnOnce(String) -> EnvError) -> EnvError {
    if e.kind() == std::io::ErrorKind::NotFound {
        EnvError::ToolMissing {
            tool: tool.to_owned(),
        }
    } else {
        fallback(e.to_string())
    }
}

/// What a `hold` got: nothing to hold on a host without a build lock.
#[derive(Debug)]
pub struct Place {
    /// Kept for as long as the command runs; letting go is its drop.
    pub _held: Option<File>,
    pub beside_the_line: bool,
}

/// Whether a build may share the host with one that already runs.
#[derive(Debug, Clone, Copy)]
enum Company {
    Alone,
    Beside { need: u64, available: Option<u64> },
}

const NEEDS: &str = " · needs ";

/// What a holder said it needs, out of the name it wrote.
fn needs(holder: &str) -> Option<u64> {
    let (_, said) = holder.rsplit_once(NEEDS)?;
    said.split(' ').next()?.parse().ok()
}

fn held_by(seat: &Path) -> Option<String> {
    match probe_switch_lock(seat) {
        Err(EnvError::SwitchBusy(holder)) => Some(holder),
        _ => None,
    }
}

/// How long ago the holder of `seat` wrote its name.
fn fs_age(seat: &Path) -> Option<std::time::Duration> {
    std::fs::metadata(seat).ok()?.modified().ok()?.elapsed().ok()
}

fn acquire_switch_lock(lock_path: &Path) -> Result<File, EnvError> {
    use fs4::fs_std::FileExt;
    let mut file = File::options()
        .create(true)
        .write(true)
        .open(lock_path)
        .map_err(|e| {
            EnvError::SwitchBusy(format!(
                "cannot open rebuild lock at {}: {e}",
                lock_path.display()
            ))
        })?;
    // Cross-user reachability: whoever creates the file first owns it, and
    // the other party still has to open it for WRITE to take an exclusive
    // flock. A default 0644 would hand the first creator a permanent
    // monopoly — the root daemon creates it, the operator's rebuild then
    // dies on EACCES instead of waiting. Best-effort: a pre-existing file
    // owned by the other user cannot be chmod'd by us, and that is fine —
    // it is already 0666 from its own creation. Never fatal.
    let _ = std::fs::set_permissions(lock_path, std::fs::Permissions::from_mode(0o666));
    if FileExt::try_lock_exclusive(&file).is_err() {
        // Name the holder so a log line (and, on the operator side, fleet's
        // "Another rebuild is already in progress (…)" waiter) can tell a
        // live peer from a wedged one.
        let holder = std::fs::read_to_string(lock_path)
            .map(|h| h.trim().to_owned())
            .ok()
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "unknown".to_owned());
        return Err(EnvError::SwitchBusy(holder));
    }
    // Stamp our identity for the next waiter — including a waiting
    // operator, who should read "the daemon owns the machine right now".
    stamp_holder(&mut file, "sentinela");
    Ok(file)
}

fn stamp_holder(file: &mut File, name: &str) {
    use std::io::Seek;
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let holder = format!(
        "pid {} · {name} · since {:02}:{:02} UTC",
        std::process::id(),
        since / 3600 % 24,
        since / 60 % 60
    );
    let _ = file.set_len(0);
    let _ = file.rewind();
    let _ = file.write_all(holder.as_bytes());
}

fn probe_switch_lock(lock_path: &Path) -> Result<(), EnvError> {
    use fs4::fs_std::FileExt;
    let file = match File::open(lock_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(EnvError::SwitchBusy(format!(
                "cannot read the activation lock at {}: {e}",
                lock_path.display()
            )));
        }
    };
    if FileExt::try_lock_exclusive(&file).is_err() {
        let holder = std::fs::read_to_string(lock_path)
            .map(|h| h.trim().to_owned())
            .ok()
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| ["an activation holds ", &lock_path.display().to_string()].concat());
        return Err(EnvError::SwitchBusy(holder));
    }
    let _ = FileExt::unlock(&file);
    Ok(())
}

/// Standard-alphabet base64, no line wrapping.
///
/// Hand-rolled rather than taking the `base64` crate: this is ~20 lines used
/// at exactly one call site, and a new dependency here costs a `gen build`
/// regeneration plus the D2 freshness tie on every consumer.
fn base64_std(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Best-effort overwrite of a `String`'s bytes before it is dropped.
///
/// Deliberately NOT called zeroization: without `zeroize`'s compiler fences
/// this can be optimised away, and the allocator may already have copied the
/// bytes. It is a cheap reduction in exposure window, and it is labelled as
/// such rather than as a guarantee.
fn scrub(mut s: String) {
    // SAFETY-free: operate on the String's own buffer through safe APIs.
    let len = s.len();
    s.clear();
    s.reserve(len);
    for _ in 0..len {
        s.push('\0');
    }
    drop(s);
}

/// The first sha of `git ls-remote` output — the resolved HEAD, or `None`
/// when the output is empty (fail-closed at the FSM).
fn parse_ls_remote(stdout: &str) -> Option<Rev> {
    let line = stdout.lines().next()?;
    let sha = line.split_whitespace().next()?;
    Rev::parse(sha).ok()
}

/// Parse a system-profile symlink filename (`system-<N>-link`) into a
/// generation number.
fn parse_generation(link_name: &str) -> Option<Generation> {
    link_name
        .strip_prefix("system-")?
        .strip_suffix("-link")?
        .parse::<u64>()
        .ok()
        .map(Generation)
}

/// The current darwin generation from the live system profile symlink.
fn current_generation() -> Option<Generation> {
    let target = std::fs::read_link(SYSTEM_PROFILE).ok()?;
    let name = target.file_name()?.to_str()?;
    let profile = parse_generation(name)?;
    match ActivationPlatform::current() {
        ActivationPlatform::Darwin => Some(profile),
        // ── ★ ON NIXOS, THE GENERATION THAT RUNS, NOT THE ONE THE PROFILE
        // NAMES. A rollback flips the profile before it activates, so after a
        // failed activation the profile names the previous generation while
        // the bad closure still runs; read from the profile, the next round
        // would attest a rollback that never happened.
        ActivationPlatform::Nixos => {
            let canon = |p: &str| {
                std::fs::canonicalize(p)
                    .ok()
                    .map(|t| t.to_string_lossy().into_owned())
            };
            let running = canon(RUNNING_SYSTEM)?;
            let dir = Path::new(SYSTEM_PROFILE).parent()?;
            let generations: Vec<Generation> = std::fs::read_dir(dir)
                .ok()?
                .filter_map(|e| e.ok()?.file_name().to_str().and_then(parse_generation))
                .collect();
            running_generation(
                profile,
                &running,
                |g| canon(&generation_link(g)),
                &generations,
            )
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A config whose probe points at the fleet's real repo, with `token`
    /// written to a scratch file when `Some`.
    ///
    /// The file is real rather than mocked because `probe_token` reads it,
    /// and a mock there would test the mock rather than the read.
    fn cfg_with_token(token: Option<&str>) -> SentinelaConfig {
        // ── ★ ONE SCRATCH FILE PER CALL, NOT PER (pid, token) ─────────────
        // The first version keyed the path on pid + token text, so the two
        // tests that both ask for "TKN" wrote the SAME file. `fs::write`
        // truncates before writing, so a concurrent reader saw a zero-length
        // file, `probe_token` read it as empty and returned None, and the
        // auth assertions failed — intermittently, only under parallelism,
        // and only once the test count grew enough to change scheduling.
        //
        // A shared mutable fixture path is the same defect class as the
        // production bug this file is full of; a per-call counter removes it
        // rather than serializing around it.
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let token_file = token.map(|t| {
            let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let p = std::env::temp_dir().join(
                [
                    "sentinela-test-token-",
                    &std::process::id().to_string(),
                    "-",
                    &n.to_string(),
                ]
                .concat(),
            );
            std::fs::write(&p, [t, "\n"].concat()).expect("write scratch token");
            p.to_string_lossy().into_owned()
        });
        SentinelaConfig {
            rev_probe: sentinela_config::RevProbeConfig {
                git_url: "https://github.com/pleme-io/nix.git".to_owned(),
                branch: "main".to_owned(),
                token_file,
            },
            ..SentinelaConfig::default()
        }
    }

    // ── ★ THE TWO TESTS THAT USED TO PIN THE LEAK AS CORRECT ─────────────
    // `inject_token_builds_basic_auth_url` asserted, as the expected value,
    // the exact string that ended up world-readable in the mirror's config:
    //
    //     "https://x-access-token:TKN@github.com/pleme-io/nix"
    //
    // A green test asserting the defect is worse than no test — it converts
    // the leak from an oversight into a specified behaviour, and any fix
    // reads as a regression. Both are replaced by their inverse.

    #[test]
    fn the_probe_url_never_carries_a_credential() {
        let cfg = cfg_with_token(Some("TKN"));
        let env = RealEnv::new(cfg);
        let url = env.probe_url();
        assert_eq!(
            url, "https://github.com/pleme-io/nix.git",
            "the URL must be byte-identical to the configured one"
        );
        assert!(!url.contains("x-access-token"), "no basic-auth userinfo");
        assert!(!url.contains("TKN"), "the token must not reach the URL");
        assert!(!url.contains('@'), "no userinfo separator at all");
    }

    #[test]
    fn auth_travels_by_env_not_argv_and_the_url_stays_clean() {
        let cfg = cfg_with_token(Some("TKN"));
        let env = RealEnv::new(cfg);
        let mut c = Command::new("git");
        c.arg("ls-remote").arg(env.probe_url());
        env.apply_git_auth(&mut c);

        // argv is world-readable via `ps` on every tick — nothing secret here.
        let argv: Vec<String> = std::iter::once(c.get_program())
            .chain(c.get_args())
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            !argv.iter().any(|a| a.contains("TKN")),
            "the token must never appear in argv, got {argv:?}"
        );

        // …and it must actually be applied, or this is a vacuous pass.
        let envs: Vec<(String, Option<String>)> = c
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        let get = |key: &str| {
            envs.iter()
                .find(|(k, _)| k == key)
                .and_then(|(_, v)| v.clone())
        };
        assert_eq!(get("GIT_CONFIG_COUNT").as_deref(), Some("1"));
        assert_eq!(
            get("GIT_CONFIG_KEY_0").as_deref(),
            Some("http.extraHeader")
        );
        // base64("x-access-token:TKN")
        assert_eq!(
            get("GIT_CONFIG_VALUE_0").as_deref(),
            Some("Authorization: Basic eC1hY2Nlc3MtdG9rZW46VEtO"),
            "Basic, not Bearer: github's git plane 401s on Bearer even with a \
             valid token (measured 2026-08-17)"
        );
    }

    #[test]
    fn no_token_configured_means_no_auth_env_at_all() {
        let env = RealEnv::new(cfg_with_token(None));
        let mut c = Command::new("git");
        env.apply_git_auth(&mut c);
        assert_eq!(
            c.get_envs().count(),
            0,
            "an unauthenticated probe must not set a half-formed auth config"
        );
    }

    #[test]
    fn base64_matches_known_vectors() {
        // RFC 4648 §10 plus the exact string this crate encodes.
        assert_eq!(base64_std(b""), "");
        assert_eq!(base64_std(b"f"), "Zg==");
        assert_eq!(base64_std(b"fo"), "Zm8=");
        assert_eq!(base64_std(b"foo"), "Zm9v");
        assert_eq!(base64_std(b"foob"), "Zm9vYg==");
        assert_eq!(base64_std(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_std(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_std(b"x-access-token:TKN"), "eC1hY2Nlc3MtdG9rZW46VEtO");
    }

    #[test]
    fn parse_ls_remote_takes_the_first_sha() {
        let out = "9f1423abcdef0123456789abcdef0123456789ab\trefs/heads/main\n";
        assert_eq!(
            parse_ls_remote(out).unwrap().as_str(),
            "9f1423abcdef0123456789abcdef0123456789ab"
        );
    }

    #[test]
    fn parse_ls_remote_empty_is_none() {
        assert!(parse_ls_remote("").is_none());
        assert!(parse_ls_remote("\n").is_none());
    }

    #[test]
    fn parse_ls_remote_rejects_garbage_sha() {
        assert!(parse_ls_remote("not-a-sha\trefs/heads/main\n").is_none());
    }

    #[test]
    fn parse_generation_reads_the_profile_name() {
        assert_eq!(parse_generation("system-42-link"), Some(Generation(42)));
        assert_eq!(parse_generation("system-1-link"), Some(Generation(1)));
    }

    #[test]
    fn parse_generation_rejects_non_profile_names() {
        assert_eq!(parse_generation("system-link"), None);
        assert_eq!(parse_generation("42"), None);
        assert_eq!(parse_generation("system-abc-link"), None);
    }

    #[test]
    fn a_probed_activation_lock_defers_while_held_and_is_never_kept() {
        use fs4::fs_std::FileExt;
        let dir = std::env::temp_dir().join(format!("sentinela-probe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("activation.lock");
        assert_eq!(probe_switch_lock(&path), Ok(()));
        std::fs::write(&path, "").unwrap();
        let holder = File::options().write(true).open(&path).unwrap();
        FileExt::lock_exclusive(&holder).unwrap();
        assert!(matches!(probe_switch_lock(&path), Err(EnvError::SwitchBusy(_))));
        FileExt::unlock(&holder).unwrap();
        assert_eq!(probe_switch_lock(&path), Ok(()));
        let next = File::options().write(true).open(&path).unwrap();
        assert!(FileExt::try_lock_exclusive(&next).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_switch_lock_holds_by_default_and_probes_when_configured() {
        let env = RealEnv::new(SentinelaConfig::default());
        assert!(env.cfg.switch_lock.hold);
        assert_eq!(env.cfg.switch_lock.path, REBUILD_LOCK_PATH);
        let dir = std::env::temp_dir().join(format!("sentinela-guard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let probe = RealEnv::new(SentinelaConfig {
            switch_lock: sentinela_config::SwitchLockConfig {
                path: dir.join("absent.lock").to_string_lossy().into_owned(),
                hold: false,
            },
            ..SentinelaConfig::default()
        });
        assert!(probe.switch_guard().unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_held_host_build_lock_defers_the_build_and_an_unconfigured_one_is_never_read() {
        use fs4::fs_std::FileExt;
        let _fork_free = fork_free();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host-build.lock");
        let holder = File::options().create(true).truncate(false).write(true).open(&path).unwrap();
        FileExt::try_lock_exclusive(&holder).unwrap();
        let on = RealEnv::new(SentinelaConfig {
            build_lock: sentinela_config::BuildLockConfig {
                enabled: true,
                path: path.to_string_lossy().into_owned(),
                ..sentinela_config::BuildLockConfig::default()
            },
            ..SentinelaConfig::default()
        });
        assert!(matches!(on.build_guard(), Err(EnvError::BuildBusy(_))));
        assert!(matches!(on.build(&Rev::parse(&"a".repeat(40)).unwrap()), Err(EnvError::BuildBusy(_))));
        let off = RealEnv::new(SentinelaConfig {
            build_lock: sentinela_config::BuildLockConfig {
                enabled: false,
                path: path.to_string_lossy().into_owned(),
                ..sentinela_config::BuildLockConfig::default()
            },
            ..SentinelaConfig::default()
        });
        assert!(off.build_guard().unwrap().is_none());
        FileExt::unlock(&holder).unwrap();
        let held = on.build_guard().unwrap().expect("a free lock is taken");
        assert!(FileExt::try_lock_exclusive(&File::open(&path).unwrap()).is_err(), "and held for the build");
        drop(held);
        assert!(FileExt::try_lock_exclusive(&File::open(&path).unwrap()).is_ok(), "and released after it");
    }

    #[test]
    fn a_build_waits_while_memory_is_short_and_never_past_its_bound() {
        let cfg = sentinela_config::BuildMemoryConfig {
            need_mib: 18_432,
            max_wait_seconds: 60,
        };
        assert!(memory_hold(Some(18_431), &cfg, 0).unwrap().contains("18431 MiB free"));
        assert!(memory_hold(Some(18_431), &cfg, 59_999).is_some());
        assert_eq!(memory_hold(Some(18_431), &cfg, 60_000), None);
        assert_eq!(memory_hold(Some(18_432), &cfg, 0), None);
        assert_eq!(memory_hold(None, &cfg, 0), None);
        assert_eq!(memory_hold(Some(0), &sentinela_config::BuildMemoryConfig::default(), 0), None);
    }

    #[test]
    fn a_short_build_defers_as_busy_and_the_wait_starts_over_once_memory_returns() {
        let env = RealEnv::new(SentinelaConfig {
            build_memory: sentinela_config::BuildMemoryConfig {
                need_mib: 100,
                max_wait_seconds: 3600,
            },
            ..SentinelaConfig::default()
        });
        assert!(matches!(env.memory_guard(Some(99)), Err(EnvError::BuildBusy(_))));
        let first = env.short_since.lock().unwrap().expect("the wait has a start");
        assert!(env.memory_guard(Some(99)).is_err());
        assert_eq!(*env.short_since.lock().unwrap(), Some(first));
        assert!(env.memory_guard(Some(100)).is_ok());
        assert_eq!(*env.short_since.lock().unwrap(), None);
    }

    #[test]
    fn free_memory_is_read_from_the_available_line_and_an_absent_line_is_unknown() {
        let text = "MemTotal: 31457280 kB\nMemFree: 1024 kB\nMemAvailable:   20971520 kB\n";
        assert_eq!(meminfo_available_mib(text), Some(20_480));
        assert_eq!(meminfo_available_mib("MemTotal: 1 kB\n"), None);
    }

    #[test]
    fn a_held_build_lock_names_its_holder_keeps_the_loop_out_and_frees_on_drop() {
        let _fork_free = fork_free();
        let dir = tempfile::tempdir().unwrap();
        let on = |enabled| {
            RealEnv::new(SentinelaConfig {
                build_lock: sentinela_config::BuildLockConfig {
                    enabled,
                    path: dir.path().join("host.lock").to_string_lossy().into_owned(),
                    ..sentinela_config::BuildLockConfig::default()
                },
                ..SentinelaConfig::default()
            })
        };
        let zero = std::time::Duration::ZERO;
        let env = on(true);
        assert_eq!(env.build_lock_holder(), None);
        let slot = env.hold_build_lock("engenho gate", None, zero, &mut |_| {}).unwrap();
        assert!(slot.is_some());
        let who = env.build_lock_holder().expect("held");
        assert!(who.starts_with("pid ") && who.contains("· engenho gate · needs 12288 MiB · since "), "{who}");
        assert!(matches!(env.build_guard(), Err(EnvError::BuildBusy(h)) if h == who));
        assert!(matches!(
            env.hold_build_lock("a landing", None, zero, &mut |_| {}),
            Err(EnvError::BuildBusy(why)) if why.contains("--wait-seconds")
        ));
        drop(slot);
        assert_eq!(env.build_lock_holder(), None, "a free lock names nobody");
        assert!(on(false).hold_build_lock("x", None, zero, &mut |_| {}).unwrap().is_none());
    }

    #[test]
    fn the_host_build_lock_goes_to_the_one_that_waited_longest() {
        let _fork_free = fork_free();
        let dir = tempfile::tempdir().unwrap();
        let env = std::sync::Arc::new(RealEnv::new(SentinelaConfig {
            build_lock: sentinela_config::BuildLockConfig {
                enabled: true,
                path: dir.path().join("host.lock").to_string_lossy().into_owned(),
                in_order: true,
                ..sentinela_config::BuildLockConfig::default()
            },
            ..SentinelaConfig::default()
        }));
        let ms = std::time::Duration::from_millis;
        let held = env.hold_build_lock("the first", None, ms(0), &mut |_| {}).unwrap();
        let took = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let waiters: Vec<_> = (0..6_u64)
            .map(|n| {
                let (env, took) = (env.clone(), took.clone());
                let waiter = std::thread::spawn(move || {
                    // The later one came, the more often it asks.
                    let slot = env.build_guard_waiting(ms(60_000), ms(70 - 12 * n), "test", &mut |_| {});
                    let slot = slot.unwrap().expect("a slot");
                    took.lock().unwrap().push(n);
                    std::thread::sleep(ms(5));
                    drop(slot);
                });
                std::thread::sleep(ms(40));
                waiter
            })
            .collect();
        drop(held);
        waiters.into_iter().for_each(|w| w.join().unwrap());
        assert_eq!(*took.lock().unwrap(), [0, 1, 2, 3, 4, 5]);
    }

    #[test]
    fn a_build_starts_beside_another_only_with_a_seat_and_memory_and_after_the_last_one_grew() {
        let _fork_free = fork_free();
        let dir = tempfile::tempdir().unwrap();
        let on = |seats, beside_after_seconds| {
            RealEnv::new(SentinelaConfig {
                build_lock: sentinela_config::BuildLockConfig {
                    enabled: true,
                    path: dir.path().join("host.lock").to_string_lossy().into_owned(),
                    seats,
                    beside_need_mib: 100,
                    beside_after_seconds,
                    ..sentinela_config::BuildLockConfig::default()
                },
                ..SentinelaConfig::default()
            })
        };
        let env = on(3, 0);
        let beside = |env: &RealEnv, mib| env.take_a_seat(Company::Beside { need: 100, available: mib });
        let refused = |got: Result<Option<File>, EnvError>| match got {
            Err(EnvError::BuildBusy(why)) => why,
            other => panic!("a seat it should not have: {other:?}"),
        };

        let first = beside(&env, Some(1)).unwrap().expect("alone, so memory is not asked");
        assert!(refused(beside(&env, Some(99))).contains("100 MiB must be free"));
        assert!(refused(beside(&env, None)).contains("100 MiB must be free"));
        assert!(refused(beside(&on(3, 600), Some(100))).contains("600s to grow"));
        assert!(!refused(beside(&on(1, 0), Some(100))).is_empty(), "one seat is one build");

        let second = beside(&env, Some(100)).unwrap().expect("a second seat");
        let third = beside(&env, Some(100)).unwrap().expect("a third seat");
        assert!(!refused(beside(&env, Some(100))).is_empty(), "three seats are three builds");
        assert_eq!(env.build_lock_holder().expect("held").matches("pid ").count(), 3);

        drop((first, third));
        assert!(refused(env.take_a_seat(Company::Alone)).starts_with("pid "));
        assert!(env.build_guard_of_the_loop().is_err(), "the loop waits until it is alone");
        let later = env.hold_build_lock("later", None, std::time::Duration::ZERO, &mut |_| {});
        assert!(refused(later).contains("with 1 before this one"), "and nobody passes it");
        drop(second);
        assert!(env.build_guard_of_the_loop().unwrap().is_some());
    }

    #[test]
    fn what_a_holder_said_it_needs_is_counted_and_not_what_it_has_taken() {
        let _fork_free = fork_free();
        let dir = tempfile::tempdir().unwrap();
        let on = |budget_mib| {
            RealEnv::new(SentinelaConfig {
                build_lock: sentinela_config::BuildLockConfig {
                    enabled: true,
                    path: dir.path().join("host.lock").to_string_lossy().into_owned(),
                    seats: 4,
                    beside_need_mib: 100,
                    budget_mib,
                    beside_after_seconds: 0,
                    ..sentinela_config::BuildLockConfig::default()
                },
                ..SentinelaConfig::default()
            })
        };
        let env = on(1000);
        let zero = std::time::Duration::ZERO;
        let first = env.hold_build_lock("a · needs 1 MiB", Some(700), zero, &mut |_| {}).unwrap();
        assert!(env.build_lock_holder().unwrap().contains(" · needs 700 MiB · since "));
        let ask = |env: &RealEnv, need| {
            env.take_a_seat(Company::Beside { need, available: Some(u64::MAX) })
        };
        let refused = ask(&env, 301).unwrap_err();
        assert!(
            matches!(&refused, EnvError::BuildBusy(why) if why.contains("700 of 1000 MiB are promised")),
            "{refused}"
        );
        assert!(ask(&on(0), 301).is_ok(), "no budget counts nothing");
        let second = ask(&env, 200).unwrap().expect("700 and 200 fit");
        assert!(ask(&env, 201).is_err(), "one that did not say counts as 100");
        assert!(ask(&env, 200).is_ok());
        drop((first, second));
        assert!(ask(&env, 5000).unwrap().is_some(), "alone, one may need more than the budget");
    }

    #[test]
    fn a_small_and_short_command_passes_the_line_and_never_joins_one_that_is_alone() {
        let _fork_free = fork_free();
        let dir = tempfile::tempdir().unwrap();
        let on = |max_need_mib| {
            RealEnv::new(SentinelaConfig {
                build_lock: sentinela_config::BuildLockConfig {
                    enabled: true,
                    path: dir.path().join("host.lock").to_string_lossy().into_owned(),
                    seats: 2,
                    short: sentinela_config::ShortLaneConfig {
                        max_need_mib,
                        max_seconds: 60,
                        reserve_mib: 50,
                        stop_below_mib: 10,
                    },
                    ..sentinela_config::BuildLockConfig::default()
                },
                ..SentinelaConfig::default()
            })
        };
        let env = on(100);
        let secs = std::time::Duration::from_secs;
        let zero = secs(0);
        assert!(env.short_place(100, secs(60), Some(150)).is_none(), "nobody runs: the line is the way");

        let big = env.hold_build_lock("big", Some(700), zero, &mut |_| {}).unwrap();
        assert!(on(0).short_place(100, secs(60), Some(150)).is_none(), "off");
        assert!(env.short_place(101, secs(60), Some(999)).is_none(), "not small");
        assert!(env.short_place(100, secs(61), Some(999)).is_none(), "not short");
        assert!(env.short_place(100, secs(60), Some(149)).is_none(), "no reserve");
        assert!(env.short_place(100, secs(60), None).is_none(), "memory can not be read");
        let _waits = env.stand_in_line();
        let small = env.short_place(100, secs(60), Some(150)).expect("past the one that waits");
        assert!(env.short_place(100, secs(60), Some(999)).is_none(), "one at a time");
        drop(big);
        assert!(env.take_a_seat(Company::Alone).is_err(), "the loop waits for its end too");
        drop(small);
        let alone = env.take_a_seat(Company::Alone).unwrap().expect("nobody is left");
        assert!(env.short_place(100, secs(60), Some(999)).is_none(), "alone is alone");
        drop(alone);
    }

    #[test]
    fn a_small_and_short_command_passes_a_build_that_waits_for_memory() {
        let _fork_free = fork_free();
        let dir = tempfile::tempdir().unwrap();
        let env = RealEnv::new(SentinelaConfig {
            build_lock: sentinela_config::BuildLockConfig {
                enabled: true,
                path: dir.path().join("host.lock").to_string_lossy().into_owned(),
                in_order: true,
                short: sentinela_config::ShortLaneConfig {
                    max_need_mib: 100,
                    max_seconds: 60,
                    reserve_mib: 50,
                    stop_below_mib: 10,
                },
                ..sentinela_config::BuildLockConfig::default()
            },
            build_memory: sentinela_config::BuildMemoryConfig {
                need_mib: 1000,
                max_wait_seconds: 3600,
            },
            ..SentinelaConfig::default()
        });
        let minute = std::time::Duration::from_secs(60);
        drop(env.build_guard_of_the_loop().unwrap().expect("the front"));
        assert!(env.room_to_build(Some(999)).is_err());

        assert!(env.short_place(100, minute, Some(1000)).is_none(), "the loop can build now");
        assert!(env.short_place(100, minute, Some(149)).is_none(), "no reserve");
        let small = env.short_place(100, minute, Some(999)).expect("past the one that waits");
        assert!(env.short_place(100, minute, Some(999)).is_none(), "one at a time");
        assert!(env.build_guard_of_the_loop().is_err(), "the loop waits for its end");
        drop(small);
        assert!(env.build_guard_of_the_loop().unwrap().is_some(), "and is still the next");
    }

    #[test]
    fn the_loop_keeps_its_place_from_tick_to_tick_until_it_has_nothing_to_build() {
        let _fork_free = fork_free();
        let dir = tempfile::tempdir().unwrap();
        let on = || {
            RealEnv::new(SentinelaConfig {
                build_lock: sentinela_config::BuildLockConfig {
                    enabled: true,
                    path: dir.path().join("host.lock").to_string_lossy().into_owned(),
                    in_order: true,
                    ..sentinela_config::BuildLockConfig::default()
                },
                build_memory: sentinela_config::BuildMemoryConfig {
                    need_mib: 100,
                    ..sentinela_config::BuildMemoryConfig::default()
                },
                ..SentinelaConfig::default()
            })
        };
        let ms = std::time::Duration::from_millis;
        let (first, the_loop, later) = (on(), on(), on());
        let ask = |wait| later.build_guard_waiting(ms(wait), ms(1), "test", &mut |_| {});

        let held = first.hold_build_lock("the first", None, ms(0), &mut |_| {}).unwrap();
        assert!(the_loop.build_guard_of_the_loop().is_err());
        drop(held);
        assert!(ask(100).is_err(), "free, and yet the loop is before it");
        let own = the_loop.build_guard_of_the_loop().unwrap().expect("its turn");
        assert!(the_loop.room_to_build(Some(99)).is_err());
        drop(own);
        assert!(ask(100).is_err(), "short of memory, and still the next");
        let own = the_loop.build_guard_of_the_loop().unwrap().expect("its turn");
        the_loop.room_to_build(Some(100)).unwrap();
        assert!(ask(20).is_err());
        drop(own);
        drop(ask(0).unwrap().expect("nobody is before it"));

        let held = first.hold_build_lock("the first", None, ms(0), &mut |_| {}).unwrap();
        assert!(the_loop.build_guard_of_the_loop().is_err());
        drop(held);
        the_loop.leave_the_line();
        assert!(ask(0).unwrap().is_some(), "a loop with nothing to build is before nobody");
    }

    #[test]
    fn a_hand_switch_waits_for_the_host_build_lock_within_its_bound_and_then_takes_it() {
        use fs4::fs_std::FileExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host-build.lock");
        let holder = File::options().create(true).truncate(false).write(true).open(&path).unwrap();
        FileExt::try_lock_exclusive(&holder).unwrap();
        std::fs::write(&path, "pid 1 · formigueiro gate").unwrap();
        let env = RealEnv::new(SentinelaConfig {
            build_lock: sentinela_config::BuildLockConfig {
                enabled: true,
                path: path.to_string_lossy().into_owned(),
                ..sentinela_config::BuildLockConfig::default()
            },
            ..SentinelaConfig::default()
        });
        let mut said = Vec::new();
        let bounded = env.build_guard_waiting(
            std::time::Duration::from_millis(50),
            std::time::Duration::from_millis(10),
            "hand_switch.lock_wait_seconds",
            &mut |m: &str| said.push(m.to_owned()),
        );
        match bounded {
            Err(EnvError::BuildBusy(why)) => {
                assert!(why.contains("formigueiro gate"), "{why}");
                assert!(why.contains("lock_wait_seconds"), "{why}");
            }
            other => panic!("a held lock past the bound is BuildBusy, got {:?}", other.map(|f| f.is_some())),
        }
        assert_eq!(said.len(), 1, "the holder is named once, not per poll: {said:?}");
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(30));
            FileExt::unlock(&holder).unwrap();
        });
        let held = env
            .build_guard_waiting(
                std::time::Duration::from_secs(5),
                std::time::Duration::from_millis(10),
                "hand_switch.lock_wait_seconds",
                &mut |_: &str| {},
            )
            .unwrap()
            .expect("the lock is taken once its holder lets go");
        releaser.join().unwrap();
        assert!(FileExt::try_lock_exclusive(&File::open(&path).unwrap()).is_err(), "and held for the build and switch");
        drop(held);
    }

    #[test]
    fn a_hand_switch_refuses_a_rev_off_the_required_branch() {
        let _fork_free = fork_free();
        let d = tempfile::tempdir().unwrap();
        let remote = d.path().join("remote");
        let state = d.path().join("state");
        std::fs::create_dir_all(&remote).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        git_in(&remote, &["init", "-q"]);
        git_in(&remote, &["commit", "-q", "--no-verify", "--allow-empty", "-m", "on main"]);
        let on_main = Rev::parse(&git_in(&remote, &["rev-parse", "HEAD"])).unwrap();
        git_in(&remote, &["branch", "promoted"]);
        git_in(&remote, &["checkout", "-q", "-b", "side"]);
        git_in(&remote, &["commit", "-q", "--no-verify", "--allow-empty", "-m", "never merged"]);
        let off_main = Rev::parse(&git_in(&remote, &["rev-parse", "HEAD"])).unwrap();
        git_in(&remote, &["checkout", "-q", "main"]);
        let env = RealEnv::new(SentinelaConfig {
            state_dir: state.to_string_lossy().into_owned(),
            rev_probe: sentinela_config::RevProbeConfig {
                git_url: ["file://", &remote.to_string_lossy()].concat(),
                branch: "promoted".to_owned(),
                token_file: None,
            },
            ..SentinelaConfig::default()
        });
        assert_eq!(env.refuse_off_branch(&on_main), Ok(()));
        match env.refuse_off_branch(&off_main) {
            Err(EnvError::HandSwitchRefused(why)) => assert!(why.contains("is not on main"), "{why}"),
            other => panic!("a rev off main is refused, got {other:?}"),
        }
    }

    #[test]
    fn a_plan_is_read_from_kirikaes_json() {
        let hold = parse_plan(
            "{\"action\":\"hold\",\"key\":\"/nix/store/a\",\"until_ms\":65000,\"why\":\"2 failed attempt(s)\"}\n",
        )
        .unwrap();
        assert_eq!(
            hold,
            PlanVerdict::Hold {
                why: "2 failed attempt(s)".to_owned(),
                until_unix_ms: 65_000
            }
        );
        assert_eq!(
            parse_plan("blue: noise\n{\"action\":\"switch\",\"key\":\"/nix/store/b\"}").unwrap(),
            PlanVerdict::Proceed {
                key: Some("/nix/store/b".to_owned())
            }
        );
        assert_eq!(
            parse_plan("{\"action\":\"refuse\",\"key\":null}").unwrap(),
            PlanVerdict::Proceed { key: None }
        );
        assert!(matches!(parse_plan(""), Err(EnvError::PlannerBlind(_))));
        assert!(matches!(parse_plan("{\"why\":\"x\"}"), Err(EnvError::PlannerBlind(_))));
    }

    #[test]
    fn the_planner_is_off_unless_configured_and_names_the_pinned_flake() {
        let env = RealEnv::new(SentinelaConfig::default());
        assert!(!env.cfg.planner.enabled);
        let r = Rev::parse(&"a".repeat(40)).unwrap();
        assert_eq!(env.plan(&r).unwrap(), PlanVerdict::Proceed { key: None });
        let on = RealEnv::new(SentinelaConfig {
            flake_url: "github:pleme-io/nix".to_owned(),
            hostname: "ryn".to_owned(),
            state_dir: "/var/log/pleme-gitops".to_owned(),
            ..SentinelaConfig::default()
        });
        let vars = on.planner_env(Some(&r));
        let get = |k: &str| vars.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone());
        assert_eq!(get("KIRIKAE_FLAKE"), Some(["github:pleme-io/nix/", &"a".repeat(40)].concat()));
        assert_eq!(get("KIRIKAE_HOST"), Some("ryn".to_owned()));
        assert_eq!(get("KIRIKAE_KIND"), Some("darwin".to_owned()));
        assert_eq!(get("KIRIKAE_HISTORY"), Some("/var/log/pleme-gitops/kirikae.jsonl".to_owned()));
        assert_eq!(get("KIRIKAE_BACKOFF_BASE_S"), Some("300".to_owned()));
        assert_eq!(on.planner_env(None).iter().find(|(n, _)| *n == "KIRIKAE_FLAKE"), None);
    }

    #[test]
    fn flake_ref_pins_the_rev() {
        let cfg = SentinelaConfig {
            flake_url: "github:pleme-io/nix".to_owned(),
            hostname: "ryn".to_owned(),
            ..SentinelaConfig::default()
        };
        let env = RealEnv::new(cfg);
        let rev = Rev::parse("0123456789abcdef0123456789abcdef01234567").unwrap();
        assert_eq!(
            env.flake_ref(&rev),
            "github:pleme-io/nix/0123456789abcdef0123456789abcdef01234567#ryn"
        );
    }

    #[test]
    fn rebuild_cwd_is_the_state_dir_never_the_inherited_root() {
        // `darwin-rebuild build` writes a `./result` symlink into its cwd,
        // and a launchd daemon inherits cwd `/`, which is read-only on
        // macOS. The rebuild therefore has to be anchored to a directory we
        // know is writable — the state dir we already own.
        //
        // HONEST SCOPE: this pins the helper, not the `Command` wiring.
        // Deleting the `cmd.current_dir(...)` call in `run_rebuild`
        // would still pass, because a `Command`'s cwd is not observable
        // without spawning `darwin-rebuild` for real. Tier: only-mitigated.
        let cfg = SentinelaConfig {
            state_dir: "/var/log/pleme-gitops".to_owned(),
            ..SentinelaConfig::default()
        };
        let env = RealEnv::new(cfg);
        assert_eq!(env.rebuild_cwd(), Path::new("/var/log/pleme-gitops"));
        assert_ne!(
            env.rebuild_cwd(),
            Path::new("/"),
            "cwd `/` is the read-only system volume — the bug this guards"
        );
    }

    // ── the machine-wide rebuild lock ────────────────────────────────

    #[test]
    fn the_rebuild_lock_path_is_the_same_absolute_path_fleet_uses() {
        // THE coordination contract. Sentinela's switch serializes against
        // an operator `fleet rebuild` ONLY if both open the same file.
        // Fleet's constant is `/tmp/fleet-rebuild.lock` — absolute and
        // machine-wide, because macOS's per-user `$TMPDIR` makes
        // `temp_dir()` serialize nothing (the ryn 2026-08-02 lesson). If
        // either side drifts from this string, the activation race the lock
        // exists to close silently returns. Pinned verbatim, not
        // constructed.
        assert_eq!(REBUILD_LOCK_PATH, "/tmp/fleet-rebuild.lock");
    }

    #[test]
    fn a_held_lock_reports_its_holder() {
        let _fork_free = fork_free();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        let _first = acquire_switch_lock(&path).expect("first acquisition");
        let err = acquire_switch_lock(&path).expect_err("a held lock must defer");
        let expected = format!("pid {} · sentinela · since ", std::process::id());
        assert!(
            matches!(&err, EnvError::SwitchBusy(who) if who.starts_with(&expected)),
            "the holder stamp written by the first acquisition must be read back: {err}"
        );
    }

    #[test]
    fn an_uncontended_lock_is_acquired_and_released_on_drop() {
        let _fork_free = fork_free();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        {
            let _g = acquire_switch_lock(&path).expect("first acquisition");
            assert!(
                acquire_switch_lock(&path).is_err(),
                "the lock must be held while the guard is alive"
            );
        }
        acquire_switch_lock(&path).expect("the lock must release when the guard drops");
    }

    #[test]
    fn the_lock_file_is_group_and_other_writable() {
        let _fork_free = fork_free();
        // Cross-user flock needs a 0666 file: the daemon (root) and the
        // operator both create it, and whoever comes second must still be
        // able to open it for WRITE to take the exclusive flock.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        let _g = acquire_switch_lock(&path).expect("acquire");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o666,
            "a default 0644 would hand the creator a monopoly"
        );
    }

    // ── exec_err: the structural/transient split ────────────────────────
    //
    // These are the regression tests for the rio 2026-08-05 measurement: a
    // missing binary and an unreachable remote were the SAME variant, so
    // the daemon retried an unsatisfiable condition forever while every
    // liveness surface read healthy.

    #[test]
    fn exec_err_maps_enoent_to_tool_missing() {
        let e = std::io::Error::from(std::io::ErrorKind::NotFound);
        let got = exec_err("git", &e, EnvError::ProbeFailed);
        assert_eq!(
            got,
            EnvError::ToolMissing {
                tool: "git".to_owned()
            },
            "ENOENT on exec means the BINARY is absent — a structural fault \
             no retry can clear. Collapsing it into ProbeFailed is what cost \
             a live diagnosis on rio."
        );
    }

    #[test]
    fn exec_err_keeps_the_callers_variant_for_every_other_io_error() {
        // A refused connection is transient and belongs to the caller's own
        // variant — the split must be narrow, or it would relabel ordinary
        // network failures as a broken installation.
        let e = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        match exec_err("git", &e, EnvError::ProbeFailed) {
            EnvError::ProbeFailed(msg) => assert!(!msg.is_empty()),
            other => panic!("transient io error must stay ProbeFailed, got {other:?}"),
        }
    }

    #[test]
    fn exec_err_preserves_the_ancestry_variant_too() {
        // Same classifier, different caller: the fallback is the caller's,
        // so the ancestry sites keep failing closed as AncestryFailed.
        let e = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        match exec_err("git", &e, EnvError::AncestryFailed) {
            EnvError::AncestryFailed(_) => {}
            other => panic!("expected AncestryFailed, got {other:?}"),
        }
        let enoent = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert_eq!(
            exec_err("git", &enoent, EnvError::AncestryFailed),
            EnvError::ToolMissing {
                tool: "git".to_owned()
            },
            "ENOENT outranks the caller's variant at EVERY site"
        );
    }

    // ── the rebuild argv: the tool owns its own shape ───────────────────

    #[test]
    fn rebuild_argv_puts_the_verb_first_for_the_nix_tools() {
        use sentinela_config::RebuildTool;
        let argv = rebuild_argv(
            RebuildTool::DarwinRebuild,
            "switch",
            "github:o/r/abc#h",
            &[],
        );
        assert_eq!(argv, ["switch", "--flake", "github:o/r/abc#h"]);
        let argv = rebuild_argv(RebuildTool::NixosRebuild, "build", "github:o/r/abc#h", &[]);
        assert_eq!(argv, ["build", "--flake", "github:o/r/abc#h"]);
    }

    #[test]
    fn rebuild_argv_prefixes_suis_subcommand_path_before_the_verb() {
        // `sui` is a multi-command CLI: the verb is at `sui system rebuild
        // <verb>`, not argv[1]. If the prefix is dropped, sui parses `switch`
        // as a top-level subcommand and exits on an unknown command — which
        // this daemon would have recorded as a switch FAILURE, forever.
        use sentinela_config::RebuildTool;
        let argv = rebuild_argv(RebuildTool::Sui, "switch", "/srv/nix/abc#h", &[]);
        assert_eq!(
            argv,
            ["system", "rebuild", "switch", "--flake", "/srv/nix/abc#h"]
        );
    }

    #[test]
    fn rebuild_argv_keeps_extra_args_last_for_every_tool() {
        // Position is load-bearing: `extra_rebuild_args` are pass-through
        // flags for the underlying tool and must not land between the
        // subcommand path and the verb.
        use sentinela_config::RebuildTool;
        let extra = vec!["--option".to_owned(), "foo".to_owned()];
        assert_eq!(
            rebuild_argv(RebuildTool::DarwinRebuild, "build", "r#h", &extra),
            ["build", "--flake", "r#h", "--option", "foo"]
        );
        assert_eq!(
            rebuild_argv(RebuildTool::Sui, "build", "r#h", &extra),
            [
                "system", "rebuild", "build", "--flake", "r#h", "--option", "foo"
            ]
        );
    }

    #[test]
    fn the_evaluation_apart_asks_for_what_the_tool_builds_with_its_nix_options_only() {
        use sentinela_config::RebuildTool;
        let extra = ["-L", "--option", "min-free", "5", "--fast"].map(str::to_owned);
        let features = "--extra-experimental-features";
        assert_eq!(
            evaluation_argv(RebuildTool::DarwinRebuild, "github:o/r/abc#h", &extra).unwrap(),
            [
                features,
                "nix-command flakes",
                "path-info",
                "--derivation",
                "--option",
                "min-free",
                "5",
                "github:o/r/abc#darwinConfigurations.h.system"
            ]
        );
        assert_eq!(
            evaluation_argv(RebuildTool::NixosRebuild, "r#h", &[]).unwrap().last().unwrap(),
            "r#nixosConfigurations.h.config.system.build.toplevel"
        );
        assert_eq!(evaluation_argv(RebuildTool::Sui, "r#h", &[]), None);
    }

    #[test]
    fn the_last_evaluation_is_kept_from_a_collection() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("evaluation");
        let keep_evaluation = |root: &Path, merged: &str| {
            let ran = std::process::Output {
                status: std::process::ExitStatus::default(),
                stdout: Vec::new(),
                stderr: merged.as_bytes().to_vec(),
            };
            keep_evaluation(root, &ran)
        };
        keep_evaluation(&root, "/nix/store/a-system.drv\n").unwrap();
        keep_evaluation(&root, "these derivations will be built:\n  /nix/store/c-part.drv\n/nix/store/b-system.drv\n").unwrap();
        assert_eq!(std::fs::read_link(&root).unwrap(), Path::new("/nix/store/b-system.drv"));
        assert!(keep_evaluation(&root, "\n").is_err());
        assert_eq!(std::fs::read_link(&root).unwrap(), Path::new("/nix/store/b-system.drv"));
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 1);
    }

    #[test]
    fn an_evaluation_apart_is_off_at_zero() {
        let d = tempfile::tempdir().unwrap();
        let env = RealEnv::new(SentinelaConfig {
            state_dir: d.path().to_string_lossy().into_owned(),
            evaluate_apart_seconds: 0,
            ..SentinelaConfig::default()
        });
        env.evaluate_apart("r#h");
        assert!(!env.rebuild_capture_path("evaluate").exists());
    }

    // ── the rebuild site's structural/transient split ───────────────────

    // NOTE: the companion test proving tsunagu really surfaces a failed spawn
    // as `ErrorKind::NotFound` lives in `tests/bounded_run_enoent.rs`, NOT
    // here. It has to actually attempt a spawn, and a fork inside this test
    // binary transiently leaks the `flock` held by the lock tests above into
    // the child — measured 2026-08-05: 19 failures in 25 runs of
    // `an_uncontended_lock_is_acquired_and_released_on_drop`. Cargo runs test
    // binaries serially, so a separate integration binary removes the
    // interference without weakening either assertion.

    #[test]
    fn a_missing_rebuild_tool_is_tool_missing_not_a_build_failure() {
        // The regression test for the hole `exec_err` left open: it was
        // applied to the four `git` sites and not to the rebuild site, so an
        // absent `nixos-rebuild` was retried on the cooldown cadence forever
        // and read, in the receipt chain, exactly like a red HEAD.
        //
        // HONEST SCOPE (same tier as `rebuild_cwd_is_the_state_dir_…`): this
        // pins the CLASSIFIER, not the wiring. Deleting the `exec_err` call in
        // `run_rebuild` would still pass, because reaching it needs a real
        // spawn of an absent rebuild binary, and every `RebuildTool::binary()`
        // is an absolute path that either does not exist on this platform
        // (unstable to assert) or is a tool that must never be executed from a
        // test. Tier: only-mitigated.
        let enoent = std::io::Error::from(std::io::ErrorKind::NotFound);
        for verb in ["build", "switch"] {
            assert_eq!(
                exec_err("/run/current-system/sw/bin/nixos-rebuild", &enoent, |m| {
                    RealEnv::rebuild_err(verb, m)
                }),
                EnvError::ToolMissing {
                    tool: "/run/current-system/sw/bin/nixos-rebuild".to_owned()
                },
                "an absent rebuild tool is structural at EVERY verb"
            );
        }
    }

    #[test]
    fn a_build_stopped_by_a_signal_is_interrupted_and_a_red_build_is_still_failed() {
        use sentinela_core::Interruption;
        assert_eq!(interruption_of(None, ""), Some(Interruption::Signal));
        assert_eq!(interruption_of(Some(143), "x"), Some(Interruption::Signal));
        assert_eq!(interruption_of(Some(130), "x"), Some(Interruption::Signal));
        assert_eq!(
            interruption_of(Some(1), "jiff> 0 0 0\nerror: interrupted by the user"),
            Some(Interruption::Signal)
        );
        assert_eq!(interruption_of(Some(1), "error: Cannot build 'x.drv'."), None);
        assert_eq!(
            build_failure(Some(1), "error: interrupted by the user".into()),
            EnvError::BuildInterrupted {
                cause: Interruption::Signal,
                detail: "error: interrupted by the user".into()
            }
        );
        assert_eq!(
            build_failure(Some(1), "error: builder failed".into()),
            EnvError::BuildFailed("error: builder failed".into())
        );
    }

    #[test]
    fn the_build_budget_is_the_deadline_the_daemon_kills_at_plus_one_poll() {
        assert_eq!(build_budget(14_400, 60), Some(14_460));
        assert_eq!(build_budget(1800, 0), Some(1801));
        assert_eq!(build_budget(0, 60), None);
    }

    #[test]
    fn a_build_with_no_store_progress_past_the_bound_is_killed_as_stalled() {
        let bound = std::time::Duration::from_secs(100);
        let s = |n| std::time::Duration::from_secs(n);
        let t0 = Some(UNIX_EPOCH + s(1));
        let t1 = Some(UNIX_EPOCH + s(2));
        let mut w = StallWatch::new(bound);
        assert_eq!(w.observe(s(0), t0), PollAction::Continue);
        assert_eq!(w.observe(s(99), t0), PollAction::Continue);
        assert_eq!(w.observe(s(99), t1), PollAction::Continue, "progress resets the clock");
        assert_eq!(w.observe(s(198), t1), PollAction::Continue);
        match w.observe(s(199), t1) {
            PollAction::KillGroup(why) => assert!(why.contains(STALL_MARKER), "{why}"),
            PollAction::Continue => panic!("a store that stopped moving for the bound is a stall"),
        }

        let mut blind = StallWatch::new(bound);
        for n in [0, 100, 1000, 10_000] {
            assert_eq!(blind.observe(s(n), None), PollAction::Continue, "an unreadable store never kills");
        }

        let killed = std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            ["run ", tsunagu::exec::OBSERVER_MARKER, " ", STALL_MARKER, " 100s\ncurl 0 0 0"].concat(),
        );
        assert!(matches!(
            stalled_build("build", &killed),
            Some(EnvError::BuildInterrupted { cause: sentinela_core::Interruption::Stalled, .. })
        ));
        assert_eq!(stalled_build("switch", &killed), None);
        let deadline = std::io::Error::new(std::io::ErrorKind::TimedOut, "run timed out after 5400s");
        assert_eq!(stalled_build("build", &deadline), None, "the deadline stays a failure");
    }

    #[test]
    fn a_rebuild_that_blew_its_deadline_stays_a_build_or_switch_failure() {
        // The split must be NARROW. `OnTimeout` returns `ErrorKind::TimedOut`
        // through the same `Result`, and a hang must keep feeding the cooldown
        // + `land_last_good_after_failures` machinery — relabelling it a broken
        // installation would disable both starvation escapes.
        let timed_out = std::io::Error::from(std::io::ErrorKind::TimedOut);
        match exec_err(
            "/run/current-system/sw/bin/darwin-rebuild",
            &timed_out,
            |m| RealEnv::rebuild_err("build", m),
        ) {
            EnvError::BuildFailed(_) => {}
            other => panic!("a timeout must stay BuildFailed, got {other:?}"),
        }
        match exec_err(
            "/run/current-system/sw/bin/darwin-rebuild",
            &timed_out,
            |m| RealEnv::rebuild_err("switch", m),
        ) {
            EnvError::SwitchFailed(_) => {}
            other => panic!("a timeout must stay SwitchFailed, got {other:?}"),
        }
    }

    #[test]
    fn tool_missing_names_the_binary_in_its_message() {
        // The whole point is legibility in a log; an opaque message would
        // reproduce the original defect with a new variant name.
        let msg = EnvError::ToolMissing {
            tool: "git".to_owned(),
        }
        .to_string();
        assert!(msg.contains("git"), "message must name the tool: {msg}");
    }

    // ── receipts.yaml migration: the edge is "an existing chain still loads"
    //
    // The chain is hash-linked and drives behaviour (streaks feed the
    // starvation escapes), so a rename that orphans it is worse than the
    // misleading filename it fixes.

    /// Serializes the tests that `flock` against the tests that `fork`.
    ///
    /// ── ★ THE MECHANISM, WHICH THIS REPO ALREADY KNEW ─────────────────────
    /// `flock(2)` is held by the OPEN FILE DESCRIPTION, and a forked child
    /// transiently inherits every descriptor between `fork` and `exec`. So a
    /// test that spawns a real subprocess keeps another test's lock alive past
    /// its guard's `Drop`, and the re-acquisition fails with `EWOULDBLOCK`.
    ///
    /// `tests/bounded_run_enoent.rs` exists as a separate binary for exactly
    /// this reason and documents it in its header (measured on cid
    /// 2026-08-05: 0 failures in 25 runs → 19 in 25 when that test lived
    /// here). Two spawning tests were added to this module afterwards and
    /// missed the lesson. Re-measured 2026-08-17, n=65: lock tests alone
    /// 0/15; lock tests + these two 9/15; everything except these two 0/15 —
    /// necessary and sufficient.
    ///
    /// TIER: this is a MITIGATION, not the isolation the header of
    /// `bounded_run_enoent.rs` calls genuine. The real fix is a `[lib]`
    /// target so these two can move into their own test binary, where cargo's
    /// serial execution isolates them for free. This crate is `[[bin]]`-only
    /// today, so that is a refactor rather than a move.
    /// `pending-fork-isolation: sentinela needs a lib target`
    static FORK_FREE: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Take [`FORK_FREE`], surviving a poisoned mutex — a panic in one test
    /// must not cascade into unrelated failures in the others.
    pub fn fork_free() -> std::sync::MutexGuard<'static, ()> {
        FORK_FREE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn tool(name: &str) -> String {
        std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
            .unwrap_or_default()
            .into_iter()
            .chain(["/usr/bin", "/bin"].map(std::path::PathBuf::from))
            .map(|dir| dir.join(name))
            .find(|p| p.is_file())
            .unwrap_or_else(|| panic!("{name} is on neither PATH nor /usr/bin nor /bin"))
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn the_sui_mode_selects_the_driver() {
        let with = |tool: sentinela_config::RebuildTool, mode: sentinela_config::SuiMode| {
            RealEnv::new(SentinelaConfig {
                rebuild_tool: tool,
                sui: sentinela_config::SuiConfig {
                    mode,
                    ..sentinela_config::SuiConfig::default()
                },
                ..SentinelaConfig::default()
            })
        };
        let sub = with(sentinela_config::RebuildTool::Sui, sentinela_config::SuiMode::Subprocess);
        assert_eq!(sub.driver().map(|d| d.name()).ok(), Some("shell"));
        let nix = with(sentinela_config::RebuildTool::NixosRebuild, sentinela_config::SuiMode::Embedded);
        assert_eq!(nix.driver().map(|d| d.name()).ok(), Some("shell"));
        let emb = with(sentinela_config::RebuildTool::Sui, sentinela_config::SuiMode::Embedded);
        if cfg!(feature = "sui-driver") {
            assert_eq!(emb.driver().map(|d| d.name()).ok(), Some("sui"));
        } else {
            assert!(matches!(emb.driver().map(|d| d.name()), Err(EnvError::ToolMissing { .. })));
        }
    }

    fn git_in(dir: &std::path::Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args([
                "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false",
                "-c", "init.defaultBranch=main", "-c", "core.hooksPath=/dev/null",
            ])
            .args(args)
            .output()
            .expect("git runs");
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    #[test]
    fn ancestry_is_answerable_for_a_rev_off_the_tracked_branch() {
        let _fork_free = fork_free();
        let d = tempfile::tempdir().unwrap();
        let remote = d.path().join("remote");
        let state = d.path().join("state");
        std::fs::create_dir_all(&remote).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        git_in(&remote, &["init", "-q"]);
        git_in(&remote, &["commit", "-q", "--no-verify", "--allow-empty", "-m", "promoted tip"]);
        let a = Rev::parse(&git_in(&remote, &["rev-parse", "HEAD"])).unwrap();
        git_in(&remote, &["branch", "promoted"]);
        let env = RealEnv::new(SentinelaConfig {
            state_dir: state.to_string_lossy().into_owned(),
            rev_probe: sentinela_config::RevProbeConfig {
                git_url: ["file://", &remote.to_string_lossy()].concat(),
                branch: "promoted".to_owned(),
                token_file: None,
            },
            ..SentinelaConfig::default()
        });
        assert_eq!(env.is_ancestor(&a, &a), Ok(true), "setup: the mirror exists");

        git_in(&remote, &["commit", "-q", "--no-verify", "--allow-empty", "-m", "main moves past promoted"]);
        let b = Rev::parse(&git_in(&remote, &["rev-parse", "HEAD"])).unwrap();
        assert_eq!(
            env.is_ancestor(&a, &b),
            Ok(true),
            "the tracked branch is behind a rev activated from main"
        );
        assert_eq!(env.is_ancestor(&b, &a), Ok(false));
    }

    fn mirrored(max: usize) -> (tempfile::TempDir, RealEnv, std::path::PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let remote = d.path().join("remote");
        let state = d.path().join("state");
        std::fs::create_dir_all(&remote).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        git_in(&remote, &["init", "-q", "-b", "main"]);
        git_in(&remote, &["commit", "-q", "--no-verify", "--allow-empty", "-m", "first"]);
        let env = RealEnv::new(SentinelaConfig {
            state_dir: state.to_string_lossy().into_owned(),
            mirror_max_pack_files: max,
            rev_probe: sentinela_config::RevProbeConfig {
                git_url: ["file://", &remote.to_string_lossy()].concat(),
                branch: "main".to_owned(),
                token_file: None,
            },
            ..SentinelaConfig::default()
        });
        let mirror = env.sync_mirror().expect("the first clone");
        (d, env, mirror)
    }

    #[test]
    fn changed_paths_names_both_sides_of_a_move_and_refuses_an_unknown_revision() {
        let _fork_free = fork_free();
        let (d, env, _mirror) = mirrored(300);
        let remote = d.path().join("remote");
        let commit = |said: &str| {
            git_in(&remote, &["add", "-A"]);
            git_in(&remote, &["commit", "-q", "--no-verify", "-m", said]);
            Rev::parse(&git_in(&remote, &["rev-parse", "HEAD"])).unwrap()
        };
        std::fs::create_dir_all(remote.join("docs")).unwrap();
        std::fs::write(remote.join("flake.nix"), "{ }").unwrap();
        let a = commit("a machine");
        std::fs::write(remote.join("docs/caf\u{e9} b.md"), "text").unwrap();
        let b = commit("a page");
        std::fs::rename(remote.join("flake.nix"), remote.join("docs/flake.nix")).unwrap();
        let c = commit("the machine moves into docs");
        assert_eq!(env.changed_paths(&a, &b), Ok(vec!["docs/caf\u{e9} b.md".to_owned()]));
        assert_eq!(
            env.changed_paths(&b, &c),
            Ok(vec!["docs/flake.nix".to_owned(), "flake.nix".to_owned()]),
        );
        let gone = Rev::parse(&"0".repeat(39).as_str().chars().chain(['1']).collect::<String>()).unwrap();
        assert!(matches!(env.changed_paths(&gone, &c), Err(EnvError::DiffFailed(_))));
    }

    #[test]
    fn a_mirror_with_too_many_files_is_cloned_anew_and_zero_lets_it_grow() {
        let _fork_free = fork_free();
        for (max, kept) in [(20, false), (0, true)] {
            let (_d, env, mirror) = mirrored(max);
            let pack = mirror.join("objects/pack");
            for n in 0..30 {
                std::fs::write(pack.join(format!(".tmp-{n}-pack-dead.pack")), "x").unwrap();
            }
            env.sync_mirror().expect("a mirror that still answers");
            assert_eq!(pack.join(".tmp-0-pack-dead.pack").exists(), kept, "max={max}");
        }
    }

    #[test]
    fn a_fetch_into_the_mirror_starts_no_upkeep_and_leaves_no_loose_object() {
        let _fork_free = fork_free();
        let (d, env, mirror) = mirrored(300);
        let remote = d.path().join("remote");
        git_in(&mirror, &["config", "gc.auto", "1"]);
        git_in(&mirror, &["config", "gc.autoPackLimit", "1"]);
        git_in(&mirror, &["config", "gc.autoDetach", "false"]);
        git_in(&mirror, &["config", "maintenance.autoDetach", "false"]);
        for n in 0..4 {
            let said = format!("next {n}");
            git_in(&remote, &["commit", "-q", "--no-verify", "--allow-empty", "-m", &said]);
            env.sync_mirror().expect("a fetch");
        }
        let packs = std::fs::read_dir(mirror.join("objects/pack"))
            .unwrap()
            .filter(|e| e.as_ref().unwrap().path().extension().is_some_and(|x| x == "pack"))
            .count();
        assert!(packs >= 4, "git repacked the mirror by itself: {packs} pack(s) left");
        let counted = git_in(&mirror, &["count-objects"]);
        assert!(counted.starts_with("0 objects"), "loose objects are not counted by the bound: {counted}");
    }

    fn env_with_state(dir: &std::path::Path) -> RealEnv {
        RealEnv::new(SentinelaConfig {
            state_dir: dir.to_string_lossy().into_owned(),
            ..SentinelaConfig::default()
        })
    }

    #[test]
    fn a_switch_whose_failed_units_do_not_count_has_switched() {
        let _fork_free = fork_free();
        let dir = std::env::temp_dir().join(format!("sentinela-verdict-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let says = |units: &str| RollbackStep {
            argv: vec![
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                [
                    "echo 'activating the configuration...' >&2; echo 'warning: the following units failed: ",
                    units,
                    "' >&2; exit 4",
                ]
                .concat(),
            ],
            env: Vec::new(),
        };
        let switch = |ignored: &[&str], units: &str| {
            let mut env = env_with_state(&dir);
            env.cfg.switch_ignores_units = ignored.iter().map(|u| (*u).to_owned()).collect();
            env.run_activation(&[says(units)], "switch", EnvError::SwitchFailed)
        };
        assert!(switch(&["a.service", "b.service"], "a.service, b.service").is_ok());
        for (ignored, units) in [(&[][..], "a.service"), (&["a.service"][..], "a.service, b.service")] {
            match switch(ignored, units) {
                Err(EnvError::SwitchFailed(said)) => assert!(said.contains(units), "{said}"),
                other => panic!("{units} must fail the switch, got {other:?}"),
            }
        }
    }

    /// The regression this bounding pass nearly SHIPPED.
    ///
    /// `run_git` routes every git call through `BoundedRun`, whose DEFAULT
    /// capture is merged — it returns the merged tail in `Output::stderr`
    /// and leaves `stdout` **empty**. `probe_head` parses `out.stdout` for
    /// the `ls-remote` line, so the default mode would have made every
    /// probe return "no head" while every call still reported success: a
    /// silent, total loss of convergence with a green build.
    ///
    /// So `separate_streams()` is load-bearing, and this test pins it by
    /// running a real command with known stdout.
    ///
    /// RED-RUN RECEIPT (2026-08-07): dropping `.separate_streams()` from
    /// `run_git` turns this red with an empty stdout, which is exactly the
    /// silent breakage described above, made loud.
    #[test]
    fn run_git_keeps_stdout_separate_or_probe_head_reads_nothing() {
        let _fork_free = fork_free();
        let d = tempfile::tempdir().unwrap();
        let env = env_with_state(d.path());

        // `git --version` is the cheapest git invocation that writes a
        // known, non-empty line to stdout and nothing to stderr.
        let out = env
            .run_git(
                {
                    let mut c = std::process::Command::new("git");
                    c.arg("--version");
                    c
                },
                EnvError::ProbeFailed,
            )
            .expect("git --version must run");

        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("git version"),
            "stdout must survive the bound — probe_head parses it. got stdout={stdout:?}, \
             stderr={:?}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// `0` disables the git bound, matching `build_timeout_seconds` /
    /// `switch_timeout_seconds`, so an operator can restore the
    /// pre-bound behaviour without editing code (★★ MODULARIZE, DON'T
    /// DELETE). Proven by running with the bound off rather than by
    /// reading the branch.
    #[test]
    fn run_git_runs_git_in_its_own_group_so_a_timeout_kills_the_whole_tree() {
        let _fork_free = fork_free();
        let d = tempfile::tempdir().unwrap();
        let env = env_with_state(d.path());
        let ps = tool("ps");
        let pgid_of = |pid: &str| {
            let o = std::process::Command::new(&ps)
                .args(["-o", "pgid=", "-p", pid])
                .output()
                .unwrap();
            String::from_utf8_lossy(&o.stdout).trim().to_owned()
        };
        let ours = pgid_of(&std::process::id().to_string());
        let out = env
            .run_git(
                {
                    let mut c = std::process::Command::new("/bin/sh");
                    c.args(["-c", &format!("{ps} -o pgid= -p $$")]);
                    c
                },
                EnvError::ProbeFailed,
            )
            .expect("the probe must run");
        let theirs = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        assert!(!theirs.is_empty() && !ours.is_empty());
        assert_ne!(theirs, ours, "git must not share the daemon's group");
    }

    #[test]
    fn git_timeout_zero_disables_the_bound() {
        let _fork_free = fork_free();
        let d = tempfile::tempdir().unwrap();
        let env = RealEnv::new(SentinelaConfig {
            state_dir: d.path().to_string_lossy().into_owned(),
            git_timeout_seconds: 0,
            ..SentinelaConfig::default()
        });
        let out = env
            .run_git(
                {
                    let mut c = std::process::Command::new("git");
                    c.arg("--version");
                    c
                },
                EnvError::ProbeFailed,
            )
            .expect("the unbounded path must still run the command");
        assert!(String::from_utf8_lossy(&out.stdout).contains("git version"));
    }

    #[test]
    fn the_canonical_receipt_path_is_yaml_because_the_bytes_are_yaml() {
        let d = tempfile::tempdir().unwrap();
        let env = env_with_state(d.path());
        assert!(
            env.receipts_path().ends_with("receipts.yaml"),
            "persist_chain serialises with serde_yaml; the name must say so"
        );
    }

    #[test]
    fn a_legacy_receipts_json_chain_still_loads() {
        // THE regression: a node upgrading across the rename keeps its chain.
        // The fixture is the real on-disk shape measured on cid 2026-08-05.
        let d = tempfile::tempdir().unwrap();
        let env = env_with_state(d.path());
        std::fs::write(
            env.legacy_receipts_path(),
            "- seq: 0\n  rev: cd136f04e14ea67bae9b53491099c63b88a1d3f6\n  \
             outcome:\n    kind: deferred\n    newer: \
             a891200b72fdef64117de281a232bca0105789c3\n  at_unix_ms: \
             1785645747419\n  prev_hash: null\n",
        )
        .unwrap();
        let chain = env.load_chain().expect("legacy chain must parse");
        assert!(
            !chain.is_empty(),
            "an orphaned chain reads as `never deployed`, which resets the \
             failure/deferral streaks the escapes count on — behaviour, not \
             just history"
        );
    }

    #[test]
    fn the_canonical_path_wins_when_both_exist() {
        let d = tempfile::tempdir().unwrap();
        let env = env_with_state(d.path());
        std::fs::write(env.legacy_receipts_path(), "[]\n").unwrap();
        std::fs::write(
            env.receipts_path(),
            "- seq: 7\n  rev: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n  \
             outcome:\n    kind: deferred\n    newer: \
             bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n  at_unix_ms: 1\n  \
             prev_hash: null\n",
        )
        .unwrap();
        let chain = env.load_chain().expect("parses");
        assert!(
            !chain.is_empty(),
            "the migrated file is authoritative once written; the legacy copy \
             is left on disk for the operator, never re-read over the new one"
        );
    }

    /// The rollback re-activates from the RESTORED generation's own tools,
    /// pinned to its exact number — never `/run/current-system`, which is
    /// the generation that just failed.
    #[test]
    fn rollback_steps_use_the_restored_generations_own_tools() {
        let argvs = |p, g| -> Vec<Vec<String>> {
            rollback_steps(p, g).into_iter().map(|s| s.argv).collect()
        };
        assert_eq!(
            argvs(ActivationPlatform::Darwin, Generation(1710)),
            vec![vec![
                "/nix/var/nix/profiles/system-1710-link/sw/bin/darwin-rebuild".to_owned(),
                "--switch-generation".to_owned(),
                "1710".to_owned(),
            ]]
        );
        assert_eq!(
            argvs(ActivationPlatform::Nixos, Generation(88)),
            vec![
                vec![
                    "/nix/var/nix/profiles/system-88-link/sw/bin/nix-env".to_owned(),
                    "-p".to_owned(),
                    "/nix/var/nix/profiles/system".to_owned(),
                    "--switch-generation".to_owned(),
                    "88".to_owned(),
                ],
                vec![
                    "/nix/var/nix/profiles/system-88-link/bin/switch-to-configuration".to_owned(),
                    "switch".to_owned(),
                ],
            ]
        );
        for argvs in [
            argvs(ActivationPlatform::Darwin, Generation(3)),
            argvs(ActivationPlatform::Nixos, Generation(3)),
        ] {
            for argv in argvs {
                assert!(!argv[0].starts_with("/run/current-system"), "{argv:?}");
            }
        }
    }

    #[test]
    fn a_store_path_switch_sets_the_profile_to_the_path_then_activates_it_with_its_checks() {
        let path = StorePath::parse(
            "/nix/store/qrlp7654nqjjfirjc7rvhjh2idlnwlly-nixos-system-rio-25.11.20260630.b6018f8",
        )
        .unwrap();
        let top = path.as_str().to_owned();
        let nixos = path_switch_steps(ActivationPlatform::Nixos, &path);
        assert_eq!(
            nixos.iter().map(|s| s.argv.clone()).collect::<Vec<_>>(),
            vec![
                vec![
                    [top.as_str(), "/sw/bin/nix-env"].concat(),
                    "-p".to_owned(),
                    "/nix/var/nix/profiles/system".to_owned(),
                    "--set".to_owned(),
                    top.clone(),
                ],
                vec![[top.as_str(), "/bin/switch-to-configuration"].concat(), "switch".to_owned()],
            ]
        );
        assert!(nixos.iter().all(|s| s.env.is_empty()));
        let darwin = path_switch_steps(ActivationPlatform::Darwin, &path);
        assert_eq!(darwin[1].argv, vec![[top.as_str(), "/activate"].concat()]);
    }

    #[test]
    fn the_flake_source_never_reads_a_manifest_and_a_store_path_source_falls_back_to_the_flake() {
        let path = StorePath::parse(
            "/nix/store/qrlp7654nqjjfirjc7rvhjh2idlnwlly-nixos-system-rio-25.11.20260630.b6018f8",
        )
        .unwrap();
        assert_eq!(
            deploy_target(&DeploySourceConfig::Flake, |_| panic!("the flake source read a manifest")),
            DeployTarget::Flake { fallback: None }
        );
        let source = DeploySourceConfig::StorePath { manifest_ref: "refs/notes/promoted-paths".to_owned() };
        let mut asked = String::new();
        assert_eq!(
            deploy_target(&source, |r| {
                if let PathSource::Manifest(m) = r {
                    asked = m.to_owned();
                }
                Ok(path.clone())
            }),
            DeployTarget::StorePath(path.clone())
        );
        assert_eq!(asked, "refs/notes/promoted-paths");
        for why in [
            PathRefusal::NoManifest("c".repeat(40)),
            PathRefusal::RevMismatch { wanted: "a".repeat(40), found: "b".repeat(40) },
            PathRefusal::NoEntry { rev: "a".repeat(40), node: "rio".to_owned() },
            PathRefusal::Unrealisable { path: path.as_str().to_owned(), why: "no substituter".to_owned() },
        ] {
            assert_eq!(
                deploy_target(&source, |_| Err(why.clone())),
                DeployTarget::Flake { fallback: Some(why) }
            );
        }
    }

    #[test]
    fn an_armed_source_waits_and_never_falls_back_to_the_flake() {
        let path = StorePath::parse(
            "/nix/store/qrlp7654nqjjfirjc7rvhjh2idlnwlly-nixos-system-rio-25.11.20260630.b6018f8",
        )
        .unwrap();
        let source = DeploySourceConfig::Armed { file: "/run/x/armed".to_owned() };
        assert_eq!(
            deploy_target(&source, |s| {
                assert_eq!(s, PathSource::Armed("/run/x/armed"));
                Ok(path.clone())
            }),
            DeployTarget::StorePath(path.clone())
        );
        for why in [
            PathRefusal::NothingArmed,
            PathRefusal::RevMismatch { wanted: "a".repeat(40), found: "b".repeat(40) },
            PathRefusal::Unreadable("x".to_owned()),
        ] {
            assert_eq!(deploy_target(&source, |_| Err(why.clone())), DeployTarget::Held(why));
        }
    }

    #[test]
    fn a_file_that_is_not_there_means_nothing_is_armed() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("armed");
        assert_eq!(read_armed(&file), Err(PathRefusal::NothingArmed));
        std::fs::write(&file, "").unwrap();
        assert_eq!(read_armed(&file), Err(PathRefusal::NothingArmed));
        assert!(matches!(read_armed(dir.path()), Err(PathRefusal::Unreadable(_))));
        let top = "/nix/store/qrlp7654nqjjfirjc7rvhjh2idlnwlly-nixos-system-rio-25.11";
        std::fs::write(&file, [top, "\n", &"a".repeat(40), "\n"].concat()).unwrap();
        assert_eq!(read_armed(&file).unwrap().path.as_str(), top);
    }

    /// A NixOS rollback's activation skips the pre-switch checks.
    ///
    /// Measured on plo, 2026-09-30: `system.preSwitchChecks` carries an
    /// engenho restart gate that HOLDS any switch changing engenho-daemon's
    /// unit. A rollback out of a bad engenho bump changes that unit back, so
    /// the gate would refuse the one switch that restores the house, and the
    /// loop would sit in `rollbackFailed` on the broken generation. The
    /// generation being restored already ran on this machine; its checks
    /// guarded the forward move that installed it.
    #[test]
    fn a_nixos_rollback_skips_the_pre_switch_checks_and_only_that_step() {
        let steps = rollback_steps(ActivationPlatform::Nixos, Generation(88));
        let activation = steps.last().expect("an activation step");
        assert_eq!(
            activation.env,
            vec![("NIXOS_NO_CHECK".to_owned(), "1".to_owned())],
            "the switch-to-configuration step must carry NIXOS_NO_CHECK=1"
        );
        assert!(steps[0].env.is_empty(), "the profile flip needs no override");
        for s in rollback_steps(ActivationPlatform::Darwin, Generation(3)) {
            assert!(s.env.is_empty(), "darwin has no pre-switch checks: {s:?}");
        }
    }

    /// Which generation RUNS, not which one the profile names.
    ///
    /// A rollback flips the profile first and activates second. When the
    /// activation fails, the profile already names the previous generation
    /// while the machine still runs the bad one — and a profile-only read then
    /// attests a rollback that never happened.
    #[test]
    fn the_running_generation_is_the_one_whose_closure_runs() {
        let links = |g: Generation| match g.0 {
            87 => Some("/nix/store/aaa-system".to_owned()),
            88 => Some("/nix/store/bbb-system".to_owned()),
            89 => Some("/nix/store/ccc-system".to_owned()),
            _ => None,
        };
        let all = [Generation(87), Generation(88), Generation(89)];
        // The normal case: the profile's generation is what runs.
        assert_eq!(
            running_generation(Generation(89), "/nix/store/ccc-system", links, &all),
            Some(Generation(89))
        );
        // The failed-rollback case: the profile says 88, 89 still runs.
        assert_eq!(
            running_generation(Generation(88), "/nix/store/ccc-system", links, &all),
            Some(Generation(89)),
            "a profile flipped ahead of a failed activation must not read as rolled back"
        );
        // A closure no generation holds (`switch-to-configuration test` of an
        // unregistered build): not measured, so not reported.
        assert_eq!(
            running_generation(Generation(89), "/nix/store/zzz-system", links, &all),
            None
        );
    }

    #[test]
    fn github_slug_reads_owner_and_repo() {
        assert_eq!(
            github_slug("https://github.com/pleme-io/nix"),
            Some(("pleme-io".to_owned(), "nix".to_owned()))
        );
        assert_eq!(
            github_slug("https://github.com/pleme-io/nix.git"),
            Some(("pleme-io".to_owned(), "nix".to_owned()))
        );
        assert_eq!(github_slug("https://gitlab.com/o/r"), None);
    }

    #[test]
    fn check_runs_take_the_newest_run_and_only_success_is_success() {
        let v: serde_json::Value = serde_json::from_str(
            r#"{"check_runs":[
                {"id":1,"name":"gate","status":"completed","conclusion":"failure"},
                {"id":2,"name":"gate","status":"completed","conclusion":"success"},
                {"id":3,"name":"blue","status":"in_progress","conclusion":null},
                {"id":4,"name":"lint","status":"completed","conclusion":"neutral"}
            ]}"#,
        )
        .unwrap();
        let r = parse_check_runs(&v);
        let state = |n: &str| r.iter().find(|c| c.name == n).map(|c| c.state);
        assert_eq!(state("gate"), Some(CheckState::Success), "the re-run supersedes");
        assert_eq!(state("blue"), Some(CheckState::Pending));
        assert_eq!(state("lint"), Some(CheckState::Failed), "neutral is not success");
    }

    #[test]
    fn statuses_map_by_context() {
        let v: serde_json::Value = serde_json::from_str(
            r#"{"statuses":[{"context":"ci/a","state":"success"},{"context":"ci/b","state":"pending"},{"context":"ci/c","state":"error"}]}"#,
        )
        .unwrap();
        let r = parse_statuses(&v);
        assert_eq!(r.len(), 3);
        assert_eq!(r[2].state, CheckState::Failed);
    }

    /// Measured 2026-09-30: the fleet's fine-grained tokens answer 403 for
    /// both endpoints. That must read as blind, naming what is missing.
    #[test]
    fn a_rejected_or_underpowered_token_is_blind_and_says_which() {
        let e = forge_answer("403", "", "").unwrap_err().to_string();
        assert!(e.contains("403") && e.contains("Checks: read"), "{e}");
        let e = forge_answer("401", "", "").unwrap_err().to_string();
        assert!(e.contains("rejected the token"), "{e}");
        let e = forge_answer("000", "", "Could not resolve host").unwrap_err().to_string();
        assert!(e.contains("unreachable") && e.contains("resolve"), "{e}");
        assert!(forge_answer("200", "{}", "").is_ok());
    }

    #[test]
    fn probe_evidence_names_the_status_the_expectation_and_the_output() {
        assert_eq!(
            probe_evidence(Some(1), 0, "tailscaled not running"),
            "exit 1 (expected 0): tailscaled not running"
        );
        assert_eq!(probe_evidence(None, 0, ""), "killed by a signal (expected 0)");
    }

    /// A real probe run: the verdict is the exit status against
    /// `expect_exit`, the evidence carries the output, and a missing binary
    /// is a FAILING probe rather than a skipped one.
    #[test]
    fn a_command_probe_judges_the_exit_status_and_keeps_the_output() {
        let _fork_free = fork_free();
        let d = tempfile::tempdir().unwrap();
        let env = env_with_state(d.path());
        let (t, f) = (tool("true"), tool("false"));
        let probe = |argv: &[&str], expect_exit| HealthProbe {
            name: "p".to_owned(),
            check: ProbeCheck::Command {
                argv: argv.iter().map(|a| (*a).to_owned()).collect(),
                expect_exit,
                timeout_seconds: 10,
            },
        };
        assert_eq!(env.run_health_probe(&probe(&[t.as_str()], 0)), Ok(()));
        assert_eq!(env.run_health_probe(&probe(&[f.as_str()], 1)), Ok(()), "expect_exit is honoured");
        let e = env
            .run_health_probe(&probe(&["/bin/sh", "-c", "echo no route to host; exit 3"], 0))
            .unwrap_err();
        assert!(matches!(e, ProbeFault::Failed(_)), "{e:?}");
        let e = e.into_evidence();
        assert!(e.starts_with("exit 3 (expected 0)"), "{e}");
        assert!(e.contains("no route to host"), "the output tail is the evidence: {e}");
        assert_eq!(
            env.run_health_probe(&probe(&["/nonexistent/probe"], 0)),
            Err(ProbeFault::Failed("not found: /nonexistent/probe".to_owned()))
        );
    }

    #[test]
    fn busy_reading_matches_expect_exit_both_ways_and_a_dead_probe_is_unreadable() {
        let _fork_free = fork_free();
        let d = tempfile::tempdir().unwrap();
        let env = env_with_state(d.path());
        let (t, f, sleep) = (tool("true"), tool("false"), tool("sleep"));
        let probe = |argv: &[&str], expect_exit, timeout_seconds| HealthProbe {
            name: "p".to_owned(),
            check: ProbeCheck::Command {
                argv: argv.iter().map(|a| (*a).to_owned()).collect(),
                expect_exit,
                timeout_seconds,
            },
        };
        assert_eq!(
            env.read_probe(&probe(&[t.as_str()], 0, 10)),
            ProbeReading::Matched
        );
        assert!(matches!(
            env.read_probe(&probe(&[f.as_str()], 0, 10)),
            ProbeReading::Unmatched { evidence } if evidence.starts_with("exit 1 (expected 0)")
        ));
        assert_eq!(
            env.read_probe(&probe(&[f.as_str()], 1, 10)),
            ProbeReading::Matched
        );
        assert!(matches!(
            env.read_probe(&probe(&[t.as_str()], 1, 10)),
            ProbeReading::Unmatched { .. }
        ));
        assert_eq!(
            env.read_probe(&probe(&["/nonexistent/probe"], 0, 10)),
            ProbeReading::Unreadable {
                reason: "not found: /nonexistent/probe".to_owned()
            }
        );
        assert!(matches!(
            env.read_probe(&probe(&[sleep.as_str(), "30"], 0, 1)),
            ProbeReading::TimedOut { .. }
        ));
        assert!(matches!(
            env.read_probe(&probe(&["/etc/hosts"], 0, 10)),
            ProbeReading::Unreadable { .. }
        ));
    }

    /// The timeout is a hard bound, and a timed-out probe fails.
    #[test]
    fn a_probe_that_outlives_its_timeout_fails() {
        let _fork_free = fork_free();
        let d = tempfile::tempdir().unwrap();
        let env = env_with_state(d.path());
        let started = std::time::Instant::now();
        let r = env.run_health_probe(&HealthProbe {
            name: "slow".to_owned(),
            check: ProbeCheck::Command {
                argv: vec![tool("sleep"), "30".to_owned()],
                expect_exit: 0,
                timeout_seconds: 1,
            },
        });
        assert!(matches!(r, Err(ProbeFault::TimedOut(_))), "a hung probe must not pass: {r:?}");
        assert!(started.elapsed() < std::time::Duration::from_secs(10), "and must not wedge the tick");
    }

    #[test]
    fn no_chain_at_either_path_is_an_empty_chain_not_an_error() {
        let d = tempfile::tempdir().unwrap();
        let env = env_with_state(d.path());
        assert!(env.load_chain().expect("absent is not an error").is_empty());
    }
}


/// The subprocess driver — `darwin-rebuild` / `nixos-rebuild` under
/// [`tsunagu::exec::BoundedRun`]. Today's behaviour, unchanged, now behind
/// [`RebuildDriver`] so an in-process sui driver can take its place without
/// touching the probe or the receipt chain.
///
/// ── ★ ITS IRREDUCIBLE HAZARD, STATED WHERE IT LIVES ────────────────────
/// The bounds this driver applies stop at the process it spawns. The rebuild
/// tool then builds `nix build --json … | jq -r` internally, and a wedge in
/// THAT pipeline is invisible to any deadline we set on the outer command —
/// measured on cid 2026-08-11 as four ticks of 5400s each with the tree
/// completely idle. `build_error_quiet_seconds` and `build_silence_seconds`
/// detect it; only removing the subprocess removes it.
pub struct ShellDriver<'a> {
    env: &'a RealEnv,
}

impl RebuildDriver for ShellDriver<'_> {
    fn build(&self, flake_ref: &str) -> Result<(), EnvError> {
        self.env.evaluate_apart(flake_ref);
        let out = self.env.run_rebuild_ref("build", flake_ref)?;
        if out.status.success() {
            Ok(())
        } else {
            Err(build_failure(
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            ))
        }
    }

    fn switch(&self, flake_ref: &str) -> Result<(), EnvError> {
        let out = self.env.run_rebuild_ref("switch", flake_ref)?;
        self.env.switch_verdict(&out).map_err(EnvError::SwitchFailed)
    }

    fn name(&self) -> &'static str {
        "shell"
    }
}

/// The in-process sui driver — M2 of the sui plan.
///
/// ── ★ WHY THIS EXISTS: IT REMOVES THE CLASS, NOT THE SYMPTOM ───────────
/// [`ShellDriver`] spawns a rebuild tool which internally builds
/// `nix build --json … | jq -r '.[0].outputs.out'`. That command substitution
/// is where cid wedged on 2026-08-11: nix errored and exited, a descendant
/// kept the pipe's write end open, and `jq` waited 89 minutes for an EOF that
/// was never coming — a level below anything `BoundedRun` can bound. The two
/// guards added that day (`build_error_quiet_seconds`,
/// `build_silence_seconds`) DETECT it, and detection is all a subprocess
/// driver can ever offer.
///
/// Calling `sui-orchestrate` as a library removes every ingredient: no
/// subprocess, so no pipe, no EOF contract, no `jq`. "Did it error" stops
/// being a scan of captured bytes and becomes a `Result`.
///
/// ── ★ ACTIVATION REMAINS ATOMIC ────────────────────────────────────────
/// `rebuild_native` evaluates, realises the closure, and sets the profile
/// ONCE. sui can realise derivation by derivation internally — that is the
/// per-drv streaming M3 builds on — but the profile flip stays single and
/// total, because that flip is the rollback boundary.
#[cfg(feature = "sui-driver")]
pub struct SuiDriver;

#[cfg(feature = "sui-driver")]
impl SuiDriver {
    /// Run one async orchestrate call to completion.
    ///
    /// A fresh current-thread runtime per call rather than a shared one: a
    /// rebuild is a single long await, so there is no concurrency to schedule,
    /// and a runtime that outlives the call would be state this daemon has to
    /// reason about across ticks.
    fn block_on<F: std::future::Future>(fut: F) -> Result<F::Output, EnvError> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| EnvError::BuildFailed(["sui runtime: ", &e.to_string()].concat()))
            .map(|rt| rt.block_on(fut))
    }

    fn orchestrator() -> Result<sui_orchestrate::system::SystemOrchestrator, EnvError> {
        sui_orchestrate::system::SystemOrchestrator::new()
            .map_err(|e| EnvError::BuildFailed(["sui orchestrator: ", &e.to_string()].concat()))
    }
}

#[cfg(feature = "sui-driver")]
impl RebuildDriver for SuiDriver {
    fn build(&self, flake_ref: &str) -> Result<(), EnvError> {
        let orch = Self::orchestrator()?;
        Self::block_on(orch.build_toplevel(flake_ref))?
            .map(|_out_path| ())
            .map_err(|e| EnvError::BuildFailed(e.to_string()))
    }

    fn switch(&self, flake_ref: &str) -> Result<(), EnvError> {
        let orch = Self::orchestrator()?;
        Self::block_on(orch.rebuild_native(flake_ref, sui_orchestrate::system::RebuildAction::Switch))?
            .map(|_result| ())
            .map_err(|e| EnvError::SwitchFailed(e.to_string()))
    }

    fn name(&self) -> &'static str {
        "sui"
    }
}
