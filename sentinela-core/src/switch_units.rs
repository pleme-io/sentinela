//! Which failed units make a NixOS switch a failure.
//!
//! `switch-to-configuration` exits 4 when ANY unit of the machine is failed or
//! waits for its next retry at that moment, also one the switch never touched:
//! a download that met a bad connection ten minutes earlier fails every deploy
//! until it succeeds. The operator names those units; a switch whose only
//! complaint is about them is a switch that worked.

const ACTIVATING: &str = "activating the configuration...";
const UNITS_FAILED: &str = "warning: the following units failed: ";
const JOB_FAILED: &str = "Failed to ";
const COMPLAINTS: [&str; 4] = [
    "Unable to list users with logind",
    "warning: failed to stat ",
    "warning: user activation for ",
    "warning: the following user units failed: ",
];

/// The failed units, when every complaint of the switch in `output` is about a
/// unit in `ignored`. `None` is a failed switch: another unit failed, something
/// else went wrong, or the output does not show the switch from its activation
/// to its list of failed units.
#[must_use]
pub fn only_ignored_units_failed(output: &str, ignored: &[String]) -> Option<Vec<String>> {
    let is_ignored = |unit: &str| ignored.iter().any(|i| i == unit);
    let mut activating = false;
    let mut failed: Option<Vec<String>> = None;
    for line in output.lines().map(str::trim_end) {
        if line == ACTIVATING {
            activating = true;
        } else if let Some(units) = line.strip_prefix(UNITS_FAILED) {
            let units: Vec<String> = units.split(", ").map(str::to_owned).collect();
            if failed.is_some() || !units.iter().all(|u| is_ignored(u)) {
                return None;
            }
            failed = Some(units);
        } else if let Some(job) = line.strip_prefix(JOB_FAILED) {
            let unit = job.split_once(' ').map_or("", |(_, unit)| unit);
            if !is_ignored(unit) {
                return None;
            }
        } else if COMPLAINTS.iter().any(|c| line.starts_with(c)) {
            return None;
        }
    }
    failed.filter(|_| activating)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLO_2027_01_01: &str = "building the system configuration...\n\
        activating the configuration...\n\
        setting up /etc...\n\
        reloading user units for luis...\n\
        restarting sysinit-reactivation.target\n\
        the following new units were started: pleme-exposure-funnel-probe.service\n\
        warning: the following units failed: kensa-mirror-epss.service, kensa-mirror-hacktricks.service\n\
        ● kensa-mirror-epss.service - kensa mirror: epss\n\
        \x20    Active: activating (auto-restart) (Result: exit-code) since Fri 2027-01-01 00:23:44 -03; 8s ago\n\
        Command 'systemd-run' returned non-zero exit status 4.\n";

    fn ignored() -> Vec<String> {
        ["kensa-mirror-cwe.service", "kensa-mirror-epss.service", "kensa-mirror-hacktricks.service"]
            .map(str::to_owned)
            .to_vec()
    }

    #[test]
    fn downloads_that_wait_for_their_next_try_do_not_fail_the_switch() {
        assert_eq!(
            only_ignored_units_failed(PLO_2027_01_01, &ignored()),
            Some(vec![
                "kensa-mirror-epss.service".to_owned(),
                "kensa-mirror-hacktricks.service".to_owned()
            ])
        );
    }

    #[test]
    fn nothing_is_ignored_unless_it_is_named() {
        assert_eq!(only_ignored_units_failed(PLO_2027_01_01, &[]), None);
        assert_eq!(only_ignored_units_failed(PLO_2027_01_01, &ignored()[..2]), None);
        assert_eq!(only_ignored_units_failed(PLO_2027_01_01, &["kensa-mirror-".to_owned()]), None);
    }

    #[test]
    fn one_other_failed_unit_fails_the_switch() {
        let with = PLO_2027_01_01.replace(
            "kensa-mirror-hacktricks.service\n",
            "kensa-mirror-hacktricks.service, engenho-daemon.service\n",
        );
        assert_eq!(only_ignored_units_failed(&with, &ignored()), None);
    }

    #[test]
    fn any_other_complaint_of_the_switch_fails_it() {
        for complaint in [
            "Failed to run activate script",
            "Failed to restart engenho-daemon.service",
            "Failed to restart sshd.service: org.freedesktop.DBus.Error",
            "Failed to start user unit foo.service",
            "Unable to list users with logind: gone",
            "warning: failed to stat /run/user/1000 for user luis; skipping: gone",
            "warning: user activation for luis failed",
            "warning: the following user units failed: kensa-mirror-epss.service",
        ] {
            let with = PLO_2027_01_01.replace(
                "setting up /etc...\n",
                &["setting up /etc...\n", complaint, "\n"].concat(),
            );
            assert_ne!(with, PLO_2027_01_01);
            assert_eq!(only_ignored_units_failed(&with, &ignored()), None, "{complaint}");
        }
    }

    #[test]
    fn a_failed_start_of_an_ignored_unit_is_ignored_too() {
        let with = PLO_2027_01_01.replace(
            "setting up /etc...\n",
            "setting up /etc...\nFailed to start kensa-mirror-epss.service\n",
        );
        assert!(only_ignored_units_failed(&with, &ignored()).is_some());
    }

    #[test]
    fn a_switch_that_never_activated_or_never_named_its_units_failed() {
        let cut = PLO_2027_01_01.replace("activating the configuration...\n", "");
        assert_eq!(only_ignored_units_failed(&cut, &ignored()), None);
        assert_eq!(only_ignored_units_failed("activating the configuration...\n", &ignored()), None);
        assert_eq!(only_ignored_units_failed("", &ignored()), None);
    }
}
