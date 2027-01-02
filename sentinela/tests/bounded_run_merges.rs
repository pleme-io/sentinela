use std::process::Command;

#[test]
fn a_bounded_run_returns_both_streams_as_stderr() {
    let d = tempfile::tempdir().unwrap();
    let mut cmd = Command::new("sh");
    cmd.args(["-c", "echo copying >&2; echo /nix/store/a-system.drv"]);
    let out = tsunagu::exec::BoundedRun::new(&d.path().join("capture")).run(cmd).unwrap();
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).ends_with("/nix/store/a-system.drv\n"));
}
