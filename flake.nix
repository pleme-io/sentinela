{
  description = "sentinela — the Darwin GitOps node-sync daemon (the Mac peer of NixOS comin)";

  # Canonical pleme-io Rust-tool consumer flake. substrate.rust.tool pre-binds
  # nixpkgs / crate2nix / flake-utils / fenix / devenv / gen — every dependency the
  # build kit needs — so a substrate bump propagates fleet-wide without touching this
  # file. toolName (sentinela) + repo are read from the typed
  # `flake_metadata.sentinela` in Cargo.build-spec.json.
  inputs.substrate.url = "github:pleme-io/substrate";

  outputs = { substrate, ... }: substrate.rust.tool {
    src = ./.;
    member = "sentinela"; # the deployable bin; the other 2 members are libraries
    variants.sui-driver.specFile = "Cargo.sui-driver.build-spec.json";
    tests.cargo = {
      nativeBuildInputs = [ "git" ];
      env = { NO_COLOR = "1"; };
      runs = [
        {
          args = [ "--workspace" "--no-fail-fast" ];
          harnessArgs = [ "--skip" "run_git_runs_git_in_its_own_group_so_a_timeout_kills_the_whole_tree" ];
        }
      ];
    };
    module = {
      description = "sentinela — the Darwin GitOps node-sync daemon (Mac peer of comin)";
    };
  };
}
