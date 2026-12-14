{
  pkgs,
  inputs,
  bikeshed,
  ...
}:
{
  imports = [
    bikeshed.devenvModules.recommended
    inputs.nitropie-devenv.devenvModules.recommended
    inputs.nitropie-devenv.devenvModules.rust
  ];

  packages = [ pkgs.dbus ];

  env = {
    NITROPIE_DBUS_SESSION_CONFIG = "${pkgs.dbus}/share/dbus-1/session.conf";
  };

  nitropie = {
    rust.clippyFeatures = [ "check-fixtures" ];
    checkComments = {
      excludes = [ "^man/" ];
      skipPrefixes = [ "man/" ];
    };
    checkBeadRefs = {
      excludes = [ "^man/" ];
      excludePrefixes = [ "man/" ];
    };
  };

  scripts.check-nix-boundary.exec = ''
    if git grep -inE '(^|[^[:alnum:]_])(nix|nixos)([^[:alnum:]_]|$)|/nix/' -- \
      src tests man ':!src/nixconfig'; then
      echo "check-nix-boundary: forbidden Nix reference found outside src/nixconfig" >&2
      exit 1
    fi
  '';

  git-hooks.hooks.check-nix-boundary = {
    enable = true;
    entry = "check-nix-boundary";
    pass_filenames = false;
    files = "^(src|tests|man)/";
    excludes = [ "^src/nixconfig/" ];
  };

  enterTest = ''
    set -euo pipefail
    check-comments --all
    check-bead-refs --all
    check-nix-boundary
    cargo test
    cargo build --release
    for bin in target/release/nitropied target/release/nitropiectl; do
      if grep -aFq "NITROPIE_CHECK_PROCESS_FACTS" "$bin"; then
        echo "release binary $bin must not contain NITROPIE_CHECK_PROCESS_FACTS" >&2
        exit 1
      fi
    done
  '';
}
