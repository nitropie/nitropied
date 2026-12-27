{
  pkgs,
  inputs,
  bikeshed,
  ...
}:
let
  beadContentPattern = "bad-penguin-[A-Za-z0-9][A-Za-z0-9._-]*|(?<![\\w:])\\((?:[a-z]{2,}[0-9][a-z0-9]*|[a-z]*[0-9][a-z0-9]*[a-z][a-z0-9]*|[a-z]{2,3}(?=\\.[1-9][0-9]*(?:\\.|\\))))(?:\\.[0-9][a-z0-9]*)+\\)";
  beadPathPattern = "bad-penguin-[A-Za-z0-9][A-Za-z0-9._-]*|(?<![A-Za-z0-9])(?:[a-z]{2,}[0-9][a-z0-9]*|[a-z]*[0-9][a-z0-9]*[a-z][a-z0-9]*)\\.[0-9]+[a-z0-9]*(?![A-Za-z0-9])";
in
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
  };

  scripts.check-nix-boundary.exec = ''
    if git grep -inE '(^|[^[:alnum:]_])(nix|nixos)([^[:alnum:]_]|$)|/nix/' -- \
      src tests man ':!src/nixconfig'; then
      echo "check-nix-boundary: forbidden Nix reference found outside src/nixconfig" >&2
      exit 1
    fi
  '';

  git-hooks.hooks = {
    check-nix-boundary = {
      enable = true;
      entry = "check-nix-boundary";
      pass_filenames = false;
      files = "^(src|tests|man)/";
      excludes = [ "^src/nixconfig/" ];
    };
    "check-bead-refs" = {
      enable = true;
      entry = beadContentPattern;
      language = "pygrep";
      pass_filenames = true;
      types = [ "text" ];
      files = "\\.(rs|c|cc|cpp|cxx|h|hh|hpp|py|nix|sh|bash|zsh|json)$";
      excludes = [
        "^deps/"
        "^man/"
      ];
    };
    "check-bead-paths" = {
      enable = true;
      entry = "bead identifiers are not allowed in file or directory names";
      language = "fail";
      pass_filenames = true;
      files = beadPathPattern;
      excludes = [ "^deps/" ];
    };
  };

  enterTest = ''
    set -euo pipefail
    check-comments --all
    prek run check-bead-refs check-bead-paths --all-files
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
