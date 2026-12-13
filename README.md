# nitropied

nitropied is the device daemon of the Nitropie retro-gaming appliance. It owns
the device's profiles and settings, manages Wi-Fi and Bluetooth, and supervises
the ES-DE frontend session. `nitropiectl` is its command-line client for
operators.

## Components

One binary, `nitropied`, runs in two modes, each in its own systemd unit and as
its own user:

- `nitropied daemon` runs as a dedicated system user. It owns the device
  database (`device.db`, SQLite, mode 0600), serves the client socket
  `nitropied.sock` and the runner socket `nitropied-session.sock`, runs the
  Wi-Fi worker (wpa_supplicant over D-Bus) and the Bluetooth worker (BlueZ over
  D-Bus), and makes every routing, authorization and action decision. It
  publishes the profile catalog and settings bundle that the frontend reads.
- `nitropied session` is the main process of the frontend's unit and runs as
  the session user. It registers on the runner socket, prepares and migrates
  the selected profile, starts one ES-DE process at a time, and reports each
  start, readiness and exit to the daemon. The daemon accepts a runner only
  when its pid is the systemd `MainPID` of the session unit.

`nitropiectl` talks only to the daemon's socket. It never opens the database or
the session files, so it works only while the daemon is running:

```sh
nitropiectl status
nitropiectl profile list
nitropiectl wifi scan
nitropiectl bluetooth status
```

Requests on both sockets are framed JSON: a four-byte big-endian length
followed by that many bytes of UTF-8 JSON, one request per connection.

## Configuration

Both modes read one device configuration file, passed with `--config-file`.
It is a `ProfileConfig` object (`apiVersion: nitropie.sh/v1alpha1`) that
declares the filesystem roots, the enforced settings policy, the factory
settings preset, the per-profile artifact templates and the fixed appliance
invariants. Every path it names must be absolute, and template and artifact
sources must be immutable. Users and profiles are not declared there: they live
in the device database.

## Requirements

nitropied targets Linux with systemd. At runtime it needs the system D-Bus,
wpa_supplicant and BlueZ for networking and Bluetooth, systemd-logind with a
polkit grant for the daemon user to power off, reboot and suspend, and
cgroup v2 with pidfd support.

## Building and testing

```sh
cargo build --release
cargo test
cargo clippy --all-targets --features check-fixtures -- -D warnings
cargo fmt --check
```

SQLite is bundled, so building needs a C compiler but no system SQLite. The
D-Bus integration tests start their own private `dbus-daemon`. Set
`NITROPIE_DBUS_SESSION_CONFIG` to the path of a D-Bus session configuration,
such as `/usr/share/dbus-1/session.conf`, before running them.

The `check-fixtures` cargo feature replaces the systemd and `/proc` lookups
behind the runner check with file-backed fakes, for test environments that have
no systemd. It is for tests only and must never be enabled in a build that
ships.

The manual pages are in `man/`: `nitropied(8)` and `nitropiectl(1)`.

## License

GNU General Public License, version 3 ([GPL-3.0-only](LICENSE)).
