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
nitropiectl display status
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

## Display

nitropied is the only component that resolves display modes. It enumerates the
connectors of the KMS card read-only (no DRM master needed; the daemon user
needs read access to `/dev/dri/card*`), applies the declarative cap and answers
`display-status` and `display-resolve`. It never applies a mode: whoever holds
the DRM master (the frontend or an emulator) does. Both requests are read-only
and open to every profile, including Guest, to the processes the session
starts, and to root, the daemon user and the session user; any other uid is
refused. `display-apply`, `display-confirm` and `display-revert` change the
device selection and are admin only (see Changing the selection).

`spec.display` of the `ProfileConfig` is optional:

```json
{ "display": { "maxMode": { "width": 1920, "height": 1080 },
               "defaultMode": "1920x1080@60" } }
```

`maxMode` (or `null`) caps the offered modes: a mode is valid when its width and
height are both within the cap. `defaultMode` (or `null`) is a canonical mode id
used when no selection is stored; `null` selects the monitor's preferred mode.
Dimensions must be positive and the mode id canonical, or the configuration is
rejected.

**Vocabulary.** A canonical mode id is `WxH@R` with `R` the refresh rate in
whole hertz, rounded half up from the exact rate: `1920x1080@60` (also the id of
a 59.94 Hz mode), `1920x1080@50`. The earlier two-decimal ids (`@60.00`,
`@59.94`) and interlaced ids (`@50i`, `@50.00i`) are refused everywhere a mode
id is read: `defaultMode`, `display apply`, `display resolve` and the stored
selection (a stored row in the old form is ignored and the device mode is
chosen as if nothing were stored). Interlaced modes are never offered. Of
progressive modes with the same id (60.00 Hz and 59.94 Hz both give `@60`) the
first in DRM order is kept. Each mode carries `refreshHz` (the integer of the
id) and `refreshMilliHz` (the exact rate, for information); `interlaced` is
always `false` and stays for older clients. A preference is `default`, an exact
mode id, or `max:WxH` (the largest valid mode within `W`x`H`).

**Resolution.** The device output is the stored one while it is connected, else
the first connected output. Valid modes are the modes of that output within the
cap; when none fits the cap, the cap is ignored for that output and
`capIgnored` is `true`. The device mode is the stored mode (only when the stored
output is the device output), else `defaultMode`, else the monitor's preferred
mode, each only if valid, else the largest valid mode by area and then
whole-hertz refresh. `resolve` answers `default` with the device mode; an
exact preference with that mode when it is valid and accepted; `max:WxH` with the largest
accepted valid mode within the limit, choosing the refresh rate equal to the
device mode's in whole hertz, else the nearest (ties go to the higher rate).
Anything unsatisfiable resolves to
the device mode with reason `fallback`. A pending change that awaits
confirmation counts as the stored selection.

**`display-status`** (`nitropiectl display status --json`). The request payload
is empty. The result:

```json
{
  "outputs": [
    { "name": "HDMI-A-1", "card": "/dev/dri/card1", "connected": true,
      "index": 0,
      "preferred": { "id": "1920x1080@60", "width": 1920, "height": 1080,
                     "refreshHz": 60, "refreshMilliHz": 60000,
                     "interlaced": false },
      "modes": [ { "id": "1920x1080@60", "width": 1920, "height": 1080,
                   "refreshHz": 60, "refreshMilliHz": 60000,
                   "interlaced": false } ] }
  ],
  "cap": { "width": 1920, "height": 1080 },
  "capIgnored": false,
  "defaultMode": "1920x1080@60",
  "stored": { "output": "HDMI-A-1", "mode": "1920x1080@60",
              "updatedBy": "<profile id>", "updatedAt": "<RFC 3339>" },
  "pending": { "output": "HDMI-A-1", "mode": "1280x720@60",
               "remainingMs": 7500 },
  "device": { "output": { "name": "HDMI-A-1", "card": "/dev/dri/card1",
                          "index": 0 },
              "mode": { "id": "1920x1080@60", "width": 1920,
                        "height": 1080, "refreshHz": 60,
                        "refreshMilliHz": 60000, "interlaced": false },
              "validModes": [ "..." ] },
  "problem": null
}
```

`index` is the 0-based position among the connected connectors of the card (the
SDL display index and RetroArch `video_monitor_index`), `null` for a
disconnected output; `preferred` is `null` when the monitor flags none. `cap`,
`defaultMode`, `stored` and `pending` are `null` when absent. `device` is
`null` when no output is connected or the output has no usable mode, and
`problem` then says why. A failure to read the card is a refused response.

**Session environment.** Each session plan (the `session-next` result and the
child the runner starts) carries the effective device output and mode as seven
variables, so the frontend and the launcher do not query the card themselves:

| Variable | Value | Example |
| --- | --- | --- |
| `NITROPIE_DISPLAY_CARD` | KMS card device path | `/dev/dri/card0` |
| `NITROPIE_DISPLAY_OUTPUT` | connector name | `HDMI-A-1` |
| `NITROPIE_DISPLAY_INDEX` | 0-based index among the connected connectors | `0` |
| `NITROPIE_DISPLAY_WIDTH` | pixels | `1920` |
| `NITROPIE_DISPLAY_HEIGHT` | pixels | `1080` |
| `NITROPIE_DISPLAY_REFRESH_HZ` | whole hertz | `60` |
| `NITROPIE_DISPLAY_MODE` | canonical mode id | `1920x1080@60` |

They are the `device` of `display-status` at the moment the plan is issued, and
all seven are set together. The plan JSON carries them as `displayEnv`, an
object keyed by variable name. When no output is connected, the output has no
usable mode, or the card cannot be read, `displayEnv` is `null`, none of the
variables is set, and the daemon logs a `display-env-skipped` event with the
reason; the session still starts. A consumer of `displayEnv: null` must unset
all seven variables, and the runner unsets them before it starts every child, so
a value inherited from an older launcher never reaches the frontend. nitropied
does not set a mode, hold a card descriptor or restart the frontend; a mode
change applies from the next session plan on.

**`display-resolve`** (`nitropiectl display resolve --prefer <preference>
[--accept any|WxH,WxH...] --json`). The request payload carries `prefer`
(required) and `accept` (optional list of `{ "width", "height" }`; absent means
any, an empty list is refused). `accept` narrows the candidates of exact and
`max:` preferences; `default` ignores it. The result:

```json
{ "output": { "name": "HDMI-A-1", "card": "/dev/dri/card1", "index": 0 },
  "mode": { "id": "1280x720@60", "width": 1280, "height": 720,
            "refreshHz": 60, "refreshMilliHz": 60000, "interlaced": false },
  "reason": "max" }
```

`reason` is `exact`, `max`, `default` or `fallback`. A malformed `prefer`,
`accept` or a missing connected output is a refused response (exit code 2 of
`nitropiectl`).

**Changing the selection.** The confirmed selection is one row of `device.db`
(`display_config`: output, mode, `updatedBy`, `updatedAt`). A change is a
transaction with three requests, each answered with the new `display-status`
result:

- `display-apply` (`nitropiectl display apply --output <name> --mode <id>`;
  payload `output` and `mode`) validates the choice against the live snapshot:
  the output must exist and be connected, and the mode must be a canonical id
  among the valid modes of that output (within the cap, or any mode when the
  cap was ignored for it). It stores nothing. It starts a pending change:
  `pending` is `{ "output", "mode", "remainingMs" }` and `display-status` and
  `display-resolve` report the candidate as effective, so the frontend or an
  emulator can try it. `remainingMs` counts down the 10 s confirmation window
  and stays `0` for the 5 s the daemon holds the candidate after it. Only one
  change can be pending; a second apply is refused.
- `display-confirm` (`nitropiectl display confirm`) stores the pending
  candidate as the device selection, recording the actor in `updatedBy`, and
  clears `pending`. It is refused when nothing is pending, including after the
  15 s total have passed.
- `display-revert` (`nitropiectl display revert`) drops the pending candidate
  and leaves the stored row untouched. It is refused when nothing is pending.

A pending change that is not confirmed is dropped 15 s after `display-apply`
(10 s client window plus 5 s grace) without touching the stored row. A pending
change lives only in memory: after a daemon restart the last confirmed
selection is effective and nothing is pending.

All three requests need an admin. Root and operators outside the session
cgroup are allowed and are recorded as `operator`. A peer inside the session
cgroup must be the live session child (the session user, the live pid and a
matching identity) acting as a permanent profile with the admin role; its
profile id is recorded in `updatedBy`. Guest, the chooser, onboarding and
non-admin profiles are refused.

**`display` topic.** `subscribe` accepts the topic `display` next to
`bluetooth` and `wifi`. A subscriber to `display` alone needs only the uid gate
of the read requests. The first event carries the current `display-status`
result and every apply, confirm, revert and expiry publishes a new one, so a
pending change that expires without a request still reaches the subscriber.
The daemon also logs a `display-changed` event with the `change`
(`applied`, `confirmed`, `reverted`, `expired`), `pending`, `stored` and
`problem`.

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
