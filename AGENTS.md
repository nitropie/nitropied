# Nitropied development

The daemon and its CLI build independently of the appliance packaging. Use the
Cargo commands and Linux test prerequisites in [README.md](README.md).

## Crate structure

This section covers how `src/` is organised. The rules are for
people and agents, not lint: no tool enforces them, and each one may be broken
for a good reason (see Exceptions). Reviewers check them by reading the diff.

### Dependency direction

A top-level module is the first path segment under `src/` (`device`, `rpc`,
`supervisor`, and so on; `foo.rs` and `foo/` are both `foo`). Top-level
modules form a directed graph with no cycles. A module may import only modules
earlier in this order, which is the order measured on the tree:

1. `sys`, `error`, `domain`, `layout`;
2. `passcode`, `paths`, `lock`, `events`, `proc_source`, `schema_upgrade`,
   `cgroup`, `cleanup`;
3. `bluetooth`, `wifi`;
4. `protocol`;
5. `device`, `wipe`;
6. `config`, `system_ops`, `actions`;
7. `rpc`, `prepare`, `migrate`;
8. `runner`, `ctl`;
9. `supervisor`, and `check_fixtures` behind its cargo feature.

`schema_upgrade` is generic and imports only `error`; keep it that way. A new
module goes where its imports put it. If a new edge needs a module that is
earlier in the order, change the order in this section in its own commit and
state why.

To check a module by hand, list the top-level modules it names and compare
them with the order above:

```sh
grep -rhoE 'crate::[a-z_]+' \
  src/<module>.rs src/<module>/ | sort -u
```

Shared vocabulary (names of files under the session root, profile and setting
identifiers, the refusal type, path checks) belongs in the leaf modules in
groups 1 and 2, never in the module that happens to need it first.

### Inside one top-level module

Submodules may call back into their parent (`super::`), and the parent
re-exports what other modules use. Sibling submodules keep a one-way order and
never import each other in both directions. The same grep, run on one
submodule, shows its current edges.

### File and function size

Aim for at most about 800 production lines per file. Production lines are
every line of the file except `tests.rs` and `fakes.rs` files and any item
annotated `#[cfg(test)]`; docs and blank lines count. A `mod.rs` that is only
a facade (declarations, re-exports, the central type and its driver) should
stay well under that. Keep production functions under about 120 lines. A
`match` over a closed enum becomes a short dispatcher plus one function per
arm (`actions::perform`, `protocol::validate_action`); do not add a trait or a
table of closures for that.

Recorded exceptions, not to grow:

- files: `wifi/core.rs`, `bluetooth/worker.rs`, `wifi/worker.rs`,
  `protocol.rs`, `ctl.rs`, `runner.rs`, `config.rs` and `device/users.rs`;
- functions: `wifi/core.rs` `handle_reply`, `ctl.rs` `parse`, `wifi/worker.rs`
  `run_worker` and `execute_call`, `supervisor/startup.rs` `new` and
  `supervisor/child.rs` `parse_live_request`.

New code goes to a new module rather than into one of these files.

### Organise by feature

There is no `utils` or `helpers` module. A helper lives in the module that
uses it; a helper used by several modules moves to the lowest module in the
order above that all of them may import.

### Tests follow the code

A test module over about 300 lines lives in a sibling `tests.rs`
(`#[cfg(test)] mod tests;`), and tests move with the code they test and keep
their names. Test-only code stays under `#[cfg(test)]` and never becomes
reachable from a shipped build. The `check-fixtures` module stays behind its
Cargo feature. Keep the appliance repository's
`nitropied-production-confinement` check green. Test code gated on `target_os = "linux"` does not compile on macOS;
check it on the Linux gate, or with the gates flipped to `unix` in a scratch
copy outside the repository.

### Visibility

New modules are `pub(crate)` in `lib.rs` unless a binary or a file under
`tests/` imports them. Items are `pub(super)` or `pub(crate)` only as far as a
caller needs. A module's facade re-exports exactly what other modules use; no
`pub use *`.

### SQL and schema

Every SQL statement in `device/` is a named `const` next to the functions that
use it, rows are mapped by `from_row` functions rather than inline closures,
and hot reads use `prepare_cached`. Add every new SQL constant to the
inventory in `device/sql_inventory.rs`; its test fails when a constant is
missing and when a prepared statement no longer matches the schema. Schema
changes are one step per version in the `MIGRATIONS` plan of
`device/schema.rs`, run by the `schema_upgrade` engine; `SCHEMA_VERSION` is
derived from that list, and the fresh-create `SCHEMA_SQL` must produce the
same schema as running every step.

### Moves are not changes

A commit that moves or splits code changes no behaviour: the sorted list of
test names stays the same (or each moved test is listed old path to new path),
refusal texts and SQL text stay byte for byte, and the comment count moves
with the code. Put a behaviour change in its own
commit.

### Exceptions

Break a rule when keeping it would make the code worse. State the reason in
the commit message, and in the module's `//!` doc when the exception is
lasting.

## Component boundaries

Keep Nix references out of the crate source, tests and manual pages. The
appliance repository owns packaging and deployment. The core consumes the
producer-independent `ProfileConfig` contract, including absolute, root-owned,
read-only source paths, the profile-root template token and `seedDefaults`.

A future Nix configuration integration belongs under `src/nixconfig/`. Code
outside that directory must never import it.

Check for references from this repository's root:

```sh
git grep -inE '(^|[^[:alnum:]_])(nix|nixos)([^[:alnum:]_]|$)|/nix/' -- \
  src tests man ':!src/nixconfig'
```
