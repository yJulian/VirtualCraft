# Hardening and comfort plan (December 2026)

Follow-up to `virtualization-plan.md` (finished). Conventions: see the top of
`docs/feature-plan.md`. Technical documentation goes into `docs/technical.md`;
the README stays high level.

Items of a wave run in parallel in separate worktrees and are merged into
`main` one by one. An item starts once those it depends on are merged.

Merged so far: D1, D2, D3, D4, E1, E2, E3, E4, E5, F1, F2.

| Wave | Item | Area |
|---|---|---|
| D | D1 CI and guest test harness | `.github/workflows/`, new `tests/` |
| D | D2 Nested virtualization | `vc-vmm/src/hv/`, config |
| D | D3 Guest clock after restore; virtio-rng, pvpanic, virtio-vsock | devices, `vmstate.rs`, guest tools |
| D | D4 Encrypted vTPM state | `vc-tpm`, `vc-vmm/src/tpm.rs`, pack/clone |
| E | E1 Fuzzing of the device emulation | new `fuzz/` |
| E | E2 Sandboxed VMM process | `virtualcraft-vmm`, process launch |
| E | E3 Large pages, CPU and disk limits | `memory.rs`, `hv/`, `blkio.rs` |
| E | E4 Cloud images and templates with linked clones | `vc-core`, `vc-disk`, GUI, CLI |
| E | E5 Authenticated control channels | `vc-core/src/control.rs`, `runtime.rs`, NAT |
| F | F1 Local API | new crate |
| F | F2 Headless service (Windows service, systemd unit) | CLI, F1 |

D1 comes first because every later item is tested with it. E1 and E2 follow D3
and D4, so that the new devices are fuzzed and the sandbox knows all files and
handles the VMM needs. F2 builds on the API of F1.

## Rules for risky items

* **D2** is off by default. A host that cannot nest refuses the setting with a
  clear message; snapshots of a VM with an active nested guest are refused
  unless the nested state is really saved.
* **D4** must never lose a TPM state: BitLocker keys depend on it. Existing
  plain states keep loading and are not converted without the user asking.
  Bundles are portable, so a state bound to one machine or user needs a way to
  move (pack, clone, copy to another host) and a clear error when the key is
  missing. Writing stays atomic.
* **E5** never falls back to a connection without authentication on its own:
  a missing key is an error. Only the serial console can be opened, per VM.
* **E2** degrades visibly: if a sandbox cannot be set up, the log says so.
