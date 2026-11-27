# Tessera: notes for coding agents

Tessera is a shared-disk cluster file system: a subset of IBM Storage Scale
(GPFS) as a Linux kernel module (`tessera.ko`, C glue plus `no_std` Rust),
a node daemon (`tesserad`) and a CLI (`tess`). Everything below is in the
docs; this file says where.

| Read | For |
| --- | --- |
| [README.md](README.md) | What it does, crate and directory layout, programs |
| [docs/development.md](docs/development.md) | Building, checks before committing, unit tests, the VM harness and `vault.sh` sessions, benchmarks, kernel pitfalls, commits |
| [docs/tessera-architecture.md](docs/tessera-architecture.md) | The design, section by section against GPFS; `§` numbers in code refer to it |
| [docs/configuration.md](docs/configuration.md) | Cluster configuration, `tesserad` options, module parameters |
| [docs/tessera-operations-guide.md](docs/tessera-operations-guide.md) | Running a cluster |
| [docs/benchmarks.md](docs/benchmarks.md) | Results and how to read them |

Rules that are easy to miss:

- Decisions belong in `tess-core` (pure, unit-tested); `kernel/` is glue
  ([Workspace](docs/development.md#workspace)).
- When the design changes, change the architecture first, then the code.
  The architecture describes the design only: no implementation status,
  "not yet" or gap IDs, and code comments cite neither.
- Run [the checks before committing](docs/development.md#checks-before-committing).
  `harness.sh check_frames` checks Rust stack frames against 2048 bytes locally
  without a VM; `harness.sh kbuild` compiles the full C+Rust module ([Kernel pitfalls](docs/development.md#kernel-pitfalls)).
- After changing anything `extern "C"` in `tess-kabi`: `cargo fmt`, then
  regenerate `kernel/include/tess_kabi.h` with cbindgen
  ([Building](docs/development.md#building)). Return `u8`, not `bool`, to C.
- Run long VM tests on the host with `tests/vm/vault.sh` and wait with
  `vault.sh wait` ([The VM harness](docs/development.md#the-vm-harness)).
  The VMs are shared: check `vault.sh status`, queue with `--after-all`,
  and never run `kbuild` or another VM step while a benchmark runs.
- Benchmarks on the shared host vary by up to 2x between runs: compare
  medians of several rounds, baseline and change in the same session.
- Commits: Conventional Commits with what and why in the body
  ([Commits](docs/development.md#commits)).
