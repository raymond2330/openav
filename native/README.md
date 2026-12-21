# Native (C++) components

OpenAV is written in Rust; C++ is used only where it earns its place
(see the "Rust primary, C++ when needed" rule in `CLAUDE.md`).

## What lives here today

`src/byte_analysis.cpp` implements the hot inner loops of feature extraction:

| Function | Used by |
| --- | --- |
| `oav_shannon_entropy` | heuristics (packed sections), ML features, ransomware guard |
| `oav_byte_histogram` | ML features |
| `oav_byte_entropy_histogram` | ML features |
| `oav_printable_strings` | ML features |

These run over every byte of every scanned file, so they are written as tight,
allocation-free loops that compilers auto-vectorise well.

## Why C++ (and why it is optional)

1. **Platform security APIs are C/C++-first.** The next protection layers on the
   roadmap — a Windows file-system minifilter, ETW process tracing, Linux
   fanotify/eBPF and macOS Endpoint Security — are C/C++ APIs (minifilters must
   be built with the Windows Driver Kit). This module is where that code will go,
   and the build plumbing (`build.rs` + the `cc` crate) is already in place.
2. **Verification.** Every C++ function has a pure-Rust reference implementation
   in `src/utils/native.rs`. Unit tests compare them on random data, so the C++
   code cannot silently drift.

If you cannot or do not want to compile C++, build without it:

```sh
cargo build --no-default-features --features ml
```

The Rust fallback produces the same results.

## Toolchain

* Windows: the "Desktop development with C++" workload of Visual Studio Build Tools
  (already required by the Rust MSVC toolchain).
* Linux: `g++` or `clang++` (`build-essential` on Debian/Ubuntu).
* macOS: Xcode Command Line Tools (`xcode-select --install`).
