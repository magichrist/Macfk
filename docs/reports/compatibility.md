# MacSOC Compatibility Matrix

**Owner:** agent-10 (QA and Security Engineering)
**Status:** Draft — reports tested-vs-supported combinations; untested combinations are
explicitly marked `untested`.
**Source:** Module manifests (`modules/*/manifest.yaml`) and the host this report was
generated from. No product source was modified.

## 1. Supported platforms (from module manifests)

All 16 module manifests declare `platform.os: macos` and architectures
`[arm64, x86_64]`. Declared minimum macOS versions vary by module
(e.g. `proc_hunter` declares `minimum_macos: 14.0`).

| Dimension | Supported values (per manifests) |
|-----------|----------------------------------|
| OS | macOS |
| CPU architectures | arm64 (Apple Silicon), x86_64 (Intel) |
| Binary types | native arm64, native x86_64, universal (arm64+x86_64) |
| Rosetta 2 | x86_64 binaries on Apple Silicon via Rosetta 2 (transparently supported by macOS; not explicitly tested) |
| Minimum macOS | module-specific; see each module manifest (e.g. 14.0 for proc_hunter) |

## 2. Tested-vs-supported matrix

All combinations below were evaluated on a single development host (Apple Silicon,
arm64, macOS). Combinations not exercised on real hardware are marked `untested`.

| Combination | Supported? | Tested? | Status | Notes |
|-------------|------------|---------|--------|-------|
| macOS arm64 native process | Yes | Yes | tested | Development host; module discovery + execution exercised via `tests/integration` |
| macOS x86_64 native process | Yes | No | untested | No Intel host available in this session |
| Universal binary (arm64+x86_64) | Yes | No | untested | Declared by manifests; not built or tested here |
| x86_64 on arm64 via Rosetta 2 | Yes (macOS) | No | untested | macOS handles translation transparently; not explicitly exercised |
| macOS 14.x | Yes (per proc_hunter minimum) | No | untested | Host version not recorded as a tested matrix cell |
| macOS 15.x | Yes | No | untested | Declared compatible by manifests; not tested |
| macOS 16.x | Yes | No | untested | Declared compatible by manifests; not tested |
| Apple Silicon (M1/M2/M3/M4) | Yes | Partial | tested | arm64 code path exercised on this Apple Silicon host |
| Intel x86_64 | Yes | No | untested | No Intel host available |

## 3. How to extend this matrix

1. Add a row for each (architecture, macOS version, binary type) combination exercised.
2. Run `python -m pytest tests/integration tests/unit tests/regression -q` on each target host and record the result.
3. Mark a combination `tested` only after the full agent-10 scoped suites pass on that host.
4. Leave unsupported combinations (e.g. non-macOS OS) out of the supported list; manifests declare `os: macos`.

## 4. Limitations

- This report was generated from a single development host; it does not represent
  multi-arch or multi-OS validation.
- Rosetta 2 translation and Intel execution are declared compatible by the module
  manifests and macOS itself but are explicitly `untested` here.
- The native Endpoint Security system extension (agent-09, phase-4) has its own
  architecture/signing requirements not reflected in this module-level matrix.
