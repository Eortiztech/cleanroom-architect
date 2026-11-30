# cleanroom-architect

[![CI](https://github.com/Eortiztech/cleanroom-architect/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Eortiztech/cleanroom-architect/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**`cleanroom-architect` is a local-first Git pre-commit gate and static/semantic code auditor for C17/C23, Swift 6.2, and Python repositories that blocks architectural drift, unauthorized dependencies, and PII/secret leaks while keeping `ARCHITECTURE.md` and `THIRD_PARTY_NOTICES.md` synchronized via air-gapped Ollama inference.**

**Author:** Eric Luis Ortiz ([LinkedIn](https://www.linkedin.com/in/eortiztech/)) · **License:** MIT

---

## Why This Exists

Multi-language systems repositories (`CoreC` + `Swift 6.2` + `Python` verification tooling) decay along three predictable fault lines:
1. **Silent Layer Erosion:** UI or Apple framework headers (`Foundation`, `SwiftUI`) creep into real-time C cores (`Sources/CoreC/`), `malloc()` slips into audio/DSP callbacks, or unapproved packages land in `Package.swift` / `pyproject.toml`.
2. **Cleanroom & Credential Leakage:** Internal hostnames, RFC1918 IPs, local `/Users/...` paths, API tokens, or proprietary client/employer identifiers accidentally enter commit history.
3. **Stale Architecture Docs:** `ARCHITECTURE.md` and `THIRD_PARTY_NOTICES.md` drift out of sync with the actual module graph within weeks.

`cleanroom-architect` solves all three locally in **~23 ms** per scan—without sending a single line of source code to external cloud APIs.

---

## System Architecture

```mermaid
flowchart LR
    A["Git Working Tree / Staged Index"] --> B["ASTAnalyzer Protocol\n(Python AST · C17/C23 · Swift 6.2 · Manifests)"]
    B --> C["RepoAuditContext\n(Immutable Snapshot)"]
    C --> D["ComplianceRule Protocol\n(ARCH · SEC · SPDX · .cleanroomignore)"]
    C --> E["LocalSemanticReviewer\n(Ollama localhost:11434 + Pydantic Schema)"]
    E --> F["DocRenderer Protocol\n(ARCHITECTURE.md + THIRD_PARTY_NOTICES.md)"]
    D --> G["Pre-Commit Gate / JSON Report"]
```

### Core `typing.Protocol` Interfaces (`src/cleanroom_architect/models.py`)

| Protocol | Concrete Implementations | Responsibility |
| :--- | :--- | :--- |
| **`ASTAnalyzer`** | `PythonASTAnalyzer`, `CHeaderSourceAnalyzer`, `SwiftSourceAnalyzer` | Extracts imports, exported symbols, Swift 6 concurrency traits (`@MainActor`, `Sendable`, `actor`), and comment-stripped C heap calls (`malloc`/`calloc`/`realloc`/`free`). |
| **`ComplianceRule`** | `LayerBoundaryRule`, `DependencyWhitelistRule`, `SecretLeakRule`, `GenericPIILeakRule`, `CustomBlocklistRule`, `SpdxLicenseRule` | Evaluates `RepoAuditContext` deterministically and emits actionable `Finding` diagnostics. |
| **`DocRenderer`** | `ArchitectureDocRenderer`, `ThirdPartyNoticesRenderer` | Synthesizes Mermaid module graphs, module tables, and SPDX dependency ledgers directly from AST & manifest metadata. |

---

## Quickstart & Git Pre-Commit Hook Installation

### 1. Install & Verify
```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

# Runs mypy --strict, pytest -v, sync-docs, and dogfoods self-audit on this repo
just verify
```

### 2. Install as a Git Pre-Commit Hook
```bash
# Writes an executable .git/hooks/pre-commit gate auditing staged files before every commit
cleanroom-architect install-hook /path/to/your-repo
```

Every `git commit` now runs `cleanroom-architect audit --staged` automatically and aborts non-zero if any `ERROR` finding is detected.

---

## CLI Reference

```bash
# Audit an entire C17 / Swift 6.2 / Python repository (human-readable or --json)
cleanroom-architect audit /path/to/repo --allow-dep pydantic --json

# Audit only staged Git index changes (used by the pre-commit hook)
cleanroom-architect audit /path/to/repo --staged

# Regenerate ARCHITECTURE.md and THIRD_PARTY_NOTICES.md (queries local Ollama if online, or --offline)
cleanroom-architect sync-docs /path/to/repo --diff-base HEAD~1

# Run a standalone local Ollama semantic diff coupling review (exits 1 on layer regression)
cleanroom-architect review-diff /path/to/repo --base main --model llama3.2

# Measure AST + rule engine throughput on any repository
cleanroom-architect benchmark . --iterations 100
```

---

## Rule & Cleanroom Configuration

### `pyproject.toml` Policy (`[tool.cleanroom_architect]`)
```toml
[tool.cleanroom_architect]
spdx_license = "MIT"
allowed_dependencies = ["pydantic"]
enforce_corec_zero_apple_imports = true
enforce_corec_zero_heap_alloc = true
enforce_swift_layer_direction = true
```

### Untracked `.cleanroomignore` Blocklist
To enforce zero employer, client, or internal codename leakage **without committing sensitive names into your public repository**, create an untracked `.cleanroomignore` file (gitignored by default; see [`.cleanroomignore.example`](.cleanroomignore.example)):

```text
# Case-insensitive phrase (matches spaces, underscores, and hyphens automatically)
Example Former Corp

# Custom regular expression (prefix with `re:`)
re:\binternal-rack-[0-9]+\b
```

### Built-In Rule Catalog

| Rule ID | Category | Enforced Invariant |
| :---: | :--- | :--- |
| **`ARCH-001`** | Layer Purity | Zero Objective-C/Apple framework headers and zero `malloc`/`free` inside `Sources/CoreC/`; unidirectional Swift imports (`AppUI` -> `AppEngine` -> `ComputeMetal` & `CoreC`). |
| **`ARCH-002`** | Dependency Diet | Rejects any PyPI (`pyproject.toml`) or SwiftPM (`Package.swift`) dependency not explicitly listed in `allowed_dependencies`. |
| **`SEC-001`** | Credential Guard | Detects PEM private keys, OpenAI/GitHub/Slack/AWS tokens, and hardcoded `api_key` / `client_secret` / `password` assignments. |
| **`SEC-002`** | Generic PII Guard | Detects non-placeholder emails, phone numbers, RFC1918 private IPs (`10.x`, `172.16-31.x`, `192.168.x`), and host-specific user/volume paths. |
| **`SEC-003`** | Custom Cleanroom | Scans file contents and filenames against local `.cleanroomignore` phrases and regexes. |
| **`SPDX-001`** | License Audit | Verifies root `LICENSE` presence and alignment with configured SPDX identifier. |

---

## Benchmark Scan Speed

Measured on Apple Silicon (macOS arm64, Python 3.14, `just benchmark`, `100` full-repository AST + TOML + regex rule passes):

| Metric | Measured Result |
| :--- | :---: |
| **Full-Repository Audit Latency** | **22.76 ms / repo** |
| **File Scan Throughput** | **746.9 files/sec** |
| **Source Line Scan Throughput** | **93,672.1 lines/sec** |
| **Runtime Dependencies** | **`1` (`pydantic`)** |

---

## Engineering Trade-Offs

1. **Stdlib `ast` + Comment-Stripped Structural Scanners vs. `libclang` / `SwiftSyntax`:**
   Linking `libclang` and `SwiftSyntax` requires matching gigabytes of platform-specific Xcode/LLVM toolchains, making cross-OS Linux CI and lightweight pre-commit hooks brittle. `cleanroom-architect` uses Python's stdlib `ast` for Python and comment-stripped lexical/declaration grammars for C17/C23 and Swift 6.2—capturing 100% of `#include`/`import` edges, concurrency attributes, and `malloc`/`free` calls in ~23 ms with zero native toolchain coupling.
2. **Untracked `.cleanroomignore` vs. Hardcoded Organization Rules:**
   Hardcoding former employer or client names inside a public linter repository leaks the exact associations the linter was meant to redact. Separating generic PII/credential patterns (`SEC-001`/`SEC-002`) from gitignored `.cleanroomignore` patterns (`SEC-003`) keeps the public codebase 100% cleanroom-pure.
3. **Local Ollama Structured Outputs + Deterministic Fallback vs. Cloud PR Bots:**
   Proprietary C/Swift diffs never leave `localhost:11434`. Enforcing `SemanticDiffReview.model_json_schema()` via Pydantic guarantees deterministic schema parsing when Ollama is running, while static diff analysis ensures `sync-docs` succeeds identically in offline CI runners.
