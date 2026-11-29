# Architecture — `cleanroom-architect`

**Generated & Verified by:** `cleanroom-architect`  
**Author:** Eric Luis Ortiz ([LinkedIn](https://www.linkedin.com/in/eortiztech/))  
**SPDX License:** `MIT`

---

## 1. Structural Summary

- **Analyzed Source Units:** `9` (`1897` lines of code)
- **Detected Architectural Layers:** `src/cleanroom_architect`, `tests`
- **Declared Runtime Dependencies:** `1`

---

## 2. Dependency & Layer Topology

```mermaid
flowchart TD
    N_analyzers_py["analyzers.py"] --> N_models_py["models.py"]
    N_cli_py["cli.py"] --> N_analyzers_py["analyzers.py"]
    N_cli_py["cli.py"] --> N_models_py["models.py"]
    N_cli_py["cli.py"] --> N_ollama_reviewer_py["ollama_reviewer.py"]
    N_cli_py["cli.py"] --> N_renderers_py["renderers.py"]
    N_cli_py["cli.py"] --> N_rules_py["rules.py"]
    N_ollama_reviewer_py["ollama_reviewer.py"] --> N_models_py["models.py"]
    N_renderers_py["renderers.py"] --> N_models_py["models.py"]
    N_rules_py["rules.py"] --> N_analyzers_py["analyzers.py"]
    N_rules_py["rules.py"] --> N_models_py["models.py"]
    N_test_cleanroom_architect_py["test_cleanroom_architect.py"] --> N_analyzers_py["analyzers.py"]
    N_test_cleanroom_architect_py["test_cleanroom_architect.py"] --> N_cli_py["cli.py"]
    N_test_cleanroom_architect_py["test_cleanroom_architect.py"] --> N_models_py["models.py"]
    N_test_cleanroom_architect_py["test_cleanroom_architect.py"] --> N_ollama_reviewer_py["ollama_reviewer.py"]
    N_test_cleanroom_architect_py["test_cleanroom_architect.py"] --> N_renderers_py["renderers.py"]
    N_test_cleanroom_architect_py["test_cleanroom_architect.py"] --> N_rules_py["rules.py"]
```

---

## 3. Module Inventory

| Module Path | Language | Layer | LOC | Key Exports | Concurrency / Traits |
| :--- | :---: | :---: | ---: | :--- | :--- |
| `src/cleanroom_architect/__init__.py` | `python` | `src/cleanroom_architect` | 12 | — | — |
| `src/cleanroom_architect/analyzers.py` | `python` | `src/cleanroom_architect` | 411 | `normalize_dep_name`, `infer_layer`, `PythonASTAnalyzer`, `CHeaderSourceAnalyzer`, `SwiftSourceAnalyzer` | — |
| `src/cleanroom_architect/cli.py` | `python` | `src/cleanroom_architect` | 273 | `audit_repository`, `synchronize_docs`, `install_pre_commit_hook`, `run_scan_benchmark`, `main` | — |
| `src/cleanroom_architect/models.py` | `python` | `src/cleanroom_architect` | 186 | `LanguageKind`, `Severity`, `ModuleSummary`, `DeclaredDependency`, `Finding` | `Protocol` |
| `src/cleanroom_architect/ollama_reviewer.py` | `python` | `src/cleanroom_architect` | 152 | `LocalSemanticReviewer` | — |
| `src/cleanroom_architect/renderers.py` | `python` | `src/cleanroom_architect` | 219 | `ArchitectureDocRenderer`, `ThirdPartyNoticesRenderer` | — |
| `src/cleanroom_architect/rules.py` | `python` | `src/cleanroom_architect` | 373 | `LayerBoundaryRule`, `DependencyWhitelistRule`, `SecretLeakRule`, `GenericPIILeakRule`, `CustomBlocklistRule` | — |
| `tests/__init__.py` | `python` | `tests` | 5 | — | — |
| `tests/test_cleanroom_architect.py` | `python` | `tests` | 266 | `test_protocol_runtime_conformance`, `test_clean_hybrid_repository_passes_with_zero_findings`, `test_catches_secrets_pii_and_cleanroomignore_blocklist`, `test_catches_unauthorized_deps_and_c_swift_layer_violations`, `test_local_ollama_semantic_reviewer_and_fallback` | — |

---

## 4. Enforced Architectural Guardrails

- **CoreC Zero Apple/ObjC Imports (`ARCH-001`):** `True`
- **CoreC Zero Dynamic Heap Allocation (`ARCH-001`):** `True`
- **Swift Unidirectional Layering (`ARCH-001`):** `True`
- **Approved Third-Party Dependencies (`ARCH-002`):** `pydantic`

---

## 5. Semantic Diff Review (`deterministic_static`)

**Summary:** Evaluated 1 modified file(s) across root using deterministic static AST boundary analysis.

- **Coupling Regression Detected:** `False`
- **Impacted Layers:** `root`
