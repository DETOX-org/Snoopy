# Feature Specification: Unified Scam Dataset & Vector-Embedding Schema (Scams 1–78)
> **Feature ID:** `FEAT-004`  
> **Status:** `ACTIVE`  
> **Lead / Owner:** `anshul_prajapati`  
> **Target Release:** Standalone & Android Studio (Google Play)  
> **Parent Architecture:** [standalone_vs_android_architecture.md](file:///c:/Users/anshul%20prajapati/OneDrive/Desktop/Snoopy/docs/features/standalone_vs_android_architecture.md)

---

## 1. Executive Summary & Problem Statement
- **What scam problem does this feature solve?**  
  Provides the unified, complete, normalized knowledge base covering all **78 Indian & global scam archetypes** (Scams 1–78), previously split across 4 independently authored JSON datasets (`scams_1_19.json`, `scams_20_40.json`, `snoopy_scam_dataset_41-58_combined.json`, `snoopy_scams_59_78.json`).
- **User Experience Goal:**  
  Power fast, accurate multilingual (English, Hinglish, Hindi) vector-similarity matching + lightweight rule signals so Snoopy can identify likely scam patterns, predict the scammer's next move from `stage_flow`, and show calm, actionable warnings before the user loses money or data.

---

## 2. System Architecture Blueprint

### 2.1 Component Breakdown
```mermaid
graph TD
    Parts[4 Split Datasets: 1-19, 20-40, 41-58, 59-78] --> Audit[Multi-Agent Audit & Normalization]
    Audit --> Unified[Unified Dataset: core/dataset/snoopy_scam_dataset_1_78_unified.json]
    Unified --> EmbIndex[Precomputed Vector Embedding Records / Chunks]
    Unified --> RuleLayer[Regex Patterns & Weighted Keywords]
    Unified --> StageEngine[Stage Flow & Next-Step Predictor]
    Unified --> HardNeg[Hard Negatives Calibration Set]
    EmbIndex --> CoreEngine[Platform-Agnostic Core Engine]
    RuleLayer --> CoreEngine
    StageEngine --> CoreEngine
    CoreEngine --> Standalone[Standalone App / Web / CLI]
    CoreEngine --> Android[Android Studio App / Local Assets & Room/ONNX]
```

- **Unified Dataset (`/core/dataset/...`)**: Platform-agnostic canonical JSON + normalized embedding-ready documents and index metadata.
- **Standalone Runner**: Directly loads unified JSON + vector index in Python/Node/Browser.
- **Android Studio Bridge**: Bundles compact assets (quantized/compressed embeddings + unified rules/warnings) inside APK/App Bundle with zero `READ_SMS` policy violations.

---

## 3. End-to-End Workflow & Data Flow

```mermaid
sequenceDiagram
    autonumber
    actor User as User (India)
    participant Client as Snoopy UI (Standalone / Android)
    participant Norm as Input Normalizer (<URL> / <PHONE>)
    participant Vec as Multilingual Vector Search (Top-K)
    participant Rules as Regex & Weighted Keyword Booster
    participant Flow as Stage Flow & Next-Step Engine

    User->>Client: Paste suspicious message / call description / link
    Client->>Norm: Normalize defanged/live URLs & phone numbers; extract TLD/signals
    Norm->>Vec: Embed normalized text (EN / Hinglish / HI) & query Top-K scam/sample vectors
    Norm->>Rules: Evaluate regex_patterns & weighted_keywords
    Vec-->>Flow: Candidate scam_id + stage_no + cosine similarity
    Rules-->>Flow: Supporting heuristic signal boost
    Flow-->>Client: Pattern match + confidence + likely_next_step + plain-language warning
```

---

## 4. Dual-Target Implementation Matrix

| Capability / Concern | Standalone Application | Android Studio Published App |
| :--- | :--- | :--- |
| **Dataset Loading** | Direct JSON / JSONL load from `core/dataset/` | Bundled in `android/app/src/main/assets/` or synced local store |
| **Embedding Execution** | Local Python/JS runtime or API embedding service | On-device TFLite/ONNX multilingual encoder or lightweight backend |
| **Rule & Regex Layer** | Platform-agnostic regex & keyword evaluator | Same rule JSON evaluated in Kotlin/shared core |
| **Hard Negative Guardrails** | Evaluated in test suite & confidence calibration | Prevents false-positive panic alerts on real bank/OTP/delivery alerts |
| **Storage & Footprint** | Full dataset + metadata | Compact runtime bundle (stripping authoring-only bloat if needed) |

---

## 5. File Map & Code Ownership

- **Source Parts (Read/Preserved):**
  - `Snoppy Required/scams_1_19.json`
  - `Snoppy Required/scams_20_40.json`
  - `Snoppy Required/snoopy_scam_dataset_41-58_combined.json`
  - `Snoppy Required/snoopy_scams_59_78.json`
- **Unified Dataset & Optimization Outputs (Created):**
  - [core/dataset/snoopy_scam_dataset_1_78_unified.json](file:///c:/Users/anshul%20prajapati/OneDrive/Desktop/Snoopy/core/dataset/snoopy_scam_dataset_1_78_unified.json)
  - [core/dataset/snoopy_embedding_corpus_1_78.jsonl](file:///c:/Users/anshul%20prajapati/OneDrive/Desktop/Snoopy/core/dataset/snoopy_embedding_corpus_1_78.jsonl)
  - [core/dataset/snoopy_eval_heldout_1_78.jsonl](file:///c:/Users/anshul%20prajapati/OneDrive/Desktop/Snoopy/core/dataset/snoopy_eval_heldout_1_78.jsonl)
  - [core/dataset/DATASET_SCHEMA_AND_PLAN.md](file:///c:/Users/anshul%20prajapati/OneDrive/Desktop/Snoopy/core/dataset/DATASET_SCHEMA_AND_PLAN.md)
  - [tools/normalize.mjs](file:///c:/Users/anshul%20prajapati/OneDrive/Desktop/Snoopy/tools/normalize.mjs), [tools/merge_and_validate.mjs](file:///c:/Users/anshul%20prajapati/OneDrive/Desktop/Snoopy/tools/merge_and_validate.mjs), [tools/export_android_bundle.mjs](file:///c:/Users/anshul%20prajapati/OneDrive/Desktop/Snoopy/tools/export_android_bundle.mjs), [tools/eval_rules_and_corpus.mjs](file:///c:/Users/anshul%20prajapati/OneDrive/Desktop/Snoopy/tools/eval_rules_and_corpus.mjs)
  - [android/app/src/main/assets/snoopy/snoopy_runtime_1_78.json](file:///c:/Users/anshul%20prajapati/OneDrive/Desktop/Snoopy/android/app/src/main/assets/snoopy/snoopy_runtime_1_78.json) & [bundle_manifest.json](file:///c:/Users/anshul%20prajapati/OneDrive/Desktop/Snoopy/android/app/src/main/assets/snoopy/bundle_manifest.json)

---

## 6. Security, Privacy & False Positive Mitigation
- **Synthetic Only**: All scam samples are synthetic; no real victim PII.
- **Entity Normalization**: `<URL>` and `<PHONE>` placeholders applied in `normalized_text` for embeddings, while preserving TLD/channel/signal metadata separately.
- **Non-Verdict Language**: Warnings state confidence & pattern match rather than claiming absolute proof of fraud.
- **Hard Negatives**: Legitimate bank, delivery, UPI, e-challan, and job messages included to calibrate thresholds and suppress false alarms.
