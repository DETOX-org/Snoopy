# Project Snoopy — Final Upgraded Unified Dataset & Vector-Embedding Master Plan (Scams 1–78)

> **Role:** Lead Dataset & Vector-Embedding Architect (Top Agent)  
> **Phase:** Phase B — Final Upgraded Plan (incorporating all 4 Part-Inspector Audits + Node.js v24.15.0 Build Pipeline)  
> **Feature Spec:** [unified_scam_dataset_and_embeddings.md](file:///c:/Users/anshul%20prajapati/OneDrive/Desktop/Snoopy/docs/features/unified_scam_dataset_and_embeddings.md) (`FEAT-004`)  
> **Primary Outputs:**  
> - `core/dataset/snoopy_scam_dataset_1_78_unified.json`  
> - `core/dataset/snoopy_embedding_corpus_1_78.jsonl`  
> - `core/dataset/DATASET_SCHEMA_AND_PLAN.md` (this specification)

---

## 1. Executive Summary & Host Environment Decisions

1. **Zero-Dependency Node.js v24.15.0 Toolchain:** Python is **not** installed on this Windows host; **Node.js v24.15.0** IS installed and verified. All dataset merging, schema validation, deterministic normalization (`<URL>`, `<PHONE>`, etc.), defang/PII linting, cross-part graph compilation, JSONL corpus export, and unit/contract tests MUST be implemented in **zero-dependency ES Modules (`.mjs`)** using Node.js built-ins (`node:fs`, `node:path`, `node:test`, `node:assert`, `node:crypto`).
2. **Unified Relational Architecture (v2.0.0):** Adopts Part 3's top-level relational object (`metadata`, `scams[]`, `hard_negatives[]`, `regex_patterns[]`, `tactic_dictionary[]`, `scam_similarity[]`, `scam_chains[]`, `eval_protocol`) fused with Part 4's strict per-scam taxonomy (`snp_id`, `slug`, `aliases`, `taxonomy`, `severity`, `boundaries`, weighted `red_flags`, `benign_lookalikes`, `recovery`, `reporting`, `provenance`) and lossless preservation of every Part 1–4 field.
3. **Strict Dual-Target Separation:** `core/dataset/` and `core/` normalization/scoring code contain **zero `android.*` imports**. Standalone loads the full JSON/JSONL directly; Android Studio consumes a compact build-time export (`snoopy_runtime_1_78.json` + INT8 quantized embeddings) with **zero `READ_SMS` permissions**.
4. **Safety & Non-Verdict Guarantee:** 100% synthetic examples, RFC-2606 `.example` or defanged `hxxp://...[.]...` URLs, masked phone numbers (`98xxxxxx12`), calm non-verdict user copy in `en`, `hinglish`, and `hi` (Devanagari).

---

## 2. Canonical Unified JSON Schema (`core/dataset/snoopy_scam_dataset_1_78_unified.json`)

### 2.1 Top-Level Structure

```json
{
  "metadata": {
    "schema_version": "2.0.0",
    "dataset_name": "Snoopy Unified Scam Intelligence Dataset (1-78)",
    "total_scams": 78,
    "id_range": { "min": 1, "max": 78 },
    "snp_id_range": { "min": "SNP-001", "max": "SNP-078" },
    "languages_supported": ["en", "hinglish", "hi"],
    "safety_policy": {
      "synthetic_only": true,
      "pii_masked": true,
      "urls_defanged_or_rfc2606": true,
      "no_working_exploits": true,
      "non_verdict_user_copy": true
    },
    "normalization_policy": {
      "url_token": "<URL>",
      "phone_token": "<PHONE>",
      "email_token": "<EMAIL>",
      "upi_token": "<UPI_ID>",
      "amount_token": "<AMOUNT>",
      "otp_token": "<OTP>",
      "id_token": "<ID>"
    },
    "part_sources": [
      { "part": 1, "file": "Snoppy Required/scams_1_19.json", "scam_ids": "1-19", "count": 19 },
      { "part": 2, "file": "Snoppy Required/scams_20_40.json", "scam_ids": "20-40", "count": 21 },
      { "part": 3, "file": "Snoppy Required/snoopy_scam_dataset_41-58_combined.json", "scam_ids": "41-58", "count": 18 },
      { "part": 4, "file": "Snoppy Required/snoopy_scams_59_78.json", "scam_ids": "59-78", "count": 20 }
    ],
    "generated_at": "ISO-8601 UTC timestamp"
  },
  "scams": [ /* 78 Canonical Scam Objects ordered scam_id 1..78 */ ],
  "hard_negatives": [ /* Global + Part 1-4 hard negatives (>= 120 total across 1-78) */ ],
  "regex_patterns": [ /* Portable defang-aware regex boosters with safe_exceptions */ ],
  "tactic_dictionary": [ /* Unified psychological & operational tactics covering all 78 scams */ ],
  "scam_similarity": [ /* Sparse thresholded top-K similarity edges across 1..78 */ ],
  "scam_chains": [ /* Multi-scam escalation sequences across 1..78 */ ],
  "eval_protocol": { /* Split governance, FPR/Recall targets, reserved held_out_real_slot */ }
}
```

### 2.2 Global Supporting Collections & Dual-Target Graph Design

1. **`hard_negatives[]` (Target: >= 120 items covering all 78 scams across `en`, `hinglish`, `hi`)**
   - Unifies Part 3's 31 global items, Part 4's 60 lifted items (enriched with `language`, `channel`, `resembles_scam_ids`), plus newly authored items for Part 1 (19+) and Part 2 (21+), and expanded `hinglish`/`hi` coverage for Part 3.
   - Schema:
     - `hn_id` (`"HN-001"`...)
     - `category` (`banking_otp`, `courier_delivery`, `government_notice`, `upi_transaction`, `job_offer`, `utility_bill`, `telecom_kyc`, `ecommerce_refund`, `investment_tax`, `police_legal_notice`)
     - `resembles_scam_ids` (`int[]`, non-empty, mapping to IDs in `1..78`)
     - `channel` (16-value normalized `snake_case` enum)
     - `language` (`en | hinglish | hi`)
     - `text` (defanged/masked benign synthetic message)
     - `normalized_text` (processed by `tools/normalize.mjs`)
     - `why_benign` (clear rationale explaining safe markers)
     - `distinguishing_cues[]` (e.g., `"official .gov.in domain"`, `"no external link; directs user to check inside official app"`)
     - `split` (`calib_hn` | `held_out_synthetic`)

2. **`regex_patterns[]` (Defang-Aware + Safe-Exception Guarded)**
   - **Audit Fix:** Part 3's `url_shortener` and `suspicious_tld_url` failed on defanged `hxxp://...[.]...` URLs, and Scams `47` and `53` had zero regex coverage.
   - **Canonical Rule:** Every URL-matching pattern MUST either match both live and defanged forms (`h(?:tt|xx)ps?://`, `(?:\.|\[.\])`) OR execute against a deterministically **refanged copy** of the text produced inside `tools/normalize.mjs` (never executed against live external systems — string matching only!).
   - Schema: `pattern_id` (`"RX-001"`...), `name`, `pattern`, `flags` (`"i"`), `signal_type`, `weight` (`0.05..0.25`), `applies_to_scam_ids` (`int[]` covering 1–78 including explicit rules for `47` & `53`), `safe_exceptions[]` (e.g. `\\.gov\\.in$`, `\\.nic\\.in$`), `description`.

3. **`tactic_dictionary[]` (100% Referential Integrity)**
   - **Audit Fix:** Part 3's `tactic_dictionary[30]` (`personal_data_request`) had an empty description, and 38 `samples[].signals` were absent from `tactic_dictionary`.
   - **Canonical Rule:** Every tag appearing in `scams[].tactic_tags[]` or `scams[].samples[].signals[]` MUST resolve to a canonical entry in `tactic_dictionary[]` (or an explicit `aliases[]` list on a `tactic_dictionary` entry), with non-empty `description`, `psychological_lever`, and `example_cues[]`.

4. **`scam_similarity[]` — Dual-Target Compact Design Decision**
   - **Decision:** Rather than storing a bloated dense `C(78,2) = 3,003`-edge matrix (~500 KB of mostly `< 0.20` noise), Snoopy stores a **sparse thresholded undirected top-K graph**:
     - Retain the **top 5–8 meaningful neighbors per scam** with `similarity_score >= 0.45` (~250–400 deduplicated undirected edges across `1..78`, ~45 KB JSON).
     - Computed deterministically by `tools/merge_and_validate.mjs` from weighted similarity over `tactic_tags`, `taxonomy`, `typical_channels`, `what_they_steal`, plus explicit Part 2 `#ID` links, Part 3 edges, and Part 4 `related[]` links.
   - Schema: `edge_id`, `source_scam_id`, `target_scam_id`, `relation_type` (`variant_of | shared_pretext | shared_channel_mechanism | impersonation_sibling | escalation_neighbor`), `similarity_score` (`0.45..1.0`), `shared_tactics[]`, `rationale`.

5. **`scam_chains[]` (Cross-Part Escalation Sequences 1–78)**
   - Bridges all 4 parts (e.g., Job/Task Scam -> Fake Tax/Withdrawal Fee -> Recovery Scam; Digital Arrest -> Mule Account / Crypto Conversion; Fake KYC -> Screen Share -> Banking Drain).
   - Fixes Part 3 `scam_chains[17]` (`43 -> 48`) vs `ID 43.likely_next_scam_ids` consistency (both must agree!).
   - Schema: `chain_id`, `name`, `sequence_scam_ids` (`int[]`), `trigger_condition`, `transition_cues[]`, `prevention_break_point`.

6. **`eval_protocol`**
   - `splits`: `train` (~75% samples + `stage_anchor` + `user_report` + `scam_profile`), `dev` (~10%), `calib_hn` (~75% of `hard_negatives`), `held_out_synthetic` (~15% stratified across all 78 scams & 3 languages + ~25% of `hard_negatives`), and `held_out_real_slot` (`status: "reserved_empty"` schema for post-unification anonymized real-world testing).
   - Target Gates: Top-1 Scam Recall `>= 0.85`, Top-3 Recall `>= 0.94`, Stage Prediction Accuracy `>= 0.80`, Hard-Negative False Positive Rate `< 3.0%` at strong-match threshold.

---

### 2.3 Canonical Per-Scam Schema (`scams[]`, IDs 1..78)

Every scam `1..78` MUST contain all keys below (no missing keys; `[]` for legitimately empty optional lists):

```json
{
  "scam_id": 1,
  "snp_id": "SNP-001",
  "slug": "upi-collect-request-refund-scam",
  "scam_name": "Canonical Scam Name",
  "aliases": ["Alternate Name", "Local Hinglish/Hindi Name"],

  "category": "financial_upi_payment",
  "taxonomy": {
    "domain": "financial | impersonation | employment | romance_social | malware_remote | ecommerce | government_legal | crypto_investment | telecom_utility",
    "vector": "sms | whatsapp | voice_call | qr_upi | web_phishing | social_dm | app_install",
    "fraud_type": "specific sub-type",
    "impersonated_entity_type": "bank | police_cbi | utility | courier | employer | ecommerce | telecom | govt_tax | none"
  },
  "risk_level": "critical | high | medium | low",
  "severity": {
    "financial_impact": "high",
    "identity_risk": "medium",
    "urgency_pressure": "high",
    "target_vulnerability": ["elderly", "general_upi_users"]
  },

  "profile": {
    "what_it_is": "Clear 2-3 sentence canonical definition.",
    "summary": "1-sentence UI summary card.",
    "boundaries": {
      "includes": ["What falls inside this archetype"],
      "excludes": ["Distinctions from adjacent archetypes"],
      "closest_confusable_scam_ids": [12]
    },
    "how_it_unfolds": "Narrative walkthrough of the typical scam arc.",
    "updated_variants": ["2024-2026 evolved variations"],
    "how_it_was_exposed": "Public advisories / victim reports / enforcement actions (preserved from Part 1/4).",
    "actor_profile": "Typical attacker persona/setup",
    "typical_targets": ["ordinary_citizens", "senior_citizens"],
    "typical_channels": ["whatsapp", "sms", "phone_call"],
    "scammer_goal": "Primary objective",
    "what_they_steal": ["money_via_upi", "otp"],
    "artifacts_requested": ["upi_pin", "screen_share_app"]
  },

  "tactic_tags": ["authority_impersonation", "manufactured_urgency"],
  "psychological_triggers": ["fear_of_loss", "urgency"],

  "red_flags": {
    "structured": [
      {
        "flag_id": "RF-001-01",
        "signal": "Asks to enter UPI PIN to 'receive' money",
        "tactic_tag": "payment_inversion",
        "weight": 0.95,
        "note": "Receiving money via UPI never requires entering a PIN."
      }
    ],
    "plain_strings": [
      "Asks to enter UPI PIN to receive money"
    ]
  },

  "keywords": {
    "en": ["..."],
    "hinglish": ["..."],
    "hi": ["..."]
  },
  "weighted_keywords": [
    { "term": "enter upi pin to receive", "lang": "en", "weight": 0.95 },
    { "term": "pin daalo paise aayenge", "lang": "hinglish", "weight": 0.90 },
    { "term": "पैसे पाने के लिए पिन", "lang": "hi", "weight": 0.90 }
  ],
  "benign_lookalikes": [
    "Legitimate merchant refund initiated back to source card without PIN or link."
  ],

  "how_users_describe_it": [
    { "lang": "en", "text": "Someone claiming to be support sent a request asking me to enter my UPI PIN to receive a refund." },
    { "lang": "hinglish", "text": "Ek bande ne bola galti se paise bhej diye, ab approve karne bol raha hai." },
    { "lang": "hi", "text": "एक व्यक्ति ने कहा कि रिफंड पाने के लिए यूपीआई पिन डालें।" }
  ],

  "stage_flow": [
    {
      "stage_no": 1,
      "stage_name": "Hook / Pretext Contact",
      "kill_chain_phase": "lure",
      "scammer_action": "Contacts victim posing as buyer/support promising instant refund.",
      "example_phrase": "Sir aapka refund ready hai, main QR/collect bhej raha hoon.",
      "observable_cues": ["unsolicited_whatsapp_call", "manufactured_urgency"],
      "user_intervention": "Pause and verify inside the official merchant app.",
      "escalation_risk": "medium"
    }
  ],

  "samples": [ /* >= 8-10 samples/scam covering en, hinglish, hi & stages 1..N */ ],

  "user_warning_text": {
    "en": "This closely resembles a known [Scam Pattern]. Snoopy highlights pattern risk rather than certainty, but entering a UPI PIN or tapping unknown links is unsafe. Verify via official channels first.",
    "hinglish": "Yeh message ek jaane-pehchaane [Scam Pattern] se milta-julta lag raha hai. Anjaan link par click na karein aur paise paane ke liye UPI PIN na daalein.",
    "hi": "यह संदेश एक प्रचलित [Scam Pattern] जैसा प्रतीत होता है। कृपया अनजान लिंक पर क्लिक न करें और पैसे प्राप्त करने के लिए कभी यूपीआई पिन न डालें।"
  },
  "preventive_actions": [
    "Never enter your UPI PIN or scan a QR code to receive money."
  ],
  "recovery": [
    "Immediately call your bank fraud desk to freeze outgoing UPI/cards."
  ],
  "reporting": [
    "Call National Cyber Crime Helpline 1930 immediately.",
    "Report at cybercrime.gov.in and Sanchar Saathi Chakshu."
  ],

  "related_scam_ids": [
    { "scam_id": 12, "snp_id": "SNP-012", "relation": "shared_payment_mechanism" }
  ],
  "likely_next_scam_ids": [45, 62],

  "provenance": {
    "source_part": 1,
    "original_id": "1",
    "sources": ["RBI Kehta Hai", "I4C / cybercrime.gov.in"],
    "audit_status": "canonical_v2_verified",
    "synthetic_only": true
  }
}
```

### 2.4 Canonical Per-Sample Schema (`scams[].samples[]`)

```json
{
  "sample_id": "SNP-001-S01",
  "source_type": "scammer_message | scammer_call_script | user_report",
  "channel": "whatsapp",
  "language": "en | hinglish | hi",
  "stage_no": 1,
  "stage_name": "Hook / Pretext Contact",
  "text": "Dear user, your cashback of Rs. 2,500 is pending. Tap hxxps://pay-claim[.]example/upi or call 98xxxxxx12.",
  "normalized_text": "Dear user, your cashback of <AMOUNT> is pending. Tap <URL> or call <PHONE>.",
  "extracted_features": {
    "has_url": true,
    "url_tlds": [".example"],
    "url_cues": ["non_official_domain"],
    "has_phone": true,
    "has_upi": false,
    "has_email": false,
    "has_amount": true,
    "has_otp": false
  },
  "signals": ["fake_reward_lure", "suspicious_link", "manufactured_urgency"],
  "likely_next_step": "Scammer will send a UPI collect request asking victim to enter UPI PIN.",
  "recommended_intervention": "Do not tap the link or call back; check cashback inside the official app.",
  "synthetic": true,
  "split": "train"
}
```

#### Strict Enum & Stage Rules
1. **`source_type` enum (3 canonical values):**
   - `scammer_message` (SMS, WhatsApp, email, DM, popup, QR/web text) — `stage_no` MUST be `1..len(stage_flow)`.
   - `scammer_call_script` (voice call / IVR / video-call script snippet) — `stage_no` MUST be `1..len(stage_flow)`.
   - `user_report` (victim/elderly narrative description of what happened) — `stage_no` may be `0` (`stage_name: "Victim Report / Multi-Stage Summary"`) OR a specific `1..N` stage if clearly anchored to one stage.
2. **`channel` enum (16 canonical `snake_case` values):**
   `sms`, `whatsapp`, `phone_call`, `email`, `telegram`, `instagram_dm`, `facebook_marketplace`, `upi_app_collect`, `qr_code_offline`, `fake_website`, `job_portal`, `dating_app`, `browser_popup`, `ivr_robocall`, `phone_settings`, `other`.
   *(Note: `phone_settings` explicitly added per Part 4 Audit for `SNP-070` SIM-swap/call-forwarding/device-settings vector; all ad-hoc strings like `"Phone"`, `"SMS/WhatsApp"`, `"Voice Call"` map cleanly into this 16-value enum.)*
3. **`language` enum (3 canonical values):** `en`, `hinglish` (maps Part 4 `"hi-en"`), `hi` (Devanagari Hindi).

---

## 3. Exact Per-Part Repair & Completion Blueprint (Audits 1–4)

### 3.1 Part 1 Repair Blueprint (`scams_1_19.json`, IDs 1–19)
- **Schema Migration:** Losslessly migrate all 11 legacy keys (`what_it_is`, `how_it_unfolds`, `updated_version`, `how_it_was_exposed`, `what_they_steal`, `features`, `keywords`, `messages`, `sources`) into canonical v2.0.0 fields.
- **Channel Normalization:** Normalize all **31 unnormalized channel labels** across the 38 legacy messages into the 16-value `snake_case` enum.
- **Structural Enrichment (All 19 Scams):** Generate `category`, `taxonomy`, `risk_level`/`severity`, `profile.boundaries`, `tactic_tags`, `red_flags` (`structured[]` + `plain_strings[]`), `stage_flow[]` (4–5 numbered stages per scam), `keywords.{en,hinglish,hi}`, `weighted_keywords`, `how_users_describe_it` (EN/Hinglish/HI), `user_warning_text.{en,hinglish,hi}`, `preventive_actions`, `recovery`, `reporting`, `related_scam_ids`, and `likely_next_scam_ids`.
- **Targeted Thinness & India-Framing Fixes:**
  - **IDs 13–19:** Expand thin `keywords` (currently 6/scam) to >= 10 `en` + >= 6 `hinglish` + >= 6 `hi`.
  - **IDs 15, 17:** Expand short `messages` into realistic multi-sentence synthetic messages.
  - **ID 19:** Enrich short `what_they_steal`.
  - **ID 9:** Enrich short `how_it_was_exposed` into `profile.how_it_was_exposed` and `provenance`.
  - **IDs 12, 14, 15, 16, 17:** Add explicit Indian context/framing (INR `₹`, Indian banks/UPI/courier/telecom/entities) alongside global context.
  - **IDs 3–7, 9–19:** Add defanged URL / masked phone / UPI signal diversity in samples (currently only IDs `1, 2, 8` include URL/phone patterns).
- **Sample Expansion:** Expand from 2 EN-only messages/scam (38 total) to **>= 8–10 samples/scam** (~160–190 total) covering `scammer_message`, `scammer_call_script` (for voice/IVR scams), and `user_report`, across `en`, `hinglish`, and `hi` (Devanagari) and spanning stages `1..N`.
- **Hard Negatives:** Author **>= 19 Part-1 hard negatives** (`en`, `hinglish`, `hi`) covering legitimate alerts resembling IDs 1–19.

### 3.2 Part 2 Repair Blueprint (`scams_20_40.json`, IDs 20–40)
- **Stage Anatomy Upgrade:** Parse `step_by_step_attack_anatomy[]` (5 items/scam formatted `"Stage N - Name: ..."`) into structured 5-stage `stage_flow[]` objects with `kill_chain_phase`, `scammer_action`, `example_phrase`, `observable_cues`, `user_intervention`, `escalation_risk`.
- **Narrator Leakage Fixes:** Rewrite samples **`#21.3`, `#24.3`, `#32.2`, `#37.2`** (and inspect/clean **`#24.1`, `#25.2`, `#32.3`, `#34.2`**) to remove third-person narrator leakage (`"Scammer sends..."`) so `text` is pure in-character synthetic copy or cleanly tagged `user_report`.
- **Placeholder, Currency & Defang Standardization:**
  - Replace all **18 ad-hoc `[...]` placeholders** with canonical synthetic defanged/masked literals in `text` (e.g., `hxxps://verify-portal[.]example`, `98xxxxxx12`, `₹14,999`) AND verify deterministic mapping to `<URL>`, `<PHONE>`, `<AMOUNT>`, `<ID>`, `<OTP>` in `normalized_text`.
  - Mask/normalize **8 unmasked `₹` amounts** consistently and defang raw **`accounts.google.com.`** -> `hxxps://accounts[.]google[.]com` or RFC-2606 `accounts-verify.example`.
- **Channel Normalization:** Normalize all **24 ad-hoc `channel` labels** across the 63 samples into canonical `snake_case`.
- **Language & Source-Type Expansion:**
  - Add missing **Hinglish phrasing to `#23`** in `how_users_describe_it` (currently 20/21 have Hinglish; `#23` is missing it).
  - Expand `samples[]` from 3 EN-only samples/scam to **>= 8–10 samples/scam** (~180–210 total), adding `hinglish` and `hi` (Devanagari) `scammer_message`, `scammer_call_script` (for voice scams), and `user_report` samples spanning stages `1..5`.
  - Synthesize `keywords.{en,hinglish,hi}`, `weighted_keywords`, `category`, `risk_level`/`severity`, `red_flags`, `user_warning_text.{en,hinglish,hi}`, `recovery`, `reporting`.
- **Cross-Ref Parsing & Provenance:**
  - Parse all **84 prose `#ID` cross-references** (`#2, #3, #7, #9, #20..40`) in `cross_scam_pattern_similarities` into structured `related_scam_ids` / `likely_next_scam_ids` and candidate `scam_similarity` edges across `1..78`.
  - Add 1 additional `provenance.sources` citation each to **`#23` and `#28`** (bringing all 21 scams to 4 sources).
- **Hard Negatives:** Author **>= 21 Part-2 hard negatives** (`en`, `hinglish`, `hi`).

### 3.3 Part 3 Repair Blueprint (`snoopy_scam_dataset_41-58_combined.json`, IDs 41–58)
- **Tactic Dictionary & Signal Integrity:**
  - Fix **`tactic_dictionary[30]` (`personal_data_request`)** empty `description`.
  - Reconcile all **38 `samples[].signals`** currently missing from `tactic_dictionary` (either promote valid tactics into `tactic_dictionary` or map synonyms cleanly so 100% of `signals` validate).
- **Graph Consistency Fix:**
  - Fix **`ID 43.likely_next_scam_ids`** (currently `[]`) to include `48` matching **`scam_chains[17]` (`43 -> 48`)**, and verify bidirectional consistency across all 19 Part-3 chains.
- **Hindi Devanagari (`hi`) Completion:**
  - Add `keywords.hi` and `weighted_keywords` (`hi`) for all 18 Part-3 scams (currently 0 `hi` keywords).
  - Add `hi` (Devanagari) `samples[]` and `how_users_describe_it` / `user_warning_text.hi` to the **13 scams lacking Hindi** (currently only IDs `45, 49, 52, 54, 55` have `hi` samples).
- **Stage Coverage & Source-Type Fixes:**
  - Fill missing `stage_flow` sample coverage across the **15 incomplete scams** (especially **ID `45`** [only stage 1], **ID `47`** [only stage 2], **IDs `44` & `57`**, and **stage 4 across 11 scams**), targeting >= 1 message/script sample per stage for every scam.
  - Relabel phone-call scripts in **IDs `42`, `52`, `55`** from `scammer_message` -> `scammer_call_script`.
  - Normalize sample `channel` names (`"Phone"` -> `"phone_call"`, etc.).
  - Enforce explicit **`user_report` `stage_no: 0` handling** (Part 3 has 55 `user_report` samples with `stage_no: 0`; see Section 4.6 for stage prediction fallback).
- **Regex & Hard Negative Fixes:**
  - Upgrade `regex_patterns` (`url_shortener`, `suspicious_tld_url`) to be **defang-aware** (matching `hxxp://...[.]...` and live `https://...`) and add `safe_exceptions`.
  - Add explicit `regex_patterns` covering **Scams `47` and `53`**.
  - Expand `hinglish` and `hi` items in Part 3 `hard_negatives` (currently skewed 28 `en` / 2 `hinglish` / 1 `hi`).

### 3.4 Part 4 Repair Blueprint (`snoopy_scams_59_78.json`, IDs 59–78 / `SNP-059`..`SNP-078`)
- **Specific Defect Fixes:**
  - Fix typo `"Work commitments"` -> `"Work commitments / advance fee pressure"` in **`SNP-077.kill_chain[2].step`**.
  - Add missing channels: **`SNP-064`** (`whatsapp`, `browser_popup`) and **`SNP-070`** (`phone_settings`).
  - Fix **`EX-73-02`** bare URL `gas-kyc.example/app.apk` -> `hxxps://gas-kyc[.]example/app.apk` (defanged RFC-2606 `.example` in `text`, `<URL>` in `normalized_text`).
  - Resolve **`SNP-060.boundaries.closest_confusable`** (`"Fake-loan-app scams"`) to explicit `scam_id` / `snp_id` link (`closest_confusable_scam_ids`).
  - Enrich thin **`SNP-070`** (more keywords, red flags, boundaries, and multi-stage samples).
- **Language, Source-Type & Stage-Flow Expansion:**
  - Map `"hi-en"` -> `"hinglish"` across all 19 existing Part-4 examples.
  - Add **`hinglish`** samples to **`SNP-069` & `SNP-070`** (currently missing), **`hi` (Devanagari)** samples to **all 20 scams (`59–78`)**, **`user_report`** samples to **all 20 scams**, and **`scammer_call_script`** `source_type` tags/samples for the 4 `voice_call` examples + all voice-heavy scams.
  - Convert unnumbered 94 `kill_chain` items into numbered **`stage_flow[]`** (`stage_no: 1..N`), and populate `stage_no`, `stage_name`, `likely_next_step`, and `recommended_intervention` on every Part-4 sample, ensuring complete stage coverage (`1..N`).
  - Synthesize `keywords.{en,hinglish,hi}`, `weighted_keywords`, `how_users_describe_it` (`en`, `hinglish`, `hi`), and `user_warning_text.{en,hinglish,hi}` for all 20 scams.
- **Red Flags, Hard Negatives & Cross-Links:**
  - Reconcile **28 unreferenced `red_flags`** (out of 140) so every flag maps cleanly into sample `signals` or `stage_flow` cues.
  - Lift all **60 per-scam `hard_negatives`** (3/scam) into top-level `hard_negatives[]` with `language`, `channel`, `normalized_text`, `distinguishing_cues`, and `resembles_scam_ids`.
  - Symmetrize the **22 asymmetric `related[]` links** within `59–78` and validate all **13 cross-part links** pointing to `1–58` (`4, 8, 9, 10, 11, 52, 56`).

---

## 4. Vector Embedding Strategy (`core/dataset/snoopy_embedding_corpus_1_78.jsonl`)

### 4.1 5-Tier Multi-Granularity Embedding Corpus

| `doc_type` | Source Field in Unified JSON | Purpose in Retrieval | Approx. Count (1–78) |
| :--- | :--- | :--- | :--- |
| `sample` | `scams[].samples[].normalized_text` | Matches pasted SMS, WhatsApp, email, call scripts (`stage_no >= 1`), and victim narratives (`user_report`) | ~700–850 |
| `user_report` | `scams[].how_users_describe_it[].text` (normalized) | Paraphrased elderly/ordinary user descriptions in `en`, `hinglish`, `hi` | ~234+ |
| `stage_anchor` | `stage_flow[]` (`stage_name + ": " + scammer_action + " | " + example_phrase`) | Guarantees vector recall for every stage of all 78 scams | ~380 |
| `scam_profile` | `scam_name + aliases + profile.what_it_is + top 4 red_flags` | High-level semantic centroid fallback per scam | 78 |
| `hard_negative` | `hard_negatives[].normalized_text` | Calibration & contrast index to penalize benign lookalikes | ~120+ |

*Split Guardrail:* Only `split == "train"` (plus `calib_hn` in the negative index) enters the runtime vector store. `dev` and `held_out_synthetic` are strictly excluded during evaluation.

### 4.2 Deterministic Normalization Pipeline (`tools/normalize.mjs`)

Executed identically at corpus build time and query inference time:
1. **Unicode & Defang Cleanup:** NFKC normalization; collapse whitespace; recognize defanged syntax (`hxxp://`, `hxxps://`, `[.]`, `(.)`, `[:]`) identically to live URLs.
2. **Pre-Replacement Feature Extraction:** Extract `url_tlds`, `url_cues` (`shortener`, `ip_literal`, `suspicious_tld`, `official_gov_tld`, `lookalike_brand`), `has_phone`, `has_upi`, `upi_handle`, `has_amount`, `has_otp`.
3. **Order-Sensitive Placeholder Replacement:**
   - URLs (live, defanged, bare `domain.tld/path`, `[LINK]`) $\rightarrow$ `<URL>`
   - Emails $\rightarrow$ `<EMAIL>`
   - UPI VPAs (`[a-z0-9._-]+@[a-z]+` non-email handles) $\rightarrow$ `<UPI_ID>`
   - Phone numbers (`+91...`, `[6-9]\d{9}`, `1800...`, masked `98xxxxxx12`, `[PHONE]`) $\rightarrow$ `<PHONE>`
   - Currency/amounts (`Rs.`, `₹`, `INR`, `lakh`, `crore`, `[AMOUNT]`) $\rightarrow$ `<AMOUNT>`
   - OTP/PIN codes near `otp|pin|cvv|code` $\rightarrow$ `<OTP>`
   - Reference/AWB/PAN/Aadhaar/`[ID]` $\rightarrow$ `<ID>`
4. **Multilingual Preservation:** Preserve Devanagari `hi` and Romanized `hinglish` intact (no English-only stemming/stopword stripping).

### 4.3 Multilingual Model Selection & Metadata Payload

- **Standalone / Server Primary:** `intfloat/multilingual-e5-small` (384-d, strong `en`/`hi`/Romanized `hinglish` cross-lingual alignment; `"query: "` / `"passage: "` prefix) with `BAAI/bge-m3` (1024-d) as optional server benchmark.
- **Android Studio On-Device:** INT8-quantized `intfloat/multilingual-e5-small` (or `paraphrase-multilingual-MiniLM-L12-v2` INT8) via ONNX Runtime Mobile / TFLite (~35–110 MB model + <1 MB INT8 corpus vectors). `all-MiniLM-L6-v2` is **disqualified** due to poor `hi`/`hinglish` accuracy.
- **Corpus Record Schema (`snoopy_embedding_corpus_1_78.jsonl`):**
  `doc_id`, `doc_type`, `scam_id`, `snp_id`, `scam_name`, `category`, `risk_level`, `stage_no`, `stage_name`, `channel`, `language`, `split`, `text_for_embedding`, `text_normalized`, `signals[]`, `extracted_feature_hints`, `is_hard_negative`.

### 4.4 Hybrid Scoring & Hard-Negative Calibration

- **Vector Score ($S_{\text{vec}}(q, c)$):** Top-K ($K=15$) cosine similarity max + bounded multi-hit consensus bonus (`+0.05 * min(3, count(cos >= 0.72) - 1)`).
- **Bounded Rule Layer ($S_{\text{rule}}(q, c) \in [0, 1]$):** Evaluates `weighted_keywords` (`en`/`hinglish`/`hi`) + defang-aware `regex_patterns` (suppressed when `safe_exceptions` match) + `extracted_features` risk cues.
- **Hard-Negative Penalty ($P_{\text{hn}}(q)$):** $w_{\text{hn}} \cdot \max(0, \max_{h \in \mathcal{H}} \cos(\mathbf{v}_q, \mathbf{v}_h) - \tau_{\text{hn}})$, calibrated on `calib_hn` (initial defaults: $w_{\text{hn}} = 0.40, \tau_{\text{hn}} = 0.74$).
- **Final Score:** $\text{Score}(q, c) = \text{clip}(0.80 \cdot S_{\text{vec}}(q, c) + 0.20 \cdot S_{\text{rule}}(q, c) - P_{\text{hn}}(q),\; 0,\; 1)$.
  - `>= 0.78`: *Strong Pattern Match*
  - `0.58 – 0.77`: *Moderate / Emerging Pattern Match*
  - `< 0.58`: *No Strong Scam Pattern Detected* (general safety hygiene tip; never "100% safe").

### 4.5 Stage Prediction & `stage_no: 0` (`user_report`) Handling

1. Filter Top-$K$ hits belonging to winning `scam_id` $c^*$.
2. Compute similarity-weighted vote over hits with **`stage_no >= 1`** (`scammer_message`, `scammer_call_script`, `stage_anchor`).
3. **Explicit `stage_no: 0` Fallback:** If the Top-1 hit is a `user_report` with `stage_no == 0`:
   - First check secondary hits for $c^*$ that have `stage_no >= 1` (`scammer_message` or `stage_anchor`) to localize the user's current stage.
   - If none exist, inspect query text for post-action cues (`paid|transferred|sent|shared otp|clicked|installed`):
     - If post-action cues present $\rightarrow$ map to final stage (`len(stage_flow)`) + trigger `scam_chains[]` follow-on warning + `recovery` & `reporting` (`1930`, `cybercrime.gov.in`).
     - Otherwise $\rightarrow$ default to `stage_flow[0]` (Stage 1) and predict `stage_flow[1]` as the immediate next scammer move.

---

## 5. Dual-Target Compatibility & Android Asset Export

- **`core/dataset/` (Platform-Agnostic):** Holds `snoopy_scam_dataset_1_78_unified.json` and `snoopy_embedding_corpus_1_78.jsonl`.
- **Standalone (`standalone/`):** Loads unified JSON & JSONL directly in Node/JS/Python.
- **Android Studio (`android/app/src/main/assets/snoopy/`):**
  - Generated by `tools/export_android_bundle.mjs`:
    - `snoopy_runtime_1_78.json` (~350–500 KB raw, ~110 KB gzipped): strips authoring/eval-only fields (`provenance.sources`, `boundaries`, `samples[]` raw text already in vector index, `eval_protocol`), retaining `scam_name`, `risk_level`, `stage_flow`, `user_warning_text`, `preventive_actions`, `recovery`, `reporting`, `weighted_keywords`, `regex_patterns`, `scam_chains`, and sparse `scam_similarity`.
    - `snoopy_vectors_int8.bin` + `snoopy_vector_meta.json` (~500–650 KB for ~1,500 384-d vectors in INT8).
  - **Play Store Compliance:** Paste box, Share Intent (`ACTION_SEND`), or opt-in Notification Listener — **no `READ_SMS` or `RECEIVE_SMS` permissions**.

---

## 6. Node.js v24.15.0 Build, Validation & Parallel Agent Execution Plan

### 6.1 Zero-Dependency `.mjs` Toolchain (`tools/`)

| Script | Responsibility | Built-In Node APIs |
| :--- | :--- | :--- |
| `tools/normalize.mjs` | Pure exported `normalizeForEmbedding(text)` + feature extractor + defang/refang helpers | Pure JS / RegExp |
| `tools/merge_and_validate.mjs` | Ingests Part 1–4 canonical files + cross-part globals; validates schema v2.0.0, 1..78 continuity, enum compliance, `stage_no` bounds, `tactic_dictionary` integrity, defang/PII lint, `scam_chains`/`related_scam_ids` symmetry; computes sparse `scam_similarity`; writes `snoopy_scam_dataset_1_78_unified.json` & `snoopy_embedding_corpus_1_78.jsonl` | `node:fs`, `node:path`, `node:crypto` |
| `tools/export_android_bundle.mjs` | Strips authoring bloat and writes compact `snoopy_runtime_1_78.json` + vector metadata manifest | `node:fs`, `node:path` |
| `tools/eval_rules_and_corpus.mjs` | `node:test` suite verifying normalization parity, regex defang-awareness + `safe_exceptions`, split isolation (0 `held_out_*` in runtime corpus), and hard-negative rule false-positive rate | `node:test`, `node:assert/strict` |

### 6.2 Parallel 5-Agent Build Workflow

1. **Agent A — Part 1 Builder (`1–19`):** Reads `Snoppy Required/scams_1_19.json` (read-only), outputs `core/dataset/parts/part_1_canonical.json` + `part_1_hard_negatives.json` executing all Section 3.1 repairs.
2. **Agent B — Part 2 Builder (`20–40`):** Reads `Snoppy Required/scams_20_40.json` (read-only), outputs `core/dataset/parts/part_2_canonical.json` + `part_2_hard_negatives.json` executing all Section 3.2 repairs.
3. **Agent C — Part 3 Builder (`41–58`):** Reads `Snoppy Required/snoopy_scam_dataset_41-58_combined.json` (read-only), outputs `core/dataset/parts/part_3_canonical.json` + repaired Part 3 globals executing all Section 3.3 repairs.
4. **Agent D — Part 4 Builder (`59–78`):** Reads `Snoppy Required/snoopy_scams_59_78.json` (read-only), outputs `core/dataset/parts/part_4_canonical.json` + lifted `part_4_hard_negatives.json` executing all Section 3.4 repairs.
5. **Agent E — Global Merger, Graph & Validator (Runs after A–D):**
   - Implements `tools/normalize.mjs`, `tools/merge_and_validate.mjs`, `tools/export_android_bundle.mjs`, `tools/eval_rules_and_corpus.mjs`.
   - Builds unified `tactic_dictionary`, defang-aware `regex_patterns` (1–78), sparse `scam_similarity` (1–78), cross-part `scam_chains` (1–78), and `eval_protocol`.
   - Runs `node tools/merge_and_validate.mjs` and `node --test tools/eval_rules_and_corpus.mjs` until **0 errors / 100% tests passing**, producing final `core/dataset/snoopy_scam_dataset_1_78_unified.json` and `core/dataset/snoopy_embedding_corpus_1_78.jsonl`.
