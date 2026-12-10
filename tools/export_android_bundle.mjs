/**
 * Snoopy Android Studio Compact Runtime Bundle Exporter
 * Zero-dependency ES Module (Node.js v24+)
 *
 * Reads:
 *   core/dataset/snoopy_scam_dataset_1_78_unified.json
 *
 * Writes:
 *   android/app/src/main/assets/snoopy/snoopy_runtime_1_78.json
 *   android/app/src/main/assets/snoopy/bundle_manifest.json
 */

import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

const UNIFIED_PATH = path.join(ROOT, 'core', 'dataset', 'snoopy_scam_dataset_1_78_unified.json');
const ANDROID_ASSET_DIR = path.join(ROOT, 'android', 'app', 'src', 'main', 'assets', 'snoopy');
const RUNTIME_OUT = path.join(ANDROID_ASSET_DIR, 'snoopy_runtime_1_78.json');
const MANIFEST_OUT = path.join(ANDROID_ASSET_DIR, 'bundle_manifest.json');

function sha256(bufOrStr) {
  return crypto.createHash('sha256').update(bufOrStr).digest('hex');
}

function main() {
  if (!fs.existsSync(UNIFIED_PATH)) {
    throw new Error(`Unified dataset not found at ${UNIFIED_PATH}. Run tools/merge_and_validate.mjs first.`);
  }

  const unifiedRaw = fs.readFileSync(UNIFIED_PATH, 'utf8');
  const unified = JSON.parse(unifiedRaw);

  const compactScams = unified.scams.map((s) => ({
    scam_id: s.scam_id,
    snp_id: s.snp_id,
    slug: s.slug,
    scam_name: s.scam_name,
    aliases: s.aliases,
    category: s.category,
    taxonomy: s.taxonomy,
    risk_level: s.risk_level,
    summary: s.profile.summary,
    tactic_tags: s.tactic_tags,
    weighted_keywords: s.weighted_keywords,
    stage_flow: s.stage_flow.map((sf) => ({
      stage_no: sf.stage_no,
      stage_name: sf.stage_name,
      kill_chain_phase: sf.kill_chain_phase,
      scammer_action: sf.scammer_action,
      user_intervention: sf.user_intervention,
      escalation_risk: sf.escalation_risk
    })),
    user_warning_text: s.user_warning_text,
    preventive_actions: s.preventive_actions,
    recovery: s.recovery,
    reporting: s.reporting,
    related_scam_ids: s.related_scam_ids,
    likely_next_scam_ids: s.likely_next_scam_ids
  }));

  const runtimeBundle = {
    metadata: {
      schema_version: unified.metadata.schema_version,
      bundle_name: 'snoopy_android_runtime_1_78',
      total_scams: compactScams.length,
      languages_supported: unified.metadata.languages_supported,
      normalization_policy: unified.metadata.normalization_policy,
      scoring_defaults: unified.eval_protocol.scoring_defaults,
      play_store_compliant: true,
      no_read_sms_permission: true,
      generated_at: unified.metadata.generated_at
    },
    scams: compactScams,
    regex_patterns: unified.regex_patterns.map(({ description, ...rest }) => rest),
    scam_chains: unified.scam_chains,
    scam_similarity: unified.scam_similarity.map(({ rationale, ...rest }) => rest)
  };

  fs.mkdirSync(ANDROID_ASSET_DIR, { recursive: true });
  const runtimeJson = JSON.stringify(runtimeBundle);
  const runtimeBuf = Buffer.from(runtimeJson, 'utf8');
  const runtimeGz = zlib.gzipSync(runtimeBuf, { level: 9 });
  fs.writeFileSync(RUNTIME_OUT, runtimeBuf);

  const manifest = {
    schema_version: unified.metadata.schema_version,
    bundle_name: 'snoopy_android_runtime_1_78',
    generated_at: new Date().toISOString(),
    source_dataset: 'core/dataset/snoopy_scam_dataset_1_78_unified.json',
    source_dataset_sha256: sha256(unifiedRaw),
    runtime_asset_file: 'snoopy_runtime_1_78.json',
    runtime_asset_sha256: sha256(runtimeBuf),
    runtime_raw_bytes: runtimeBuf.length,
    runtime_gzip_bytes: runtimeGz.length,
    counts: {
      scams: compactScams.length,
      stage_flow_steps: compactScams.reduce((a, s) => a + s.stage_flow.length, 0),
      weighted_keywords: compactScams.reduce((a, s) => a + s.weighted_keywords.length, 0),
      regex_patterns: runtimeBundle.regex_patterns.length,
      scam_chains: runtimeBundle.scam_chains.length,
      scam_similarity_edges: runtimeBundle.scam_similarity.length
    },
    play_store_compliance: {
      read_sms_permission: false,
      receive_sms_permission: false,
      supported_input_surfaces: [
        'clipboard_paste',
        'android_share_intent_ACTION_SEND',
        'opt_in_notification_listener'
      ],
      on_device_only_analysis: true,
      synthetic_only_kb: true
    }
  };

  fs.writeFileSync(MANIFEST_OUT, JSON.stringify(manifest, null, 2) + '\n', 'utf8');

  console.log('=== Snoopy Android Runtime Bundle Export Complete ===');
  console.log(`Runtime Asset : ${RUNTIME_OUT} (${(runtimeBuf.length / 1024).toFixed(1)} KB raw, ${(runtimeGz.length / 1024).toFixed(1)} KB gzipped)`);
  console.log(`Manifest      : ${MANIFEST_OUT}`);
  console.log('Manifest SHA  :', manifest.runtime_asset_sha256);
}

main();
