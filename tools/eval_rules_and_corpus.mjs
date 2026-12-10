/**
 * Snoopy Unified Dataset, Rule Layer & Embedding Corpus Verification Suite
 * Uses built-in node:test and node:assert/strict (Node.js v24+)
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { normalizeForEmbedding, extractFeatures, refangForMatching } from './normalize.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

const UNIFIED_PATH = path.join(ROOT, 'core', 'dataset', 'snoopy_scam_dataset_1_78_unified.json');
const CORPUS_PATH = path.join(ROOT, 'core', 'dataset', 'snoopy_embedding_corpus_1_78.jsonl');
const HELDOUT_PATH = path.join(ROOT, 'core', 'dataset', 'snoopy_eval_heldout_1_78.jsonl');
const ANDROID_RUNTIME_PATH = path.join(ROOT, 'android', 'app', 'src', 'main', 'assets', 'snoopy', 'snoopy_runtime_1_78.json');
const ANDROID_MANIFEST_PATH = path.join(ROOT, 'android', 'app', 'src', 'main', 'assets', 'snoopy', 'bundle_manifest.json');

const unified = JSON.parse(fs.readFileSync(UNIFIED_PATH, 'utf8'));
const corpusLines = fs.readFileSync(CORPUS_PATH, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
const heldoutLines = fs.readFileSync(HELDOUT_PATH, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
const androidRuntimeRaw = fs.readFileSync(ANDROID_RUNTIME_PATH);
const androidRuntime = JSON.parse(androidRuntimeRaw.toString('utf8'));
const androidManifest = JSON.parse(fs.readFileSync(ANDROID_MANIFEST_PATH, 'utf8'));

function evaluateRegexAgainstText(regexPatterns, rawText) {
  const refanged = refangForMatching(rawText);
  const matched = [];
  for (const rx of regexPatterns) {
    const safeSuppressed = (rx.safe_exceptions || []).some((se) => {
      const safeRe = new RegExp(se, 'i');
      return safeRe.test(rawText) || safeRe.test(refanged);
    });
    if (safeSuppressed) continue;
    const re = new RegExp(rx.pattern, rx.flags || 'i');
    if (re.test(rawText) || re.test(refanged)) {
      matched.push(rx);
    }
  }
  return matched;
}

function evaluateRuleScore(scam, regexPatterns, rawText) {
  const lower = refangForMatching(rawText).toLowerCase();
  let kwScore = 0;
  for (const wk of scam.weighted_keywords) {
    if (wk.term && lower.includes(wk.term.toLowerCase())) {
      kwScore += wk.weight * 0.35;
    }
  }
  const rxMatches = evaluateRegexAgainstText(regexPatterns, rawText)
    .filter((rx) => rx.applies_to_scam_ids.includes(scam.scam_id));
  const rxScore = rxMatches.reduce((acc, rx) => acc + rx.weight, 0);
  return Math.min(1, kwScore + rxScore);
}

test('1. Schema v2.0.0 completeness for all 78 scams (1..78, SNP-001..SNP-078)', () => {
  assert.equal(unified.metadata.schema_version, '2.0.0');
  assert.equal(unified.metadata.total_scams, 78);
  assert.equal(unified.scams.length, 78);

  const byId = new Map(unified.scams.map((s) => [s.scam_id, s]));

  for (let i = 0; i < 78; i++) {
    const s = unified.scams[i];
    const expectedId = i + 1;
    assert.equal(s.scam_id, expectedId);
    assert.equal(s.snp_id, `SNP-${String(expectedId).padStart(3, '0')}`);
    assert.ok(s.slug.length > 0);
    assert.ok(s.scam_name.length > 0);
    assert.ok(['critical', 'high', 'medium', 'low'].includes(s.risk_level));
    assert.ok(s.taxonomy.domain.length > 0);
    assert.ok(s.taxonomy.vector.length > 0);
    assert.ok(s.profile.what_it_is.length > 10);
    assert.ok(s.profile.summary.length > 10);
    assert.ok(s.keywords.en.length >= 6);
    assert.ok(s.keywords.hinglish.length >= 4);
    assert.ok(s.keywords.hi.length >= 4);
    assert.ok(s.weighted_keywords.length >= 6);
    assert.ok(s.user_warning_text.en.length > 10);
    assert.ok(s.user_warning_text.hinglish.length > 10);
    assert.ok(s.user_warning_text.hi.length > 10);
    assert.ok(s.how_users_describe_it.some((h) => h.lang === 'en'));
    assert.ok(s.how_users_describe_it.some((h) => h.lang === 'hinglish'));
    assert.ok(s.how_users_describe_it.some((h) => h.lang === 'hi'));
    assert.ok(s.stage_flow.length >= 4);
    s.stage_flow.forEach((sf, idx) => assert.equal(sf.stage_no, idx + 1));
    assert.ok(s.samples.length >= 8, `Scam ${s.scam_id} has < 8 samples`);

    // Symmetric related_scam_ids check
    for (const rel of s.related_scam_ids) {
      const target = byId.get(rel.scam_id);
      assert.ok(target, `Missing related scam ${rel.scam_id}`);
      assert.ok(
        target.related_scam_ids.some((x) => x.scam_id === s.scam_id),
        `Asymmetric related_scam_ids ${s.scam_id} -> ${rel.scam_id}`
      );
    }
  }

  // Chain consistency check
  assert.ok(unified.scam_chains.length >= 30);
  for (const chain of unified.scam_chains) {
    assert.ok(chain.sequence_scam_ids.length >= 2);
    for (let i = 0; i < chain.sequence_scam_ids.length - 1; i++) {
      const a = byId.get(chain.sequence_scam_ids[i]);
      const b = chain.sequence_scam_ids[i + 1];
      assert.ok(
        a.likely_next_scam_ids.includes(b),
        `Chain ${chain.chain_id} transition ${a.scam_id} -> ${b} not in likely_next_scam_ids`
      );
    }
  }

  // Sparse similarity check
  const degree = new Map();
  for (const edge of unified.scam_similarity) {
    assert.ok(edge.similarity_score >= 0.45, `Edge ${edge.edge_id} below 0.45`);
    assert.ok(edge.source_scam_id < edge.target_scam_id);
    degree.set(edge.source_scam_id, (degree.get(edge.source_scam_id) || 0) + 1);
    degree.set(edge.target_scam_id, (degree.get(edge.target_scam_id) || 0) + 1);
  }
  for (let id = 1; id <= 78; id++) {
    assert.ok((degree.get(id) || 0) >= 5, `Scam ${id} has degree < 5 in scam_similarity`);
  }
});

test('2. Normalization parity (<URL>, <PHONE>, <EMAIL>, <UPI_ID>, <AMOUNT>, <OTP>, <ID>) & multilingual preservation', () => {
  const defanged = 'Sir pay Rs. 2,500 to ramesh@oksbi or tap hxxps://pay-claim[.]example/upi or call 98xxxxxx12 with OTP 482910 ref AB12345';
  const live = 'Sir pay Rs. 2,500 to ramesh@oksbi or tap https://pay-claim.example/upi or call 9812345678 with OTP 482910 ref AB12345';
  const legacy = 'Sir pay [AMOUNT] to [UPI_ID] or tap [LINK] or call [PHONE] with OTP 482910 ref [ID]';

  const nDefanged = normalizeForEmbedding(defanged);
  const nLive = normalizeForEmbedding(live);
  const nLegacy = normalizeForEmbedding(legacy);

  assert.equal(nDefanged, nLive);
  assert.equal(nDefanged, nLegacy);
  assert.equal(
    nDefanged,
    'Sir pay <AMOUNT> to <UPI_ID> or tap <URL> or call <PHONE> with OTP <OTP> ref <ID>'
  );

  // Email vs UPI distinction + Devanagari preservation
  const hindi = 'कृपया 24 घंटे में support@mail.example पर ईमेल करें या ₹5,000 भेजें।';
  const nHindi = normalizeForEmbedding(hindi);
  assert.ok(nHindi.includes('<EMAIL>'));
  assert.ok(nHindi.includes('<AMOUNT>'));
  assert.ok(nHindi.includes('कृपया'));
  assert.ok(nHindi.includes('ईमेल'));

  // Exact normalization parity across all 841 samples & 180 hard negatives
  for (const s of unified.scams) {
    for (const smp of s.samples) {
      assert.equal(normalizeForEmbedding(smp.text), smp.normalized_text, `Sample norm mismatch: ${smp.sample_id}`);
      assert.deepEqual(extractFeatures(smp.text), smp.extracted_features, `Sample features mismatch: ${smp.sample_id}`);
    }
  }
  for (const hn of unified.hard_negatives) {
    assert.equal(normalizeForEmbedding(hn.text), hn.normalized_text, `HN norm mismatch: ${hn.hn_id}`);
    assert.deepEqual(extractFeatures(hn.text), hn.extracted_features, `HN features mismatch: ${hn.hn_id}`);
  }
});

test('3. Regex defang-awareness, safe_exceptions suppression, and 100% coverage of Scams 1..78 (incl. 47 & 53)', () => {
  const covered = new Set();
  for (const rx of unified.regex_patterns) {
    for (const id of rx.applies_to_scam_ids) covered.add(id);
  }
  for (let id = 1; id <= 78; id++) {
    assert.ok(covered.has(id), `Scam ${id} not covered by regex_patterns`);
  }
  assert.ok(
    unified.regex_patterns.some((rx) => rx.applies_to_scam_ids.includes(47)),
    'Scam 47 (Spear Phishing) must be explicitly covered'
  );
  assert.ok(
    unified.regex_patterns.some((rx) => rx.applies_to_scam_ids.includes(53)),
    'Scam 53 (Fake Product Reviews) must be explicitly covered'
  );

  // Defang-awareness: both live and defanged shorteners / suspicious TLDs trigger
  const defangedScam = 'Update KYC within 2 hours at hxxps://sbi-kyc[.]top/verify or bit[.]ly/3xyz';
  const liveScam = 'Update KYC within 2 hours at https://sbi-kyc.top/verify or bit.ly/3xyz';
  const hitsDefanged = evaluateRegexAgainstText(unified.regex_patterns, defangedScam).map((r) => r.name);
  const hitsLive = evaluateRegexAgainstText(unified.regex_patterns, liveScam).map((r) => r.name);
  assert.ok(hitsDefanged.includes('url_shortener'));
  assert.ok(hitsDefanged.includes('suspicious_tld_or_defanged_link'));
  assert.deepEqual(hitsDefanged, hitsLive);

  // Safe exceptions suppress official .gov.in / .nic.in / accounts.google.com alerts
  const officialGov = 'Pay your traffic challan only at https://echallan.parivahan.gov.in within 24 hours.';
  const govHits = evaluateRegexAgainstText(unified.regex_patterns, officialGov);
  assert.equal(govHits.length, 0, `Official .gov.in message triggered regexes: ${govHits.map((x) => x.name)}`);

  const officialNic = 'Verify pension status at https://pensionersportal.nic.in/status and never share OTP with anyone.';
  const nicHits = evaluateRegexAgainstText(unified.regex_patterns, officialNic);
  assert.equal(nicHits.length, 0, `Official .nic.in message triggered regexes: ${nicHits.map((x) => x.name)}`);

  // Scams 47 and 53 explicit positive detection
  const spearMsg = 'Hi CFO, I shared a confidential NDA document on Drive. Sign in to view the file using your corporate M365 password.';
  assert.ok(evaluateRegexAgainstText(unified.regex_patterns, spearMsg).some((r) => r.applies_to_scam_ids.includes(47)));

  const reviewMsg = 'Leave a 5-star review on Google Maps and get Rs 200 cashback via UPI immediately!';
  assert.ok(evaluateRegexAgainstText(unified.regex_patterns, reviewMsg).some((r) => r.applies_to_scam_ids.includes(53)));
});

test('4. Tactic dictionary 100% referential integrity across all 78 scams and 841 samples', () => {
  const resolver = new Map();
  for (const td of unified.tactic_dictionary) {
    assert.ok(td.description && td.description.trim().length >= 8, `Empty/short description on ${td.tactic}`);
    assert.ok(td.psychological_lever && td.psychological_lever.trim().length > 0);
    assert.ok(Array.isArray(td.example_cues) && td.example_cues.length > 0);
    assert.ok(Array.isArray(td.used_by_scam_ids) && td.used_by_scam_ids.length > 0, `Unused tactic ${td.tactic}`);
    resolver.set(td.tactic, td);
    for (const a of td.aliases || []) resolver.set(a, td);
  }

  for (const s of unified.scams) {
    for (const t of s.tactic_tags) {
      assert.ok(resolver.has(t), `Unmapped tactic_tag '${t}' on scam ${s.scam_id}`);
    }
    for (const rf of s.red_flags.structured) {
      if (rf.tactic_tag) {
        assert.ok(resolver.has(rf.tactic_tag), `Unmapped red_flag tactic_tag '${rf.tactic_tag}' on scam ${s.scam_id}`);
      }
    }
    for (const smp of s.samples) {
      for (const sig of smp.signals) {
        assert.ok(resolver.has(sig), `Unmapped sample signal '${sig}' in ${smp.sample_id}`);
      }
    }
  }
});

test('5. Strict split isolation in snoopy_embedding_corpus_1_78.jsonl & eval_protocol integrity', () => {
  const docTypes = new Set();
  for (const rec of corpusLines) {
    docTypes.add(rec.doc_type);
    assert.notEqual(rec.split, 'dev', `dev record leaked into runtime corpus: ${rec.doc_id}`);
    assert.notEqual(rec.split, 'held_out_synthetic', `held_out_synthetic leaked into runtime corpus: ${rec.doc_id}`);
    if (rec.is_hard_negative) {
      assert.equal(rec.split, 'calib_hn');
      assert.equal(rec.doc_type, 'hard_negative');
    } else {
      assert.equal(rec.split, 'train');
    }
    assert.ok(rec.text_for_embedding.startsWith('passage: '));
    assert.ok(rec.text_normalized.length > 0);
  }

  for (const requiredType of ['sample', 'user_report', 'stage_anchor', 'scam_profile', 'hard_negative']) {
    assert.ok(docTypes.has(requiredType), `Missing doc_type ${requiredType} in runtime corpus`);
  }

  for (const rec of heldoutLines) {
    assert.ok(
      rec.split === 'dev' || rec.split === 'held_out_synthetic',
      `Non-eval split in heldout JSONL: ${rec.doc_id} (${rec.split})`
    );
  }

  assert.equal(unified.eval_protocol.splits.held_out_real_slot.status, 'reserved_empty');
  assert.deepEqual(unified.eval_protocol.splits.held_out_real_slot.records, []);
});

test('6. Hard-negative rule false-positive audit (< 3% FPR, 0% at strong-match threshold)', () => {
  assert.equal(unified.hard_negatives.length, 180);
  const strongThreshold = unified.eval_protocol.scoring_defaults.strong_match_threshold; // 0.78
  const moderateThreshold = unified.eval_protocol.scoring_defaults.moderate_match_threshold; // 0.58

  let regexFalseHits = 0;
  let strongFalseMatches = 0;
  let moderateFalseMatches = 0;

  for (const hn of unified.hard_negatives) {
    const rxHits = evaluateRegexAgainstText(unified.regex_patterns, hn.text);
    if (rxHits.length > 0) regexFalseHits++;

    // Evaluate worst-case rule score across resembled scams
    let maxRuleScore = 0;
    for (const scamId of hn.resembles_scam_ids) {
      const scam = unified.scams[scamId - 1];
      const score = evaluateRuleScore(scam, unified.regex_patterns, hn.text);
      if (score > maxRuleScore) maxRuleScore = score;
    }
    // Note: in full hybrid scoring, S_rule contributes 0.20 weight, AND standalone rule layer must not hit >= 0.78
    if (maxRuleScore >= strongThreshold) strongFalseMatches++;
    if (maxRuleScore >= moderateThreshold) moderateFalseMatches++;
  }

  const regexFpr = regexFalseHits / unified.hard_negatives.length;
  const strongFpr = strongFalseMatches / unified.hard_negatives.length;
  assert.ok(regexFpr < 0.03, `Regex FPR on hard negatives too high: ${(regexFpr * 100).toFixed(2)}%`);
  assert.equal(strongFalseMatches, 0, `Expected 0 hard negatives hitting strong-match threshold, got ${strongFalseMatches}`);
  assert.ok(moderateFalseMatches / unified.hard_negatives.length < 0.03, 'Moderate rule FPR >= 3%');
});

test('7. Android runtime bundle validity, compact footprint, and Play Store no-READ_SMS compliance', () => {
  assert.equal(androidRuntime.metadata.total_scams, 78);
  assert.equal(androidRuntime.metadata.play_store_compliant, true);
  assert.equal(androidRuntime.metadata.no_read_sms_permission, true);
  assert.equal(androidManifest.play_store_compliance.read_sms_permission, false);
  assert.equal(androidManifest.play_store_compliance.receive_sms_permission, false);

  const actualSha = crypto.createHash('sha256').update(androidRuntimeRaw).digest('hex');
  assert.equal(actualSha, androidManifest.runtime_asset_sha256);

  // Verify bloat was stripped
  assert.equal(androidRuntime.eval_protocol, undefined);
  assert.equal(androidRuntime.hard_negatives, undefined);
  for (const s of androidRuntime.scams) {
    assert.equal(s.samples, undefined);
    assert.equal(s.provenance, undefined);
    assert.ok(s.user_warning_text.en && s.user_warning_text.hinglish && s.user_warning_text.hi);
    assert.ok(s.stage_flow.length >= 4);
    assert.ok(s.weighted_keywords.length >= 6);
  }

  // Compact footprint check (< 600 KB raw, < 180 KB gzipped)
  assert.ok(androidManifest.runtime_raw_bytes < 600 * 1024, `Runtime bundle too large: ${androidManifest.runtime_raw_bytes}`);
  assert.ok(androidManifest.runtime_gzip_bytes < 180 * 1024, `Runtime gzip too large: ${androidManifest.runtime_gzip_bytes}`);
});
