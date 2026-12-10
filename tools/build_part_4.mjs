/**
 * Snoopy Canonical Part 4 Builder & Self-Validator (Scams 59–78 / SNP-059..SNP-078)
 * Zero-dependency ES Module.
 *
 * Reads (READ-ONLY): Snoppy Required/snoopy_scams_59_78.json
 * Writes:
 *   - core/dataset/parts/part_4_canonical.json
 *   - core/dataset/parts/part_4_hard_negatives.json
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { normalizeForEmbedding, extractFeatures } from './normalize.mjs';
import { DATA_59_68 } from './part4_data_59_68.mjs';
import { DATA_69_78 } from './part4_data_69_78.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const SOURCE_PATH = path.join(ROOT, 'Snoppy Required', 'snoopy_scams_59_78.json');
const OUT_CANONICAL = path.join(ROOT, 'core', 'dataset', 'parts', 'part_4_canonical.json');
const OUT_HARD_NEGATIVES = path.join(ROOT, 'core', 'dataset', 'parts', 'part_4_hard_negatives.json');

const ENRICHMENTS = { ...DATA_59_68, ...DATA_69_78 };

const VALID_CHANNELS = new Set([
  'sms', 'whatsapp', 'phone_call', 'email', 'telegram', 'instagram_dm',
  'facebook_marketplace', 'upi_app_collect', 'qr_code_offline', 'fake_website',
  'job_portal', 'dating_app', 'browser_popup', 'ivr_robocall', 'phone_settings', 'other'
]);

const VALID_SOURCE_TYPES = new Set(['scammer_message', 'scammer_call_script', 'user_report']);
const VALID_LANGUAGES = new Set(['en', 'hinglish', 'hi']);
const VALID_RISK_LEVELS = new Set(['critical', 'high', 'medium', 'low']);
const VALID_DOMAINS = new Set([
  'financial', 'impersonation', 'employment', 'romance_social', 'malware_remote',
  'ecommerce', 'government_legal', 'crypto_investment', 'telecom_utility'
]);
const VALID_VECTORS = new Set([
  'sms', 'whatsapp', 'voice_call', 'qr_upi', 'web_phishing', 'social_dm', 'app_install'
]);
const VALID_ENTITY_TYPES = new Set([
  'bank', 'police_cbi', 'utility', 'courier', 'employer', 'ecommerce', 'telecom', 'govt_tax', 'none'
]);

const CHANNEL_MAP = {
  sms: 'sms',
  whatsapp: 'whatsapp',
  voice_call: 'phone_call',
  video_call: 'phone_call',
  phone_call: 'phone_call',
  email: 'email',
  telegram: 'telegram',
  social_dm: 'instagram_dm',
  instagram_dm: 'instagram_dm',
  web_page: 'fake_website',
  search_ad: 'fake_website',
  fake_website: 'fake_website',
  dating_app: 'dating_app',
  matrimonial_app: 'dating_app',
  browser_popup: 'browser_popup',
  phone_settings: 'phone_settings',
  social_post: 'other',
  app_store: 'other',
  physical: 'other',
  other: 'other'
};

const SEVERITY_LABEL_TO_RISK = {
  critical: 'critical',
  high: 'high',
  elevated: 'medium',
  guarded: 'low'
};

const RF_WEIGHT_MAP = { 3: 0.95, 2: 0.78, 1: 0.58 };

function normalizeChannel(ch) {
  const mapped = CHANNEL_MAP[ch];
  if (!mapped || !VALID_CHANNELS.has(mapped)) {
    throw new Error(`Unmapped channel: "${ch}"`);
  }
  return mapped;
}

function normalizeLanguage(lang) {
  if (lang === 'hi-en') return 'hinglish';
  if (!VALID_LANGUAGES.has(lang)) {
    throw new Error(`Invalid language: "${lang}"`);
  }
  return lang;
}

/**
 * Defangs any live or bare synthetic URLs and standardizes synthetic masked phones/UPIs
 * so tools/normalize.mjs extracts deterministic <URL>, <PHONE>, <UPI_ID>, etc.
 */
function sanitizeSyntheticText(raw) {
  let text = raw;

  // 1. Defang http:// or https:// URLs
  text = text.replace(/\bhttps?:\/\/([^\s<>"{}|\\^`[\]]+)/gi, (full, rest) => {
    const scheme = full.toLowerCase().startsWith('https') ? 'hxxps://' : 'hxxp://';
    const slashIdx = rest.indexOf('/');
    const host = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
    const tail = slashIdx === -1 ? '' : rest.slice(slashIdx);
    const defangedHost = host.replace(/\./g, '[.]');
    return scheme + defangedHost + tail;
  });

  // 2. Defang bare .example domains/paths (not preceded by @ or hxxps:// or [.])
  text = text.replace(/(?<![@.\w/[])\b([a-z0-9-]+)\.example(\/[^\s<>"{}|\\^`[\],;!?)]*)?/gi, (_, sub, pathPart) => {
    return `hxxps://${sub}[.]example${pathPart || ''}`;
  });

  // 3. Standardize masked phones like 9XXXXXXXXX / +91-9XXXXXXXXX -> 98XXXXXX12 / +91-98XXXXXX12
  // so normalizeForEmbedding() reliably converts them to <PHONE>.
  text = text.replace(/\+91-9X{9}\b/g, '+91-98XXXXXX12');
  text = text.replace(/\b9X{9}\b/g, '98XXXXXX12');

  // 4. Standardize synthetic @example UPI handles (only after "UPI" cues) -> @upi so normalize.mjs catches has_upi
  text = text.replace(/\b(hr\.verify|customs\.clearance)@example\b/gi, '$1@upi');

  return text;
}

/**
 * Maps a Part 4 red flag signal + type into a canonical snake_case tactic tag.
 */
function inferFlagTacticTag(rf) {
  const sig = rf.signal.toLowerCase();
  if (/otp|one-time code|6 digits|verification code|read back a code/.test(sig)) return 'otp_harvesting';
  if (/apk|unknown sources|play protect|sideload|plugin|default sms/.test(sig)) return 'malicious_app_sideload';
  if (/remote-access|teamviewer|anydesk/.test(sig)) return 'remote_access_manipulation';
  if (/macro|enable content|enable editing|executable|script-based|iso|img|vhd|password-protected archive/.test(sig)) return 'malicious_attachment_execution';
  if (/disable|antivirus|exclusion|smartscreen/.test(sig)) return 'security_evasion';
  if (/developer mode|load unpacked|crx|all websites|cookie, clipboard/.test(sig)) return 'overbroad_browser_permissions';
  if (/run dialog|paste text/.test(sig)) return 'clickfix_command_injection';
  if (/usb|charging|file-transfer|mounted as storage|dongle/.test(sig)) return 'physical_interface_abuse';
  if (/sim replacement|esim|port request|sim not provisioned|stops? receiving otps/.test(sig)) return 'sim_swap_hijacking';
  if (/lookalike|official domain|free email domain|unrelated domains|sponsored result|short code/.test(sig)) return 'lookalike_domain';
  if (/personal upi|gift card|cryptocurrency|overpayment|advance|fee|escalat/.test(sig)) return 'advance_fee_demand';
  if (/screenshot|spoofed|bank sms/.test(sig)) return 'fake_payment_proof';
  if (/video call|reverse-search|contradict/.test(sig)) return 'persona_verification_evasion';
  if (/intimate|dox|private identifiers|employer, family|location|know|threat|arrest|prosecution|frightening/.test(sig)) return 'fear_and_coercion';
  if (/secret|confidential|delete the chat|not to consult|discourages involving/.test(sig)) return 'secrecy_isolation';
  if (/aadhaar|pan|passport|bank details|signature|photos/.test(sig)) return 'sensitive_data_harvesting';
  if (/forwarding rule|app password|oauth|active session|saved passwords|mdm|vpn profile|new device|logged out|password-reset/.test(sig)) return 'session_persistence_hijack';
  if (/deadline|hours|urgency|expires|suspended|countdown/.test(sig)) return 'manufactured_urgency';
  if (/full-screen|pop-under|multiple 'download'|scan progress/.test(sig)) return 'scareware_ui_deception';
  if (/known contact|new number|repeated|blocked|guaranteed/.test(sig)) return 'social_engineering_pretext';
  return rf.type === 'technical' ? 'technical_deception' : 'social_engineering_pretext';
}

function buildTacticTags(rawScam, structuredFlags) {
  const tags = new Set();
  const leverMap = {
    urgency: 'manufactured_urgency',
    fear: 'fear_and_coercion',
    authority: 'authority_impersonation',
    trust_in_known_brand: 'brand_impersonation',
    reciprocity: 'reciprocity_manipulation',
    greed: 'reward_or_windfall_lure',
    shame: 'shame_and_stigma_leverage',
    embarrassment: 'shame_and_stigma_leverage',
    isolation: 'secrecy_isolation',
    scarcity: 'manufactured_scarcity',
    curiosity: 'curiosity_lure',
    intimacy: 'emotional_grooming',
    guilt: 'guilt_manipulation',
    hope: 'hope_and_desperation_lure',
    secrecy: 'secrecy_isolation'
  };
  const deliveryMap = {
    phishing: 'credential_phishing',
    credential_theft: 'credential_theft',
    sim_swap: 'sim_swap_hijacking',
    impersonation: 'identity_impersonation',
    document_fraud: 'document_harvesting',
    malicious_app: 'malicious_app_sideload',
    physical_access: 'physical_interface_abuse',
    relationship_engineering: 'emotional_grooming',
    scareware: 'scareware_ui_deception',
    malicious_ad: 'malvertising_redirect',
    vishing: 'voice_social_engineering',
    smishing: 'sms_phishing',
    malicious_extension: 'overbroad_browser_permissions'
  };
  for (const l of rawScam.levers || []) tags.add(leverMap[l] || l);
  for (const d of rawScam.taxonomy?.delivery_model || []) tags.add(deliveryMap[d] || d);
  for (const rf of structuredFlags) tags.add(rf.tactic_tag);
  return [...tags];
}

function buildKeywords(rawScam, extra) {
  const baseEn = [...(rawScam.detection?.lexicon || []), ...(extra.en || [])];
  const dedup = (arr) => [...new Set(arr.map((s) => s.trim()).filter(Boolean))];
  const en = dedup(baseEn);
  const hinglish = dedup(extra.hinglish || []);
  const hi = dedup(extra.hi || []);

  const weighted = [];
  en.forEach((term, idx) => {
    const w = idx < 4 ? 0.92 : idx < 8 ? 0.82 : 0.72;
    weighted.push({ term, lang: 'en', weight: w });
  });
  hinglish.forEach((term, idx) => {
    const w = idx < 3 ? 0.90 : 0.80;
    weighted.push({ term, lang: 'hinglish', weight: w });
  });
  hi.forEach((term, idx) => {
    const w = idx < 3 ? 0.90 : 0.80;
    weighted.push({ term, lang: 'hi', weight: w });
  });

  return { keywords: { en, hinglish, hi }, weighted_keywords: weighted };
}

function buildStageFlow(rawScam, enrich) {
  const kc = rawScam.kill_chain.map((k, idx) => {
    let stepText = k.step;
    // Mandatory Fix: SNP-077.kill_chain[2].step capitalization typo
    if (rawScam.id === 'SNP-077' && idx === 2) {
      stepText = stepText.replace(/\bWork commitments\b/g, 'work commitments');
    }
    const se = enrich.stage_enrichments[idx];
    if (!se) {
      throw new Error(`Missing stage_enrichment[${idx}] for ${rawScam.id}`);
    }
    return {
      stage_no: idx + 1,
      stage_name: se.stage_name,
      kill_chain_phase: k.stage,
      scammer_action: stepText,
      example_phrase: sanitizeSyntheticText(se.example_phrase),
      observable_cues: [k.observable, ...se.matched_flag_ids],
      matched_flag_ids: [...se.matched_flag_ids],
      user_intervention: se.user_intervention,
      escalation_risk: se.escalation_risk
    };
  });
  return kc;
}

function buildSamples(rawScam, enrich, stageFlow, flagTagById) {
  const samples = [];
  let seq = 1;
  const nextSampleId = () => `${rawScam.id}-S${String(seq++).padStart(2, '0')}`;

  const addSample = ({
    original_example_id = null,
    source_type,
    channel,
    language,
    stage_no,
    rawText,
    flagIds,
    likely_next_step,
    recommended_intervention
  }) => {
    const normChannel = normalizeChannel(channel);
    const normLang = normalizeLanguage(language);
    if (!VALID_SOURCE_TYPES.has(source_type)) {
      throw new Error(`Invalid source_type ${source_type} on ${rawScam.id}`);
    }
    const stage_name = stage_no === 0
      ? 'Victim Report / Multi-Stage Summary'
      : stageFlow[stage_no - 1]?.stage_name;
    if (!stage_name) {
      throw new Error(`Invalid stage_no ${stage_no} on ${rawScam.id}`);
    }

    const text = sanitizeSyntheticText(rawText);
    const normalized_text = normalizeForEmbedding(text);
    const extracted_features = extractFeatures(text);

    const signals = [...new Set(flagIds.map((fid) => {
      const t = flagTagById.get(fid);
      if (!t) throw new Error(`Unknown RF flag ID ${fid} in ${rawScam.id}`);
      return t;
    }))];

    const item = {
      sample_id: nextSampleId(),
      source_type,
      channel: normChannel,
      language: normLang,
      stage_no,
      stage_name,
      text,
      normalized_text,
      extracted_features,
      signals,
      matched_flag_ids: [...new Set(flagIds)],
      likely_next_step,
      recommended_intervention,
      synthetic: true,
      split: 'train' // assigned deterministically below
    };
    if (original_example_id) {
      item.original_example_id = original_example_id;
    }
    samples.push(item);
  };

  // 1. Lift all existing examples
  for (const ex of rawScam.examples) {
    const meta = enrich.existing_example_meta[ex.id];
    if (!meta) {
      throw new Error(`Missing existing_example_meta for ${ex.id} in ${rawScam.id}`);
    }
    addSample({
      original_example_id: ex.id,
      source_type: meta.source_type,
      channel: ex.channel,
      language: ex.language,
      stage_no: meta.stage_no,
      rawText: ex.text,
      flagIds: ex.signals || [],
      likely_next_step: meta.likely_next_step,
      recommended_intervention: meta.recommended_intervention
    });
  }

  // 2. Add curated multilingual & multi-stage samples
  for (const extra of enrich.extra_samples) {
    addSample({
      source_type: extra.source_type,
      channel: extra.channel,
      language: extra.language,
      stage_no: extra.stage_no,
      rawText: extra.text,
      flagIds: extra.signals,
      likely_next_step: extra.likely_next_step,
      recommended_intervention: extra.recommended_intervention
    });
  }

  // 3. Deterministic stratified split assignment:
  //    - user_report -> 'train'
  //    - keep at least 1 'train' sample per stage 1..N
  //    - pick 1 'dev' and 1-2 'held_out_synthetic' (diversifying languages)
  const coveredStagesInTrain = new Set();
  const nonReportIndices = [];
  samples.forEach((s, idx) => {
    if (s.source_type === 'user_report') {
      s.split = 'train';
    } else {
      nonReportIndices.push(idx);
    }
  });

  // First reserve one train sample per stage 1..N
  for (let st = 1; st <= stageFlow.length; st++) {
    const firstIdx = nonReportIndices.find((idx) => samples[idx].stage_no === st && !coveredStagesInTrain.has(st));
    if (firstIdx !== undefined) {
      coveredStagesInTrain.add(st);
    }
  }

  // Candidates that can safely go to dev / held_out_synthetic without leaving any stage uncovered in train
  const stageCounts = new Map();
  nonReportIndices.forEach((idx) => {
    const st = samples[idx].stage_no;
    stageCounts.set(st, (stageCounts.get(st) || 0) + 1);
  });

  const spareIndices = [];
  const usedInTrainReserve = new Set();
  nonReportIndices.forEach((idx) => {
    const st = samples[idx].stage_no;
    if (!usedInTrainReserve.has(st)) {
      usedInTrainReserve.add(st); // reserve first occurrence of each stage for train
    } else {
      spareIndices.push(idx);
    }
  });

  // Assign 1 dev + up to 2 held_out_synthetic (preferring different languages)
  if (spareIndices.length >= 1) {
    samples[spareIndices[0]].split = 'dev';
  }
  const heldOutLangs = new Set();
  let heldCount = 0;
  for (let i = 1; i < spareIndices.length && heldCount < 2; i++) {
    const idx = spareIndices[i];
    if (!heldOutLangs.has(samples[idx].language) || heldCount === 0) {
      samples[idx].split = 'held_out_synthetic';
      heldOutLangs.add(samples[idx].language);
      heldCount++;
    }
  }
  if (heldCount === 0 && spareIndices.length >= 2) {
    samples[spareIndices[1]].split = 'held_out_synthetic';
  } else if (heldCount === 0 && spareIndices.length === 1) {
    // Fallback if only 1 spare: use it for held_out_synthetic
    samples[spareIndices[0]].split = 'held_out_synthetic';
  }

  return samples;
}

function buildCanonicalScam(rawScam, allScamsById) {
  const enrich = ENRICHMENTS[rawScam.id];
  if (!enrich) {
    throw new Error(`Missing enrichment config for ${rawScam.id}`);
  }

  // 1. Red Flags (combine existing + SNP-070 extra_red_flags)
  const rawFlags = [...rawScam.red_flags, ...(enrich.extra_red_flags || [])];
  const flagTagById = new Map();
  const structuredFlags = rawFlags.map((rf) => {
    const tactic_tag = inferFlagTacticTag(rf);
    flagTagById.set(rf.id, tactic_tag);
    return {
      flag_id: rf.id,
      signal: rf.signal,
      tactic_tag,
      weight: RF_WEIGHT_MAP[rf.weight] ?? 0.78,
      type: rf.type,
      raw_weight: rf.weight,
      note: rf.note
    };
  });

  // 2. Channels (mandatory fixes for SNP-064 and SNP-070)
  const rawChannels = [...rawScam.channels];
  if (rawScam.id === 'SNP-064') {
    if (!rawChannels.includes('whatsapp')) rawChannels.push('whatsapp');
    if (!rawChannels.includes('browser_popup')) rawChannels.push('browser_popup');
  }
  if (rawScam.id === 'SNP-070') {
    if (!rawChannels.includes('phone_settings')) rawChannels.push('phone_settings');
  }
  const typical_channels = [...new Set(rawChannels.map(normalizeChannel))];

  // 3. Variants & Boundaries (including SNP-070 enrichment + SNP-060 closest_confusable fix)
  const allVariants = [...rawScam.variants, ...(enrich.extra_variants || [])];
  const updated_variants = allVariants.map((v) => `${v.name}: ${v.summary} (Tell: ${v.tell})`);

  const includes = [
    rawScam.taxonomy.subcategory,
    ...(enrich.extra_boundaries_includes || []),
    rawScam.boundaries.rule
  ];
  const excludes = [
    ...rawScam.boundaries.is_not,
    ...(enrich.extra_boundaries_excludes || [])
  ];
  let closestConfusableNote = rawScam.boundaries.closest_confusable;
  if (rawScam.id === 'SNP-060') {
    closestConfusableNote = 'External: Fake-loan-app scams (out-of-scope lending fraud that harvests the same KYC documents via malicious APKs, see SNP-063); in-dataset confusable neighbors: SNP-059, SNP-063, SNP-071, SNP-072.';
  }

  // 4. Stage Flow
  const stage_flow = buildStageFlow(rawScam, enrich);

  // 5. Keywords & Weighted Keywords
  const { keywords, weighted_keywords } = buildKeywords(rawScam, enrich.keywords_extra);

  // 6. Samples
  const samples = buildSamples(rawScam, enrich, stage_flow, flagTagById);

  // 7. Summary & how_it_unfolds
  const firstSentence = rawScam.definition.split(/(?<=\.)\s+/)[0] || rawScam.definition;
  const how_it_unfolds = stage_flow
    .map((s) => `Stage ${s.stage_no} (${s.stage_name}): ${s.scammer_action}`)
    .join(' ');

  // 8. Reporting & Benign lookalikes (canonical string[] + structured preserved)
  const benign_lookalikes = rawScam.benign_lookalikes.map((b) => `${b.scenario} — Why benign: ${b.why_benign}`);
  const reporting = rawScam.reporting.map((r) => `${r.channel} (${r.region}): ${r.detail}`);

  // 9. Related scam IDs (will be symmetrized across 59-78 in post-pass)
  const related_scam_ids = rawScam.related.map((r) => {
    const targetNum = parseInt(r.id.replace('SNP-', ''), 10);
    return {
      scam_id: targetNum,
      snp_id: r.id,
      relation: r.relation
    };
  });

  // 10. Sources list
  const sourcesSet = new Set([rawScam.provenance.source_entry]);
  for (const rep of rawScam.reporting) {
    sourcesSet.add(rep.channel);
  }

  return {
    scam_id: rawScam.serial,
    snp_id: rawScam.id,
    slug: rawScam.slug,
    scam_name: rawScam.name,
    aliases: rawScam.aliases,

    category: enrich.category,
    taxonomy: {
      ...enrich.taxonomy_v2,
      original_category: rawScam.taxonomy.category,
      subcategory: rawScam.taxonomy.subcategory,
      threat_class: rawScam.taxonomy.threat_class,
      delivery_model: rawScam.taxonomy.delivery_model
    },
    risk_level: SEVERITY_LABEL_TO_RISK[rawScam.severity.label],
    severity: {
      ...enrich.severity_v2,
      score: rawScam.severity.score,
      label: rawScam.severity.label,
      rationale: rawScam.severity.rationale,
      harms: rawScam.severity.harms
    },

    profile: {
      what_it_is: rawScam.definition,
      summary: firstSentence,
      boundaries: {
        includes,
        excludes,
        closest_confusable_scam_ids: enrich.closest_confusable_scam_ids,
        closest_confusable_note: closestConfusableNote,
        rule: rawScam.boundaries.rule
      },
      how_it_unfolds,
      updated_variants,
      variants_structured: allVariants,
      how_it_was_exposed: rawScam.provenance.evidence_basis,
      actor_profile: rawScam.actor,
      typical_targets: rawScam.targets,
      typical_channels,
      scammer_goal: rawScam.impact.financial || rawScam.stolen_assets[0],
      what_they_steal: rawScam.stolen_assets,
      artifacts_requested: rawScam.artifacts,
      pretexts: rawScam.pretexts,
      impact: rawScam.impact,
      detection_hints: rawScam.detection,
      benign_lookalikes_structured: rawScam.benign_lookalikes
    },

    tactic_tags: buildTacticTags(rawScam, structuredFlags),
    psychological_triggers: rawScam.levers,

    red_flags: {
      structured: structuredFlags,
      plain_strings: structuredFlags.map((f) => f.signal)
    },

    keywords,
    weighted_keywords,
    benign_lookalikes,
    how_users_describe_it: enrich.how_users_describe_it,
    stage_flow,
    samples,

    user_warning_text: enrich.user_warning_text,
    preventive_actions: rawScam.user_actions,
    recovery: rawScam.recovery,
    reporting,

    related_scam_ids,
    likely_next_scam_ids: enrich.likely_next_scam_ids,

    provenance: {
      source_part: 4,
      original_id: rawScam.id,
      sources: [...sourcesSet],
      evidence_basis: rawScam.provenance.evidence_basis,
      caveats: rawScam.provenance.caveats,
      legal: rawScam.legal,
      reporting_structured: rawScam.reporting,
      product_response: rawScam.product_response,
      meta: rawScam.meta,
      audit_status: 'canonical_v2_verified',
      synthetic_only: true
    }
  };
}

function symmetrizeWithinPart4(scams) {
  const byId = new Map(scams.map((s) => [s.scam_id, s]));
  for (const scam of scams) {
    for (const rel of scam.related_scam_ids) {
      if (rel.scam_id >= 59 && rel.scam_id <= 78) {
        const target = byId.get(rel.scam_id);
        if (!target) continue;
        const hasBackLink = target.related_scam_ids.some((r) => r.scam_id === scam.scam_id);
        if (!hasBackLink) {
          target.related_scam_ids.push({
            scam_id: scam.scam_id,
            snp_id: scam.snp_id,
            relation: `Reciprocal link from ${scam.snp_id}: ${rel.relation}`
          });
        }
      }
    }
  }
}

function buildHardNegatives(rawScams, canonicalScams) {
  const bySnp = new Map(canonicalScams.map((s) => [s.snp_id, s]));
  const items = [];
  let seq = 1;

  for (const rawScam of rawScams) {
    const enrich = ENRICHMENTS[rawScam.id];
    const canon = bySnp.get(rawScam.id);
    const resembles = [canon.scam_id];

    rawScam.hard_negatives.forEach((hn, idx) => {
      const meta = enrich.hn_meta[hn.id];
      if (!meta) {
        throw new Error(`Missing hn_meta for ${hn.id} in ${rawScam.id}`);
      }
      const text = sanitizeSyntheticText(hn.text);
      const normalized_text = normalizeForEmbedding(text);
      const extracted_features = extractFeatures(text);
      const split = idx === 2 ? 'held_out_synthetic' : 'calib_hn';

      items.push({
        hn_id: `HN-P4-${String(seq++).padStart(3, '0')}`,
        original_hn_id: hn.id,
        category: meta.category,
        resembles_scam_ids: resembles,
        channel: normalizeChannel(meta.channel),
        language: meta.language,
        text,
        normalized_text,
        extracted_features,
        why_benign: hn.why_benign,
        distinguishing_cues: meta.cues,
        split
      });
    });

    if (enrich.extra_hn) {
      const eh = enrich.extra_hn;
      const text = sanitizeSyntheticText(eh.text);
      items.push({
        hn_id: `HN-P4-${String(seq++).padStart(3, '0')}`,
        original_hn_id: `HN-${rawScam.serial}-04`,
        category: eh.category,
        resembles_scam_ids: resembles,
        channel: normalizeChannel(eh.channel),
        language: eh.language,
        text,
        normalized_text: normalizeForEmbedding(text),
        extracted_features: extractFeatures(text),
        why_benign: eh.why_benign,
        distinguishing_cues: eh.distinguishing_cues,
        split: 'calib_hn'
      });
    }
  }

  return items;
}

function validatePart4(scams, hardNegatives) {
  const errors = [];
  const REQUIRED_SCAM_KEYS = [
    'scam_id', 'snp_id', 'slug', 'scam_name', 'aliases', 'category', 'taxonomy',
    'risk_level', 'severity', 'profile', 'tactic_tags', 'psychological_triggers',
    'red_flags', 'keywords', 'weighted_keywords', 'benign_lookalikes',
    'how_users_describe_it', 'stage_flow', 'samples', 'user_warning_text',
    'preventive_actions', 'recovery', 'reporting', 'related_scam_ids',
    'likely_next_scam_ids', 'provenance'
  ];

  if (scams.length !== 20) {
    errors.push(`Expected 20 scams, got ${scams.length}`);
  }

  const byId = new Map(scams.map((s) => [s.scam_id, s]));

  for (let expectedId = 59; expectedId <= 78; expectedId++) {
    const s = byId.get(expectedId);
    if (!s) {
      errors.push(`Missing scam_id ${expectedId}`);
      continue;
    }

    for (const k of REQUIRED_SCAM_KEYS) {
      if (s[k] === undefined || s[k] === null) {
        errors.push(`${s.snp_id}: missing required key "${k}"`);
      }
    }

    if (!VALID_RISK_LEVELS.has(s.risk_level)) errors.push(`${s.snp_id}: invalid risk_level ${s.risk_level}`);
    if (!VALID_DOMAINS.has(s.taxonomy.domain)) errors.push(`${s.snp_id}: invalid taxonomy.domain ${s.taxonomy.domain}`);
    if (!VALID_VECTORS.has(s.taxonomy.vector)) errors.push(`${s.snp_id}: invalid taxonomy.vector ${s.taxonomy.vector}`);
    if (!VALID_ENTITY_TYPES.has(s.taxonomy.impersonated_entity_type)) {
      errors.push(`${s.snp_id}: invalid taxonomy.impersonated_entity_type ${s.taxonomy.impersonated_entity_type}`);
    }

    for (const ch of s.profile.typical_channels) {
      if (!VALID_CHANNELS.has(ch)) errors.push(`${s.snp_id}: invalid typical_channel ${ch}`);
    }

    // Check specific mandatory fixes
    if (s.snp_id === 'SNP-064') {
      if (!s.profile.typical_channels.includes('whatsapp') || !s.profile.typical_channels.includes('browser_popup')) {
        errors.push('SNP-064 missing whatsapp or browser_popup in typical_channels');
      }
    }
    if (s.snp_id === 'SNP-070') {
      if (!s.profile.typical_channels.includes('phone_settings')) {
        errors.push('SNP-070 missing phone_settings in typical_channels');
      }
      if (s.red_flags.structured.length < 7) {
        errors.push(`SNP-070 expected enriched >=7 red_flags, got ${s.red_flags.structured.length}`);
      }
    }
    if (s.snp_id === 'SNP-077') {
      if (/Work commitments/.test(s.stage_flow[2].scammer_action)) {
        errors.push('SNP-077 stage_flow[2] still contains capitalized "Work commitments"');
      }
    }
    if (s.snp_id === 'SNP-060') {
      if (!Array.isArray(s.profile.boundaries.closest_confusable_scam_ids) || s.profile.boundaries.closest_confusable_scam_ids.length === 0) {
        errors.push('SNP-060 missing resolved closest_confusable_scam_ids');
      }
    }

    // Check keywords & user warning & descriptions
    if (s.keywords.en.length < 10 || s.keywords.hinglish.length < 5 || s.keywords.hi.length < 5) {
      errors.push(`${s.snp_id}: thin keywords (en:${s.keywords.en.length}, hinglish:${s.keywords.hinglish.length}, hi:${s.keywords.hi.length})`);
    }
    if (!s.user_warning_text.en || !s.user_warning_text.hinglish || !s.user_warning_text.hi) {
      errors.push(`${s.snp_id}: incomplete user_warning_text`);
    }
    const descLangs = new Set(s.how_users_describe_it.map((d) => d.lang));
    if (!descLangs.has('en') || !descLangs.has('hinglish') || !descLangs.has('hi')) {
      errors.push(`${s.snp_id}: how_users_describe_it missing lang`);
    }

    // Check stage_flow numbering & samples coverage
    s.stage_flow.forEach((st, idx) => {
      if (st.stage_no !== idx + 1) errors.push(`${s.snp_id}: stage_flow numbering mismatch at ${idx}`);
    });

    if (s.samples.length < 9) {
      errors.push(`${s.snp_id}: expected >= 9 samples, got ${s.samples.length}`);
    }

    const langs = new Set();
    const stagesCovered = new Set();
    const flagsCovered = new Set();
    let hasUserReport = false;

    for (const smp of s.samples) {
      if (!VALID_SOURCE_TYPES.has(smp.source_type)) errors.push(`${smp.sample_id}: invalid source_type ${smp.source_type}`);
      if (!VALID_CHANNELS.has(smp.channel)) errors.push(`${smp.sample_id}: invalid channel ${smp.channel}`);
      if (!VALID_LANGUAGES.has(smp.language)) errors.push(`${smp.sample_id}: invalid language ${smp.language}`);
      if (!['train', 'dev', 'held_out_synthetic'].includes(smp.split)) {
        errors.push(`${smp.sample_id}: invalid split ${smp.split}`);
      }

      if (/https?:\/\//i.test(smp.text)) {
        errors.push(`${smp.sample_id}: live http/https URL found in text: ${smp.text}`);
      }
      if (/\b[6-9]\d{9}\b/.test(smp.text)) {
        errors.push(`${smp.sample_id}: unmasked 10-digit phone found in text`);
      }
      if (!smp.normalized_text || !smp.extracted_features) {
        errors.push(`${smp.sample_id}: missing normalized_text or extracted_features`);
      }

      langs.add(smp.language);
      if (smp.source_type === 'user_report') {
        hasUserReport = true;
      } else {
        if (smp.stage_no < 1 || smp.stage_no > s.stage_flow.length) {
          errors.push(`${smp.sample_id}: stage_no ${smp.stage_no} out of range 1..${s.stage_flow.length}`);
        }
        stagesCovered.add(smp.stage_no);
      }
      for (const fid of smp.matched_flag_ids || []) {
        flagsCovered.add(fid);
      }
    }

    if (!langs.has('en') || !langs.has('hinglish') || !langs.has('hi')) {
      errors.push(`${s.snp_id}: missing language in samples (found: ${[...langs].join(',')})`);
    }
    if (!hasUserReport) {
      errors.push(`${s.snp_id}: missing user_report sample`);
    }
    for (let st = 1; st <= s.stage_flow.length; st++) {
      if (!stagesCovered.has(st)) {
        errors.push(`${s.snp_id}: stage ${st} has no scammer_message/call_script sample`);
      }
    }
    for (const rf of s.red_flags.structured) {
      if (!flagsCovered.has(rf.flag_id)) {
        errors.push(`${s.snp_id}: unreferenced red flag ${rf.flag_id}`);
      }
    }

    // Check related_scam_ids symmetry within 59-78
    for (const rel of s.related_scam_ids) {
      if (rel.scam_id >= 59 && rel.scam_id <= 78) {
        const target = byId.get(rel.scam_id);
        if (!target?.related_scam_ids.some((r) => r.scam_id === s.scam_id)) {
          errors.push(`${s.snp_id}: asymmetric related link to ${rel.snp_id}`);
        }
      } else if (rel.scam_id < 1 || rel.scam_id > 58) {
        errors.push(`${s.snp_id}: out-of-range related scam_id ${rel.scam_id}`);
      }
    }
  }

  // Validate hard negatives
  if (hardNegatives.length < 60) {
    errors.push(`Expected >= 60 hard negatives, got ${hardNegatives.length}`);
  }
  for (const hn of hardNegatives) {
    if (!VALID_CHANNELS.has(hn.channel)) errors.push(`${hn.hn_id}: invalid channel ${hn.channel}`);
    if (!VALID_LANGUAGES.has(hn.language)) errors.push(`${hn.hn_id}: invalid language ${hn.language}`);
    if (!['calib_hn', 'held_out_synthetic'].includes(hn.split)) errors.push(`${hn.hn_id}: invalid split ${hn.split}`);
    if (!Array.isArray(hn.resembles_scam_ids) || hn.resembles_scam_ids.length === 0) {
      errors.push(`${hn.hn_id}: empty resembles_scam_ids`);
    }
    if (/https?:\/\//i.test(hn.text)) errors.push(`${hn.hn_id}: live URL found in text`);
    if (/\b[6-9]\d{9}\b/.test(hn.text)) errors.push(`${hn.hn_id}: unmasked 10-digit phone found in text`);
    if (!hn.normalized_text) errors.push(`${hn.hn_id}: empty normalized_text`);
    if (!Array.isArray(hn.distinguishing_cues) || hn.distinguishing_cues.length === 0) {
      errors.push(`${hn.hn_id}: missing distinguishing_cues`);
    }
  }

  return errors;
}

function main() {
  const rawScams = JSON.parse(fs.readFileSync(SOURCE_PATH, 'utf8'));
  const byId = new Map(rawScams.map((s) => [s.serial, s]));

  const canonicalScams = rawScams.map((s) => buildCanonicalScam(s, byId));
  symmetrizeWithinPart4(canonicalScams);
  const hardNegatives = buildHardNegatives(rawScams, canonicalScams);

  const errors = validatePart4(canonicalScams, hardNegatives);
  if (errors.length > 0) {
    console.error(`VALIDATION FAILED (${errors.length} errors):`);
    errors.forEach((e) => console.error('  -', e));
    process.exit(1);
  }

  fs.mkdirSync(path.dirname(OUT_CANONICAL), { recursive: true });
  fs.writeFileSync(
    OUT_CANONICAL,
    JSON.stringify(
      {
        metadata: {
          schema_version: '2.0.0',
          part: 4,
          scam_id_range: { min: 59, max: 78 },
          snp_id_range: { min: 'SNP-059', max: 'SNP-078' },
          total_scams: canonicalScams.length,
          source_file: 'Snoppy Required/snoopy_scams_59_78.json',
          generated_at: new Date().toISOString()
        },
        scams: canonicalScams
      },
      null,
      2
    ),
    'utf8'
  );

  fs.writeFileSync(
    OUT_HARD_NEGATIVES,
    JSON.stringify(
      {
        metadata: {
          schema_version: '2.0.0',
          part: 4,
          total_hard_negatives: hardNegatives.length,
          generated_at: new Date().toISOString()
        },
        hard_negatives: hardNegatives
      },
      null,
      2
    ),
    'utf8'
  );

  // Summary stats
  const totalSamples = canonicalScams.reduce((acc, s) => acc + s.samples.length, 0);
  const totalStages = canonicalScams.reduce((acc, s) => acc + s.stage_flow.length, 0);
  const totalFlags = canonicalScams.reduce((acc, s) => acc + s.red_flags.structured.length, 0);
  const langCounts = { en: 0, hinglish: 0, hi: 0 };
  const sourceCounts = { scammer_message: 0, scammer_call_script: 0, user_report: 0 };
  const splitCounts = { train: 0, dev: 0, held_out_synthetic: 0 };
  canonicalScams.forEach((s) =>
    s.samples.forEach((smp) => {
      langCounts[smp.language]++;
      sourceCounts[smp.source_type]++;
      splitCounts[smp.split]++;
    })
  );
  const hnLangs = { en: 0, hinglish: 0, hi: 0 };
  const hnSplits = { calib_hn: 0, held_out_synthetic: 0 };
  hardNegatives.forEach((h) => {
    hnLangs[h.language]++;
    hnSplits[h.split]++;
  });

  console.log('Part 4 Canonical Build & Validation PASSED (0 errors)');
  console.log(`- Scams: ${canonicalScams.length} (IDs 59..78)`);
  console.log(`- Stage Flow Steps: ${totalStages}`);
  console.log(`- Red Flags: ${totalFlags} (100% referenced in samples)`);
  console.log(`- Samples: ${totalSamples} | langs=${JSON.stringify(langCounts)} | types=${JSON.stringify(sourceCounts)} | splits=${JSON.stringify(splitCounts)}`);
  console.log(`- Hard Negatives: ${hardNegatives.length} | langs=${JSON.stringify(hnLangs)} | splits=${JSON.stringify(hnSplits)}`);
  console.log(`- Wrote: ${path.relative(ROOT, OUT_CANONICAL)}`);
  console.log(`- Wrote: ${path.relative(ROOT, OUT_HARD_NEGATIVES)}`);
}

main();
