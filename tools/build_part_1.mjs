/**
 * Snoopy Part 1 Canonical Dataset Builder & Validator (Scam IDs 1-19)
 * Source (READ-ONLY): Snoppy Required/scams_1_19.json
 * Outputs:
 *   - core/dataset/parts/part_1_canonical.json
 *   - core/dataset/parts/part_1_hard_negatives.json
 *
 * Implements all Section 2.3, 2.4, and 3.1 requirements from DATASET_SCHEMA_AND_PLAN.md.
 */

import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { normalizeForEmbedding, extractFeatures, refangForMatching } from './normalize.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

const SOURCE_PATH = path.join(ROOT, 'Snoppy Required', 'scams_1_19.json');
const OUT_DIR = path.join(ROOT, 'core', 'dataset', 'parts');
const OUT_CANONICAL = path.join(OUT_DIR, 'part_1_canonical.json');
const OUT_HARD_NEGATIVES = path.join(OUT_DIR, 'part_1_hard_negatives.json');

const CANONICAL_CHANNELS = new Set([
  'sms', 'whatsapp', 'phone_call', 'email', 'telegram', 'instagram_dm',
  'facebook_marketplace', 'upi_app_collect', 'qr_code_offline', 'fake_website',
  'job_portal', 'dating_app', 'browser_popup', 'ivr_robocall', 'phone_settings', 'other'
]);

const CANONICAL_SOURCE_TYPES = new Set(['scammer_message', 'scammer_call_script', 'user_report']);
const CANONICAL_LANGUAGES = new Set(['en', 'hinglish', 'hi']);
const CANONICAL_SPLITS = new Set(['train', 'dev', 'held_out_synthetic']);
const CANONICAL_DOMAINS = new Set([
  'financial', 'impersonation', 'employment', 'romance_social', 'malware_remote',
  'ecommerce', 'government_legal', 'crypto_investment', 'telecom_utility'
]);
const CANONICAL_VECTORS = new Set([
  'sms', 'whatsapp', 'voice_call', 'qr_upi', 'web_phishing', 'social_dm', 'app_install'
]);
const CANONICAL_IMPERSONATED = new Set([
  'bank', 'police_cbi', 'utility', 'courier', 'employer', 'ecommerce', 'telecom', 'govt_tax', 'none'
]);
const CANONICAL_RISK_LEVELS = new Set(['critical', 'high', 'medium', 'low']);
const CANONICAL_HN_CATEGORIES = new Set([
  'banking_otp', 'courier_delivery', 'government_notice', 'upi_transaction', 'job_offer',
  'utility_bill', 'telecom_kyc', 'ecommerce_refund', 'investment_tax', 'police_legal_notice'
]);

const DEFAULT_REPORTING = [
  'Call National Cyber Crime Helpline 1930 immediately (within the golden hour for financial fraud).',
  'Report online at cybercrime.gov.in (I4C) with transaction IDs, screenshots, and caller details.',
  'Report suspicious fraud calls, SMS, and WhatsApp handles on Sanchar Saathi Chakshu (sancharsaathi.gov.in).'
];

function pad3(n) {
  return String(n).padStart(3, '0');
}

function pad2(n) {
  return String(n).padStart(2, '0');
}

function makeWarning(scamName) {
  return {
    en: `This message resembles patterns seen in ${scamName}. Snoopy highlights behavioral risk signals rather than absolute certainty—pause, do not share OTPs, UPI PINs, or remote access, and verify directly via an official app or trusted number.`,
    hinglish: `Yeh message ${scamName} jaise jaane-pehchaane pattern se milta-julta lag raha hai. Ghabrayein nahi, anjaan link par click na karein, OTP ya UPI PIN share na karein, aur pehle official app ya saved number se verify karein.`,
    hi: `यह संदेश ${scamName} जैसे प्रचलित पैटर्न से मिलता-जुलता प्रतीत होता है। घबराएं नहीं, अनजान लिंक पर क्लिक न करें, ओटीपी या यूपीआई पिन साझा न करें और पहले आधिकारिक ऐप या भरोसेमंद नंबर से पुष्टि करें।`
  };
}

function makeWeightedKeywords(kwObj) {
  const out = [];
  const addLang = (list, lang, base) => {
    list.forEach((term, idx) => {
      const weight = Number(Math.max(0.55, Math.min(0.98, base - idx * 0.03)).toFixed(2));
      out.push({ term, lang, weight });
    });
  };
  addLang(kwObj.en.slice(0, 7), 'en', 0.94);
  addLang(kwObj.hinglish.slice(0, 6), 'hinglish', 0.90);
  addLang(kwObj.hi.slice(0, 6), 'hi', 0.90);
  return out;
}

function buildRedFlags(scamId, items) {
  const snp = pad3(scamId);
  return {
    structured: items.map((item, i) => ({
      flag_id: `RF-${snp}-${pad2(i + 1)}`,
      signal: item.signal,
      tactic_tag: item.tactic_tag,
      weight: item.weight,
      note: item.note
    })),
    plain_strings: items.map((item) => item.signal)
  };
}

function buildSample(scamId, idx, raw, stageFlow) {
  const snp = `SNP-${pad3(scamId)}`;
  const stageNo = raw.stage_no;
  let stageName = 'Victim Report / Multi-Stage Summary';
  if (stageNo >= 1) {
    const matched = stageFlow.find((s) => s.stage_no === stageNo);
    if (!matched) {
      throw new Error(`Scam ${scamId} sample ${idx + 1} references missing stage_no=${stageNo}`);
    }
    stageName = matched.stage_name;
  }
  const normalizedText = normalizeForEmbedding(raw.text);
  const extractedFeatures = extractFeatures(raw.text);
  return {
    sample_id: `${snp}-S${pad2(idx + 1)}`,
    source_type: raw.source_type,
    channel: raw.channel,
    language: raw.language,
    stage_no: stageNo,
    stage_name: stageName,
    text: raw.text,
    normalized_text: normalizedText,
    extracted_features: extractedFeatures,
    signals: raw.signals,
    likely_next_step: raw.likely_next_step,
    recommended_intervention: raw.recommended_intervention,
    synthetic: true,
    split: raw.split,
    ...(raw.legacy_source_channel ? { legacy_source_channel: raw.legacy_source_channel } : {})
  };
}

/**
 * Per-scam canonical enrichment specifications for IDs 1..19.
 * Every legacy field from Snoppy Required/scams_1_19.json is preserved and upgraded.
 */
const SCAM_SPECS = {
  1: {
    slug: 'fake-customer-care-number-scam',
    aliases: ['Fake Helpline Number Fraud', 'Sponsored Search Support Scam', 'Nakli Customer Care Call'],
    category: 'impersonation_support_fraud',
    taxonomy: { domain: 'impersonation', vector: 'voice_call', fraud_type: 'fake_helpline_listing', impersonated_entity_type: 'bank' },
    risk_level: 'high',
    severity: { financial_impact: 'high', identity_risk: 'high', urgency_pressure: 'medium', target_vulnerability: ['ordinary_citizens', 'senior_citizens', 'online_shoppers'] },
    summary: 'Scammers plant fake toll-free and mobile numbers in search results and SMS to intercept users seeking bank, courier, or utility support.',
    boundaries: {
      includes: ['Poisoned search-engine customer care numbers', 'Fake Google Business Profile helpline numbers', 'SMS callbacks redirecting to impostor support desks'],
      excludes: ['Genuine support numbers published inside official apps or bank passbooks', 'Outbound cold-call digital-arrest impersonation without user-initiated helpline search'],
      closest_confusable_scam_ids: [2, 3, 11]
    },
    actor_profile: 'Organized call-center cells using SEO poisoning, Google Ads/Maps edits, and VOIP/SIM-box numbers posing as corporate support.',
    typical_targets: ['bank_customers', 'courier_recipients', 'senior_citizens', 'utility_bill_payers'],
    typical_channels: ['phone_call', 'sms', 'whatsapp', 'fake_website'],
    scammer_goal: 'Intercept inbound help-seekers and extract OTPs, UPI PINs, or remote device control.',
    what_they_steal: ['passwords', 'otp_and_verification_codes', 'identity_details', 'payment_credentials', 'money_via_upi_or_card', 'device_remote_access'],
    artifacts_requested: ['6_digit_otp', 'upi_pin', 'anydesk_or_quicksupport_code', 'debit_card_cvv'],
    tactic_tags: ['brand_impersonation', 'search_listing_poisoning', 'otp_theft', 'remote_access_abuse', 'manufactured_urgency'],
    psychological_triggers: ['help_seeking_trust', 'relief_bias', 'urgency', 'authority_compliance'],
    red_flags: [
      { signal: 'Customer care number found via unverified search ad or blog comment uses a personal mobile or masked toll-free format', tactic_tag: 'search_listing_poisoning', weight: 0.90, note: 'Always obtain helpline numbers directly from the official app or back of a bank card.' },
      { signal: 'Support agent asks to install AnyDesk, TeamViewer, or QuickSupport to process a refund or KYC', tactic_tag: 'remote_access_abuse', weight: 0.95, note: 'Legitimate customer care never needs remote screen control.' },
      { signal: 'Caller requests 6-digit OTP, UPI PIN, or card CVV under the pretext of ticket verification', tactic_tag: 'otp_theft', weight: 0.96, note: 'Banks and merchants never ask for OTP or PIN over a support call.' },
      { signal: 'Agent sends an external shortlink or APK file via WhatsApp to update ticket details', tactic_tag: 'suspicious_link', weight: 0.88, note: 'Official support portals do not require third-party APK installs.' }
    ],
    keywords_extra: {
      en: ['google maps helpline', 'fake toll free', 'customer care desk', 'ticket verification code'],
      hinglish: ['nakli customer care', 'helpline number google', 'refund ke liye otp', 'anydesk download karo', 'support desk number', 'complaint ticket verify'],
      hi: ['नकली कस्टमर केयर', 'हेल्पलाइन नंबर', 'रिफंड के लिए ओटीपी', 'एनीडेस्क इंस्टॉल करें', 'बैंक सहायता नंबर', 'शिकायत सत्यापन कोड']
    },
    benign_lookalikes: [
      'Official toll-free number listed inside the bank mobile app or printed on the back of your debit/credit card.',
      'Automated ticket confirmation SMS from a verified sender header directing you to check status inside the official app.'
    ],
    how_users_describe_it: [
      { lang: 'en', text: 'I searched Google for my bank courier customer care number, called it, and the agent asked me to install AnyDesk and share an OTP.' },
      { lang: 'hinglish', text: 'Google se helpline number nikala tha, call karne par wo bol raha hai refund ke liye app download karo aur code batao.' },
      { lang: 'hi', text: 'मैंने गूगल से कस्टमर केयर नंबर निकालकर कॉल किया, तो सामने वाले ने रिफंड के लिए ओटीपी और स्क्रीन शेयर ऐप मांगी।' }
    ],
    stage_flow: [
      { stage_no: 1, stage_name: 'Search / SMS Listing Hook', kill_chain_phase: 'lure', scammer_action: 'Plants fake customer-care numbers on search ads, maps listings, or SMS broadcasts.', example_phrase: '24x7 Customer Care Helpline: 1800-XXX-XXXX for instant UPI & KYC resolution.', observable_cues: ['search_listing_poisoning', 'unsolicited_helpline_sms'], user_intervention: 'Ignore sponsored search numbers; open the official app directly.', escalation_risk: 'medium' },
      { stage_no: 2, stage_name: 'Fake Helpline Greeting & Ticket Pretext', kill_chain_phase: 'pretext', scammer_action: 'Answers professionally as official support and asks for basic order/account details to build rapport.', example_phrase: 'Namaste sir, main Central Helpdesk se bol raha hoon, aapka ticket generate ho gaya hai.', observable_cues: ['brand_impersonation', 'scripted_ivR_greeting'], user_intervention: 'Verify the number against the official website or card back.', escalation_risk: 'medium' },
      { stage_no: 3, stage_name: 'Channel Shift & Verification Link', kill_chain_phase: 'hook', scammer_action: 'Moves the conversation to WhatsApp or sends a phishing link claiming form submission is needed.', example_phrase: 'Sir WhatsApp par bheje link hxxps://care-ticket[.]example/verify par form bhar dein.', observable_cues: ['suspicious_link', 'channel_migration'], user_intervention: 'Do not tap external links sent by phone agents.', escalation_risk: 'high' },
      { stage_no: 4, stage_name: 'OTP / Remote-App / PIN Demand', kill_chain_phase: 'exploitation', scammer_action: 'Requests OTP, UPI PIN, or remote-access session code under ticket verification pretext.', example_phrase: 'Please share the 6-digit OTP or read the 9-digit AnyDesk code on your screen.', observable_cues: ['otp_theft', 'remote_access_abuse'], user_intervention: 'Hang up immediately and never share OTP/PIN or screen access.', escalation_risk: 'critical' },
      { stage_no: 5, stage_name: 'Unauthorized Debit & Follow-on Call', kill_chain_phase: 'monetisation', scammer_action: 'Drains account via UPI/card and may request a second OTP claiming a reversal failed.', example_phrase: 'First code expired sir, share the new OTP so the deducted Rs. 15,000 returns.', observable_cues: ['repeat_otp_extraction', 'payment_inversion'], user_intervention: 'Freeze bank/UPI immediately and dial 1930.', escalation_risk: 'critical' }
    ],
    related_scam_ids: [
      { scam_id: 2, snp_id: 'SNP-002', relation: 'impersonation_sibling' },
      { scam_id: 3, snp_id: 'SNP-003', relation: 'shared_pretext' },
      { scam_id: 11, snp_id: 'SNP-011', relation: 'escalation_neighbor' },
      { scam_id: 20, snp_id: 'SNP-020', relation: 'shared_channel_mechanism' }
    ],
    likely_next_scam_ids: [11, 2, 45],
    legacy_overrides: [
      {
        source_type: 'scammer_message',
        channel: 'sms',
        language: 'en',
        stage_no: 1,
        text: '24x7 Customer Care Helpline: 1800-XXX-XXXX or 98xxxxxx12. Facing issue with bank KYC, courier refund, or UPI transaction? Visit hxxps://helpdesk-care[.]example/desk or call now.',
        signals: ['search_listing_poisoning', 'brand_impersonation', 'suspicious_link'],
        likely_next_step: 'Caller will greet as an official support executive and ask for account/order details.',
        recommended_intervention: 'Do not call numbers from unverified SMS or search ads; check the official app.',
        split: 'train',
        legacy_source_channel: 'Search Listing / SMS'
      },
      {
        source_type: 'scammer_call_script',
        channel: 'phone_call',
        language: 'en',
        stage_no: 4,
        text: 'Sir, to process your pending refund from our customer care desk, please share the 6-digit verification code sent to your mobile or install AnyDesk support and confirm via support.desk@okaxis.',
        signals: ['otp_theft', 'remote_access_abuse', 'brand_impersonation'],
        likely_next_step: 'Attacker will take remote control or trigger unauthorized UPI/card debits.',
        recommended_intervention: 'Disconnect the call immediately; never share OTPs or install remote-support apps.',
        split: 'train',
        legacy_source_channel: 'WhatsApp / Call'
      }
    ],
    extra_samples: [
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', stage_no: 2, text: 'Namaste sir, aapka UPI refund ticket #TK-88412 active hai. Hamare senior executive 98xxxxxx34 par call karein ya hxxps://care-support[.]example/ticket open karein.', signals: ['brand_impersonation', 'suspicious_link'], likely_next_step: 'Agent will ask for OTP or screen-share app.', recommended_intervention: 'Verify ticket status inside your official bank or UPI app only.', split: 'train' },
      { source_type: 'scammer_message', channel: 'sms', language: 'hi', stage_no: 1, text: 'ग्राहक सेवा हेल्पलाइन: किसी भी बैंक केवाईसी या अटक गए यूपीआई रिफंड के लिए तुरंत 1800-XXX-XXXX पर कॉल करें या hxxps://bank-help[.]example/care देखें।', signals: ['search_listing_poisoning', 'brand_impersonation', 'suspicious_link'], likely_next_step: 'Impostor answers and collects personal/account data.', recommended_intervention: 'बैंक की आधिकारिक वेबसाइट या पासबुक में दिए नंबर पर ही कॉल करें।', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', stage_no: 3, text: 'Hello ji, main customer care head office se bol raha hoon. Aapke Rs. 4,500 ka refund lock ho gaya hai, WhatsApp par bheja form link hxxps://refund-kyc[.]example/go abhi fill karein.', signals: ['brand_impersonation', 'suspicious_link', 'manufactured_urgency'], likely_next_step: 'Fake form captures card/bank details followed by OTP request.', recommended_intervention: 'Phone par kisi bhi support agent ke bheje link par detail na bharein.', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hi', stage_no: 4, text: 'सर आपका रिफंड क्लियर करने के लिए मोबाइल पर आया 6 अंकों का ओटीपी बताएं या प्ले स्टोर से क्विकसपोर्ट ऐप डाउनलोड करके कोड साझा करें।', signals: ['otp_theft', 'remote_access_abuse'], likely_next_step: 'स्कैमर ओटीपी या स्क्रीन कंट्रोल से खाते से पैसे निकाल लेगा।', recommended_intervention: 'कॉल तुरंत काटें; कोई भी असली सहायता केंद्र ओटीपी या रिमोट ऐप नहीं मांगता।', split: 'train' },
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'en', stage_no: 5, text: 'Alert from Helpdesk: Your first verification attempt timed out and Rs. 12,000 was held temporarily. Share the new OTP 482910 or send Rs. 1 to help.verify@ybl to reverse it now.', signals: ['repeat_otp_extraction', 'payment_inversion', 'manufactured_urgency'], likely_next_step: 'Scammer triggers further unauthorized debits from the account.', recommended_intervention: 'Stop replying, block the bank card/UPI via official banking channel, and call 1930.', split: 'held_out_synthetic' },
      { source_type: 'scammer_message', channel: 'fake_website', language: 'hinglish', stage_no: 3, text: 'Verified Support Portal: Apna complaint resolve karne ke liye Rs. 2,000 refundable token care.desk@oksbi par verify karein ya 91xxxxxx45 par WhatsApp karein.', signals: ['brand_impersonation', 'payment_inversion'], likely_next_step: 'Scammer demands additional verification charges or OTP.', recommended_intervention: 'Kisi bhi complaint resolve karne ke liye paise ya UPI approval nahi lagta.', split: 'dev' },
      { source_type: 'user_report', channel: 'phone_call', language: 'en', stage_no: 0, text: 'I googled my courier company toll-free number and called 98xxxxxx12. The person sounded polite, sent a WhatsApp link, and after I shared the OTP, Rs. 18,500 was debited.', signals: ['search_listing_poisoning', 'otp_theft'], likely_next_step: 'Scammer may call back pretending to reverse the debit for another OTP.', recommended_intervention: 'Report immediately on 1930 and cybercrime.gov.in and freeze your bank account.', split: 'train' },
      { source_type: 'user_report', channel: 'whatsapp', language: 'hi', stage_no: 0, text: 'मैंने ऑनलाइन बैंक हेल्पलाइन नंबर खोजकर कॉल किया था। उन्होंने व्हाट्सएप पर एक लिंक भेजा और पिन डालने को कहा, जिसके बाद मेरे खाते से ₹9,500 कट गए।', signals: ['search_listing_poisoning', 'suspicious_link', 'otp_theft'], likely_next_step: 'स्कैमर दोबारा कॉल करके रिफंड के नाम पर फिर से पिन मांग सकता है।', recommended_intervention: 'तुरंत 1930 पर कॉल करें, बैंक को सूचित करें और cybercrime.gov.in पर शिकायत दर्ज करें।', split: 'train' }
    ]
  },

  2: {
    slug: 'fake-refund-agent-scam',
    aliases: ['QR Code Refund Scam', 'UPI Collect Cashback Fraud', 'Nakli Refund Agent'],
    category: 'impersonation_support_fraud',
    taxonomy: { domain: 'financial', vector: 'qr_upi', fraud_type: 'payment_inversion_refund', impersonated_entity_type: 'ecommerce' },
    risk_level: 'critical',
    severity: { financial_impact: 'high', identity_risk: 'medium', urgency_pressure: 'high', target_vulnerability: ['online_shoppers', 'general_upi_users', 'senior_citizens'] },
    summary: 'Impostor refund agents exploit failed orders or cashback expectations to trick victims into scanning QR codes or entering UPI PINs to "receive" money.',
    boundaries: {
      includes: ['QR scan or UPI collect requests disguised as incoming refunds', 'Cashback expiry links asking for PIN/OTP', 'Fake complaint-desk agents pushing helper APKs for refunds'],
      excludes: ['Genuine automatic source-account refunds inside merchant apps', 'In-person OLX/Quikr buyer-seller QR scams without refund-agent pretext (see SNP-020/022)'],
      closest_confusable_scam_ids: [1, 3, 20]
    },
    actor_profile: 'Fraudulent support syndicates exploiting leaked order/complaint data or cold-messaging shoppers with fake cashback approvals.',
    typical_targets: ['ecommerce_buyers', 'upi_users', 'travel_and_ticket_refund_seekers'],
    typical_channels: ['whatsapp', 'sms', 'phone_call', 'upi_app_collect'],
    scammer_goal: 'Trick the victim into authorizing an outgoing UPI debit while believing they are receiving a refund.',
    what_they_steal: ['money_via_upi', 'payment_authorisation', 'account_credentials', 'identity_information', 'device_access'],
    artifacts_requested: ['upi_pin', 'qr_scan_approval', 'upi_collect_accept', 'otp'],
    tactic_tags: ['payment_inversion', 'fake_refund_lure', 'qr_payment_trap', 'manufactured_urgency', 'brand_impersonation'],
    psychological_triggers: ['reward_expectation', 'urgency', 'trust_in_refund_process', 'sunk_cost_recovery'],
    red_flags: [
      { signal: 'Asks you to scan a QR code or enter your UPI PIN to receive a refund or cashback', tactic_tag: 'payment_inversion', weight: 0.98, note: 'UPI PIN is strictly for debiting money; receiving money never requires a PIN or QR scan.' },
      { signal: 'Sends a UPI collect request labelled "Refund Claim" or "Cashback Credit" with an amount', tactic_tag: 'qr_payment_trap', weight: 0.95, note: 'Approving a UPI collect request sends money out of your account.' },
      { signal: 'Uses a countdown timer ("expires in 15 mins") and an unofficial .in/.example link', tactic_tag: 'manufactured_urgency', weight: 0.87, note: 'Legitimate merchant refunds do not expire in minutes via external links.' },
      { signal: 'Asks to install a "refund helper APK" or screen-share app', tactic_tag: 'remote_access_abuse', weight: 0.92, note: 'Never install APKs or helper apps for refunds.' }
    ],
    keywords_extra: {
      en: ['approve collect request', 'cashback expiry', 'failed transaction refund', 'refund department call'],
      hinglish: ['qr scan karo paise milenge', 'upi pin daalo refund', 'cashback claim link', 'collect request approve', 'paise aane ka pin', 'refund department call'],
      hi: ['रिफंड के लिए क्यूआर स्कैन', 'पैसे पाने के लिए यूपीआई पिन', 'कैशबैक क्लेम लिंक', 'कलेक्ट रिक्वेस्ट मंजूर करें', 'रिफंड विभाग कॉल', 'फेल्ड ट्रांजैक्शन रिफंड']
    },
    benign_lookalikes: [
      'Genuine e-commerce refund notification stating the amount will auto-credit to your original payment method in 3-5 business days.',
      'In-app order cancellation status screen showing refund UTR number without any PIN or external link.'
    ],
    how_users_describe_it: [
      { lang: 'en', text: 'A refund agent sent me a QR code on WhatsApp and told me entering my UPI PIN would credit my Rs. 2,499 refund.' },
      { lang: 'hinglish', text: 'Refund agent ne bola QR scan karke UPI PIN daalo toh cashback seedha bank mein aa jayega.' },
      { lang: 'hi', text: 'रिफंड एजेंट ने व्हाट्सएप पर क्यूआर कोड भेजा और कहा कि यूपीआई पिन डालने पर पैसे खाते में आ जाएंगे।' }
    ],
    stage_flow: [
      { stage_no: 1, stage_name: 'Refund / Cashback Notification Hook', kill_chain_phase: 'lure', scammer_action: 'Contacts user about a pending refund or approved cashback with a tight expiry window.', example_phrase: 'Your cashback of Rs. 1,500 is approved! Claim within 15 mins.', observable_cues: ['fake_refund_lure', 'manufactured_urgency'], user_intervention: 'Check order/cashback status inside the official merchant app.', escalation_risk: 'medium' },
      { stage_no: 2, stage_name: 'Fake Refund-Department Handoff', kill_chain_phase: 'pretext', scammer_action: 'Calls or chats on WhatsApp claiming to be the Refund Department processing failed transactions.', example_phrase: 'I am calling from Refund Department regarding your failed order of Rs. 2,499.', observable_cues: ['brand_impersonation', 'channel_migration'], user_intervention: 'Refuse off-app refund processing on personal WhatsApp numbers.', escalation_risk: 'medium' },
      { stage_no: 3, stage_name: 'QR Scan / UPI Collect Payment Inversion', kill_chain_phase: 'exploitation', scammer_action: 'Sends a QR code or UPI collect request claiming entering the UPI PIN will credit money.', example_phrase: 'Scan this QR code and enter your UPI PIN to receive the refund directly.', observable_cues: ['payment_inversion', 'qr_payment_trap'], user_intervention: 'Stop immediately: never enter a UPI PIN or accept a collect request to receive funds.', escalation_risk: 'critical' },
      { stage_no: 4, stage_name: 'Helper APK / Screen-Share Escalation', kill_chain_phase: 'escalation', scammer_action: 'If QR fails or victim hesitates, pushes a malicious APK or remote-support tool.', example_phrase: 'Bank server slow hai, yeh refund-helper.apk install karke verify karein.', observable_cues: ['remote_access_abuse', 'apk_download'], user_intervention: 'Never download APK files sent via WhatsApp or SMS.', escalation_risk: 'critical' },
      { stage_no: 5, stage_name: 'Double-Debit Recovery Trap', kill_chain_phase: 'monetisation', scammer_action: 'Claims the debited amount got "stuck in gateway" and demands another PIN entry to release both.', example_phrase: 'Error aa gaya sir, ek aur baar PIN daalein toh dono amount wapas aa jayega.', observable_cues: ['payment_inversion', 'sunk_cost_trap'], user_intervention: 'Block UPI/bank immediately and call 1930.', escalation_risk: 'critical' }
    ],
    related_scam_ids: [
      { scam_id: 1, snp_id: 'SNP-001', relation: 'impersonation_sibling' },
      { scam_id: 3, snp_id: 'SNP-003', relation: 'shared_pretext' },
      { scam_id: 20, snp_id: 'SNP-020', relation: 'shared_payment_mechanism' }
    ],
    likely_next_scam_ids: [11, 20, 45],
    legacy_overrides: [
      {
        source_type: 'scammer_call_script',
        channel: 'whatsapp',
        language: 'en',
        stage_no: 3,
        text: 'Hello, I am calling from the Refund Department regarding your failed transaction of Rs. 2,499. Scan this QR code and enter your UPI PIN to credit the refund directly to your bank.',
        signals: ['payment_inversion', 'qr_payment_trap', 'brand_impersonation'],
        likely_next_step: 'Victim entering UPI PIN will debit Rs. 2,499 to the scammer account.',
        recommended_intervention: 'Do not scan any QR or enter UPI PIN—receiving money never requires a PIN.',
        split: 'train',
        legacy_source_channel: 'WhatsApp'
      },
      {
        source_type: 'scammer_message',
        channel: 'sms',
        language: 'en',
        stage_no: 1,
        text: 'Your cashback of Rs. 1,500 is approved! Complete quick agent verification here: hxxp://refund-claim-support[.]in within 15 mins or it will expire.',
        signals: ['fake_refund_lure', 'suspicious_link', 'manufactured_urgency'],
        likely_next_step: 'Link asks for bank/UPI details or redirects to a fake WhatsApp refund agent.',
        recommended_intervention: 'Ignore expiry threats and check cashback directly inside the official app.',
        split: 'train',
        legacy_source_channel: 'SMS'
      }
    ],
    extra_samples: [
      { source_type: 'scammer_message', channel: 'upi_app_collect', language: 'hinglish', stage_no: 3, text: 'Sir maine Rs. 3,200 ka refund request bhej diya hai refund.desk@okaxis se. Apne PhonePe par Accept karke UPI PIN daal dein, paise turant credit ho jayenge.', signals: ['payment_inversion', 'qr_payment_trap'], likely_next_step: 'Accepting the collect request immediately debits Rs. 3,200.', recommended_intervention: 'Decline the collect request; UPI collect always deducts money.', split: 'train' },
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', stage_no: 2, text: 'नमस्ते, आपके कैंसल हुए ऑर्डर का ₹1,850 रिफंड प्रोसेस हो रहा है। कृपया 98xxxxxx21 पर कॉल करें या यह क्यूआर कोड स्कैन करके वेरीफाई करें।', signals: ['fake_refund_lure', 'qr_payment_trap'], likely_next_step: 'स्कैमर यूपीआई पिन डलवाकर पैसे काटने की कोशिश करेगा।', recommended_intervention: 'आधिकारिक शॉपिंग ऐप के अंदर ही रिफंड स्टेटस जांचें।', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', stage_no: 4, text: 'Sir aapka bank server QR accept nahi kar raha, WhatsApp par bheja refund-helper.apk install karein ya hxxps://cashback-verify[.]example/apk open karein.', signals: ['apk_download', 'suspicious_link', 'remote_access_abuse'], likely_next_step: 'Malicious APK captures SMS OTPs and banking credentials.', recommended_intervention: 'Call kaat dein aur kisi bhi agent ke bheje APK ko install na karein.', split: 'train' },
      { source_type: 'scammer_message', channel: 'sms', language: 'hi', stage_no: 1, text: 'बधाई हो! आपका ₹2,100 का कैशबैक लंबित है। 10 मिनट में दावा करने के लिए hxxps://pay-cashback[.]example/claim खोलें वरना राशि रद्द हो जाएगी।', signals: ['fake_refund_lure', 'suspicious_link', 'manufactured_urgency'], likely_next_step: 'फर्जी वेबसाइट यूपीआई पिन या बैंक विवरण मांगेगी।', recommended_intervention: 'ऐसे लिंक पर क्लिक न करें; असली कैशबैक अपने आप खाते में आता है।', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'en', stage_no: 5, text: 'Oops, the gateway put Rs. 4,998 on hold because of a server glitch. Approve the second collect from claims@ybl right now so both amounts refund together.', signals: ['payment_inversion', 'sunk_cost_trap', 'manufactured_urgency'], likely_next_step: 'Victim loses a second larger amount.', recommended_intervention: 'Stop immediately, block UPI, and call 1930 to freeze the transaction.', split: 'held_out_synthetic' },
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', stage_no: 5, text: 'Bhai system error se aapke Rs. 2,500 kat gaye hain. Ghabrao mat, ek baar fir 5,000 ka QR scan karke PIN daalo toh total 7,500 wapas aayega.', signals: ['payment_inversion', 'sunk_cost_trap'], likely_next_step: 'Repeat financial drain.', recommended_intervention: 'Bilkul dobara PIN na daalein; turant 1930 aur apne bank ko report karein.', split: 'dev' },
      { source_type: 'user_report', channel: 'whatsapp', language: 'en', stage_no: 0, text: 'Someone claiming to be a refund agent for my returned shoes sent a QR code on WhatsApp. When I entered my UPI PIN, Rs. 3,400 was debited instead of credited.', signals: ['payment_inversion', 'qr_payment_trap'], likely_next_step: 'Agent may ask for another PIN entry promising double reversal.', recommended_intervention: 'Report to 1930 and cybercrime.gov.in immediately with the UPI transaction reference.', split: 'train' },
      { source_type: 'user_report', channel: 'upi_app_collect', language: 'hi', stage_no: 0, text: 'मेरा ऑनलाइन ऑर्डर रिफंड अटका था, एक एजेंट ने व्हाट्सएप पर कलेक्ट रिक्वेस्ट भेजी और पिन डालने को कहा। पिन डालते ही ₹2,499 कट गए।', signals: ['payment_inversion', 'qr_payment_trap'], likely_next_step: 'स्कैमर दोबारा पिन मांगकर और पैसे निकालने की कोशिश कर सकता है।', recommended_intervention: 'तुरंत बैंक से यूपीआई ब्लॉक कराएं और 1930 पर शिकायत दर्ज करें।', split: 'held_out_synthetic' }
    ]
  },

  3: {
    slug: 'fake-customer-support-scam',
    aliases: ['Impersonated Marketplace Support', 'Seller Support Hijack', 'Social Media Complaint Hijack'],
    category: 'impersonation_support_fraud',
    taxonomy: { domain: 'ecommerce', vector: 'social_dm', fraud_type: 'marketplace_support_impersonation', impersonated_entity_type: 'ecommerce' },
    risk_level: 'high',
    severity: { financial_impact: 'high', identity_risk: 'high', urgency_pressure: 'medium', target_vulnerability: ['online_shoppers', 'social_media_complainers', 'marketplace_sellers'] },
    summary: 'Scammers monitor public complaint replies on social media and pose as marketplace support to demand order IDs, remote access, or reversal payments.',
    boundaries: {
      includes: ['Fake support accounts replying to public tweets/comments about delayed orders', 'Marketplace order-cancellation scams asking for QuickSupport or UPI approval'],
      excludes: ['Poisoned Google search helpline numbers (SNP-001)', 'Pure refund-agent QR scams without social-media or marketplace ticket hijack (SNP-002)'],
      closest_confusable_scam_ids: [1, 2, 11]
    },
    actor_profile: 'Social-media scraping bots and impersonation operators monitoring brand @mentions for customer complaints.',
    typical_targets: ['ecommerce_customers', 'small_marketplace_sellers', 'social_media_users'],
    typical_channels: ['instagram_dm', 'whatsapp', 'phone_call', 'fake_website'],
    scammer_goal: 'Hijack marketplace accounts or extract money under the guise of order cancellation or seller verification.',
    what_they_steal: ['money', 'marketplace_credentials', 'personal_data', 'payment_authorisation', 'device_control'],
    artifacts_requested: ['order_id_and_phone', 'quicksupport_session_id', 'otp', 'upi_pin'],
    tactic_tags: ['brand_impersonation', 'social_complaint_hijack', 'remote_access_abuse', 'suspicious_link', 'payment_inversion'],
    psychological_triggers: ['frustration_exploitation', 'relief_bias', 'urgency', 'brand_trust'],
    red_flags: [
      { signal: 'Unverified social handle replies to your public complaint asking you to DM your phone number or WhatsApp them', tactic_tag: 'social_complaint_hijack', weight: 0.90, note: 'Official brand handles are verified and handle refunds inside the official app.' },
      { signal: 'Support agent asks you to install QuickSupport or AnyDesk to cancel an accidental order', tactic_tag: 'remote_access_abuse', weight: 0.95, note: 'Order cancellations never require screen sharing.' },
      { signal: 'Sends a lookalike cancellation link asking for card/UPI details to reverse the order', tactic_tag: 'suspicious_link', weight: 0.91, note: 'Verify the domain inside the official shopping app.' },
      { signal: 'Asks for an OTP to "stop a duplicate delivery" or "release seller payout"', tactic_tag: 'otp_theft', weight: 0.94, note: 'Never share OTPs for order cancellation.' }
    ],
    keywords_extra: {
      en: ['accidental order cancel', 'quicksupport session', 'dm order id', 'marketplace grievance desk'],
      hinglish: ['order cancel link', 'social media reply support', 'quicksupport code batao', 'seller support call', 'delivery delay refund', 'whatsapp par order id'],
      hi: ['ऑर्डर कैंसल लिंक', 'सोशल मीडिया फर्जी सपोर्ट', 'क्विकसपोर्ट कोड बताएं', 'सेलर सपोर्ट कॉल', 'डिलीवरी रिफंड हेल्प', 'व्हाट्सएप पर ऑर्डर आईडी']
    },
    benign_lookalikes: [
      'Verified brand handle directing you to raise a return ticket inside the app without asking for phone numbers in public replies.',
      'In-app seller central chat notification prompting login on the official domain.'
    ],
    how_users_describe_it: [
      { lang: 'en', text: 'I commented on a shopping brand post about a delayed order, and a fake support page messaged me on WhatsApp asking for QuickSupport.' },
      { lang: 'hinglish', text: 'Maine tweet kiya tha delivery late hone par, ek support account ne DM karke WhatsApp par link aur session code manga.' },
      { lang: 'hi', text: 'मैंने सोशल मीडिया पर ऑर्डर लेट होने की शिकायत की थी, फिर एक फर्जी सपोर्ट पेज ने व्हाट्सएप पर स्क्रीन शेयर करने को कहा।' }
    ],
    stage_flow: [
      { stage_no: 1, stage_name: 'Public Complaint Interception', kill_chain_phase: 'lure', scammer_action: 'Spots user complaint on social media and replies from a lookalike support handle.', example_phrase: 'Apologies for the delay! DM your order ID & WhatsApp number to @OfficialSupport_HelpDesk.', observable_cues: ['social_complaint_hijack', 'brand_impersonation'], user_intervention: 'Check for official verification badge and use in-app help instead.', escalation_risk: 'medium' },
      { stage_no: 2, stage_name: 'WhatsApp / Call Migration', kill_chain_phase: 'hook', scammer_action: 'Contacts the user on WhatsApp or phone claiming to be a senior escalation manager.', example_phrase: 'Sir main Marketplace Escalation Desk 98xxxxxx52 se bol raha hoon, aapka order cancel kar raha hoon.', observable_cues: ['channel_migration', 'brand_impersonation'], user_intervention: 'Close the chat and open the official marketplace app.', escalation_risk: 'medium' },
      { stage_no: 3, stage_name: 'Phishing Link / Remote-App Trap', kill_chain_phase: 'exploitation', scammer_action: 'Sends a fake cancellation portal or instructs installing QuickSupport/AnyDesk.', example_phrase: 'Download QuickSupport and share the 9-digit session ID or open hxxps://order-cancel[.]example/verify.', observable_cues: ['remote_access_abuse', 'suspicious_link'], user_intervention: 'Never share a screen-sharing code or enter bank details on external links.', escalation_risk: 'critical' },
      { stage_no: 4, stage_name: 'Payment Reversal / Account Takeover', kill_chain_phase: 'monetisation', scammer_action: 'Steals marketplace login, places COD/gift-card orders, or triggers UPI debits.', example_phrase: 'Reversal complete karne ke liye Rs. 4,999 ka collect support.refund@ybl se approve karein.', observable_cues: ['payment_inversion', 'otp_theft'], user_intervention: 'Change marketplace password, freeze bank/UPI, and report to 1930.', escalation_risk: 'critical' }
    ],
    related_scam_ids: [
      { scam_id: 1, snp_id: 'SNP-001', relation: 'shared_pretext' },
      { scam_id: 2, snp_id: 'SNP-002', relation: 'impersonation_sibling' },
      { scam_id: 11, snp_id: 'SNP-011', relation: 'escalation_neighbor' }
    ],
    likely_next_scam_ids: [11, 2, 59],
    legacy_overrides: [
      {
        source_type: 'scammer_message',
        channel: 'instagram_dm',
        language: 'en',
        stage_no: 1,
        text: 'We apologize for the delayed delivery! Please DM your order ID and WhatsApp number to @OfficialSupport_HelpDesk or submit at hxxps://orders-helpdesk[.]example/cancel so our executive can refund immediately.',
        signals: ['social_complaint_hijack', 'brand_impersonation', 'suspicious_link'],
        likely_next_step: 'Fake agent moves victim to WhatsApp or a phishing cancellation page.',
        recommended_intervention: 'Only use the Help Center inside the official shopping app.',
        split: 'train',
        legacy_source_channel: 'Social Media Reply'
      },
      {
        source_type: 'scammer_call_script',
        channel: 'phone_call',
        language: 'en',
        stage_no: 3,
        text: 'To cancel your accidental order on the shopping portal, download QuickSupport and share the 9-digit session ID so we can process the reversal of Rs. 3,499.',
        signals: ['remote_access_abuse', 'brand_impersonation'],
        likely_next_step: 'Attacker watches screen and drains UPI/card or hijacks the shopping account.',
        recommended_intervention: 'Hang up immediately and uninstall QuickSupport.',
        split: 'train',
        legacy_source_channel: 'Phone / WhatsApp'
      }
    ],
    extra_samples: [
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', stage_no: 2, text: 'Hello sir, aapne Instagram par delivery complaint dali thi. Main Seller Support Desk se hoon—order #OD-44910 cancel karne ke liye 98xxxxxx43 par call karein.', signals: ['social_complaint_hijack', 'brand_impersonation'], likely_next_step: 'Caller will send a phishing link or remote-access instructions.', recommended_intervention: 'Do not reply on WhatsApp; check order status directly in the app.', split: 'train' },
      { source_type: 'scammer_message', channel: 'sms', language: 'hi', stage_no: 3, text: 'प्रिय ग्राहक, आपका ऑर्डर रिफंड लंबित है। कृपया hxxps://shop-cancel[.]example/refund पर जाकर यूपीआई आईडी सत्यापित करें या 98xxxxxx18 पर संपर्क करें।', signals: ['suspicious_link', 'brand_impersonation'], likely_next_step: 'फर्जी पेज पर कार्ड/यूपीआई पिन या ओटीपी मांगा जाएगा।', recommended_intervention: 'केवल आधिकारिक शॉपिंग ऐप के भीतर ही रिफंड की जांच करें।', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'whatsapp', language: 'hinglish', stage_no: 4, text: 'Sir reversal initiate ho gaya hai, bas apne UPI app mein care.merchant@okaxis ki Rs. 2,999 request approve karke PIN daalein taaki refund aaye.', signals: ['payment_inversion', 'brand_impersonation'], likely_next_step: 'Victim loses Rs. 2,999 upon entering UPI PIN.', recommended_intervention: 'Collect request decline karein; refund ke liye PIN nahi lagta.', split: 'train' },
      { source_type: 'scammer_message', channel: 'instagram_dm', language: 'hi', stage_no: 1, text: 'हमें आपकी डिलीवरी देरी के लिए खेद है। तुरंत समाधान के लिए कृपया अपना ऑर्डर नंबर और मोबाइल नंबर हमारे व्हाट्सएप हेल्पडेस्क 91xxxxxx62 पर भेजें।', signals: ['social_complaint_hijack', 'brand_impersonation'], likely_next_step: 'स्कैमर व्हाट्सएप पर फर्जी लिंक या स्क्रीन शेयर ऐप भेजेगा।', recommended_intervention: 'सोशल मीडिया रिप्लाई में आए किसी भी व्हाट्सएप नंबर पर भरोसा न करें।', split: 'train' },
      { source_type: 'scammer_message', channel: 'fake_website', language: 'en', stage_no: 3, text: 'Seller Payout Hold Notice: Verify your marketplace GST & bank OTP 391022 at hxxps://seller-support-in[.]example/kyc within 2 hours to avoid account suspension.', signals: ['suspicious_link', 'otp_theft', 'manufactured_urgency'], likely_next_step: 'Attacker hijacks seller account and diverts disbursements.', recommended_intervention: 'Log in only via your bookmarked Seller Central portal.', split: 'held_out_synthetic' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hi', stage_no: 4, text: 'आपका ग़लत ऑर्डर रद्द करने के लिए हमारे एजेंट को फोन पर आया 6 अंकों का ओटीपी बताएं वरना कैश ऑन डिलीवरी पेनल्टी लगेगी।', signals: ['otp_theft', 'manufactured_urgency'], likely_next_step: 'ओटीपी साझा करते ही अकाउंट या बैंक से पैसे कट सकते हैं।', recommended_intervention: 'किसी भी एजेंट को ओटीपी न बताएं और कॉल काट दें।', split: 'dev' },
      { source_type: 'user_report', channel: 'instagram_dm', language: 'en', stage_no: 0, text: 'After I tagged a delivery brand on social media, a fake helpdesk account DMed me and got me to share a QuickSupport code, then ordered gift vouchers from my account.', signals: ['social_complaint_hijack', 'remote_access_abuse'], likely_next_step: 'Attacker may try to reuse saved cards or steal linked UPI.', recommended_intervention: 'Revoke sessions, change password, freeze cards, and report on 1930.', split: 'train' },
      { source_type: 'user_report', channel: 'whatsapp', language: 'hinglish', stage_no: 0, text: 'Maine complaint post ki thi toh ek fake customer support ne WhatsApp kiya aur link bhejkar mera order cancel karne ke naam par Rs. 4,200 kaat liye.', signals: ['social_complaint_hijack', 'suspicious_link', 'payment_inversion'], likely_next_step: 'Scammer can demand another verification fee.', recommended_intervention: 'Turant 1930 par call karein aur cybercrime.gov.in par complain darj karein.', split: 'train' }
    ]
  },

  4: {
    slug: 'fake-job-offer-registration-fee-scam',
    aliases: ['Recruitment Registration Fee Fraud', 'Fake MNC Offer Letter Scam', 'Nakli Naukri Fee Fraud'],
    category: 'employment_recruitment_fraud',
    taxonomy: { domain: 'employment', vector: 'web_phishing', fraud_type: 'advance_fee_recruitment', impersonated_entity_type: 'employer' },
    risk_level: 'high',
    severity: { financial_impact: 'medium', identity_risk: 'high', urgency_pressure: 'high', target_vulnerability: ['job_seekers', 'fresh_graduates', 'blue_collar_workers'] },
    summary: 'Fraudulent recruiters imitate well-known employers and demand refundable registration, document-verification, or security fees to release an offer letter.',
    boundaries: {
      includes: ['Job offers requiring registration, laptop deposit, or document-verification fees', 'Forged MNC/airline/PSUs offer letters sent from Gmail or lookalike domains'],
      excludes: ['Typing/form-filling accuracy penalty scams (SNP-005)', 'Overseas visa/work-permit recruitment fraud (SNP-006)', 'Telegram prepaid like/review task scams (SNP-009)'],
      closest_confusable_scam_ids: [5, 6, 9]
    },
    actor_profile: 'Fake placement agencies and spoofed HR desks scraping resumes from job portals.',
    typical_targets: ['freshers', 'job_seekers', 'unemployed_youth'],
    typical_channels: ['email', 'whatsapp', 'job_portal', 'phone_call'],
    scammer_goal: 'Collect repeated advance fees and harvest Aadhaar, PAN, and bank details for mule/identity misuse.',
    what_they_steal: ['application_and_verification_fees', 'aadhaar_pan_identity_documents', 'cv_and_contact_details', 'bank_or_account_credentials'],
    artifacts_requested: ['registration_fee_upi', 'aadhaar_and_pan_scan', 'security_deposit', 'offer_acceptance_charge'],
    tactic_tags: ['advance_fee_lure', 'brand_impersonation', 'lookalike_domain', 'manufactured_urgency', 'identity_document_harvest'],
    psychological_triggers: ['career_aspiration', 'urgency', 'false_scarcity', 'authority_compliance'],
    red_flags: [
      { signal: 'Demands a "refundable" registration, interview, or document-verification fee before joining', tactic_tag: 'advance_fee_lure', weight: 0.96, note: 'Genuine employers do not charge candidates to get hired.' },
      { signal: 'Promises direct selection without an interview at a top MNC or airline', tactic_tag: 'too_good_to_be_true', weight: 0.90, note: 'Guaranteed zero-interview corporate hiring is a classic lure.' },
      { signal: 'Recruiter emails from a free @gmail.com or lookalike domain (e.g., careers-tcs[.]example) instead of the company official domain', tactic_tag: 'lookalike_domain', weight: 0.92, note: 'Verify the recruiter domain against the company official careers page.' },
      { signal: 'Pressures to pay via personal UPI ID within hours or lose the offer slot', tactic_tag: 'manufactured_urgency', weight: 0.89, note: 'Artificial deadlines prevent independent verification.' }
    ],
    keywords_extra: {
      en: ['joining fee', 'hr portal charge', 'laptop security deposit', 'interview pass fee'],
      hinglish: ['naukri registration fee', 'offer letter ke paise', 'bina interview joining', 'aadhaar pan bhejo', 'hr verification charge', 'refundable job deposit'],
      hi: ['नौकरी पंजीकरण शुल्क', 'फर्जी ऑफर लेटर', 'बिना इंटरव्यू सीधी भर्ती', 'दस्तावेज सत्यापन शुल्क', 'सुरक्षा जमा राशि', 'एचआर फर्जी कॉल']
    },
    benign_lookalikes: [
      'Official HR interview invite sent from a verified corporate domain directing you to the company careers portal with zero fee.',
      'Government exam portal notification on a .gov.in domain listing standard statutory exam fee inside the official portal.'
    ],
    how_users_describe_it: [
      { lang: 'en', text: 'An HR recruiter sent me an offer letter and asked for Rs. 1,950 refundable document verification fee via UPI before joining.' },
      { lang: 'hinglish', text: 'WhatsApp par MNC job offer aaya, joining se pehle Rs. 999 registration aur Aadhaar PAN maang rahe hain.' },
      { lang: 'hi', text: 'एक फर्जी एचआर ने ईमेल पर ऑफर लेटर भेजकर दस्तावेज सत्यापन के नाम पर ₹1,950 यूपीआई से मांगे।' }
    ],
    stage_flow: [
      { stage_no: 1, stage_name: 'Shortlist / Direct-Selection Hook', kill_chain_phase: 'lure', scammer_action: 'Contacts job-seeker via portal, WhatsApp, or email promising fast high-salary selection.', example_phrase: 'Congratulations! Your CV is shortlisted for Senior Executive—direct joining without interview.', observable_cues: ['too_good_to_be_true', 'brand_impersonation'], user_intervention: 'Check the company official careers portal for the vacancy.', escalation_risk: 'medium' },
      { stage_no: 2, stage_name: 'Aadhaar / PAN / Resume Harvest', kill_chain_phase: 'hook', scammer_action: 'Collects Aadhaar, PAN, photo, and bank details under onboarding pretext.', example_phrase: 'Send Aadhaar, PAN, and passport photo to hr-desk@careers-mnc.example.', observable_cues: ['identity_document_harvest', 'lookalike_domain'], user_intervention: 'Never send unmasked Aadhaar/PAN to unverified recruiters.', escalation_risk: 'high' },
      { stage_no: 3, stage_name: 'Registration / Verification Fee Demand', kill_chain_phase: 'exploitation', scammer_action: 'Requests "refundable" registration, uniform, or document-verification charges via UPI or phishing portal.', example_phrase: 'Pay Rs. 1,950 verification fee at hxxps://hr-onboard[.]example/pay or to hr.desk@ybl today.', observable_cues: ['advance_fee_lure', 'manufactured_urgency'], user_intervention: 'Stop immediately: genuine companies never charge hiring fees.', escalation_risk: 'critical' },
      { stage_no: 4, stage_name: 'Forged Offer Letter & Laptop/Training Fees', kill_chain_phase: 'escalation', scammer_action: 'Sends a fake PDF offer letter and demands bigger deposits for laptop, gate-pass, or training.', example_phrase: 'Offer letter issued! Deposit Rs. 8,500 refundable laptop security before Monday.', observable_cues: ['forged_document', 'advance_fee_lure'], user_intervention: 'Verify the offer ID directly with the company official HR email.', escalation_risk: 'critical' },
      { stage_no: 5, stage_name: 'Ghosting or Repeated Fee Extraction', kill_chain_phase: 'monetisation', scammer_action: 'Blocks the candidate or invents cancellation/tax fees when refund is requested.', example_phrase: 'To cancel onboarding and refund Rs. 10,450, clear Rs. 2,500 NOC charge.', observable_cues: ['sunk_cost_trap', 'advance_fee_lure'], user_intervention: 'Cease all payments and report the recruiter on 1930 and the job portal.', escalation_risk: 'critical' }
    ],
    related_scam_ids: [
      { scam_id: 5, snp_id: 'SNP-005', relation: 'variant_of' },
      { scam_id: 6, snp_id: 'SNP-006', relation: 'variant_of' },
      { scam_id: 9, snp_id: 'SNP-009', relation: 'shared_pretext' }
    ],
    likely_next_scam_ids: [5, 9, 48],
    legacy_overrides: [
      {
        source_type: 'scammer_message',
        channel: 'email',
        language: 'en',
        stage_no: 3,
        text: 'Congratulations! Your resume has been shortlisted for Senior Operations Executive via hr@corp-careers.example. Pay a refundable Rs. 1,950 document-verification fee at hxxps://onboard-verify[.]example/fee today to release your final Offer Letter.',
        signals: ['advance_fee_lure', 'lookalike_domain', 'suspicious_link', 'manufactured_urgency'],
        likely_next_step: 'After first payment, scammer will send a forged PDF offer and demand laptop/training deposits.',
        recommended_intervention: 'Do not pay; verify the job ID directly on the employer official careers site.',
        split: 'train',
        legacy_source_channel: 'Email'
      },
      {
        source_type: 'scammer_message',
        channel: 'whatsapp',
        language: 'en',
        stage_no: 2,
        text: 'Urgent hiring at top MNC! Direct joining without interview. Send Aadhaar, PAN, and Rs. 999 portal registration charge to hr.slot@okicici or call 98xxxxxx72 to confirm your slot.',
        signals: ['too_good_to_be_true', 'identity_document_harvest', 'advance_fee_lure'],
        likely_next_step: 'Scammer harvests IDs and escalates fee demands.',
        recommended_intervention: 'Never pay registration charges or send unmasked IDs on WhatsApp.',
        split: 'train',
        legacy_source_channel: 'WhatsApp'
      }
    ],
    extra_samples: [
      { source_type: 'scammer_message', channel: 'job_portal', language: 'hinglish', stage_no: 1, text: 'Namaste, aapka profile airport ground staff job (Rs. 38,000/month) ke liye select hua hai. Bina interview joining ke liye aaj hi 98xxxxxx61 par WhatsApp karein.', signals: ['too_good_to_be_true', 'channel_migration'], likely_next_step: 'Recruiter moves candidate to WhatsApp and asks for registration fee.', recommended_intervention: 'Airline aur airport jobs hamesha official portal se bina fee ke hoti hain.', split: 'train' },
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', stage_no: 3, text: 'बधाई हो! आपका सिलेक्शन हो गया है। फाइनल ऑफर लेटर और आईडी कार्ड जारी करने के लिए ₹1,499 रिफंडेबल सत्यापन शुल्क recruit.cell@ybl पर जमा करें।', signals: ['advance_fee_lure', 'brand_impersonation'], likely_next_step: 'भुगतान के बाद लैपटॉप या ट्रेनिंग चार्ज के नाम पर और पैसे मांगे जाएंगे।', recommended_intervention: 'कोई भी असली कंपनी नौकरी देने के लिए पहले पैसे नहीं लेती।', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', stage_no: 4, text: 'Hello, main HR manager bol raha hoon. Aapka offer letter email kar diya hai, bas Rs. 6,500 refundable laptop security deposit aaj 5 PM tak transfer kar dein.', signals: ['advance_fee_lure', 'manufactured_urgency', 'forged_document'], likely_next_step: 'Candidate loses deposit and scammer stops responding.', recommended_intervention: 'Company ke official landline ya careers email se verify kiye bina ek rupaya na bhejein.', split: 'train' },
      { source_type: 'scammer_message', channel: 'email', language: 'hi', stage_no: 2, text: 'प्रिय उम्मीदवार, कृपया अपना आधार कार्ड, पैन कार्ड और ₹999 पोर्टल रजिस्ट्रेशन फीस hxxps://mnc-hiring[.]example/form पर अपलोड करके स्लॉट पक्का करें।', signals: ['identity_document_harvest', 'advance_fee_lure', 'suspicious_link'], likely_next_step: 'पहचान पत्रों का दुरुपयोग और अतिरिक्त शुल्क की मांग।', recommended_intervention: 'अनजान लिंक पर आधार या पैन अपलोड न करें।', split: 'train' },
      { source_type: 'scammer_message', channel: 'sms', language: 'en', stage_no: 5, text: 'HR Notice: Your onboarding cancellation requires Rs. 2,800 NOC clearance at hxxps://hr-noc[.]example/clear before your Rs. 8,500 deposit can be refunded.', signals: ['sunk_cost_trap', 'advance_fee_lure', 'suspicious_link'], likely_next_step: 'Secondary fee extraction.', recommended_intervention: 'Stop paying immediately and file a complaint at 1930 and cybercrime.gov.in.', split: 'held_out_synthetic' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hi', stage_no: 1, text: 'नमस्ते, हम टॉप आईटी कंपनी के एचआर डेस्क से बात कर रहे हैं। आपका रिज्यूमे शॉर्टलिस्ट हुआ है, जॉइनिंग के लिए पहले छोटा पंजीकरण शुल्क देना होगा।', signals: ['brand_impersonation', 'advance_fee_lure'], likely_next_step: 'कॉल के बाद व्हाट्सएप पर यूपीआई आईडी भेजी जाएगी।', recommended_intervention: 'असली एचआर कभी भी पंजीकरण शुल्क नहीं मांगते; कॉल काट दें।', split: 'dev' },
      { source_type: 'user_report', channel: 'whatsapp', language: 'en', stage_no: 0, text: 'I got a job offer email from a lookalike company domain, paid Rs. 1,950 for document verification and Rs. 5,000 for laptop security via UPI, and then they blocked my number.', signals: ['advance_fee_lure', 'lookalike_domain'], likely_next_step: 'Scammer may contact again pretending to refund for an NOC fee.', recommended_intervention: 'Report the UPI IDs and chat screenshots to 1930 and cybercrime.gov.in.', split: 'train' },
      { source_type: 'user_report', channel: 'job_portal', language: 'hinglish', stage_no: 0, text: 'Job portal se call aaya tha aur WhatsApp par fake offer letter bhejkar Aadhaar, PAN aur Rs. 2,500 registration fee le li, ab phone band aa raha hai.', signals: ['advance_fee_lure', 'identity_document_harvest', 'forged_document'], likely_next_step: 'Stolen Aadhaar/PAN could be misused for fake SIMs or loans.', recommended_intervention: '1930 aur cybercrime.gov.in par report karein aur job portal par recruiter flag karein.', split: 'held_out_synthetic' }
    ]
  },

  5: {
    slug: 'fake-wfh-data-entry-job-scam',
    aliases: ['Form Filling Penalty Scam', 'Typing Job Legal Notice Fraud', 'E-Stamp Data Entry Extortion'],
    category: 'employment_recruitment_fraud',
    taxonomy: { domain: 'employment', vector: 'whatsapp', fraud_type: 'data_entry_penalty_extortion', impersonated_entity_type: 'employer' },
    risk_level: 'high',
    severity: { financial_impact: 'medium', identity_risk: 'high', urgency_pressure: 'high', target_vulnerability: ['students', 'homemakers', 'part_time_seekers'] },
    summary: 'Scammers lure victims with easy mobile typing or form-filling jobs, sign a fake e-stamp contract, and then extort penalties by alleging low accuracy and threatening court notices.',
    boundaries: {
      includes: ['PDF-to-Word typing or form-filling jobs with fabricated accuracy penalties', 'Fake legal/court/e-stamp notices demanding settlement fees from remote workers'],
      excludes: ['Corporate registration-fee job scams without typing-penalty extortion (SNP-004)', 'Telegram like/review prepaid deposit tasks (SNP-009)'],
      closest_confusable_scam_ids: [4, 9, 7]
    },
    actor_profile: 'Organized remote-job extortion rings running fake BPO/HR portals and forged legal-notice templates.',
    typical_targets: ['college_students', 'homemakers', 'part_time_job_seekers'],
    typical_channels: ['whatsapp', 'sms', 'email', 'fake_website'],
    scammer_goal: 'Extract repeated penalty/settlement payments through fake legal intimidation after unpaid labour.',
    what_they_steal: ['penalty_and_registration_fees', 'identity_documents', 'contact_details', 'unpaid_labour', 'portal_credentials'],
    artifacts_requested: ['e_stamp_agreement_signature', 'aadhaar_pan', 'accuracy_penalty_upi', 'noc_closure_fee'],
    tactic_tags: ['fabricated_penalty', 'fear_of_legal_action', 'too_good_to_be_true', 'advance_fee_lure', 'forged_document'],
    psychological_triggers: ['income_need', 'fear_of_court_notice', 'guilt_about_error', 'urgency'],
    red_flags: [
      { signal: 'Promises Rs. 25,000+/month for basic mobile typing or PDF copy-paste with zero experience', tactic_tag: 'too_good_to_be_true', weight: 0.90, note: 'Automated OCR/software makes manual copy-paste typing jobs economically implausible.' },
      { signal: 'Forces you to sign a digital e-stamp contract with heavy penalty clauses before starting', tactic_tag: 'forged_document', weight: 0.89, note: 'Scammers fabricate non-enforceable e-stamp agreements to intimidate victims.' },
      { signal: 'Claims your file scored below 90% accuracy and demands Rs. 5,000+ server/maintenance penalty', tactic_tag: 'fabricated_penalty', weight: 0.96, note: 'Genuine employers never fine workers for typing accuracy.' },
      { signal: 'Threatens police FIR, advocate call, or court notice within hours unless paid via UPI', tactic_tag: 'fear_of_legal_action', weight: 0.95, note: 'Real court summons are never settled over WhatsApp or UPI.' }
    ],
    keywords_extra: {
      en: ['pdf to word job', 'server maintenance penalty', 'form filling target', 'accuracy below 90'],
      hinglish: ['typing job penalty', 'data entry legal notice', 'accuracy kam aayi', 'court notice whatsapp', 'form filling kaam', 'agreement cancel fee'],
      hi: ['डेटा एंट्री जॉब फ्रॉड', 'टाइपिंग काम पेनल्टी', 'फॉर्म भरने की नौकरी', 'एक्यूरेसी जुर्माना', 'नकली कानूनी नोटिस', 'ई-स्टाम्प एग्रीमेंट धमकी']
    },
    benign_lookalikes: [
      'Legitimate freelance marketplace contract (e.g., Upwork/Fiverr) where payment is milestone-based without worker-paid accuracy fines.',
      'Verified BPO employment offer with clear company registration and zero penalty fees.'
    ],
    how_users_describe_it: [
      { lang: 'en', text: 'I took a work-from-home PDF typing job, submitted 500 forms, and now they say accuracy is 68% and threaten a court notice unless I pay Rs. 5,500.' },
      { lang: 'hinglish', text: 'Data entry kaam kiya tha, ab bol rahe hain accuracy 90% se kam hai aur Rs. 5,500 penalty nahi di toh court notice bhejenge.' },
      { lang: 'hi', text: 'मैंने घर बैठे टाइपिंग का काम किया, अब वे गलत एक्यूरेसी बताकर ₹5,500 जुर्माना मांग रहे हैं और पुलिस केस की धमकी दे रहे हैं।' }
    ],
    stage_flow: [
      { stage_no: 1, stage_name: 'Easy WFH Income Ad Hook', kill_chain_phase: 'lure', scammer_action: 'Advertises high-paying mobile typing or form-filling work requiring no experience.', example_phrase: 'Earn Rs. 25,000/month from mobile! Simple PDF-to-Word typing work.', observable_cues: ['too_good_to_be_true'], user_intervention: 'Be skeptical of paid manual copy-paste typing offers.', escalation_risk: 'medium' },
      { stage_no: 2, stage_name: 'E-Stamp Agreement & Portal Sign-up', kill_chain_phase: 'hook', scammer_action: 'Collects Aadhaar/signature on a bogus e-stamp contract and gives an impossible deadline.', example_phrase: 'Sign agreement at hxxps://datawork-portal[.]example/sign and complete 300 forms in 4 days.', observable_cues: ['forged_document', 'identity_document_harvest'], user_intervention: 'Do not sign unverified e-stamp contracts containing worker penalty clauses.', escalation_risk: 'high' },
      { stage_no: 3, stage_name: 'Arbitrary Accuracy Rejection', kill_chain_phase: 'pretext', scammer_action: 'Rejects submitted work regardless of effort, claiming accuracy fell below 90%.', example_phrase: 'Your submitted file scored 68% accuracy (below 90% threshold).', observable_cues: ['fabricated_penalty'], user_intervention: 'Recognize arbitrary rejection as a scripted extortion trigger.', escalation_risk: 'high' },
      { stage_no: 4, stage_name: 'Fake Legal Notice & Advocate Threat', kill_chain_phase: 'exploitation', scammer_action: 'Sends forged court/advocate warnings threatening arrest or defamation unless a penalty is paid.', example_phrase: 'LEGAL WARNING: Pay Rs. 5,500 server penalty within 4 hours or court notice will be dispatched.', observable_cues: ['fear_of_legal_action', 'manufactured_urgency'], user_intervention: 'Do not pay; fake WhatsApp legal notices have zero legal validity.', escalation_risk: 'critical' },
      { stage_no: 5, stage_name: 'NOC / Settlement Follow-Up Extortion', kill_chain_phase: 'monetisation', scammer_action: 'Demands additional NOC/cancellation fees even after the initial penalty is paid.', example_phrase: 'Pay Rs. 3,200 NOC fee to close your e-stamp file permanently.', observable_cues: ['sunk_cost_trap', 'fabricated_penalty'], user_intervention: 'Block all contacts, preserve screenshots, and report on 1930.', escalation_risk: 'critical' }
    ],
    related_scam_ids: [
      { scam_id: 4, snp_id: 'SNP-004', relation: 'variant_of' },
      { scam_id: 9, snp_id: 'SNP-009', relation: 'shared_pretext' },
      { scam_id: 7, snp_id: 'SNP-007', relation: 'escalation_neighbor' }
    ],
    likely_next_scam_ids: [7, 48, 9],
    legacy_overrides: [
      {
        source_type: 'scammer_message',
        channel: 'whatsapp',
        language: 'en',
        stage_no: 1,
        text: 'Earn Rs. 25,000/month from mobile! Simple PDF-to-Word typing and form filling work. No experience needed. Register at hxxps://typing-jobs[.]example/join or WhatsApp HR on 98xxxxxx51 now.',
        signals: ['too_good_to_be_true', 'suspicious_link'],
        likely_next_step: 'HR will ask you to sign a digital agreement with hidden penalty clauses.',
        recommended_intervention: 'Avoid manual typing/form-filling jobs promising high fixed monthly income.',
        split: 'train',
        legacy_source_channel: 'WhatsApp / SMS'
      },
      {
        source_type: 'scammer_message',
        channel: 'email',
        language: 'en',
        stage_no: 4,
        text: 'LEGAL WARNING: Your submitted data-entry file scored 68% accuracy (below 90% threshold). Pay Rs. 5,500 server maintenance penalty to legal.desk@okaxis within 4 hours or court notice will be dispatched.',
        signals: ['fabricated_penalty', 'fear_of_legal_action', 'manufactured_urgency'],
        likely_next_step: 'Fake advocate calls threatening police case and demands extra NOC fees.',
        recommended_intervention: 'Do not pay; fake accuracy penalties and WhatsApp legal warnings are non-enforceable.',
        split: 'train',
        legacy_source_channel: 'Email / WhatsApp'
      }
    ],
    extra_samples: [
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', stage_no: 2, text: 'Aapka data entry slot confirm ho gaya hai. Kaam shuru karne ke liye hxxps://form-contract[.]example/estamp par sign karein aur Rs. 499 portal activation bhejein.', signals: ['forged_document', 'advance_fee_lure', 'suspicious_link'], likely_next_step: 'Victim completes work and gets hit with a fabricated accuracy failure.', recommended_intervention: 'Portal sign-up ke naam par e-stamp agreement aur fee bilkul na dein.', split: 'train' },
      { source_type: 'scammer_message', channel: 'sms', language: 'hi', stage_no: 1, text: 'घर बैठे मोबाइल से फॉर्म भरने और टाइपिंग का काम करें, ₹18,000 से ₹25,000 महीना कमाएं। कोई अनुभव नहीं चाहिए। अभी 98xxxxxx73 पर संदेश भेजें।', signals: ['too_good_to_be_true'], likely_next_step: 'स्कैमर नकली अनुबंध पर हस्ताक्षर करवाकर बाद में जुर्माना मांगेगा।', recommended_intervention: 'आसान मोबाइल टाइपिंग से भारी कमाई के विज्ञापनों से सावधान रहें।', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', stage_no: 4, text: 'Main High Court Advocate Verma bol raha hoon. Aapne company ka data entry agreement toda hai, shaam 5 baje tak Rs. 6,000 penalty settle nahi ki toh FIR file hogi.', signals: ['fear_of_legal_action', 'brand_impersonation', 'manufactured_urgency'], likely_next_step: 'Caller demands immediate UPI payment and later NOC charges.', recommended_intervention: 'Koi advocate WhatsApp/phone par FIR rokne ke liye UPI nahi maangta; call kaat dein.', split: 'train' },
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', stage_no: 4, text: 'अंतिम कानूनी चेतावनी: आपके फॉर्म भरने के कार्य में 71% एक्यूरेसी आई है। 3 घंटे में ₹4,800 जुर्माना legal.cell@ybl पर जमा करें वरना पुलिस नोटिस घर भेजा जाएगा।', signals: ['fabricated_penalty', 'fear_of_legal_action', 'manufactured_urgency'], likely_next_step: 'भुगतान करने पर एनओसी के नाम पर और पैसे मांगे जाएंगे।', recommended_intervention: 'कोई भुगतान न करें; नंबर ब्लॉक करें और 1930 पर रिपोर्ट करें।', split: 'train' },
      { source_type: 'scammer_message', channel: 'email', language: 'hinglish', stage_no: 5, text: 'Aapki Rs. 5,500 penalty receive ho gayi hai, lekin e-stamp agreement cancel karne ke liye Rs. 3,000 NOC clearance fee bhejna zaroori hai.', signals: ['sunk_cost_trap', 'fabricated_penalty'], likely_next_step: 'Repeated NOC fee extortion.', recommended_intervention: 'Turant payment band karein aur cybercrime.gov.in par complaint darj karein.', split: 'held_out_synthetic' },
      { source_type: 'scammer_message', channel: 'fake_website', language: 'en', stage_no: 3, text: 'QC Audit Report #QC-9021: Accuracy 64.2%. Wallet payout of Rs. 19,200 is frozen. Clear server charge at hxxps://qc-penalty[.]example/pay to unlock.', signals: ['fabricated_penalty', 'suspicious_link'], likely_next_step: 'Fake advocate extortion follows if unpaid.', recommended_intervention: 'Legitimate work never freezes earned wages behind a worker-paid server fee.', split: 'dev' },
      { source_type: 'user_report', channel: 'whatsapp', language: 'en', stage_no: 0, text: 'I signed an online PDF typing contract and spent 5 days filling forms. Now a caller claiming to be their advocate is threatening a court notice unless I pay Rs. 5,500.', signals: ['fabricated_penalty', 'fear_of_legal_action'], likely_next_step: 'Caller will send fake FIR PDFs to scare the victim.', recommended_intervention: 'Do not pay; block the number and report at 1930 and cybercrime.gov.in.', split: 'train' },
      { source_type: 'user_report', channel: 'phone_call', language: 'hi', stage_no: 0, text: 'डेटा एंट्री के काम में मेरी एक्यूरेसी कम बताकर मुझसे ₹5,000 जुर्माना मांगा जा रहा है और न देने पर जेल भेजने की धमकी दे रहे हैं।', signals: ['fabricated_penalty', 'fear_of_legal_action'], likely_next_step: 'फर्जी वकील कॉल करके और डराने की कोशिश करेगा।', recommended_intervention: 'बिल्कुल पैसे न दें; यह एक प्रचलित धमकी स्कैम है, 1930 पर रिपोर्ट करें।', split: 'train' }
    ]
  },

  6: {
    slug: 'overseas-job-visa-fraud',
    aliases: ['Work Permit Scam', 'Fake Foreign Recruitment Agent', 'Videsh Naukri Visa Fraud'],
    category: 'employment_recruitment_fraud',
    taxonomy: { domain: 'employment', vector: 'whatsapp', fraud_type: 'overseas_visa_advance_fee', impersonated_entity_type: 'employer' },
    risk_level: 'critical',
    severity: { financial_impact: 'high', identity_risk: 'high', urgency_pressure: 'high', target_vulnerability: ['migrant_workers', 'skilled_trades', 'graduates'] },
    summary: 'Fake overseas consultants promise jobs in Canada, Europe, or the Gulf, forge visa approvals, and extract repeated fees for stamping, medicals, and clearance.',
    boundaries: {
      includes: ['Unlicensed overseas placement agents charging upfront visa/work-permit/ticket fees', 'Forged embassy approval letters and fake visa verification portals'],
      excludes: ['Domestic corporate registration-fee scams (SNP-004)', 'Pure travel/holiday package fraud without employment claims (SNP-019)'],
      closest_confusable_scam_ids: [4, 19, 10]
    },
    actor_profile: 'Unregistered visa brokers and international fraud syndicates using cloned embassy/agency branding.',
    typical_targets: ['blue_collar_migrants', 'hospitality_workers', 'nurses_and_technicians', 'graduates'],
    typical_channels: ['whatsapp', 'email', 'facebook_marketplace', 'phone_call'],
    scammer_goal: 'Extract tens of thousands of rupees in layered visa/medical fees and harvest passport data.',
    what_they_steal: ['visa_and_processing_fees', 'passport_and_identity_details', 'employment_history', 'contact_information', 'travel_document_data'],
    artifacts_requested: ['passport_scan', 'visa_stamping_fee', 'medical_clearance_fee', 'embassy_insurance_charge'],
    tactic_tags: ['advance_fee_lure', 'forged_document', 'lookalike_domain', 'manufactured_urgency', 'identity_document_harvest'],
    psychological_triggers: ['life_change_hope', 'urgency', 'trust_in_official_seals', 'sunk_cost_trap'],
    red_flags: [
      { signal: 'Promises guaranteed work visa with free air ticket and accommodation for Canada/Europe/UAE', tactic_tag: 'too_good_to_be_true', weight: 0.91, note: 'Work visas require strict employer sponsorship and official embassy biometrics.' },
      { signal: 'Asks you to send passport photos and pay stamping/medical fees to a personal agent UPI or bank account', tactic_tag: 'advance_fee_lure', weight: 0.95, note: 'Check MEA eMigrate registration before paying any overseas recruiter.' },
      { signal: 'Provides a fake visa portal link (.example/.top/.info) instead of the official embassy site', tactic_tag: 'lookalike_domain', weight: 0.94, note: 'Verify visa status only on official government immigration domains.' },
      { signal: 'Invents repeated extra charges (embassy clearance, insurance, flight tax) after initial payment', tactic_tag: 'sunk_cost_trap', weight: 0.92, note: 'Escalating post-approval fees signal a forged visa.' }
    ],
    keywords_extra: {
      en: ['canada work permit', 'uae job visa', 'free ticket accommodation', 'immigration clearance fee'],
      hinglish: ['videsh naukri visa', 'canada work permit agent', 'passport bhejo visa', 'medical fee videsh', 'embassy stamping charge', 'free ticket job abroad'],
      hi: ['विदेश नौकरी वीजा फ्रॉड', 'वर्क परमिट शुल्क', 'कनाडा दुबई जॉब वीजा', 'फर्जी एंबेसी लेटर', 'वीजा स्टैम्पिंग फीस', 'पासपोर्ट और मेडिकल शुल्क']
    },
    benign_lookalikes: [
      'Registered MEA eMigrate recruitment agency listed on emigrate.gov.in with transparent statutory receipt.',
      'Official VFS Global / Embassy appointment confirmation requiring in-person biometrics.'
    ],
    how_users_describe_it: [
      { lang: 'en', text: 'An agent sent a Canadian work visa PDF and asked for Rs. 15,000 stamping fee plus $450 clearance charge, but the embassy site showed no record.' },
      { lang: 'hinglish', text: 'Dubai job ke liye agent ne passport aur Rs. 25,000 visa fee li, ab flight ticket ke liye aur paise maang raha hai.' },
      { lang: 'hi', text: 'एक एजेंट ने कनाडा वर्क वीजा की कॉपी भेजकर ₹15,000 स्टैम्पिंग फीस और मेडिकल चार्ज मांगे, बाद में वह वीजा नकली निकला।' }
    ],
    stage_flow: [
      { stage_no: 1, stage_name: 'Overseas Job & Free Perks Lure', kill_chain_phase: 'lure', scammer_action: 'Advertises urgent overseas vacancies with free flight and housing.', example_phrase: 'Urgent vacancy in Canada/UAE! Free ticket & accommodation.', observable_cues: ['too_good_to_be_true'], user_intervention: 'Verify whether the agency is registered on MEA eMigrate.', escalation_risk: 'medium' },
      { stage_no: 2, stage_name: 'Passport & Identity Collection', kill_chain_phase: 'hook', scammer_action: 'Collects passport scans, photos, and experience certificates.', example_phrase: 'Send passport front/back on WhatsApp 98xxxxxx81 for immediate slot.', observable_cues: ['identity_document_harvest'], user_intervention: 'Never share passport copies with unverified WhatsApp agents.', escalation_risk: 'high' },
      { stage_no: 3, stage_name: 'Stamping / Medical Fee Demand', kill_chain_phase: 'exploitation', scammer_action: 'Sends forged offer/visa PDF or fake portal link and demands upfront stamping or medical fee.', example_phrase: 'Send Rs. 15,000 visa stamping fee to visa.global@okaxis or check hxxps://visa-portal[.]example/status.', observable_cues: ['advance_fee_lure', 'forged_document', 'lookalike_domain'], user_intervention: 'Verify the visa reference directly on the official embassy portal.', escalation_risk: 'critical' },
      { stage_no: 4, stage_name: 'Immigration Clearance Escalation', kill_chain_phase: 'escalation', scammer_action: 'Demands additional USD/INR clearance, insurance, or airport-boarding charges under cancellation threat.', example_phrase: 'Deposit $450 immigration clearance fee before Friday to avoid visa cancellation.', observable_cues: ['manufactured_urgency', 'sunk_cost_trap'], user_intervention: 'Refuse further payments; embassies do not collect clearance via agents.', escalation_risk: 'critical' },
      { stage_no: 5, stage_name: 'Ghosting Before Travel', kill_chain_phase: 'monetisation', scammer_action: 'Switches off phones or blocks victim once large sums are extracted.', example_phrase: 'Agent number unreachable ahead of promised departure date.', observable_cues: ['sunk_cost_trap'], user_intervention: 'Report immediately to 1930, local police, and MEA eMigrate helpline.', escalation_risk: 'critical' }
    ],
    related_scam_ids: [
      { scam_id: 4, snp_id: 'SNP-004', relation: 'variant_of' },
      { scam_id: 19, snp_id: 'SNP-019', relation: 'shared_pretext' },
      { scam_id: 10, snp_id: 'SNP-010', relation: 'shared_channel_mechanism' }
    ],
    likely_next_scam_ids: [19, 48, 4],
    legacy_overrides: [
      {
        source_type: 'scammer_message',
        channel: 'whatsapp',
        language: 'en',
        stage_no: 3,
        text: 'Urgent vacancy in Canada / UAE / Europe! Warehouse & Hospitality staff needed. Free ticket & accommodation. Send passport front/back to 98xxxxxx81 and Rs. 15,000 visa stamping fee to global.visa@okaxis.',
        signals: ['too_good_to_be_true', 'identity_document_harvest', 'advance_fee_lure'],
        likely_next_step: 'Victim will receive a forged visa PDF and further clearance fee demands.',
        recommended_intervention: 'Check recruiter license on MEA eMigrate (emigrate.gov.in) before sending passport or money.',
        split: 'train',
        legacy_source_channel: 'WhatsApp'
      },
      {
        source_type: 'scammer_message',
        channel: 'email',
        language: 'en',
        stage_no: 4,
        text: 'Your Work Visa Approval copy is attached. Verify at hxxps://embassy-visa-check[.]example/doc and deposit $450 immigration clearance fee to our agent account before Friday to avoid visa cancellation.',
        signals: ['forged_document', 'lookalike_domain', 'advance_fee_lure', 'manufactured_urgency'],
        likely_next_step: 'Agent demands flight-tax or insurance fee next and then disappears.',
        recommended_intervention: 'Do not pay; verify the visa number only on the official country embassy portal.',
        split: 'train',
        legacy_source_channel: 'Email'
      }
    ],
    extra_samples: [
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', stage_no: 1, text: 'Dubai aur Singapore mein Electrician & Driver ki urgent bharti! Salary Rs. 75,000 + free khana rehna. Direct selection ke liye 91xxxxxx55 par call karein.', signals: ['too_good_to_be_true'], likely_next_step: 'Agent asks for passport scan and initial registration deposit.', recommended_intervention: 'Free ticket aur direct foreign job offers pehle eMigrate par check karein.', split: 'train' },
      { source_type: 'scammer_message', channel: 'sms', language: 'hi', stage_no: 3, text: 'आपका यूरोप वर्क परमिट स्वीकृत हो गया है। hxxps://workpermit-check[.]example/visa पर स्टेटस देखें और ₹18,000 मेडिकल व स्टैम्पिंग शुल्क आज जमा करें।', signals: ['forged_document', 'lookalike_domain', 'advance_fee_lure'], likely_next_step: 'भुगतान के बाद इमिग्रेशन क्लियरेंस के नाम पर अतिरिक्त पैसे मांगे जाएंगे।', recommended_intervention: 'फर्जी लिंक पर भरोसा न करें; आधिकारिक दूतावास वेबसाइट से जांच करें।', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', stage_no: 4, text: 'Bhai aapka Canada visa file embassy mein clear ho gaya hai, bas Friday se pehle Rs. 35,000 flight insurance aur clearance overseas.desk@ybl par bhejo warna file reject hogi.', signals: ['advance_fee_lure', 'manufactured_urgency', 'sunk_cost_trap'], likely_next_step: 'Agent extracts more money and blocks the victim.', recommended_intervention: 'Kisi agent ke personal UPI par visa clearance kabhi na bhejein.', split: 'train' },
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', stage_no: 2, text: 'कनाडा होटल जॉब के लिए आपका फॉर्म चुन लिया गया है। कृपया पासपोर्ट की दोनों तरफ की फोटो और ₹5,000 फाइल प्रोसेसिंग फीस अभी भेजें।', signals: ['identity_document_harvest', 'advance_fee_lure'], likely_next_step: 'नकली ऑफर लेटर भेजकर और बड़ी रकम मांगी जाएगी।', recommended_intervention: 'असत्यापित एजेंट को पासपोर्ट कॉपी या प्रोसेसिंग शुल्क न दें।', split: 'train' },
      { source_type: 'scammer_message', channel: 'facebook_marketplace', language: 'en', stage_no: 1, text: 'Immediate Europe Warehouse Hiring — No IELTS, Free Visa & Flight! Limited 10 seats. Message our consultant on 98xxxxxx90 for fast processing.', signals: ['too_good_to_be_true', 'manufactured_urgency'], likely_next_step: 'Moves victim to WhatsApp for passport & fee collection.', recommended_intervention: 'Work permits in Europe require verified employer sponsorship and official embassy visits.', split: 'held_out_synthetic' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hi', stage_no: 5, text: 'आपका वीजा व टिकट अंतिम चरण में अटका है; आज रात की फ्लाइट से पहले ₹22,000 एयरपोर्ट बोर्डिंग टैक्स न भरने पर आपकी पूरी राशि जब्त हो जाएगी और एजेंसी नंबर बंद हो जाएगा।', signals: ['fear_of_legal_action', 'advance_fee_lure', 'manufactured_urgency'], likely_next_step: 'अंतिम राशि लेने के बाद एजेंट सभी नंबर बंद कर देगा।', recommended_intervention: 'यह कोरी धमकी है; तुरंत कॉल काटें और पुलिस या 1930 को सूचित करें।', split: 'dev' },
      { source_type: 'user_report', channel: 'whatsapp', language: 'en', stage_no: 0, text: 'I paid Rs. 45,000 in three installments to an overseas agent for a Gulf work visa. He sent a PDF visa that turned out fake and now his phone is off.', signals: ['forged_document', 'advance_fee_lure'], likely_next_step: 'Same syndicate may approach via another agent offering refund recovery.', recommended_intervention: 'Report to 1930, cybercrime.gov.in, and the Protector of Emigrants (eMigrate).', split: 'train' },
      { source_type: 'user_report', channel: 'email', language: 'hinglish', stage_no: 0, text: 'Canada work permit ke liye ek agent ko passport photo aur Rs. 30,000 diye the, usne fake embassy email bheja aur ab block kar diya.', signals: ['forged_document', 'lookalike_domain', 'advance_fee_lure'], likely_next_step: 'Passport copy misuse or recovery scam follow-up.', recommended_intervention: '1930 par report karein aur passport details ke misuse se bachne ke liye cyber complaint darj karein.', split: 'held_out_synthetic' }
    ]
  },

  7: {
    slug: 'digital-arrest-police-impersonation-scam',
    aliases: ['CBI / NCB Video Arrest Scam', 'TRAI SIM Disconnection Police Scam', 'Digital Arrest Coercion'],
    category: 'authority_digital_arrest_fraud',
    taxonomy: { domain: 'government_legal', vector: 'voice_call', fraud_type: 'digital_arrest_extortion', impersonated_entity_type: 'police_cbi' },
    risk_level: 'critical',
    severity: { financial_impact: 'high', identity_risk: 'high', urgency_pressure: 'high', target_vulnerability: ['senior_citizens', 'professionals', 'ordinary_citizens'] },
    summary: 'Fraudsters impersonate TRAI, CBI, ED, or Cyber Police over IVR and video calls, placing victims under fake "digital arrest" to extort life savings into "RBI verification" accounts.',
    boundaries: {
      includes: ['TRAI/DoT SIM-disconnection IVR escalating to fake CBI/Cyber Police video interrogation', 'Fake digital warrants, uniforms, and demands to transfer funds to "RBI supervision accounts"'],
      excludes: ['Parcel/drugs accusation starting with FedEx/DHL courier pretext (SNP-008)', 'Pure deepfake relative/boss video call without police/CBI arrest pretext (SNP-015)'],
      closest_confusable_scam_ids: [8, 15, 52]
    },
    actor_profile: 'Transnational scam compounds using staged police-station sets, fake uniforms, IVR blasts, and mule bank accounts.',
    typical_targets: ['retirees', 'senior_citizens', 'salaried_professionals', 'homemakers'],
    typical_channels: ['ivr_robocall', 'whatsapp', 'phone_call', 'other'],
    scammer_goal: 'Isolate the victim via fear and secrecy on continuous video calls and drain savings via RTGS/NEFT/UPI.',
    what_they_steal: ['bank_savings_via_transfer', 'aadhaar_pan_passport_details', 'contact_lists', 'private_financial_statements', 'decision_control'],
    artifacts_requested: ['continuous_video_call', 'aadhaar_pan_details', 'bank_balance_screenshot', 'rbi_verification_transfer'],
    tactic_tags: ['authority_impersonation', 'fear_of_legal_action', 'secrecy_isolation', 'manufactured_urgency', 'forged_document'],
    psychological_triggers: ['terror_of_arrest', 'social_stigma_fear', 'authority_obedience', 'isolation'],
    red_flags: [
      { signal: 'Automated IVR warns your mobile number will be disconnected in 2 hours by TRAI/DoT for illegal activity', tactic_tag: 'authority_impersonation', weight: 0.94, note: 'TRAI never disconnects individual numbers via automated robocalls asking you to press 9.' },
      { signal: 'Caller in police/CBI uniform orders you to stay on Skype/WhatsApp video call and tell no family members ("Digital Arrest")', tactic_tag: 'secrecy_isolation', weight: 0.98, note: 'Indian law has no concept of "digital arrest"; police never interrogate or detain via video call.' },
      { signal: 'Sends forged arrest warrant or CBI/ED notice on WhatsApp bearing your Aadhaar or name', tactic_tag: 'forged_document', weight: 0.95, note: 'Real warrants are never served over WhatsApp.' },
      { signal: 'Demands transferring savings to an "RBI verification / supervision account" to prove innocence', tactic_tag: 'fear_of_legal_action', weight: 0.98, note: 'Police, CBI, and RBI never ask citizens to transfer money to verify innocence.' }
    ],
    keywords_extra: {
      en: ['stay on video call', 'do not inform family', 'ed notice arrest', 'aadhaar money laundering'],
      hinglish: ['digital arrest call', 'trai number band', 'cbi video call', 'kisi ko batana mat', 'rbi verification account', 'police uniform video'],
      hi: ['डिजिटल अरेस्ट स्कैम', 'सीबीआई अधिकारी वीडियो कॉल', 'नंबर 2 घंटे में बंद', 'मनी लॉन्ड्रिंग केस', 'आरबीआई वेरिफिकेशन खाता', 'परिवार को मत बताना']
    },
    benign_lookalikes: [
      'Official telecom SMS reminder about KYC update directing you to visit an authorized store or official app.',
      'Physical court summons or local police station written notice verifiable at the police station in person.'
    ],
    how_users_describe_it: [
      { lang: 'en', text: 'An automated call said TRAI was blocking my SIM, then transferred me to a man in a police uniform on WhatsApp video who kept me under digital arrest and demanded money.' },
      { lang: 'hinglish', text: 'TRAI ka IVR call aaya aur fir WhatsApp video par CBI officer bankar bola tumhare naam par money laundering case hai, paise RBI account mein bhejo.' },
      { lang: 'hi', text: 'पहले कॉल आया कि मेरा सिम बंद होगा, फिर वीडियो कॉल पर पुलिस वर्दी में व्यक्ति ने डिजिटल अरेस्ट कहकर आरबीआई खाते में पैसे भेजने को कहा।' }
    ],
    stage_flow: [
      { stage_no: 1, stage_name: 'TRAI / Regulator Robocall Hook', kill_chain_phase: 'lure', scammer_action: 'Plays an IVR warning that the user SIM will be disconnected within 2 hours due to illegal complaints.', example_phrase: 'TRAI Notice: Your mobile number will be disconnected in 2 hours. Press 9 for Cyber Police.', observable_cues: ['authority_impersonation', 'manufactured_urgency'], user_intervention: 'Hang up immediately; TRAI does not make such calls.', escalation_risk: 'medium' },
      { stage_no: 2, stage_name: 'Fake Cyber Crime / CBI Transfer', kill_chain_phase: 'pretext', scammer_action: 'Transfers victim to an impostor officer citing an FIR or money-laundering account in their Aadhaar name.', example_phrase: 'I am Inspector Sharma from Mumbai Cyber Crime; an arrest warrant is issued on your Aadhaar.', observable_cues: ['authority_impersonation', 'fear_of_legal_action'], user_intervention: 'Disconnect and verify with your local police station or dial 1930.', escalation_risk: 'high' },
      { stage_no: 3, stage_name: 'Video Isolation & Secrecy ("Digital Arrest")', kill_chain_phase: 'hook', scammer_action: 'Forces victim onto Skype/WhatsApp video in front of a fake police backdrop and forbids telling family.', example_phrase: 'You are under Digital Arrest. Do not disconnect the camera or inform family members.', observable_cues: ['secrecy_isolation', 'forged_document'], user_intervention: 'End the video call immediately and speak to a family member.', escalation_risk: 'critical' },
      { stage_no: 4, stage_name: 'Financial Interrogation & RBI Account Demand', kill_chain_phase: 'exploitation', scammer_action: 'Inspects bank balances and orders transferring funds to an "RBI supervision account" for audit.', example_phrase: 'Transfer your FD/savings to RBI verification account via RTGS or verify at hxxps://cbi-case[.]example/audit.', observable_cues: ['fear_of_legal_action', 'suspicious_link'], user_intervention: 'Never transfer money to clear any legal investigation.', escalation_risk: 'critical' },
      { stage_no: 5, stage_name: 'Multi-Tranche Drain & Loan Coercion', kill_chain_phase: 'monetisation', scammer_action: 'Keeps victim on video for days draining multiple accounts or forcing instant loans.', example_phrase: 'Audit incomplete—liquidate mutual funds and send second tranche to clear FIR.', observable_cues: ['secrecy_isolation', 'sunk_cost_trap'], user_intervention: 'Terminate call, contact bank immediately, and report on 1930.', escalation_risk: 'critical' }
    ],
    related_scam_ids: [
      { scam_id: 8, snp_id: 'SNP-008', relation: 'variant_of' },
      { scam_id: 15, snp_id: 'SNP-015', relation: 'shared_channel_mechanism' },
      { scam_id: 52, snp_id: 'SNP-052', relation: 'impersonation_sibling' }
    ],
    likely_next_scam_ids: [8, 52, 48],
    legacy_overrides: [
      {
        source_type: 'scammer_call_script',
        channel: 'ivr_robocall',
        language: 'en',
        stage_no: 1,
        text: 'TRAI Notice: Your mobile number 98xxxxxx12 will be disconnected in 2 hours due to illegal activities and money laundering complaints. Press 9 to speak to Cyber Crime Police.',
        signals: ['authority_impersonation', 'fear_of_legal_action', 'manufactured_urgency'],
        likely_next_step: 'Pressing 9 connects to a fake officer who initiates a WhatsApp/Skype video arrest.',
        recommended_intervention: 'Hang up immediately; TRAI never disconnects numbers via IVR threats.',
        split: 'train',
        legacy_source_channel: 'Automated Call / IVR'
      },
      {
        source_type: 'scammer_call_script',
        channel: 'whatsapp',
        language: 'en',
        stage_no: 3,
        text: 'You are under Digital Arrest by CBI / Narcotics Bureau. Check your warrant at hxxps://case-warrant[.]example/fir and do not disconnect the video call or inform family members. Transfer savings to the RBI supervision account.',
        signals: ['secrecy_isolation', 'authority_impersonation', 'forged_document', 'suspicious_link'],
        likely_next_step: 'Scammer demands bank balance screenshots and RTGS/UPI transfers.',
        recommended_intervention: 'Disconnect immediately—there is NO "digital arrest" under Indian law.',
        split: 'train',
        legacy_source_channel: 'Video Call / WhatsApp'
      }
    ],
    extra_samples: [
      { source_type: 'scammer_call_script', channel: 'whatsapp', language: 'hinglish', stage_no: 3, text: 'Aap abhi CBI ki Digital Arrest custody mein hain. Camera on rakhein, ghar mein kisi ko mat batayein, aur apna Aadhaar aur bank balance screen par dikhayein.', signals: ['secrecy_isolation', 'authority_impersonation', 'fear_of_legal_action'], likely_next_step: 'Officer will demand transferring all savings to a mule account.', recommended_intervention: 'Turant video call kaatein aur gharwalon ya 1930 ko batayein.', split: 'train' },
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', stage_no: 2, text: 'सुप्रीम कोर्ट व सीबीआई गिरफ्तारी वारंट #FIR-8821: आपके आधार से जुड़े खाते में ₹20 लाख की मनी लॉन्ड्रिंग मिली है। तुरंत वीडियो कॉल 98xxxxxx44 पर जुड़ें।', signals: ['forged_document', 'authority_impersonation', 'fear_of_legal_action'], likely_next_step: 'वीडियो कॉल पर वर्दीधारी ठग डिजिटल अरेस्ट का नाटक करेगा।', recommended_intervention: 'व्हाट्सएप पर कभी असली वारंट नहीं आता; नंबर ब्लॉक करें और 1930 पर रिपोर्ट करें।', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'ivr_robocall', language: 'hi', stage_no: 1, text: 'ट्राई की ओर से आवश्यक सूचना: आपके मोबाइल नंबर पर अवैध विज्ञापन और धोखाधड़ी की शिकायत दर्ज हुई है। आपका नंबर 2 घंटे में बंद होगा, पुलिस से जुड़ने के लिए 9 दबाएं।', signals: ['authority_impersonation', 'manufactured_urgency'], likely_next_step: '9 दबाते ही फर्जी साइबर पुलिस से बात कराई जाएगी।', recommended_intervention: 'कॉल काट दें और संदिग्ध नंबर चक्षु पोर्टल पर रिपोर्ट करें।', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', stage_no: 4, text: 'Agar aap innocent hain toh investigation clear hone tak apna Rs. 2,50,000 RBI supervision account rbi.audit@okaxis par ya RTGS se bhejein—48 ghante mein wapas aayega.', signals: ['fear_of_legal_action', 'authority_impersonation'], likely_next_step: 'Victim transfers savings and scammer asks for FD liquidation next.', recommended_intervention: 'RBI ya CBI kabhi kisi ko verification ke liye paise bhejne ko nahi kehte.', split: 'train' },
      { source_type: 'scammer_message', channel: 'sms', language: 'en', stage_no: 2, text: 'Cyber Cell Notice: Non-bailable warrant issued against your PAN. Join mandatory verification desk hxxps://cyber-summons[.]example/verify or call 91xxxxxx89 within 1 hour.', signals: ['fear_of_legal_action', 'suspicious_link', 'manufactured_urgency'], likely_next_step: 'Victim is pressured into a fake video interrogation.', recommended_intervention: 'Do not click unknown warrant links; verify only at a local police station.', split: 'held_out_synthetic' },
      { source_type: 'scammer_call_script', channel: 'whatsapp', language: 'hi', stage_no: 5, text: 'आपका पहला वेरिफिकेशन पूरा नहीं हुआ है, जब तक आप अपनी एफडी तोड़कर बाकी ₹3,00,000 नहीं भेजेंगे तब तक वीडियो कॉल बंद नहीं कर सकते।', signals: ['secrecy_isolation', 'sunk_cost_trap', 'fear_of_legal_action'], likely_next_step: 'पीड़ित से और बड़ी राशि वसूली जाएगी।', recommended_intervention: 'तुरंत कॉल काटें, बैंक से खाता फ्रीज कराएं और 1930 डायल करें।', split: 'dev' },
      { source_type: 'user_report', channel: 'whatsapp', language: 'en', stage_no: 0, text: 'A fake CBI officer kept my elderly father on a WhatsApp video call for 6 hours saying he was under digital arrest, and forced him to transfer Rs. 4,00,000 for RBI verification.', signals: ['secrecy_isolation', 'authority_impersonation', 'fear_of_legal_action'], likely_next_step: 'Scammer may try to extract more via loan coercion.', recommended_intervention: 'Disconnect immediately, alert the bank to freeze funds, and report on 1930 & cybercrime.gov.in.', split: 'train' },
      { source_type: 'user_report', channel: 'ivr_robocall', language: 'hinglish', stage_no: 0, text: 'Mujhe IVR call aaya ki mera SIM 2 ghante mein band hoga, fir police uniform mein video call karke mujhe dhamkaya aur paise maange.', signals: ['authority_impersonation', 'secrecy_isolation', 'fear_of_legal_action'], likely_next_step: 'Scammer demands secrecy and bank transfers.', recommended_intervention: 'Bilkul paise na bhejein, call band karein aur 1930 par complaint karein.', split: 'train' }
    ]
  },

  8: {
    slug: 'courier-parcel-accusation-scam',
    aliases: ['FedEx DHL Drugs Parcel Scam', 'Customs Seized Parcel Fraud', 'Aadhaar Linked Narcotics Parcel'],
    category: 'authority_digital_arrest_fraud',
    taxonomy: { domain: 'impersonation', vector: 'voice_call', fraud_type: 'courier_contraband_extortion', impersonated_entity_type: 'courier' },
    risk_level: 'critical',
    severity: { financial_impact: 'high', identity_risk: 'high', urgency_pressure: 'high', target_vulnerability: ['ordinary_citizens', 'professionals', 'frequent_shoppers'] },
    summary: 'Impostors claim an international parcel sent in the victim’s Aadhaar name was seized containing drugs or fake passports, then transfer the call to fake customs or police.',
    boundaries: {
      includes: ['FedEx/DHL/BlueDart/IndiaPost calls alleging contraband in a parcel linked to victim Aadhaar', 'Fake customs duty/clearance penalty SMS or calls escalating to Crime Branch/NCB'],
      excludes: ['TRAI/SIM disconnection calls without parcel pretext (SNP-007)', 'Generic delivery re-scheduling ₹25 link phishing without contraband accusation (see SNP-025/052)'],
      closest_confusable_scam_ids: [7, 52, 25]
    },
    actor_profile: 'Multi-stage call-center rings scripting courier-to-customs-to-police handoffs.',
    typical_targets: ['working_professionals', 'students', 'senior_citizens'],
    typical_channels: ['ivr_robocall', 'phone_call', 'sms', 'whatsapp'],
    scammer_goal: 'Frighten the victim with narcotics/customs accusations to steal identity data, install tracking APKs, or extort clearance/bail money.',
    what_they_steal: ['identity_details', 'passport_or_aadhaar_info', 'money', 'device_access', 'account_credentials'],
    artifacts_requested: ['aadhaar_copy', 'skype_video_verification', 'customs_clearance_payment', 'tracking_apk'],
    tactic_tags: ['authority_impersonation', 'fear_of_legal_action', 'suspicious_link', 'secrecy_isolation', 'manufactured_urgency'],
    psychological_triggers: ['shock_and_panic', 'fear_of_narcotics_arrest', 'urgency', 'authority_compliance'],
    red_flags: [
      { signal: 'Claims a parcel sent using your Aadhaar/phone contains MDMA drugs, passports, or illegal goods', tactic_tag: 'fear_of_legal_action', weight: 0.96, note: 'Courier companies do not transfer callers directly to Crime Branch or NCB.' },
      { signal: 'Offers to "transfer your call directly to Mumbai Customs / Crime Branch"', tactic_tag: 'authority_impersonation', weight: 0.95, note: 'Internal call handoffs between couriers and police do not exist.' },
      { signal: 'Sends a non-official tracking/clearance link demanding penalty payment under Section 111', tactic_tag: 'suspicious_link', weight: 0.92, note: 'Verify tracking numbers only on the courier official website.' },
      { signal: 'Asks to install a tracking/challan APK or join a secret video call', tactic_tag: 'secrecy_isolation', weight: 0.95, note: 'Customs never conducts secret WhatsApp/Skype clearance hearings.' }
    ],
    keywords_extra: {
      en: ['mumbai customs seized', 'illegal passports parcel', 'section 111 clearance', 'narcotics parcel aadhaar'],
      hinglish: ['fedex parcel drugs', 'mumbai customs parcel', 'aadhaar par parcel', 'crime branch transfer', 'illegal saman parcel', 'customs clearance fee'],
      hi: ['कूरियर पार्सल स्कैम', 'पार्सल में ड्रग्स', 'मुंबई कस्टम जब्ती', 'आधार से जुड़ा पार्सल', 'क्राइम ब्रांच ट्रांसफर', 'कस्टम क्लीयरेंस जुर्माना']
    },
    benign_lookalikes: [
      'Official courier SMS with valid airway bill tracking on the verified courier domain stating delivery attempt status.',
      'Genuine customs duty payment notice inside an official courier portal matching an international order you actually placed.'
    ],
    how_users_describe_it: [
      { lang: 'en', text: 'An automated FedEx call said a parcel with MDMA and fake passports was sent using my Aadhaar to Taiwan and connected me to Mumbai Crime Branch.' },
      { lang: 'hinglish', text: 'DHL ke naam se call aaya ki mere Aadhaar par Taiwan bheja parcel pakda gaya hai jisme drugs hain, aur police ko transfer kar diya.' },
      { lang: 'hi', text: 'फेडएक्स कूरियर के नाम पर कॉल आया कि मेरे आधार से भेजे पार्सल में नशीले पदार्थ मिले हैं और कस्टम अधिकारी को कॉल ट्रांसफर कर दी।' }
    ],
    stage_flow: [
      { stage_no: 1, stage_name: 'Seized Parcel IVR / SMS Hook', kill_chain_phase: 'lure', scammer_action: 'Alerts victim via IVR or SMS about an intercepted international parcel.', example_phrase: 'This is FedEx Security. A parcel sent using your Aadhaar has been seized.', observable_cues: ['brand_impersonation', 'manufactured_urgency'], user_intervention: 'Check if you sent any parcel; never press 1/9 on suspicious IVRs.', escalation_risk: 'medium' },
      { stage_no: 2, stage_name: 'Contraband / Drugs Accusation', kill_chain_phase: 'pretext', scammer_action: 'Reads fake tracking ID and claims parcel holds MDMA drugs, laptops, or fake passports.', example_phrase: 'Parcel AWB-90421 to Taiwan contains 400g MDMA and 5 expired passports under your ID.', observable_cues: ['fear_of_legal_action', 'forged_document'], user_intervention: 'Do not panic or confirm personal Aadhaar digits to the caller.', escalation_risk: 'high' },
      { stage_no: 3, stage_name: 'Fake Customs / Crime Branch Handoff', kill_chain_phase: 'hook', scammer_action: 'Transfers call to a supposed customs or police inspector demanding ID upload or video statement.', example_phrase: 'Connecting you to Mumbai Crime Branch officer 98xxxxxx31 for immediate statement.', observable_cues: ['authority_impersonation', 'secrecy_isolation'], user_intervention: 'Hang up immediately; couriers cannot patch calls to police.', escalation_risk: 'critical' },
      { stage_no: 4, stage_name: 'Clearance Link / APK / Video Demand', kill_chain_phase: 'exploitation', scammer_action: 'Sends phishing clearance site, tracking APK, or demands escrow payment to avoid arrest.', example_phrase: 'Pay Rs. 28,000 customs clearance at hxxp://customs-parcel-verify[.]com or customs.desk@oksbi.', observable_cues: ['suspicious_link', 'fear_of_legal_action'], user_intervention: 'Never pay clearance penalties or install APKs from callers.', escalation_risk: 'critical' },
      { stage_no: 5, stage_name: 'Digital Arrest Escalation', kill_chain_phase: 'monetisation', scammer_action: 'Escalates into full fake-police video detention if victim complies with initial steps.', example_phrase: 'Your Aadhaar is flagged in NCB; transfer savings for financial clearance.', observable_cues: ['secrecy_isolation', 'sunk_cost_trap'], user_intervention: 'Disconnect, inform family, freeze accounts if paid, and dial 1930.', escalation_risk: 'critical' }
    ],
    related_scam_ids: [
      { scam_id: 7, snp_id: 'SNP-007', relation: 'escalation_neighbor' },
      { scam_id: 52, snp_id: 'SNP-052', relation: 'impersonation_sibling' },
      { scam_id: 25, snp_id: 'SNP-025', relation: 'shared_pretext' }
    ],
    likely_next_scam_ids: [7, 52, 48],
    legacy_overrides: [
      {
        source_type: 'scammer_call_script',
        channel: 'ivr_robocall',
        language: 'en',
        stage_no: 1,
        text: 'This is FedEx / DHL Security. A parcel sent using your Aadhaar number to Taiwan has been seized by Mumbai Customs containing illegal passports and narcotics. Press 1 to connect to Crime Branch.',
        signals: ['brand_impersonation', 'fear_of_legal_action', 'authority_impersonation'],
        likely_next_step: 'Call connects to fake police who accuse victim of smuggling and demand video call.',
        recommended_intervention: 'Hang up immediately; couriers never transfer calls to Crime Branch.',
        split: 'train',
        legacy_source_channel: 'IVR / Phone Call'
      },
      {
        source_type: 'scammer_message',
        channel: 'sms',
        language: 'en',
        stage_no: 4,
        text: 'Customs Alert: Your international package AWB-84920 is detained under Section 111. Verify ID and pay clearance penalty at hxxp://customs-parcel-verify[.]com immediately.',
        signals: ['authority_impersonation', 'suspicious_link', 'fear_of_legal_action', 'manufactured_urgency'],
        likely_next_step: 'Phishing portal steals Aadhaar/card details and demands UPI/wire clearance.',
        recommended_intervention: 'Do not click the link; verify any shipment only on the official courier website.',
        split: 'train',
        legacy_source_channel: 'SMS'
      }
    ],
    extra_samples: [
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', stage_no: 2, text: 'Hello, main BlueDart security se bol raha hoon. Aapke Aadhaar se Mumbai se Bangkok ek parcel book hua tha jisme 16 fake passports aur MDMA drugs pakde gaye hain.', signals: ['brand_impersonation', 'fear_of_legal_action'], likely_next_step: 'Caller offers to connect to Narcotics Control Bureau.', recommended_intervention: 'Yeh scripted jhooth hai—call kaat dein aur Aadhaar details share na karein.', split: 'train' },
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', stage_no: 3, text: 'मुंबई कस्टम्स विभाग: आपके पार्सल केस #CUS-4410 की जांच के लिए तुरंत 98xxxxxx27 पर वीडियो कॉल से जुड़ें और अपना आधार व पासपोर्ट सत्यापित कराएं।', signals: ['authority_impersonation', 'fear_of_legal_action', 'forged_document'], likely_next_step: 'वीडियो कॉल पर नकली अधिकारी जुर्माना या सिक्योरिटी डिपॉजिट मांगेंगे।', recommended_intervention: 'कस्टम विभाग कभी व्हाट्सएप वीडियो कॉल पर जांच नहीं करता।', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'ivr_robocall', language: 'hi', stage_no: 1, text: 'डीएचएल एक्सप्रेस से महत्वपूर्ण सूचना: आपके नाम से भेजा गया अंतरराष्ट्रीय पार्सल कस्टम द्वारा जब्त कर लिया गया है। जांच अधिकारी से बात करने के लिए 1 दबाएं।', signals: ['brand_impersonation', 'manufactured_urgency'], likely_next_step: '1 दबाते ही फर्जी पुलिस या कस्टम अधिकारी से बात कराई जाएगी।', recommended_intervention: 'कॉल तुरंत काट दें और आधिकारिक वेबसाइट से ट्रैकिंग जांचें।', split: 'train' },
      { source_type: 'scammer_message', channel: 'sms', language: 'hinglish', stage_no: 4, text: 'Parcel Held Notice: Aapka courier #IND-77210 illegal item ke liye hold hai. Penalty Rs. 12,500 customs.pay@ybl par bhejein ya hxxps://parcel-clear[.]example/apk install karein.', signals: ['suspicious_link', 'apk_download', 'fear_of_legal_action'], likely_next_step: 'APK steals banking OTPs or victim loses Rs. 12,500.', recommended_intervention: 'APK download ya payment bilkul na karein.', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'whatsapp', language: 'en', stage_no: 5, text: 'Since illegal narcotics were tied to your Aadhaar parcel, we must freeze your bank accounts unless you transfer Rs. 95,000 security bond to our official escrow today.', signals: ['secrecy_isolation', 'fear_of_legal_action', 'authority_impersonation'], likely_next_step: 'Victim suffers major financial loss under digital-arrest pressure.', recommended_intervention: 'End the call immediately and report to 1930.', split: 'held_out_synthetic' },
      { source_type: 'scammer_message', channel: 'email', language: 'hi', stage_no: 4, text: 'कस्टम जब्ती सूचना: आपका पार्सल धारा 111 के तहत रोका गया है। गिरफ्तारी से बचने के लिए hxxps://customs-fine[.]example/pay पर ₹15,000 शुल्क जमा करें।', signals: ['authority_impersonation', 'suspicious_link', 'fear_of_legal_action'], likely_next_step: 'लिंक के जरिए पहचान और पैसे दोनों चोरी होंगे।', recommended_intervention: 'ऐसे किसी भी लिंक पर क्लिक या भुगतान न करें।', split: 'dev' },
      { source_type: 'user_report', channel: 'phone_call', language: 'en', stage_no: 0, text: 'I got a call from someone pretending to be FedEx about a drugs parcel in my name, and then a fake Mumbai police officer scared me into paying Rs. 35,000.', signals: ['brand_impersonation', 'authority_impersonation', 'fear_of_legal_action'], likely_next_step: 'Scammer will ask for more money claiming second clearance.', recommended_intervention: 'Call 1930 immediately, inform your bank, and file at cybercrime.gov.in.', split: 'train' },
      { source_type: 'user_report', channel: 'whatsapp', language: 'hi', stage_no: 0, text: 'कूरियर कंपनी के नाम से फोन आया कि मेरे आधार पर ड्रग्स का पार्सल पकड़ा गया है और फिर नकली पुलिस ने वीडियो कॉल पर डराकर ₹25,000 ले लिए।', signals: ['brand_impersonation', 'authority_impersonation', 'secrecy_isolation'], likely_next_step: 'ठग और पैसे मांगने के लिए दोबारा संपर्क कर सकता है।', recommended_intervention: 'तुरंत 1930 पर कॉल करें और cybercrime.gov.in पर शिकायत दर्ज कराएं।', split: 'held_out_synthetic' }
    ]
  },

  9: {
    slug: 'task-based-job-deposit-scam',
    aliases: ['Telegram Prepaid Task Scam', 'YouTube Like & Hotel Review Scam', 'VIP Merchant Order Task Fraud'],
    category: 'employment_recruitment_fraud',
    taxonomy: { domain: 'employment', vector: 'social_dm', fraud_type: 'prepaid_task_escalating_deposit', impersonated_entity_type: 'employer' },
    risk_level: 'critical',
    severity: { financial_impact: 'high', identity_risk: 'medium', urgency_pressure: 'high', target_vulnerability: ['youth', 'students', 'salaried_workers', 'homemakers'] },
    summary: 'Scammers pay small initial rewards for liking videos or rating hotels, move victims into Telegram groups with fake dashboards, and trap them in escalating prepaid "merchant tasks."',
    boundaries: {
      includes: ['WhatsApp/Telegram part-time tasks (YouTube likes, Google Maps reviews) escalating into prepaid crypto/merchant deposits', 'Fake wallet dashboards freezing withdrawals behind tax, VIP tier, or credit-score fees'],
      excludes: ['PDF typing accuracy penalty scams (SNP-005)', 'Pure crypto trading platform scams without micro-task hook (SNP-024/056)'],
      closest_confusable_scam_ids: [4, 5, 56]
    },
    how_it_was_exposed: 'Publicly documented in I4C/Cyber Dost advisories, RBI warnings, and multi-state cybercrime crackdowns (2023-2026) tracing WhatsApp/Telegram task groups, fake merchant dashboards, initial ₹150-₹500 payouts from mule accounts, and blocked withdrawals behind fabricated credit-score penalties.',
    actor_profile: 'Cross-border task-fraud operators using bulk WhatsApp recruiters, Telegram "receptionists," shill group bots, and rotated mule UPI/bank accounts.',
    typical_targets: ['students', 'young_professionals', 'part_time_earners', 'homemakers'],
    typical_channels: ['whatsapp', 'telegram', 'fake_website', 'instagram_dm'],
    scammer_goal: 'Use small initial payouts to hook trust, then extract massive escalating prepaid deposits.',
    what_they_steal: ['escalating_prepaid_deposits', 'personal_details', 'upi_and_bank_account_trails', 'unpaid_engagement_tasks'],
    artifacts_requested: ['telegram_handle', 'bank_or_upi_for_initial_payout', 'prepaid_task_deposit', 'withdrawal_unlock_fee'],
    tactic_tags: ['escalating_deposit_trap', 'initial_payout_bait', 'fake_dashboard', 'social_proof_bots', 'manufactured_urgency'],
    psychological_triggers: ['reciprocity_from_first_payout', 'greed_and_easy_money', 'sunk_cost_trap', 'group_fomo'],
    red_flags: [
      { signal: 'Offers Rs. 150-500 per YouTube like, Instagram follow, or Google Maps hotel review', tactic_tag: 'too_good_to_be_true', weight: 0.92, note: 'Paid fake engagement is a classic task-scam bait.' },
      { signal: 'Pays a small initial Rs. 200-500 bonus first, then redirects to a Telegram receptionist and VIP group', tactic_tag: 'initial_payout_bait', weight: 0.94, note: 'The small first payout is bait designed to build false trust.' },
      { signal: 'Requires depositing your own money for "prepaid merchant/combo tasks" to earn higher commission', tactic_tag: 'escalating_deposit_trap', weight: 0.98, note: 'Legitimate jobs pay you; you never pay an employer to unlock tasks.' },
      { signal: 'Freezes your displayed wallet balance claiming low credit score, tax, or incomplete combo order', tactic_tag: 'fake_dashboard', weight: 0.96, note: 'The dashboard numbers are fabricated and cannot be withdrawn.' }
    ],
    keywords_extra: {
      en: ['youtube like job', 'google maps review earn', 'telegram receptionist', 'vip combo order', 'wallet frozen deposit'],
      hinglish: ['youtube video like paise', 'telegram task group', 'prepaid task deposit', 'withdrawal unlock fee', 'credit score kam hai', 'pehla 300 rupaye mila'],
      hi: ['टेलीग्राम टास्क स्कैम', 'वीडियो लाइक करके कमाएं', 'प्रीपेड टास्क निवेश', 'वॉलेट बैलेंस अनलॉक शुल्क', 'गूगल मैप रिव्यू जॉब', 'वीआईपी मर्चेंट टास्क']
    },
    benign_lookalikes: [
      'Verified freelance platform payout credited directly to your bank without any worker deposit or recharge.',
      'Standard salaried onboarding where zero wallet recharge is requested.'
    ],
    how_users_describe_it: [
      { lang: 'en', text: 'I got Rs. 300 for liking YouTube videos, joined their Telegram group, and then deposited Rs. 25,000 for VIP tasks—now they want Rs. 40,000 more to unlock withdrawal.' },
      { lang: 'hinglish', text: 'Shuru mein 200-300 rupaye mile review dene ke, fir prepaid task mein 30,000 daal diye aur ab credit score ke naam par aur maang rahe hain.' },
      { lang: 'hi', text: 'शुरू में वीडियो लाइक करने पर मुझे ₹300 मिले, फिर टेलीग्राम ग्रुप में प्रीपेड टास्क में ₹25,000 फंस गए और अब निकासी के लिए और पैसे मांग रहे हैं।' }
    ],
    stage_flow: [
      { stage_no: 1, stage_name: 'Micro-Task WhatsApp Lure', kill_chain_phase: 'lure', scammer_action: 'Sends unsolicited WhatsApp/SMS offering Rs. 150-300 per video like or hotel rating.', example_phrase: 'Like YouTube videos & earn Rs. 3,000-8,000 daily! Message our Telegram receptionist.', observable_cues: ['too_good_to_be_true', 'channel_migration'], user_intervention: 'Ignore unsolicited part-time like/review offers.', escalation_risk: 'medium' },
      { stage_no: 2, stage_name: 'Initial Bait Payout & Group Shills', kill_chain_phase: 'hook', scammer_action: 'Pays Rs. 150-500 promptly to victim UPI and adds them to a Telegram group full of fake payout screenshots.', example_phrase: 'Congrats! Rs. 300 bonus sent. Join @TaskDesk_Official and see members earning daily.', observable_cues: ['initial_payout_bait', 'social_proof_bots'], user_intervention: 'Do not mistake a small initial payout for a legitimate job.', escalation_risk: 'high' },
      { stage_no: 3, stage_name: 'Prepaid Merchant / Combo Task Trap', kill_chain_phase: 'exploitation', scammer_action: 'Introduces mandatory "prepaid/merchant tasks" requiring deposits of Rs. 2,000 to Rs. 50,000+ on a fake portal.', example_phrase: 'VIP Merchant Task #3: Deposit Rs. 25,000 at hxxps://vip-task-mall[.]example/pay to unlock Rs. 42,800.', observable_cues: ['escalating_deposit_trap', 'suspicious_link'], user_intervention: 'Stop immediately the moment any job asks you to deposit money.', escalation_risk: 'critical' },
      { stage_no: 4, stage_name: 'Combo Order & Credit-Score Freeze', kill_chain_phase: 'escalation', scammer_action: 'Blocks withdrawal citing a "3-order combo" or "90% credit score drop" and demands bigger top-ups.', example_phrase: 'Your credit score dropped to 85%. Deposit Rs. 45,000 to repair score and withdraw.', observable_cues: ['fake_dashboard', 'sunk_cost_trap'], user_intervention: 'Accept no top-up excuses; the dashboard balance is fake.', escalation_risk: 'critical' },
      { stage_no: 5, stage_name: 'Tax / Withdrawal Fee Drain', kill_chain_phase: 'monetisation', scammer_action: 'Invents 20-30% platform tax or verification fee before blocking the user completely.', example_phrase: 'Pay Rs. 28,000 tax clearance to task.payout@ybl to release your Rs. 1,40,000.', observable_cues: ['escalating_deposit_trap', 'sunk_cost_trap'], user_intervention: 'Stop paying immediately and report all UPI IDs/bank accounts on 1930.', escalation_risk: 'critical' }
    ],
    related_scam_ids: [
      { scam_id: 4, snp_id: 'SNP-004', relation: 'shared_pretext' },
      { scam_id: 5, snp_id: 'SNP-005', relation: 'shared_pretext' },
      { scam_id: 56, snp_id: 'SNP-056', relation: 'escalation_neighbor' }
    ],
    likely_next_scam_ids: [56, 48, 45],
    provenance_extra_sources: [
      { source_type: 'Law Enforcement Advisory', reference: 'I4C / Cyber Dost Public Advisory on Telegram Prepaid Task & Like-Review Scams (2024-2026)' }
    ],
    legacy_overrides: [
      {
        source_type: 'scammer_message',
        channel: 'whatsapp',
        language: 'en',
        stage_no: 1,
        text: 'Part-time online job! Just like YouTube videos / rate hotels on Google Maps and earn Rs. 150 per task (Rs. 3,000-8,000 daily). Contact our Telegram receptionist or visit hxxps://task-join[.]example/start to claim your Rs. 300 bonus.',
        signals: ['too_good_to_be_true', 'channel_migration', 'suspicious_link'],
        likely_next_step: 'Recruiter pays Rs. 300 bait and moves victim to prepaid merchant tasks.',
        recommended_intervention: 'Never join paid-like or review-rating jobs; they escalate into deposit traps.',
        split: 'train',
        legacy_source_channel: 'WhatsApp / Telegram'
      },
      {
        source_type: 'scammer_message',
        channel: 'telegram',
        language: 'en',
        stage_no: 3,
        text: 'Your VIP Merchant Task #3 is incomplete. Deposit Rs. 25,000 to merchant.pay@okaxis or via hxxps://vip-merchant-task[.]example/topup to complete the combo order and unlock your wallet balance of Rs. 42,800.',
        signals: ['escalating_deposit_trap', 'fake_dashboard', 'suspicious_link'],
        likely_next_step: 'Withdrawal will remain blocked with new combo or credit-score demands.',
        recommended_intervention: 'Do not deposit another rupee; stop now and report at 1930.',
        split: 'train',
        legacy_source_channel: 'Telegram Group'
      }
    ],
    extra_samples: [
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', stage_no: 1, text: 'Ghar baithe part-time work! Google Maps par hotel rate karo aur har review par Rs. 150 kamao. Shuru karne ke liye 98xxxxxx64 par WhatsApp ya Telegram par join karein.', signals: ['too_good_to_be_true', 'channel_migration'], likely_next_step: 'Telegram par pehle 300 rupaye bhejkar vishwas jeeta jayega.', recommended_intervention: 'Aise part-time review aur video-like jobs fraud hote hain; ignore karein.', split: 'train' },
      { source_type: 'scammer_message', channel: 'telegram', language: 'hi', stage_no: 2, text: 'बधाई हो! आपका पहला ₹300 बोनस यूपीआई से भेज दिया गया है। अब बड़े इनाम वाले प्रीपेड टास्क शुरू करने के लिए ग्रुप में ₹2,000 का पहला ऑर्डर चुनें।', signals: ['initial_payout_bait', 'escalating_deposit_trap'], likely_next_step: 'छोटे प्रीपेड टास्क के बाद बड़ी राशि जमा कराई जाएगी।', recommended_intervention: 'पहली छोटी कमाई का लालच छोड़कर तुरंत ग्रुप छोड़ दें।', split: 'train' },
      { source_type: 'scammer_message', channel: 'telegram', language: 'hinglish', stage_no: 4, text: 'Alert: Aapne combo task beech mein chhoda isliye aapka credit score 80% par gir gaya hai. Wallet ke Rs. 68,000 nikalne ke liye Rs. 35,000 top-up vip.task@ybl par karein.', signals: ['fake_dashboard', 'escalating_deposit_trap', 'sunk_cost_trap'], likely_next_step: 'Victim keeps depositing trying to recover sunk funds.', recommended_intervention: 'Yeh fake dashboard hai; aur paise daalne se nuksan badhega. Turant 1930 par call karein.', split: 'train' },
      { source_type: 'scammer_message', channel: 'telegram', language: 'hi', stage_no: 5, text: 'आपका ₹1,15,000 वॉलेट बैलेंस तैयार है, लेकिन निकासी से पहले 20% प्लेटफॉर्म टैक्स ₹23,000 जमा करना होगा तभी बैंक ट्रांसफर होगा।', signals: ['escalating_deposit_trap', 'fake_dashboard', 'sunk_cost_trap'], likely_next_step: 'टैक्स जमा करने के बाद भी पैसे नहीं निकलेंगे और खाता ब्लॉक होगा।', recommended_intervention: 'एक भी रुपया जमा न करें और तुरंत cybercrime.gov.in पर रिपोर्ट करें।', split: 'train' },
      { source_type: 'scammer_message', channel: 'instagram_dm', language: 'en', stage_no: 1, text: 'Make Rs. 2,000-5,000 daily liking Instagram reels and subscribing channels! Zero investment to start. Tap hxxps://reel-earn[.]example/tg to get your Rs. 250 welcome bonus.', signals: ['too_good_to_be_true', 'suspicious_link'], likely_next_step: 'Redirects to Telegram task group.', recommended_intervention: 'Do not tap links promising daily income for likes or subscriptions.', split: 'held_out_synthetic' },
      { source_type: 'scammer_message', channel: 'fake_website', language: 'hi', stage_no: 3, text: 'मर्चेंट ऑर्डर #VIP-19 सक्रिय: hxxps://mall-task[.]example/order पर ₹15,000 का प्रीपेड टास्क पूरा करें और 30% कमीशन के साथ ₹19,500 तुरंत पाएं।', signals: ['escalating_deposit_trap', 'suspicious_link'], likely_next_step: 'सिस्टम अगला बड़ा कॉम्बो टास्क दिखाकर पैसे रोक लेगा।', recommended_intervention: 'कमाई के नाम पर प्रीपेड डिपॉजिट करने से बचें।', split: 'dev' },
      { source_type: 'user_report', channel: 'telegram', language: 'en', stage_no: 0, text: 'They paid me Rs. 450 on the first day for rating restaurants, then moved me to a Telegram prepaid task portal where I lost Rs. 85,000 trying to unlock my balance.', signals: ['initial_payout_bait', 'escalating_deposit_trap', 'fake_dashboard'], likely_next_step: 'Recovery scammers may contact offering to retrieve lost task funds for a fee.', recommended_intervention: 'Stop all deposits, save Telegram usernames and bank receipts, and call 1930.', split: 'train' },
      { source_type: 'user_report', channel: 'whatsapp', language: 'hinglish', stage_no: 0, text: 'YouTube video like karne ke job mein shuru mein Rs. 300 aaye, fir Telegram par prepaid merchant task mein mere Rs. 45,000 atak gaye hain.', signals: ['initial_payout_bait', 'escalating_deposit_trap'], likely_next_step: 'Scammer will ask for credit-score repair or tax deposit.', recommended_intervention: 'Bilkul aur paise mat daalna; turant 1930 par call aur cybercrime.gov.in par report karein.', split: 'train' }
    ]
  },

  10: {
    slug: 'romance-scam',
    aliases: ['Online Dating Gift Customs Fraud', 'Overseas Doctor/Military Romance Scam', 'Shaadi/Dating Financial Grooming'],
    category: 'romance_persona_fraud',
    taxonomy: { domain: 'romance_social', vector: 'social_dm', fraud_type: 'romance_emergency_customs_extortion', impersonated_entity_type: 'none' },
    risk_level: 'high',
    severity: { financial_impact: 'high', identity_risk: 'high', urgency_pressure: 'high', target_vulnerability: ['lonely_adults', 'senior_citizens', 'dating_and_matrimony_users'] },
    summary: 'Scammers build fast romantic attachment via dating, matrimony, or social apps, then invent sudden emergencies or luxury gift parcels held by customs to extract money.',
    boundaries: {
      includes: ['Emotional grooming leading to urgent wire/UPI transfers for frozen cards, flights, or hospital emergencies', 'Luxury gift-parcel from abroad followed by fake customs-fee courier contact'],
      excludes: ['Pure AI-generated profile catfishing focused on image fabrication/sextortion before financial emergency (SNP-016)', 'Pig-butchering crypto investment pitches without gift/emergency pretext (SNP-056)'],
      closest_confusable_scam_ids: [16, 6, 56]
    },
    actor_profile: 'Organized romance-fraud networks reusing stolen/AI photos and scripted emotional-grooming playbooks.',
    typical_targets: ['dating_app_users', 'matrimonial_site_users', 'widows_widowers', 'senior_citizens'],
    typical_channels: ['dating_app', 'whatsapp', 'instagram_dm', 'email'],
    scammer_goal: 'Exploit emotional trust and embarrassment to extract repeated emergency transfers, customs fees, or intimate material.',
    what_they_steal: ['money_via_upi_or_wire', 'identity_information', 'intimate_images', 'account_access', 'family_contact_details'],
    artifacts_requested: ['emergency_transfer', 'customs_clearance_fee', 'gift_cards_or_crypto', 'intimate_photos'],
    tactic_tags: ['emotional_grooming', 'manufactured_urgency', 'secrecy_isolation', 'fake_gift_customs', 'sunk_cost_trap'],
    psychological_triggers: ['loneliness_and_affection', 'love_bombing', 'empathy_guilt', 'embarrassment_secrecy'],
    red_flags: [
      { signal: 'Declares deep love or marriage plans within days while claiming to be an overseas doctor, engineer, or soldier', tactic_tag: 'emotional_grooming', weight: 0.90, note: 'Rapid love-bombing with glamorous overseas personas is a classic grooming marker.' },
      { signal: 'Always has excuses (oil rig, military contract, broken camera) to avoid live unscripted video calls or in-person meetings', tactic_tag: 'secrecy_isolation', weight: 0.89, note: 'Refusal to verify identity live is a strong warning sign.' },
      { signal: 'Claims to have sent an expensive gift parcel with cash/jewelry and a fake courier asks you to pay customs duty', tactic_tag: 'fake_gift_customs', weight: 0.96, note: 'You never pay personal UPI/gift-card fees for an unsolicited foreign gift parcel.' },
      { signal: 'Asks for urgent loans for frozen bank cards, airport detention, or medical bills promising double repayment', tactic_tag: 'manufactured_urgency', weight: 0.93, note: 'Urgent financial crises from an online-only partner indicate fraud.' }
    ],
    keywords_extra: {
      en: ['oil rig stuck', 'frozen bank card', 'luxury gift customs', 'wire urgently meet'],
      hinglish: ['foreign gift parcel customs', 'online pyaar paise', 'airport par ruk gaya', 'customs fee gift box', 'shaadi app fraud', 'video call bahana'],
      hi: ['रोमांस स्कैम', 'विदेशी गिफ्ट पार्सल कस्टम', 'ऑनलाइन प्यार पैसे मांगना', 'एयरपोर्ट पर फंसे होने का बहाना', 'मेट्रिमोनियल ठगी', 'जल्दी शादी का झांसा']
    },
    benign_lookalikes: [
      'A real friend or partner you have met in person contacting you via their verified regular phone number without suspicious customs links.',
      'Legitimate international courier duty notification for an order you placed yourself, payable on the official carrier portal.'
    ],
    how_users_describe_it: [
      { lang: 'en', text: 'Someone I met on a dating app claimed they sent me an iPhone and cash from London, and now a courier agent wants Rs. 28,000 customs fee.' },
      { lang: 'hinglish', text: 'Instagram par ek UK doctor se baat shuru hui, usne gift parcel bheja hai aur ab airport customs wale Rs. 35,000 maang rahe hain.' },
      { lang: 'hi', text: 'एक डेटिंग ऐप पर मिले व्यक्ति ने लंदन से कीमती गिफ्ट भेजने की बात कही और अब कस्टम शुल्क के नाम पर ₹30,000 मांग रहा है।' }
    ],
    stage_flow: [
      { stage_no: 1, stage_name: 'Love-Bombing & Persona Hook', kill_chain_phase: 'lure', scammer_action: 'Initiates flattering contact on dating, matrimony, or Instagram with an overseas professional persona.', example_phrase: 'I felt an instant connection; I am a surgeon working on a UN mission.', observable_cues: ['emotional_grooming'], user_intervention: 'Reverse-search profile photos and check for copied biographies.', escalation_risk: 'medium' },
      { stage_no: 2, stage_name: 'Trust Building & Platform Shift', kill_chain_phase: 'hook', scammer_action: 'Moves chat to WhatsApp, builds daily intimacy, and discourages telling friends or family.', example_phrase: 'Keep our plans private until I fly to Delhi to surprise you.', observable_cues: ['secrecy_isolation', 'channel_migration'], user_intervention: 'Discuss the relationship openly with a trusted friend or relative.', escalation_risk: 'medium' },
      { stage_no: 3, stage_name: 'Gift Parcel / Crisis Pretext', kill_chain_phase: 'pretext', scammer_action: 'Claims to ship cash/jewelry gifts or gets "stranded" at an airport with a frozen bank card.', example_phrase: 'I sent a luxury gift box from London; pay the small customs clearance fee when the agent texts.', observable_cues: ['fake_gift_customs', 'manufactured_urgency'], user_intervention: 'Refuse any parcel or crisis story tied to payments.', escalation_risk: 'high' },
      { stage_no: 4, stage_name: 'Fake Courier / Emergency Payment Demand', kill_chain_phase: 'exploitation', scammer_action: 'Accomplice posing as airport/customs courier sends phishing link or UPI ID for clearance.', example_phrase: 'Delhi Airport Customs: Clear parcel #UK-9910 by paying Rs. 28,000 at hxxps://gift-customs[.]example/pay or courier.fee@okaxis.', observable_cues: ['fake_gift_customs', 'suspicious_link'], user_intervention: 'Do not pay; block both the profile and the fake courier.', escalation_risk: 'critical' },
      { stage_no: 5, stage_name: 'Escalating Fees or Sextortion', kill_chain_phase: 'monetisation', scammer_action: 'Invents anti-money-laundering fines for cash inside the parcel or threatens sharing private photos.', example_phrase: 'Customs scanned foreign currency inside—pay Rs. 75,000 fine today or police will arrest you.', observable_cues: ['fear_of_legal_action', 'sunk_cost_trap'], user_intervention: 'Cut all contact, preserve chat logs, and report to 1930.', escalation_risk: 'critical' }
    ],
    related_scam_ids: [
      { scam_id: 16, snp_id: 'SNP-016', relation: 'variant_of' },
      { scam_id: 8, snp_id: 'SNP-008', relation: 'shared_pretext' },
      { scam_id: 56, snp_id: 'SNP-056', relation: 'escalation_neighbor' }
    ],
    likely_next_scam_ids: [16, 56, 48],
    legacy_overrides: [
      {
        source_type: 'scammer_message',
        channel: 'dating_app',
        language: 'en',
        stage_no: 3,
        text: 'My love, I am stuck at the airport / oil rig and my bank card is frozen. Please wire $1,200 urgently to travel.help@ybl or via hxxps://wire-assist[.]example/send so I can fly to meet you tomorrow—I will pay you back double.',
        signals: ['emotional_grooming', 'manufactured_urgency', 'suspicious_link'],
        likely_next_step: 'Victim will face repeated hotel, ticket, or medical crisis demands.',
        recommended_intervention: 'Pause and never send money to someone you have never met in person.',
        split: 'train',
        legacy_source_channel: 'Dating App / WhatsApp'
      },
      {
        source_type: 'scammer_message',
        channel: 'instagram_dm',
        language: 'en',
        stage_no: 3,
        text: 'I sent you a surprise luxury gift box with cash and jewelry from London. The courier agent on 98xxxxxx19 will message you—just pay the small customs clearance fee to receive it.',
        signals: ['fake_gift_customs', 'emotional_grooming'],
        likely_next_step: 'A fake customs agent will send a UPI ID or phishing link for Rs. 20,000+.',
        recommended_intervention: 'Do not pay any courier or customs fee for unsolicited overseas gifts.',
        split: 'train',
        legacy_source_channel: 'Instagram / Messaging'
      }
    ],
    extra_samples: [
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', stage_no: 4, text: 'Delhi Airport Customs: Aapka London se aaya gift parcel #PAR-5521 hold hai. Rs. 24,500 clearance charge gift.customs@oksbi par bhejein ya hxxps://airport-parcel[.]example/clear check karein.', signals: ['fake_gift_customs', 'suspicious_link', 'manufactured_urgency'], likely_next_step: 'After first payment, they claim cash was found inside and demand Rs. 60,000 fine.', recommended_intervention: 'Yeh classic gift-customs scam hai; ek rupaya mat bhejna.', split: 'train' },
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', stage_no: 1, text: 'नमस्ते, मुझे आपकी प्रोफाइल बहुत पसंद आई। मैं यूके में इंजीनियर हूं और भारत में शादी के लिए जीवनसाथी ढूंढ रहा हूं। क्या हम व्हाट्सएप 91xxxxxx33 पर बात कर सकते हैं?', signals: ['emotional_grooming', 'channel_migration'], likely_next_step: 'जल्दी भावनात्मक रिश्ता बनाकर गिफ्ट या आपातकालीन पैसे मांगे जाएंगे।', recommended_intervention: 'ऑनलाइन प्रोफाइल की असलियत और लाइव वीडियो सत्यापन के बिना भरोसा न करें।', split: 'train' },
      { source_type: 'scammer_message', channel: 'dating_app', language: 'hinglish', stage_no: 2, text: 'Mera contract strict hai isliye live video call allow nahi hai, bas mere voice note suno aur hamari baat apne gharwalon se abhi secret rakhna.', signals: ['secrecy_isolation', 'emotional_grooming'], likely_next_step: 'Prepares victim for an unchallenged financial emergency ask.', recommended_intervention: 'Jo online dost video call se bache aur secrecy maange, usse satark rahein.', split: 'train' },
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', stage_no: 5, text: 'पार्सल स्कैन में विदेशी पाउंड और सोना निकला है। कस्टम विभाग ₹55,000 एंटी-मनी लॉन्ड्रिंग शुल्क मांग रहा है, अभी नहीं भरा तो आपका नाम केस में आ जाएगा।', signals: ['fake_gift_customs', 'fear_of_legal_action', 'sunk_cost_trap'], likely_next_step: 'पीड़ित डर के मारे बड़ी रकम भेज देता है।', recommended_intervention: 'तुरंत संपर्क तोड़ें, भुगतान न करें और 1930 पर सहायता लें।', split: 'train' },
      { source_type: 'scammer_message', channel: 'email', language: 'en', stage_no: 4, text: 'AirCargo Diplomatic Courier: Parcel #DIP-804 from Dr. Mark contains high-value electronics. Deposit INR 32,000 refundable duty at hxxps://aircargo-duty[.]example/pay within 24 hours.', signals: ['fake_gift_customs', 'suspicious_link', 'manufactured_urgency'], likely_next_step: 'Escalates into fake legal clearance fines.', recommended_intervention: 'Delete the email and block the online contact.', split: 'held_out_synthetic' },
      { source_type: 'scammer_message', channel: 'instagram_dm', language: 'hi', stage_no: 3, text: 'मेरी जान, मैं दुबई एयरपोर्ट पर फंस गया हूं और मेरा कार्ड ब्लॉक है। तुरंत ₹40,000 मेरे दोस्त के यूपीआई पर भेज दो, मिलते ही दोगुने लौटा दूंगा।', signals: ['emotional_grooming', 'manufactured_urgency'], likely_next_step: 'पैसे लेने के बाद दूसरा संकट या मेडिकल बिल बताया जाएगा।', recommended_intervention: 'कभी भी अनजान ऑनलाइन मित्र को आपातकालीन पैसे न भेजें।', split: 'dev' },
      { source_type: 'user_report', channel: 'dating_app', language: 'en', stage_no: 0, text: 'I talked to an overseas engineer on a matrimony site for 3 weeks. He said he sent a gold gift parcel and a courier agent made me pay Rs. 45,000 in fake customs fees.', signals: ['emotional_grooming', 'fake_gift_customs'], likely_next_step: 'Fake customs may threaten police action for unclaimed parcel.', recommended_intervention: 'Stop all payments, block both numbers, and report at 1930 and cybercrime.gov.in.', split: 'train' },
      { source_type: 'user_report', channel: 'whatsapp', language: 'hinglish', stage_no: 0, text: 'Matrimony app par mile ek ladke ne gift box bhejne ka bolkar courier wale se call karwaya aur customs duty ke naam par Rs. 32,000 le liye.', signals: ['fake_gift_customs', 'emotional_grooming'], likely_next_step: 'Scammer asks for further anti-laundering fine.', recommended_intervention: 'Turant baat band karein aur 1930 par report darj karein.', split: 'held_out_synthetic' }
    ]
  },

  11: {
    slug: 'remote-access-support-scam',
    aliases: ['AnyDesk / TeamViewer Bank Scam', 'Screen-Sharing KYC Fraud', 'QuickSupport Accessibility Hijack'],
    category: 'remote_access_tech_fraud',
    taxonomy: { domain: 'malware_remote', vector: 'app_install', fraud_type: 'remote_desktop_credential_drain', impersonated_entity_type: 'bank' },
    risk_level: 'critical',
    severity: { financial_impact: 'high', identity_risk: 'high', urgency_pressure: 'high', target_vulnerability: ['senior_citizens', 'ordinary_citizens', 'small_business_owners'] },
    summary: 'Impostors posing as bank, telecom, or tech support persuade victims to install AnyDesk, TeamViewer, QuickSupport, or RustDesk and share the 9-digit code to hijack banking apps and OTPs.',
    boundaries: {
      includes: ['Phone or chat support demanding AnyDesk/TeamViewer/RustDesk/QuickSupport installation or accessibility permission', 'Screen-sharing requests during KYC, refund, or tech-issue calls'],
      excludes: ['Fake customer-care search listings before remote-app request (SNP-001)', 'Malicious trojan APKs disguised as e-challan/wedding cards without remote-support app naming (SNP-068/069)'],
      closest_confusable_scam_ids: [1, 2, 68]
    },
    actor_profile: 'Social-engineering call centers abusing legitimate remote-administration tools on Android and desktop.',
    typical_targets: ['senior_citizens', 'bank_customers', 'merchant_owners'],
    typical_channels: ['phone_call', 'whatsapp', 'fake_website', 'browser_popup'],
    scammer_goal: 'Watch or control the victim screen to capture banking credentials, read incoming OTPs, and authorize transfers.',
    what_they_steal: ['device_control', 'passwords', 'otp_and_authentication_codes', 'personal_files', 'logged_in_banking_access'],
    artifacts_requested: ['anydesk_9_digit_code', 'accessibility_permission', 'screen_share_grant', 'upi_or_netbanking_login'],
    tactic_tags: ['remote_access_abuse', 'brand_impersonation', 'otp_theft', 'manufactured_urgency', 'accessibility_permission_abuse'],
    psychological_triggers: ['technical_helplessness', 'authority_trust', 'urgency', 'fear_of_account_block'],
    red_flags: [
      { signal: 'Asks to install AnyDesk, TeamViewer QuickSupport, RustDesk, or ScreenShare from Play Store or an APK link', tactic_tag: 'remote_access_abuse', weight: 0.97, note: 'No bank, UPI app, or telecom operator ever uses remote-access apps for customer KYC or refunds.' },
      { signal: 'Asks you to read out the 9-digit session ID or enable Accessibility permissions', tactic_tag: 'accessibility_permission_abuse', weight: 0.96, note: 'Sharing the 9-digit code hands over view/control of your phone.' },
      { signal: 'Directs you to open your banking/UPI app or enter a password while screen sharing is active', tactic_tag: 'otp_theft', weight: 0.98, note: 'Attackers read OTPs and passwords directly from your screen.' },
      { signal: 'Triggers a browser popup warning your device is infected and showing a support number', tactic_tag: 'manufactured_urgency', weight: 0.89, note: 'Fake virus popups push callers to remote-support scams.' }
    ],
    keywords_extra: {
      en: ['install teamviewer', 'grant screen share', 'bank kyc remote', 'tech support popup'],
      hinglish: ['anydesk download karo', '9 digit code batao', 'screen share kyc', 'quicksupport install', 'accessibility on karo', 'mobile hang tech support'],
      hi: ['एनीडेस्क स्क्रीन शेयर स्कैम', '9 अंकों का कोड बताएं', 'रिमोट एक्सेस ठगी', 'क्विकसपोर्ट ऐप इंस्टॉल', 'बैंक केवाईसी स्क्रीन शेयर', 'एक्सेसिबिलिटी अनुमति फ्रॉड']
    },
    benign_lookalikes: [
      'Your verified corporate IT helpdesk using an internal MDM ticket tool you initiated inside your workplace.',
      'Bank app update performed strictly via the official Google Play / Apple App Store listing without any support agent.'
    ],
    how_users_describe_it: [
      { lang: 'en', text: 'A caller pretending to be bank KYC support told me to install AnyDesk and read the 9-digit code, then opened my UPI app and drained my account.' },
      { lang: 'hinglish', text: 'KYC update ke liye phone aaya aur Play Store se AnyDesk install karwa kar 9-digit number pucha, fir mere samne paise transfer ho gaye.' },
      { lang: 'hi', text: 'बैंक केवाईसी अपडेट करने के नाम पर मुझसे एनीडेस्क ऐप डाउनलोड करवाई और 9 अंकों का कोड पूछकर खाते से पैसे निकाल लिए।' }
    ],
    stage_flow: [
      { stage_no: 1, stage_name: 'KYC / Virus / Refund Support Pretext', kill_chain_phase: 'lure', scammer_action: 'Contacts victim claiming account freeze, pending KYC, or browser malware requiring technician help.', example_phrase: 'Your bank KYC is suspended; our technician will fix it remotely in 2 minutes.', observable_cues: ['brand_impersonation', 'manufactured_urgency'], user_intervention: 'Hang up and check your bank account inside the official app.', escalation_risk: 'medium' },
      { stage_no: 2, stage_name: 'Remote-Support App Installation', kill_chain_phase: 'hook', scammer_action: 'Guides victim to install AnyDesk, QuickSupport, or RustDesk (or download an APK).', example_phrase: 'Open Play Store, install AnyDesk, or download from hxxps://support-patch[.]example/app.apk.', observable_cues: ['remote_access_abuse', 'apk_download'], user_intervention: 'Stop immediately; never install remote-control apps for support callers.', escalation_risk: 'high' },
      { stage_no: 3, stage_name: '9-Digit Code & Accessibility Grant', kill_chain_phase: 'exploitation', scammer_action: 'Obtains session ID and talks victim into tapping Allow / Accessibility permissions.', example_phrase: 'Read out the 9-digit address on your screen and click Allow on accessibility.', observable_cues: ['accessibility_permission_abuse', 'remote_access_abuse'], user_intervention: 'Turn off mobile data/Wi-Fi immediately and uninstall the app.', escalation_risk: 'critical' },
      { stage_no: 4, stage_name: 'Guided Banking App & OTP Capture', kill_chain_phase: 'escalation', scammer_action: 'Instructs victim to enter netbanking/UPI PIN or silently reads incoming SMS OTP notifications.', example_phrase: 'Now open your banking app and send Rs. 1 to verify.desk@ybl so our server syncs.', observable_cues: ['otp_theft', 'payment_inversion'], user_intervention: 'Close the banking app and disconnect internet immediately.', escalation_risk: 'critical' },
      { stage_no: 5, stage_name: 'Black-Screen / Unauthorized Drain', kill_chain_phase: 'monetisation', scammer_action: 'Uses accessibility overlay or screen control to drain accounts while blanking or distracting the screen.', example_phrase: 'Screen black ho gayi hai sir, server updating—please wait 5 minutes.', observable_cues: ['remote_access_abuse'], user_intervention: 'Force-restart phone, uninstall app, freeze bank accounts, and call 1930.', escalation_risk: 'critical' }
    ],
    related_scam_ids: [
      { scam_id: 1, snp_id: 'SNP-001', relation: 'escalation_neighbor' },
      { scam_id: 2, snp_id: 'SNP-002', relation: 'escalation_neighbor' },
      { scam_id: 68, snp_id: 'SNP-068', relation: 'shared_channel_mechanism' }
    ],
    likely_next_scam_ids: [59, 68, 45],
    legacy_overrides: [
      {
        source_type: 'scammer_call_script',
        channel: 'phone_call',
        language: 'en',
        stage_no: 2,
        text: 'To update your bank KYC / unblock your account from our server, go to Play Store, install AnyDesk / TeamViewer QuickSupport, and read out the 9-digit address on your screen or call 98xxxxxx55.',
        signals: ['remote_access_abuse', 'brand_impersonation'],
        likely_next_step: 'Attacker will ask for accessibility permissions and tell you to open your bank app.',
        recommended_intervention: 'Hang up immediately; no bank uses AnyDesk or QuickSupport for KYC.',
        split: 'train',
        legacy_source_channel: 'Phone Call'
      },
      {
        source_type: 'scammer_message',
        channel: 'fake_website',
        language: 'en',
        stage_no: 3,
        text: 'Our automated system cannot process your refund remotely. Please grant screen-sharing permission at hxxps://remote-help[.]example/connect so our technician can guide your banking app.',
        signals: ['remote_access_abuse', 'suspicious_link', 'fake_refund_lure'],
        likely_next_step: 'Attacker views banking credentials and OTPs on screen.',
        recommended_intervention: 'Close the webpage immediately and verify refunds only in the official app.',
        split: 'train',
        legacy_source_channel: 'Chat Support'
      }
    ],
    extra_samples: [
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', stage_no: 3, text: 'Sir aapke Play Store se RustDesk install ho gaya? Ab screen par jo 9-digit code dikh raha hai wo bataiye aur accessibility permission allow kar dijiye.', signals: ['remote_access_abuse', 'accessibility_permission_abuse'], likely_next_step: 'Scammer takes live control of the phone.', recommended_intervention: 'Turant internet band karein aur AnyDesk/RustDesk uninstall karein.', split: 'train' },
      { source_type: 'scammer_message', channel: 'browser_popup', language: 'en', stage_no: 1, text: 'CRITICAL SECURITY ALERT: Your Windows/Android device is compromised! Do not restart. Call Microsoft/Bank Support 1800-XXX-XXXX immediately for remote cleanup.', signals: ['manufactured_urgency', 'brand_impersonation'], likely_next_step: 'Support agent instructs victim to install remote-access tool.', recommended_intervention: 'Close the browser tab; popups warning of infection with toll-free numbers are fake.', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'whatsapp', language: 'hi', stage_no: 4, text: 'सर स्क्रीन शेयर चालू रखें और अब अपना यूपीआई ऐप खोलकर पिन डालें ताकि हमारे सर्वर पर आपका केवाईसी सिंक हो जाए।', signals: ['remote_access_abuse', 'otp_theft'], likely_next_step: 'ठग स्क्रीन देखकर पिन और ओटीपी चुरा लेगा।', recommended_intervention: 'स्क्रीन शेयरिंग के दौरान कभी बैंकिंग या यूपीआई ऐप न खोलें।', split: 'train' },
      { source_type: 'scammer_message', channel: 'sms', language: 'hi', stage_no: 2, text: 'बैंक सूचना: आपका खाता निलंबित होने से बचाने के लिए hxxps://kyc-remote[.]example/support.apk डाउनलोड करें और 98xxxxxx14 पर कोड साझा करें।', signals: ['apk_download', 'suspicious_link', 'remote_access_abuse'], likely_next_step: 'एपीके या रिमोट कंट्रोल से खाता खाली किया जाएगा।', recommended_intervention: 'किसी भी एपीके लिंक को डाउनलोड न करें; सीधे बैंक शाखा जाएं।', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', stage_no: 5, text: 'Sir phone screen black isliye hui hai kyunki server KYC update kar raha hai—5 minute phone mat chhedna, OTP auto-verify ho raha hai.', signals: ['remote_access_abuse', 'otp_theft'], likely_next_step: 'Account is being drained in the background.', recommended_intervention: 'Turant phone switch off ya flight mode par daalein, SIM nikaalein, aur 1930 par call karein.', split: 'held_out_synthetic' },
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', stage_no: 4, text: 'Refund verify karne ke liye screen share par Rs. 1 verify.support@okaxis par bhejo taaki humara technician transaction ID dekh sake.', signals: ['remote_access_abuse', 'payment_inversion'], likely_next_step: 'Attacker observes PIN and repeats higher-value transfers.', recommended_intervention: 'Screen sharing band karein aur kisi ko UPI PIN na dikhayein.', split: 'dev' },
      { source_type: 'user_report', channel: 'phone_call', language: 'en', stage_no: 0, text: 'A caller pretending to fix my SIM KYC asked me to install TeamViewer QuickSupport and enable accessibility. Minutes later my screen went blank and Rs. 62,000 was debited.', signals: ['remote_access_abuse', 'accessibility_permission_abuse'], likely_next_step: 'Attacker may also access saved passwords or email.', recommended_intervention: 'Put phone in Airplane mode, uninstall the app, reset passwords, freeze bank accounts, and call 1930.', split: 'train' },
      { source_type: 'user_report', channel: 'whatsapp', language: 'hi', stage_no: 0, text: 'बैंक कस्टमर केयर बनकर कॉल आया और एनीडेस्क डाउनलोड कराकर कोड ले लिया, फिर मेरे फोन से खुद ही ₹45,000 ट्रांसफर कर लिए।', signals: ['remote_access_abuse', 'brand_impersonation'], likely_next_step: 'बैंक व ईमेल पासवर्ड भी खतरे में हो सकते हैं।', recommended_intervention: 'एनीडेस्क तुरंत हटाएं, पासवर्ड बदलें, बैंक खाता ब्लॉक कराएं और 1930 पर कॉल करें।', split: 'train' }
    ]
  },

  12: {
    slug: 'business-email-compromise-invoice-redirection',
    aliases: ['BEC Vendor Payment Fraud', 'Spoofed Supplier Bank Change', 'GST Invoice Redirection Scam'],
    category: 'business_email_invoice_fraud',
    taxonomy: { domain: 'financial', vector: 'web_phishing', fraud_type: 'bec_invoice_redirection', impersonated_entity_type: 'employer' },
    risk_level: 'critical',
    severity: { financial_impact: 'high', identity_risk: 'medium', urgency_pressure: 'high', target_vulnerability: ['finance_teams', 'msme_owners', 'accountants'] },
    summary: 'Attackers spoof or compromise vendor/executive email threads to claim a bank audit or GST update, redirecting NEFT/RTGS/UPI invoice settlements into fraudulent accounts.',
    boundaries: {
      includes: ['Lookalike supplier emails requesting beneficiary bank account changes', 'Compromised vendor threads attaching modified PDF invoices with urgent RTGS/NEFT cutoff pressure'],
      excludes: ['Voice-cloned executive calls without email/invoice thread manipulation (SNP-014)', 'Personal job/consumer phishing emails (SNP-004)'],
      closest_confusable_scam_ids: [14, 59]
    },
    actor_profile: 'B2B cybercrime groups compromising SME mailboxes or registering 1-character lookalike domains.',
    typical_targets: ['accounts_payable_staff', 'indian_msmes', 'chartered_accountants', 'procurement_managers'],
    typical_channels: ['email', 'whatsapp', 'phone_call'],
    scammer_goal: 'Divert high-value B2B invoice payments (INR/USD) to mule corporate or personal accounts.',
    what_they_steal: ['business_payments_neft_rtgs', 'supplier_relationships', 'confidential_invoices', 'employee_credentials', 'commercial_data'],
    artifacts_requested: ['beneficiary_bank_change', 'urgent_rtgs_utr_receipt', 'gst_ledger_files'],
    tactic_tags: ['lookalike_domain', 'out_of_band_bypass', 'manufactured_urgency', 'brand_impersonation', 'credential_harvest'],
    psychological_triggers: ['routine_compliance', 'deadline_pressure', 'authority_deference'],
    red_flags: [
      { signal: 'Supplier claims primary bank account is under audit/freeze and sends a new NEFT/RTGS beneficiary account', tactic_tag: 'out_of_band_bypass', weight: 0.95, note: 'Always verify vendor bank account changes via a pre-saved phone number.' },
      { signal: 'Sender or Reply-To domain differs by one character (e.g., @vend0r-india[.]example vs @vendor-india.in)', tactic_tag: 'lookalike_domain', weight: 0.96, note: 'Inspect full email headers and Reply-To fields carefully.' },
      { signal: 'Pressures accounts team to remit before a 3 PM RTGS cutoff or GST filing deadline without phone callback', tactic_tag: 'manufactured_urgency', weight: 0.90, note: 'Cutoff pressure is used to skip dual-authorization.' },
      { signal: 'Follows up on WhatsApp from a new number asking for UTR screenshot immediately', tactic_tag: 'out_of_band_bypass', weight: 0.88, note: 'Confirm directly with your known vendor POC.' }
    ],
    keywords_extra: {
      en: ['neft rtgs updated bank', 'reply to spoof', 'gst invoice redirection', 'cutoff before 3 pm'],
      hinglish: ['vendor bank account change', 'audit chal raha hai neft', 'naya beneficiary add karo', 'invoice payment redirect', 'utr screenshot bhejo', 'lookalike email vendor'],
      hi: ['बिजनेस ईमेल फ्रॉड', 'वेंडर बैंक खाता बदलाव', 'नकली इनवॉइस भुगतान', 'ऑडिट के नाम पर नया खाता', 'आरटीजीएस एनईएफटी धोखाधड़ी', 'मिलता-जुलता डोमेन ईमेल']
    },
    benign_lookalikes: [
      'Vendor bank change accompanied by signed board resolution, cancelled cheque, and confirmed verbally via your pre-existing saved vendor phone number.',
      'Routine invoice reminder referencing the exact pre-registered beneficiary account already in your ERP.'
    ],
    how_users_describe_it: [
      { lang: 'en', text: 'An email that looked just like our regular supplier asked us to transfer Rs. 4,50,000 for Invoice #INV-4092 to an updated bank account due to an audit.' },
      { lang: 'hinglish', text: 'Hamare vendor ke naam se milta-julta email aaya ki purana account audit mein hai, naye account mein Rs. 3,20,000 RTGS kar do.' },
      { lang: 'hi', text: 'हमारे नियमित सप्लायर जैसे ईमेल से इनवॉइस का ₹4,50,000 नए बैंक खाते में भेजने को कहा गया, बाद में पता चला वह ईमेल नकली था।' }
    ],
    stage_flow: [
      { stage_no: 1, stage_name: 'Mailbox Compromise / Lookalike Setup', kill_chain_phase: 'recon', scammer_action: 'Registers a one-letter typo domain or monitors a compromised supplier inbox for active invoices.', example_phrase: 'Spoofed thread from accounts@suppl1er-india.example mirroring real PO numbers.', observable_cues: ['lookalike_domain'], user_intervention: 'Verify exact domain spelling and Reply-To address.', escalation_risk: 'medium' },
      { stage_no: 2, stage_name: 'Bank Audit / Account Freeze Pretext', kill_chain_phase: 'pretext', scammer_action: 'Replies to an active invoice thread claiming the old bank account is under audit or RBI/GST hold.', example_phrase: 'Our primary HDFC account is under statutory audit; kindly remit Rs. 4,50,000 to our new beneficiary.', observable_cues: ['out_of_band_bypass', 'brand_impersonation'], user_intervention: 'Flag any sudden beneficiary bank-account change for dual verification.', escalation_risk: 'high' },
      { stage_no: 3, stage_name: 'RTGS Cutoff & UTR Pressure', kill_chain_phase: 'exploitation', scammer_action: 'Pushes for immediate transfer before bank cutoff and asks for UTR confirmation.', example_phrase: 'Please settle Invoice #INV-4092 before 3 PM RTGS cutoff and view portal hxxps://vendor-remit[.]example/inv.', observable_cues: ['manufactured_urgency', 'suspicious_link'], user_intervention: 'Call the vendor finance head on their previously saved phone number before paying.', escalation_risk: 'critical' },
      { stage_no: 4, stage_name: 'Fund Diversion & Discovery', kill_chain_phase: 'monetisation', scammer_action: 'Receives diverted NEFT/RTGS/UPI funds and rapidly layers them out before the real vendor follows up.', example_phrase: 'Real vendor calls days later asking why Invoice #INV-4092 remains unpaid.', observable_cues: ['out_of_band_bypass'], user_intervention: 'Alert both banks immediately for recall/freeze and file at 1930 & cybercrime.gov.in.', escalation_risk: 'critical' }
    ],
    related_scam_ids: [
      { scam_id: 14, snp_id: 'SNP-014', relation: 'impersonation_sibling' },
      { scam_id: 59, snp_id: 'SNP-059', relation: 'shared_channel_mechanism' }
    ],
    likely_next_scam_ids: [14, 59, 45],
    legacy_overrides: [
      {
        source_type: 'scammer_message',
        channel: 'email',
        language: 'en',
        stage_no: 2,
        text: 'Hi Accounts Team, Please note our primary bank account is undergoing a GST audit. Kindly remit the pending Invoice #INV-4092 payment of Rs. 4,50,000 to our updated beneficiary account or verify at hxxps://vendor-audit[.]example/bank today.',
        signals: ['out_of_band_bypass', 'lookalike_domain', 'suspicious_link'],
        likely_next_step: 'Accounts staff adds fraudulent beneficiary and initiates NEFT/RTGS.',
        recommended_intervention: 'Call your known supplier contact on their pre-saved phone number before changing bank details.',
        split: 'train',
        legacy_source_channel: 'Business Email'
      },
      {
        source_type: 'scammer_message',
        channel: 'email',
        language: 'en',
        stage_no: 3,
        text: 'Following up on the attached vendor statement from accounts@suppl1er.example—please process the RTGS/wire transfer of Rs. 2,80,000 before 3 PM cutoff and send UTR to 98xxxxxx40.',
        signals: ['manufactured_urgency', 'lookalike_domain', 'out_of_band_bypass'],
        likely_next_step: 'Funds are diverted to a mule corporate account.',
        recommended_intervention: 'Check Reply-To headers and enforce dual-person out-of-band phone verification.',
        split: 'train',
        legacy_source_channel: 'Reply-To Spoof Email'
      }
    ],
    extra_samples: [
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', stage_no: 3, text: 'Sir GST audit ki wajah se hamara purana current account hold hai. Invoice #INV-8812 ka Rs. 1,95,000 aaj naye beneficiary ya vendor.pay@okicici par bhej kar UTR share karein.', signals: ['out_of_band_bypass', 'manufactured_urgency'], likely_next_step: 'Money reaches scammer account and cannot be easily reversed.', recommended_intervention: 'Vendor ke registered landline par call karke confirm kiye bina naye account mein payment na karein.', split: 'train' },
      { source_type: 'scammer_message', channel: 'email', language: 'hi', stage_no: 2, text: 'प्रिय लेखा विभाग, हमारे बैंक खाते में केवाईसी अपडेट चल रहा है। कृपया लंबित बिल ₹3,40,000 नीचे दिए नए खाते में भेजें और hxxps://gst-remit[.]example/utr पर रसीद अपलोड करें।', signals: ['out_of_band_bypass', 'suspicious_link', 'lookalike_domain'], likely_next_step: 'कंपनी का पैसा फर्जी खाते में चला जाएगा।', recommended_intervention: 'ईमेल में बदले गए बैंक विवरण पर भरोसा न करें; पुराने फोन नंबर से पुष्टि करें।', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', stage_no: 3, text: 'Hello accounts team, main Sharma Enterprises ka manager bol raha hoon. Maine naya bank letter email kiya hai, please 2 baje ke RTGS batch mein clear karwa dein.', signals: ['out_of_band_bypass', 'manufactured_urgency', 'brand_impersonation'], likely_next_step: 'Bypass of internal verification control.', recommended_intervention: 'Known ERP phone directory se original vendor owner ko callback karein.', split: 'train' },
      { source_type: 'scammer_message', channel: 'email', language: 'hi', stage_no: 1, text: 'अटैच्ड संशोधित इनवॉइस #PO-7741 देखें। कृपया पुराने आईएफएससी की जगह नया खाता जोड़कर ₹2,10,000 आज शाम 4 बजे से पहले ट्रांसफर करें।', signals: ['lookalike_domain', 'manufactured_urgency'], likely_next_step: 'खाता विभाग बिना जांच के भुगतान कर सकता है।', recommended_intervention: 'सेंडर ईमेल एड्रेस के हर अक्षर और रिप्लाई-टू एड्रेस की जांच करें।', split: 'train' },
      { source_type: 'scammer_message', channel: 'email', language: 'en', stage_no: 2, text: 'Kindly update our MSME vendor remittance details in your Tally/ERP before Friday settlement; click hxxps://erp-vendor-update[.]example/form to download the new cancelled cheque.', signals: ['suspicious_link', 'credential_harvest', 'out_of_band_bypass'], likely_next_step: 'Phishing link may also steal Microsoft 365/email credentials.', recommended_intervention: 'Do not enter email credentials on external vendor links; verify via known phone.', split: 'held_out_synthetic' },
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', stage_no: 4, text: 'पहला ₹95,000 आरटीजीएस प्राप्त हो गया है—कृपया ऑडिट पूरा होने तक पुराने सप्लायर नंबर पर कॉल न करें और शेष ₹1,15,000 भी इसी नए खाते में भेज दें।', signals: ['manufactured_urgency', 'out_of_band_bypass', 'secrecy_isolation'], likely_next_step: 'पूरा भुगतान फर्जी खाते में जाने के बाद ठग संपर्क बंद कर देगा।', recommended_intervention: 'तुरंत रुकें, पुराने सप्लायर नंबर पर कॉल करें और बैंक व 1930 को सूचित करें।', split: 'dev' },
      { source_type: 'user_report', channel: 'email', language: 'en', stage_no: 0, text: 'Our accounts team received a spoofed email from our regular vendor domain changing one letter, and transferred Rs. 4,50,000 via RTGS before realizing the real vendor never changed banks.', signals: ['lookalike_domain', 'out_of_band_bypass'], likely_next_step: 'Funds are rapidly moved through mule corporate accounts.', recommended_intervention: 'Call bank fraud desk immediately for RTGS recall/freeze, report on 1930, and audit email logins.', split: 'train' },
      { source_type: 'user_report', channel: 'whatsapp', language: 'hinglish', stage_no: 0, text: 'Supplier ke naam se fake email aur WhatsApp aaya ki bank account audit mein hai, humne Rs. 2,80,000 naye account mein NEFT kar diye.', signals: ['out_of_band_bypass', 'lookalike_domain'], likely_next_step: 'Real supplier still demands payment for the unpaid invoice.', recommended_intervention: 'Turant bank ko RTGS/NEFT freeze karne ko kahein aur 1930 / cybercrime.gov.in par report karein.', split: 'held_out_synthetic' }
    ]
  },

  13: {
    slug: 'cloned-family-member-voice-scam',
    aliases: ['AI Kidnap / Accident Voice Call', 'Fake Relative Emergency UPI Scam', 'Awaz Clone Karke Dhoka'],
    category: 'ai_voice_deepfake_impersonation',
    taxonomy: { domain: 'impersonation', vector: 'voice_call', fraud_type: 'ai_voice_family_emergency', impersonated_entity_type: 'none' },
    risk_level: 'critical',
    severity: { financial_impact: 'high', identity_risk: 'medium', urgency_pressure: 'high', target_vulnerability: ['parents', 'senior_citizens', 'families'] },
    summary: 'Scammers use AI voice cloning or panic-masked voices from unknown numbers to imitate a relative in an accident or police detention, demanding secret instant UPI transfers.',
    boundaries: {
      includes: ['Cloned/mimicked child or relative voice claiming accident, arrest, or lost phone and demanding urgent UPI/bank payment', 'Two-actor calls with a crying relative voice followed by a fake lawyer or inspector'],
      excludes: ['Boss/executive corporate voice cloning (SNP-014)', 'Live video-call face swaps (SNP-015)'],
      closest_confusable_scam_ids: [14, 15, 7]
    },
    actor_profile: 'Fraudsters harvesting short voice clips from Instagram/WhatsApp/voicemail to synthesize panicked family calls.',
    typical_targets: ['parents', 'grandparents', 'senior_citizens'],
    typical_channels: ['phone_call', 'whatsapp', 'sms'],
    scammer_goal: 'Use emotional shock and secrecy to force instant UPI transfers before the victim verifies with the real relative.',
    what_they_steal: ['emergency_upi_transfers', 'private_family_information', 'identity_details', 'family_contact_numbers'],
    artifacts_requested: ['instant_upi_to_stranger', 'secrecy_promise', 'additional_bail_or_hospital_fees'],
    tactic_tags: ['voice_cloning_pretext', 'manufactured_urgency', 'secrecy_isolation', 'fear_of_harm', 'emotional_grooming'],
    psychological_triggers: ['parental_panic', 'fear_for_loved_one', 'urgency', 'secrecy_obedience'],
    red_flags: [
      { signal: 'Caller sounds like your child or relative in panic from an unknown number claiming an accident or arrest', tactic_tag: 'voice_cloning_pretext', weight: 0.94, note: 'A familiar voice over an unknown number is not reliable proof of identity.' },
      { signal: 'Asks you NOT to tell other family members or hang up while transferring money', tactic_tag: 'secrecy_isolation', weight: 0.96, note: 'Secrecy prevents you from checking with the real relative.' },
      { signal: 'Demands instant UPI transfer to a stranger "lawyer," "friend," or "hospital agent" number', tactic_tag: 'manufactured_urgency', weight: 0.95, note: 'Hang up and call the relative on their saved number.' },
      { signal: 'Hands the phone to a second voice claiming to be police or a doctor demanding bail/deposit', tactic_tag: 'authority_impersonation', weight: 0.92, note: 'Two-actor panic scripts are common with voice-cloning calls.' }
    ],
    keywords_extra: {
      en: ['voice sounded like son', 'stranger phone accident', 'pay lawyer upi', 'hospital emergency transfer', 'kidnap voice call'],
      hinglish: ['bete ki awaz nakli', 'accident ho gaya paise bhejo', 'kisi ko mat batana', 'unknown number se awaz', 'police ne pakad liya', 'dost ke upi par bhejo'],
      hi: ['आवाज क्लोन करके ठगी', 'रिश्तेदार की नकली आवाज', 'एक्सीडेंट के नाम पर पैसे', 'अनजान नंबर से इमरजेंसी कॉल', 'पुलिस से छुड़ाने को यूपीआई', 'परिवार से छुपाने की शर्त']
    },
    benign_lookalikes: [
      'A genuine relative calling from their saved contact number or answering when you call them back directly on their saved number.',
      'A verifiable family member answering your pre-agreed family safe-word or personal question.'
    ],
    how_users_describe_it: [
      { lang: 'en', text: 'I got a call from an unknown number that sounded just like my son crying that he was in a car accident and needed Rs. 50,000 sent to a lawyer UPI.' },
      { lang: 'hinglish', text: 'Anjaan number se mere bete jaisi awaz mein call aaya ki accident ho gaya aur police ne roka hai, kisi ko bataye bina Rs. 50,000 bhejo.' },
      { lang: 'hi', text: 'अनजान नंबर से बिल्कुल मेरे बेटे जैसी आवाज में फोन आया कि एक्सीडेंट हो गया है और बिना किसी को बताए तुरंत ₹50,000 यूपीआई पर भेज दो।' }
    ],
    stage_flow: [
      { stage_no: 1, stage_name: 'Unknown-Number Distress Call', kill_chain_phase: 'lure', scammer_action: 'Calls from an unfamiliar number using a cloned/crying voice claiming a lost phone or accident.', example_phrase: 'Mom/Dad, I am calling from a stranger phone—I was in an accident!', observable_cues: ['voice_cloning_pretext', 'fear_of_harm'], user_intervention: 'Stay calm; note the unknown number and plan a callback.', escalation_risk: 'high' },
      { stage_no: 2, stage_name: 'Secrecy & Stay-on-Line Pressure', kill_chain_phase: 'hook', scammer_action: 'Forbids calling the relative real number or alerting other family members.', example_phrase: 'Please do not tell Dad or call my old phone, it is broken/seized.', observable_cues: ['secrecy_isolation', 'manufactured_urgency'], user_intervention: 'Hang up immediately and call your relative saved number directly.', escalation_risk: 'critical' },
      { stage_no: 3, stage_name: 'Third-Party UPI Transfer Demand', kill_chain_phase: 'exploitation', scammer_action: 'Hands phone to a fake lawyer/friend or sends a WhatsApp UPI ID for immediate bail/treatment.', example_phrase: 'Transfer Rs. 50,000 to advocate.help@okaxis or check hxxps://bail-pay[.]example/case now.', observable_cues: ['manufactured_urgency', 'suspicious_link'], user_intervention: 'Ask a family safe-word or verify via saved number before sending anything.', escalation_risk: 'critical' },
      { stage_no: 4, stage_name: 'Repeat Settlement Demands', kill_chain_phase: 'monetisation', scammer_action: 'Demands second/third transfers claiming hospital surgery or court bond.', example_phrase: 'Police want Rs. 40,000 more for compromise release within 15 minutes.', observable_cues: ['sunk_cost_trap', 'fear_of_harm'], user_intervention: 'Stop immediately, verify with family, and call 1930 if money was sent.', escalation_risk: 'critical' }
    ],
    related_scam_ids: [
      { scam_id: 14, snp_id: 'SNP-014', relation: 'impersonation_sibling' },
      { scam_id: 15, snp_id: 'SNP-015', relation: 'shared_channel_mechanism' },
      { scam_id: 7, snp_id: 'SNP-007', relation: 'shared_pretext' }
    ],
    likely_next_scam_ids: [15, 7, 45],
    legacy_overrides: [
      {
        source_type: 'scammer_call_script',
        channel: 'phone_call',
        language: 'en',
        stage_no: 3,
        text: 'Mom/Dad, I am calling from a stranger phone 98xxxxxx15—I was in a car accident and police are holding me! Please do not tell anyone, just transfer Rs. 50,000 to lawyer.aid@ybl right now.',
        signals: ['voice_cloning_pretext', 'secrecy_isolation', 'manufactured_urgency'],
        likely_next_step: 'Fake lawyer or officer will take over and demand a second settlement amount.',
        recommended_intervention: 'Hang up and call your child/relative on their saved number immediately.',
        split: 'train',
        legacy_source_channel: 'Phone Call'
      },
      {
        source_type: 'scammer_message',
        channel: 'whatsapp',
        language: 'en',
        stage_no: 1,
        text: 'Hey, my phone fell in water and I am stuck at the station. Send Rs. 15,000 to my friend UPI help.friend@okaxis or via hxxps://urgent-send[.]example/pay urgently, I will call back once home.',
        signals: ['voice_cloning_pretext', 'manufactured_urgency', 'suspicious_link'],
        likely_next_step: 'If paid, scammer invents further hospital or FIR charges.',
        recommended_intervention: 'Verify via their saved number or ask a personal family safe-word question.',
        split: 'train',
        legacy_source_channel: 'WhatsApp Voice Note'
      }
    ],
    extra_samples: [
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', stage_no: 2, text: 'Papa main bol raha hoon, meri gaadi se takkar ho gayi aur police ne phone le liya hai. Ghar mein kisi ko batana mat, bas 98xxxxxx74 par Rs. 35,000 bhej do.', signals: ['voice_cloning_pretext', 'secrecy_isolation', 'fear_of_harm'], likely_next_step: 'Victim panics and transfers money without verifying.', recommended_intervention: 'Phone kaat kar bete ke saved number par turant call karein.', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'whatsapp', language: 'hi', stage_no: 1, text: 'मम्मी मैं दोस्त के नंबर से बोल रहा हूं, मेरा फोन टूट गया और मुझे थाने में बैठाया है। आवाज सुन लो, मैं सच में मुसीबत में हूं—तुरंत ₹25,000 भेज दो।', signals: ['voice_cloning_pretext', 'fear_of_harm', 'manufactured_urgency'], likely_next_step: 'नकली वकील या पुलिस वाला बात करके और पैसे मांगेगा।', recommended_intervention: 'पहले बेटे/रिश्तेदार के पुराने नंबर पर कॉल करके असलियत जांचें।', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', stage_no: 3, text: 'Hello uncle, main Inspector बोल raha hoon. Aapke bete ki awaz aapne sun li na? FIR rukwane ke liye abhi Rs. 45,000 bail.help@oksbi par UPI karein.', signals: ['authority_impersonation', 'voice_cloning_pretext', 'manufactured_urgency'], likely_next_step: 'Further demand for victim medical expenses.', recommended_intervention: 'Kisi bhi stranger UPI par bail paise nahi diye jaate; call kaatein.', split: 'train' },
      { source_type: 'scammer_message', channel: 'sms', language: 'hi', stage_no: 3, text: 'माँ मेरा एक्सीडेंट हो गया है, बोल नहीं पा रहा। प्लीज अभी ₹20,000 मेरे दोस्त के नंबर 91xxxxxx66 पर यूपीआई कर दो या hxxps://med-help[.]example/pay पर भेजो।', signals: ['fear_of_harm', 'manufactured_urgency', 'suspicious_link'], likely_next_step: 'ठग और पैसे मांगने के लिए अस्पताल खर्च का बहाना बनाएगा।', recommended_intervention: 'किसी के भी कहने पर बिना सत्यापन पैसे न भेजें।', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'en', stage_no: 4, text: 'The injured party is demanding another Rs. 40,000 for hospital admission or they will file an attempt-to-murder case—send it in 10 minutes!', signals: ['sunk_cost_trap', 'fear_of_harm', 'manufactured_urgency'], likely_next_step: 'Second large financial loss.', recommended_intervention: 'Hang up, verify your relative is safe, and call 1930 if you already paid.', split: 'held_out_synthetic' },
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', stage_no: 4, text: 'Bhaiya mera operation start hone wala hai, pehle Rs. 20,000 kam pad rahe hain—jaldi Rs. 30,000 aur bhej do warna doctor treat nahi karega.', signals: ['sunk_cost_trap', 'fear_of_harm'], likely_next_step: 'Repeated extraction until victim verifies.', recommended_intervention: 'Hospital ka naam confirm karein aur relative ke saved number par call karein.', split: 'dev' },
      { source_type: 'user_report', channel: 'phone_call', language: 'en', stage_no: 0, text: 'Someone used an AI clone of my daughter voice from an unknown number crying that she was arrested. I almost sent Rs. 40,000 before calling her real number and finding her in class.', signals: ['voice_cloning_pretext', 'secrecy_isolation'], likely_next_step: 'Caller may try other family contacts.', recommended_intervention: 'Always hang up and call back on the saved number; report the fraud number on Chakshu & 1930.', split: 'train' },
      { source_type: 'user_report', channel: 'whatsapp', language: 'hi', stage_no: 0, text: 'अज्ञात नंबर से बिल्कुल मेरे भाई की आवाज में कॉल आया कि पुलिस ने पकड़ लिया है। डरकर मैंने ₹25,000 भेज दिए, बाद में पता चला वह घर पर ही था।', signals: ['voice_cloning_pretext', 'fear_of_harm'], likely_next_step: 'ठग दोबारा पैसों के लिए कॉल कर सकता है।', recommended_intervention: 'तुरंत 1930 पर कॉल करें और cybercrime.gov.in पर यूपीआई ट्रांजैक्शन रिपोर्ट करें।', split: 'train' }
    ]
  },

  14: {
    slug: 'cloned-boss-executive-voice-scam',
    aliases: ['CEO Voice Fraud', 'MD/Director WhatsApp Audio Scam', 'Executive Approval Bypass Fraud'],
    category: 'ai_voice_deepfake_impersonation',
    taxonomy: { domain: 'impersonation', vector: 'voice_call', fraud_type: 'ai_voice_executive_fraud', impersonated_entity_type: 'employer' },
    risk_level: 'critical',
    severity: { financial_impact: 'high', identity_risk: 'high', urgency_pressure: 'high', target_vulnerability: ['finance_staff', 'executive_assistants', 'hr_and_it_teams'] },
    summary: 'Attackers clone a CEO, MD, or manager’s voice over calls or WhatsApp audio to bypass normal corporate approvals and rush employees into INR/UPI/RTGS transfers, gift vouchers, or data exports.',
    boundaries: {
      includes: ['AI-cloned executive voice calls/WhatsApp audio demanding confidential vendor payments, gift cards, or database exports', 'Board-meeting or travel excuses to bypass dual-approval'],
      excludes: ['Text-only spoofed supplier invoice emails (SNP-012)', 'Live deepfake video calls (SNP-015)'],
      closest_confusable_scam_ids: [12, 13, 15]
    },
    actor_profile: 'Corporate-targeting social engineers scraping executive speeches from webinars/YouTube to synthesize urgent audio instructions.',
    typical_targets: ['indian_finance_managers', 'executive_assistants', 'hr_leads', 'accounts_executives'],
    typical_channels: ['phone_call', 'whatsapp', 'email'],
    scammer_goal: 'Bypass dual-authorization controls to steal company funds, Amazon/Flipkart gift vouchers, or client databases.',
    what_they_steal: ['company_funds_neft_rtgs_upi', 'credentials', 'confidential_documents', 'customer_databases', 'gift_voucher_codes'],
    artifacts_requested: ['urgent_neft_or_upi', 'amazon_gift_cards', 'client_excel_export', 'bypass_erp_approval'],
    tactic_tags: ['voice_cloning_pretext', 'out_of_band_bypass', 'authority_impersonation', 'manufactured_urgency', 'secrecy_isolation'],
    psychological_triggers: ['fear_of_disappointing_boss', 'urgency', 'confidentiality_flattery', 'authority_compliance'],
    red_flags: [
      { signal: 'Senior executive calls or sends a WhatsApp voice note from a new/roaming number sounding slightly robotic or rushed', tactic_tag: 'voice_cloning_pretext', weight: 0.92, note: 'Verify executive requests via your internal directory or official Slack/Teams.' },
      { signal: 'Claims to be in a confidential board meeting or flight and insists you bypass normal ERP/PO approval', tactic_tag: 'out_of_band_bypass', weight: 0.96, note: 'Genuine emergencies still follow dual-authorization controls.' },
      { signal: 'Demands strict secrecy ("keep this between us until Monday") while asking for an urgent INR/RTGS transfer or gift vouchers', tactic_tag: 'secrecy_isolation', weight: 0.95, note: 'Secrecy combined with payment bypass is a major BEC/vishing indicator.' },
      { signal: 'Asks to email or WhatsApp client databases or payroll sheets to an external consultant address', tactic_tag: 'credential_harvest', weight: 0.91, note: 'Never export sensitive data based on voice-only requests.' }
    ],
    keywords_extra: {
      en: ['confidential board meeting', 'export client database', 'urgent vendor rtgs', 'new roaming number boss'],
      hinglish: ['boss ki awaz call', 'md sir urgent payment', 'meeting mein hoon neft karo', 'kisi ko mat batana office', 'amazon gift voucher boss', 'approval bypass payment'],
      hi: ['बॉस की नकली आवाज स्कैम', 'सीईओ वॉइस फ्रॉड', 'गोपनीय मीटिंग का बहाना', 'तुरंत आरटीजीएस भुगतान निर्देश', 'ऑफिस अप्रूवल बायपास', 'कंपनी डेटा एक्सपोर्ट ठगी']
    },
    benign_lookalikes: [
      'A manager calling from their verified corporate number directing you to submit a standard invoice through the ERP approval workflow.',
      'In-person or authenticated corporate video/Slack confirmation following standard dual-signoff.'
    ],
    how_users_describe_it: [
      { lang: 'en', text: 'I got a WhatsApp voice note that sounded exactly like our MD saying he was in a board meeting and needed Rs. 1,80,000 sent urgently without telling accounts.' },
      { lang: 'hinglish', text: 'Boss ki awaz mein WhatsApp audio aaya ki meeting mein hoon, Rs. 75,000 ke gift vouchers ya urgent vendor payment bina approval bhej do.' },
      { lang: 'hi', text: 'हमारे डायरेक्टर जैसी आवाज में व्हाट्सएप ऑडियो आया कि बोर्ड मीटिंग में हूं और गोपनीय डील के लिए तुरंत ₹1,50,000 ट्रांसफर कर दो।' }
    ],
    stage_flow: [
      { stage_no: 1, stage_name: 'New-Number / Roaming Executive Contact', kill_chain_phase: 'lure', scammer_action: 'Contacts employee from a new WhatsApp/phone number claiming to be travelling or in a closed meeting.', example_phrase: 'Hi, I am using my temporary roaming number 98xxxxxx88 while travelling.', observable_cues: ['authority_impersonation', 'out_of_band_bypass'], user_intervention: 'Check the executive real corporate number or internal chat.', escalation_risk: 'medium' },
      { stage_no: 2, stage_name: 'Cloned Voice Authority & Secrecy', kill_chain_phase: 'hook', scammer_action: 'Plays synthesized executive voice stressing confidential acquisition or urgent client deal.', example_phrase: 'Keep this strictly between us until Monday—I cannot email right now.', observable_cues: ['voice_cloning_pretext', 'secrecy_isolation'], user_intervention: 'Never accept secrecy overrides on financial or data policies.', escalation_risk: 'high' },
      { stage_no: 3, stage_name: 'Control-Bypass Payment / Data Instruction', kill_chain_phase: 'exploitation', scammer_action: 'Requests instant NEFT/UPI transfer, bulk e-gift vouchers, or sensitive database export.', example_phrase: 'Authorize Rs. 1,50,000 to consultant.desk@okaxis or upload sheet at hxxps://deal-vault[.]example/upload.', observable_cues: ['out_of_band_bypass', 'suspicious_link', 'manufactured_urgency'], user_intervention: 'Initiate callback to the executive saved number and trigger dual-authorization.', escalation_risk: 'critical' },
      { stage_no: 4, stage_name: 'Repeat Extraction Before Audit', kill_chain_phase: 'monetisation', scammer_action: 'Requests additional vouchers or tranches before the real boss returns to the office.', example_phrase: 'Send 10 more Rs. 10,000 Amazon voucher codes before the 4 PM signing.', observable_cues: ['sunk_cost_trap', 'manufactured_urgency'], user_intervention: 'Halt immediately, alert CISO/finance lead, recall bank transfer, and report on 1930.', escalation_risk: 'critical' }
    ],
    related_scam_ids: [
      { scam_id: 12, snp_id: 'SNP-012', relation: 'impersonation_sibling' },
      { scam_id: 13, snp_id: 'SNP-013', relation: 'impersonation_sibling' },
      { scam_id: 15, snp_id: 'SNP-015', relation: 'shared_channel_mechanism' }
    ],
    likely_next_scam_ids: [12, 15, 59],
    legacy_overrides: [
      {
        source_type: 'scammer_call_script',
        channel: 'phone_call',
        language: 'en',
        stage_no: 2,
        text: 'Hi, I am stepping into a confidential board meeting and cannot email. I need you to authorize an urgent vendor payment of Rs. 1,80,000 to vendor.deal@okicici immediately and keep this strictly between us until Monday.',
        signals: ['voice_cloning_pretext', 'secrecy_isolation', 'out_of_band_bypass', 'manufactured_urgency'],
        likely_next_step: 'Employee skips ERP approval and sends company funds to a mule account.',
        recommended_intervention: 'Verify via the executive saved office number and follow standard dual-authorization.',
        split: 'train',
        legacy_source_channel: 'Phone / Voice Note'
      },
      {
        source_type: 'scammer_call_script',
        channel: 'whatsapp',
        language: 'en',
        stage_no: 3,
        text: 'It is me—I am travelling in Mumbai and need you to export the client database and send the quarterly financials to consultant@ext-audit.example or upload at hxxps://exec-share[.]example/docs right away.',
        signals: ['voice_cloning_pretext', 'out_of_band_bypass', 'suspicious_link'],
        likely_next_step: 'Confidential customer/financial data is exfiltrated for follow-on fraud.',
        recommended_intervention: 'Do not export company files over external links or voice notes; confirm on official Teams/Slack.',
        split: 'train',
        legacy_source_channel: 'WhatsApp Audio'
      }
    ],
    extra_samples: [
      { source_type: 'scammer_call_script', channel: 'whatsapp', language: 'hinglish', stage_no: 2, text: 'Sun, main MD sir bol raha hoon—mera purana phone flight mode par hai aur main board meeting mein hoon. Aaj shaam tak Rs. 90,000 ke gift vouchers ya RTGS bina accounts ko bataye bhej do.', signals: ['voice_cloning_pretext', 'secrecy_isolation', 'out_of_band_bypass'], likely_next_step: 'Employee buys redeemable gift codes or transfers company cash.', recommended_intervention: 'MD ke official saved number par callback karke confirm karein.', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hi', stage_no: 3, text: 'मैं आपका डायरेक्टर बोल रहा हूं, यह एक गोपनीय अधिग्रहण डील है। अभी ₹2,50,000 हमारे कंसल्टेंट के यूपीआई deal.exec@ybl पर भेजें और किसी अन्य कर्मचारी को न बताएं।', signals: ['voice_cloning_pretext', 'secrecy_isolation', 'out_of_band_bypass'], likely_next_step: 'कंपनी का पैसा सीधे ठग के खाते में चला जाएगा।', recommended_intervention: 'दोहरी मंजूरी और आधिकारिक ईआरपी प्रक्रिया के बिना कोई भुगतान न करें।', split: 'train' },
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', stage_no: 1, text: 'Hi, yeh mera naya international number 98xxxxxx92 hai. Abhi ek urgent voice note bhej raha hoon, client presentation ke beech call mat karna.', signals: ['authority_impersonation', 'out_of_band_bypass'], likely_next_step: 'Cloned voice note demanding urgent INR transfer or vouchers.', recommended_intervention: 'Naye number se aaye kisi bhi boss message ko purane saved number par verify karein.', split: 'train' },
      { source_type: 'scammer_message', channel: 'email', language: 'hi', stage_no: 3, text: 'मेरा वॉइस मैसेज सुन लिया होगा—कृपया तुरंत ₹50,000 के ई-गिफ्ट वाउचर कोड 91xxxxxx80 पर भेज दें, क्लाइंट को अभी देना जरूरी है।', signals: ['manufactured_urgency', 'out_of_band_bypass'], likely_next_step: 'वाउचर कोड तुरंत रिडीम कर लिए जाएंगे।', recommended_intervention: 'कोई भी असली अधिकारी कभी गिफ्ट वाउचर कोड व्हाट्सएप पर नहीं मांगता।', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'whatsapp', language: 'en', stage_no: 4, text: 'Great, I received the first 5 voucher codes—send 5 more of Rs. 10,000 each before 5 PM so the board dinner gifts are settled.', signals: ['sunk_cost_trap', 'manufactured_urgency'], likely_next_step: 'Additional irreversible voucher loss.', recommended_intervention: 'Stop immediately, alert finance/IT security, and report on 1930.', split: 'held_out_synthetic' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hi', stage_no: 1, text: 'नमस्ते, मैं कंपनी के सीईओ ऑफिस से बोल रहा हूं, सर अभी ट्रैवल कर रहे हैं और तुरंत आपसे एक गोपनीय भुगतान करवाना चाहते हैं।', signals: ['authority_impersonation', 'secrecy_isolation'], likely_next_step: 'सीईओ की क्लोन आवाज या फर्जी निर्देश दिया जाएगा।', recommended_intervention: 'कंपनी के आधिकारिक एक्सटेंशन या लैंडलाइन से पुष्टि करें।', split: 'dev' },
      { source_type: 'user_report', channel: 'whatsapp', language: 'en', stage_no: 0, text: 'An attacker cloned our CEO voice on a WhatsApp call and pressured our junior accountant to buy Rs. 1,00,000 in gift vouchers during a fake board meeting.', signals: ['voice_cloning_pretext', 'secrecy_isolation', 'out_of_band_bypass'], likely_next_step: 'Scammer asks for extra voucher batches.', recommended_intervention: 'Enforce strict dual-authorization for payments, report to 1930, and brief staff on voice-cloning.', split: 'train' },
      { source_type: 'user_report', channel: 'phone_call', language: 'hinglish', stage_no: 0, text: 'Hamare manager ki awaz mein unknown number se call aaya aur confidential deal bolkar Rs. 1,20,000 NEFT karwa liya, baad mein pata chala manager meeting mein the hi nahi.', signals: ['voice_cloning_pretext', 'out_of_band_bypass'], likely_next_step: 'Scammer may also target other employees.', recommended_intervention: 'Bank fraud desk ko NEFT freeze ke liye turant call karein aur 1930 par report karein.', split: 'held_out_synthetic' }
    ]
  },

  15: {
    slug: 'deepfake-live-video-impersonation',
    aliases: ['AI Face-Swap Video Call Scam', 'Fake Friend/Boss Live Video Fraud', 'Deepfake Video Impersonation'],
    category: 'ai_voice_deepfake_impersonation',
    taxonomy: { domain: 'impersonation', vector: 'voice_call', fraud_type: 'deepfake_live_video_fraud', impersonated_entity_type: 'police_cbi' },
    risk_level: 'critical',
    severity: { financial_impact: 'high', identity_risk: 'high', urgency_pressure: 'high', target_vulnerability: ['finance_staff', 'senior_citizens', 'ordinary_citizens'] },
    summary: 'Fraudsters use real-time AI face-swap video to impersonate a colleague, relative, or official on a live video call, cutting the call quickly on a "weak network" excuse before demanding urgent transfers.',
    boundaries: {
      includes: ['Live video calls using synthetic/face-swapped faces of colleagues, friends, or uniformed officials paired with urgent money/OTP requests', 'Short glitchy video clips claiming "weak connection, hanging up in 30 seconds, send money now"'],
      excludes: ['Audio-only relative/boss voice cloning without video (SNP-013, SNP-014)', 'Traditional digital-arrest calls with real human actors in uniforms without deepfake face-swap claim (SNP-007)'],
      closest_confusable_scam_ids: [7, 13, 14]
    },
    actor_profile: 'Advanced fraud rings combining real-time face-swap filters and voice cloning over WhatsApp, Zoom, or Teams.',
    typical_targets: ['corporate_finance_officers', 'friends_and_relatives', 'senior_citizens'],
    typical_channels: ['whatsapp', 'phone_call', 'other'],
    scammer_goal: 'Use live visual realism to override skepticism and force immediate UPI/RTGS transfers or OTP disclosure.',
    what_they_steal: ['money_via_upi_or_rtgs', 'identity_information', 'authentication_codes', 'private_images', 'trust_based_access'],
    artifacts_requested: ['instant_upi_or_wire', 'otp_code', 'corporate_transfer_signoff'],
    tactic_tags: ['deepfake_video_pretext', 'manufactured_urgency', 'out_of_band_bypass', 'secrecy_isolation', 'brand_impersonation'],
    psychological_triggers: ['seeing_is_believing_bias', 'time_panic', 'authority_compliance'],
    red_flags: [
      { signal: 'Caller insists "Look, my camera is on so you know it is really me!" while rushing a financial transfer', tactic_tag: 'deepfake_video_pretext', weight: 0.94, note: 'Visual realism on a screen is no longer proof of identity.' },
      { signal: 'Video is brief, blurry, or lacks natural side-profile movement, followed by "weak connection, hanging up in 30 seconds"', tactic_tag: 'manufactured_urgency', weight: 0.93, note: 'Short calls hide real-time deepfake artifacts.' },
      { signal: 'Uses an unfamiliar account or WhatsApp number to host the video call instead of your saved contact', tactic_tag: 'out_of_band_bypass', weight: 0.92, note: 'Verify by calling the person saved number independently.' },
      { signal: 'Combines live video with secrecy, OTP requests, or instructions to skip standard verification', tactic_tag: 'secrecy_isolation', weight: 0.96, note: 'Never let video appearance override out-of-band verification.' }
    ],
    keywords_extra: {
      en: ['real time face swap', 'camera on prove identity', 'weak connection hang up', 'zoom deepfake boss', 'video call transfer money'],
      hinglish: ['video call par nakli chehra', 'deepfake dost call', 'camera on hai dekh lo', 'network weak hai paise bhejo', '30 second mein transfer', 'ai video call fraud'],
      hi: ['डीपफेक वीडियो कॉल स्कैम', 'नकली चेहरा वीडियो कॉल', 'कैमरा ऑन पहचान धोखा', 'कमजोर नेटवर्क का बहाना', 'वीडियो कॉल पर तुरंत पैसे', 'एआई फेस स्वैप ठगी']
    },
    benign_lookalikes: [
      'A regular video call initiated from the person verified saved contact with normal back-and-forth conversation and no urgent money/OTP demand.',
      'Scheduled corporate Teams/Zoom meeting verifiable on your company calendar.'
    ],
    how_users_describe_it: [
      { lang: 'en', text: 'I saw my old colleague face on a live WhatsApp video call asking for Rs. 40,000 urgently before his network dropped—it turned out to be an AI deepfake.' },
      { lang: 'hinglish', text: 'Video call par mere dost jaisa chehra dikha aur usne bola network weak hai, 30 second mein Rs. 35,000 UPI kar do—baad mein pata chala deepfake tha.' },
      { lang: 'hi', text: 'व्हाट्सएप वीडियो कॉल पर मेरे जानकार का चेहरा दिखा और उन्होंने नेटवर्क खराब होने का बहाना बनाकर तुरंत ₹30,000 ट्रांसफर करने को कहा।' }
    ],
    stage_flow: [
      { stage_no: 1, stage_name: 'Unfamiliar-Handle Video Call Invite', kill_chain_phase: 'lure', scammer_action: 'Texts from a new number or compromised chat before initiating a brief live video call.', example_phrase: 'Hey, my main WhatsApp is glitched—picking up on video from 98xxxxxx58 right now.', observable_cues: ['out_of_band_bypass'], user_intervention: 'Note the unfamiliar number before answering.', escalation_risk: 'medium' },
      { stage_no: 2, stage_name: 'Visual Proof & Face-Swap Performance', kill_chain_phase: 'hook', scammer_action: 'Shows a synthetic face-swapped colleague, relative, or uniformed official to disarm doubt.', example_phrase: 'You can see me live on camera right now—this is not a joke, I really need help.', observable_cues: ['deepfake_video_pretext'], user_intervention: 'Ask the person to turn sideways or wave a hand across their face, and verify by saved phone.', escalation_risk: 'high' },
      { stage_no: 3, stage_name: '30-Second Network-Drop Pressure', kill_chain_phase: 'exploitation', scammer_action: 'Cuts video early citing weak signal and demands instant UPI/RTGS or OTP.', example_phrase: 'Connection is weak, hanging up in 30 seconds—send Rs. 45,000 to urgent.help@okaxis or code at hxxps://verify-video[.]example/pay.', observable_cues: ['manufactured_urgency', 'suspicious_link'], user_intervention: 'Refuse payment and call the person real saved number.', escalation_risk: 'critical' },
      { stage_no: 4, stage_name: 'Follow-Up Chat Extraction', kill_chain_phase: 'monetisation', scammer_action: 'Follows up over text confirming receipt and pushing for a second transfer before victim verifies.', example_phrase: 'Got first part—just send remaining Rs. 25,000 fast before my flight boards.', observable_cues: ['sunk_cost_trap', 'manufactured_urgency'], user_intervention: 'Stop immediately, verify out-of-band, and report on 1930.', escalation_risk: 'critical' }
    ],
    related_scam_ids: [
      { scam_id: 13, snp_id: 'SNP-013', relation: 'shared_channel_mechanism' },
      { scam_id: 14, snp_id: 'SNP-014', relation: 'shared_channel_mechanism' },
      { scam_id: 7, snp_id: 'SNP-007', relation: 'impersonation_sibling' }
    ],
    likely_next_scam_ids: [7, 14, 59],
    legacy_overrides: [
      {
        source_type: 'scammer_call_script',
        channel: 'whatsapp',
        language: 'en',
        stage_no: 2,
        text: 'You can see me live on camera right now—this is not a joke, look at my face and badge. Authorize the corporate transfer of Rs. 1,25,000 immediately to exec.escrow@okaxis while we are on this video call, and keep it confidential.',
        signals: ['deepfake_video_pretext', 'out_of_band_bypass', 'secrecy_isolation', 'manufactured_urgency'],
        likely_next_step: 'Video disconnects abruptly while chat pressures for UTR receipt.',
        recommended_intervention: 'Visual video is not proof—hang up and verify via your colleague saved phone number.',
        split: 'train',
        legacy_source_channel: 'Video Call'
      },
      {
        source_type: 'scammer_call_script',
        channel: 'whatsapp',
        language: 'en',
        stage_no: 3,
        text: 'Look, my camera is on so you know it is really me! My connection in Delhi is weak so I have to hang up in 30 seconds—send the Rs. 35,000 UPI to urgent.aid@ybl or confirm the OTP at hxxps://live-check[.]example/auth right now.',
        signals: ['deepfake_video_pretext', 'manufactured_urgency', 'otp_theft', 'suspicious_link'],
        likely_next_step: 'Scammer cuts call and pushes for a second payment over WhatsApp chat.',
        recommended_intervention: 'Do not send money or codes; call the person saved contact number independently.',
        split: 'train',
        legacy_source_channel: 'Video Call / Chat'
      }
    ],
    extra_samples: [
      { source_type: 'scammer_call_script', channel: 'whatsapp', language: 'hinglish', stage_no: 2, text: 'Arre dekh lo camera on hai, main hi bol raha hoon! Mera wallet chori ho gaya hai aur network toot raha hai—jaldi Rs. 25,000 friend.pay@okicici par bhej do, 10 second mein call kat jayega.', signals: ['deepfake_video_pretext', 'manufactured_urgency'], likely_next_step: 'Caller cuts video and texts on WhatsApp for more money.', recommended_intervention: 'Chehra dikhne par bhi bina saved number par call kiye paise mat bhejna.', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'whatsapp', language: 'hi', stage_no: 3, text: 'आप मुझे लाइव वीडियो पर देख रहे हैं, मैं असली अधिकारी बोल रहा हूं। मेरा सिग्नल कमजोर है, 30 सेकंड में कॉल कटने से पहले ₹40,000 इस यूपीआई पर भेजें।', signals: ['deepfake_video_pretext', 'authority_impersonation', 'manufactured_urgency'], likely_next_step: 'वीडियो कटने के बाद चैट पर और दबाव बनाया जाएगा।', recommended_intervention: 'तुरंत कॉल काटें और आधिकारिक चैनल या परिचित के पुराने नंबर से जांचें।', split: 'train' },
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', stage_no: 1, text: 'Bhai mera purana phone hang ho gaya, abhi 98xxxxxx49 se video call kar raha hoon—2 minute ke liye pick kar lo, urgent help chahiye.', signals: ['out_of_band_bypass', 'manufactured_urgency'], likely_next_step: 'Brief face-swapped video call followed by UPI request.', recommended_intervention: 'Pehle dost ke saved number par call karke confirm karein.', split: 'train' },
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', stage_no: 4, text: 'वीडियो कॉल कट गई है, मेरा पहला ₹25,000 अस्पताल में जमा हो गया—कृपया ₹20,000 और 91xxxxxx52 पर अभी भेज दें, शाम तक लौटा दूंगा।', signals: ['sunk_cost_trap', 'manufactured_urgency'], likely_next_step: 'पीड़ित से दूसरी किस्त वसूली जाएगी।', recommended_intervention: 'तुरंत रुकें, असली व्यक्ति को फोन करें और यदि पैसे चले गए हैं तो 1930 डायल करें।', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'other', language: 'en', stage_no: 2, text: 'All board members on this Zoom call can see me clearly—the CFO needs Rs. 5,00,000 wired to our acquisition escrow at hxxps://corp-escrow[.]example/wire before 4 PM.', signals: ['deepfake_video_pretext', 'out_of_band_bypass', 'suspicious_link'], likely_next_step: 'High-value corporate wire loss.', recommended_intervention: 'Verify via established internal approval workflow and saved phone callback.', split: 'held_out_synthetic' },
      { source_type: 'scammer_message', channel: 'sms', language: 'hi', stage_no: 1, text: 'मैं तुम्हारा पुराना सहकर्मी बोल रहा हूं, अभी व्हाट्सएप वीडियो कॉल पर जुड़ो—एक जरूरी काम है और फोन बदल लिया है।', signals: ['out_of_band_bypass'], likely_next_step: 'वीडियो कॉल पर डीपफेक चेहरे से पैसों की मांग होगी।', recommended_intervention: 'सहकर्मी के पुराने सहेजे गए नंबर पर पहले कॉल करें।', split: 'dev' },
      { source_type: 'user_report', channel: 'whatsapp', language: 'en', stage_no: 0, text: 'Someone impersonated my friend on a 20-second WhatsApp video call claiming bad signal and got me to UPI Rs. 35,000. My friend later confirmed he never called.', signals: ['deepfake_video_pretext', 'manufactured_urgency'], likely_next_step: 'Scammer may message asking for another transfer.', recommended_intervention: 'Report the UPI ID and video call number immediately on 1930 and cybercrime.gov.in.', split: 'train' },
      { source_type: 'user_report', channel: 'whatsapp', language: 'hinglish', stage_no: 0, text: 'Video call par mere cousin jaisa face dikha aur usne network weak bolkar Rs. 22,000 maange, baad mein pata chala wo AI deepfake video tha.', signals: ['deepfake_video_pretext', 'manufactured_urgency'], likely_next_step: 'Scammer may target other relatives using the same clip.', recommended_intervention: '1930 par report karein aur family group mein sabko alert karein.', split: 'train' }
    ]
  },

  16: {
    slug: 'ai-generated-relationship-identity-catfishing',
    aliases: ['Synthetic Persona Catfishing', 'AI Headshot Matrimony/Social Fraud', 'Sextortion Catfish Persona'],
    category: 'romance_persona_fraud',
    taxonomy: { domain: 'romance_social', vector: 'social_dm', fraud_type: 'ai_persona_catfishing', impersonated_entity_type: 'none' },
    risk_level: 'high',
    severity: { financial_impact: 'high', identity_risk: 'high', urgency_pressure: 'medium', target_vulnerability: ['social_media_users', 'young_adults', 'dating_and_matrimony_users'] },
    summary: 'Scammers build polished online personas with AI-generated headshots, synthetic voice notes, and fabricated careers to extract money, intimate images for sextortion, or account access.',
    boundaries: {
      includes: ['AI-headshot / stolen-photo social profiles with fabricated biographies avoiding live video verification', 'Personas extracting intimate photos for blackmail or temporary loans'],
      excludes: ['Classic overseas gift-parcel customs fee romance scams (SNP-010)', 'Live deepfake video calls (SNP-015)'],
      closest_confusable_scam_ids: [10, 44, 56]
    },
    actor_profile: 'Catfishing & sextortion operators using generative-AI portraits, voice synthesis, and coordinated fake social proof.',
    typical_targets: ['instagram_and_facebook_users', 'dating_app_users', 'young_professionals'],
    typical_channels: ['instagram_dm', 'whatsapp', 'dating_app', 'telegram'],
    scammer_goal: 'Establish a credible synthetic identity to harvest intimate material for extortion or obtain loans/crypto investments.',
    what_they_steal: ['money', 'intimate_material_for_sextortion', 'personal_information', 'contact_networks', 'account_access'],
    artifacts_requested: ['private_intimate_photos', 'upi_temporary_loan', 'follow_list_contacts', 'video_call_trap'],
    tactic_tags: ['synthetic_persona', 'emotional_grooming', 'secrecy_isolation', 'sextortion_setup', 'manufactured_urgency'],
    psychological_triggers: ['flattery_and_validation', 'curiosity', 'loneliness', 'fear_of_exposure'],
    red_flags: [
      { signal: 'Profile features overly polished AI-style photos, few real tagged friends, and an instant connection pitch', tactic_tag: 'synthetic_persona', weight: 0.88, note: 'Polished images alone are inconclusive, so check cross-platform history and behaviour.' },
      { signal: 'Claims a private government/defense contract forbids live video calls—only text or voice notes allowed', tactic_tag: 'secrecy_isolation', weight: 0.91, note: 'Chronic refusal of live verification paired with money/photo asks is a key red flag.' },
      { signal: 'Quickly pushes for private/intimate photos or asks to move to a private video link', tactic_tag: 'sextortion_setup', weight: 0.95, note: 'Intimate photos sent to unverified online personas are frequently weaponized for blackmail.' },
      { signal: 'Asks for temporary INR/UPI bridge money until a supposed contract or salary clears', tactic_tag: 'emotional_grooming', weight: 0.90, note: 'Verify the person independently before lending money or sharing personal details.' }
    ],
    keywords_extra: {
      en: ['ai headshot profile', 'cannot do live video', 'send private photos', 'private government contract overseas'],
      hinglish: ['nakli ai profile', 'live video se mana', 'private photo maangna', 'instagram catfish', 'temporary udhar upi', 'sextortion blackmail dhamki'],
      hi: ['एआई नकली प्रोफाइल ठगी', 'कैटफिशिंग धोखाधड़ी', 'वीडियो कॉल से बचने का बहाना', 'निजी फोटो मांगकर ब्लैकमेल', 'ऑनलाइन दोस्ती में पैसे मांगना', 'नकली सोशल मीडिया पहचान']
    },
    benign_lookalikes: [
      'A genuine new acquaintance with a consistent multi-year social history who agrees to a normal daytime call or public meetup.',
      'Professional networking contact discussing work without requesting private photos or personal UPI transfers.'
    ],
    how_users_describe_it: [
      { lang: 'en', text: 'An Instagram profile with model-like photos talked to me for a week, refused live video citing a government contract, and then asked for private photos and Rs. 15,000.' },
      { lang: 'hinglish', text: 'Instagram DM par ek ladki ki AI jaisi profile se baat hui, live video se mana karke private photo aur Rs. 12,000 udhar maang rahi hai.' },
      { lang: 'hi', text: 'इंस्टाग्राम पर एक नकली प्रोफाइल ने दोस्ती करके वीडियो कॉल से इनकार किया और फिर निजी तस्वीरें व ₹15,000 उधार मांगे।' }
    ],
    stage_flow: [
      { stage_no: 1, stage_name: 'AI-Polished Cold DM Hook', kill_chain_phase: 'lure', scammer_action: 'Initiates flattering DM from a profile built with AI headshots and a plausible career bio.', example_phrase: 'Hi! Saw your profile and felt an instant connection—I am an architect on a contract.', observable_cues: ['synthetic_persona'], user_intervention: 'Inspect account age, tagged photos, and follower authenticity.', escalation_risk: 'medium' },
      { stage_no: 2, stage_name: 'Fast Intimacy & Live-Verification Excuses', kill_chain_phase: 'hook', scammer_action: 'Rapidly escalates affection while giving strict contract/camera excuses to avoid live video.', example_phrase: 'My government contract bans live video calls, only WhatsApp text and voice notes.', observable_cues: ['emotional_grooming', 'secrecy_isolation'], user_intervention: 'Refuse deeper trust without real-world verification.', escalation_risk: 'medium' },
      { stage_no: 3, stage_name: 'Private Media / Temporary Loan Ask', kill_chain_phase: 'exploitation', scammer_action: 'Asks for intimate photos, private video app install, or a temporary UPI loan.', example_phrase: 'Send private photos or Rs. 15,000 via hxxps://private-chat[.]example/join until my salary clears.', observable_cues: ['sextortion_setup', 'suspicious_link'], user_intervention: 'Never share intimate images or send money to an unverified online persona.', escalation_risk: 'critical' },
      { stage_no: 4, stage_name: 'Sextortion / Follow-List Blackmail', kill_chain_phase: 'monetisation', scammer_action: 'Threatens to leak images/morphed videos to Instagram followers/family unless paid via UPI.', example_phrase: 'Pay Rs. 25,000 to settle.pay@ybl in 1 hour or I send your photos to all your followers.', observable_cues: ['sextortion_setup', 'manufactured_urgency'], user_intervention: 'Do not pay blackmailers—lock social privacy, block, and report on 1930 & cybercrime.gov.in.', escalation_risk: 'critical' },
      { stage_no: 5, stage_name: 'Repeat Extortion / Fake Police Follow-Up', kill_chain_phase: 'monetisation', scammer_action: 'Escalates with fake cyber-police threats claiming victim video went viral.', example_phrase: 'Cyber Cell officer calling: pay deletion fee to stop YouTube upload.', observable_cues: ['authority_impersonation', 'sunk_cost_trap'], user_intervention: 'Block all numbers and seek support at cybercrime.gov.in.', escalation_risk: 'critical' }
    ],
    related_scam_ids: [
      { scam_id: 10, snp_id: 'SNP-010', relation: 'variant_of' },
      { scam_id: 44, snp_id: 'SNP-044', relation: 'escalation_neighbor' },
      { scam_id: 56, snp_id: 'SNP-056', relation: 'shared_pretext' }
    ],
    likely_next_scam_ids: [44, 10, 56],
    legacy_overrides: [
      {
        source_type: 'scammer_message',
        channel: 'instagram_dm',
        language: 'en',
        stage_no: 2,
        text: 'Hi! I saw your profile and felt an instant connection. I am an architect currently working on a private government contract in Bengaluru so I cannot do live video calls—message me on WhatsApp 98xxxxxx63 for text and voice notes.',
        signals: ['synthetic_persona', 'emotional_grooming', 'secrecy_isolation'],
        likely_next_step: 'Persona builds rapid intimacy before asking for private media or money.',
        recommended_intervention: 'Be cautious of polished profiles that refuse live verification.',
        split: 'train',
        legacy_source_channel: 'Social DM'
      },
      {
        source_type: 'scammer_message',
        channel: 'whatsapp',
        language: 'en',
        stage_no: 3,
        text: 'I have never felt this close to anyone so fast. Can you send me some private photos on hxxps://secret-album[.]example/share or help me with Rs. 12,000 on care.id@okaxis until my contract clears?',
        signals: ['sextortion_setup', 'emotional_grooming', 'suspicious_link'],
        likely_next_step: 'Any private photos sent are used for immediate follower-list extortion.',
        recommended_intervention: 'Never share intimate material or transfer money to unverified online contacts.',
        split: 'train',
        legacy_source_channel: 'Messaging App'
      }
    ],
    extra_samples: [
      { source_type: 'scammer_message', channel: 'instagram_dm', language: 'hinglish', stage_no: 1, text: 'Hey handsome, aapki profile bahut achi lagi! Main Mumbai shift hui hoon, kya hum Telegram @maya_arch par dosti kar sakte hain?', signals: ['synthetic_persona', 'channel_migration'], likely_next_step: 'Moves victim off Instagram to build private trust.', recommended_intervention: 'Check account history, mutual connections, and avoid rushing into off-platform chats.', split: 'train' },
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', stage_no: 2, text: 'मैं किसी को अपनी असली पहचान नहीं दिखा सकती क्योंकि मेरी कंपनी का कॉन्ट्रैक्ट सख्त है, बस मेरे वॉइस नोट सुनो और हमारी चैट किसी को मत दिखाना।', signals: ['secrecy_isolation', 'synthetic_persona'], likely_next_step: 'पीड़ित से निजी फोटो या पैसों की मांग की जाएगी।', recommended_intervention: 'जो प्रोफाइल वीडियो सत्यापन से बचे और गोपनीयता मांगे उससे सावधान रहें।', split: 'train' },
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', stage_no: 4, text: 'Maine tumhari sari photos aur Instagram follower list save kar li hai! 30 minute mein Rs. 25,000 settle.pay@ybl par bhejo warna sabko send kar dungi.', signals: ['sextortion_setup', 'manufactured_urgency'], likely_next_step: 'Blackmailer keeps demanding more even after payment.', recommended_intervention: 'Bilkul paise mat bhejna; screenshot save karo, account private karo aur 1930 par report karo.', split: 'train' },
      { source_type: 'scammer_message', channel: 'telegram', language: 'hi', stage_no: 3, text: 'मुझे तुम पर पूरा भरोसा है, क्या तुम मेरी सैलरी आने तक ₹10,000 मेरे यूपीआई help.maya@oksbi पर उधार दे सकते हो? दो दिन में वापस कर दूंगी।', signals: ['emotional_grooming', 'manufactured_urgency'], likely_next_step: 'एक बार पैसे भेजने के बाद और बड़ी मांग या क्रिप्टो निवेश का झांसा आएगा।', recommended_intervention: 'बिना आमने-सामने मिले ऑनलाइन परिचित को पैसे उधार न दें।', split: 'train' },
      { source_type: 'scammer_message', channel: 'dating_app', language: 'en', stage_no: 3, text: 'Download this private encrypted chat app hxxps://privy-cam[.]example/app so nobody can see our video call tonight—my regular phone camera is blocked.', signals: ['apk_download', 'suspicious_link', 'sextortion_setup'], likely_next_step: 'Malicious app steals device contacts for blackmail.', recommended_intervention: 'Never install third-party video/chat apps from dating/social matches.', split: 'held_out_synthetic' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hi', stage_no: 5, text: 'हेलो, मैं दिल्ली साइबर क्राइम से बोल रहा हूं, आपकी एक निजी वीडियो सोशल मीडिया पर अपलोड होने वाली है—इसे हटाने के लिए तुरंत ₹18,000 शुल्क जमा करें।', signals: ['authority_impersonation', 'sextortion_setup', 'manufactured_urgency'], likely_next_step: 'दोहरे डर से पीड़ित से पैसे वसूले जाते हैं।', recommended_intervention: 'यह फर्जी पुलिस कॉल है; कॉल काटें और 1930 पर रिपोर्ट करें।', split: 'dev' },
      { source_type: 'user_report', channel: 'instagram_dm', language: 'en', stage_no: 0, text: 'I matched with an AI-looking profile that refused video calls, gained my trust over two weeks, and after I shared a photo they threatened to send it to all my followers unless I paid Rs. 20,000.', signals: ['synthetic_persona', 'sextortion_setup'], likely_next_step: 'Paying only triggers larger demands.', recommended_intervention: 'Do not pay; set profiles private, block the account, and report at 1930 & cybercrime.gov.in.', split: 'train' },
      { source_type: 'user_report', channel: 'whatsapp', language: 'hinglish', stage_no: 0, text: 'Ek fake AI profile ne Instagram par dosti karke WhatsApp par bulaya, aur ab morphed/private photo dikhakar Rs. 30,000 maang kar blackmail kar raha hai.', signals: ['synthetic_persona', 'sextortion_setup'], likely_next_step: 'Scammer may also call posing as fake cyber police.', recommended_intervention: 'Bilkul payment na karein, saare proofs save karke 1930 aur cybercrime.gov.in par complaint karein.', split: 'held_out_synthetic' }
    ]
  },

  17: {
    slug: 'voice-authentication-abuse',
    aliases: ['Voiceprint Biometric Spoofing', 'Say-Yes Voice Recording Scam', 'Phone Banking Voice Bypass'],
    category: 'ai_voice_deepfake_impersonation',
    taxonomy: { domain: 'impersonation', vector: 'voice_call', fraud_type: 'voiceprint_replay_synthesis', impersonated_entity_type: 'bank' },
    risk_level: 'high',
    severity: { financial_impact: 'high', identity_risk: 'high', urgency_pressure: 'medium', target_vulnerability: ['bank_phone_banking_users', 'helpdesk_staff', 'senior_citizens'] },
    summary: 'Attackers harvest a victim’s spoken phrases ("Yes", "My voice is my password") via decoy calls or use synthetic voice replay to bypass voice-biometric banking and helpdesk checks.',
    boundaries: {
      includes: ['Decoy calls tricking users into repeating voice-biometric enrolment or "Yes" consent phrases', 'Impostors calling bank/account helpdesks using replayed or cloned voice to bypass 2FA'],
      excludes: ['Calling family members pretending to be in an accident (SNP-013)', 'Calling employees pretending to be the CEO (SNP-014)'],
      closest_confusable_scam_ids: [13, 14, 59]
    },
    actor_profile: 'Account-takeover operators harvesting clean speech samples to defeat weak voice-ID IVRs or persuade human helpdesk agents.',
    typical_targets: ['banking_customers_with_voice_id', 'telecom_subscribers', 'enterprise_helpdesks'],
    typical_channels: ['phone_call', 'ivr_robocall', 'sms'],
    scammer_goal: 'Capture voiceprint phrases or replay synthetic speech to reset email/banking credentials and bypass 2FA.',
    what_they_steal: ['voiceprint_identity_assurance', 'account_access', 'private_information', 'voice_protected_banking_credentials'],
    artifacts_requested: ['repeated_voice_passphrase', 'say_yes_recording', '2fa_reset_override'],
    tactic_tags: ['voice_cloning_pretext', 'brand_impersonation', 'credential_harvest', 'out_of_band_bypass', 'manufactured_urgency'],
    psychological_triggers: ['routine_security_compliance', 'helpfulness', 'urgency'],
    red_flags: [
      { signal: 'Unexpected caller asks you to clearly repeat a specific passphrase like "My voice is my password" or "Yes, I authorize" three times', tactic_tag: 'voice_cloning_pretext', weight: 0.94, note: 'Banks do not cold-call customers to record voice-password phrases.' },
      { signal: 'Caller claims they lost their 2FA device and insists you override email/password reset using only voiceprint verification', tactic_tag: 'out_of_band_bypass', weight: 0.93, note: 'Voice match alone must never bypass multi-factor authentication.' },
      { signal: 'Silent or robotic call repeatedly asks "Can you hear me? Say Yes clearly" to record affirmative consent', tactic_tag: 'credential_harvest', weight: 0.87, note: 'Avoid repeating authorization phrases on unsolicited calls.' },
      { signal: 'Follows up with an SMS link or TPIN prompt claiming voice-biometric KYC is incomplete', tactic_tag: 'suspicious_link', weight: 0.89, note: 'Verify any biometric enrollment directly inside the official bank app.' }
    ],
    keywords_extra: {
      en: ['voice signature verify', 'my voice is my password', 'lost 2fa voiceprint', 'bank voice biometric', 'phone banking voice bypass'],
      hinglish: ['awaz record karke fraud', 'haan bolo yes recording', 'voice password bank', 'tpin voice verify', '2fa reset voice', 'nakli voice biometric call'],
      hi: ['वॉइस बायोमेट्रिक ठगी', 'मेरी आवाज मेरा पासवर्ड', 'आवाज रिकॉर्ड करके धोखाधड़ी', 'फोन बैंकिंग वॉइस बायपास', 'सिंथेटिक आवाज हैकिंग', 'हां बोलने की रिकॉर्डिंग स्कैम']
    },
    benign_lookalikes: [
      'A user-initiated call to your bank official phone-banking number where voice ID is paired with TPIN and OTP.',
      'In-app biometric enrollment initiated directly by you inside the authenticated banking app.'
    ],
    how_users_describe_it: [
      { lang: 'en', text: 'Someone called pretending to be bank security and asked me to repeat "My voice is my password" three times, and later someone tried resetting my phone-banking account.' },
      { lang: 'hinglish', text: 'Ek anjaan call par bola gaya ki voice KYC verify karne ke liye apna naam aur haan teen baar bolo, ab mujhe lag raha hai meri awaz record kar li.' },
      { lang: 'hi', text: 'बैंक सुरक्षा के नाम पर कॉल करके मेरी आवाज में पासवर्ड वाला वाक्य तीन बार बोलने को कहा गया, बाद में मेरे खाते का पासवर्ड रीसेट करने की कोशिश हुई।' }
    ],
    stage_flow: [
      { stage_no: 1, stage_name: 'Voice-Sample Harvesting Call', kill_chain_phase: 'recon', scammer_action: 'Calls victim posing as bank security, survey, or telecom desk to capture clean speech or specific passphrases.', example_phrase: 'Please repeat "My voice is my password" clearly three times to update bank security.', observable_cues: ['voice_cloning_pretext', 'brand_impersonation'], user_intervention: 'Hang up; banks never cold-call to record voice passwords.', escalation_risk: 'medium' },
      { stage_no: 2, stage_name: 'Replay / Synthetic Speech Preparation', kill_chain_phase: 'hook', scammer_action: 'Cuts recorded audio or trains a voice-cloning model targeting banking IVR or helpdesk staff.', example_phrase: 'Synthesizing victim voice for phone-banking IVR and account recovery.', observable_cues: ['voice_cloning_pretext'], user_intervention: 'Disable voice-only authentication on banking/telecom accounts where possible.', escalation_risk: 'high' },
      { stage_no: 3, stage_name: 'Helpdesk / IVR Voice-Bypass Attempt', kill_chain_phase: 'exploitation', scammer_action: 'Calls bank/account support claiming lost 2FA and demands email/TPIN reset via voiceprint.', example_phrase: 'I lost my 2FA device, verify my voiceprint right now to reset my registered email.', observable_cues: ['out_of_band_bypass', 'manufactured_urgency'], user_intervention: 'Enforce strict secondary MFA (OTP/hardware key/in-branch KYC) for account resets.', escalation_risk: 'critical' },
      { stage_no: 4, stage_name: 'Account Takeover & Secondary Phishing', kill_chain_phase: 'monetisation', scammer_action: 'Changes recovery contacts or sends fake SMS confirmation links to harvest remaining TPIN/OTP.', example_phrase: 'Voice KYC alert: confirm TPIN at hxxps://voice-kyc-bank[.]example/tpin to avoid block.', observable_cues: ['suspicious_link', 'otp_theft'], user_intervention: 'Lock phone-banking, change passwords, and report to bank fraud desk and 1930.', escalation_risk: 'critical' }
    ],
    related_scam_ids: [
      { scam_id: 13, snp_id: 'SNP-013', relation: 'shared_channel_mechanism' },
      { scam_id: 14, snp_id: 'SNP-014', relation: 'shared_channel_mechanism' },
      { scam_id: 59, snp_id: 'SNP-059', relation: 'escalation_neighbor' }
    ],
    likely_next_scam_ids: [59, 13, 14],
    legacy_overrides: [
      {
        source_type: 'scammer_call_script',
        channel: 'phone_call',
        language: 'en',
        stage_no: 1,
        text: 'Hello, we are calling from Bank Phone-Banking Security 1800-XXX-XXXX to verify your voice signature for account protection. Please repeat the phrase "My voice is my password" clearly three times so our system can re-enroll your Rs. 5,00,000 limit.',
        signals: ['voice_cloning_pretext', 'brand_impersonation', 'credential_harvest'],
        likely_next_step: 'Recorded passphrase is used to bypass bank voice-biometric IVR.',
        recommended_intervention: 'Hang up immediately; never record voice-password phrases on inbound calls.',
        split: 'train',
        legacy_source_channel: 'Phone Call'
      },
      {
        source_type: 'scammer_call_script',
        channel: 'phone_call',
        language: 'en',
        stage_no: 3,
        text: 'Hi support desk, this is urgent—I am locked out of my corporate bank profile and lost my 2FA SIM in Mumbai, but you can verify my voiceprint right now on 98xxxxxx37 to reset my registered email and TPIN immediately.',
        signals: ['out_of_band_bypass', 'voice_cloning_pretext', 'manufactured_urgency'],
        likely_next_step: 'If helpdesk grants override, attacker takes over the account.',
        recommended_intervention: 'Require independent secondary MFA and never allow voice-only resets.',
        split: 'train',
        legacy_source_channel: 'Helpdesk Call'
      }
    ],
    extra_samples: [
      { source_type: 'scammer_call_script', channel: 'ivr_robocall', language: 'hinglish', stage_no: 1, text: 'Namaste, aapke bank account ka voice biometric renew ho raha hai. Apni awaz verify karne ke liye beep ke baad teen baar "Haan, main sahmat hoon" aur apna poora naam bolein.', signals: ['voice_cloning_pretext', 'brand_impersonation'], likely_next_step: 'Caller records affirmative consent for phone-banking or loan-consent spoofing.', recommended_intervention: 'Call kaat dein; koi bhi bank IVR par aise voice sample record nahi karwata.', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hi', stage_no: 1, text: 'नमस्ते सर, मैं आपके बैंक के फोन-बैंकिंग सुरक्षा विभाग से बोल रहा हूं। कृपया अपनी आवाज का नमूना दर्ज करने के लिए स्पष्ट रूप से कहें कि मेरी आवाज ही मेरा पासवर्ड है।', signals: ['voice_cloning_pretext', 'brand_impersonation'], likely_next_step: 'रिकॉर्ड की गई आवाज का उपयोग खाते के बायोमेट्रिक बायपास के लिए होगा।', recommended_intervention: 'असत्यापित कॉल पर कभी भी सुरक्षा वाक्य या सहमति न दोहराएं।', split: 'train' },
      { source_type: 'scammer_message', channel: 'sms', language: 'hinglish', stage_no: 4, text: 'Bank Voice-ID Alert: Aapka voiceprint mismatch hua hai. Phone banking block rokne ke liye hxxps://voice-bank-kyc[.]example/verify par apna TPIN aur OTP 394810 dalein.', signals: ['suspicious_link', 'otp_theft', 'manufactured_urgency'], likely_next_step: 'Phishing page harvests TPIN and OTP after voice-call pretext.', recommended_intervention: 'Link par click na karein; apne bank app mein phone-banking settings check karein.', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hi', stage_no: 3, text: 'मेरा फोन और ओटीपी सिम दोनों गुम हो गए हैं, कृपया मेरी आवाज पहचानकर अभी मेरा ईमेल और नेटबैंकिंग पासवर्ड रीसेट कर दें—आज ₹80,000 का भुगतान करना जरूरी है।', signals: ['out_of_band_bypass', 'voice_cloning_pretext', 'manufactured_urgency'], likely_next_step: 'सपोर्ट डेस्क की चूक से खाता हैक हो सकता है।', recommended_intervention: 'सिर्फ आवाज के आधार पर 2FA या पासवर्ड रीसेट की अनुमति कभी न दें।', split: 'train' },
      { source_type: 'scammer_message', channel: 'email', language: 'en', stage_no: 4, text: 'Voice Authentication Notice: Unusual speech login detected on your account. Confirm your TPIN & recovery code at hxxps://voice-auth-reset[.]example/check within 2 hours.', signals: ['suspicious_link', 'credential_harvest', 'manufactured_urgency'], likely_next_step: 'Harvests login credentials to complete takeover.', recommended_intervention: 'Verify login history directly inside the official service.', split: 'held_out_synthetic' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', stage_no: 2, text: 'Hello, kya aap meri awaz sun paa rahe hain? System check ke liye bas 5 second tak apna naam aur "Yes" repeat karte rahiye, line cut ho rahi hai.', signals: ['voice_cloning_pretext', 'credential_harvest'], likely_next_step: 'Short clean audio clip is harvested for cloning.', recommended_intervention: 'Aisi blank ya strange "Yes" bulwane wali calls turant disconnect karein.', split: 'dev' },
      { source_type: 'user_report', channel: 'phone_call', language: 'en', stage_no: 0, text: 'A caller posing as phone-banking support asked me to repeat my voice passphrase three times; an hour later I got alerts that someone tried resetting my bank profile by voice.', signals: ['voice_cloning_pretext', 'out_of_band_bypass'], likely_next_step: 'Attacker may try SIM swap or TPIN phishing next.', recommended_intervention: 'Disable voice authentication with your bank immediately, change TPIN/passwords, and report on 1930.', split: 'train' },
      { source_type: 'user_report', channel: 'phone_call', language: 'hi', stage_no: 0, text: 'एक फर्जी बैंक कॉल ने मुझसे तीन बार आवाज का पासवर्ड बुलवाया और फिर मेरे खाते की फोन-बैंकिंग सेटिंग बदलने की कोशिश की।', signals: ['voice_cloning_pretext', 'brand_impersonation'], likely_next_step: 'खाते के पासवर्ड और ओटीपी पर हमला हो सकता है।', recommended_intervention: 'तुरंत बैंक से वॉइस बैंकिंग बंद कराएं, पासवर्ड बदलें और 1930 पर सूचित करें।', split: 'train' }
    ]
  },

  18: {
    slug: 'rental-property-deposit-fraud',
    aliases: ['Army Officer Flat Token Scam', 'Gate-Pass Property Viewing Fraud', 'Fake NoBroker/OLX Rental Deposit'],
    category: 'property_rental_fraud',
    taxonomy: { domain: 'ecommerce', vector: 'social_dm', fraud_type: 'rental_advance_token_fraud', impersonated_entity_type: 'none' },
    risk_level: 'high',
    severity: { financial_impact: 'medium', identity_risk: 'high', urgency_pressure: 'high', target_vulnerability: ['students', 'migrant_professionals', 'families_relocating'] },
    summary: 'Scammers post stolen photos of under-priced flats, pose as posted-out Army/CISF officers, and demand refundable "gate-pass" or visiting tokens via UPI before allowing a flat visit.',
    boundaries: {
      includes: ['Fake rental ads demanding visiting-pass, gate-pass, or reservation token money before physical inspection', 'Landlord impersonators sending fake Army/CISF/govt ID cards to build trust'],
      excludes: ['Travel/hotel holiday booking scams (SNP-019)', 'Genuine landlord leases signed after physical flat inspection and society verification'],
      closest_confusable_scam_ids: [19, 20]
    },
    actor_profile: 'Property-portal fraudsters scraping real listings and posing as uniformed defense personnel.',
    typical_targets: ['relocating_it_workers', 'college_students', 'young_families'],
    typical_channels: ['whatsapp', 'facebook_marketplace', 'email', 'other'],
    scammer_goal: 'Collect pre-viewing token fees, security deposits, and Aadhaar/payslip copies.',
    what_they_steal: ['visiting_token_and_deposits', 'aadhaar_pan_documents', 'salary_payslips', 'tenant_contact_info'],
    artifacts_requested: ['gate_pass_upi_fee', 'aadhaar_pan_photo', 'advance_security_deposit'],
    tactic_tags: ['advance_fee_lure', 'authority_impersonation', 'manufactured_urgency', 'forged_document', 'identity_document_harvest'],
    psychological_triggers: ['housing_scarcity_fomo', 'uniformed_authority_trust', 'bargain_attraction'],
    red_flags: [
      { signal: 'Prime 2BHK/3BHK flat listed at half the local market rent (all-inclusive)', tactic_tag: 'too_good_to_be_true', weight: 0.90, note: 'Unusually cheap rent in metro cities is a primary bait.' },
      { signal: 'Claims to be an Army/CISF/Air Force officer posted out of station and sends a photo of a defense ID card', tactic_tag: 'authority_impersonation', weight: 0.95, note: 'Scammers routinely misuse stolen or forged defense IDs on property portals.' },
      { signal: 'Demands Rs. 1,500-5,000 "refundable gate-pass / visiting token" before the caretaker shows the flat', tactic_tag: 'advance_fee_lure', weight: 0.97, note: 'Never pay a single rupee just to view a rental property.' },
      { signal: 'Claims five other tenants are ready to book today to rush an advance deposit before viewing', tactic_tag: 'manufactured_urgency', weight: 0.91, note: 'Pressure to pay sight-unseen indicates a scam.' }
    ],
    keywords_extra: {
      en: ['visiting token fee', 'cisF officer landlord', 'society gate pass fee', 'pay before seeing flat'],
      hinglish: ['flat visit karne ke paise', 'army officer landlord', 'gate pass token upi', 'rent sasta flat', 'booking token pehle do', 'nakli makaan malik'],
      hi: ['किराया मकान जमा ठगी', 'फ्लैट देखने का टोकन शुल्क', 'नकली आर्मी ऑफिसर मकान मालिक', 'गेट पास फीस धोखाधड़ी', 'सस्ते फ्लैट का झांसा', 'एडवांस सिक्योरिटी डिपॉजिट स्कैम']
    },
    benign_lookalikes: [
      'A broker or owner meeting you physically at the flat with keys and verifying society RWA rules before any token is discussed.',
      'Registered rental agreement executed in person after inspecting ownership documents.'
    ],
    how_users_describe_it: [
      { lang: 'en', text: 'I found a cheap 2BHK flat online; the guy sent an Army ID on WhatsApp and asked for Rs. 2,000 gate-pass token before showing the house, then blocked me.' },
      { lang: 'hinglish', text: 'Flat rent par lene ke liye baat ki toh owner ne Army card bhejkar visiting gate pass ke Rs. 2,500 UPI karwaye aur fir number band kar diya.' },
      { lang: 'hi', text: 'ऑनलाइन सस्ते फ्लैट के मालिक ने खुद को आर्मी अधिकारी बताकर फ्लैट दिखाने से पहले ₹2,000 गेट-पास टोकन यूपीआई से मांगा और फिर ब्लॉक कर दिया।' }
    ],
    stage_flow: [
      { stage_no: 1, stage_name: 'Below-Market Listing Hook', kill_chain_phase: 'lure', scammer_action: 'Posts stolen luxury flat photos at 40-50% below neighborhood rent.', example_phrase: '2BHK fully furnished in Koramangala/Gurgaon at Rs. 9,000/month all inclusive!', observable_cues: ['too_good_to_be_true'], user_intervention: 'Compare rent against local market rates and reverse-search listing photos.', escalation_risk: 'medium' },
      { stage_no: 2, stage_name: 'Defense-Officer Persona & Forged ID', kill_chain_phase: 'pretext', scammer_action: 'Claims out-of-station Army/CISF posting and sends a fake service ID + Aadhaar to win trust.', example_phrase: 'I am an Army officer posted in Leh; check my ID card, I just want a decent family.', observable_cues: ['authority_impersonation', 'forged_document'], user_intervention: 'Never trust WhatsApp ID card images as proof of property ownership.', escalation_risk: 'high' },
      { stage_no: 3, stage_name: 'Competing-Tenant Urgency', kill_chain_phase: 'hook', scammer_action: 'Pressures the seeker claiming multiple tenants are waiting to book the flat today.', example_phrase: 'Five other tenants want to visit today; lock your slot in the next 30 minutes.', observable_cues: ['manufactured_urgency'], user_intervention: 'Refuse artificial booking pressure before physical inspection.', escalation_risk: 'high' },
      { stage_no: 4, stage_name: 'Pre-Viewing Gate-Pass / Token UPI Demand', kill_chain_phase: 'exploitation', scammer_action: 'Demands Rs. 2,000-5,000 visiting card/gate-pass fee or 1-month advance via UPI or fake portal.', example_phrase: 'Pay Rs. 2,000 refundable gate-pass to flat.token@ybl or hxxps://rent-pass[.]example/pay so caretaker opens lock.', observable_cues: ['advance_fee_lure', 'suspicious_link'], user_intervention: 'Stop immediately: never pay to view a rental flat.', escalation_risk: 'critical' },
      { stage_no: 5, stage_name: 'Deposit Re-Extraction & Disappearance', kill_chain_phase: 'monetisation', scammer_action: 'Claims token receipt failed or asks for 1-month security deposit before disappearing.', example_phrase: 'Society manager needs Rs. 18,000 full booking deposit before handover; first Rs. 2,000 will adjust.', observable_cues: ['sunk_cost_trap', 'advance_fee_lure'], user_intervention: 'Stop paying, warn the property portal, and report on 1930.', escalation_risk: 'critical' }
    ],
    related_scam_ids: [
      { scam_id: 19, snp_id: 'SNP-019', relation: 'shared_pretext' },
      { scam_id: 20, snp_id: 'SNP-020', relation: 'shared_channel_mechanism' }
    ],
    likely_next_scam_ids: [19, 20, 48],
    legacy_overrides: [
      {
        source_type: 'scammer_message',
        channel: 'whatsapp',
        language: 'en',
        stage_no: 4,
        text: '2BHK fully furnished flat available at Rs. 9,000/month (all inclusive). I am an Army/CISF officer posted out of station. Pay Rs. 2,000 refundable gate-pass token to flat.visit@okaxis or via hxxps://society-pass[.]example/book so the caretaker can show you the flat.',
        signals: ['too_good_to_be_true', 'authority_impersonation', 'advance_fee_lure', 'suspicious_link'],
        likely_next_step: 'After token payment, scammer asks for full security deposit or blocks you.',
        recommended_intervention: 'Never pay any gate-pass or visiting token before physically inspecting the flat and verifying the owner.',
        split: 'train',
        legacy_source_channel: 'Property Portal / WhatsApp'
      },
      {
        source_type: 'scammer_message',
        channel: 'email',
        language: 'en',
        stage_no: 3,
        text: 'Five other tenants want to book today. Send Aadhaar, payslips, and transfer 1 month security deposit of Rs. 15,000 to 98xxxxxx82 now to lock the apartment before our physical inspection tomorrow.',
        signals: ['manufactured_urgency', 'advance_fee_lure', 'identity_document_harvest'],
        likely_next_step: 'Victim arrives at the address and learns the real owner never listed the flat.',
        recommended_intervention: 'Inspect the flat in person and verify society/owner records before sending deposits or IDs.',
        split: 'train',
        legacy_source_channel: 'Email / Chat'
      }
    ],
    extra_samples: [
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', stage_no: 2, text: 'Namaste, main CISF officer hoon aur abhi transfer ho gaya hai. Mera 2BHK flat sirf Rs. 10,000 rent par hai. Yeh mera Army ID aur Aadhaar dekho, visit ke liye Rs. 2,500 gate pass bhej do.', signals: ['authority_impersonation', 'forged_document', 'advance_fee_lure'], likely_next_step: 'Scammer demands another Rs. 2,500 claiming QR mismatch.', recommended_intervention: 'Fake ID card dekh kar kabhi flat dekhne se pehle paise mat bhejna.', split: 'train' },
      { source_type: 'scammer_message', channel: 'facebook_marketplace', language: 'hi', stage_no: 1, text: 'प्राइम लोकेशन में 2BHK फुली फर्निश्ड फ्लैट मात्र ₹8,500 प्रति माह में उपलब्ध है। कोई ब्रोकरेज नहीं—आज ही विजिट बुक करने के लिए 91xxxxxx71 पर संपर्क करें।', signals: ['too_good_to_be_true'], likely_next_step: 'व्हाट्सएप पर बुलाकर विजिटिंग टोकन शुल्क मांगा जाएगा।', recommended_intervention: 'बाजार से आधे किराए वाले विज्ञापनों की पहले वास्तविक जांच करें।', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', stage_no: 4, text: 'Sir main society gate se bol raha hoon, owner sahab ne kaha hai jab tak Rs. 2,000 visitor entry pass flat.gate@ybl par nahi aayega, chabi nahi de sakte.', signals: ['advance_fee_lure', 'manufactured_urgency'], likely_next_step: 'Once paid, caretaker phone switches off.', recommended_intervention: 'Khud society office ya watchman ke paas jaakar verify karein; online gate-pass fee na dein.', split: 'train' },
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', stage_no: 5, text: 'आपका ₹2,000 विजिट पास हो गया है, लेकिन 3 परिवार और आ रहे हैं—फ्लैट पक्का करने के लिए ₹12,000 सिक्योरिटी अभी यूपीआई करें वरना कल तक बुक हो जाएगा।', signals: ['sunk_cost_trap', 'manufactured_urgency', 'advance_fee_lure'], likely_next_step: 'बड़ी सिक्योरिटी राशि लेने के बाद नंबर बंद हो जाएगा।', recommended_intervention: 'फ्लैट देखे और असली मालिक से मिले बिना एक रुपया जमा न करें।', split: 'train' },
      { source_type: 'scammer_message', channel: 'other', language: 'en', stage_no: 2, text: 'Download our digital tenant verification pass at hxxps://tenant-kyc-pass[.]example/form and upload PAN + Rs. 1,999 refundable society pass before meeting the broker.', signals: ['suspicious_link', 'advance_fee_lure', 'identity_document_harvest'], likely_next_step: 'Harvests PAN/Aadhaar and token payment.', recommended_intervention: 'Do not use external tenant-pass links or pay pre-inspection fees.', split: 'held_out_synthetic' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hi', stage_no: 3, text: 'देखिए आज शाम तक दो और लोग यह फ्लैट लेने आ रहे हैं, अगर आप अभी ₹5,000 टोकन नहीं भेजेंगे तो मैं उन्हें दे दूंगा।', signals: ['manufactured_urgency', 'advance_fee_lure'], likely_next_step: 'जल्दबाजी में किरायेदार टोकन भेज देता है।', recommended_intervention: 'जल्दबाजी के दबाव में बिना फ्लैट देखे टोकन न दें।', split: 'dev' },
      { source_type: 'user_report', channel: 'whatsapp', language: 'en', stage_no: 0, text: 'A landlord claiming to be an Army officer sent a fake ID on WhatsApp and made me pay Rs. 2,000 gate pass and Rs. 10,000 booking token before seeing the flat, then disappeared.', signals: ['authority_impersonation', 'forged_document', 'advance_fee_lure'], likely_next_step: 'Stolen Aadhaar/payslips may also be reused to scam other tenants.', recommended_intervention: 'Report the listing on the property portal, call 1930, and file at cybercrime.gov.in.', split: 'train' },
      { source_type: 'user_report', channel: 'facebook_marketplace', language: 'hi', stage_no: 0, text: 'फेसबुक पर सस्ता फ्लैट देखकर बात की तो उसने खुद को फौजी बताकर विजिट के ₹2,500 यूपीआई से ले लिए और फिर नंबर ब्लॉक कर दिया।', signals: ['authority_impersonation', 'advance_fee_lure'], likely_next_step: 'स्कैमर दूसरे नंबर से सिक्योरिटी के लिए भी कॉल कर सकता है।', recommended_intervention: '1930 पर कॉल करें और cybercrime.gov.in पर यूपीआई आईडी के साथ शिकायत दर्ज करें।', split: 'held_out_synthetic' }
    ]
  },

  19: {
    slug: 'fake-travel-booking-holiday-package-fraud',
    aliases: ['Char Dham Helicopter Booking Scam', 'Fake Flight PNR / Hotel Voucher Fraud', 'Cloned Travel Agency Scam'],
    category: 'travel_booking_fraud',
    taxonomy: { domain: 'ecommerce', vector: 'social_dm', fraud_type: 'fake_travel_pilgrimage_booking', impersonated_entity_type: 'ecommerce' },
    risk_level: 'high',
    severity: { financial_impact: 'high', identity_risk: 'high', urgency_pressure: 'high', target_vulnerability: ['pilgrims', 'senior_citizens', 'holiday_travelers'] },
    summary: 'Fake travel portals and Instagram/WhatsApp agents sell heavily discounted holiday or Char Dham helicopter packages, issue forged PNRs/vouchers, and demand surprise GST surcharges before disappearing.',
    boundaries: {
      includes: ['Fake pilgrimage/helicopter booking portals (Char Dham, Vaishno Devi, Amarnath) and discounted holiday ads', 'Forged flight PNRs or hotel vouchers followed by sudden GST/peak-season fee demands'],
      excludes: ['Overseas work-visa employment scams (SNP-006)', 'Rental flat deposit scams (SNP-018)'],
      closest_confusable_scam_ids: [6, 18, 2]
    },
    actor_profile: 'Seasonal travel-scam networks cloning state tourism/IRCTC/aviation sites and running sponsored Instagram/Google ads.',
    typical_targets: ['religious_pilgrims', 'senior_citizens', 'families_planning_holidays'],
    typical_channels: ['instagram_dm', 'fake_website', 'whatsapp', 'email'],
    scammer_goal: 'Collect advance package payments, harvest passenger IDs, and extract extra fake tax/surcharge payments.',
    what_they_steal: ['travel_advance_and_full_payments', 'upi_and_card_credentials', 'passport_aadhaar_pan_identity_details', 'itinerary_and_contact_details', 'booking_account_access'],
    artifacts_requested: ['50_percent_upi_advance', 'aadhaar_or_passport_copy', 'gst_peak_surcharge', 'pnr_activation_fee'],
    tactic_tags: ['too_good_to_be_true', 'brand_impersonation', 'lookalike_domain', 'forged_document', 'manufactured_urgency'],
    psychological_triggers: ['pilgrimage_devotion', 'holiday_excitement', 'flash_sale_fomo', 'sunk_cost_trap'],
    red_flags: [
      { signal: 'Offers 50-65% off peak-season Kashmir/Bali flights or Char Dham VIP helicopter packages via Instagram ads', tactic_tag: 'too_good_to_be_true', weight: 0.92, note: 'Official pilgrimage helicopter tickets are booked only via verified state/IRCTC portals.' },
      { signal: 'Uses a lookalike travel website (.example/.top/.site) instead of official .gov.in or verified airline portals', tactic_tag: 'lookalike_domain', weight: 0.95, note: 'Always check URL authenticity before entering passenger or payment data.' },
      { signal: 'Asks for 50% advance directly to a personal UPI ID rather than an authorized corporate gateway', tactic_tag: 'advance_fee_lure', weight: 0.93, note: 'Personal UPI transfers offer zero travel-booking protection.' },
      { signal: 'Sends a PDF voucher then suddenly demands extra GST, fuel, or peak-season surcharge within 2 hours to keep tickets active', tactic_tag: 'sunk_cost_trap', weight: 0.94, note: 'Verify the PNR directly on the airline or hotel official website.' }
    ],
    keywords_extra: {
      en: ['vip helicopter booking', '50 percent advance upi', 'gst surcharge voucher', 'pnr not found'],
      hinglish: ['char dham helicopter fraud', 'sasta holiday package', 'fake hotel voucher', 'gst extra maang raha hai', 'flight ticket pnr fake', 'travel agent scam'],
      hi: ['चारधाम हेलीकॉप्टर बुकिंग फ्रॉड', 'फर्जी हॉलिडे पैकेज', 'नकली होटल वाउचर', 'फ्लाइट पीएनआर धोखाधड़ी', 'अतिरिक्त जीएसटी शुल्क मांगना', 'सस्ता यात्रा पैकेज स्कैम']
    },
    benign_lookalikes: [
      'Official IRCTC HeliYatra (.irctc.co.in) or state tourism booking confirmation verifiable on the official portal.',
      'Airline ticket whose PNR resolves directly on the carrier official Manage Booking page.'
    ],
    how_users_describe_it: [
      { lang: 'en', text: 'I booked a discounted Char Dham helicopter package from a sponsored link via UPI, got a PDF ticket, and then they asked for Rs. 4,500 GST surcharge—when I checked with the operator, no booking existed.' },
      { lang: 'hinglish', text: 'Instagram ad se Kashmir package book karke Rs. 20,000 advance diya, ab nakli voucher bhejkar Rs. 6,000 GST aur maang rahe hain.' },
      { lang: 'hi', text: 'चारधाम हेलीकॉप्टर बुकिंग के लिए एक वेबसाइट पर ₹18,000 यूपीआई से दिए, बाद में नकली टिकट निकला और जीएसटी के नाम पर और पैसे मांगे गए।' }
    ],
    stage_flow: [
      { stage_no: 1, stage_name: 'Flash Deal / Pilgrimage Ad Hook', kill_chain_phase: 'lure', scammer_action: 'Runs Instagram/Google ads promising 60% off holiday packages or guaranteed Char Dham helicopter seats.', example_phrase: 'Flash Deal! Char Dham VIP Helicopter Package at 65% OFF—limited seats!', observable_cues: ['too_good_to_be_true', 'brand_impersonation'], user_intervention: 'Book pilgrimage/airline tickets only via official .gov.in/IRCTC or verified operators.', escalation_risk: 'medium' },
      { stage_no: 2, stage_name: 'Passenger ID & Advance UPI Payment', kill_chain_phase: 'exploitation', scammer_action: 'Collects Aadhaar/passport details and demands 50% advance via personal UPI or lookalike site.', example_phrase: 'Pay 50% advance Rs. 16,000 to heli.yatra@okaxis or hxxps://chardham-heli[.]example/pay today.', observable_cues: ['advance_fee_lure', 'lookalike_domain', 'identity_document_harvest'], user_intervention: 'Verify the agency GSTIN, domain, and official booking channel before paying.', escalation_risk: 'critical' },
      { stage_no: 3, stage_name: 'Forged PNR / Hotel Voucher Delivery', kill_chain_phase: 'hook', scammer_action: 'Emails or WhatsApps a polished PDF voucher with fake PNR/hotel codes.', example_phrase: 'Your booking voucher #TRV-8821 is generated! Check attached flight & hotel itinerary.', observable_cues: ['forged_document'], user_intervention: 'Verify the PNR independently on the airline/hotel official website or toll-free desk.', escalation_risk: 'high' },
      { stage_no: 4, stage_name: 'Surprise GST / Surcharge Demand', kill_chain_phase: 'escalation', scammer_action: 'Demands immediate extra GST, aviation tax, or peak-season surcharge threatening ticket cancellation.', example_phrase: 'Pay additional Rs. 4,500 GST surcharge within 2 hours to keep your tickets active.', observable_cues: ['sunk_cost_trap', 'manufactured_urgency'], user_intervention: 'Stop paying immediately; real airlines do not threaten cancellation over WhatsApp GST asks.', escalation_risk: 'critical' },
      { stage_no: 5, stage_name: 'No Reservation Found & Ghosting', kill_chain_phase: 'monetisation', scammer_action: 'Blocks the traveler before departure or leaves them stranded with nonexistent bookings.', example_phrase: 'Airline/hotel confirms PNR is invalid and agent phone 98xxxxxx95 is switched off.', observable_cues: ['sunk_cost_trap'], user_intervention: 'Preserve receipts/vouchers and report immediately at 1930 and cybercrime.gov.in.', escalation_risk: 'critical' }
    ],
    related_scam_ids: [
      { scam_id: 6, snp_id: 'SNP-006', relation: 'shared_pretext' },
      { scam_id: 18, snp_id: 'SNP-018', relation: 'shared_pretext' },
      { scam_id: 2, snp_id: 'SNP-002', relation: 'shared_payment_mechanism' }
    ],
    likely_next_scam_ids: [2, 18, 48],
    legacy_overrides: [
      {
        source_type: 'scammer_message',
        channel: 'instagram_dm',
        language: 'en',
        stage_no: 2,
        text: 'Flash Deal! 5N/6D Kashmir / Bali / Char Dham VIP Helicopter Package at 65% OFF! Limited seats—pay 50% advance Rs. 18,000 via UPI to travel.vip@ybl or at hxxps://chardham-heli[.]example/book today to receive your confirmed PNR.',
        signals: ['too_good_to_be_true', 'advance_fee_lure', 'suspicious_link'],
        likely_next_step: 'Agent sends a fake PDF voucher and then demands GST surcharge.',
        recommended_intervention: 'Book Char Dham helicopters only via the official IRCTC HeliYatra portal.',
        split: 'train',
        legacy_source_channel: 'Instagram Ad / WhatsApp'
      },
      {
        source_type: 'scammer_message',
        channel: 'email',
        language: 'en',
        stage_no: 4,
        text: 'Your booking voucher #TRV-7741 is generated! Please pay an additional Rs. 4,500 GST and peak-season surcharge to 98xxxxxx95 within 2 hours to keep your flight tickets active.',
        signals: ['forged_document', 'sunk_cost_trap', 'manufactured_urgency'],
        likely_next_step: 'Victim pays surcharge and still ends up with a nonexistent ticket.',
        recommended_intervention: 'Verify the PNR directly on the airline or hotel official site before paying a single rupee more.',
        split: 'train',
        legacy_source_channel: 'Email / WhatsApp'
      }
    ],
    extra_samples: [
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', stage_no: 1, text: 'Kedarnath & Char Dham Helicopter ticket guaranteed! Sirf Rs. 5,999 per person VIP darshan ke sath. Seat book karne ke liye 98xxxxxx77 par Aadhaar aur advance bhejein.', signals: ['too_good_to_be_true', 'brand_impersonation', 'identity_document_harvest'], likely_next_step: 'Scammer takes advance UPI and issues forged helicopter pass.', recommended_intervention: 'Official IRCTC HeliYatra ke alawa kisi WhatsApp agent se helicopter ticket na lein.', split: 'train' },
      { source_type: 'scammer_message', channel: 'fake_website', language: 'hi', stage_no: 2, text: 'धमाका ऑफर: गोवा और मनाली 4-स्टार होटल पैकेज 60% छूट पर! hxxps://holiday-yatra[.]example/pay पर तुरंत 50% एडवांस ₹12,500 जमा करें और कन्फर्म वाउचर पाएं।', signals: ['too_good_to_be_true', 'lookalike_domain', 'advance_fee_lure'], likely_next_step: 'नकली होटल वाउचर भेजकर बाद में जीएसटी शुल्क मांगा जाएगा।', recommended_intervention: 'संदिग्ध वेबसाइट पर भुगतान से पहले होटल से सीधे फोन कर पुष्टि करें।', split: 'train' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', stage_no: 4, text: 'Sir aapka Goa flight PNR hold ho gaya hai kyunki peak-season aviation tax baki hai. 1 ghante mein Rs. 5,200 yatra.tax@okicici par bhejein warna ticket cancel ho jayega.', signals: ['sunk_cost_trap', 'manufactured_urgency', 'forged_document'], likely_next_step: 'Victim loses extra money on a fake PNR.', recommended_intervention: 'Airline ki official website par PNR check karein; koi extra tax aise nahi lagta.', split: 'train' },
      { source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', stage_no: 3, text: 'आपका चारधाम यात्रा टिकट और होटल वाउचर #YAT-9920 तैयार है। कृपया अपने परिवार के आधार कार्ड भेजें और शेष ₹9,000 आज ही जमा कर दें।', signals: ['forged_document', 'identity_document_harvest'], likely_next_step: 'होटल या हेलीकॉप्टर ऑपरेटर से जांचने पर बुकिंग नहीं मिलेगी।', recommended_intervention: 'शेष राशि देने से पहले सीधे होटल या आधिकारिक पोर्टल पर बुकिंग नंबर जांचें।', split: 'train' },
      { source_type: 'scammer_message', channel: 'sms', language: 'en', stage_no: 1, text: 'Summer Flash Sale: International Dubai 4N package Rs. 19,999 including flights! Book in 30 mins at hxxps://dubai-flash-trip[.]example/offer or call 91xxxxxx84.', signals: ['too_good_to_be_true', 'suspicious_link', 'manufactured_urgency'], likely_next_step: 'Redirects to WhatsApp agent requesting advance UPI.', recommended_intervention: 'Ignore unrealistically discounted SMS travel links.', split: 'held_out_synthetic' },
      { source_type: 'scammer_call_script', channel: 'phone_call', language: 'hi', stage_no: 5, text: 'सर आपकी बुकिंग #YAT-9920 सिस्टम से रद्द दिखा रही है क्योंकि समय पर जीएसटी जमा नहीं हुआ; एडवांस वापस पाने के लिए hxxps://yatra-refund[.]example/claim पर ₹3,000 री-इश्यू शुल्क भरें।', signals: ['sunk_cost_trap', 'suspicious_link', 'manufactured_urgency'], likely_next_step: 'अतिरिक्त पैसे लेने के बाद एजेंट फोन पूरी तरह बंद कर देगा।', recommended_intervention: 'होटल या एयरलाइन के आधिकारिक नंबर पर सीधे कॉल करें और कोई अतिरिक्त शुल्क न दें।', split: 'dev' },
      { source_type: 'user_report', channel: 'fake_website', language: 'en', stage_no: 0, text: 'I booked Char Dham helicopter tickets on a lookalike website via UPI Rs. 22,000, received a fake PDF boarding pass, and later the airline/helipad told me no booking existed.', signals: ['lookalike_domain', 'forged_document', 'advance_fee_lure'], likely_next_step: 'Fake agent may offer a paid refund portal.', recommended_intervention: 'Report the fraudulent domain and UPI IDs immediately on 1930 and cybercrime.gov.in.', split: 'train' },
      { source_type: 'user_report', channel: 'instagram_dm', language: 'hi', stage_no: 0, text: 'इंस्टाग्राम विज्ञापन देखकर सस्ते कश्मीर टूर पैकेज के लिए ₹18,000 यूपीआई से भेजे, उन्होंने नकली होटल वाउचर दिया और फिर फोन बंद कर लिया।', signals: ['too_good_to_be_true', 'forged_document', 'advance_fee_lure'], likely_next_step: 'ठग दूसरे नंबर से रिफंड का झांसा देकर दोबारा ठगी कर सकते हैं।', recommended_intervention: 'तुरंत 1930 पर कॉल करें और cybercrime.gov.in पर भुगतान रसीद के साथ शिकायत दर्ज करें।', split: 'held_out_synthetic' }
    ]
  }
};

/**
 * Hard Negatives for Part 1 (>= 24 items covering all 19 scams across en, hinglish, hi).
 */
const PART_1_HARD_NEGATIVES_RAW = [
  {
    hn_id: 'HN-P1-001',
    category: 'banking_otp',
    resembles_scam_ids: [1, 11],
    channel: 'sms',
    language: 'en',
    text: 'Dear Customer, for support regarding your card or UPI dispute, please use the Help section inside your official mobile banking app or call the number printed on the back of your card. Bank staff never ask for OTP or AnyDesk.',
    why_benign: 'Directs user to the official app and card-back number while explicitly warning against sharing OTP or remote access.',
    distinguishing_cues: ['no external link or personal mobile number', 'advises checking inside official app', 'explicitly rejects OTP and remote-access requests'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P1-002',
    category: 'ecommerce_refund',
    resembles_scam_ids: [2, 3],
    channel: 'sms',
    language: 'en',
    text: 'Your return for Order #OD-77219 is completed. Rs. 2,499 has been automatically initiated to your original UPI/bank account and will reflect in 3-5 business days. No PIN or action is needed.',
    why_benign: 'Automatic source-account refund notice with zero links, zero QR codes, and explicit statement that no PIN is required.',
    distinguishing_cues: ['automatic refund to original payment method', 'no external URL or phone number', 'states no PIN or action required'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P1-003',
    category: 'ecommerce_refund',
    resembles_scam_ids: [2, 3],
    channel: 'whatsapp',
    language: 'hinglish',
    text: 'Aapke cancelled order ka Rs. 1,499 refund process ho gaya hai aur 3 din mein original bank account mein aa jayega. Status dekhne ke liye apna official shopping app kholein; kisi bhi QR ya link ki zaroorat nahi hai.',
    why_benign: 'Confirms automatic refund inside official app with no QR scan, no collect request, and no external URL.',
    distinguishing_cues: ['directs user to official app', 'no QR scan or UPI PIN requested', 'standard multi-day bank settlement timeline'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P1-004',
    category: 'job_offer',
    resembles_scam_ids: [4, 5],
    channel: 'email',
    language: 'en',
    text: 'Thank you for applying for Operations Analyst via our official careers portal. Your technical interview is scheduled for Thursday at 11:00 AM. We never charge candidates any registration or document-verification fee.',
    why_benign: 'Standard interview invitation referencing a scheduled interview with zero upfront fees or personal document demands.',
    distinguishing_cues: ['requires actual interview rather than direct joining', 'no registration or verification fee', 'no urgency payment deadline'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P1-005',
    category: 'job_offer',
    resembles_scam_ids: [4, 5, 9],
    channel: 'whatsapp',
    language: 'hi',
    text: 'आपका साक्षात्कार कल सुबह 11 बजे हमारे कार्यालय में निर्धारित है। कृपया केवल अपना रिज्यूमे लाएं; हमारी कंपनी किसी भी प्रकार का पंजीकरण या प्रशिक्षण शुल्क नहीं लेती है।',
    why_benign: 'In-person scheduled interview notice requiring zero upfront money, no e-stamp penalty, and no Telegram task deposit.',
    distinguishing_cues: ['scheduled in-person interview', 'explicitly states zero registration/training fee', 'no external payment link or UPI ID'],
    split: 'held_out_synthetic'
  },
  {
    hn_id: 'HN-P1-006',
    category: 'government_notice',
    resembles_scam_ids: [6, 19],
    channel: 'email',
    language: 'en',
    text: 'MEA eMigrate Advisory: Before accepting any overseas job offer, verify whether the recruiting agent holds a valid license at hxxps://emigrate[.]gov[.]in and never pay visa fees to personal UPI handles.',
    why_benign: 'Official government advisory pointing strictly to .gov.in and warning against personal UPI visa payments.',
    distinguishing_cues: ['official .gov.in domain', 'educational verification guidance', 'warns against personal UPI payments'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P1-007',
    category: 'police_legal_notice',
    resembles_scam_ids: [7, 8],
    channel: 'sms',
    language: 'hi',
    text: 'साइबर दोस्त जागरूकता संदेश: पुलिस, सीबीआई या आरबीआई कभी भी व्हाट्सएप वीडियो कॉल पर डिजिटल अरेस्ट नहीं करते और न ही जांच के लिए पैसे मांगते हैं। संदिग्ध कॉल 1930 पर रिपोर्ट करें।',
    why_benign: 'Genuine public-awareness SMS explaining that Digital Arrest does not exist and referencing helpline 1930.',
    distinguishing_cues: ['mentions official 1930 helpline', 'no threat of arrest or disconnection', 'no request for money or video call'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P1-008',
    category: 'telecom_kyc',
    resembles_scam_ids: [7, 17],
    channel: 'sms',
    language: 'en',
    text: 'Telecom Reminder: Your mobile KYC verification is due next month. Please visit your nearest authorized store with original ID or check inside the official carrier app. We do not call asking to press 9.',
    why_benign: 'Normal telecom reminder pointing to authorized physical store or official app with no immediate disconnection panic.',
    distinguishing_cues: ['points to official store or app', 'no 2-hour disconnection threat', 'no external link or IVR transfer'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P1-009',
    category: 'courier_delivery',
    resembles_scam_ids: [8, 10],
    channel: 'sms',
    language: 'en',
    text: 'Courier Update: Your shipment AWB-449102 is out for delivery today. Share the 4-digit delivery code only with the delivery partner at your doorstep after receiving the parcel.',
    why_benign: 'Normal doorstep delivery OTP notice with no customs contraband accusation, no link, and no advance payment.',
    distinguishing_cues: ['no contraband or police threat', 'no external payment link', 'delivery code shared only in person at doorstep'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P1-010',
    category: 'courier_delivery',
    resembles_scam_ids: [8, 10],
    channel: 'sms',
    language: 'hinglish',
    text: 'Aapka India Post speed post article aaj deliver hone wala hai. Tracking check karne ke liye official portal hxxps://www[.]indiapost[.]gov[.]in par jayein; koi customs ya clearance fee nahi hai.',
    why_benign: 'Official .gov.in tracking reminder explicitly stating no customs fee applies.',
    distinguishing_cues: ['official .gov.in domain', 'no police/customs escalation', 'no fee demanded'],
    split: 'held_out_synthetic'
  },
  {
    hn_id: 'HN-P1-011',
    category: 'job_offer',
    resembles_scam_ids: [9],
    channel: 'email',
    language: 'en',
    text: 'Freelance Milestone Approved: Your completed design milestone on our verified platform has cleared review and Rs. 12,000 is queued for direct NEFT payout to your bank without any deposit or tax recharge.',
    why_benign: 'Legitimate freelance payout requiring zero worker deposit, zero credit-score top-up, and no Telegram migration.',
    distinguishing_cues: ['direct payout without prepaid deposit', 'no credit-score or combo freeze', 'no Telegram group redirect'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P1-012',
    category: 'upi_transaction',
    resembles_scam_ids: [10, 16],
    channel: 'whatsapp',
    language: 'hinglish',
    text: 'Hey, kal shaam ko coffee par milte hain? Maine apne purane saved number se message kiya hai—agar urgent ho toh seedha call kar lena, koi paise ya link ki baat nahi hai.',
    why_benign: 'Normal everyday message from a known friend on their saved number with no emergency loan, gift parcel, or secrecy.',
    distinguishing_cues: ['known friend on saved number', 'suggests normal in-person meetup or call', 'no money or private photo request'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P1-013',
    category: 'banking_otp',
    resembles_scam_ids: [11, 1],
    channel: 'sms',
    language: 'hi',
    text: 'बैंक सुरक्षा अलर्ट: केवाईसी या रिफंड के लिए कभी भी एनीडेस्क, टीमव्यूअर या क्विकसपोर्ट ऐप डाउनलोड न करें। किसी को 9 अंकों का स्क्रीन शेयर कोड या ओटीपी न बताएं।',
    why_benign: 'Official bank security awareness alert warning against remote-access apps and OTP sharing.',
    distinguishing_cues: ['explicit anti-scam warning', 'no link or support callback number', 'no demand for code or installation'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P1-014',
    category: 'upi_transaction',
    resembles_scam_ids: [12, 14],
    channel: 'email',
    language: 'en',
    text: 'Reminder: Invoice #INV-4092 is due next Friday. Please remit via standard ERP approval strictly to our existing registered beneficiary bank account on file; there is no change in our bank details.',
    why_benign: 'Normal B2B invoice reminder confirming existing ERP beneficiary details with zero bank-change or urgency bypass.',
    distinguishing_cues: ['confirms existing account on file', 'follows standard ERP approval', 'no urgency cutoff bypass'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P1-015',
    category: 'banking_otp',
    resembles_scam_ids: [12, 14],
    channel: 'whatsapp',
    language: 'hinglish',
    text: 'Accounts team, vendor ne email par naye bank details bheje hain toh pehle ERP mein saved unke purane landline number par call karke verify kar lo aur director ka dual approval le lo.',
    why_benign: 'Internal corporate control reminder enforcing out-of-band phone verification and dual approval.',
    distinguishing_cues: ['enforces out-of-band callback verification', 'requires dual approval', 'no secret bypass payment'],
    split: 'held_out_synthetic'
  },
  {
    hn_id: 'HN-P1-016',
    category: 'upi_transaction',
    resembles_scam_ids: [13, 15],
    channel: 'phone_call',
    language: 'hi',
    text: 'पापा मैं अपने इसी पुराने नंबर से बोल रहा हूं, मेरी ट्रेन समय पर पहुंच गई है और मैं घर आ रहा हूं। शाम को मिलते हैं, किसी पैसे की जरूरत नहीं है।',
    why_benign: 'Normal family call from the relative known saved number with zero distress, secrecy, or money demand.',
    distinguishing_cues: ['call from saved family number', 'no accident/arrest crisis', 'no secrecy or UPI demand'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P1-017',
    category: 'banking_otp',
    resembles_scam_ids: [13, 14, 15],
    channel: 'whatsapp',
    language: 'en',
    text: 'Family Safety Reminder: Always verify urgent emergency or boss payment requests by hanging up and calling back on the person previously saved contact number or checking your family safe word.',
    why_benign: 'Educational safety tip advising callback verification on saved numbers.',
    distinguishing_cues: ['educational safety guidance', 'no payment or link requested', 'encourages out-of-band verification'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P1-018',
    category: 'telecom_kyc',
    resembles_scam_ids: [17],
    channel: 'sms',
    language: 'en',
    text: 'Your bank security profile updated successfully following your branch visit. Voice banking remains optional and requires your TPIN plus OTP inside the official app. If not done by you, call 1800-XXX-XXXX.',
    why_benign: 'Confirmation of an in-branch user-initiated update noting TPIN + OTP protections and no request to repeat phrases.',
    distinguishing_cues: ['confirms in-branch request', 'states TPIN + OTP required', 'does not ask to record voice passphrase'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P1-019',
    category: 'ecommerce_refund',
    resembles_scam_ids: [18],
    channel: 'whatsapp',
    language: 'hinglish',
    text: 'Namaste, aap kal sham 5 baje flat dekhne aa sakte hain, main khud society gate par milunga. Flat dekhne ke baad pasand aaye toh hi agreement ke waqt token ki baat karenge; visit ke koi paise nahi hain.',
    why_benign: 'Genuine rental viewing invitation with physical meeting and explicit statement that visiting is free.',
    distinguishing_cues: ['physical flat inspection before any money', 'explicitly states zero visiting/gate-pass fee', 'no defense-officer ID urgency'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P1-020',
    category: 'ecommerce_refund',
    resembles_scam_ids: [18],
    channel: 'email',
    language: 'hi',
    text: 'प्रिय किरायेदार, कल सुबह 11 बजे सोसायटी कार्यालय में मकान के असली दस्तावेज और मालिक की पहचान की जांच के बाद ही पंजीकृत किराया अनुबंध पर हस्ताक्षर होंगे। देखने का कोई शुल्क नहीं है।',
    why_benign: 'Transparent rental agreement notice verifying ownership documents at the society office with zero pre-visit fee.',
    distinguishing_cues: ['society office ownership verification', 'zero pre-viewing charge', 'no urgency payment link'],
    split: 'held_out_synthetic'
  },
  {
    hn_id: 'HN-P1-021',
    category: 'government_notice',
    resembles_scam_ids: [19],
    channel: 'sms',
    language: 'en',
    text: 'IRCTC HeliYatra Update: Your Char Dham helicopter ticket booked via hxxps://heliyatra[.]irctc[.]co[.]in is confirmed. Verify PNR status inside the official IRCTC portal; no agent GST surcharge applies.',
    why_benign: 'Official IRCTC HeliYatra domain notification with zero personal UPI or extra GST surcharge demand.',
    distinguishing_cues: ['official irctc.co.in domain', 'states no extra agent GST applies', 'verifiable inside official portal'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P1-022',
    category: 'ecommerce_refund',
    resembles_scam_ids: [19],
    channel: 'email',
    language: 'hi',
    text: 'आपकी फ्लाइट बुकिंग #PNR-88412 कन्फर्म हो गई है। आप सीधे एयरलाइन की आधिकारिक वेबसाइट पर मैनेज बुकिंग में जाकर टिकट जांच सकते हैं; किसी अतिरिक्त टैक्स या कॉल की आवश्यकता नहीं है।',
    why_benign: 'Normal flight confirmation pointing to official airline Manage Booking with zero surprise surcharge.',
    distinguishing_cues: ['directs to official airline Manage Booking', 'no extra GST/surcharge threat', 'no personal UPI ID'],
    split: 'held_out_synthetic'
  },
  {
    hn_id: 'HN-P1-023',
    category: 'banking_otp',
    resembles_scam_ids: [1, 2, 11],
    channel: 'sms',
    language: 'hinglish',
    text: 'RBI Kehta Hai: Paise paane ke liye kabhi UPI PIN ya QR scan ki zaroorat nahi hoti. Hamesha official bank app mein balance check karein aur dhokhadhadi par 1930 par call karein.',
    why_benign: 'Official RBI Kehta Hai consumer education message.',
    distinguishing_cues: ['official awareness advisory', 'mentions 1930 helpline', 'no link or money demand'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P1-024',
    category: 'police_legal_notice',
    resembles_scam_ids: [7, 8, 16],
    channel: 'sms',
    language: 'en',
    text: 'I4C Cyber Safety Tip: Never pay blackmailers or callers threatening online arrest. Save screenshots, lock social media privacy, and file a report directly at hxxps://cybercrime[.]gov[.]in or dial 1930.',
    why_benign: 'Official I4C safety guidance pointing to cybercrime.gov.in and 1930.',
    distinguishing_cues: ['official .gov.in domain', 'mentions 1930 helpline', 'advises against paying blackmailers'],
    split: 'held_out_synthetic'
  },
  {
    hn_id: 'HN-P1-025',
    category: 'job_offer',
    resembles_scam_ids: [4, 6, 9],
    channel: 'sms',
    language: 'hinglish',
    text: 'Rozgar Mela Notice: Sarkari aur verified private naukriyon ke liye sirf hxxps://ncs[.]gov[.]in par apply karein. Kisi bhi agent ko registration ya visa fee na dein.',
    why_benign: 'Official National Career Service (.gov.in) advisory warning against paying job agents.',
    distinguishing_cues: ['official .gov.in domain', 'warns against agent registration fees', 'no personal contact or UPI'],
    split: 'held_out_synthetic'
  }
];

function buildCanonicalScam(legacy) {
  const id = legacy.scam_id;
  const spec = SCAM_SPECS[id];
  if (!spec) {
    throw new Error(`Missing SCAM_SPECS entry for scam_id=${id}`);
  }

  const snpId = `SNP-${pad3(id)}`;

  // Merge legacy keywords (preserving 100%) + expanded keywords
  const enKw = Array.from(new Set([
    ...legacy.keywords.map((k) => k.toLowerCase()),
    ...spec.keywords_extra.en
  ]));
  const hinglishKw = Array.from(new Set(spec.keywords_extra.hinglish));
  const hiKw = Array.from(new Set(spec.keywords_extra.hi));
  const keywords = { en: enKw, hinglish: hinglishKw, hi: hiKw };

  // Build samples: legacy overrides (matching 1:1 count of legacy.messages) + extra_samples
  assert.equal(spec.legacy_overrides.length, legacy.messages.length, `Scam ${id} legacy_overrides count mismatch`);

  const rawSamples = [
    ...spec.legacy_overrides,
    ...spec.extra_samples
  ];
  const samples = rawSamples.map((raw, idx) => buildSample(id, idx, raw, spec.stage_flow));

  // Provenance sources: preserve all legacy sources + any extra citations
  const legacySources = (legacy.sources || []).map((s) => `${s.source_type}: ${s.reference}`);
  const extraSources = (spec.provenance_extra_sources || []).map((s) => `${s.source_type}: ${s.reference}`);
  const sources = Array.from(new Set([
    ...legacySources,
    ...extraSources,
    'Advisory Standard: I4C / cybercrime.gov.in & 1930 National Cyber Crime Helpline'
  ]));

  const howItWasExposed = spec.how_it_was_exposed || legacy.how_it_was_exposed;

  return {
    scam_id: id,
    snp_id: snpId,
    slug: spec.slug,
    scam_name: legacy.scam_name,
    aliases: spec.aliases,

    category: spec.category,
    taxonomy: spec.taxonomy,
    risk_level: spec.risk_level,
    severity: spec.severity,

    profile: {
      what_it_is: legacy.what_it_is,
      summary: spec.summary,
      boundaries: spec.boundaries,
      how_it_unfolds: legacy.how_it_unfolds,
      updated_variants: [legacy.updated_version],
      how_it_was_exposed: howItWasExposed,
      actor_profile: spec.actor_profile,
      typical_targets: spec.typical_targets,
      typical_channels: spec.typical_channels,
      scammer_goal: spec.scammer_goal,
      what_they_steal: spec.what_they_steal,
      legacy_what_they_steal: legacy.what_they_steal,
      artifacts_requested: spec.artifacts_requested,
      detection_guidance: legacy.features
    },

    tactic_tags: spec.tactic_tags,
    psychological_triggers: spec.psychological_triggers,
    red_flags: buildRedFlags(id, spec.red_flags),

    keywords,
    weighted_keywords: makeWeightedKeywords(keywords),
    benign_lookalikes: spec.benign_lookalikes,
    how_users_describe_it: spec.how_users_describe_it,
    stage_flow: spec.stage_flow,
    samples,

    user_warning_text: makeWarning(legacy.scam_name),
    preventive_actions: [
      ...spec.red_flags.map((r) => r.note),
      'Pause and verify independently via an official app, website, or previously saved phone number.'
    ],
    recovery: [
      'Immediately stop all communication and do not make any further payments or share new codes.',
      'Contact your bank or UPI app fraud desk right away to freeze compromised accounts, cards, or UPI IDs.',
      'Preserve all chat screenshots, UTR/transaction IDs, phone numbers, and defanged URLs as evidence.',
      'Uninstall any remote-access or suspicious APK apps and reset passwords from a clean device.'
    ],
    reporting: DEFAULT_REPORTING,

    related_scam_ids: spec.related_scam_ids,
    likely_next_scam_ids: spec.likely_next_scam_ids,

    provenance: {
      source_part: 1,
      original_id: String(id),
      sources,
      legacy_fields_preserved: [
        'scam_id', 'scam_name', 'what_it_is', 'how_it_unfolds', 'updated_version',
        'how_it_was_exposed', 'what_they_steal', 'features', 'keywords', 'messages', 'sources'
      ],
      audit_status: 'canonical_v2_verified',
      synthetic_only: true
    }
  };
}

function buildHardNegatives() {
  return PART_1_HARD_NEGATIVES_RAW.map((item) => ({
    ...item,
    normalized_text: normalizeForEmbedding(item.text),
    extracted_features: extractFeatures(item.text)
  }));
}

function validatePart1(canonicalScams, hardNegatives) {
  const errors = [];
  const requiredTopKeys = [
    'scam_id', 'snp_id', 'slug', 'scam_name', 'aliases', 'category', 'taxonomy',
    'risk_level', 'severity', 'profile', 'tactic_tags', 'psychological_triggers',
    'red_flags', 'keywords', 'weighted_keywords', 'benign_lookalikes',
    'how_users_describe_it', 'stage_flow', 'samples', 'user_warning_text',
    'preventive_actions', 'recovery', 'reporting', 'related_scam_ids',
    'likely_next_scam_ids', 'provenance'
  ];

  if (canonicalScams.length !== 19) {
    errors.push(`Expected 19 canonical scams, got ${canonicalScams.length}`);
  }

  const seenIds = new Set();
  let totalSamples = 0;
  const splitCounts = { train: 0, dev: 0, held_out_synthetic: 0 };
  const langCounts = { en: 0, hinglish: 0, hi: 0 };
  const sourceTypeCounts = { scammer_message: 0, scammer_call_script: 0, user_report: 0 };
  const unmaskedUrlRegex = /\bhttps?:\/\/(?!\s|$)/i;
  const livePhoneRegex = /(?<!\d)[6-9]\d{9}(?!\d)/;

  for (let i = 0; i < canonicalScams.length; i++) {
    const s = canonicalScams[i];
    const expectedId = i + 1;
    if (s.scam_id !== expectedId) errors.push(`Expected scam_id=${expectedId}, got ${s.scam_id}`);
    if (seenIds.has(s.scam_id)) errors.push(`Duplicate scam_id=${s.scam_id}`);
    seenIds.add(s.scam_id);

    for (const k of requiredTopKeys) {
      if (s[k] === undefined || s[k] === null) {
        errors.push(`Scam ${s.scam_id} missing key: ${k}`);
      }
    }

    if (!CANONICAL_DOMAINS.has(s.taxonomy.domain)) errors.push(`Scam ${s.scam_id} invalid domain: ${s.taxonomy.domain}`);
    if (!CANONICAL_VECTORS.has(s.taxonomy.vector)) errors.push(`Scam ${s.scam_id} invalid vector: ${s.taxonomy.vector}`);
    if (!CANONICAL_IMPERSONATED.has(s.taxonomy.impersonated_entity_type)) errors.push(`Scam ${s.scam_id} invalid impersonated_entity_type: ${s.taxonomy.impersonated_entity_type}`);
    if (!CANONICAL_RISK_LEVELS.has(s.risk_level)) errors.push(`Scam ${s.scam_id} invalid risk_level: ${s.risk_level}`);

    // Keywords >= 10 en, >= 6 hinglish, >= 6 hi
    if (s.keywords.en.length < 10) errors.push(`Scam ${s.scam_id} en keywords < 10 (${s.keywords.en.length})`);
    if (s.keywords.hinglish.length < 6) errors.push(`Scam ${s.scam_id} hinglish keywords < 6 (${s.keywords.hinglish.length})`);
    if (s.keywords.hi.length < 6) errors.push(`Scam ${s.scam_id} hi keywords < 6 (${s.keywords.hi.length})`);

    // Stage flow 4-5 numbered stages
    if (s.stage_flow.length < 4 || s.stage_flow.length > 5) {
      errors.push(`Scam ${s.scam_id} stage_flow length ${s.stage_flow.length} not in 4..5`);
    }
    s.stage_flow.forEach((st, idx) => {
      if (st.stage_no !== idx + 1) errors.push(`Scam ${s.scam_id} stage_no sequence mismatch at ${idx}`);
    });

    // how_users_describe_it must cover en, hinglish, hi
    const descLangs = new Set(s.how_users_describe_it.map((d) => d.lang));
    for (const l of ['en', 'hinglish', 'hi']) {
      if (!descLangs.has(l)) errors.push(`Scam ${s.scam_id} how_users_describe_it missing lang=${l}`);
      if (!s.user_warning_text[l]) errors.push(`Scam ${s.scam_id} user_warning_text missing lang=${l}`);
    }

    // Samples >= 8 and stage coverage + multilingual + train presence
    if (s.samples.length < 8) errors.push(`Scam ${s.scam_id} samples < 8 (${s.samples.length})`);

    const coveredStages = new Set();
    const scamLangs = new Set();
    const trainLangs = new Set();
    const scamSourceTypes = new Set();
    let hasRichSignal = false;

    for (const sm of s.samples) {
      totalSamples++;
      if (!CANONICAL_CHANNELS.has(sm.channel)) errors.push(`Scam ${s.scam_id} sample ${sm.sample_id} invalid channel: ${sm.channel}`);
      if (!CANONICAL_SOURCE_TYPES.has(sm.source_type)) errors.push(`Scam ${s.scam_id} sample ${sm.sample_id} invalid source_type: ${sm.source_type}`);
      if (!CANONICAL_LANGUAGES.has(sm.language)) errors.push(`Scam ${s.scam_id} sample ${sm.sample_id} invalid language: ${sm.language}`);
      if (!CANONICAL_SPLITS.has(sm.split)) errors.push(`Scam ${s.scam_id} sample ${sm.sample_id} invalid split: ${sm.split}`);

      splitCounts[sm.split]++;
      langCounts[sm.language]++;
      sourceTypeCounts[sm.source_type]++;
      scamLangs.add(sm.language);
      scamSourceTypes.add(sm.source_type);
      if (sm.split === 'train') trainLangs.add(sm.language);

      if (sm.source_type === 'user_report') {
        if (sm.stage_no < 0 || sm.stage_no > s.stage_flow.length) {
          errors.push(`Scam ${s.scam_id} user_report ${sm.sample_id} stage_no out of bounds: ${sm.stage_no}`);
        }
      } else {
        if (sm.stage_no < 1 || sm.stage_no > s.stage_flow.length) {
          errors.push(`Scam ${s.scam_id} ${sm.sample_id} stage_no out of bounds: ${sm.stage_no}`);
        }
        coveredStages.add(sm.stage_no);
      }

      // Safety checks: zero live URLs (must be hxxp/hxxps with [.]), zero unmasked 10-digit phones
      if (unmaskedUrlRegex.test(sm.text)) {
        errors.push(`Scam ${s.scam_id} ${sm.sample_id} contains un-defanged URL in text: ${sm.text}`);
      }
      if (livePhoneRegex.test(sm.text)) {
        errors.push(`Scam ${s.scam_id} ${sm.sample_id} contains unmasked 10-digit phone in text: ${sm.text}`);
      }

      // Normalization parity check
      if (sm.normalized_text !== normalizeForEmbedding(sm.text)) {
        errors.push(`Scam ${s.scam_id} ${sm.sample_id} normalized_text mismatch`);
      }
      if (sm.extracted_features.has_url || sm.extracted_features.has_phone || sm.extracted_features.has_upi) {
        hasRichSignal = true;
      }
      if (sm.language === 'hi' && !/[\u0900-\u097F]/.test(sm.text)) {
        errors.push(`Scam ${s.scam_id} ${sm.sample_id} tagged hi without Devanagari script`);
      }
    }

    for (const st of s.stage_flow) {
      if (!coveredStages.has(st.stage_no)) {
        errors.push(`Scam ${s.scam_id} missing stage_no=${st.stage_no} coverage in scammer_message/call_script`);
      }
    }
    for (const l of ['en', 'hinglish', 'hi']) {
      if (!scamLangs.has(l)) errors.push(`Scam ${s.scam_id} missing language=${l} in samples`);
      if (!trainLangs.has(l)) errors.push(`Scam ${s.scam_id} missing language=${l} in train split`);
    }
    if (!scamSourceTypes.has('user_report')) errors.push(`Scam ${s.scam_id} missing user_report sample`);
    if (!hasRichSignal) errors.push(`Scam ${s.scam_id} has zero URL/phone/UPI features across all samples`);
  }

  // Validate hard negatives
  if (hardNegatives.length < 20) errors.push(`Expected >= 20 hard negatives, got ${hardNegatives.length}`);
  const coveredByHn = new Set();
  const hnLangs = { en: 0, hinglish: 0, hi: 0 };
  const hnSplits = { calib_hn: 0, held_out_synthetic: 0 };

  for (const hn of hardNegatives) {
    if (!CANONICAL_HN_CATEGORIES.has(hn.category)) errors.push(`HN ${hn.hn_id} invalid category: ${hn.category}`);
    if (!CANONICAL_CHANNELS.has(hn.channel)) errors.push(`HN ${hn.hn_id} invalid channel: ${hn.channel}`);
    if (!CANONICAL_LANGUAGES.has(hn.language)) errors.push(`HN ${hn.hn_id} invalid language: ${hn.language}`);
    if (!['calib_hn', 'held_out_synthetic'].includes(hn.split)) errors.push(`HN ${hn.hn_id} invalid split: ${hn.split}`);
    if (!Array.isArray(hn.resembles_scam_ids) || hn.resembles_scam_ids.length === 0) {
      errors.push(`HN ${hn.hn_id} empty resembles_scam_ids`);
    } else {
      hn.resembles_scam_ids.forEach((id) => coveredByHn.add(id));
    }
    if (unmaskedUrlRegex.test(hn.text)) errors.push(`HN ${hn.hn_id} has un-defanged URL`);
    if (livePhoneRegex.test(hn.text)) errors.push(`HN ${hn.hn_id} has unmasked 10-digit phone`);
    if (hn.language === 'hi' && !/[\u0900-\u097F]/.test(hn.text)) errors.push(`HN ${hn.hn_id} missing Devanagari`);
    if (hn.normalized_text !== normalizeForEmbedding(hn.text)) errors.push(`HN ${hn.hn_id} normalized_text mismatch`);
    hnLangs[hn.language]++;
    hnSplits[hn.split]++;
  }

  for (let id = 1; id <= 19; id++) {
    if (!coveredByHn.has(id)) {
      errors.push(`Scam ${id} is not covered by any hard negative in part_1_hard_negatives.json`);
    }
  }

  // Ensure refangForMatching check works cleanly without error
  assert.equal(refangForMatching('hxxps://test[.]example'), 'https://test.example');

  return {
    errors,
    stats: {
      scams: canonicalScams.length,
      totalSamples,
      splitCounts,
      langCounts,
      sourceTypeCounts,
      hardNegatives: hardNegatives.length,
      hnLangs,
      hnSplits
    }
  };
}

function main() {
  const legacyRaw = fs.readFileSync(SOURCE_PATH, 'utf8');
  const legacyData = JSON.parse(legacyRaw);

  const canonicalScams = legacyData.map(buildCanonicalScam);
  const hardNegatives = buildHardNegatives();
  const { errors, stats } = validatePart1(canonicalScams, hardNegatives);

  if (errors.length > 0) {
    console.error('Part 1 validation FAILED with errors:');
    for (const err of errors) console.error('  -', err);
    process.exit(1);
  }

  fs.mkdirSync(OUT_DIR, { recursive: true });
  fs.writeFileSync(OUT_CANONICAL, JSON.stringify(canonicalScams, null, 2) + '\n', 'utf8');
  fs.writeFileSync(OUT_HARD_NEGATIVES, JSON.stringify(hardNegatives, null, 2) + '\n', 'utf8');

  console.log('Part 1 build & validation PASSED (0 errors).');
  console.log(JSON.stringify(stats, null, 2));
}

main();
