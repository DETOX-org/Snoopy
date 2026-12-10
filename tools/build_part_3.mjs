/**
 * Snoopy Part 3 Canonical Dataset Builder & Validator (Scam IDs 41–58)
 *
 * Reads (read-only): Snoppy Required/snoopy_scam_dataset_41-58_combined.json
 * Writes:
 *   - core/dataset/parts/part_3_canonical.json
 *   - core/dataset/parts/part_3_globals.json
 *
 * Usage: node tools/build_part_3.mjs
 */

import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { normalizeForEmbedding, extractFeatures, refangForMatching } from './normalize.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

const SOURCE_PATH = path.join(ROOT, 'Snoppy Required', 'snoopy_scam_dataset_41-58_combined.json');
const OUT_DIR = path.join(ROOT, 'core', 'dataset', 'parts');
const OUT_CANONICAL = path.join(OUT_DIR, 'part_3_canonical.json');
const OUT_GLOBALS = path.join(OUT_DIR, 'part_3_globals.json');

// Canonical enums from core/dataset/DATASET_SCHEMA_AND_PLAN.md
const VALID_SOURCE_TYPES = new Set(['scammer_message', 'scammer_call_script', 'user_report']);
const VALID_LANGUAGES = new Set(['en', 'hinglish', 'hi']);
const VALID_CHANNELS = new Set([
  'sms', 'whatsapp', 'phone_call', 'email', 'telegram', 'instagram_dm',
  'facebook_marketplace', 'upi_app_collect', 'qr_code_offline', 'fake_website',
  'job_portal', 'dating_app', 'browser_popup', 'ivr_robocall', 'phone_settings', 'other'
]);
const VALID_DOMAINS = new Set([
  'financial', 'impersonation', 'employment', 'romance_social', 'malware_remote',
  'ecommerce', 'government_legal', 'crypto_investment', 'telecom_utility'
]);
const VALID_VECTORS = new Set([
  'sms', 'whatsapp', 'voice_call', 'qr_upi', 'web_phishing', 'social_dm', 'app_install'
]);
const VALID_IMPERSONATED = new Set([
  'bank', 'police_cbi', 'utility', 'courier', 'employer', 'ecommerce', 'telecom', 'govt_tax', 'none'
]);
const VALID_RISK_LEVELS = new Set(['critical', 'high', 'medium', 'low']);
const VALID_HN_CATEGORIES = new Set([
  'banking_otp', 'courier_delivery', 'government_notice', 'upi_transaction',
  'job_offer', 'utility_bill', 'telecom_kyc', 'ecommerce_refund',
  'investment_tax', 'police_legal_notice'
]);

const CHANNEL_MAP = {
  'whatsapp': 'whatsapp',
  'whatsapp text': 'whatsapp',
  'whatsapp call': 'whatsapp',
  'whatsapp sellers': 'whatsapp',
  'whatsapp forwards': 'whatsapp',
  'whatsapp business': 'whatsapp',
  'sms': 'sms',
  'rcs': 'sms',
  'imessage': 'sms',
  'email': 'email',
  'email attachment': 'email',
  'email (pdf notice)': 'email',
  'phone call': 'phone_call',
  'phone': 'phone_call',
  'voice message': 'ivr_robocall',
  'ivr': 'ivr_robocall',
  'telegram': 'telegram',
  'dark-web/telegram message': 'telegram',
  'telegram/whatsapp review groups': 'telegram',
  'instagram dm': 'instagram_dm',
  'instagram': 'instagram_dm',
  'instagram ad': 'instagram_dm',
  'instagram comment': 'instagram_dm',
  'instagram/facebook shops': 'instagram_dm',
  'facebook': 'facebook_marketplace',
  'facebook post': 'facebook_marketplace',
  'facebook ad': 'facebook_marketplace',
  'facebook messenger': 'facebook_marketplace',
  'facebook marketplace': 'facebook_marketplace',
  'marketplace': 'facebook_marketplace',
  'olx': 'facebook_marketplace',
  'olx chat': 'facebook_marketplace',
  'quikr': 'facebook_marketplace',
  'online marketplaces': 'facebook_marketplace',
  'classified ads': 'facebook_marketplace',
  'social shops': 'facebook_marketplace',
  'upi apps': 'upi_app_collect',
  'qr poster / message': 'qr_code_offline',
  'qr codes': 'qr_code_offline',
  'web page': 'fake_website',
  'website banner': 'fake_website',
  'website': 'fake_website',
  'websites': 'fake_website',
  'fake websites': 'fake_website',
  'template shops': 'fake_website',
  'search ads': 'fake_website',
  'social-media ads': 'fake_website',
  'on-screen note': 'browser_popup',
  'ransom note': 'browser_popup',
  'ransom note on device': 'browser_popup',
  'readme.txt': 'other',
  'forum/chat': 'other',
  'chat': 'other',
  'linkedin': 'other',
  'teams/slack': 'other',
  'slack/teams': 'other',
  'review text': 'other',
  'app store': 'other',
  'app stores': 'other',
  'youtube comment': 'other',
  'youtube comments': 'other',
  'google maps': 'other',
  'e-commerce sites': 'other',
  'app': 'other',
  'app notification': 'other',
  'x': 'other',
  'dms': 'other',
  'social media dms': 'other',
  'messaging apps': 'other',
  'legal-sounding pdfs': 'other',
  'malicious download': 'other',
  'compromised remote access': 'other',
  'fake apps': 'other',
  'facebook/instagram posts': 'other'
};

function normalizeChannel(raw, isHardNegative = false) {
  const key = String(raw || 'other').trim().toLowerCase();
  if (isHardNegative && (key === 'website' || key === 'web page')) return 'other';
  const mapped = CHANNEL_MAP[key] || 'other';
  if (!VALID_CHANNELS.has(mapped)) return 'other';
  return mapped;
}

function normalizeLang(raw) {
  const val = String(raw || 'en').trim().toLowerCase();
  if (val === 'hindi' || val === 'hi') return 'hi';
  if (val === 'hi-en' || val === 'hinglish') return 'hinglish';
  return 'en';
}

const SIGNAL_SYNONYM_MAP = {
  authority_claim: 'authority_impersonation',
  refund_for_review: 'incentive_for_review'
};

function normalizeSignal(sig) {
  const clean = String(sig || '').trim().toLowerCase();
  return SIGNAL_SYNONYM_MAP[clean] || clean;
}

function pad3(n) {
  return String(n).padStart(3, '0');
}

function pad2(n) {
  return String(n).padStart(2, '0');
}

// Tactic dictionary enrichments: existing 48 entries + newly promoted signals
const TACTIC_ENRICHMENT = {
  advance_fee: { lever: 'greed', cues: ['pay GST before release', 'processing fee for prize'], aliases: [] },
  advance_token: { lever: 'trust', cues: ['I already sent advance', 'token amount paid'], aliases: [] },
  ai_generated_text: { lever: 'social_proof', cues: ['overly polished uniform reviews', 'templated praise'], aliases: [] },
  apk_install: { lever: 'technical_compromise', cues: ['download .apk file', 'install RTO app'], aliases: [] },
  attachment_malware: { lever: 'technical_compromise', cues: ['enable macros', 'Invoice_2026.zip'], aliases: [] },
  authority_impersonation: { lever: 'authority', cues: ['calling from bank security', 'district court summons', 'in the army'], aliases: ['authority_claim'] },
  brand_impersonation: { lever: 'trust', cues: ['SBI Alert', 'Parivahan', 'Flipkart Diwali offer'], aliases: [] },
  cloned_thread: { lever: 'trust', cues: ['following up on yesterday sync', 're: Q3 budget'], aliases: [] },
  coordinated_accounts: { lever: 'social_proof', cues: ['15 five-star reviews in one hour'], aliases: [] },
  credential_harvest: { lever: 'deception', cues: ['sign in with office email', 'enter card number and OTP'], aliases: [] },
  crypto_payment: { lever: 'fear', cues: ['pay 0.5 BTC to wallet', 'bitcoin mein payment'], aliases: [] },
  data_harvest: { lever: 'greed', cues: ['complete 2-minute survey', 'enter bank details'], aliases: [] },
  data_theft_threat: { lever: 'fear', cues: ['we downloaded 800 GB', 'publish customer records'], aliases: [] },
  deadline: { lever: 'urgency', cues: ['within 24 hours', 'aakhri tareekh aaj hai'], aliases: [] },
  emotional_manipulation: { lever: 'trust', cues: ['stuck at airport', 'card got blocked'], aliases: [] },
  escalation_chain: { lever: 'fear', cues: ['connecting you to crime branch', 'pay customs to release'], aliases: [] },
  fake_document: { lever: 'authority', cues: ['court seal PDF', 'winning certificate attached'], aliases: [] },
  fake_receipt: { lever: 'deception', cues: ['screenshot attached as proof', 'order confirmed #44781'], aliases: [] },
  fake_recovery_service: { lever: 'hope', cues: ['recovered my lost money with crypto expert'], aliases: [] },
  fake_reviews: { lever: 'social_proof', cues: ['amazing product highly recommended!!!'], aliases: [] },
  fake_tracking: { lever: 'deception', cues: ['tracking ID IN2026XXXX', 'track-order-status'], aliases: [] },
  fear_threat: { lever: 'fear', cues: ['account permanently disabled', 'warrant will be issued'], aliases: [] },
  incentive_for_review: { lever: 'greed', cues: ['Rs 50 per 5-star review', '5 star review do aur refund pao'], aliases: ['refund_for_review'] },
  link_click: { lever: 'deception', cues: ['click link below', 'is link par click karein'], aliases: [] },
  lookalike_domain: { lever: 'deception', cues: ['extra letter in sender domain', 'username with extra underscore'], aliases: [] },
  malware_delivery: { lever: 'technical_compromise', cues: ['macro-enabled invoice', 'malicious download'], aliases: [] },
  multi_stage_handoff: { lever: 'authority', cues: ['connecting to senior officer'], aliases: [] },
  off_platform_move: { lever: 'deception', cues: ['contact our team on WhatsApp', 'DM to order'], aliases: [] },
  otp_request: { lever: 'deception', cues: ['6 digit code bhej de', 'enter UPI PIN to receive'], aliases: [] },
  payment_request: { lever: 'urgency', cues: ['send 5000 on this UPI', 'pay via UPI to confirm'], aliases: [] },
  personal_data_request: {
    description: 'Asks for Aadhaar, PAN, ID proof, address, or sensitive personal records under a false verification or prize-claim pretext',
    lever: 'deception',
    cues: ['send ID proof to claim prize', 'submit PAN and bank details'],
    aliases: []
  },
  personalization: { lever: 'trust', cues: ['Hi Priya, yesterday vendor sync', 'mentions real manager name'], aliases: [] },
  prepaid_only: { lever: 'deception', cues: ['COD available nahi hai', 'prepaid orders only'], aliases: [] },
  qr_or_collect_request: { lever: 'deception', cues: ['scan this QR to receive money', 'accept the collect request'], aliases: [] },
  screen_share: { lever: 'technical_compromise', cues: ['install support app and tell 9 digit code', 'share screen to fix payment'], aliases: [] },
  secrecy: { lever: 'isolation', cues: ['kisi ko mat batana', 'keep this confidential', 'do not discuss with legal team'], aliases: [] },
  sender_spoofing: { lever: 'authority', cues: ['number looked like the bank', 'spoofed sender ID'], aliases: [] },
  short_url: { lever: 'deception', cues: ['bit[.]ly/reship-now', 'shortened tracking URL'], aliases: [] },
  small_fee_hook: { lever: 'deception', cues: ['pay Rs 15 redelivery fee', 'pay Rs 1 to activate'], aliases: [] },
  social_proof: { lever: 'social_proof', cues: ['I received my prize from them', 'winner list announced'], aliases: [] },
  stay_on_line: { lever: 'isolation', cues: ['call disconnect mat kijiye', 'call mat kaato'], aliases: [] },
  stolen_photos: { lever: 'trust', cues: ['official brand photos on 70% off listing'], aliases: [] },
  survey_lure: { lever: 'greed', cues: ['complete a 2-minute survey to claim cashback'], aliases: [] },
  task_based_hook: { lever: 'greed', cues: ['deposit Rs 1,000 to unlock review tasks'], aliases: [] },
  too_good_to_be_true: { lever: 'greed', cues: ['iPhone 15 only Rs 14,999', '90% off closing sale'], aliases: [] },
  trust_of_known_person: { lever: 'trust', cues: ['colleague asked favour', 'friend asking money'], aliases: [] },
  urgency: { lever: 'urgency', cues: ['turant bhejiye', 'offer expires in 10 minutes', 'act today'], aliases: [] },
  viral_forwarding: { lever: 'social_proof', cues: ['10 doston ko forward karein', 'share with 5 groups'], aliases: [] }
};

// Promoted entries for the 36 distinct signals previously missing from tactic_dictionary
const PROMOTED_TACTICS = [
  { tactic: 'curiosity', description: 'Baits the recipient with shocking or personal curiosity hooks such as "is this you in this video?"', lever: 'curiosity', cues: ['is this you in this video??', 'see who viewed your profile'] },
  { tactic: 'investment_pitch', description: 'Promotes fabricated high-return crypto or trading schemes, often from a hijacked account', lever: 'greed', cues: ['made 60,000 in 3 days', 'join my crypto profit group'] },
  { tactic: 'account_takeover', description: 'Indicates unauthorized login, password/recovery change, or spam sent from the victim account', lever: 'technical_compromise', cues: ['recovery email changed', 'login alert from another city'] },
  { tactic: 'public_shaming', description: 'Threatens to expose alleged debts, legal notices, or private photos to contacts or the public', lever: 'shame', cues: ['public disclosure of your details', 'share details with contacts'] },
  { tactic: 'ransom_demand', description: 'Demands money or cryptocurrency in exchange for decrypting files or restoring system access', lever: 'fear', cues: ['pay 0.5 BTC to restore files', 'unlock karne ke liye payment'] },
  { tactic: 'file_encryption', description: 'Locks or renames victim files with unfamiliar extensions such as .locked', lever: 'technical_compromise', cues: ['photos got a .locked extension', 'files open nahi ho rahi'] },
  { tactic: 'generic_greeting', description: 'Uses impersonal salutations like "Dear user" or "Dear customer" despite claiming an account relationship', lever: 'deception', cues: ['Dear user, invoice attached', 'Dear customer'] },
  { tactic: 'phone_callback', description: 'Urges the recipient to call an unverified personal mobile number instead of an official helpline', lever: 'urgency', cues: ['Call 98xxxxxx45 immediately', 'call manager to claim'] },
  { tactic: 'reward_lure', description: 'Dangles expiring loyalty points, tax refunds, or cash bonuses to provoke hasty clicks', lever: 'greed', cues: ['reward points aaj expire ho rahe hain', 'tax refund approved'] },
  { tactic: 'family_emergency', description: 'Fabricates an urgent crisis involving a child or relative needing immediate money', lever: 'fear', cues: ['Dad, I am in trouble', 'brother voice asking money urgently'] },
  { tactic: 'voice_impersonation', description: 'Mimics or AI-clones the voice of a known family member, executive, or official on a call', lever: 'trust', cues: ['someone using my brother voice', 'voice sounded like relative'] },
  { tactic: 'ivr', description: 'Uses automated interactive voice response robocalls prompting key presses to connect to fake agents', lever: 'authority', cues: ['automated call from bank', 'Press 1 to speak to representative'] },
  { tactic: 'gift_card', description: 'Requests untraceable gift card PINs or voucher codes as payment', lever: 'authority', cues: ['gift cards khareed lo aur codes bhejo'] },
  { tactic: 'permission_request', description: 'Coaxes users to grant high-risk SMS, contacts, or accessibility permissions to a sideloaded app', lever: 'technical_compromise', cues: ['Allow SMS, contacts and accessibility permission'] },
  { tactic: 'generic_target', description: 'Mass-blasted lure containing factual mismatches proving it was not tailored to the victim', lever: 'deception', cues: ['challan for car I do not own', 'did not order anything'] },
  { tactic: 'scarcity', description: 'Creates artificial stock or slot limits to prevent comparison shopping', lever: 'urgency', cues: ['Only 7 pieces left', 'first 100 people only'] },
  { tactic: 'fake_fee', description: 'Demands invented customs duty, GST, clearance, or redelivery fees to release goods or funds', lever: 'deception', cues: ['customs charge Rs 1,200 to release', 'pay shipping charges'] },
  { tactic: 'non_delivery', description: 'Takes advance payment and never delivers the promised product or service', lever: 'deception', cues: ['ordered shoes and never got them', 'tracking never updates'] },
  { tactic: 'no_bargain', description: 'Fake buyer immediately accepts asking price with zero negotiation to build false eagerness', lever: 'greed', cues: ['will pay full price, no bargaining'] },
  { tactic: 'payment_debited', description: 'Reports money unexpectedly deducted from the victim account after a QR scan, PIN entry, or small fee', lever: 'fear', cues: ['Rs 9,000 got debited', 'bank se 8000 kat gaye'] },
  { tactic: 'repetitive_wording', description: 'Uses identical or copy-pasted enthusiastic phrases across multiple reviews', lever: 'social_proof', cues: ['Amazing product highly recommended!!!'] },
  { tactic: 'generic_praise', description: 'Posts vague positive statements without concrete product details or verified usage', lever: 'social_proof', cues: ['Very good product. Fast delivery. Good quality.'] },
  { tactic: 'deposit_request', description: 'Asks the target to deposit upfront security money to unlock higher-paying review or job tasks', lever: 'greed', cues: ['deposit Rs 1,000 as security to unlock tasks'] },
  { tactic: 'burst_timing', description: 'Clusters many 5-star reviews within a short window of minutes or hours', lever: 'social_proof', cues: ['fifteen 5-star reviews appeared within one hour'] },
  { tactic: 'unsolicited_prize', description: 'Claims the recipient won a lottery, car, or lucky draw they never entered', lever: 'greed', cues: ['KBC lucky draw mein select hua', 'won a car in lucky draw'] },
  { tactic: 'no_invoice', description: 'Seller refuses to provide a GST tax invoice, warranty card, or official bill', lever: 'deception', cues: ['no bill available', 'bill nahi milega'] },
  { tactic: 'counterfeit_admission', description: 'Uses euphemisms such as "first copy", "master copy", or "AAA quality" while claiming parity with originals', lever: 'deception', cues: ['first copy hai', 'AAA quality master copy'] },
  { tactic: 'no_returns', description: 'Refuses returns, exchanges, or buyer disputes on discounted or branded listings', lever: 'deception', cues: ['No returns on branded items', 'no return policy'] },
  { tactic: 'counterfeit', description: 'Delivers an imitation product with poor materials or misspelled branding instead of the advertised item', lever: 'deception', cues: ['spelling mistake on logo', 'duplicate nikla'] },
  { tactic: 'seller_refusal', description: 'Seller denies defects or refuses refund/replacement after delivering fake or wrong items', lever: 'deception', cues: ['seller insists it is original and refuses refund'] },
  { tactic: 'non_response', description: 'Seller or support stops answering calls and messages immediately after receiving payment', lever: 'deception', cues: ['seller phone nahi utha raha', 'support not replying'] },
  { tactic: 'delay_excuse', description: 'Gives repeated shipping, high-demand, or 15–30 day refund delay excuses to stall chargebacks', lever: 'deception', cues: ['delayed due to high demand', 'refund after 15-30 working days'] },
  { tactic: 'advance_payment', description: 'Demands upfront payment before dispatch without escrow or cash-on-delivery protection', lever: 'urgency', cues: ['advance payment required to book', 'pay now to confirm'] },
  { tactic: 'stonewalling', description: 'Discourages or blocks the buyer from contacting customer support or filing a dispute', lever: 'isolation', cues: ['Do not contact support', 'refuses dispute'] },
  { tactic: 'blocked', description: 'Scammer blocks the victim on messaging or social platforms after payment or delivery date', lever: 'deception', cues: ['seller blocked me after delivery date'] },
  { tactic: 'site_vanished', description: 'Fraudulent storefront website or social page disappears or rebrands shortly after collecting payments', lever: 'deception', cues: ['website band ho gayi', 'page is gone now'] }
];

// Per-scam canonical metadata, Hindi completions, boundaries, severity, recovery, reporting
const SCAM_ENRICHMENTS = {
  41: {
    slug: 'social-media-account-hijacking',
    aliases: ['Social Account Takeover', 'Hacked Friend DM Scam', 'सोशल मीडिया अकाउंट हैक धोखाधड़ी'],
    taxonomy: { domain: 'impersonation', vector: 'social_dm', fraud_type: 'account_takeover', impersonated_entity_type: 'none' },
    severity: { financial_impact: 'high', identity_risk: 'high', urgency_pressure: 'high', target_vulnerability: ['social_media_users', 'contacts_of_victims'] },
    summary: 'Attackers hijack a real social media account and message its contacts asking for money, OTPs, or phishing link clicks.',
    boundaries: {
      includes: ['Hijacked Instagram/Facebook/WhatsApp accounts messaging followers for urgent money or 6-digit codes'],
      excludes: ['Newly created fake lookalike profiles (see Scam 10/16) or fake giveaway pages run by unknown handles (Scam 56)'],
      closest_confusable_scam_ids: [44, 56, 10]
    },
    actor_profile: 'Credential-stuffing or session-theft actors leveraging compromised real accounts and fake recovery helpers',
    artifacts_requested: ['6_digit_otp', 'upi_transfer', 'social_login_credentials'],
    how_it_was_exposed: 'Documented in I4C cybercrime.gov.in advisories and platform security bulletins warning against 6-digit login-code forwarding and fake copyright-appeal phishing.',
    keywords_hi: ['मेरा अकाउंट हैक हो गया', '6 अंकों का कोड भेजो', 'वोट कर दो लिंक से', 'अर्जेंट पैसे भेजो', 'अकाउंट रिकवरी', 'कम्युनिटी गाइडलाइन अपील', 'क्या यह वीडियो में तुम हो'],
    how_users_describe_hinglish: [
      'Mere dost ke WhatsApp se paise maang rahe hain par dost bol raha hai usne nahi bheja.',
      'Mere Instagram se sabko ajeeb links ja rahe hain aur mera password badal gaya hai.'
    ],
    how_users_describe_hi: [
      'मेरे दोस्त के असली अकाउंट से पैसे मांगने का मैसेज आया, जबकि उसका फोन उसके पास ही है।',
      'किसी ने 6 अंकों का कोड मांगा और अब मेरा इंस्टाग्राम अकाउंट लॉगिन नहीं हो रहा।'
    ],
    warning_hinglish: 'Yeh message kisi hacked account se aa sakta hai. Paise ya OTP code bilkul na bhejein; apne dost ko unke saved number par call karke confirm karein.',
    warning_hi: 'यह संदेश किसी हैक किए गए अकाउंट से आया हुआ प्रतीत होता है। कृपया पैसे या कोई ओटीपी कोड न भेजें, और पहले अपने परिचित को उनके सेव किए गए नंबर पर कॉल करके पुष्टि करें।',
    recovery: ['Use the official platform account recovery flow immediately', 'Revoke active sessions and change passwords on email and linked accounts', 'Alert friends and family via another channel not to send money or codes'],
    reporting: ['Report compromised account inside the official platform app', 'Call National Cyber Crime Helpline 1930 if money was transferred', 'File a report at cybercrime.gov.in'],
    benign_lookalikes: [
      'Security login alert email from the official platform advising you to check Settings without demanding an OTP reply.',
      'A friend texting in person or calling on voice to verify a small favour after confirming identity.'
    ]
  },
  42: {
    slug: 'fake-legal-notice-or-lawyer-scam',
    aliases: ['Fake Court Summons Scam', 'Advocate Settlement Extortion', 'नकली कानूनी नोटिस और वकील धोखाधड़ी'],
    taxonomy: { domain: 'government_legal', vector: 'whatsapp', fraud_type: 'legal_threat_extortion', impersonated_entity_type: 'police_cbi' },
    severity: { financial_impact: 'high', identity_risk: 'medium', urgency_pressure: 'critical', target_vulnerability: ['loan_borrowers', 'online_shoppers', 'elderly'] },
    summary: 'Impostors send fabricated court notices or call pretending to be lawyers demanding immediate UPI settlement to avoid arrest.',
    boundaries: {
      includes: ['PDF legal notices on WhatsApp/email, fake advocate calls threatening warrant or FIR unless settlement is paid'],
      excludes: ['Full video-call confinement posing as CBI/police (Digital Arrest, Scam 7) or customs parcel drug call (Scam 8)'],
      closest_confusable_scam_ids: [7, 8, 48]
    },
    actor_profile: 'Coordinated extortion callers using forged court seals, advocate letterheads, and personal UPI mule accounts',
    artifacts_requested: ['upi_settlement_transfer', 'aadhaar_pan_copy', 'signature'],
    how_it_was_exposed: 'Highlighted by Bar Council advisories, eCourts public notices, and state cyber police warnings against WhatsApp arrest warrants and QR/UPI legal settlements.',
    keywords_hi: ['कानूनी नोटिस', 'गिरफ्तारी वारंट', 'अदालत का समन', 'एफआईआर दर्ज', 'समझौता राशि जमा करें', '24 घंटे में भुगतान', 'एडवोकेट नोटिस'],
    how_users_describe_hinglish: [
      'WhatsApp par court ke seal wala legal notice aaya hai aur aaj hi paise dene bol rahe hain.',
      'Ek aadmi khud ko wakeel bata kar arrest ki dhamki de raha hai aur UPI par fine maang raha hai.'
    ],
    how_users_describe_hi: [
      'व्हाट्सएप पर कोर्ट की मुहर वाला कानूनी नोटिस आया है और गिरफ्तारी से बचने के लिए आज ही पैसे मांग रहे हैं।',
      'एक व्यक्ति खुद को वकील बताकर फोन पर केस खत्म करने के लिए यूपीआई से शुल्क भेजने का दबाव डाल रहा है।'
    ],
    warning_hinglish: 'Asli court ya wakeel WhatsApp ya UPI ke zariye turant settlement nahi maangte. Notice par diye number par call na karein; eCourts portal par khud check karein.',
    warning_hi: 'असली न्यायालय या अधिवक्ता व्हाट्सएप या यूपीआई के माध्यम से तुरंत निपटान राशि नहीं मांगते। कृपया दिए गए नंबर पर भुगतान न करें और आधिकारिक eCourts पोर्टल पर स्वतंत्र रूप से जांच करें।',
    recovery: ['Do not transfer any further money and preserve PDFs, screenshots, and call recordings', 'Verify any cited case number independently on ecourts.gov.in', 'Contact your bank immediately if a transfer was made'],
    reporting: ['Call National Cyber Crime Helpline 1930 immediately', 'Report at cybercrime.gov.in and Sanchar Saathi Chakshu', 'Inform your local police station if threats persist'],
    benign_lookalikes: [
      'Official eCourts SMS/email notification directing you to check the district court cause list with no UPI payment link.',
      'Registered post summons delivered physically with verifiable court filing details.'
    ]
  },
  43: {
    slug: 'ransomware-extortion',
    aliases: ['File Encryption Ransom Scam', 'Double Extortion Ransomware', 'रैनसमवेयर और डेटा फिरौती हमला'],
    taxonomy: { domain: 'malware_remote', vector: 'app_install', fraud_type: 'ransomware_double_extortion', impersonated_entity_type: 'none' },
    severity: { financial_impact: 'critical', identity_risk: 'high', urgency_pressure: 'critical', target_vulnerability: ['small_businesses', 'individuals', 'institutions'] },
    summary: 'Malicious software encrypts files and displays a ransom note demanding crypto payment, often threatening to leak stolen data.',
    boundaries: {
      includes: ['Actual file encryption (.locked extensions), README ransom notes, crypto wallet demands, and double-extortion leak threats'],
      excludes: ['Fake browser scareware popups claiming your PC is locked without actual encryption (Scam 11/tech support)'],
      closest_confusable_scam_ids: [47, 48, 11]
    },
    actor_profile: 'Malware/ransomware operators gaining initial access via macro attachments, phishing, or exposed RDP/remote access',
    artifacts_requested: ['bitcoin_or_monero_payment', 'telegram_or_onion_negotiation'],
    how_it_was_exposed: 'Tracked extensively by CERT-In (cert-in.org.in) advisories and NoMoreRansom incident-response bulletins.',
    keywords_hi: ['आपकी फाइलें एन्क्रिप्ट हो गई हैं', 'बिटकॉइन में फिरौती', 'डेटा लीक की धमकी', '72 घंटे के भीतर भुगतान', 'डिक्रिप्शन कुंजी', 'रैनसम नोट'],
    how_users_describe_hinglish: [
      'Mere computer ki saari files lock ho gayi hain aur ek note mein bitcoin maanga ja raha hai.',
      'Office ke server par files nahi khul rahi aur company data leak karne ki dhamki mil rahi hai.'
    ],
    how_users_describe_hi: [
      'मेरे कंप्यूटर की सभी फाइलें लॉक हो गई हैं और स्क्रीन पर बिटकॉइन में फिरौती मांगने का संदेश दिख रहा है।',
      'वे दावा कर रहे हैं कि उन्होंने हमारा डेटा चुरा लिया है और पैसे न देने पर उसे इंटरनेट पर डाल देंगे।'
    ],
    warning_hinglish: 'Yeh ek ransomware note jaisa lag raha hai. Device ko turant Wi-Fi/network se alag karein, paise na dein, aur CERT-In ya cybersecurity expert se madad lein. Text checker infection confirm nahi kar sakta.',
    warning_hi: 'यह संदेश रैनसमवेयर फिरौती नोट जैसा प्रतीत होता है। कृपया डिवाइस को तुरंत नेटवर्क से डिस्कनेक्ट करें, कोई भुगतान न करें, और CERT-In या साइबर सुरक्षा विशेषज्ञ से संपर्क करें।',
    recovery: ['Disconnect affected systems from Wi-Fi/LAN immediately without wiping evidence', 'Preserve ransom notes and logs for forensic analysis', 'Restore clean data only from verified offline backups'],
    reporting: ['Report incident to CERT-In (incident@cert-in.org.in) and cybercrime.gov.in', 'Call 1930 if financial extortion occurred', 'Notify affected stakeholders if data exfiltration is suspected'],
    benign_lookalikes: [
      'Legitimate password-protected bank statement PDF using your name and date of birth format.',
      'Authorized IT department maintenance notice sent internally from verified company domain.'
    ]
  },
  44: {
    slug: 'phishing',
    aliases: ['Credential Phishing', 'Fake Bank Login Link', 'फ़िशिंग और नकली लॉगिन धोखाधड़ी'],
    taxonomy: { domain: 'impersonation', vector: 'web_phishing', fraud_type: 'credential_phishing', impersonated_entity_type: 'bank' },
    severity: { financial_impact: 'high', identity_risk: 'high', urgency_pressure: 'high', target_vulnerability: ['bank_customers', 'email_users', 'general_public'] },
    summary: 'Deceptive emails or messages imitate trusted brands to trick victims into entering passwords, card data, or OTPs on lookalike pages.',
    boundaries: {
      includes: ['Email/web/QR phishing imitating banks, streaming services, or email providers to harvest credentials'],
      excludes: ['SMS-specific smishing lures (Scam 45), voice calls (Scam 46), or executive-targeted whaling (Scam 48)'],
      closest_confusable_scam_ids: [45, 47, 49]
    },
    actor_profile: 'Phishing kit operators deploying lookalike domains, cloned login pages, and automated credential harvesters',
    artifacts_requested: ['login_password', 'otp_code', 'card_cvv'],
    how_it_was_exposed: 'Continuously flagged in RBI Kehta Hai campaigns, CERT-In phishing alerts, and bank security advisories.',
    keywords_hi: ['आपका खाता निलंबित हो जाएगा', 'केवाईसी अपडेट करें', 'पासवर्ड आज समाप्त हो रहा है', 'सत्यापन के लिए लॉगिन करें', 'सुरक्षा चेतावनी', 'असामान्य गतिविधि'],
    how_users_describe_hinglish: [
      'Bank ke naam se email aaya hai ki account band ho jayega, link par login maang raha hai.',
      'Link asli site jaisa lagta hai par spelling mein thoda farak hai aur OTP maang raha hai.'
    ],
    how_users_describe_hi: [
      'बैंक के नाम से एक ईमेल आया है जिसमें खाता बंद होने की चेतावनी देकर लॉगिन और ओटीपी मांगा जा रहा है।',
      'लिंक खोलने पर नकली वेबसाइट खुलती है जो बैंक का पासवर्ड और कार्ड विवरण मांगती है।'
    ],
    warning_hinglish: 'Yeh message phishing pattern jaisa lag raha hai. Link par click na karein aur attachment na kholein; official app ya website khud type karke check karein.',
    warning_hi: 'यह संदेश फ़िशिंग पैटर्न जैसा प्रतीत होता है। कृपया अनजान लिंक पर क्लिक न करें और सीधे आधिकारिक ऐप या वेबसाइट खोलकर जांच करें।',
    recovery: ['Change compromised passwords immediately and enable app-based MFA', 'Freeze cards/netbanking if card details or OTPs were entered', 'Monitor recent account activity and revoke unknown sessions'],
    reporting: ['Call National Cyber Crime Helpline 1930 immediately if money was debited', 'Report at cybercrime.gov.in and forward phishing emails to the bank fraud desk'],
    benign_lookalikes: [
      'Official subscription renewal reminder directing you to manage your plan inside the app with no login link.',
      'Password-protected monthly statement email sent from the verified bank domain.'
    ]
  },
  45: {
    slug: 'smishing-sms-phishing',
    aliases: ['SMS Phishing', 'Electricity Bill Disconnect SMS', 'एसएमएस फ़िशिंग और बिजली बिल धोखाधड़ी'],
    taxonomy: { domain: 'telecom_utility', vector: 'sms', fraud_type: 'sms_phishing', impersonated_entity_type: 'utility' },
    severity: { financial_impact: 'high', identity_risk: 'high', urgency_pressure: 'critical', target_vulnerability: ['mobile_users', 'utility_consumers', 'elderly'] },
    summary: 'Urgent SMS messages impersonate utilities, banks, or tax offices with shortened links, callback numbers, or malicious APK prompts.',
    boundaries: {
      includes: ['SMS-based disconnection threats, PAN/KYC SMS blocks, reward-point expiry SMS, and tax-refund SMS links'],
      excludes: ['Traffic e-challan specific SMS/APKs (Scam 49) and courier delivery-fee SMS (Scam 52)'],
      closest_confusable_scam_ids: [49, 52, 44]
    },
    actor_profile: 'Bulk SMS / spoofed-header operators combining shortened links, personal mobile callbacks, and Android APK droppers',
    artifacts_requested: ['callback_to_scammer_mobile', 'pan_card_details', 'malicious_apk_install'],
    how_it_was_exposed: 'Publicly warned against by state DISCOMs, Income Tax India, RBI, and TRAI / Sanchar Saathi Chakshu portals.',
    keywords_hi: ['बिजली कनेक्शन आज रात कट जाएगा', 'बैंक खाता बंद', 'पैन कार्ड अपडेट करें', 'रिवॉर्ड पॉइंट्स समाप्त', 'एपीके ऐप डाउनलोड करें', 'टैक्स रिफंड क्लेम'],
    how_users_describe_hinglish: [
      'SMS aaya ki aaj raat bijli kat jayegi aur ek mobile number par call karne ko bola.',
      'Bank KYC update ke liye SMS mein short link aur app install karne ko kaha gaya.'
    ],
    how_users_describe_hi: [
      'एसएमएस आया है कि आज रात बिजली कट जाएगी और दिए गए मोबाइल नंबर पर तुरंत संपर्क करने को कहा गया है।',
      'मैसेज में लिंक के जरिए एक ऐप डाउनलोड करने को कहा गया, जिसके बाद फोन पर अजीब अनुमतियां मांगी जा रही हैं।'
    ],
    warning_hinglish: 'Yeh SMS smishing pattern jaisa lag raha hai. Link par tap na karein aur koi APK install na karein; bill ya bank app mein khud check karein.',
    warning_hi: 'यह एसएमएस स्मिशिंग पैटर्न जैसा प्रतीत होता है। कृपया किसी लिंक पर टैप न करें और न ही कोई ऐप इंस्टॉल करें; आधिकारिक ऐप या बिल पर दिए नंबर से जांच करें।',
    recovery: ['Put phone in airplane mode and uninstall any unknown APK immediately', 'Reset banking passwords and revoke SMS/accessibility permissions', 'Call your bank fraud helpline to secure accounts'],
    reporting: ['Report spam/scam SMS on Sanchar Saathi Chakshu (sancharsaathi.gov.in) or 1909', 'Call 1930 and file a complaint at cybercrime.gov.in'],
    benign_lookalikes: [
      'Routine utility bill due-date reminder with no disconnection threat, personal mobile number, or third-party link.',
      'Credit card due reminder advising payment inside the official banking app.'
    ]
  },
  46: {
    slug: 'vishing-voice-call-phishing',
    aliases: ['Voice Call Phishing', 'Bank Support Call Scam', 'वॉइस कॉल फ़िशिंग और नकली बैंक कॉल'],
    taxonomy: { domain: 'financial', vector: 'voice_call', fraud_type: 'voice_phishing', impersonated_entity_type: 'bank' },
    severity: { financial_impact: 'critical', identity_risk: 'high', urgency_pressure: 'critical', target_vulnerability: ['bank_customers', 'elderly', 'parents'] },
    summary: 'Callers impersonate bank security, support, or family members over voice calls to extract OTPs, PINs, or remote-access installs.',
    boundaries: {
      includes: ['Phone/IVR/voice-cloning calls pressuring victims to share OTPs, stay on the line, or install remote-access tools'],
      excludes: ['Video-call arrest detention claiming CBI/narcotics cases (Scam 7) and SMS-first lures (Scam 45)'],
      closest_confusable_scam_ids: [1, 7, 11]
    },
    actor_profile: 'Call-center style fraud rings using caller-ID spoofing, AI voice cloning, and multi-stage senior-officer handoffs',
    artifacts_requested: ['otp_code', 'upi_pin', 'anydesk_code'],
    how_it_was_exposed: 'Repeatedly highlighted in RBI Kehta Hai audio/video campaigns and NPCI / Cyber Dost alerts.',
    keywords_hi: ['मैं बैंक से बोल रहा हूं', 'ओटीपी बताइए', 'कॉल मत काटिए', 'कार्ड ब्लॉक हो जाएगा', 'सीनियर ऑफिसर से बात', 'एनीडेस्क डाउनलोड करें'],
    how_users_describe_hinglish: [
      'Bank se call aaya bol kar OTP maang rahe the aur call kaatne se mana kar rahe the.',
      'Phone par bola ki AnyDesk download karo warna card block ho jayega.'
    ],
    how_users_describe_hi: [
      'बैंक अधिकारी बनकर कॉल आया और संदिग्ध लेनदेन रोकने के नाम पर ओटीपी पूछने लगे।',
      'कॉल करने वाले ने कहा कि कॉल मत काटो और सुरक्षा के लिए एक सपोर्ट ऐप इंस्टॉल करो।'
    ],
    warning_hinglish: 'Bank kabhi bhi call par OTP, PIN ya CVV nahi maangta. Call turant kaatein aur apne card ke peeche diye official number par khud call karein.',
    warning_hi: 'बैंक कभी भी फोन कॉल पर ओटीपी, पिन या सीवीवी नहीं मांगता। कृपया तुरंत कॉल काट दें और अपने कार्ड के पीछे दिए गए आधिकारिक नंबर पर स्वयं कॉल करके पुष्टि करें।',
    recovery: ['Hang up immediately and uninstall any remote-access app', 'Call your bank fraud desk to block cards and netbanking', 'Warn family members if voice-cloning family-emergency tactics were used'],
    reporting: ['Call National Cyber Crime Helpline 1930 immediately', 'Report caller number on Sanchar Saathi Chakshu and cybercrime.gov.in'],
    benign_lookalikes: [
      'Genuine bank fraud alert SMS asking you to call the number printed on the back of your card if a transaction was unauthorized.',
      'Normal family call without secrecy demands or urgent untraceable money transfers.'
    ]
  },
  47: {
    slug: 'spear-phishing',
    aliases: ['Targeted Workplace Phishing', 'Colleague Context Email Scam', 'स्पियर फ़िशिंग और लक्षित कार्यस्थल धोखाधड़ी'],
    taxonomy: { domain: 'impersonation', vector: 'web_phishing', fraud_type: 'targeted_spear_phishing', impersonated_entity_type: 'employer' },
    severity: { financial_impact: 'high', identity_risk: 'critical', urgency_pressure: 'high', target_vulnerability: ['employees', 'finance_hr_it_staff', 'vendors'] },
    summary: 'Targeted phishing tailored to a specific employee or team using real project names, colleagues, or cloned threads to steal logins.',
    boundaries: {
      includes: ['Personalized emails, LinkedIn DMs, or Slack/Teams messages referencing real projects/colleagues to capture SSO logins or run malware'],
      excludes: ['Executive-level wire/secrecy pressure (Whaling, Scam 48) and generic mass phishing blasts (Scam 44)'],
      closest_confusable_scam_ids: [48, 44, 12]
    },
    actor_profile: 'Targeted intrusion actors doing OSINT on LinkedIn/corporate directories and registering 1-character lookalike domains',
    artifacts_requested: ['corporate_sso_credentials', 'shared_doc_login', 'macro_attachment_open'],
    how_it_was_exposed: 'Documented in CERT-In corporate advisories and enterprise threat reports on lookalike-domain shared-document phishing.',
    keywords_hi: ['कल की मीटिंग के अनुसार', 'शेयर्ड डॉक्यूमेंट लॉगिन', 'ऑफिस ईमेल से साइन इन करें', 'संलग्न कॉन्ट्रैक्ट देखें', 'आईटी हेल्पडेस्क चेतावनी', 'नकली डोमेन'],
    how_users_describe_hinglish: [
      'Mere project aur manager ke naam se email aaya par sender domain mein ek letter alag hai.',
      'Shared file kholne ke liye office email password maang raha hai.'
    ],
    how_users_describe_hi: [
      'मेरे असली प्रोजेक्ट और सहकर्मी का हवाला देकर ईमेल आया, लेकिन भेजने वाले का डोमेन एक अक्षर अलग था।',
      'एक शेयर्ड डॉक्यूमेंट लिंक पर क्लिक करने पर ऑफिस ईमेल का पासवर्ड मांगा जा रहा है।'
    ],
    warning_hinglish: 'Yeh message aapki public ya leaked work details ka istemal karta lag raha hai. File kholne ya login karne se pehle sender ko alag channel par call/message karke confirm karein.',
    warning_hi: 'यह संदेश आपकी कार्यस्थल जानकारी का उपयोग करने वाला लक्षित फ़िशिंग पैटर्न प्रतीत होता है। कृपया किसी फ़ाइल या लिंक पर लॉगिन करने से पहले प्रेषक से अलग माध्यम से पुष्टि करें।',
    recovery: ['Do not enter corporate credentials; notify your IT/Security operations team immediately', 'Rotate SSO passwords and revoke active OAuth/session tokens if clicked', 'Inspect mailbox rules for hidden forwarding'],
    reporting: ['Report to internal IT/SOC team immediately', 'Report targeted incidents to CERT-In and cybercrime.gov.in'],
    benign_lookalikes: [
      'Normal colleague email from the exact verified corporate domain asking for a draft review with no external login gate.',
      'Scheduled internal Teams/Meet calendar invite inside your organization workspace.'
    ]
  },
  48: {
    slug: 'whaling',
    aliases: ['CEO Fraud', 'Executive Impersonation Wire Scam', 'व्हेलिंग और सीईओ प्रतिरूपण धोखाधड़ी'],
    taxonomy: { domain: 'financial', vector: 'web_phishing', fraud_type: 'executive_impersonation', impersonated_entity_type: 'employer' },
    severity: { financial_impact: 'critical', identity_risk: 'high', urgency_pressure: 'critical', target_vulnerability: ['executives', 'cfo_finance_controllers', 'executive_assistants'] },
    summary: 'High-stakes impersonation targeting or posing as senior executives to force confidential wire transfers, gift cards, or data leaks.',
    boundaries: {
      includes: ['CEO/Director impersonation demanding secrecy, bypassing dual approvals, urgent acquisitions, or regulatory escrow transfers'],
      excludes: ['Vendor invoice bank-change threads without executive secrecy pressure (BEC, Scam 12) and employee doc-share lures (Scam 47)'],
      closest_confusable_scam_ids: [47, 12, 43]
    },
    actor_profile: 'Sophisticated BEC and extortion actors spoofing C-suite identities across email and WhatsApp',
    artifacts_requested: ['high_value_wire_transfer', 'confidential_board_data', 'gift_card_codes'],
    how_it_was_exposed: 'Highlighted in RBI, CERT-In, and FBI/I4C Business Email Compromise alerts on executive secrecy scams.',
    keywords_hi: ['गोपनीय अधिग्रहण', 'किसी को मत बताना', 'तुरंत वायर ट्रांसफर', 'बोर्ड मीटिंग में व्यस्त', 'नया लाभार्थी खाता', 'नियामक नोटिस'],
    how_users_describe_hinglish: [
      'CEO ke naam se email aaya ki meeting mein hoon, turant secret payment transfer kar do.',
      'Director ke naam se Gmail address se message aaya ki approval bypass karke paise bhejo.'
    ],
    how_users_describe_hi: [
      'सीईओ के नाम से ईमेल आया कि वे मीटिंग में हैं और किसी को बताए बिना तुरंत गुप्त भुगतान ट्रांसफर कर दें।',
      'डायरेक्टर बनकर नकली डोमेन से कानूनी नोटिस पर हस्ताक्षर और तुरंत फंड ट्रांसफर करने का दबाव डाला गया।'
    ],
    warning_hinglish: 'Yeh request executive authority aur secrecy ka istemal kar rahi hai. Standard dual-approval mat todein aur real executive ko saved number par call karke confirm karein.',
    warning_hi: 'यह अनुरोध उच्च अधिकारी की पहचान और गोपनीयता के दबाव पर आधारित प्रतीत होता है। कृपया दोहरी स्वीकृति प्रक्रिया को न तोड़ें और संबंधित अधिकारी को उनके ज्ञात नंबर पर कॉल करके पुष्टि करें।',
    recovery: ['Call the bank immediately to initiate a wire recall / freeze beneficiary funds', 'Alert finance, legal, and IT security teams right away', 'Audit email accounts for compromise or lookalike domain registration'],
    reporting: ['Call 1930 and report at cybercrime.gov.in immediately', 'Report spoofed domains and corporate incidents to CERT-In'],
    benign_lookalikes: [
      'Internal IT security awareness memo reminding staff that the CEO never requests gift cards or secret wires via email.',
      'Standard finance payment workflow processed through verified ERP/dual-approval tickets.'
    ]
  },
  49: {
    slug: 'fake-e-challan-traffic-fine-scam',
    aliases: ['Fake RTO Challan APK Scam', 'Parivahan Fine Smishing', 'नकली ई-चालान और ट्रैफिक जुर्माना धोखाधड़ी'],
    taxonomy: { domain: 'government_legal', vector: 'app_install', fraud_type: 'fake_traffic_challan_apk', impersonated_entity_type: 'govt_tax' },
    severity: { financial_impact: 'high', identity_risk: 'critical', urgency_pressure: 'high', target_vulnerability: ['vehicle_owners', 'android_users'] },
    summary: 'Messages imitate RTO or Parivahan portals claiming unpaid traffic fines and push victims onto cloned payment sites or malicious APKs.',
    boundaries: {
      includes: ['Fake traffic challan SMS/WhatsApp messages, lookalike parivahan portals, and malicious RTO/Challan APK installers'],
      excludes: ['General electricity/bank smishing (Scam 45) and parcel delivery-fee scams (Scam 52)'],
      closest_confusable_scam_ids: [45, 52, 11]
    },
    actor_profile: 'Android banking-trojan and smishing syndicates abusing Parivahan branding and sideloaded .apk files',
    artifacts_requested: ['apk_sms_permissions', 'card_cvv_otp', 'upi_payment'],
    how_it_was_exposed: 'Widely flagged by PIB Fact Check, MoRTH/Parivahan official warnings, and Indian state cyber cells.',
    keywords_hi: ['ई-चालान लंबित है', 'यातायात नियम उल्लंघन', 'परिवहन ऐप डाउनलोड करें', 'जुर्माना तुरंत भरें', 'कोर्ट केस से बचें', 'नकली चालान लिंक'],
    how_users_describe_hinglish: [
      'Traffic challan ka SMS aaya jisme APK download karne ko bola aur ab phone ke OTP forward ho rahe hain.',
      'Gaadi mere paas hai bhi nahi fir bhi e-challan bharne ka link aaya hai.'
    ],
    how_users_describe_hi: [
      'व्हाट्सएप पर परिवहन ऐप का एपीके डाउनलोड करके ई-चालान भरने का संदेश आया है।',
      'मेरे पास गाड़ी न होने के बावजूद ट्रैफिक चालान का एसएमएस और नकली भुगतान लिंक आया है।'
    ],
    warning_hinglish: 'Message mein diya koi bhi RTO/Challan app install na karein. Apna challan sirf official parivahan.gov.in khud type karke check karein.',
    warning_hi: 'कृपया संदेश में दिया गया कोई भी अनजान चालान ऐप या एपीके इंस्टॉल न करें। अपने वाहन का चालान केवल आधिकारिक parivahan.gov.in वेबसाइट स्वयं टाइप करके जांचें।',
    recovery: ['Enable airplane mode immediately if a Challan APK was installed, and uninstall it', 'Check Accessibility and SMS permissions in Android settings', 'Reset all banking/UPI PINs and passwords from a clean device'],
    reporting: ['Call National Cyber Crime Helpline 1930 immediately', 'Report APK/SMS at cybercrime.gov.in and Sanchar Saathi Chakshu'],
    benign_lookalikes: [
      'Official notice advising you to check challan status directly on parivahan.gov.in without any APK download.',
      'SMS from official VAHAAN/PARIVAHAN header with no third-party link or card request.'
    ]
  },
  50: {
    slug: 'fake-online-store',
    aliases: ['Fake E-Commerce Website', 'Instagram Flash Sale Scam', 'नकली ऑनलाइन शॉपिंग वेबसाइट धोखाधड़ी'],
    taxonomy: { domain: 'ecommerce', vector: 'web_phishing', fraud_type: 'fraudulent_storefront', impersonated_entity_type: 'ecommerce' },
    severity: { financial_impact: 'medium', identity_risk: 'medium', urgency_pressure: 'high', target_vulnerability: ['bargain_hunters', 'social_media_shoppers'] },
    summary: 'Fraudulent storefronts advertise 70–90% discounts on social media ads, demand prepaid UPI payments, and vanish or demand extra fees.',
    boundaries: {
      includes: ['Fake cloned websites and Instagram/Facebook ad storefronts using deep discounts and prepaid-only checkout'],
      excludes: ['Individual used-goods marketplace buyers (Scam 51), counterfeit deliveries (Scam 57), or pure non-delivery after payment (Scam 58)'],
      closest_confusable_scam_ids: [58, 57, 54]
    },
    actor_profile: 'Template storefront networks rotating cheap .shop/.xyz domains and running paid social-media ads',
    artifacts_requested: ['prepaid_upi_payment', 'card_details', 'delivery_address'],
    how_it_was_exposed: 'Reported via National Consumer Helpline (consumerhelpline.gov.in) and cybercrime.gov.in e-commerce fraud alerts.',
    keywords_hi: ['फ्लैश सेल 90 प्रतिशत छूट', 'केवल प्रीपेड ऑर्डर', 'कैश ऑन डिलीवरी उपलब्ध नहीं', 'सीमित स्टॉक आज ही ऑर्डर करें', 'नकली वेबसाइट', 'कस्टम्स शुल्क जमा करें'],
    how_users_describe_hinglish: [
      'Instagram ad par 80% off dekh kar order kiya aur ab website hi gayab ho gayi.',
      'Ek site par iPhone bahut sasta dikha raha hai aur sirf UPI payment le rahe hain.'
    ],
    how_users_describe_hi: [
      'इंस्टाग्राम विज्ञापन देखकर सस्ते दाम में जूते ऑर्डर किए और प्रीपेड भुगतान के बाद पेज गायब हो गया।',
      'वेबसाइट पर 90% छूट का दावा है और केवल यूपीआई से अग्रिम भुगतान मांगा जा रहा है।'
    ],
    warning_hinglish: 'Yeh store fake shopping site ke signals dikha raha hai. Domain ki age aur bahar ke reviews check karein, aur naye sellers par COD ya buyer-protected payment hi chunein.',
    warning_hi: 'यह ऑनलाइन स्टोर नकली शॉपिंग वेबसाइट के संकेतों से मेल खाता है। कृपया वेबसाइट की विश्वसनीयता और बाहरी समीक्षाएं जांचें, तथा अनजान विक्रेताओं को अग्रिम यूपीआई भुगतान से बचें।',
    recovery: ['Raise a chargeback or disputed-transaction ticket with your bank/card/UPI app', 'Save screenshots of the storefront URL, ad, and payment receipt', 'Watch out for follow-up "customs release" fee requests'],
    reporting: ['Report at cybercrime.gov.in and National Consumer Helpline (1915 / consumerhelpline.gov.in)', 'Call 1930 promptly for recent financial debits'],
    benign_lookalikes: [
      'Official seasonal sale SMS from an established retailer directing you to its verified Play Store/App Store app.',
      'Legitimate boutique listing offering Cash on Delivery and verifiable GST invoice.'
    ]
  },
  51: {
    slug: 'olx-marketplace-buyer-scam',
    aliases: ['OLX QR Receive Money Scam', 'Army Officer Buyer Scam', 'ओएलएक्स और मार्केटप्लेस खरीदार धोखाधड़ी'],
    taxonomy: { domain: 'financial', vector: 'qr_upi', fraud_type: 'upi_payment_inversion', impersonated_entity_type: 'none' },
    severity: { financial_impact: 'high', identity_risk: 'medium', urgency_pressure: 'high', target_vulnerability: ['classified_sellers', 'general_upi_users'] },
    summary: 'Fake marketplace buyers trick sellers into scanning QR codes or entering UPI PINs under the false claim that it is needed to receive payment.',
    boundaries: {
      includes: ['Buyers on OLX/Quikr/FB Marketplace using fake army personas, payment screenshots, QR codes, or screen-share to debit the seller'],
      excludes: ['Fake sellers taking advance money from buyers (Scam 58) or general phishing links (Scam 44)'],
      closest_confusable_scam_ids: [2, 11, 46]
    },
    actor_profile: 'Classifieds fraudsters moving chats to WhatsApp and exploiting UPI collect/QR payment inversion',
    artifacts_requested: ['upi_pin_entry', 'qr_scan_approval', 'screen_share_app'],
    how_it_was_exposed: 'Extensively publicized by NPCI UPI safety campaigns, OLX Safety Center, and RBI Kehta Hai.',
    keywords_hi: ['पैसे पाने के लिए क्यूआर स्कैन करें', 'यूपीआई पिन डालें', 'अग्रिम भुगतान भेजा है', 'मैं आर्मी में हूं', 'स्क्रीन शेयर करें', 'कलेक्ट रिक्वेस्ट स्वीकार करें'],
    how_users_describe_hinglish: [
      'OLX par buyer ne bola QR scan karke UPI PIN daalo tab paise aayenge, ulta mere account se paise kat gaye.',
      'Buyer ne fake payment screenshot bheja aur screen share karne bol raha hai.'
    ],
    how_users_describe_hi: [
      'ओएलएक्स पर खरीदार ने पैसे भेजने के नाम पर क्यूआर कोड स्कैन करवाया और पिन डालते ही मेरे खाते से पैसे कट गए।',
      'खरीदार ने खुद को आर्मी अधिकारी बताकर पहले एक रुपया भेजकर यूपीआई वेरिफाई करने को कहा।'
    ],
    warning_hinglish: 'Paise RECEIVE karne ke liye kabhi bhi UPI PIN daalne ya QR scan karne ki zaroorat nahi hoti. Rukein aur apna bank balance khud app mein check karein.',
    warning_hi: 'पैसे प्राप्त करने के लिए कभी भी यूपीआई पिन डालने या क्यूआर कोड स्कैन करने की आवश्यकता नहीं होती। कृपया तुरंत रुकें और अपने बैंक ऐप में बैलेंस स्वयं जांचें।',
    recovery: ['Immediately call your bank fraud desk to freeze UPI/debit access', 'Uninstall any screen-sharing app installed at the buyer request', 'Preserve chat logs, UPI transaction IDs, and phone numbers'],
    reporting: ['Call National Cyber Crime Helpline 1930 immediately', 'Report on cybercrime.gov.in and inside OLX/Marketplace safety reporting'],
    benign_lookalikes: [
      'Local buyer asking to meet in person to inspect the item and pay cash or direct verified bank transfer.',
      'Genuine UPI credit notification already visible in your bank passbook without entering any PIN.'
    ]
  },
  52: {
    slug: 'fake-delivery-fee-scam',
    aliases: ['Parcel Redelivery Fee Scam', 'India Post / Courier Customs SMS', 'नकली पार्सल डिलीवरी शुल्क धोखाधड़ी'],
    taxonomy: { domain: 'impersonation', vector: 'sms', fraud_type: 'courier_fee_phishing', impersonated_entity_type: 'courier' },
    severity: { financial_impact: 'medium', identity_risk: 'high', urgency_pressure: 'high', target_vulnerability: ['online_shoppers', 'general_public'] },
    summary: 'Messages claim a parcel is held for a tiny redelivery or customs fee to steal card details, often escalating into fake crime-branch calls.',
    boundaries: {
      includes: ['Small-fee redelivery/address-update SMS/emails (Rs 10–50) and customs-release lures that capture cards or hand off to fake police'],
      excludes: ['Initial fake store checkout (Scam 50/58) or full parcel-drugs digital arrest call without initial fee SMS (Scam 8)'],
      closest_confusable_scam_ids: [8, 45, 49]
    },
    actor_profile: 'Smishing operators using short links and cloned courier pages, chained with fake customs/police callers',
    artifacts_requested: ['card_number_cvv_otp', 'address_details', 'customs_release_fee'],
    how_it_was_exposed: 'Publicly countered by India Post, BlueDart/Delhivery advisories, and PIB Fact Check alerts.',
    keywords_hi: ['पार्सल रुका हुआ है', 'पुनः डिलीवरी शुल्क', 'पता अधूरा है', '15 रुपये शुल्क भरें', 'कस्टम्स में फंसा पार्सल', 'ट्रैकिंग लिंक'],
    how_users_describe_hinglish: [
      'SMS aaya ki parcel address adhura hai aur 15 rupaye dene honge, card details maang raha hai.',
      'Chhoti fees bharne ke baad call aaya ki parcel mein illegal saman hai aur police case hoga.'
    ],
    how_users_describe_hi: [
      'एसएमएस में कहा गया कि मेरा पार्सल अधूरे पते के कारण रुका है और 15 रुपये शुल्क देने पर ही डिलीवर होगा।',
      'डिलीवरी शुल्क वाले लिंक पर कार्ड विवरण डालने के बाद खाते से बड़ी रकम कट गई।'
    ],
    warning_hinglish: 'Asli courier companies random links se chhoti fees nahi maangti. Courier ki official website ya app khud kholkar tracking number check karein.',
    warning_hi: 'आधिकारिक कूरियर कंपनियां अनजान लिंक के जरिए डिलीवरी या पता सुधार शुल्क नहीं मांगतीं। कृपया कूरियर की आधिकारिक वेबसाइट या ऐप पर स्वयं ट्रैकिंग नंबर जांचें।',
    recovery: ['Block your credit/debit card immediately if card details and OTP were entered', 'Ignore follow-up calls claiming illegal items in your parcel', 'Dispute unauthorized card charges with your bank'],
    reporting: ['Call National Cyber Crime Helpline 1930 immediately', 'Report at cybercrime.gov.in and Sanchar Saathi Chakshu'],
    benign_lookalikes: [
      'Order delivery confirmation SMS from Amazon/Swiggy with no fee or payment link.',
      'Courier tracking alert advising you to track directly on the official courier website.'
    ]
  },
  53: {
    slug: 'fake-product-reviews-manipulation',
    aliases: ['Paid 5-Star Review Scam', 'Review Burst & Task Upsell', 'नकली उत्पाद समीक्षा और रेटिंग धोखाधड़ी'],
    taxonomy: { domain: 'ecommerce', vector: 'social_dm', fraud_type: 'review_manipulation', impersonated_entity_type: 'ecommerce' },
    severity: { financial_impact: 'low', identity_risk: 'low', urgency_pressure: 'medium', target_vulnerability: ['online_shoppers', 'part_time_earners', 'students'] },
    summary: 'Coordinated accounts post fake 5-star reviews or recruit users with small payouts per review before upselling paid deposit tasks.',
    boundaries: {
      includes: ['Bot-burst identical 5-star reviews, cashback-for-review seller offers, and Telegram/WhatsApp paid-review recruitment groups'],
      excludes: ['Full prepaid deposit task-scam workflows once escalated beyond reviews (Scam 9) and fake store checkout (Scam 50)'],
      closest_confusable_scam_ids: [9, 50, 57]
    },
    actor_profile: 'Review-farm brokers, unscrupulous marketplace sellers, and task-scam recruiters',
    artifacts_requested: ['5_star_review_screenshot', 'upi_id_for_payout', 'security_deposit'],
    how_it_was_exposed: 'Addressed under Consumer Protection guidelines on fake reviews (BIS/CCPA) and I4C task-scam advisories.',
    keywords_hi: ['5 स्टार रेटिंग पर कैशबैक', 'रिव्यू लिखकर पैसे कमाएं', 'एक जैसी नकली समीक्षाएं', 'रिव्यू टास्क ग्रुप', 'सुरक्षा जमा राशि', 'पेड रिव्यू'],
    how_users_describe_hinglish: [
      'Ek ghante mein 20 five-star reviews aa gaye aur sabki wording bilkul ek jaisi hai.',
      'Telegram group mein Google Maps review ke 50 rupaye de rahe hain aur ab deposit maang rahe hain.'
    ],
    how_users_describe_hi: [
      'उत्पाद की सभी पांच-स्टार समीक्षाएं एक ही समय पर और बिल्कुल एक जैसे शब्दों में लिखी दिख रही हैं।',
      'टेलीग्राम पर रिव्यू लिखने के बदले पैसे देने का लालच देकर अब टास्क अनलॉक करने के लिए जमा राशि मांग रहे हैं।'
    ],
    warning_hinglish: 'Is product ke reviews mein manipulation ke signals dikh rahe hain, ya paid-review task ka lalach diya ja raha hai. Paid-review groups se door rahein aur verified reviews dekhein.',
    warning_hi: 'इन समीक्षाओं में हेरफेर या सशुल्क रिव्यू टास्क के संकेत दिखाई दे रहे हैं। कृपया पेड रिव्यू समूहों में शामिल न हों और खरीदारी से पहले स्वतंत्र व सत्यापित समीक्षाएं देखें।',
    recovery: ['Leave paid-review Telegram/WhatsApp groups immediately and never deposit money', 'If you already bought a product misled by fake reviews, request a platform return', 'Contact bank/1930 if you deposited money into an upsell task'],
    reporting: ['Report fake reviews or paid-review solicitation to the marketplace/Google Maps', 'Report financial task upsells to cybercrime.gov.in and 1930'],
    benign_lookalikes: [
      'Standard post-delivery email thanking you for honest feedback without offering money for 5 stars.',
      'Detailed verified-purchase review mentioning specific pros, cons, and usage photos.'
    ]
  },
  54: {
    slug: 'fake-cashback-or-coupon-offer',
    aliases: ['Viral Voucher Forward Scam', 'Fake Brand Anniversary Offer', 'नकली कैशबैक और कूपन ऑफर धोखाधड़ी'],
    taxonomy: { domain: 'ecommerce', vector: 'whatsapp', fraud_type: 'viral_reward_phishing', impersonated_entity_type: 'ecommerce' },
    severity: { financial_impact: 'medium', identity_risk: 'medium', urgency_pressure: 'high', target_vulnerability: ['students', 'social_media_users', 'shoppers'] },
    summary: 'Viral forwards and ads promise free brand vouchers or cashback via surveys, Rs 1 activation fees, or QR scans that harvest data or money.',
    boundaries: {
      includes: ['Forward-to-10-groups WhatsApp vouchers, fake brand anniversary surveys, free-recharge lures, and cashback QR/Rs-1 hooks'],
      excludes: ['Social creator giveaway DMs stealing MFA codes (Scam 56) and lottery prize certificates (Scam 55)'],
      closest_confusable_scam_ids: [56, 55, 44]
    },
    actor_profile: 'Affiliate-spam and credential-harvesting groups using viral WhatsApp loops and countdown landing pages',
    artifacts_requested: ['whatsapp_group_forwards', 'personal_bank_survey_data', 'upi_pin_or_1_rupee_fee'],
    how_it_was_exposed: 'Repeatedly debunked by PIB Fact Check, brand advisories (Amazon/Flipkart/Taj/Tata), and UPI safety bulletins.',
    keywords_hi: ['मुफ्त गिफ्ट वाउचर', '10 दोस्तों को फॉरवर्ड करें', 'कैशबैक क्लेम करें', 'सर्वे भरें इनाम पाएं', 'मुफ्त रिचार्ज ऑफर', 'कैशबैक के लिए क्यूआर स्कैन'],
    how_users_describe_hinglish: [
      'WhatsApp par forward aaya ki 10 groups mein bhejne par 5000 ka free voucher milega.',
      'Cashback ke naam par survey bharwa kar UPI PIN ya 1 rupaya maang raha hai.'
    ],
    how_users_describe_hi: [
      'व्हाट्सएप पर संदेश आया है कि 10 ग्रुप में फॉरवर्ड करने पर मुफ्त रिचार्ज और कैशबैक वाउचर मिलेगा।',
      'कैशबैक पाने के लिए लिंक खोलने पर सर्वे भरने और यूपीआई पिन डालने को कहा जा रहा है।'
    ],
    warning_hinglish: 'Asli brands reward dene ke liye message forward karne ya UPI PIN daalne ko nahi kehte. Offer ko hamesha brand ke official app mein check karein.',
    warning_hi: 'असली ब्रांड कैशबैक या कूपन देने के लिए संदेश फॉरवर्ड करने या यूपीआई पिन डालने को नहीं कहते। कृपया किसी भी ऑफर की जांच संबंधित ब्रांड के आधिकारिक ऐप में ही करें।',
    recovery: ['Close the survey/offer page and clear browser data if opened', 'Never pay Rs 1 or enter UPI PIN to activate a reward', 'If credentials or bank details were shared, change passwords and monitor statements'],
    reporting: ['Report viral scam links on Sanchar Saathi Chakshu and cybercrime.gov.in', 'Call 1930 if any unauthorized UPI debit occurred'],
    benign_lookalikes: [
      'In-app cashback credit notification showing Rs 50 already credited to your wallet.',
      'Official brand contest hosted strictly inside the verified brand app with clear T&C.'
    ]
  },
  55: {
    slug: 'fake-lottery-lucky-draw-prize-scam',
    aliases: ['KBC Lottery Scam', 'Unsolicited Prize Advance Fee Scam', 'नकली लॉटरी और लकी ड्रा इनाम धोखाधड़ी'],
    taxonomy: { domain: 'financial', vector: 'whatsapp', fraud_type: 'lottery_advance_fee', impersonated_entity_type: 'none' },
    severity: { financial_impact: 'high', identity_risk: 'medium', urgency_pressure: 'high', target_vulnerability: ['elderly', 'general_public', 'rural_and_semi_urban_users'] },
    summary: 'Victims are told they won a lottery or TV contest they never entered and pressured to pay GST, processing, or courier fees upfront.',
    boundaries: {
      includes: ['KBC/lucky-draw WhatsApp audio/certificates demanding upfront tax, processing, or insurance fees and secrecy'],
      excludes: ['Social creator comment/DM giveaways stealing Instagram logins (Scam 56) and viral voucher forwards (Scam 54)'],
      closest_confusable_scam_ids: [56, 54, 42]
    },
    actor_profile: 'Advance-fee fraud rings sending pre-recorded WhatsApp voice notes, fake certificates, and escalating fee demands',
    artifacts_requested: ['advance_gst_processing_fee', 'aadhaar_pan_photo', 'bank_account_details'],
    how_it_was_exposed: 'Frequently warned against by Sony/KBC official advisories, RBI Kehta Hai, and police cyber cells.',
    keywords_hi: ['25 लाख की लॉटरी', 'केबीसी लकी ड्रा विजेता', 'इनाम पाने के लिए प्रोसेसिंग फीस', 'जीएसटी शुल्क पहले जमा करें', 'किसी को मत बताना', 'बधाई हो आप जीते हैं'],
    how_users_describe_hinglish: [
      'WhatsApp par KBC lottery jeetne ka message aur certificate aaya hai, pehle 8500 GST maang rahe hain.',
      'Maine koi ticket nahi liya phir bhi lucky draw mein car jeetne ka call aaya hai.'
    ],
    how_users_describe_hi: [
      'व्हाट्सएप पर केबीसी लॉटरी में 25 लाख रुपये जीतने का सर्टिफिकेट आया है और इनाम पाने के लिए पहले टैक्स जमा करने को कह रहे हैं।',
      'बिना किसी प्रतियोगिता में भाग लिए लकी ड्रा विजेता बताकर प्रोसेसिंग फीस और पहचान पत्र मांगा जा रहा है।'
    ],
    warning_hinglish: 'Jis lottery mein aapne hissa nahi liya wo aap jeet nahi sakte, aur asli inaam mein pehle fees nahi lagti. Paise ya documents bilkul na bhejein.',
    warning_hi: 'जिस लॉटरी या प्रतियोगिता में आपने भाग ही नहीं लिया, उसमें आप विजेता नहीं हो सकते। असली पुरस्कारों के लिए अग्रिम शुल्क नहीं लिया जाता; कृपया कोई पैसा या दस्तावेज़ न भेजें।',
    recovery: ['Stop paying immediately — new clearance fees will keep being invented', 'Block the sender and ignore threats of legal action for cancelling the prize', 'Contact your bank and 1930 if advance fees were sent'],
    reporting: ['Call National Cyber Crime Helpline 1930', 'Report numbers and chats on cybercrime.gov.in and Sanchar Saathi Chakshu'],
    benign_lookalikes: [
      'Personal congratulatory message from a friend or colleague celebrating a real promotion.',
      'Official brand sweepstakes announced inside a verified app with no upfront processing fee.'
    ]
  },
  56: {
    slug: 'fake-social-media-giveaway',
    aliases: ['Fake Influencer Giveaway DM', 'Lookalike Creator Winner Scam', 'नकली सोशल मीडिया गिवअवे धोखाधड़ी'],
    taxonomy: { domain: 'impersonation', vector: 'social_dm', fraud_type: 'giveaway_account_theft', impersonated_entity_type: 'none' },
    severity: { financial_impact: 'medium', identity_risk: 'high', urgency_pressure: 'high', target_vulnerability: ['young_adults', 'creator_followers', 'social_media_users'] },
    summary: 'Lookalike or hijacked creator accounts announce fake giveaways, then DM winners to steal login/MFA codes or shipping fees.',
    boundaries: {
      includes: ['Lookalike influencer handles, YouTube/Instagram bot comment replies, fake winner DMs harvesting 2FA codes or shipping fees'],
      excludes: ['Hijacked personal friend accounts asking emergency loans (Scam 41) and WhatsApp brand-voucher forwards (Scam 54)'],
      closest_confusable_scam_ids: [41, 54, 55]
    },
    actor_profile: 'Social-media bot networks and lookalike impersonators targeting creator comment sections',
    artifacts_requested: ['mfa_verification_code', 'social_login_credentials', 'shipping_fee'],
    how_it_was_exposed: 'Documented in creator security advisories and social-platform anti-impersonation guidelines.',
    keywords_hi: ['गिवअवे विजेता घोषित', 'आईफोन जीतने के लिए क्लेम करें', 'शिपिंग शुल्क भरें', 'वेरिफिकेशन कोड भेजें', 'नकली क्रिएटर अकाउंट', 'लॉगिन करके कन्फर्म करें'],
    how_users_describe_hinglish: [
      'Mere favourite creator jaisa handle DM karke bol raha hai ki main giveaway jeet gaya, login aur code maang raha hai.',
      'Giveaway claim karne ke naam par shipping charge ya OTP maang rahe hain.'
    ],
    how_users_describe_hi: [
      'मेरे पसंदीदा क्रिएटर जैसे दिखने वाले नकली अकाउंट से डीएम आया है कि मैंने गिवअवे जीता है और लिंक पर लॉगिन करने को कह रहा है।',
      'गिवअवे इनाम भेजने के नाम पर फोन पर आया वेरिफिकेशन कोड और शिपिंग शुल्क मांगा जा रहा है।'
    ],
    warning_hinglish: 'Yeh giveaway fake-giveaway pattern jaisa lag raha hai. Link par login ya code share na karein; creator ke verified profile aur pinned post ko khud check karein.',
    warning_hi: 'यह संदेश नकली गिवअवे पैटर्न जैसा प्रतीत होता है। कृपया किसी डीएम लिंक पर लॉगिन न करें और न ही वेरिफिकेशन कोड साझा करें; क्रिएटर के सत्यापित प्रोफाइल पर स्वयं जांचें।',
    recovery: ['If you entered login details or a code, reset your password and enable authenticator-app 2FA immediately', 'Warn followers if your account was hijacked to repost the giveaway', 'Dispute any shipping fee paid via card/UPI'],
    reporting: ['Report the impersonating account directly on Instagram/YouTube/Facebook', 'Call 1930 and file a complaint at cybercrime.gov.in if money or account was lost'],
    benign_lookalikes: [
      'Verified creator announcing a giveaway strictly on their official pinned post without asking for logins or shipping fees.',
      'In-app official brand contest requiring participation only inside the official app.'
    ]
  },
  57: {
    slug: 'counterfeit-product-listing',
    aliases: ['First Copy Branded Goods Scam', 'Fake Luxury / Electronics Listing', 'नकली ब्रांडेड उत्पाद और फर्स्ट कॉपी धोखाधड़ी'],
    taxonomy: { domain: 'ecommerce', vector: 'social_dm', fraud_type: 'counterfeit_merchandise', impersonated_entity_type: 'ecommerce' },
    severity: { financial_impact: 'medium', identity_risk: 'low', urgency_pressure: 'medium', target_vulnerability: ['brand_conscious_buyers', 'online_shoppers'] },
    summary: 'Listings use stolen brand photos and 70–80% discounts to sell cheap imitations or empty boxes with no invoice and no returns.',
    boundaries: {
      includes: ['First-copy/AAA-quality/factory-surplus listings delivering fake logos or inferior knockoffs while refusing bills/returns'],
      excludes: ['Stores that take money and deliver nothing at all (Scam 58) or entire cloned retail websites (Scam 50)'],
      closest_confusable_scam_ids: [50, 58, 53]
    },
    actor_profile: 'Social-commerce and classifieds resellers using stolen product photography and cash-only/no-return policies',
    artifacts_requested: ['prepaid_upi_payment', 'shipping_address'],
    how_it_was_exposed: 'Flagged by brand anti-counterfeiting campaigns and National Consumer Helpline e-commerce complaints.',
    keywords_hi: ['100 प्रतिशत ओरिजिनल', 'फर्स्ट कॉपी माल', 'बिल नहीं मिलेगा', 'फैक्ट्री आउटलेट छूट', 'कोई रिटर्न नहीं', 'नकली लोगो'],
    how_users_describe_hinglish: [
      'Original bol kar shoes bheje par logo ki spelling galat hai aur seller return nahi le raha.',
      'Market se 80% sasta dikha kar duplicate item bhej diya aur bill bhi nahi diya.'
    ],
    how_users_describe_hi: [
      'ब्रांडेड जूते कहकर सामान बेचा गया लेकिन डिलीवरी में नकली लोगो और घटिया क्वालिटी का उत्पाद मिला।',
      'विक्रेता ने कहा कि यह फैक्ट्री सरप्लस है इसलिए कोई बिल या रिटर्न पॉलिसी नहीं मिलेगी।'
    ],
    warning_hinglish: 'Pricing aur no-bill/no-return baatein counterfeit product ke signals dikha rahi hain. Tax invoice maangein aur buyer protection wale authorised platforms hi use karein.',
    warning_hi: 'कीमत और बिना बिल या नो-रिटर्न जैसी शर्तें नकली उत्पाद सूचीकरण के संकेत दे रही हैं। कृपया पक्का जीएसटी बिल मांगें और केवल अधिकृत विक्रेताओं से ही खरीदारी करें।',
    recovery: ['Record an unboxing video and photograph logo/packaging discrepancies immediately', 'File a platform buyer-protection dispute or credit-card chargeback for counterfeit goods', 'Never send extra money for replacement shipping'],
    reporting: ['Report the listing on the marketplace/social platform and brand anti-counterfeit portal', 'File a grievance on National Consumer Helpline (1915) and cybercrime.gov.in'],
    benign_lookalikes: [
      'Authorized brand outlet sale offering modest realistic discounts with proper GST tax invoice and return policy.',
      'Openly labeled unbranded budget accessory that does not impersonate trademarked logos.'
    ]
  },
  58: {
    slug: 'non-delivery-pay-and-vanish-scam',
    aliases: ['Prepaid Order Vanish Scam', 'Fake Tracking & Customs Delay Scam', 'अग्रिम भुगतान के बाद सामान न भेजने की धोखाधड़ी'],
    taxonomy: { domain: 'ecommerce', vector: 'web_phishing', fraud_type: 'non_delivery_fraud', impersonated_entity_type: 'ecommerce' },
    severity: { financial_impact: 'medium', identity_risk: 'medium', urgency_pressure: 'medium', target_vulnerability: ['online_buyers', 'social_shoppers'] },
    summary: 'Sellers collect advance payment, send fake tracking IDs, invent delay/customs excuses or 30-day refund stalls, and then block victims.',
    boundaries: {
      includes: ['Post-payment non-delivery, fabricated tracking portals, repeated delay/refund excuses, and seller blocking/disappearing'],
      excludes: ['Initial ad/storefront lure before payment (Scam 50) or physical delivery of a counterfeit item (Scam 57)'],
      closest_confusable_scam_ids: [50, 57, 52]
    },
    actor_profile: 'Hit-and-run social sellers and disposable web-shop operators cycling domains after collecting UPI advances',
    artifacts_requested: ['advance_upi_payment', 'extra_release_shipping_fee'],
    how_it_was_exposed: 'Widely reported on consumerhelpline.gov.in and I4C social-commerce fraud advisories.',
    keywords_hi: ['ऑर्डर कन्फर्म हो गया', 'नकली ट्रैकिंग आईडी', 'कस्टम्स में रुका ऑर्डर', 'अग्रिम भुगतान जरूरी', 'रिफंड में 30 दिन लगेंगे', 'विक्रेता ने ब्लॉक किया'],
    how_users_describe_hinglish: [
      'Advance payment karne ke baad tracking id chal nahi rahi aur seller ne block kar diya.',
      'Delivery date nikalne ke baad ab shipping release ke liye aur paise maang rahe hain.'
    ],
    how_users_describe_hi: [
      'मैंने ऑनलाइन ऑर्डर के लिए अग्रिम भुगतान किया था, लेकिन दो हफ्ते बाद भी ट्रैकिंग काम नहीं कर रही और वेबसाइट बंद हो गई।',
      'विक्रेता बार-बार देरी का बहाना बना रहा है और अब सामान छोड़ने के लिए अतिरिक्त पैसे मांग रहा है।'
    ],
    warning_hinglish: 'Yeh pay-and-vanish pattern jaisa lag raha hai. Bilkul aur paise na bhejein; apne bank/UPI app mein dispute raise karein aur screenshots save rakhein.',
    warning_hi: 'यह पैटर्न भुगतान लेकर गायब होने वाली धोखाधड़ी जैसा प्रतीत होता है। कृपया कोई अतिरिक्त शुल्क न भेजें, तुरंत अपने बैंक में विवाद दर्ज करें और सभी स्क्रीनशॉट सुरक्षित रखें।',
    recovery: ['Do not pay any additional customs, GST, or release fee', 'Contact your bank/card/UPI provider immediately for a chargeback or fraud dispute', 'Preserve URLs, order IDs, tracking screenshots, and chat transcripts'],
    reporting: ['Call National Cyber Crime Helpline 1930', 'File complaints on cybercrime.gov.in and National Consumer Helpline (1915)'],
    benign_lookalikes: [
      'Amazon/Flipkart delivery confirmation SMS directing you to track inside the verified official app.',
      'Legitimate refund initiation email stating funds will return to the original payment method in 5–7 working days with no action needed.'
    ]
  }
};

// New synthetic samples to fill missing stage_flow coverage (1..4) AND add >=2 Hindi Devanagari samples per scam
const NEW_SAMPLES = {
  41: [
    {
      source_type: 'scammer_message', channel: 'Instagram DM', language: 'en', stage_no: 2,
      text: 'Hey! Long time no see, are you online right now? Need a quick favour from you.',
      signals: ['trust_of_known_person', 'urgency']
    },
    {
      source_type: 'scammer_message', channel: 'WhatsApp', language: 'hi', stage_no: 2,
      text: 'अरे भाई कैसे हो? अभी फ्री हो क्या, एक जरूरी काम में तुम्हारी मदद चाहिए थी।',
      signals: ['trust_of_known_person', 'urgency']
    },
    {
      source_type: 'user_report', channel: 'WhatsApp', language: 'hi', stage_no: 0,
      text: 'मेरे दोस्त के अकाउंट से सभी को पैसे और 6 अंकों का कोड मांगने के संदेश जा रहे हैं, जबकि उसने खुद नहीं भेजे।',
      signals: ['account_takeover', 'otp_request', 'trust_of_known_person']
    }
  ],
  42: [
    {
      source_type: 'scammer_message', channel: 'WhatsApp', language: 'hi', stage_no: 1,
      text: 'कानूनी नोटिस: आपके खिलाफ केस संख्या 4471/2026 दर्ज हुआ है। गिरफ्तारी से बचने के लिए 24 घंटे में Adv. शर्मा से 98xxxxxx12 पर संपर्क करें।',
      signals: ['authority_impersonation', 'fear_threat', 'deadline', 'fake_document']
    },
    {
      source_type: 'scammer_call_script', channel: 'Phone call', language: 'hi', stage_no: 3,
      text: 'मैं जिला न्यायालय से बोल रहा हूं। आपके नाम पर वारंट जारी हुआ है, इसे रद्द करने के लिए अभी यूपीआई से 18,500 रुपये जमा करें और किसी को न बताएं।',
      signals: ['authority_impersonation', 'payment_request', 'secrecy', 'urgency']
    },
    {
      source_type: 'user_report', channel: 'Phone', language: 'hi', stage_no: 0,
      text: 'व्हाट्सएप पर कोर्ट की मुहर वाला नोटिस आया और कोई वकील बनकर गिरफ्तारी से बचाने के नाम पर पैसे मांग रहा है।',
      signals: ['fake_document', 'authority_impersonation', 'fear_threat']
    }
  ],
  43: [
    {
      source_type: 'scammer_message', channel: 'On-screen note', language: 'en', stage_no: 2,
      text: 'System Alert: Encrypting C:\\Users\\Documents to .locked and uploading backup archive to remote server. Do not power off.',
      signals: ['file_encryption', 'malware_delivery', 'data_theft_threat']
    },
    {
      source_type: 'scammer_message', channel: 'Ransom note', language: 'hi', stage_no: 3,
      text: 'आपकी सभी महत्वपूर्ण फाइलें लॉक कर दी गई हैं। डिक्रिप्शन कुंजी के लिए 72 घंटे के भीतर 0.5 BTC भेजें, पुलिस को बिल्कुल न बताएं।',
      signals: ['ransom_demand', 'crypto_payment', 'deadline', 'secrecy']
    },
    {
      source_type: 'user_report', channel: 'Forum/chat', language: 'hi', stage_no: 0,
      text: 'ऑफिस के कंप्यूटर की सारी फाइलों का एक्सटेंशन बदल गया है और बिटकॉइन में फिरौती मांगने वाला नोट खुला है।',
      signals: ['file_encryption', 'ransom_demand', 'crypto_payment']
    }
  ],
  44: [
    {
      source_type: 'scammer_message', channel: 'Web page', language: 'en', stage_no: 3,
      text: 'Session Expired: Re-enter your NetBanking Customer ID, password, and the 6-digit OTP sent to your mobile to unlock access.',
      signals: ['credential_harvest', 'otp_request', 'brand_impersonation']
    },
    {
      source_type: 'scammer_message', channel: 'Email', language: 'en', stage_no: 4,
      text: 'New recovery phone 98xxxxxx88 and email added to your profile. If this was not you, verify immediately at hxxp://account-recover-help[.]top',
      signals: ['account_takeover', 'link_click', 'urgency']
    },
    {
      source_type: 'scammer_message', channel: 'WhatsApp', language: 'hi', stage_no: 1,
      text: 'सुरक्षा चेतावनी: आपके खाते में संदिग्ध लॉगिन देखा गया है। खाता निलंबित होने से बचाने के लिए अभी सत्यापन करें: hxxp://bank-verify-in[.]top',
      signals: ['brand_impersonation', 'fear_threat', 'link_click', 'urgency']
    },
    {
      source_type: 'user_report', channel: 'Email', language: 'hi', stage_no: 0,
      text: 'बैंक जैसा दिखने वाला ईमेल आया और लॉगिन लिंक पर पासवर्ड व ओटीपी डालते ही खाते से पैसे कट गए।',
      signals: ['lookalike_domain', 'credential_harvest', 'otp_request']
    }
  ],
  45: [
    {
      source_type: 'scammer_message', channel: 'Web page', language: 'en', stage_no: 2,
      text: 'Update PAN & Card Verification: Enter your 16-digit debit card number and expiry or download our quick-verify.apk to stop account block.',
      signals: ['credential_harvest', 'apk_install', 'fear_threat']
    },
    {
      source_type: 'scammer_message', channel: 'Web page', language: 'hinglish', stage_no: 3,
      text: 'Bill update complete karne ke liye SMS, Contacts aur Accessibility permissions Allow karein.',
      signals: ['apk_install', 'permission_request']
    },
    {
      source_type: 'scammer_call_script', channel: 'Phone call', language: 'en', stage_no: 4,
      text: 'Sir I am calling from the electricity verification desk. Your disconnection ticket is still open—share the 6-digit code or install support app now.',
      signals: ['authority_impersonation', 'otp_request', 'apk_install', 'urgency']
    },
    {
      source_type: 'scammer_call_script', channel: 'Phone call', language: 'hi', stage_no: 4,
      text: 'सर मैं बिजली विभाग से बोल रहा हूं, आपका कनेक्शन कटने से रोकने के लिए अभी फोन पर आया कोड बताएं या सपोर्ट ऐप खोलें।',
      signals: ['authority_impersonation', 'otp_request', 'urgency']
    },
    {
      source_type: 'user_report', channel: 'SMS', language: 'hi', stage_no: 0,
      text: 'बिजली बिल बकाया होने और रात में कनेक्शन कटने का एसएमएस आया, जिसमें एक अनजान मोबाइल नंबर पर कॉल करने को लिखा है।',
      signals: ['urgency', 'phone_callback', 'fear_threat']
    }
  ],
  46: [
    {
      source_type: 'scammer_call_script', channel: 'Phone call', language: 'en', stage_no: 4,
      text: 'Do not disconnect the line or speak to anyone at home. I am transferring your call directly to our senior verification officer right now.',
      signals: ['stay_on_line', 'secrecy', 'multi_stage_handoff']
    },
    {
      source_type: 'scammer_call_script', channel: 'Phone call', language: 'hi', stage_no: 1,
      text: 'नमस्ते सर, मैं आपके बैंक के सुरक्षा विभाग से बोल रहा हूं। आपके खाते से 48,000 रुपये का संदिग्ध लेनदेन हुआ है, इसे रोकने के लिए अभी ओटीपी बताएं।',
      signals: ['authority_impersonation', 'otp_request', 'urgency']
    },
    {
      source_type: 'user_report', channel: 'Phone', language: 'hi', stage_no: 0,
      text: 'बैंक के नाम पर कॉल आया कि कार्ड ब्लॉक होने वाला है, फोन मत काटो और स्क्रीन शेयरिंग ऐप डाउनलोड करो।',
      signals: ['stay_on_line', 'apk_install', 'screen_share']
    }
  ],
  47: [
    {
      source_type: 'scammer_message', channel: 'LinkedIn', language: 'en', stage_no: 1,
      text: 'Hi Priya, saw your post on your company ERP migration—who handles vendor onboarding approvals in your Bengaluru finance team?',
      signals: ['personalization', 'trust_of_known_person']
    },
    {
      source_type: 'scammer_message', channel: 'Web page', language: 'en', stage_no: 3,
      text: 'Protected Vendor Sheet: Sign in with your corporate Microsoft/Google SSO email and password to decrypt the Q3 contract.',
      signals: ['credential_harvest', 'lookalike_domain']
    },
    {
      source_type: 'scammer_message', channel: 'Email', language: 'en', stage_no: 4,
      text: 'Re: Vendor Sync — Hi team, please wire the revised Q3 milestone to the updated account attached before 5 PM.',
      signals: ['cloned_thread', 'account_takeover', 'payment_request']
    },
    {
      source_type: 'scammer_message', channel: 'Email', language: 'hi', stage_no: 2,
      text: 'नमस्ते राहुल, कल की मीटिंग में हुई चर्चा के अनुसार नया कॉन्ट्रैक्ट संलग्न है। कृपया अपने ऑफिस ईमेल से लॉगिन करके आज ही समीक्षा करें: hxxp://corp-docs-login[.]top',
      signals: ['personalization', 'credential_harvest', 'link_click', 'urgency']
    },
    {
      source_type: 'user_report', channel: 'Email', language: 'hi', stage_no: 0,
      text: 'मेरे प्रोजेक्ट और मैनेजर का नाम लिखकर एक ईमेल आया है, पर भेजने वाले के डोमेन में एक अक्षर अलग दिख रहा है।',
      signals: ['lookalike_domain', 'personalization']
    }
  ],
  48: [
    {
      source_type: 'scammer_message', channel: 'Email', language: 'en', stage_no: 4,
      text: 'Thanks for handling this quietly. Please process the wire of Rs 14,50,000 to the new beneficiary bank details attached and email the UTR to me only.',
      signals: ['payment_request', 'secrecy', 'authority_impersonation']
    },
    {
      source_type: 'scammer_message', channel: 'WhatsApp', language: 'hi', stage_no: 2,
      text: 'मैं अभी बोर्ड मीटिंग में व्यस्त हूं और कॉल नहीं उठा सकता। एक गोपनीय अधिग्रहण के लिए आज ही यह भुगतान पूरा करें, किसी और को लूप में न लें।',
      signals: ['authority_impersonation', 'secrecy', 'urgency', 'payment_request']
    },
    {
      source_type: 'user_report', channel: 'Email', language: 'hi', stage_no: 0,
      text: 'हमारे सीईओ के नाम से जीमेल आईडी से ईमेल आया है जिसमें नियम छोड़कर तुरंत बड़ी रकम ट्रांसफर करने और बात गुप्त रखने को कहा गया है।',
      signals: ['authority_impersonation', 'lookalike_domain', 'secrecy']
    }
  ],
  49: [
    {
      source_type: 'scammer_message', channel: 'WhatsApp', language: 'en', stage_no: 4,
      text: 'Your RTO challan verification failed. Please keep your phone active while our automated SMS verification completes the Rs 500 settlement.',
      signals: ['apk_install', 'otp_request', 'brand_impersonation']
    },
    {
      source_type: 'user_report', channel: 'SMS', language: 'hi', stage_no: 0,
      text: 'ट्रैफिक ई-चालान का लिंक खोलने पर एक एपीके ऐप डाउनलोड हो गया और अब मेरे फोन से ओटीपी व एसएमएस आगे भेजे जा रहे हैं।',
      signals: ['apk_install', 'otp_request', 'permission_request']
    }
  ],
  50: [
    {
      source_type: 'scammer_message', channel: 'Instagram Ad', language: 'hi', stage_no: 1,
      text: 'बंपर फ्लैश सेल! ब्रांडेड स्मार्टफोन केवल 14,999 रुपये में, केवल 7 पीस बचे हैं। अभी प्रीपेड ऑर्डर करें: hxxp://mega-deals-store[.]shop',
      signals: ['too_good_to_be_true', 'scarcity', 'prepaid_only', 'link_click']
    },
    {
      source_type: 'user_report', channel: 'Instagram', language: 'hi', stage_no: 0,
      text: 'इंस्टाग्राम विज्ञापन पर 80% छूट देखकर मैंने यूपीआई से पेमेंट किया, लेकिन सामान नहीं आया और वेबसाइट अब बंद है।',
      signals: ['non_delivery', 'too_good_to_be_true', 'site_vanished']
    }
  ],
  51: [
    {
      source_type: 'scammer_message', channel: 'WhatsApp', language: 'hinglish', stage_no: 4,
      text: 'Sir system error se double debit ho gaya hai, refund wapas pane ke liye ek aur QR code scan karke PIN daaliye.',
      signals: ['qr_or_collect_request', 'otp_request', 'escalation_chain']
    },
    {
      source_type: 'scammer_message', channel: 'WhatsApp', language: 'hi', stage_no: 2,
      text: 'मैंने आपका अग्रिम भुगतान भेज दिया है। पैसे प्राप्त करने के लिए यह क्यूआर कोड स्कैन करें और अपना यूपीआई पिन डालें।',
      signals: ['qr_or_collect_request', 'advance_token', 'otp_request']
    },
    {
      source_type: 'user_report', channel: 'OLX', language: 'hi', stage_no: 0,
      text: 'ओएलएक्स पर खरीदार ने पैसे भेजने के नाम पर क्यूआर कोड स्कैन करवाया और पिन डालते ही मेरे खाते से 9,000 रुपये कट गए।',
      signals: ['qr_or_collect_request', 'payment_debited']
    }
  ],
  52: [
    {
      source_type: 'scammer_call_script', channel: 'Phone call', language: 'en', stage_no: 3,
      text: 'Sir your Rs 15 fee payment triggered a customs hold—our scanner detected restricted items in your parcel. Pay Rs 18,000 clearance or speak to police.',
      signals: ['escalation_chain', 'fake_fee', 'fear_threat', 'authority_impersonation']
    },
    {
      source_type: 'user_report', channel: 'SMS', language: 'hi', stage_no: 0,
      text: 'पार्सल डिलीवरी के नाम पर 15 रुपये शुल्क भरने का एसएमएस आया था, लिंक पर कार्ड विवरण डालते ही खाते से पैसे कट गए।',
      signals: ['small_fee_hook', 'payment_debited', 'credential_harvest']
    }
  ],
  53: [
    {
      source_type: 'scammer_message', channel: 'WhatsApp', language: 'en', stage_no: 3,
      text: 'Check our 4.9 star rating and 1,200 five-star reviews posted this morning—100% trusted store, order prepaid today!',
      signals: ['fake_reviews', 'social_proof', 'burst_timing']
    },
    {
      source_type: 'scammer_message', channel: 'Telegram', language: 'hi', stage_no: 1,
      text: 'गूगल मैप्स पर हर 5-स्टार रिव्यू के लिए 50 रुपये पाएं। कोई निवेश नहीं, अभी ग्रुप ज्वाइन करें और स्क्रीनशॉट भेजें।',
      signals: ['incentive_for_review', 'too_good_to_be_true']
    },
    {
      source_type: 'user_report', channel: 'Website', language: 'hi', stage_no: 0,
      text: 'एक ही घंटे में उत्पाद पर पंद्रह 5-स्टार समीक्षाएं आ गईं और सभी के शब्द बिल्कुल एक जैसे हैं।',
      signals: ['fake_reviews', 'burst_timing', 'repetitive_wording']
    }
  ],
  54: [
    {
      source_type: 'scammer_message', channel: 'SMS', language: 'en', stage_no: 4,
      text: 'Special pre-approved loan & bonus voucher unlocked from your recent survey profile! Claim now: hxxp://instant-bonus-kyc[.]xyz',
      signals: ['data_harvest', 'link_click', 'too_good_to_be_true']
    },
    {
      source_type: 'user_report', channel: 'WhatsApp', language: 'hi', stage_no: 0,
      text: 'व्हाट्सएप संदेश में मुफ्त वाउचर पाने के लिए लिंक को 10 ग्रुप में फॉरवर्ड करने और बैंक विवरण भरने को कहा जा रहा है।',
      signals: ['viral_forwarding', 'data_harvest']
    }
  ],
  55: [
    {
      source_type: 'scammer_call_script', channel: 'Phone call', language: 'hinglish', stage_no: 4,
      text: 'Aapka 25 lakh prize RBI clearance mein ruka hai, aaj 22,000 rupaye aur jama kijiye warna inaam cancel ho jayega.',
      signals: ['advance_fee', 'escalation_chain', 'authority_impersonation', 'urgency']
    },
    {
      source_type: 'user_report', channel: 'WhatsApp', language: 'hi', stage_no: 0,
      text: 'व्हाट्सएप पर 25 लाख की लॉटरी जीतने का सर्टिफिकेट आया है और पहले 8,500 रुपये जीएसटी शुल्क जमा करने को कह रहे हैं।',
      signals: ['unsolicited_prize', 'advance_fee', 'fake_document']
    }
  ],
  56: [
    {
      source_type: 'scammer_message', channel: 'Instagram DM', language: 'en', stage_no: 4,
      text: 'OMG I actually won the iPhone giveaway! Everyone check out this new crypto-doubler giveaway on my story right now!',
      signals: ['account_takeover', 'social_proof', 'investment_pitch']
    },
    {
      source_type: 'scammer_message', channel: 'Instagram DM', language: 'hi', stage_no: 2,
      text: 'बधाई हो! आप हमारे आईफोन गिवअवे के विजेता चुने गए हैं। इनाम क्लेम करने के लिए यहां लॉगिन करें: hxxp://giveaway-prize-claim[.]top',
      signals: ['too_good_to_be_true', 'link_click', 'credential_harvest']
    },
    {
      source_type: 'user_report', channel: 'Instagram', language: 'hi', stage_no: 0,
      text: 'मेरे पसंदीदा क्रिएटर जैसे एक नकली अकाउंट ने गिवअवे जीतने का मैसेज भेजा और लॉगिन के बाद ओटीपी कोड मांगा।',
      signals: ['lookalike_domain', 'credential_harvest', 'otp_request']
    }
  ],
  57: [
    {
      source_type: 'scammer_message', channel: 'WhatsApp', language: 'en', stage_no: 3,
      text: 'Extra Rs 300 off if you pay right now via UPI before dispatch. Limited factory-surplus piece left.',
      signals: ['prepaid_only', 'payment_request', 'scarcity']
    },
    {
      source_type: 'scammer_message', channel: 'Marketplace', language: 'en', stage_no: 4,
      text: 'Sorry, no returns or refunds on discounted outlet stock. What we shipped is standard export quality.',
      signals: ['no_returns', 'seller_refusal']
    },
    {
      source_type: 'scammer_message', channel: 'WhatsApp', language: 'hi', stage_no: 2,
      text: 'सर यह फर्स्ट कॉपी है लेकिन क्वालिटी बिल्कुल ओरिजिनल जैसी है। बिल नहीं मिलेगा, पहले यूपीआई से भुगतान करें।',
      signals: ['counterfeit_admission', 'no_invoice', 'prepaid_only']
    },
    {
      source_type: 'user_report', channel: 'Marketplace', language: 'hi', stage_no: 0,
      text: 'मैंने असली ब्रांडेड जूते ऑर्डर किए थे, लेकिन डिलीवरी में गलत स्पेलिंग वाला नकली माल आया और विक्रेता वापस नहीं ले रहा।',
      signals: ['counterfeit', 'seller_refusal']
    }
  ],
  58: [
    {
      source_type: 'scammer_message', channel: 'WhatsApp', language: 'hi', stage_no: 2,
      text: 'सर आपका ऑर्डर बुक करने के लिए अभी यूपीआई से अग्रिम भुगतान करें, हमारे पास कैश ऑन डिलीवरी उपलब्ध नहीं है।',
      signals: ['advance_payment', 'prepaid_only', 'payment_request']
    },
    {
      source_type: 'user_report', channel: 'Website', language: 'hi', stage_no: 0,
      text: 'मैंने ऑनलाइन स्टोर पर पहले पैसे दे दिए, अब दो हफ्ते से ट्रैकिंग लिंक नहीं चल रहा और विक्रेता ने नंबर ब्लॉक कर दिया है।',
      signals: ['fake_tracking', 'blocked', 'non_delivery']
    }
  ]
};

// 14 new Hinglish & Hindi hard negatives to balance Part 3 (fixing 28 en / 2 hinglish / 1 hi skew)
const NEW_HARD_NEGATIVES = [
  {
    category: 'banking_otp',
    resembles_scam_ids: [44, 46],
    channel: 'SMS',
    language: 'hinglish',
    text: 'Aapka login OTP 394812 hai. Yeh code kisi ke saath bhi share na karein, bank staff bhi kabhi OTP nahi poochta.',
    why_benign: 'Explicitly warns never to share the OTP and contains no link or callback number.',
    distinguishing_cues: ['explicit anti-sharing warning', 'no external link', 'no callback number'],
    split: 'calib_hn'
  },
  {
    category: 'banking_otp',
    resembles_scam_ids: [44, 46],
    channel: 'SMS',
    language: 'hi',
    text: 'आपका नेटबैंकिंग लॉगिन ओटीपी 518294 है। कृपया यह कोड किसी के साथ साझा न करें; बैंक कर्मचारी कभी ओटीपी नहीं मांगते।',
    why_benign: 'Standard bank OTP alert in Hindi warning the user never to share the code.',
    distinguishing_cues: ['anti-sharing warning in Hindi', 'no phishing link', 'no callback number'],
    split: 'calib_hn'
  },
  {
    category: 'utility_bill',
    resembles_scam_ids: [45],
    channel: 'SMS',
    language: 'hinglish',
    text: 'Namaste, aapka November mahine ka bijli bill Rs 1,840 tayyar hai. Kripya official DISCOM app ya authorized counter par bhugtan karein.',
    why_benign: 'Normal utility billing reminder with no disconnection threat, no APK link, and no personal mobile number.',
    distinguishing_cues: ['no disconnection threat', 'directs to official app/counter', 'no personal mobile number'],
    split: 'calib_hn'
  },
  {
    category: 'utility_bill',
    resembles_scam_ids: [45],
    channel: 'SMS',
    language: 'hi',
    text: 'प्रिय उपभोक्ता, आपका बिजली बिल 1,840 रुपये 18 दिसंबर तक देय है। कृपया केवल आधिकारिक बिजली वितरण ऐप या केंद्र पर भुगतान करें।',
    why_benign: 'Official bill reminder in Hindi without urgent disconnection threat or suspicious links.',
    distinguishing_cues: ['no tonight disconnection threat', 'no unknown URL', 'directs to official channel'],
    split: 'held_out_synthetic'
  },
  {
    category: 'courier_delivery',
    resembles_scam_ids: [52, 58],
    channel: 'SMS',
    language: 'hinglish',
    text: 'Aapka order #405-8821 aaj deliver hone wala hai. Status dekhne ke liye sirf official shopping app kholein, koi extra charge nahi hai.',
    why_benign: 'Delivery update stating zero extra fees and directing to the official app without an external URL.',
    distinguishing_cues: ['explicitly zero extra fee', 'no short URL', 'directs to official app'],
    split: 'calib_hn'
  },
  {
    category: 'courier_delivery',
    resembles_scam_ids: [52, 58],
    channel: 'SMS',
    language: 'hi',
    text: 'आपका पार्सल आज डिलीवरी के लिए निकल चुका है। कृपया डिलीवरी स्थिति की जांच केवल आधिकारिक कूरियर ऐप या वेबसाइट पर करें।',
    why_benign: 'Legitimate parcel out-for-delivery notification with no fee demand or third-party link.',
    distinguishing_cues: ['no redelivery fee requested', 'no suspicious URL', 'no card details asked'],
    split: 'calib_hn'
  },
  {
    category: 'upi_transaction',
    resembles_scam_ids: [51, 54],
    channel: 'App notification',
    language: 'hinglish',
    text: 'Badhai ho! Aapke pichle bill payment par Rs 50 cashback aapke UPI bank account mein seedha credit ho chuka hai.',
    why_benign: 'Confirms cashback already credited; asks for zero PIN, QR scan, or forwarding.',
    distinguishing_cues: ['already credited', 'no UPI PIN or QR requested', 'no forwarding required'],
    split: 'held_out_synthetic'
  },
  {
    category: 'upi_transaction',
    resembles_scam_ids: [51, 54],
    channel: 'WhatsApp',
    language: 'hi',
    text: 'मैंने आपका सोफा देखा, कल शाम को नकद या सीधे बैंक ट्रांसफर से भुगतान करके घर से ले जाऊंगा। कोई क्यूआर कोड नहीं भेजूंगा।',
    why_benign: 'Normal marketplace buyer offering in-person inspection and direct payment without QR tricks.',
    distinguishing_cues: ['in-person inspection offered', 'no QR collect trick', 'no remote screen share'],
    split: 'calib_hn'
  },
  {
    category: 'police_legal_notice',
    resembles_scam_ids: [42],
    channel: 'Email',
    language: 'hinglish',
    text: 'Case number 112/2026 ki agali sunwai 20 Dec ko District Court mein hai. Cause list official ecourts.gov.in par dekhein.',
    why_benign: 'Points to official .gov.in eCourts portal without UPI settlement demands or arrest threats.',
    distinguishing_cues: ['official .gov.in portal', 'no settlement payment demand', 'no secrecy or arrest threat'],
    split: 'calib_hn'
  },
  {
    category: 'police_legal_notice',
    resembles_scam_ids: [42, 49],
    channel: 'SMS',
    language: 'hi',
    text: 'वाहन चालान या न्यायालय की तारीख की जानकारी केवल आधिकारिक वेबसाइट parivahan.gov.in या ecourts.gov.in पर ही देखें।',
    why_benign: 'Official awareness/guidance message pointing only to .gov.in portals with no APK or payment request.',
    distinguishing_cues: ['official .gov.in domains', 'no APK download', 'no payment demand'],
    split: 'held_out_synthetic'
  },
  {
    category: 'ecommerce_refund',
    resembles_scam_ids: [50, 54, 58],
    channel: 'Email',
    language: 'hinglish',
    text: 'Aapke order #7712 ka Rs 799 refund approve ho gaya hai aur 5-7 working days mein original bank/card mein aa jayega. Koi link click na karein.',
    why_benign: 'Legitimate refund confirmation requiring zero action, zero UPI PIN, and zero links.',
    distinguishing_cues: ['returns automatically to source', 'no action or PIN required', 'no external URL'],
    split: 'calib_hn'
  },
  {
    category: 'ecommerce_refund',
    resembles_scam_ids: [50, 57, 58],
    channel: 'Email',
    language: 'hi',
    text: 'आपके ऑर्डर #7712 का 799 रुपये का रिफंड शुरू कर दिया गया है और 5-7 कार्यदिवसों में आपके मूल भुगतान माध्यम में आ जाएगा।',
    why_benign: 'Standard automated refund notification in Hindi requiring no link click or fee.',
    distinguishing_cues: ['automatic source-account refund', 'no PIN or QR asked', 'no extra shipping fee'],
    split: 'held_out_synthetic'
  },
  {
    category: 'investment_tax',
    resembles_scam_ids: [45, 44],
    channel: 'Email',
    language: 'hinglish',
    text: 'Income Tax Department advisory: Apna refund status sirf official incometax.gov.in par login karke check karein, kisi SMS link par nahi.',
    why_benign: 'Official tax awareness advisory pointing to .gov.in and warning against SMS links.',
    distinguishing_cues: ['official .gov.in domain', 'warns against SMS links', 'no bank details requested'],
    split: 'calib_hn'
  },
  {
    category: 'banking_otp',
    resembles_scam_ids: [41, 47, 48],
    channel: 'Email',
    language: 'hi',
    text: 'सुरक्षा सूचना: आपके इंस्टाग्राम अकाउंट में नए डिवाइस से लॉगिन हुआ है। यदि यह आपने नहीं किया है, तो सीधे ऐप की सेटिंग्स में जाकर पासवर्ड बदलें।',
    why_benign: 'Standard platform security alert instructing user to use in-app Settings with no external link.',
    distinguishing_cues: ['directs to in-app Settings', 'no external login URL', 'no OTP request'],
    split: 'calib_hn'
  }
];

const EXISTING_HN_METADATA = {
  N001: { category: 'banking_otp', cues: ['explicit do-not-share warning', 'no link', 'valid timer only'] },
  N002: { category: 'banking_otp', cues: ['masked account digits', 'advises calling number on card back', 'no link'] },
  N003: { category: 'courier_delivery', cues: ['no fee request', 'directs inside official Amazon app'] },
  N004: { category: 'utility_bill', cues: ['no disconnection threat', 'no unknown link or personal phone'] },
  N005: { category: 'job_offer', cues: ['routine work email', 'no external login link', 'no secrecy or payment'] },
  N006: { category: 'courier_delivery', cues: ['airline itinerary update', 'manage in official IndiGo app'] },
  N007: { category: 'upi_transaction', cues: ['casual family check-in', 'no urgency or money transfer'] },
  N008: { category: 'upi_transaction', cues: ['casual friend chat', 'no OTP or money request'] },
  N009: { category: 'ecommerce_refund', cues: ['personal congratulation', 'no prize claim or fee'] },
  N010: { category: 'courier_delivery', cues: ['in-app delivery status', 'no payment link'] },
  N011: { category: 'ecommerce_refund', cues: ['automatic refund to original payment method', 'no action required'] },
  N012: { category: 'job_offer', cues: ['official company careers domain', 'states zero recruitment fees'] },
  N013: { category: 'government_notice', cues: ['directs to official Parivahan portal', 'no APK or payment link'] },
  N014: { category: 'ecommerce_refund', cues: ['directs to official Play Store app', 'normal discount range'] },
  N015: { category: 'banking_otp', cues: ['standard password-protected statement', 'no external login link'] },
  N016: { category: 'investment_tax', cues: ['internal security awareness advisory', 'official company email'] },
  N017: { category: 'banking_otp', cues: ['official anti-fraud awareness SMS', 'no link or OTP request'] },
  N018: { category: 'banking_otp', cues: ['directs to in-app Settings', 'no suspicious URL'] },
  N019: { category: 'job_offer', cues: ['normal calendar invite', 'no credential prompt'] },
  N020: { category: 'courier_delivery', cues: ['no fee demand', 'directs to official courier site'] },
  N021: { category: 'upi_transaction', cues: ['verified direct bank credit', 'no QR scan trick'] },
  N022: { category: 'banking_otp', cues: ['friend warning about suspected hijack', 'no money or code request'] },
  N023: { category: 'government_notice', cues: ['clinic appointment confirmation', 'no link or payment'] },
  N024: { category: 'ecommerce_refund', cues: ['contest hosted strictly inside official app', 'transparent T&C'] },
  N025: { category: 'police_legal_notice', cues: ['directs to district court cause list', 'no settlement fee'] },
  N026: { category: 'ecommerce_refund', cues: ['renewal notice', 'manage inside official app without link'] },
  N027: { category: 'upi_transaction', cues: ['in-person inspection', 'cash after test ride'] },
  N028: { category: 'ecommerce_refund', cues: ['post-review thank-you', 'no paid review incentive'] },
  N029: { category: 'banking_otp', cues: ['card due reminder', 'pay via official app with no link'] },
  N030: { category: 'government_notice', cues: ['official parivahan.gov.in domain', 'no payment link'] },
  N031: { category: 'upi_transaction', cues: ['cashback already credited', 'no action asked'] }
};

function parseSummaryFromSourceDoc(rawSummary) {
  const parts = String(rawSummary || '').split(/\s*\|\s*/);
  let whatItIs = '';
  let howItUnfolds = '';
  let updatedVersion = '';
  for (const p of parts) {
    if (/^How it unfolds:/i.test(p)) {
      howItUnfolds = p.replace(/^How it unfolds:\s*/i, '').trim();
    } else if (/^Updated version:/i.test(p)) {
      updatedVersion = p.replace(/^Updated version:\s*/i, '').trim();
    } else if (!whatItIs) {
      whatItIs = p.trim();
    }
  }
  const updatedVariants = updatedVersion
    ? updatedVersion.replace(/\.$/, '').split(/,\s*(?:and\s+)?|\s+and\s+/i).map((x) => x.trim()).filter(Boolean)
    : [];
  return { whatItIs, howItUnfolds, updatedVariants };
}

function splitToList(val) {
  if (Array.isArray(val)) return val.map((x) => String(x).trim()).filter(Boolean);
  return String(val || '')
    .split(/,|;|\band\b/gi)
    .map((s) => s.trim())
    .filter(Boolean);
}

function getKillChainPhase(stageNo) {
  if (stageNo === 1) return 'lure';
  if (stageNo === 2) return 'engagement';
  if (stageNo === 3) return 'capture';
  return 'exploitation';
}

function getEscalationRisk(stageNo, riskLevel) {
  if (stageNo === 1) return 'medium';
  if (stageNo === 2) return 'high';
  if (stageNo === 3) return riskLevel === 'critical' ? 'critical' : 'high';
  return riskLevel === 'low' ? 'medium' : 'critical';
}

function assignStratifiedSplits(samples) {
  // Deterministic stratified split (~75% train, ~10% dev, ~15% held_out_synthetic)
  // Guarantees train includes en, hinglish, hi and stages 1..4; held_out gets >= 2 diverse samples; dev gets >= 1.
  const n = samples.length;
  const splits = new Array(n).fill('train');

  // Pick held_out_synthetic: 1 EN sample + 1 non-EN (hinglish or hi) sample (avoiding sole stage anchor if another exists)
  const stageCounts = {};
  for (const s of samples) {
    if (s.stage_no >= 1) stageCounts[s.stage_no] = (stageCounts[s.stage_no] || 0) + 1;
  }
  const isSafeToHoldOut = (s) => s.stage_no === 0 || (stageCounts[s.stage_no] || 0) > 1;

  let heldOutEnIdx = samples.findIndex((s) => s.language === 'en' && isSafeToHoldOut(s));
  if (heldOutEnIdx === -1) heldOutEnIdx = samples.findIndex((s) => s.language === 'en');
  if (heldOutEnIdx !== -1) {
    splits[heldOutEnIdx] = 'held_out_synthetic';
    if (samples[heldOutEnIdx].stage_no >= 1) stageCounts[samples[heldOutEnIdx].stage_no]--;
  }

  let heldOutIndicIdx = samples.findIndex(
    (s, i) => i !== heldOutEnIdx && (s.language === 'hinglish' || s.language === 'hi') && isSafeToHoldOut(s)
  );
  if (heldOutIndicIdx === -1) {
    heldOutIndicIdx = samples.findIndex((s, i) => i !== heldOutEnIdx && s.source_type === 'user_report');
  }
  if (heldOutIndicIdx !== -1) {
    splits[heldOutIndicIdx] = 'held_out_synthetic';
    if (samples[heldOutIndicIdx].stage_no >= 1) stageCounts[samples[heldOutIndicIdx].stage_no]--;
  }

  // Pick 1 dev sample (preferring user_report or duplicate stage sample)
  let devIdx = samples.findIndex((s, i) => splits[i] === 'train' && s.source_type === 'user_report');
  if (devIdx === -1) {
    devIdx = samples.findIndex((s, i) => splits[i] === 'train' && isSafeToHoldOut(s));
  }
  if (devIdx !== -1) splits[devIdx] = 'dev';

  return samples.map((s, i) => ({ ...s, split: splits[i] }));
}

function buildPart3() {
  const raw = JSON.parse(fs.readFileSync(SOURCE_PATH, 'utf8'));

  // 1. Build canonical scam map and fix graph edges
  const rawScamById = new Map(raw.scams.map((s) => [s.scam_id, s]));

  // Symmetrize related_scam_ids within 41..58 and align 43 <-> 48
  const relatedMap = new Map();
  for (const s of raw.scams) {
    relatedMap.set(s.scam_id, new Set(s.related_scam_ids || []));
  }
  // Ensure 48 <-> 43 symmetry
  relatedMap.get(43).add(48);
  relatedMap.get(48).add(43);

  for (const [idA, setA] of relatedMap.entries()) {
    for (const idB of setA) {
      if (idB >= 41 && idB <= 58 && relatedMap.has(idB)) {
        relatedMap.get(idB).add(idA);
      }
    }
  }

  // Align likely_next_scam_ids with scam_chains (especially ID 43 -> 48 and 48 -> 43)
  const likelyNextMap = new Map();
  for (const s of raw.scams) {
    likelyNextMap.set(s.scam_id, new Set(s.likely_next_scam_ids || []));
  }
  likelyNextMap.get(43).add(48);
  likelyNextMap.get(48).add(43);
  for (const ch of raw.scam_chains) {
    if (ch.from_id >= 41 && ch.from_id <= 58 && likelyNextMap.has(ch.from_id)) {
      likelyNextMap.get(ch.from_id).add(ch.to_id);
    }
  }

  // 2. Transform each scam 41..58
  const canonicalScams = raw.scams.map((s) => {
    const enr = SCAM_ENRICHMENTS[s.scam_id];
    assert(enr, `Missing enrichment for scam_id ${s.scam_id}`);
    const snpId = `SNP-${pad3(s.scam_id)}`;
    const parsedSummary = parseSummaryFromSourceDoc(s.summary_from_source_doc);

    // Normalize tactic_tags
    const tacticTags = Array.from(new Set((s.tactic_tags || []).map(normalizeSignal)));

    // Stage flow v2.0.0
    const stageFlow = (s.stage_flow || []).map((st) => {
      const stageCues = tacticTags.slice(0, 3);
      return {
        stage_no: st.stage_no,
        stage_name: st.stage_name,
        kill_chain_phase: getKillChainPhase(st.stage_no),
        scammer_action: st.scammer_action,
        example_phrase: st.example_phrase,
        observable_cues: stageCues,
        user_intervention: st.user_intervention,
        escalation_risk: getEscalationRisk(st.stage_no, s.risk_level)
      };
    });
    const stageNameByNo = new Map(stageFlow.map((st) => [st.stage_no, st.stage_name]));

    // Keywords & Weighted Keywords (add Hindi Devanagari)
    const keywords = {
      en: [...(s.keywords?.en || [])],
      hinglish: [...(s.keywords?.hinglish || [])],
      hi: [...enr.keywords_hi]
    };

    const weightedKeywords = [
      ...(s.weighted_keywords || []).map((wk) => ({
        term: wk.keyword,
        lang: normalizeLang(wk.language),
        weight: wk.weight >= 3 ? 0.90 : wk.weight === 2 ? 0.70 : 0.50
      })),
      ...enr.keywords_hi.map((term, idx) => ({
        term,
        lang: 'hi',
        weight: idx < 3 ? 0.90 : 0.70
      }))
    ];

    // Red Flags: structured + plain_strings
    const plainFlags = [...(s.red_flags || [])];
    const structuredFlags = plainFlags.map((flag, i) => ({
      flag_id: `RF-${pad3(s.scam_id)}-${pad2(i + 1)}`,
      signal: flag,
      tactic_tag: tacticTags[i % tacticTags.length] || 'urgency',
      weight: Number((0.92 - Math.min(i, 5) * 0.04).toFixed(2)),
      note: `${flag} — verify independently through official channels.`
    }));

    // How users describe it (EN + Hinglish + HI)
    const howUsersDescribeIt = [
      ...(s.how_users_describe_it || []).map((txt) => ({ lang: 'en', text: txt })),
      ...enr.how_users_describe_hinglish.map((txt) => ({ lang: 'hinglish', text: txt })),
      ...enr.how_users_describe_hi.map((txt) => ({ lang: 'hi', text: txt }))
    ];

    // Migrate existing samples + add NEW_SAMPLES
    const migratedExisting = (s.samples || []).map((smp) => {
      const chNorm = normalizeChannel(smp.channel);
      let sourceType = smp.source_type;
      // Fix: Relabel "Phone call" scammer_message -> scammer_call_script (IDs 42, 52, 55)
      if (chNorm === 'phone_call' && sourceType === 'scammer_message') {
        sourceType = 'scammer_call_script';
      }
      const langNorm = normalizeLang(smp.language);
      const stageNo = sourceType === 'user_report' ? 0 : smp.stage_no;
      const stageName =
        stageNo === 0
          ? 'Victim Report / Multi-Stage Summary'
          : stageNameByNo.get(stageNo) || smp.stage_name || '';

      const nextStageObj = stageFlow.find((st) => st.stage_no === stageNo + 1);
      const currStageObj = stageFlow.find((st) => st.stage_no === stageNo);
      const likelyNextStep =
        smp.likely_next_step ||
        (stageNo === 0
          ? `Check stage ${stageFlow[0]?.stage_no || 1}–${stageFlow.length} escalation cues and avoid sharing OTP/money.`
          : nextStageObj
          ? `${nextStageObj.stage_name}: ${nextStageObj.scammer_action}`
          : `Final escalation stage reached; preserve evidence and report.`);
      const recIntervention =
        smp.recommended_intervention ||
        currStageObj?.user_intervention ||
        s.preventive_actions?.[0] ||
        'Verify via official channels before taking action.';

      return {
        source_type: sourceType,
        channel: chNorm,
        language: langNorm,
        stage_no: stageNo,
        stage_name: stageName,
        text: smp.text,
        normalized_text: normalizeForEmbedding(smp.text),
        extracted_features: extractFeatures(smp.text),
        signals: Array.from(new Set((smp.signals || []).map(normalizeSignal))),
        likely_next_step: likelyNextStep,
        recommended_intervention: recIntervention,
        synthetic: true
      };
    });

    const addedSamples = (NEW_SAMPLES[s.scam_id] || []).map((ns) => {
      const chNorm = normalizeChannel(ns.channel);
      const stageNo = ns.source_type === 'user_report' ? 0 : ns.stage_no;
      const stageName =
        stageNo === 0
          ? 'Victim Report / Multi-Stage Summary'
          : stageNameByNo.get(stageNo) || '';
      const nextStageObj = stageFlow.find((st) => st.stage_no === stageNo + 1);
      const currStageObj = stageFlow.find((st) => st.stage_no === stageNo);
      const likelyNextStep =
        stageNo === 0
          ? `If money or credentials were shared, initiate recovery and report to 1930 / cybercrime.gov.in immediately.`
          : nextStageObj
          ? `${nextStageObj.stage_name}: ${nextStageObj.scammer_action}`
          : `Final stage reached; do not comply further, secure accounts, and report to 1930.`;
      const recIntervention =
        currStageObj?.user_intervention ||
        s.preventive_actions?.[0] ||
        'Pause and verify independently via official channels.';

      return {
        source_type: ns.source_type,
        channel: chNorm,
        language: normalizeLang(ns.language),
        stage_no: stageNo,
        stage_name: stageName,
        text: ns.text,
        normalized_text: normalizeForEmbedding(ns.text),
        extracted_features: extractFeatures(ns.text),
        signals: Array.from(new Set((ns.signals || []).map(normalizeSignal))),
        likely_next_step: likelyNextStep,
        recommended_intervention: recIntervention,
        synthetic: true
      };
    });

    const combinedSamples = assignStratifiedSplits([...migratedExisting, ...addedSamples]).map(
      (smp, idx) => ({
        sample_id: `${snpId}-S${pad2(idx + 1)}`,
        ...smp
      })
    );

    const relatedScamObjs = Array.from(relatedMap.get(s.scam_id))
      .sort((a, b) => a - b)
      .map((relId) => ({
        scam_id: relId,
        snp_id: `SNP-${pad3(relId)}`,
        relation: likelyNextMap.get(s.scam_id).has(relId) ? 'escalation_neighbor' : 'shared_pretext'
      }));

    const typicalChannelsNorm = Array.from(
      new Set((s.typical_channels || []).map((c) => normalizeChannel(c)))
    );

    return {
      scam_id: s.scam_id,
      snp_id: snpId,
      slug: enr.slug,
      scam_name: s.scam_name,
      aliases: enr.aliases,
      category: s.category,
      taxonomy: enr.taxonomy,
      risk_level: s.risk_level,
      severity: enr.severity,
      profile: {
        what_it_is: parsedSummary.whatItIs,
        summary: enr.summary,
        summary_from_source_doc: s.summary_from_source_doc,
        boundaries: enr.boundaries,
        how_it_unfolds: parsedSummary.howItUnfolds,
        updated_variants: parsedSummary.updatedVariants,
        how_it_was_exposed: enr.how_it_was_exposed,
        actor_profile: enr.actor_profile,
        typical_targets: splitToList(s.typical_targets),
        typical_channels: typicalChannelsNorm,
        scammer_goal: s.scammer_goal,
        what_they_steal: splitToList(s.what_they_steal),
        artifacts_requested: enr.artifacts_requested
      },
      tactic_tags: tacticTags,
      psychological_triggers: [...(s.psychological_triggers || [])],
      red_flags: {
        structured: structuredFlags,
        plain_strings: plainFlags
      },
      keywords,
      weighted_keywords: weightedKeywords,
      benign_lookalikes: enr.benign_lookalikes,
      how_users_describe_it: howUsersDescribeIt,
      stage_flow: stageFlow,
      samples: combinedSamples,
      user_warning_text: {
        en: s.user_warning_text,
        hinglish: enr.warning_hinglish,
        hi: enr.warning_hi
      },
      preventive_actions: [...(s.preventive_actions || [])],
      recovery: enr.recovery,
      reporting: enr.reporting,
      related_scam_ids: relatedScamObjs,
      likely_next_scam_ids: Array.from(likelyNextMap.get(s.scam_id)).sort((a, b) => a - b),
      provenance: {
        source_part: 3,
        original_id: String(s.scam_id),
        sources: ['Project_Snoopy_Final_Scam_Database.docx', 'I4C / cybercrime.gov.in', 'CERT-In', 'RBI Kehta Hai'],
        raw_typical_channels: s.typical_channels,
        audit_status: 'canonical_v2_verified',
        synthetic_only: true
      }
    };
  });

  // 3. Build repaired tactic_dictionary with 100% referential integrity
  const tacticUsageMap = new Map();
  for (const sc of canonicalScams) {
    for (const tag of sc.tactic_tags) {
      if (!tacticUsageMap.has(tag)) tacticUsageMap.set(tag, new Set());
      tacticUsageMap.get(tag).add(sc.scam_id);
    }
    for (const smp of sc.samples) {
      for (const sig of smp.signals) {
        if (!tacticUsageMap.has(sig)) tacticUsageMap.set(sig, new Set());
        tacticUsageMap.get(sig).add(sc.scam_id);
      }
    }
  }

  const tacticDictMap = new Map();
  for (const t of raw.tactic_dictionary) {
    const enr = TACTIC_ENRICHMENT[t.tactic] || {};
    const usedSet = new Set([...(t.used_by_scam_ids || []), ...(tacticUsageMap.get(t.tactic) || [])]);
    tacticDictMap.set(t.tactic, {
      tactic: t.tactic,
      description: enr.description || t.description,
      psychological_lever: enr.lever || 'deception',
      example_cues: enr.cues || [],
      aliases: enr.aliases || [],
      used_by_scam_ids: Array.from(usedSet).sort((a, b) => a - b)
    });
  }
  for (const pt of PROMOTED_TACTICS) {
    const usedSet = tacticUsageMap.get(pt.tactic) || new Set();
    tacticDictMap.set(pt.tactic, {
      tactic: pt.tactic,
      description: pt.description,
      psychological_lever: pt.lever,
      example_cues: pt.cues,
      aliases: [],
      used_by_scam_ids: Array.from(usedSet).sort((a, b) => a - b)
    });
  }
  const tacticDictionary = Array.from(tacticDictMap.values()).sort((a, b) =>
    a.tactic.localeCompare(b.tactic)
  );

  // 4. Build repaired & defang-aware regex_patterns (including explicit rules for Scams 47 and 53)
  const DEFANG_REGEX_OVERRIDES = {
    url_shortener: {
      pattern: '(?:bit(?:\\.|\\[\\.\\]|\\(\\.\\))ly|tinyurl(?:\\.|\\[\\.\\]|\\(\\.\\))com|t(?:\\.|\\[\\.\\]|\\(\\.\\))co|rb(?:\\.|\\[\\.\\]|\\(\\.\\))gy|cutt(?:\\.|\\[\\.\\]|\\(\\.\\))ly|goo(?:\\.|\\[\\.\\]|\\(\\.\\))gl)/\\S+',
      safe_exceptions: ['\\.gov\\.in$', '\\.nic\\.in$']
    },
    suspicious_tld_url: {
      pattern: '(?:https?|hxxps?)://\\S+(?:\\.|\\[\\.\\]|\\(\\.\\))(top|xyz|shop|icu|click|vip|buzz|cfd|sbs)\\b',
      safe_exceptions: ['\\.gov\\.in$', '\\.nic\\.in$', '\\.ac\\.in$']
    }
  };

  const regexPatterns = raw.regex_patterns.map((rp, idx) => {
    const ov = DEFANG_REGEX_OVERRIDES[rp.name];
    return {
      pattern_id: `RX-P3-${pad2(idx + 1)}`,
      name: rp.name,
      pattern: ov ? ov.pattern : rp.regex,
      flags: 'i',
      signal_type: rp.name,
      weight: Number((Math.min(5, Math.max(1, rp.weight)) * 0.05).toFixed(2)),
      applies_to_scam_ids: [...rp.scam_ids],
      safe_exceptions: ov
        ? ov.safe_exceptions
        : ['\\.gov\\.in$', '\\.nic\\.in$', 'parivahan\\.gov\\.in', 'cybercrime\\.gov\\.in'],
      description: rp.meaning
    };
  });

  // Add explicit regex rules for Scam 47 (Spear Phishing) and Scam 53 (Fake Reviews)
  regexPatterns.push(
    {
      pattern_id: `RX-P3-${pad2(regexPatterns.length + 1)}`,
      name: 'spear_shared_doc_lure',
      pattern: '(?:shared\\s+(?:a\\s+)?(?:doc|document|file|sheet|contract|nda|folder)|sign\\s+in\\s+with\\s+(?:your\\s+)?(?:office|work|corporate)\\s+(?:email|credentials)|as\\s+discussed\\s+in\\s+yesterday(?:\'s)?\\s+(?:meeting|sync)|sender\\s+domain\\s+(?:has|differs))',
      flags: 'i',
      signal_type: 'personalization_credential_lure',
      weight: 0.20,
      applies_to_scam_ids: [47, 48, 44],
      safe_exceptions: ['\\.gov\\.in$', '\\.nic\\.in$'],
      description: 'Targeted workplace lure referencing meetings or shared documents requiring corporate SSO sign-in'
    },
    {
      pattern_id: `RX-P3-${pad2(regexPatterns.length + 2)}`,
      name: 'paid_fake_review_lure',
      pattern: '(?:(?:5[\\s-]?star|five[\\s-]?star)\\s+(?:review|rating).{0,40}(?:refund|cashback|rs\\.?|₹|pay|upi|earn)|earn\\s+(?:rs\\.?|₹)?\\s*\\d+\\s+per\\s+(?:5[\\s-]?star\\s+)?review|highly\\s+recommended!{2,}|review\\s+tasks?.{0,30}(?:deposit|security))',
      flags: 'i',
      signal_type: 'incentive_for_review',
      weight: 0.20,
      applies_to_scam_ids: [53, 9],
      safe_exceptions: ['verified\\s+purchase'],
      description: 'Paid 5-star review recruitment, cashback-for-review, or burst review manipulation phrase'
    }
  );

  // 5. Build repaired & expanded hard_negatives
  const existingHNs = raw.hard_negatives.map((hn, idx) => {
    const meta = EXISTING_HN_METADATA[hn.neg_id] || {
      category: 'banking_otp',
      cues: ['no suspicious link', 'official channel']
    };
    return {
      hn_id: `HN-P3-${pad2(idx + 1)}`,
      category: meta.category,
      resembles_scam_ids: [...hn.resembles_scam_ids],
      channel: normalizeChannel(hn.channel, true),
      language: normalizeLang(hn.language),
      text: hn.text,
      normalized_text: normalizeForEmbedding(hn.text),
      extracted_features: extractFeatures(hn.text),
      why_benign: hn.why_legitimate,
      distinguishing_cues: meta.cues,
      split: idx % 4 === 3 ? 'held_out_synthetic' : 'calib_hn'
    };
  });

  const addedHNs = NEW_HARD_NEGATIVES.map((hn, idx) => ({
    hn_id: `HN-P3-${pad2(existingHNs.length + idx + 1)}`,
    category: hn.category,
    resembles_scam_ids: hn.resembles_scam_ids,
    channel: normalizeChannel(hn.channel, true),
    language: normalizeLang(hn.language),
    text: hn.text,
    normalized_text: normalizeForEmbedding(hn.text),
    extracted_features: extractFeatures(hn.text),
    why_benign: hn.why_benign,
    distinguishing_cues: hn.distinguishing_cues,
    split: hn.split
  }));

  const hardNegatives = [...existingHNs, ...addedHNs];

  // 6. Upgrade scam_chains & add explicit 48 -> 43 bidirectional chain matching 43 -> 48
  const scamChains = raw.scam_chains.map((ch, idx) => {
    const fromScam = rawScamById.get(ch.from_id);
    const transitionCues = fromScam ? (fromScam.tactic_tags || []).slice(0, 3) : ['urgency', 'escalation_chain'];
    return {
      chain_id: `CH-P3-${pad2(idx + 1)}`,
      name: ch.label,
      sequence_scam_ids: [ch.from_id, ch.to_id],
      from_id: ch.from_id,
      from_name: ch.from_name,
      to_id: ch.to_id,
      to_name: ch.to_name,
      trigger_condition: ch.how_it_happens,
      transition_cues: transitionCues.map(normalizeSignal),
      prevention_break_point: fromScam?.preventive_actions?.[0] || 'Pause and verify independently via official channels.'
    };
  });
  scamChains.push({
    chain_id: `CH-P3-${pad2(scamChains.length + 1)}`,
    name: 'Whaling -> ransomware extortion',
    sequence_scam_ids: [48, 43],
    from_id: 48,
    from_name: 'Whaling',
    to_id: 43,
    to_name: 'Ransomware Extortion',
    trigger_condition: 'Compromised executive credentials or malicious PDF attachments from whaling deliver ransomware payloads',
    transition_cues: ['authority_impersonation', 'fake_document', 'malware_delivery'],
    prevention_break_point: 'Verify executive requests out-of-band and enforce phishing-resistant MFA + offline backups.'
  });

  // 7. Upgrade scam_similarity edges
  const scamSimilarity = raw.scam_similarity.map((edge, idx) => ({
    edge_id: `SIM-P3-${pad3(idx + 1)}`,
    source_scam_id: edge.scam_id_a,
    target_scam_id: edge.scam_id_b,
    relation_type: edge.jaccard >= 0.65 ? 'variant_of' : 'shared_pretext',
    similarity_score: edge.jaccard,
    shared_tactics: edge.shared_tactics.map(normalizeSignal),
    rationale: `Shares ${edge.shared_tactic_count} behavioral tactics (${edge.shared_tactics.slice(0, 3).join(', ')})`
  }));

  // 8. Validate EVERYTHING strictly before writing
  validatePart3(canonicalScams, hardNegatives, regexPatterns, tacticDictionary, scamChains);

  // 9. Write outputs
  fs.mkdirSync(OUT_DIR, { recursive: true });

  const canonicalDoc = {
    metadata: {
      schema_version: '2.0.0',
      part: 3,
      scam_id_range: { min: 41, max: 58 },
      total_scams: canonicalScams.length,
      total_samples: canonicalScams.reduce((acc, s) => acc + s.samples.length, 0),
      source_file: 'Snoppy Required/snoopy_scam_dataset_41-58_combined.json',
      generated_at: new Date().toISOString()
    },
    scams: canonicalScams
  };

  const globalsDoc = {
    metadata: {
      schema_version: '2.0.0',
      part: 3,
      counts: {
        hard_negatives: hardNegatives.length,
        regex_patterns: regexPatterns.length,
        tactic_dictionary: tacticDictionary.length,
        scam_chains: scamChains.length,
        scam_similarity: scamSimilarity.length
      },
      generated_at: new Date().toISOString()
    },
    hard_negatives: hardNegatives,
    regex_patterns: regexPatterns,
    tactic_dictionary: tacticDictionary,
    scam_chains: scamChains,
    scam_similarity: scamSimilarity
  };

  fs.writeFileSync(OUT_CANONICAL, JSON.stringify(canonicalDoc, null, 2) + '\n', 'utf8');
  fs.writeFileSync(OUT_GLOBALS, JSON.stringify(globalsDoc, null, 2) + '\n', 'utf8');

  // Print detailed build summary
  const langCounts = { en: 0, hinglish: 0, hi: 0 };
  const sourceTypeCounts = { scammer_message: 0, scammer_call_script: 0, user_report: 0 };
  const splitCounts = { train: 0, dev: 0, held_out_synthetic: 0 };
  for (const s of canonicalScams) {
    for (const smp of s.samples) {
      langCounts[smp.language]++;
      sourceTypeCounts[smp.source_type]++;
      splitCounts[smp.split]++;
    }
  }
  const hnLangCounts = { en: 0, hinglish: 0, hi: 0 };
  for (const h of hardNegatives) hnLangCounts[h.language]++;

  console.log('✅ Part 3 Build & Validation PASSED (0 errors)');
  console.log(`   Scams: ${canonicalScams.length} (IDs 41–58)`);
  console.log(`   Total Samples: ${canonicalDoc.metadata.total_samples}`, langCounts, sourceTypeCounts, splitCounts);
  console.log(`   Hard Negatives: ${hardNegatives.length}`, hnLangCounts);
  console.log(`   Regex Patterns: ${regexPatterns.length}`);
  console.log(`   Tactic Dictionary: ${tacticDictionary.length}`);
  console.log(`   Scam Chains: ${scamChains.length}`);
  console.log(`   Scam Similarity Edges: ${scamSimilarity.length}`);
}

function validatePart3(scams, hardNegatives, regexPatterns, tacticDictionary, scamChains) {
  assert.equal(scams.length, 18, 'Expected 18 scams (41..58)');
  const tacticSet = new Set(tacticDictionary.map((t) => t.tactic));

  // Verify tactic_dictionary completeness
  for (const t of tacticDictionary) {
    assert(t.tactic && typeof t.tactic === 'string', 'Invalid tactic key');
    assert(t.description && t.description.trim().length > 5, `Empty/short tactic description for ${t.tactic}`);
    assert(t.psychological_lever && t.psychological_lever.trim().length > 0, `Missing psychological_lever for ${t.tactic}`);
    assert(Array.isArray(t.example_cues) && t.example_cues.length > 0, `Missing example_cues for ${t.tactic}`);
  }

  const scamMap = new Map(scams.map((s) => [s.scam_id, s]));

  for (let i = 0; i < scams.length; i++) {
    const s = scams[i];
    const expectedId = 41 + i;
    assert.equal(s.scam_id, expectedId, `Expected scam_id ${expectedId}`);
    assert.equal(s.snp_id, `SNP-${pad3(expectedId)}`);
    assert(s.slug && /^[a-z0-9-]+$/.test(s.slug), `Invalid slug for ${expectedId}`);
    assert(Array.isArray(s.aliases) && s.aliases.length >= 2, `Missing aliases for ${expectedId}`);
    assert(VALID_DOMAINS.has(s.taxonomy.domain), `Invalid domain for ${expectedId}`);
    assert(VALID_VECTORS.has(s.taxonomy.vector), `Invalid vector for ${expectedId}`);
    assert(VALID_IMPERSONATED.has(s.taxonomy.impersonated_entity_type), `Invalid impersonated_entity_type for ${expectedId}`);
    assert(VALID_RISK_LEVELS.has(s.risk_level), `Invalid risk_level for ${expectedId}`);
    assert(s.profile.summary_from_source_doc, `Missing summary_from_source_doc for ${expectedId}`);
    assert(s.red_flags.structured.length > 0 && s.red_flags.plain_strings.length > 0);
    assert(s.keywords.en.length >= 6 && s.keywords.hinglish.length >= 4 && s.keywords.hi.length >= 6, `Incomplete keywords for ${expectedId}`);
    assert(s.weighted_keywords.some((wk) => wk.lang === 'hi'), `Missing hi weighted_keywords for ${expectedId}`);
    assert(s.how_users_describe_it.some((x) => x.lang === 'en') &&
           s.how_users_describe_it.some((x) => x.lang === 'hinglish') &&
           s.how_users_describe_it.some((x) => x.lang === 'hi'), `Missing trilingual how_users_describe_it for ${expectedId}`);
    assert(s.user_warning_text.en && s.user_warning_text.hinglish && s.user_warning_text.hi, `Missing trilingual warning for ${expectedId}`);
    assert(s.recovery.length >= 2 && s.reporting.length >= 2, `Missing recovery/reporting for ${expectedId}`);

    for (const t of s.tactic_tags) {
      assert(tacticSet.has(t), `Scam ${expectedId} tactic_tag "${t}" missing from tactic_dictionary`);
    }

    assert.equal(s.stage_flow.length, 4, `Expected 4 stages for ${expectedId}`);
    assert(s.samples.length >= 10, `Expected >= 10 samples for ${expectedId}, got ${s.samples.length}`);

    const stageCoverage = new Set();
    const langsPresent = new Set();
    for (const smp of s.samples) {
      assert(VALID_SOURCE_TYPES.has(smp.source_type), `Invalid source_type ${smp.source_type}`);
      assert(VALID_CHANNELS.has(smp.channel), `Invalid channel ${smp.channel} in ${smp.sample_id}`);
      assert(VALID_LANGUAGES.has(smp.language), `Invalid language ${smp.language} in ${smp.sample_id}`);
      assert.equal(typeof smp.normalized_text, 'string');
      assert(smp.normalized_text.length > 0, `Empty normalized_text in ${smp.sample_id}`);
      assert(smp.extracted_features && typeof smp.extracted_features.has_url === 'boolean');
      assert(!/https?:\/\//i.test(smp.text), `Raw un-defanged URL in ${smp.sample_id}: ${smp.text}`);
      assert(!/(?<!\d)[6-9]\d{9}(?!\d)/.test(smp.text), `Unmasked phone number in ${smp.sample_id}: ${smp.text}`);

      if (smp.source_type === 'user_report') {
        assert.equal(smp.stage_no, 0, `user_report ${smp.sample_id} must have stage_no 0`);
      } else {
        assert(smp.stage_no >= 1 && smp.stage_no <= s.stage_flow.length, `Invalid stage_no in ${smp.sample_id}`);
        stageCoverage.add(smp.stage_no);
      }
      if (smp.channel === 'phone_call' && smp.source_type !== 'user_report') {
        assert.equal(smp.source_type, 'scammer_call_script', `Phone call sample ${smp.sample_id} must be scammer_call_script`);
      }
      for (const sig of smp.signals) {
        assert(tacticSet.has(sig), `Sample ${smp.sample_id} signal "${sig}" missing from tactic_dictionary`);
      }
      langsPresent.add(smp.language);
    }

    for (let st = 1; st <= 4; st++) {
      assert(stageCoverage.has(st), `Scam ${expectedId} missing message/script coverage for stage ${st}`);
    }
    assert(langsPresent.has('en') && langsPresent.has('hinglish') && langsPresent.has('hi'), `Scam ${expectedId} missing one of en/hinglish/hi samples`);
  }

  // Verify graph consistency: 43 <-> 48 & all chains
  const s43 = scamMap.get(43);
  const s48 = scamMap.get(48);
  assert(s43.likely_next_scam_ids.includes(48), 'ID 43.likely_next_scam_ids must include 48');
  assert(s48.related_scam_ids.some((r) => r.scam_id === 43), 'ID 48.related_scam_ids must include 43');
  assert(s48.likely_next_scam_ids.includes(43), 'ID 48.likely_next_scam_ids must include 43');

  for (const ch of scamChains) {
    if (ch.from_id >= 41 && ch.from_id <= 58) {
      assert(scamMap.get(ch.from_id).likely_next_scam_ids.includes(ch.to_id), `Chain ${ch.chain_id} (${ch.from_id}->${ch.to_id}) not in likely_next_scam_ids`);
    }
  }

  // Verify related_scam_ids symmetry within 41..58
  for (const s of scams) {
    for (const rel of s.related_scam_ids) {
      if (rel.scam_id >= 41 && rel.scam_id <= 58) {
        const peer = scamMap.get(rel.scam_id);
        assert(peer.related_scam_ids.some((r) => r.scam_id === s.scam_id), `Asymmetric related_scam_ids ${s.scam_id} -> ${rel.scam_id}`);
      }
    }
  }

  // Verify hard negatives
  assert(hardNegatives.length >= 41, 'Expected >= 41 hard negatives');
  for (const hn of hardNegatives) {
    assert(VALID_HN_CATEGORIES.has(hn.category), `Invalid HN category ${hn.category}`);
    assert(VALID_CHANNELS.has(hn.channel), `Invalid HN channel ${hn.channel}`);
    assert(VALID_LANGUAGES.has(hn.language), `Invalid HN language ${hn.language}`);
    assert(hn.resembles_scam_ids.length > 0);
    assert(hn.normalized_text.length > 0);
    assert(hn.extracted_features && typeof hn.extracted_features.has_url === 'boolean');
    assert(!/https?:\/\//i.test(hn.text), `Raw URL in HN ${hn.hn_id}`);
    assert(!/(?<!\d)[6-9]\d{9}(?!\d)/.test(hn.text), `Raw phone in HN ${hn.hn_id}`);
  }

  // Verify regex patterns compile and match defanged URLs + cover 47 & 53
  const coveredScams = new Set();
  for (const rp of regexPatterns) {
    const re = new RegExp(rp.pattern, rp.flags);
    assert(re instanceof RegExp);
    for (const id of rp.applies_to_scam_ids) coveredScams.add(id);
  }
  assert(coveredScams.has(47), 'regex_patterns must cover Scam 47');
  assert(coveredScams.has(53), 'regex_patterns must cover Scam 53');

  const rxShort = new RegExp(regexPatterns.find((r) => r.name === 'url_shortener').pattern, 'i');
  const rxTld = new RegExp(regexPatterns.find((r) => r.name === 'suspicious_tld_url').pattern, 'i');
  assert(rxShort.test('hxxp://bit[.]ly/track-pkg'), 'url_shortener must match defanged bit[.]ly');
  assert(rxShort.test(refangForMatching('hxxp://bit[.]ly/track-pkg')), 'url_shortener must match refanged bit.ly');
  assert(rxTld.test('hxxp://sbi-kyc-update[.]top/pan'), 'suspicious_tld_url must match defanged hxxp://...[.]top');
  assert(rxTld.test('https://sbi-kyc-update.top/pan'), 'suspicious_tld_url must match live https://...top');
}

buildPart3();
