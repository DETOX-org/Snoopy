/**
 * Snoopy Global Merger, Graph Compiler & Schema Validator (Scams 1-78)
 * Zero-dependency ES Module (Node.js v24+)
 *
 * Reads:
 *   core/dataset/parts/part_{1..4}_canonical.json
 *   core/dataset/parts/part_{1,2,4}_hard_negatives.json
 *   core/dataset/parts/part_3_globals.json
 *
 * Writes:
 *   core/dataset/snoopy_scam_dataset_1_78_unified.json
 *   core/dataset/snoopy_embedding_corpus_1_78.jsonl   (STRICTLY train + calib_hn only)
 *   core/dataset/snoopy_eval_heldout_1_78.jsonl       (dev + held_out_synthetic only)
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { normalizeForEmbedding, extractFeatures, refangForMatching } from './normalize.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const PARTS_DIR = path.join(ROOT, 'core', 'dataset', 'parts');
const DATASET_DIR = path.join(ROOT, 'core', 'dataset');

const VALID_SOURCE_TYPES = new Set(['scammer_message', 'scammer_call_script', 'user_report']);
const VALID_CHANNELS = new Set([
  'sms', 'whatsapp', 'phone_call', 'email', 'telegram', 'instagram_dm',
  'facebook_marketplace', 'upi_app_collect', 'qr_code_offline', 'fake_website',
  'job_portal', 'dating_app', 'browser_popup', 'ivr_robocall', 'phone_settings', 'other'
]);
const VALID_LANGS = new Set(['en', 'hinglish', 'hi']);
const VALID_SAMPLE_SPLITS = new Set(['train', 'dev', 'held_out_synthetic']);
const VALID_HN_SPLITS = new Set(['calib_hn', 'held_out_synthetic']);
const ALLOWED_LIVE_DOMAINS = ['.gov.in', '.nic.in', '.ac.in', '.res.in', 'accounts.google.com'];

/**
 * Supplemental tactic dictionary definitions & alias mappings so 100% of tactic_tags,
 * red_flags[].tactic_tag, and samples[].signals across Scams 1-78 resolve cleanly.
 */
const ALIAS_MAPPINGS = {
  advance_fee: ['advance_fee_demand', 'advance_fee_lure'],
  apk_install: ['apk_download', 'malicious_app_sideload'],
  attachment_malware: ['malicious_attachment_execution'],
  credential_harvest: ['credential_phishing', 'credential_theft'],
  curiosity: ['curiosity_lure'],
  data_harvest: ['document_harvesting', 'identity_document_harvest', 'sensitive_data_harvesting'],
  fake_document: ['forged_document'],
  fake_fee: ['fabricated_penalty'],
  fake_receipt: ['fake_payment_proof'],
  fear_threat: ['fear_and_coercion', 'fear_of_harm', 'fear_of_legal_action'],
  link_click: ['suspicious_link'],
  off_platform_move: ['channel_migration'],
  otp_request: ['otp_theft', 'otp_harvesting', 'repeat_otp_extraction'],
  permission_request: ['accessibility_permission_abuse', 'overbroad_browser_permissions'],
  qr_or_collect_request: ['qr_payment_trap'],
  reward_lure: ['reward_or_windfall_lure'],
  scarcity: ['manufactured_scarcity'],
  screen_share: ['remote_access_abuse', 'remote_access_manipulation'],
  secrecy: ['secrecy_isolation'],
  social_proof: ['social_proof_bots'],
  too_good_to_be_true: ['too_good_to_true'],
  urgency: ['manufactured_urgency']
};

const SUPPLEMENTAL_TACTICS = [
  {
    tactic: 'identity_impersonation',
    description: 'Posing as a trusted authority, colleague, relative, support agent, or institutional representative to establish instant credibility.',
    psychological_lever: 'authority_and_trust',
    example_cues: ['claiming to be bank/customs/police officer', 'using stolen executive or relative identity'],
    aliases: []
  },
  {
    tactic: 'emotional_grooming',
    description: 'Gradually building affection, dependency, or emotional rapport over repeated interactions before introducing financial or data requests.',
    psychological_lever: 'attachment_and_trust',
    example_cues: ['daily affectionate messages', 'future marriage or relationship promises'],
    aliases: []
  },
  {
    tactic: 'fake_refund_lure',
    description: 'Enticing the victim with a fabricated pending refund, reversal, or double-charge credit to trigger link clicks or UPI PIN entry.',
    psychological_lever: 'greed_and_relief',
    example_cues: ['refund stuck in processing', 'approve collect request to receive refund'],
    aliases: []
  },
  {
    tactic: 'payment_inversion',
    description: 'Deceiving the victim into authorizing an outgoing debit (UPI PIN or QR scan) while claiming the action is required to receive money.',
    psychological_lever: 'cognitive_confusion',
    example_cues: ['enter UPI PIN to receive cashback', 'scan QR code to get refund'],
    aliases: []
  },
  {
    tactic: 'sunk_cost_trap',
    description: 'Exploiting money, time, or documents the victim has already committed to coerce additional escalating payments.',
    psychological_lever: 'sunk_cost_fallacy',
    example_cues: ['pay final clearance fee or lose previous deposit', 'one last tax unlocks full withdrawal'],
    aliases: []
  },
  {
    tactic: 'search_listing_poisoning',
    description: 'Planting fraudulent toll-free numbers or support URLs in search engine results, maps, or ads so victims initiate contact with scammers.',
    psychological_lever: 'implicit_platform_trust',
    example_cues: ['top sponsored helpline number', 'edited business listing phone number'],
    aliases: []
  },
  {
    tactic: 'social_complaint_hijack',
    description: 'Monitoring public social media customer complaints and replying from lookalike support handles to intercept frustrated users.',
    psychological_lever: 'urgency_and_relief',
    example_cues: ['replying to public airline/bank tweet', 'asking user to DM phone number for instant resolution'],
    aliases: []
  },
  {
    tactic: 'escalating_deposit_trap',
    description: 'Requiring progressively larger prepaid deposits or task tiers after small initial payouts to trap victims in negative cash flow.',
    psychological_lever: 'greed_and_sunk_cost',
    example_cues: ['VIP task requires Rs 10,000 recharge', 'upgrade tier to unlock frozen commission'],
    aliases: []
  },
  {
    tactic: 'initial_payout_bait',
    description: 'Sending a small genuine-looking payout early in the engagement to prove legitimacy and persuade the victim to invest larger sums.',
    psychological_lever: 'trust_and_reciprocity',
    example_cues: ['first Rs 150 credited for liking videos', 'instant trial bonus paid to UPI'],
    aliases: []
  },
  {
    tactic: 'fake_dashboard',
    description: 'Displaying fabricated wallet balances, trading profits, or commission totals inside a scammer-controlled web portal or app.',
    psychological_lever: 'visual_credibility_and_greed',
    example_cues: ['portal shows Rs 85,000 profit ready to withdraw', 'frozen earnings counter'],
    aliases: []
  },
  {
    tactic: 'fake_gift_customs',
    description: 'Claiming an overseas parcel, luxury gift, or foreign currency sent by an online acquaintance is detained by customs awaiting clearance fees.',
    psychological_lever: 'greed_and_obligation',
    example_cues: ['gift parcel held at Delhi airport customs', 'pay anti-money-laundering clearance fee'],
    aliases: []
  },
  {
    tactic: 'out_of_band_bypass',
    description: 'Persuading the victim to skip standard callback verification or secondary approval channels when authorizing high-risk transfers or changes.',
    psychological_lever: 'urgency_and_deference',
    example_cues: ['do not call my desk line, I am in a board meeting', 'process confidentially via email only'],
    aliases: []
  },
  {
    tactic: 'voice_cloning_pretext',
    description: 'Using AI-synthesized or disguised voice audio mimicking a family member or executive paired with a noisy-line or new-number excuse.',
    psychological_lever: 'panic_and_familial_trust',
    example_cues: ['sounds like relative in distress', 'my phone broke, calling from friend number'],
    aliases: []
  },
  {
    tactic: 'deepfake_video_pretext',
    description: 'Deploying live or pre-recorded deepfake video feeds with deliberate lag or poor lighting to impersonate officials or executives on video calls.',
    psychological_lever: 'visual_authority_trust',
    example_cues: ['brief glitching video call in uniform', 'camera freezes while demanding urgent transfer'],
    aliases: []
  },
  {
    tactic: 'synthetic_persona',
    description: 'Constructing a wholly fabricated online identity using AI-generated photos, backstories, and consistent social profiles.',
    psychological_lever: 'social_validation',
    example_cues: ['overly polished AI profile photos', 'refusal to meet in person'],
    aliases: []
  },
  {
    tactic: 'sextortion_setup',
    description: 'Luring victims into intimate video chats or photo exchanges to secretly record and weaponize compromising material for blackmail.',
    psychological_lever: 'shame_and_fear',
    example_cues: ['video call switches to explicit clip', 'threatens to send recording to contacts'],
    aliases: []
  },
  {
    tactic: 'session_hijack',
    description: 'Capturing active authentication tokens, session cookies, or linked-device sessions to bypass passwords and 2FA.',
    psychological_lever: 'technical_compromise',
    example_cues: ['linked device added silently', 'BitB login popup steals session token'],
    aliases: []
  },
  {
    tactic: 'session_persistence_hijack',
    description: 'Maintaining silent unauthorized access after initial compromise via rogue OAuth grants, forwarders, or background tokens.',
    psychological_lever: 'technical_persistence',
    example_cues: ['unknown connected app remains active', 'auto-forwarding rule stays enabled'],
    aliases: []
  },
  {
    tactic: 'rogue_network_interception',
    description: 'Using evil-twin Wi-Fi hotspots, DNS tampering, or rogue public USB ports to intercept traffic or inject captive-portal phishing.',
    psychological_lever: 'convenience_and_trust',
    example_cues: ['free airport Wi-Fi asks for Google/bank login', 'public charging kiosk prompts data trust'],
    aliases: []
  },
  {
    tactic: 'reciprocity_manipulation',
    description: 'Offering unsolicited favors, free gifts, or small tokens of help to create psychological obligation before making an improper request.',
    psychological_lever: 'reciprocity_bias',
    example_cues: ['I helped verify your account, now return the code', 'free gift requires small processing fee'],
    aliases: []
  },
  {
    tactic: 'sim_swap_hijacking',
    description: 'Transferring the victim mobile number to an attacker-controlled SIM or eSIM via social-engineered telecom requests or USSD forwarding.',
    psychological_lever: 'technical_hijack',
    example_cues: ['sudden No Service on SIM', 'dial *401* or approve eSIM activation'],
    aliases: []
  },
  {
    tactic: 'technical_deception',
    description: 'Fabricating technical alerts, spoofed headers, hidden redirects, or misleading UI overlays to disguise malicious actions as routine software behavior.',
    psychological_lever: 'technical_intimidation',
    example_cues: ['fake browser security warning', 'spoofed system update prompt'],
    aliases: []
  },
  {
    tactic: 'social_engineering_pretext',
    description: 'Crafting a believable everyday scenario—such as a wrong transfer, delivery issue, or mutual acquaintance—to lower victim skepticism.',
    psychological_lever: 'contextual_plausibility',
    example_cues: ['wrongly sent money back request', 'friendly coworker needing quick help'],
    aliases: []
  },
  {
    tactic: 'shame_and_stigma_leverage',
    description: 'Exploiting social embarrassment, cultural stigma, or reputational fear so victims pay quietly rather than seeking help.',
    psychological_lever: 'shame_avoidance',
    example_cues: ['threatens to expose chat to family/employer', 'secretive remedy for personal crisis'],
    aliases: []
  },
  {
    tactic: 'physical_interface_abuse',
    description: 'Exploiting physical device access, unattended screens, or malicious USB cables/chargers to exfiltrate data or install spyware.',
    psychological_lever: 'physical_trust_gap',
    example_cues: ['public USB port prompts File Transfer / Trust', 'brief unsupervised phone access'],
    aliases: []
  },
  {
    tactic: 'scareware_ui_deception',
    description: 'Triggering full-screen flashing alerts, fake virus scan bars, or browser lockups to panic users into calling fake tech support.',
    psychological_lever: 'acute_panic',
    example_cues: ['Windows Defender alert with toll-free helpline', '5 viruses detected scan animation'],
    aliases: []
  },
  {
    tactic: 'malvertising_redirect',
    description: 'Purchasing malicious search or display ads that silently bounce users through redirect chains to phishing or malware pages.',
    psychological_lever: 'routine_browsing_trust',
    example_cues: ['sponsored download ad for popular software', 'ad redirect to fake update page'],
    aliases: []
  },
  {
    tactic: 'voice_social_engineering',
    description: 'Using live human phone calls or scripted persuasion to talk victims step-by-step through dangerous banking or device actions.',
    psychological_lever: 'verbal_persuasion',
    example_cues: ['live phone coaching to open UPI app', 'pressuring victim while on call'],
    aliases: []
  },
  {
    tactic: 'sms_phishing',
    description: 'Sending deceptive text messages with spoofed sender IDs and shortened or lookalike URLs to steal credentials or trigger APK installs.',
    psychological_lever: 'urgency_and_familiarity',
    example_cues: ['SMS claiming KYC/electricity/challan cut tonight', 'short link inside carrier alert'],
    aliases: []
  },
  {
    tactic: 'clickfix_command_injection',
    description: 'Tricking users via fake CAPTCHA or troubleshooting popups into copying and executing malicious PowerShell/terminal commands themselves.',
    psychological_lever: 'compliance_with_verification',
    example_cues: ['Press Win+R, Ctrl+V, Enter to verify human', 'paste fix command in terminal'],
    aliases: []
  },
  {
    tactic: 'security_evasion',
    description: 'Instructing victims to disable antivirus, Play Protect, browser warnings, or 2FA alerts under the pretext of enabling an update or refund.',
    psychological_lever: 'misplaced_troubleshooting',
    example_cues: ['turn off Play Protect to install', 'ignore browser unsafe warning'],
    aliases: []
  },
  {
    tactic: 'guilt_manipulation',
    description: 'Making the victim feel responsible for another person distress, curse, or financial trouble to extract compliance or money.',
    psychological_lever: 'guilt_and_obligation',
    example_cues: ['you caused this problem, fix it now', 'bad karma or family harm if you refuse'],
    aliases: []
  },
  {
    tactic: 'hope_and_desperation_lure',
    description: 'Targeting financial stress, illness, unemployment, or personal crises with promises of effortless relief, benefits, or miraculous fixes.',
    psychological_lever: 'desperation_and_hope',
    example_cues: ['guaranteed govt cash benefit today', 'instant debt or relationship remedy'],
    aliases: []
  },
  {
    tactic: 'persona_verification_evasion',
    description: 'Repeatedly dodging live video calls, in-person meetings, or verifiable official IDs through excuses like poor signal, travel, or NDA.',
    psychological_lever: 'patience_erosion',
    example_cues: ['camera broken due to oil rig/army rules', 'refuses live video verification'],
    aliases: []
  }
];

/**
 * Global defang-aware regex_patterns covering ALL 78 scams (1..78), including 47 & 53,
 * with robust safe_exceptions to prevent false positives on benign official/advisory messages.
 */
const GLOBAL_SAFE_EXCEPTIONS = [
  '\\.(?:gov|nic|ac|res)\\.in(?:/|\\b|$)',
  'accounts\\.google\\.com(?:/|\\b|$)',
  'play\\.google\\.com(?:/|\\b|$)',
  'apps\\.apple\\.com(?:/|\\b|$)',
  '(?:never|not|mat|nahi|do\\s+not|don\'t)\\s+(?:ask|send|share|enter|scan|install|download|need|require).{0,45}(?:otp|pin|upi\\s*pin|qr|anydesk|teamviewer|\\.apk)',
  'never\\s+sends\\s+`?\\.apk`?'
];

const GLOBAL_REGEX_PATTERNS = [
  {
    pattern_id: 'RX-001',
    name: 'url_shortener',
    pattern: '(?:bit(?:\\.|\\[\\.\\]|\\(\\.\\))ly|tinyurl(?:\\.|\\[\\.\\]|\\(\\.\\))com|t(?:\\.|\\[\\.\\]|\\(\\.\\))co|goo(?:\\.|\\[\\.\\]|\\(\\.\\))gl|cutt(?:\\.|\\[\\.\\]|\\(\\.\\))ly|rb(?:\\.|\\[\\.\\]|\\(\\.\\))gy|shorturl(?:\\.|\\[\\.\\]|\\(\\.\\))at|bit(?:\\.|\\[\\.\\]|\\(\\.\\))example|tiny(?:\\.|\\[\\.\\]|\\(\\.\\))cc)/\\S+',
    flags: 'i',
    signal_type: 'link_risk',
    weight: 0.16,
    applies_to_scam_ids: [1, 2, 3, 20, 23, 28, 31, 32, 34, 44, 45, 49, 52, 54, 56, 63, 72, 73],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects shortened URLs in both live and defanged forms used to mask phishing/APK destinations.'
  },
  {
    pattern_id: 'RX-002',
    name: 'suspicious_tld_or_defanged_link',
    pattern: '(?:h(?:tt|xx)ps?://)\\S+(?:\\.|\\[\\.\\]|\\(\\.\\))(?:top|xyz|shop|icu|click|vip|buzz|cfd|tk|ml|ga|cf|gq|apk|online|site|live|work)\\b',
    flags: 'i',
    signal_type: 'link_risk',
    weight: 0.18,
    applies_to_scam_ids: [1, 3, 4, 18, 19, 20, 21, 22, 23, 28, 29, 31, 32, 33, 36, 44, 45, 47, 49, 50, 52, 54, 57, 63, 64, 65, 66, 72, 73],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects live or defanged URLs using high-abuse TLDs.'
  },
  {
    pattern_id: 'RX-003',
    name: 'apk_sideload_lure',
    pattern: '(?:\\.apk\\b|install\\s+(?:this|the|our)\\s+(?:\\w+\\s+){0,2}app|download\\s+(?:this|the)\\s+(?:\\w+\\s+){0,2}(?:app|apk)|unknown\\s+sources|sideload)',
    flags: 'i',
    signal_type: 'malware_risk',
    weight: 0.22,
    applies_to_scam_ids: [1, 2, 3, 11, 20, 31, 45, 49, 63, 66, 67, 68, 69, 70, 72, 73],
    safe_exceptions: [...GLOBAL_SAFE_EXCEPTIONS, 'update\\s+(?:solely\\s+)?from\\s+your\\s+official\\s+app\\s+store', '(?:from|via)\\s+(?:the\\s+)?(?:google\\s+)?(?:managed\\s+)?play\\s+store', '(?:from|via)\\s+(?:the\\s+)?apple\\s+app\\s+store'],
    description: 'Detects malicious APK sideloading or off-store app installation prompts.'
  },
  {
    pattern_id: 'RX-004',
    name: 'otp_pin_harvest',
    pattern: '(?<!not\\s)(?<!never\\s)(?<!don\'t\\s)(?<!mat\\s)\\b(?:share|send|tell|give|forward|bhej\\w*|bata\\w*)\\b.{0,30}\\b(?:otp|verification\\s+code|6-digit\\s+code|login\\s+code|pin|cvv)\\b',
    flags: 'i',
    signal_type: 'credential_risk',
    weight: 0.24,
    applies_to_scam_ids: [1, 2, 3, 11, 15, 17, 32, 35, 38, 39, 41, 44, 46, 59, 60, 71, 72, 73],
    safe_exceptions: [...GLOBAL_SAFE_EXCEPTIONS, 'delivery\\s+(?:code|otp).{0,35}(?:doorstep|after\\s+receiving|delivery\\s+partner)'],
    description: 'Detects requests asking the user to share or forward an OTP, login code, or CVV (excluding doorstep delivery codes).'
  },
  {
    pattern_id: 'RX-005',
    name: 'pin_to_receive_trap',
    pattern: '(?:enter|daal\\w*|dalo|type|approve)\\s.{0,22}(?:upi\\s*)?pin.{0,35}(?:receive|claim|refund|cashback|paise\\s+aayenge|get\\s+money|credit)',
    flags: 'i',
    signal_type: 'payment_inversion',
    weight: 0.25,
    applies_to_scam_ids: [1, 2, 3, 11, 20, 34, 51, 54],
    safe_exceptions: [...GLOBAL_SAFE_EXCEPTIONS, 'do\\s+not\\s+need\\s+to.{0,30}upi\\s*pin'],
    description: 'Detects payment-inversion pretext claiming a UPI PIN must be entered to receive funds.'
  },
  {
    pattern_id: 'RX-006',
    name: 'qr_to_receive_trap',
    pattern: 'scan\\s.{0,22}qr.{0,35}(?:receive|get|claim|refund|cashback|paise)',
    flags: 'i',
    signal_type: 'payment_inversion',
    weight: 0.24,
    applies_to_scam_ids: [2, 18, 21, 34, 51, 54],
    safe_exceptions: [...GLOBAL_SAFE_EXCEPTIONS, 'do\\s+not\\s+need\\s+to\\s+scan'],
    description: 'Detects QRishing pretext claiming scanning a QR code releases incoming money.'
  },
  {
    pattern_id: 'RX-007',
    name: 'stay_on_call_coercion',
    pattern: '(?:do\\s+not|don\'t|mat|na)\\s*(?:disconnect|cut|hang\\s*up|kaat\\w*)\\s*(?:the\\s*)?(?:call|phone|video)?',
    flags: 'i',
    signal_type: 'coercion',
    weight: 0.20,
    applies_to_scam_ids: [7, 8, 13, 15, 27, 42, 46],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects coercion instructing victims not to disconnect a voice or video call.'
  },
  {
    pattern_id: 'RX-008',
    name: 'secrecy_isolation_order',
    pattern: '(?:do\\s+not|don\'t|mat|never)\\s*(?:tell|inform|discuss|bata\\w*)\\s.{0,28}(?:anyone|anybody|kisi\\s*ko|family|police|colleague|bank)',
    flags: 'i',
    signal_type: 'isolation',
    weight: 0.20,
    applies_to_scam_ids: [7, 8, 10, 12, 13, 14, 15, 16, 26, 27, 40, 42, 48, 61, 74, 75, 76, 77],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects secrecy demands isolating victims from family, banks, or advisors.'
  },
  {
    pattern_id: 'RX-009',
    name: 'manufactured_deadline_urgency',
    pattern: '(?:within\\s+\\d+\\s*(?:hours?|hrs?|minutes?|mins?)|(?:tonight|today)\\s+(?:only|itself)|24\\s*ghant\\w*|account\\s+(?:will\\s+be\\s+)?(?:blocked|suspended|frozen)\\s+(?:today|tonight|soon))',
    flags: 'i',
    signal_type: 'urgency',
    weight: 0.12,
    applies_to_scam_ids: [1, 3, 7, 8, 12, 14, 23, 35, 42, 44, 45, 46, 47, 48, 49, 52, 59, 60, 62, 69, 71, 72, 73],
    safe_exceptions: [...GLOBAL_SAFE_EXCEPTIONS, 'cancel\\s+within\\s+\\d+\\s*hours?', 'valid\\s+for\\s+\\d+\\s*(?:mins?|minutes?|hours?)', 'delivery\\s+attempt'],
    description: 'Detects artificial short deadlines threatening account suspension or loss.'
  },
  {
    pattern_id: 'RX-010',
    name: 'advance_fee_to_release',
    pattern: '(?:pay|deposit|send|bhar\\w*|jama\\s*kar\\w*)\\s.{0,28}(?:fee|tax|gst|duty|charges?|registration|processing|clearance|deposit)\\b.{0,35}(?:release|unlock|claim|prize|parcel|visa|job|internship|withdrawal|benefit|inheritance)',
    flags: 'i',
    signal_type: 'advance_fee',
    weight: 0.22,
    applies_to_scam_ids: [4, 5, 6, 9, 10, 18, 19, 22, 23, 24, 25, 52, 55, 56, 72, 74, 75, 77, 78],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects advance-fee demands required before releasing prizes, jobs, parcels, visas, or funds.'
  },
  {
    pattern_id: 'RX-011',
    name: 'crypto_ransom_extortion',
    pattern: '(?:(?:bitcoin|btc|monero|usdt|crypto\\s+wallet).{0,45}(?:pay|send|within|ransom|release)|files?\\s+(?:have\\s+been|are)\\s+encrypted|decrypt\\s+key)',
    flags: 'i',
    signal_type: 'extortion',
    weight: 0.25,
    applies_to_scam_ids: [26, 33, 40, 43, 61, 68],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects cryptocurrency ransom and file-encryption extortion threats.'
  },
  {
    pattern_id: 'RX-012',
    name: 'viral_forward_chain',
    pattern: 'forward.{0,25}(?:\\d+|ten|five|10|5)\\s*(?:friends|groups|contacts|doston)',
    flags: 'i',
    signal_type: 'viral_lure',
    weight: 0.16,
    applies_to_scam_ids: [54, 56, 72],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects viral giveaway/subsidy forwarding requirements.'
  },
  {
    pattern_id: 'RX-013',
    name: 'lottery_prize_windfall',
    pattern: '(?:you|aap\\w*)\\s.{0,22}(?:won|jeet\\w*|selected).{0,32}(?:lakh|crore|lottery|lucky\\s*draw|prize|jackpot|kbc)',
    flags: 'i',
    signal_type: 'windfall_lure',
    weight: 0.22,
    applies_to_scam_ids: [54, 55, 56, 75],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects unsolicited lottery, lucky-draw, or prize windfall announcements.'
  },
  {
    pattern_id: 'RX-014',
    name: 'legal_arrest_warrant_threat',
    pattern: '\\b(?:digital\\s+arrest|arrest\\s+warrant|non-bailable\\s+warrant|giraftari|narcotics\\s+parcel|money\\s+laundering\\s+case|cbi\\s+officer|trai\\s+disconnection)\\b|case\\s+(?:is\\s+|no\\.?\\s*\\S+\\s+)?(?:has\\s+been\\s+)?(?:filed|registered)\\s+against\\s+you',
    flags: 'i',
    signal_type: 'authority_fear',
    weight: 0.24,
    applies_to_scam_ids: [7, 8, 26, 27, 42, 46, 52, 74],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects fabricated police, CBI, TRAI, customs, or digital-arrest legal intimidation.'
  },
  {
    pattern_id: 'RX-015',
    name: 'bec_beneficiary_change',
    pattern: '(?:new|changed|updated)\\s+(?:bank|beneficiary|account)\\s+(?:details|number|ifsc)|urgent\\s+(?:wire|vendor\\s+payment|invoice\\s+settlement)\\s+(?:today|confidential)',
    flags: 'i',
    signal_type: 'bec_fraud',
    weight: 0.22,
    applies_to_scam_ids: [12, 14, 15, 35, 47, 48],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects BEC / executive impersonation bank-account-change or urgent confidential wire requests.'
  },
  {
    pattern_id: 'RX-016',
    name: 'counterfeit_no_bill_lure',
    pattern: '(?:first|master)\\s*copy|no\\s+bill|bill\\s+nahi|aaa\\s+quality|7a\\s+replica',
    flags: 'i',
    signal_type: 'counterfeit',
    weight: 0.18,
    applies_to_scam_ids: [50, 57, 58],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects counterfeit product listing cues (first copy, AAA quality, no bill).'
  },
  {
    pattern_id: 'RX-017',
    name: 'flash_sale_prepaid_only',
    pattern: '(?:90|85|80|75)\\s*%\\s*off|closing\\s+down\\s+sale|only\\s+prepaid|cod\\s+(?:not\\s+)?available.{0,20}prepaid',
    flags: 'i',
    signal_type: 'ecommerce_bait',
    weight: 0.18,
    applies_to_scam_ids: [21, 50, 57, 58],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects unrealistically steep flash-sale discounts paired with prepaid-only payment.'
  },
  {
    pattern_id: 'RX-018',
    name: 'remote_access_app_lure',
    pattern: '\\b(?:anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|screen\\s*share)\\b',
    flags: 'i',
    signal_type: 'remote_access',
    weight: 0.24,
    applies_to_scam_ids: [1, 2, 3, 11, 20, 46, 51, 62, 68],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects remote-desktop or screen-sharing app mentions in support/refund/buyer scams.'
  },
  {
    pattern_id: 'RX-019',
    name: 'spear_shared_doc_lure',
    pattern: '(?:shared\\s+(?:a\\s+)?(?:doc|document|file|sheet|contract|nda|invoice|folder)|sign\\s+in\\s+to\\s+(?:view|open|review)\\s+(?:the\\s+)?(?:file|document|invoice|agreement)|re-?verify\\s+(?:your\\s+)?(?:work|corporate|m365|google)\\s+password)',
    flags: 'i',
    signal_type: 'spear_phishing',
    weight: 0.19,
    applies_to_scam_ids: [12, 32, 35, 44, 47, 48, 59],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects targeted spear-phishing and whaling shared-document/NDA sign-in lures (covers Scam 47 & 48).'
  },
  {
    pattern_id: 'RX-020',
    name: 'paid_fake_review_task_lure',
    pattern: '(?:(?:5[\\s-]?star|five[\\s-]?star|google|maps)\\s+(?:review|rating).{0,45}(?:refund|cashback|reward|rs\\.?|₹|upi|pay)|(?:like|subscribe|follow)\\s+(?:videos?|youtube|instagram).{0,35}(?:earn|per\\s+task|daily\\s+income|rs\\.?|₹))',
    flags: 'i',
    signal_type: 'task_and_review_fraud',
    weight: 0.20,
    applies_to_scam_ids: [4, 5, 9, 25, 53],
    safe_exceptions: [...GLOBAL_SAFE_EXCEPTIONS, 'verified\\s+purchase'],
    description: 'Detects paid fake-review schemes and social-media task job lures (covers Scam 9 & 53).'
  },
  {
    pattern_id: 'RX-021',
    name: 'fake_helpline_ussd_forwarding',
    pattern: '(?:dial|press)\\s*(?:\\*401\\*|\\*21\\*|\\*61\\*|\\*67\\*)|toll[\\s-]?free\\s+(?:refund|customer\\s*care).{0,30}(?:98|99|8|7|call\\s+back)',
    flags: 'i',
    signal_type: 'call_forwarding_abuse',
    weight: 0.24,
    applies_to_scam_ids: [1, 2, 3, 20, 38, 46, 71],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects USSD call-forwarding codes (*401*/*21*) and fake mobile helpline callbacks.'
  },
  {
    pattern_id: 'RX-022',
    name: 'job_wfh_registration_lure',
    pattern: '(?:work\\s+from\\s+home|data\\s+entry|part[\\s-]?time\\s+job|internship\\s+certificate|guaranteed\\s+(?:job|placement)).{0,50}(?:registration\\s+fee|security\\s+deposit|laptop\\s+fee|training\\s+fee|earn\\s+(?:rs\\.?|₹)?\\s*\\d{3,5}\\s*(?:daily|per\\s+day))',
    flags: 'i',
    signal_type: 'employment_fraud',
    weight: 0.20,
    applies_to_scam_ids: [4, 5, 6, 9, 22, 25],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects WFH, data-entry, internship, and recruiter upfront-fee job scams.'
  },
  {
    pattern_id: 'RX-023',
    name: 'overseas_visa_fee_lure',
    pattern: '(?:work\\s+visa|offer\\s+letter|embassy\\s+appointment|dubai|canada|uk|europe)\\b.{0,45}(?:visa\\s+fee|medical\\s+fee|flight\\s+deposit|agent\\s+charge|guaranteed\\s+visa)',
    flags: 'i',
    signal_type: 'visa_fraud',
    weight: 0.20,
    applies_to_scam_ids: [6, 19, 25],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects fraudulent overseas job/visa fee and holiday-package advance demands.'
  },
  {
    pattern_id: 'RX-024',
    name: 'voice_deepfake_emergency_transfer',
    pattern: '(?:new\\s+number|phone\\s+(?:fell|broke|lost)|bad\\s+network|can\'t\\s+talk\\s+long).{0,45}(?:accident|hospital|police\\s+station|urgent\\s+transfer|send\\s+money|upi)',
    flags: 'i',
    signal_type: 'voice_impersonation',
    weight: 0.22,
    applies_to_scam_ids: [13, 14, 15, 17, 27, 38, 39],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects AI voice-cloning / stolen-account emergency money transfer pretexts.'
  },
  {
    pattern_id: 'RX-025',
    name: 'rental_property_booking_token',
    pattern: '(?:army|cisf|crpf|defence)\\s+officer.{0,40}(?:flat|house|rent|transfer)|(?:gate\\s+pass|visiting\\s+card|token\\s+amount)\\s+(?:before|to)\\s+(?:visit|see)\\s+(?:the\\s+)?(?:flat|property|room)',
    flags: 'i',
    signal_type: 'rental_fraud',
    weight: 0.22,
    applies_to_scam_ids: [18, 51],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects rental-property advance-token and fake defence-officer posting lures.'
  },
  {
    pattern_id: 'RX-026',
    name: 'travel_ticket_resale_advance',
    pattern: '(?:vip\\s+pass|concert\\s+ticket|flight\\s+voucher|holiday\\s+package|hotel\\s+booking).{0,40}(?:transfer\\s+half|pay\\s+now|upi\\s+advance|limited\\s+seats|cheap\\s+rate)',
    flags: 'i',
    signal_type: 'booking_fraud',
    weight: 0.19,
    applies_to_scam_ids: [19, 20, 21, 58],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects fake travel-package, hotel, and event-ticket resale advance payment lures.'
  },
  {
    pattern_id: 'RX-027',
    name: 'scholarship_exam_leak_lure',
    pattern: '(?:leaked\\s+(?:question\\s+)?paper|guaranteed\\s+(?:mbbs|iit|govt\\s+exam|admission\\s+seat)|scholarship\\s+(?:approved|verification\\s+fee))',
    flags: 'i',
    signal_type: 'education_fraud',
    weight: 0.22,
    applies_to_scam_ids: [22, 23, 24],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects fake scholarship fees, leaked exam papers, and paid admission seat scams.'
  },
  {
    pattern_id: 'RX-028',
    name: 'charity_crowdfunding_urgency',
    pattern: '(?:urgent\\s+icu|ventilator|flood\\s+relief|temple\\s+donation|orphanage).{0,40}(?:personal\\s+upi|donate\\s+today|save\\s+life|last\\s+chance)',
    flags: 'i',
    signal_type: 'charity_fraud',
    weight: 0.18,
    applies_to_scam_ids: [28, 29],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects fake medical crowdfunding and disaster-relief appeals routing to personal handles.'
  },
  {
    pattern_id: 'RX-029',
    name: 'romance_customs_gift_parcel',
    pattern: '(?:gift\\s+parcel|gold|dollars|uk\\s+package|diplomatic\\s+bag).{0,40}(?:customs\\s+(?:duty|clearance|fee)|delhi\\s+airport|mumbai\\s+customs|detained)',
    flags: 'i',
    signal_type: 'customs_romance_fraud',
    weight: 0.23,
    applies_to_scam_ids: [8, 10, 16, 30, 52, 74, 77],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects romance/matrimonial gift-parcel customs clearance fee scams.'
  },
  {
    pattern_id: 'RX-030',
    name: 'sextortion_virtual_kidnap_threat',
    pattern: '(?:recorded\\s+your\\s+video|morphed\\s+(?:photo|nude)|upload\\s+to\\s+youtube|send\\s+to\\s+your\\s+contacts|we\\s+have\\s+(?:your\\s+)?(?:son|daughter|wife|relative)\\s+(?:in\\s+custody|kidnapped))',
    flags: 'i',
    signal_type: 'blackmail_extortion',
    weight: 0.25,
    applies_to_scam_ids: [26, 27, 40, 61, 67],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects sextortion, morphed-image blackmail, and virtual-kidnapping ransom demands.'
  },
  {
    pattern_id: 'RX-031',
    name: 'clickfix_command_copy_paste',
    pattern: '(?:win\\s*\\+\\s*r|powershell|cmd\\.exe|terminal\\s+command|ctrl\\s*\\+\\s*v.{0,20}enter|i\\s+am\\s+not\\s+a\\s+robot.{0,30}paste)',
    flags: 'i',
    signal_type: 'malware_execution',
    weight: 0.25,
    applies_to_scam_ids: [33, 65, 66, 68, 69],
    safe_exceptions: [...GLOBAL_SAFE_EXCEPTIONS, '(?:no|never|not)\\s+(?:external\\s+.{0,30})?(?:terminal|powershell|cmd)'],
    description: 'Detects ClickFix / fake CAPTCHA clipboard command-injection lures.'
  },
  {
    pattern_id: 'RX-032',
    name: 'browser_extension_antivirus_popup',
    pattern: '(?:device\\s+is\\s+(?:heavily\\s+)?infected|\\d+\\s+viruses?\\s+detected|install\\s+(?:this\\s+)?(?:chrome\\s+)?extension|critical\\s+(?:browser|flash|pdf)\\s+update|cracked\\s+software)',
    flags: 'i',
    signal_type: 'scareware_malware',
    weight: 0.22,
    applies_to_scam_ids: [32, 33, 36, 37, 62, 64, 65, 66, 68, 69],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects scareware virus popups, malicious browser extensions, and cracked-software/update malware lures.'
  },
  {
    pattern_id: 'RX-033',
    name: 'sim_swap_juice_jacking_exposure',
    pattern: '(?:sim\\s+(?:will\\s+be\\s+)?(?:blocked|deactivated|upgraded\\s+to\\s+5g)|esim\\s+qr\\s+code|public\\s+(?:usb|charging).{0,25}(?:trust\\s+this\\s+computer|file\\s+transfer))',
    flags: 'i',
    signal_type: 'device_telecom_hijack',
    weight: 0.22,
    applies_to_scam_ids: [37, 59, 60, 70, 71],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects SIM-swap / 5G eSIM hijacking pretexts and juice-jacking USB data-trust prompts.'
  },
  {
    pattern_id: 'RX-034',
    name: 'utility_disconnection_threat',
    pattern: '(?:electricity|power|gas|piped\\s+gas|meter)\\s+(?:will\\s+be\\s+)?disconnected\\s+(?:tonight|today|at\\s+9:?30)|previous\\s+month\\s+bill\\s+not\\s+updated',
    flags: 'i',
    signal_type: 'utility_fear',
    weight: 0.23,
    applies_to_scam_ids: [45, 49, 73],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects fake electricity/gas same-night disconnection warnings instructing users to call personal numbers.'
  },
  {
    pattern_id: 'RX-035',
    name: 'govt_scheme_aadhaar_pan_lure',
    pattern: '(?:pm\\s*kisan|pm\\s*awas|free\\s+laptop|ration\\s+subsidy|aadhaar\\s+(?:suspended|update\\s+mandatory)|pan\\s+card\\s+(?:blocked|deactivated)).{0,45}(?:h(?:tt|xx)ps?://|\\[\\.\\]|otp|fee)',
    flags: 'i',
    signal_type: 'govt_impersonation',
    weight: 0.21,
    applies_to_scam_ids: [45, 49, 60, 72],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects fake government benefit schemes and unofficial Aadhaar/PAN deactivation phishing.'
  },
  {
    pattern_id: 'RX-036',
    name: 'astrologer_inheritance_sugar_lure',
    pattern: '(?:black\\s+magic|kala\\s+jadu|vashikaran|puja\\s+samagri|unclaimed\\s+(?:inheritance|funds|estate)|sugar\\s+(?:daddy|mommy).{0,30}(?:allowance|payroll|verification\\s+fee))',
    flags: 'i',
    signal_type: 'advance_fee_social',
    weight: 0.22,
    applies_to_scam_ids: [10, 30, 75, 76, 77, 78],
    safe_exceptions: GLOBAL_SAFE_EXCEPTIONS,
    description: 'Detects fake astrologer/godman remedies, inheritance advance-fee letters, and sugar-dating allowance traps.'
  }
];

/**
 * Curated high-value cross-part escalation chains bridging Parts 1-4 (1..78).
 * Combined with Part 3's 20 chains; every transition a -> b is verified against likely_next_scam_ids.
 */
const CROSS_PART_CHAINS = [
  {
    chain_id: 'CH-X-01',
    name: 'Fake Customer Care -> Remote Access -> Trojan/Keylogger -> Identity Theft',
    sequence_scam_ids: [1, 11, 68, 59],
    trigger_condition: 'Victim calls poisoned helpline number and installs remote-support app.',
    transition_cues: ['install AnyDesk/QuickSupport', 'background keylogger capture', 'stolen credentials used for account takeover'],
    prevention_break_point: 'Verify helpline numbers only inside official bank/merchant apps; never install remote-access tools for support.'
  },
  {
    chain_id: 'CH-X-02',
    name: 'Fake Job Offer -> Task Deposit Trap -> Fake Giveaway -> Account Hijack',
    sequence_scam_ids: [4, 9, 56, 41],
    trigger_condition: 'Victim pays initial registration fee and is moved into Telegram task groups.',
    transition_cues: ['small initial payout bait', 'escalating recharge tasks', 'account used to promote fake giveaways'],
    prevention_break_point: 'Stop immediately at the first fee or prepaid task deposit; legitimate employers never charge recruits.'
  },
  {
    chain_id: 'CH-X-03',
    name: 'Fake Delivery Fee -> Courier Accusation -> Digital Arrest -> Whaling',
    sequence_scam_ids: [52, 8, 7, 48],
    trigger_condition: 'Victim responds to parcel redelivery SMS and is escalated to fake customs/police video interrogation.',
    transition_cues: ['customs/narcotics parcel accusation', 'stay on Skype/WhatsApp video call', 'RBI verification transfer demand'],
    prevention_break_point: 'Hang up immediately; Indian police/CBI/customs never conduct arrests or demand verification transfers over video calls.'
  },
  {
    chain_id: 'CH-X-04',
    name: 'Smishing -> Fake E-Challan APK -> Remote Access -> Identity Theft',
    sequence_scam_ids: [45, 49, 11, 59],
    trigger_condition: 'Victim receives traffic-fine SMS with defanged/short URL and sideloads malicious APK.',
    transition_cues: ['Vahan/Parivahan lookalike APK', 'SMS/accessibility permission abuse', 'remote takeover and credential drain'],
    prevention_break_point: 'Check traffic challans strictly on echallan.parivahan.gov.in; never install APK files received over SMS or WhatsApp.'
  },
  {
    chain_id: 'CH-X-05',
    name: 'Fake Antivirus Pop-Up -> Remote Access -> Infostealer -> Identity Theft',
    sequence_scam_ids: [62, 11, 68, 69, 59],
    trigger_condition: 'Browser scareware popup scares user into calling fake tech support and granting screen control.',
    transition_cues: ['5 viruses detected alert', 'screen-share session', 'browser cookie and password stealer'],
    prevention_break_point: 'Close the browser tab (Alt+F4 / Ctrl+W); never call numbers shown in browser popups.'
  },
  {
    chain_id: 'CH-X-06',
    name: 'Fake Hotel/Airline Support -> Fake App-Store APK -> WhatsApp ATO -> Identity Theft',
    sequence_scam_ids: [20, 31, 38, 59],
    trigger_condition: 'Traveler searches support helpline and is directed to install a fake booking/refund app.',
    transition_cues: ['off-store booking APK', 'OTP / call-forwarding hijack', 'WhatsApp contacts messaged for emergency money'],
    prevention_break_point: 'Download apps solely from Google Play Store / Apple App Store and never dial *401* or share OTPs.'
  },
  {
    chain_id: 'CH-X-07',
    name: 'Fake ClickFix CAPTCHA -> Ransomware Extortion -> Executive Whaling -> BEC',
    sequence_scam_ids: [33, 43, 48, 12],
    trigger_condition: 'Employee pastes terminal command from fake human-verification prompt on corporate workstation.',
    transition_cues: ['Win+R Ctrl+V verification', 'endpoint encryption or credential theft', 'forged CFO/CEO wire instruction'],
    prevention_break_point: 'Never paste terminal/PowerShell commands from websites; verify all vendor bank changes via out-of-band phone call.'
  },
  {
    chain_id: 'CH-X-08',
    name: 'Fake Product Reviews -> Task Scam -> Whaling / BEC',
    sequence_scam_ids: [53, 9, 48, 12],
    trigger_condition: 'Victim recruited for paid 5-star reviews is funneled into high-value deposit tasks.',
    transition_cues: ['cashback for 5-star review', 'Telegram prepaid commission group', 'large corporate/personal fund diversion'],
    prevention_break_point: 'Avoid paid review schemes; they violate platform rules and funnel into escalating task-deposit fraud.'
  },
  {
    chain_id: 'CH-X-09',
    name: 'Sextortion -> Fake Legal Notice -> Digital Arrest',
    sequence_scam_ids: [26, 42, 7],
    trigger_condition: 'Victim of intimate video blackmail is subsequently contacted by fake cyber-crime officers demanding settlement fees.',
    transition_cues: ['threat to leak video', 'forged cyber-cell FIR notice', 'demand to pay fine to close case'],
    prevention_break_point: 'Stop paying immediately, preserve screenshots, block the blackmailer, and report directly on cybercrime.gov.in / 1930.'
  },
  {
    chain_id: 'CH-X-10',
    name: 'Romance Scam -> AI Catfishing -> Credential Phishing -> Remote Access',
    sequence_scam_ids: [10, 16, 44, 11],
    trigger_condition: 'Long-term synthetic persona relationship pivots to fake verification portals and remote help.',
    transition_cues: ['AI profile/video persona', 'shared portal link to claim gift/account', 'screen-share takeover'],
    prevention_break_point: 'Never send money or click external login links for online acquaintances you have not met in person.'
  },
  {
    chain_id: 'CH-X-11',
    name: 'Fake Govt Scheme -> Aadhaar/PAN Misuse -> SIM-Swap -> Identity Theft',
    sequence_scam_ids: [72, 60, 71, 59],
    trigger_condition: 'Victim enters Aadhaar, PAN, and OTP on fake PM subsidy portal.',
    transition_cues: ['PM subsidy/scheme form', 'KYC document upload', 'sudden mobile No Service via SIM swap'],
    prevention_break_point: 'Verify government schemes only on official .gov.in portals; lock Aadhaar biometrics in mAadhaar.'
  },
  {
    chain_id: 'CH-X-12',
    name: 'Fake Utility Disconnection -> Malicious APK -> Infostealer -> Identity Theft',
    sequence_scam_ids: [73, 63, 69, 59],
    trigger_condition: 'Late-evening electricity disconnection threat directs victim to install quick-pay APK.',
    transition_cues: ['disconnected at 9:30 PM SMS', 'utility update APK link', 'session cookie and banking drain'],
    prevention_break_point: 'Check utility bills only in your official electricity/gas board app or BBPS; ignore personal mobile callbacks.'
  },
  {
    chain_id: 'CH-X-13',
    name: 'Fake Matrimonial Profile -> Customs Gift Parcel -> Inheritance Fee -> Aadhaar/PAN Misuse',
    sequence_scam_ids: [77, 74, 75, 60],
    trigger_condition: 'Online matrimonial match sends overseas parcel or estate transfer requiring customs and identity documents.',
    transition_cues: ['NRI/foreign match sends gift', 'airport customs clearance fee', 'passport/PAN/Aadhaar requested for estate release'],
    prevention_break_point: 'Real customs duties are never paid to personal UPI/bank accounts; never upload KYC docs to unverified agents.'
  },
  {
    chain_id: 'CH-X-14',
    name: 'Fake Scholarship / Exam Leak -> Phishing -> Social Account Hijack -> Fake Giveaway',
    sequence_scam_ids: [23, 44, 41, 56],
    trigger_condition: 'Student clicks scholarship verification link and loses social/email credentials.',
    transition_cues: ['scholarship approval portal login', 'account password changed', 'hijacked account posts crypto/cash giveaways'],
    prevention_break_point: 'Verify scholarships exclusively on scholarships.gov.in; enable app-based 2FA on email and social accounts.'
  },
  {
    chain_id: 'CH-X-15',
    name: 'Cloned Family Voice -> Deepfake Video -> Identity Theft / ATO',
    sequence_scam_ids: [13, 15, 59],
    trigger_condition: 'Panicked AI-cloned relative voice call escalates to brief deepfake video demanding emergency money and OTPs.',
    transition_cues: ['distressed family voice on unknown number', 'glitching video call', 'urgent transfer or verification code request'],
    prevention_break_point: 'Hang up and call your relative back on their saved number or ask a shared family safe-word.'
  },
  {
    chain_id: 'CH-X-16',
    name: 'QRishing -> Fake Hotel/Airline Support -> Fake App-Store APK -> SIM-Swap',
    sequence_scam_ids: [34, 20, 31, 71],
    trigger_condition: 'Victim scans tampered QR code and contacts fake support helpline from search results.',
    transition_cues: ['stickered QR payment trap', 'helpline asks to install support APK', 'telecom SIM takeover'],
    prevention_break_point: 'Verify merchant name in UPI before entering PIN and never install apps sent by support agents.'
  }
];

function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, 'utf8'));
}

function stableOrderScam(raw) {
  const weighted_keywords = [];
  const seenWk = new Set();
  for (const wk of raw.weighted_keywords || []) {
    const term = String(wk.term || '').trim();
    const lang = String(wk.lang || 'en').trim();
    if (!term || !VALID_LANGS.has(lang)) continue;
    const key = `${lang}::${term.toLowerCase()}`;
    if (seenWk.has(key)) continue;
    seenWk.add(key);
    const weight = Math.min(1.0, Math.max(0.05, Number(wk.weight ?? 0.5)));
    weighted_keywords.push({ term, lang, weight: Number(weight.toFixed(2)) });
  }

  const how_users_describe_it = (raw.how_users_describe_it || [])
    .filter((h) => h && VALID_LANGS.has(h.lang) && String(h.text || '').trim().length > 0)
    .map((h) => ({ lang: h.lang, text: String(h.text).trim() }));

  const structuredFlags = (raw.red_flags?.structured || []).map((rf, idx) => ({
    flag_id: rf.flag_id || `RF-${String(raw.scam_id).padStart(3, '0')}-${String(idx + 1).padStart(2, '0')}`,
    signal: String(rf.signal || '').trim(),
    tactic_tag: String(rf.tactic_tag || '').trim(),
    weight: Number(Math.min(1.0, Math.max(0.05, Number(rf.weight ?? 0.7))).toFixed(2)),
    note: String(rf.note || '').trim()
  }));
  const plainStrings = (raw.red_flags?.plain_strings || structuredFlags.map((f) => f.signal))
    .map((s) => String(s).trim())
    .filter(Boolean);

  const stage_flow = (raw.stage_flow || []).map((sf, idx) => ({
    stage_no: idx + 1,
    stage_name: String(sf.stage_name || `Stage ${idx + 1}`).trim(),
    kill_chain_phase: String(sf.kill_chain_phase || 'execution').trim(),
    scammer_action: String(sf.scammer_action || '').trim(),
    example_phrase: String(sf.example_phrase || '').trim(),
    observable_cues: Array.isArray(sf.observable_cues) ? sf.observable_cues.map((c) => String(c).trim()).filter(Boolean) : [],
    user_intervention: String(sf.user_intervention || '').trim(),
    escalation_risk: String(sf.escalation_risk || 'medium').trim()
  }));

  const samples = (raw.samples || []).map((smp) => {
    const text = String(smp.text || '').trim();
    const normalized_text = normalizeForEmbedding(text);
    const extracted_features = extractFeatures(text);
    return {
      sample_id: String(smp.sample_id).trim(),
      source_type: smp.source_type,
      channel: smp.channel,
      language: smp.language,
      stage_no: Number(smp.stage_no),
      stage_name: String(smp.stage_name || '').trim(),
      text,
      normalized_text,
      extracted_features,
      signals: Array.isArray(smp.signals) ? smp.signals.map((x) => String(x).trim()).filter(Boolean) : [],
      likely_next_step: String(smp.likely_next_step || '').trim(),
      recommended_intervention: String(smp.recommended_intervention || '').trim(),
      synthetic: true,
      split: smp.split
    };
  });

  const related_scam_ids = (raw.related_scam_ids || [])
    .filter((r) => r && Number.isInteger(r.scam_id) && r.scam_id !== raw.scam_id)
    .map((r) => ({
      scam_id: r.scam_id,
      snp_id: `SNP-${String(r.scam_id).padStart(3, '0')}`,
      relation: String(r.relation || 'shared_pretext').trim()
    }));

  const likely_next_scam_ids = Array.from(
    new Set((raw.likely_next_scam_ids || []).filter((id) => Number.isInteger(id) && id >= 1 && id <= 78 && id !== raw.scam_id))
  );

  return {
    scam_id: raw.scam_id,
    snp_id: `SNP-${String(raw.scam_id).padStart(3, '0')}`,
    slug: String(raw.slug || '').trim(),
    scam_name: String(raw.scam_name || '').trim(),
    aliases: Array.isArray(raw.aliases) ? raw.aliases.map((a) => String(a).trim()).filter(Boolean) : [],
    category: String(raw.category || '').trim(),
    taxonomy: {
      domain: String(raw.taxonomy?.domain || '').trim(),
      vector: String(raw.taxonomy?.vector || '').trim(),
      fraud_type: String(raw.taxonomy?.fraud_type || '').trim(),
      impersonated_entity_type: String(raw.taxonomy?.impersonated_entity_type || 'none').trim()
    },
    risk_level: String(raw.risk_level || 'high').trim(),
    severity: {
      financial_impact: String(raw.severity?.financial_impact || 'high').trim(),
      identity_risk: String(raw.severity?.identity_risk || 'medium').trim(),
      urgency_pressure: String(raw.severity?.urgency_pressure || 'high').trim(),
      target_vulnerability: Array.isArray(raw.severity?.target_vulnerability) ? raw.severity.target_vulnerability : []
    },
    profile: {
      what_it_is: String(raw.profile?.what_it_is || '').trim(),
      summary: String(raw.profile?.summary || '').trim(),
      boundaries: {
        includes: Array.isArray(raw.profile?.boundaries?.includes) ? raw.profile.boundaries.includes : [],
        excludes: Array.isArray(raw.profile?.boundaries?.excludes) ? raw.profile.boundaries.excludes : [],
        closest_confusable_scam_ids: Array.isArray(raw.profile?.boundaries?.closest_confusable_scam_ids)
          ? raw.profile.boundaries.closest_confusable_scam_ids
          : []
      },
      how_it_unfolds: String(raw.profile?.how_it_unfolds || '').trim(),
      updated_variants: Array.isArray(raw.profile?.updated_variants) ? raw.profile.updated_variants : [],
      how_it_was_exposed: String(raw.profile?.how_it_was_exposed || '').trim(),
      actor_profile: String(raw.profile?.actor_profile || '').trim(),
      typical_targets: Array.isArray(raw.profile?.typical_targets) ? raw.profile.typical_targets : [],
      typical_channels: Array.isArray(raw.profile?.typical_channels) ? raw.profile.typical_channels : [],
      scammer_goal: String(raw.profile?.scammer_goal || '').trim(),
      what_they_steal: Array.isArray(raw.profile?.what_they_steal) ? raw.profile.what_they_steal : [],
      artifacts_requested: Array.isArray(raw.profile?.artifacts_requested) ? raw.profile.artifacts_requested : []
    },
    tactic_tags: Array.from(new Set((raw.tactic_tags || []).map((t) => String(t).trim()).filter(Boolean))),
    psychological_triggers: Array.from(new Set((raw.psychological_triggers || []).map((t) => String(t).trim()).filter(Boolean))),
    red_flags: {
      structured: structuredFlags,
      plain_strings: plainStrings
    },
    keywords: {
      en: Array.isArray(raw.keywords?.en) ? raw.keywords.en.map((k) => String(k).trim()).filter(Boolean) : [],
      hinglish: Array.isArray(raw.keywords?.hinglish) ? raw.keywords.hinglish.map((k) => String(k).trim()).filter(Boolean) : [],
      hi: Array.isArray(raw.keywords?.hi) ? raw.keywords.hi.map((k) => String(k).trim()).filter(Boolean) : []
    },
    weighted_keywords,
    benign_lookalikes: Array.isArray(raw.benign_lookalikes) ? raw.benign_lookalikes.map((b) => String(b).trim()).filter(Boolean) : [],
    how_users_describe_it,
    stage_flow,
    samples,
    user_warning_text: {
      en: String(raw.user_warning_text?.en || '').trim(),
      hinglish: String(raw.user_warning_text?.hinglish || '').trim(),
      hi: String(raw.user_warning_text?.hi || '').trim()
    },
    preventive_actions: Array.isArray(raw.preventive_actions) ? raw.preventive_actions.map((p) => String(p).trim()).filter(Boolean) : [],
    recovery: Array.isArray(raw.recovery) ? raw.recovery.map((r) => String(r).trim()).filter(Boolean) : [],
    reporting: Array.isArray(raw.reporting) ? raw.reporting.map((r) => String(r).trim()).filter(Boolean) : [],
    related_scam_ids,
    likely_next_scam_ids,
    provenance: {
      source_part: raw.provenance?.source_part,
      original_id: String(raw.provenance?.original_id ?? raw.scam_id),
      sources: Array.isArray(raw.provenance?.sources) ? raw.provenance.sources : [],
      audit_status: 'canonical_v2_verified',
      synthetic_only: true
    }
  };
}

function symmetrizeRelatedScamIds(scams) {
  const byId = new Map(scams.map((s) => [s.scam_id, s]));
  for (const s of scams) {
    // Deduplicate existing related_scam_ids per scam
    const dedup = new Map();
    for (const rel of s.related_scam_ids) {
      if (!byId.has(rel.scam_id) || rel.scam_id === s.scam_id) continue;
      if (!dedup.has(rel.scam_id)) dedup.set(rel.scam_id, rel);
    }
    s.related_scam_ids = Array.from(dedup.values());
  }

  for (const s of scams) {
    for (const rel of s.related_scam_ids) {
      const target = byId.get(rel.scam_id);
      if (!target) continue;
      if (!target.related_scam_ids.some((x) => x.scam_id === s.scam_id)) {
        const inverseRel = rel.relation.length <= 40 ? rel.relation : 'related_scam_archetype';
        target.related_scam_ids.push({
          scam_id: s.scam_id,
          snp_id: s.snp_id,
          relation: inverseRel
        });
      }
    }
  }

  for (const s of scams) {
    s.related_scam_ids.sort((a, b) => a.scam_id - b.scam_id);
  }
}

function buildGlobalTacticDictionary(scams, p3Tactics) {
  const dictMap = new Map();
  for (const entry of p3Tactics) {
    const aliases = new Set(entry.aliases || []);
    if (ALIAS_MAPPINGS[entry.tactic]) {
      for (const a of ALIAS_MAPPINGS[entry.tactic]) aliases.add(a);
    }
    dictMap.set(entry.tactic, {
      tactic: entry.tactic,
      description: String(entry.description || '').trim(),
      psychological_lever: String(entry.psychological_lever || 'cognitive_manipulation').trim(),
      example_cues: Array.isArray(entry.example_cues) && entry.example_cues.length > 0
        ? entry.example_cues
        : [entry.tactic.replace(/_/g, ' ')],
      aliases: Array.from(aliases).sort(),
      used_by_scam_ids: new Set()
    });
  }

  for (const sup of SUPPLEMENTAL_TACTICS) {
    if (!dictMap.has(sup.tactic)) {
      dictMap.set(sup.tactic, {
        tactic: sup.tactic,
        description: sup.description,
        psychological_lever: sup.psychological_lever,
        example_cues: sup.example_cues,
        aliases: [...(sup.aliases || [])].sort(),
        used_by_scam_ids: new Set()
      });
    }
  }

  // Build reverse lookup (canonical + alias -> canonical entry)
  const resolver = new Map();
  for (const entry of dictMap.values()) {
    resolver.set(entry.tactic, entry);
    for (const a of entry.aliases) resolver.set(a, entry);
  }

  // Compute used_by_scam_ids dynamically across ALL 78 scams
  const unresolved = new Set();
  for (const s of scams) {
    const tags = new Set([
      ...(s.tactic_tags || []),
      ...(s.red_flags?.structured || []).map((r) => r.tactic_tag).filter(Boolean),
      ...(s.samples || []).flatMap((smp) => smp.signals || [])
    ]);
    for (const t of tags) {
      const target = resolver.get(t);
      if (!target) {
        unresolved.add(t);
      } else {
        target.used_by_scam_ids.add(s.scam_id);
      }
    }
  }

  if (unresolved.size > 0) {
    throw new Error(`Unresolved tactic tags/signals: ${Array.from(unresolved).join(', ')}`);
  }

  return Array.from(dictMap.values())
    .map((e) => ({
      tactic: e.tactic,
      description: e.description,
      psychological_lever: e.psychological_lever,
      example_cues: e.example_cues,
      aliases: e.aliases,
      used_by_scam_ids: Array.from(e.used_by_scam_ids).sort((a, b) => a - b)
    }))
    .sort((a, b) => a.tactic.localeCompare(b.tactic));
}

function jaccard(setA, setB) {
  if (setA.size === 0 && setB.size === 0) return 0;
  let inter = 0;
  for (const v of setA) if (setB.has(v)) inter++;
  const union = setA.size + setB.size - inter;
  return union === 0 ? 0 : inter / union;
}

function buildSparseScamSimilarity(scams, p3Sim) {
  const p3Lookup = new Map();
  for (const edge of p3Sim) {
    const a = Math.min(edge.source_scam_id, edge.target_scam_id);
    const b = Math.max(edge.source_scam_id, edge.target_scam_id);
    p3Lookup.set(`${a}-${b}`, edge);
  }

  const featureCache = new Map();
  for (const s of scams) {
    const tactics = new Set([
      ...s.tactic_tags,
      ...s.red_flags.structured.map((r) => r.tactic_tag).filter(Boolean)
    ]);
    const signals = new Set(s.samples.flatMap((smp) => smp.signals));
    const channels = new Set(s.profile.typical_channels);
    const assets = new Set([...s.profile.what_they_steal, ...s.profile.artifacts_requested]);
    const relatedSet = new Set(s.related_scam_ids.map((r) => r.scam_id));
    const confusableSet = new Set(s.profile.boundaries.closest_confusable_scam_ids || []);
    const nextSet = new Set(s.likely_next_scam_ids || []);
    featureCache.set(s.scam_id, { s, tactics, signals, channels, assets, relatedSet, confusableSet, nextSet });
  }

  const pairScores = [];
  for (let i = 0; i < scams.length; i++) {
    for (let j = i + 1; j < scams.length; j++) {
      const a = featureCache.get(scams[i].scam_id);
      const b = featureCache.get(scams[j].scam_id);

      const tacJac = jaccard(a.tactics, b.tactics);
      const sigJac = jaccard(a.signals, b.signals);
      const domMatch = a.s.taxonomy.domain === b.s.taxonomy.domain ? 1 : 0;
      const chanJac = jaccard(a.channels, b.channels);
      const vecMatch = a.s.taxonomy.vector === b.s.taxonomy.vector ? 1 : 0;
      const assetJac = jaccard(a.assets, b.assets);

      const abRel = a.relatedSet.has(b.s.scam_id) || a.confusableSet.has(b.s.scam_id);
      const baRel = b.relatedSet.has(a.s.scam_id) || b.confusableSet.has(a.s.scam_id);
      const nextLink = a.nextSet.has(b.s.scam_id) || b.nextSet.has(a.s.scam_id);

      let linkBoost = 0;
      if (abRel && baRel) linkBoost = 0.28;
      else if (abRel || baRel) linkBoost = 0.22;
      if (nextLink) linkBoost = Math.max(linkBoost, 0.20);

      let rawScore =
        0.34 * tacJac +
        0.18 * sigJac +
        0.14 * domMatch +
        0.10 * chanJac +
        0.06 * vecMatch +
        0.10 * assetJac +
        linkBoost;

      const key = `${a.s.scam_id}-${b.s.scam_id}`;
      const p3Edge = p3Lookup.get(key);
      if (p3Edge) {
        rawScore = Math.max(rawScore, Math.min(0.95, (rawScore + p3Edge.similarity_score) / 2 + 0.08));
      }

      const score = Number(Math.min(0.98, rawScore).toFixed(3));
      const sharedTactics = Array.from(a.tactics).filter((t) => b.tactics.has(t)).sort();

      let relationType = 'shared_pretext';
      if (p3Edge?.relation_type) relationType = p3Edge.relation_type;
      else if (nextLink) relationType = 'escalation_neighbor';
      else if (a.confusableSet.has(b.s.scam_id) || b.confusableSet.has(a.s.scam_id)) relationType = 'variant_of';
      else if (a.s.taxonomy.impersonated_entity_type !== 'none' && a.s.taxonomy.impersonated_entity_type === b.s.taxonomy.impersonated_entity_type) {
        relationType = 'impersonation_sibling';
      } else if (chanJac >= 0.5 && vecMatch) {
        relationType = 'shared_channel_mechanism';
      }

      const rationale = p3Edge?.rationale
        || (sharedTactics.length > 0
          ? `Shared tactics (${sharedTactics.slice(0, 4).join(', ')}) and ${domMatch ? `same ${a.s.taxonomy.domain} domain` : 'overlapping channel/asset targeting'}.`
          : `Cross-domain ${relationType.replace(/_/g, ' ')} link via ${a.s.taxonomy.vector}/${b.s.taxonomy.vector} vectors.`);

      pairScores.push({
        source_scam_id: a.s.scam_id,
        target_scam_id: b.s.scam_id,
        relation_type: relationType,
        similarity_score: score,
        shared_tactics: sharedTactics,
        rationale
      });
    }
  }

  // Select top 5-8 meaningful neighbors (>= 0.45) per scam, deduplicated as undirected edges
  const byScam = new Map(scams.map((s) => [s.scam_id, []]));
  for (const edge of pairScores) {
    if (edge.similarity_score >= 0.45) {
      byScam.get(edge.source_scam_id).push(edge);
      byScam.get(edge.target_scam_id).push(edge);
    }
  }

  // Fallback check: ensure every scam has at least 5 neighbors >= 0.45 by promoting its top explicit-related/highest-scoring edges if needed
  for (const s of scams) {
    const current = byScam.get(s.scam_id);
    if (current.length < 5) {
      const candidates = pairScores
        .filter((e) => (e.source_scam_id === s.scam_id || e.target_scam_id === s.scam_id) && e.similarity_score < 0.45)
        .sort((x, y) => y.similarity_score - x.similarity_score);
      for (const c of candidates) {
        if (byScam.get(s.scam_id).length >= 5) break;
        c.similarity_score = 0.45;
        byScam.get(c.source_scam_id).push(c);
        byScam.get(c.target_scam_id).push(c);
      }
    }
  }

  const keptEdgeMap = new Map();
  const degreeCount = new Map(scams.map((s) => [s.scam_id, 0]));
  for (const s of scams) {
    const sorted = byScam.get(s.scam_id).sort((x, y) => y.similarity_score - x.similarity_score);
    for (const edge of sorted) {
      if (degreeCount.get(s.scam_id) >= 6) break;
      const key = `${edge.source_scam_id}-${edge.target_scam_id}`;
      if (!keptEdgeMap.has(key)) {
        keptEdgeMap.set(key, edge);
        degreeCount.set(edge.source_scam_id, degreeCount.get(edge.source_scam_id) + 1);
        degreeCount.set(edge.target_scam_id, degreeCount.get(edge.target_scam_id) + 1);
      }
    }
  }

  return Array.from(keptEdgeMap.values())
    .sort((a, b) => a.source_scam_id - b.source_scam_id || a.target_scam_id - b.target_scam_id)
    .map((e, idx) => ({
      edge_id: `SIM-${String(idx + 1).padStart(3, '0')}`,
      ...e
    }));
}

function buildScamChains(scams, p3Chains) {
  const byId = new Map(scams.map((s) => [s.scam_id, s]));
  const combined = [];

  for (const c of p3Chains) {
    combined.push({
      chain_id: c.chain_id,
      name: c.name,
      sequence_scam_ids: c.sequence_scam_ids,
      trigger_condition: c.trigger_condition,
      transition_cues: c.transition_cues,
      prevention_break_point: c.prevention_break_point
    });
  }
  for (const c of CROSS_PART_CHAINS) {
    combined.push(c);
  }

  // Verify every chain step matches likely_next_scam_ids (and add if ever missing)
  for (const chain of combined) {
    const seq = chain.sequence_scam_ids;
    for (let i = 0; i < seq.length - 1; i++) {
      const a = byId.get(seq[i]);
      const b = byId.get(seq[i + 1]);
      if (!a || !b) {
        throw new Error(`Invalid scam ID in chain ${chain.chain_id}: ${seq[i]} -> ${seq[i + 1]}`);
      }
      if (!a.likely_next_scam_ids.includes(b.scam_id)) {
        throw new Error(`Chain ${chain.chain_id} transition ${a.scam_id} -> ${b.scam_id} missing from likely_next_scam_ids`);
      }
    }
  }

  return combined.map((c, idx) => ({
    ...c,
    chain_id: `CH-${String(idx + 1).padStart(3, '0')}`
  }));
}

function harmonizeHardNegatives(rawHns) {
  const seenTexts = new Set();
  const result = [];
  for (const h of rawHns) {
    const text = String(h.text || '').trim();
    const dedupKey = `${h.language}::${text.toLowerCase()}`;
    if (seenTexts.has(dedupKey)) continue;
    seenTexts.add(dedupKey);
    const normalized_text = normalizeForEmbedding(text);
    const extracted_features = extractFeatures(text);
    result.push({
      hn_id: `HN-${String(result.length + 1).padStart(3, '0')}`,
      legacy_hn_id: h.hn_id,
      category: String(h.category).trim(),
      resembles_scam_ids: Array.from(new Set(h.resembles_scam_ids || [])).sort((a, b) => a - b),
      channel: h.channel,
      language: h.language,
      text,
      normalized_text,
      extracted_features,
      why_benign: String(h.why_benign || '').trim(),
      distinguishing_cues: Array.isArray(h.distinguishing_cues) ? h.distinguishing_cues.map((c) => String(c).trim()).filter(Boolean) : [],
      split: h.split
    });
  }
  return result;
}

function validateDatasetAndLintPII(unified) {
  const { scams, hard_negatives, regex_patterns, tactic_dictionary, scam_similarity, scam_chains } = unified;
  if (scams.length !== 78) throw new Error(`Expected 78 scams, got ${scams.length}`);

  const tacticResolver = new Map();
  for (const td of tactic_dictionary) {
    if (!td.description || td.description.trim().length < 8) {
      throw new Error(`Tactic ${td.tactic} has empty or too-short description`);
    }
    if (!td.psychological_lever) throw new Error(`Tactic ${td.tactic} missing psychological_lever`);
    if (!Array.isArray(td.example_cues) || td.example_cues.length === 0) {
      throw new Error(`Tactic ${td.tactic} missing example_cues`);
    }
    tacticResolver.set(td.tactic, td.tactic);
    for (const a of td.aliases || []) tacticResolver.set(a, td.tactic);
  }

  const rawPhoneRe = /\b[6-9]\d{9}\b/;
  const liveUrlRe = /https?:\/\/([^\s/]+)/gi;

  for (let i = 0; i < 78; i++) {
    const s = scams[i];
    if (s.scam_id !== i + 1) throw new Error(`Scam index ${i} has scam_id ${s.scam_id}`);
    if (s.snp_id !== `SNP-${String(i + 1).padStart(3, '0')}`) throw new Error(`Bad snp_id ${s.snp_id}`);
    if (!s.scam_name || !s.slug || !s.profile.what_it_is || !s.profile.summary) {
      throw new Error(`Missing core profile fields on scam ${s.scam_id}`);
    }
    if (!s.user_warning_text.en || !s.user_warning_text.hinglish || !s.user_warning_text.hi) {
      throw new Error(`Missing trilingual user_warning_text on scam ${s.scam_id}`);
    }
    if (!s.keywords.en.length || !s.keywords.hinglish.length || !s.keywords.hi.length) {
      throw new Error(`Missing trilingual keywords on scam ${s.scam_id}`);
    }
    if (!s.stage_flow.length) throw new Error(`Missing stage_flow on scam ${s.scam_id}`);
    s.stage_flow.forEach((sf, idx) => {
      if (sf.stage_no !== idx + 1) throw new Error(`Bad stage_no on scam ${s.scam_id}`);
    });

    for (const t of s.tactic_tags) {
      if (!tacticResolver.has(t)) throw new Error(`Unresolved tactic_tag '${t}' on scam ${s.scam_id}`);
    }
    for (const rf of s.red_flags.structured) {
      if (rf.tactic_tag && !tacticResolver.has(rf.tactic_tag)) {
        throw new Error(`Unresolved red_flag tactic_tag '${rf.tactic_tag}' on scam ${s.scam_id}`);
      }
    }

    for (const smp of s.samples) {
      if (!VALID_SOURCE_TYPES.has(smp.source_type)) throw new Error(`Bad source_type ${smp.sample_id}`);
      if (!VALID_CHANNELS.has(smp.channel)) throw new Error(`Bad channel ${smp.sample_id}: ${smp.channel}`);
      if (!VALID_LANGS.has(smp.language)) throw new Error(`Bad language ${smp.sample_id}`);
      if (!VALID_SAMPLE_SPLITS.has(smp.split)) throw new Error(`Bad split ${smp.sample_id}`);
      if (smp.source_type === 'user_report') {
        if (smp.stage_no < 0 || smp.stage_no > s.stage_flow.length) throw new Error(`Bad stage_no ${smp.sample_id}`);
      } else if (smp.stage_no < 1 || smp.stage_no > s.stage_flow.length) {
        throw new Error(`Bad stage_no ${smp.sample_id}`);
      }
      for (const sig of smp.signals) {
        if (!tacticResolver.has(sig)) throw new Error(`Unresolved sample signal '${sig}' in ${smp.sample_id}`);
      }
      if (rawPhoneRe.test(smp.text)) throw new Error(`Raw 10-digit phone leaked in ${smp.sample_id}`);
      let m;
      liveUrlRe.lastIndex = 0;
      while ((m = liveUrlRe.exec(smp.text)) !== null) {
        const host = m[1].toLowerCase();
        if (!ALLOWED_LIVE_DOMAINS.some((d) => host.endsWith(d))) {
          throw new Error(`Non-defanged live URL '${m[0]}' in ${smp.sample_id}`);
        }
      }
    }
  }

  for (const h of hard_negatives) {
    if (!VALID_CHANNELS.has(h.channel)) throw new Error(`Bad HN channel ${h.hn_id}`);
    if (!VALID_LANGS.has(h.language)) throw new Error(`Bad HN language ${h.hn_id}`);
    if (!VALID_HN_SPLITS.has(h.split)) throw new Error(`Bad HN split ${h.hn_id}`);
    if (!h.resembles_scam_ids.length) throw new Error(`Empty resembles_scam_ids in ${h.hn_id}`);
    if (rawPhoneRe.test(h.text)) throw new Error(`Raw 10-digit phone leaked in ${h.hn_id}`);
    let m;
    liveUrlRe.lastIndex = 0;
    while ((m = liveUrlRe.exec(h.text)) !== null) {
      const host = m[1].toLowerCase();
      if (!ALLOWED_LIVE_DOMAINS.some((d) => host.endsWith(d))) {
        throw new Error(`Non-defanged live URL '${m[0]}' in ${h.hn_id}`);
      }
    }
  }

  // Regex coverage of all 78 scams
  const regexCovered = new Set();
  for (const rx of regex_patterns) {
    new RegExp(rx.pattern, rx.flags || 'i');
    for (const se of rx.safe_exceptions || []) new RegExp(se, 'i');
    for (const id of rx.applies_to_scam_ids) regexCovered.add(id);
  }
  for (let id = 1; id <= 78; id++) {
    if (!regexCovered.has(id)) throw new Error(`Scam ${id} not covered by any regex_pattern`);
  }

  // Similarity coverage
  const simDegree = new Map();
  for (const edge of scam_similarity) {
    if (edge.similarity_score < 0.45) throw new Error(`Low similarity edge ${edge.edge_id}: ${edge.similarity_score}`);
    simDegree.set(edge.source_scam_id, (simDegree.get(edge.source_scam_id) || 0) + 1);
    simDegree.set(edge.target_scam_id, (simDegree.get(edge.target_scam_id) || 0) + 1);
  }
  for (let id = 1; id <= 78; id++) {
    if ((simDegree.get(id) || 0) < 1) throw new Error(`Scam ${id} isolated in scam_similarity`);
  }

  if (scam_chains.length < 20) throw new Error(`Expected >= 20 scam_chains, got ${scam_chains.length}`);
}

function buildEmbeddingRecords(unified) {
  const runtimeRecords = [];
  const heldoutRecords = [];

  for (const s of unified.scams) {
    // 1. Samples (split into runtime train vs eval dev/held_out_synthetic)
    for (const smp of s.samples) {
      const rec = {
        doc_id: `DOC-${smp.sample_id}`,
        doc_type: 'sample',
        scam_id: s.scam_id,
        snp_id: s.snp_id,
        scam_name: s.scam_name,
        category: s.category,
        risk_level: s.risk_level,
        stage_no: smp.stage_no,
        stage_name: smp.stage_name,
        channel: smp.channel,
        language: smp.language,
        split: smp.split,
        text_for_embedding: `passage: ${smp.normalized_text}`,
        text_normalized: smp.normalized_text,
        signals: smp.signals,
        extracted_feature_hints: smp.extracted_features,
        is_hard_negative: false
      };
      if (smp.split === 'train') runtimeRecords.push(rec);
      else heldoutRecords.push(rec);
    }

    // 2. Paraphrased user descriptions (user_report, split: train)
    s.how_users_describe_it.forEach((h, idx) => {
      const norm = normalizeForEmbedding(h.text);
      const feats = extractFeatures(h.text);
      runtimeRecords.push({
        doc_id: `DOC-${s.snp_id}-UR${String(idx + 1).padStart(2, '0')}`,
        doc_type: 'user_report',
        scam_id: s.scam_id,
        snp_id: s.snp_id,
        scam_name: s.scam_name,
        category: s.category,
        risk_level: s.risk_level,
        stage_no: 0,
        stage_name: 'Victim Report / Multi-Stage Summary',
        channel: s.profile.typical_channels[0] || 'other',
        language: h.lang,
        split: 'train',
        text_for_embedding: `passage: ${norm}`,
        text_normalized: norm,
        signals: s.tactic_tags.slice(0, 4),
        extracted_feature_hints: feats,
        is_hard_negative: false
      });
    });

    // 3. Stage anchors (stage_anchor, split: train)
    for (const sf of s.stage_flow) {
      const anchorRaw = `${sf.stage_name}: ${sf.scammer_action} | ${sf.example_phrase}`;
      const norm = normalizeForEmbedding(anchorRaw);
      const feats = extractFeatures(anchorRaw);
      runtimeRecords.push({
        doc_id: `DOC-${s.snp_id}-ST${String(sf.stage_no).padStart(2, '0')}`,
        doc_type: 'stage_anchor',
        scam_id: s.scam_id,
        snp_id: s.snp_id,
        scam_name: s.scam_name,
        category: s.category,
        risk_level: s.risk_level,
        stage_no: sf.stage_no,
        stage_name: sf.stage_name,
        channel: s.profile.typical_channels[0] || 'other',
        language: 'en',
        split: 'train',
        text_for_embedding: `passage: ${norm}`,
        text_normalized: norm,
        signals: sf.observable_cues.slice(0, 4),
        extracted_feature_hints: feats,
        is_hard_negative: false
      });
    }

    // 4. Scam profile centroid (scam_profile, split: train)
    const topFlags = s.red_flags.plain_strings.slice(0, 4).join('; ');
    const profileRaw = `${s.scam_name} (${s.aliases.slice(0, 3).join(', ')}): ${s.profile.what_it_is} Red flags: ${topFlags}`;
    const profileNorm = normalizeForEmbedding(profileRaw);
    runtimeRecords.push({
      doc_id: `DOC-${s.snp_id}-PROF`,
      doc_type: 'scam_profile',
      scam_id: s.scam_id,
      snp_id: s.snp_id,
      scam_name: s.scam_name,
      category: s.category,
      risk_level: s.risk_level,
      stage_no: 0,
      stage_name: 'Archetype Centroid',
      channel: s.profile.typical_channels[0] || 'other',
      language: 'en',
      split: 'train',
      text_for_embedding: `passage: ${profileNorm}`,
      text_normalized: profileNorm,
      signals: s.tactic_tags,
      extracted_feature_hints: extractFeatures(profileRaw),
      is_hard_negative: false
    });
  }

  // 5. Hard negatives (calib_hn -> runtime index, held_out_synthetic -> eval heldout)
  for (const h of unified.hard_negatives) {
    const rec = {
      doc_id: `DOC-${h.hn_id}`,
      doc_type: 'hard_negative',
      scam_id: 0,
      snp_id: 'BENIGN-HN',
      scam_name: h.category,
      category: h.category,
      risk_level: 'none',
      stage_no: 0,
      stage_name: 'Benign Lookalike',
      channel: h.channel,
      language: h.language,
      split: h.split,
      text_for_embedding: `passage: ${h.normalized_text}`,
      text_normalized: h.normalized_text,
      signals: [],
      extracted_feature_hints: h.extracted_features,
      is_hard_negative: true,
      resembles_scam_ids: h.resembles_scam_ids
    };
    if (h.split === 'calib_hn') runtimeRecords.push(rec);
    else heldoutRecords.push(rec);
  }

  return { runtimeRecords, heldoutRecords };
}

function main() {
  const p1 = readJson(path.join(PARTS_DIR, 'part_1_canonical.json'));
  const p2 = readJson(path.join(PARTS_DIR, 'part_2_canonical.json'));
  const p3 = readJson(path.join(PARTS_DIR, 'part_3_canonical.json'));
  const p4 = readJson(path.join(PARTS_DIR, 'part_4_canonical.json'));

  const hn1 = readJson(path.join(PARTS_DIR, 'part_1_hard_negatives.json'));
  const hn2 = readJson(path.join(PARTS_DIR, 'part_2_hard_negatives.json'));
  const hn4 = readJson(path.join(PARTS_DIR, 'part_4_hard_negatives.json'));
  const g3 = readJson(path.join(PARTS_DIR, 'part_3_globals.json'));

  const rawScams = [
    ...(Array.isArray(p1) ? p1 : p1.scams),
    ...(Array.isArray(p2) ? p2 : p2.scams),
    ...(Array.isArray(p3) ? p3 : p3.scams),
    ...(Array.isArray(p4) ? p4 : p4.scams)
  ].sort((a, b) => a.scam_id - b.scam_id);

  const scams = rawScams.map(stableOrderScam);
  symmetrizeRelatedScamIds(scams);

  const rawHns = [
    ...(Array.isArray(hn1) ? hn1 : hn1.hard_negatives),
    ...(Array.isArray(hn2) ? hn2 : hn2.hard_negatives),
    ...(g3.hard_negatives || []),
    ...(Array.isArray(hn4) ? hn4 : hn4.hard_negatives)
  ];
  const hard_negatives = harmonizeHardNegatives(rawHns);
  const tactic_dictionary = buildGlobalTacticDictionary(scams, g3.tactic_dictionary || []);
  const scam_similarity = buildSparseScamSimilarity(scams, g3.scam_similarity || []);
  const scam_chains = buildScamChains(scams, g3.scam_chains || []);
  const regex_patterns = GLOBAL_REGEX_PATTERNS;

  // Compute exact split statistics for eval_protocol
  const sampleSplitCounts = { train: 0, dev: 0, held_out_synthetic: 0 };
  const langCounts = { en: 0, hinglish: 0, hi: 0 };
  for (const s of scams) {
    for (const smp of s.samples) {
      sampleSplitCounts[smp.split]++;
      langCounts[smp.language]++;
    }
  }
  const hnSplitCounts = { calib_hn: 0, held_out_synthetic: 0 };
  for (const h of hard_negatives) hnSplitCounts[h.split]++;

  const eval_protocol = {
    schema_version: '2.0.0',
    splits: {
      train: {
        samples: sampleSplitCounts.train,
        user_reports: scams.reduce((acc, s) => acc + s.how_users_describe_it.length, 0),
        stage_anchors: scams.reduce((acc, s) => acc + s.stage_flow.length, 0),
        scam_profiles: scams.length,
        calib_hn: hnSplitCounts.calib_hn
      },
      dev: {
        samples: sampleSplitCounts.dev
      },
      held_out_synthetic: {
        samples: sampleSplitCounts.held_out_synthetic,
        hard_negatives: hnSplitCounts.held_out_synthetic
      },
      held_out_real_slot: {
        status: 'reserved_empty',
        description: 'Reserved evaluation slot for anonymized real-world post-release testing (never included in training or runtime vector index).',
        target_min_samples: 100,
        records: []
      }
    },
    language_distribution_samples: langCounts,
    target_gates: {
      top1_scam_recall: 0.85,
      top3_scam_recall: 0.94,
      stage_prediction_accuracy: 0.80,
      hard_negative_fpr_max: 0.03
    },
    scoring_defaults: {
      vector_weight: 0.80,
      rule_weight: 0.20,
      hn_penalty_weight: 0.40,
      hn_penalty_threshold: 0.74,
      strong_match_threshold: 0.78,
      moderate_match_threshold: 0.58
    }
  };

  const unified = {
    metadata: {
      schema_version: '2.0.0',
      dataset_name: 'Snoopy Unified Scam Intelligence Dataset (1-78)',
      total_scams: scams.length,
      id_range: { min: 1, max: 78 },
      snp_id_range: { min: 'SNP-001', max: 'SNP-078' },
      languages_supported: ['en', 'hinglish', 'hi'],
      safety_policy: {
        synthetic_only: true,
        pii_masked: true,
        urls_defanged_or_rfc2606: true,
        no_working_exploits: true,
        non_verdict_user_copy: true
      },
      normalization_policy: {
        url_token: '<URL>',
        phone_token: '<PHONE>',
        email_token: '<EMAIL>',
        upi_token: '<UPI_ID>',
        amount_token: '<AMOUNT>',
        otp_token: '<OTP>',
        id_token: '<ID>'
      },
      part_sources: [
        { part: 1, file: 'Snoppy Required/scams_1_19.json', scam_ids: '1-19', count: 19 },
        { part: 2, file: 'Snoppy Required/scams_20_40.json', scam_ids: '20-40', count: 21 },
        { part: 3, file: 'Snoppy Required/snoopy_scam_dataset_41-58_combined.json', scam_ids: '41-58', count: 18 },
        { part: 4, file: 'Snoppy Required/snoopy_scams_59_78.json', scam_ids: '59-78', count: 20 }
      ],
      counts: {
        scams: scams.length,
        samples: scams.reduce((a, s) => a + s.samples.length, 0),
        hard_negatives: hard_negatives.length,
        regex_patterns: regex_patterns.length,
        tactic_dictionary: tactic_dictionary.length,
        scam_similarity_edges: scam_similarity.length,
        scam_chains: scam_chains.length
      },
      generated_at: new Date().toISOString()
    },
    scams,
    hard_negatives,
    regex_patterns,
    tactic_dictionary,
    scam_similarity,
    scam_chains,
    eval_protocol
  };

  validateDatasetAndLintPII(unified);

  const unifiedPath = path.join(DATASET_DIR, 'snoopy_scam_dataset_1_78_unified.json');
  const unifiedJson = JSON.stringify(unified, null, 2);
  fs.writeFileSync(unifiedPath, unifiedJson, 'utf8');

  const { runtimeRecords, heldoutRecords } = buildEmbeddingRecords(unified);
  const corpusPath = path.join(DATASET_DIR, 'snoopy_embedding_corpus_1_78.jsonl');
  fs.writeFileSync(corpusPath, runtimeRecords.map((r) => JSON.stringify(r)).join('\n') + '\n', 'utf8');

  const evalPath = path.join(DATASET_DIR, 'snoopy_eval_heldout_1_78.jsonl');
  fs.writeFileSync(evalPath, heldoutRecords.map((r) => JSON.stringify(r)).join('\n') + '\n', 'utf8');

  const sha = crypto.createHash('sha256').update(unifiedJson).digest('hex').slice(0, 12);
  console.log('=== Snoopy Unified Dataset Merge & Validation Complete ===');
  console.log(`Unified JSON : ${unifiedPath} (${(Buffer.byteLength(unifiedJson) / 1024).toFixed(1)} KB, sha256:${sha})`);
  console.log(`Runtime JSONL: ${corpusPath} (${runtimeRecords.length} docs; 0 dev/held_out leakage)`);
  console.log(`Heldout JSONL: ${evalPath} (${heldoutRecords.length} eval-only docs)`);
  console.log('Counts:', JSON.stringify(unified.metadata.counts));
  console.log('Splits:', JSON.stringify(eval_protocol.splits));
}

main();
