/**
 * Curated Part 4 Canonical Enrichments & Multilingual Samples for Scams 69–78 (SNP-069..SNP-078).
 * 100% synthetic, defanged URLs (hxxps://...[.]...), masked phones (98xxxxxx12), calm non-verdict copy.
 */

export const DATA_69_78 = {
  'SNP-069': {
    category: 'infostealer_cookie_theft',
    taxonomy_v2: {
      domain: 'malware_remote',
      vector: 'app_install',
      fraud_type: 'infostealer_session_hijack',
      impersonated_entity_type: 'none'
    },
    severity_v2: {
      financial_impact: 'critical',
      identity_risk: 'critical',
      urgency_pressure: 'high',
      target_vulnerability: ['gamers', 'creators', 'crypto_users', 'desktop_browser_users']
    },
    closest_confusable_scam_ids: [68, 59, 64, 66],
    likely_next_scam_ids: [59],
    keywords_extra: {
      en: ['infostealer malware', 'session cookie theft', 'stolen browser session', 'bypass mfa cookie', 'sign out all sessions'],
      hinglish: ['cookies chori ho gayi', 'password badalne par bhi login', 'naye device se login bina otp', 'crack chalane ke baad hack', 'sabhi device se logout karo'],
      hi: ['इन्फोस्टीलर मैलवेयर', 'सेशन कुकी चोरी', 'बिना ओटीपी लॉगिन', 'ब्राउज़र पासवर्ड गायब', 'सभी डिवाइस से साइन आउट करें', 'फॉरवर्डिंग नियम']
    },
    how_users_describe_it: [
      { lang: 'en', text: 'After running a free tool or mod crack, someone logged into my accounts from another country without triggering any OTP or MFA prompt, and changing my password alone did not kick them out.' },
      { lang: 'hinglish', text: 'Free crack ya game mod chalane ke baad bina OTP ke doosre desh se login ho gaya, aur password badalne ke baad bhi hacker mere account me active tha.' },
      { lang: 'hi', text: 'एक मुफ्त सॉफ्टवेयर या गेम क्रैक चलाने के बाद मेरे सभी खातों से बिना ओटीपी के अनजान लॉगिन होने लगे और पासवर्ड बदलने के बाद भी वे लॉगिन बने रहे।' }
    ],
    user_warning_text: {
      en: 'This matches an infostealer or session-cookie theft pattern. When session cookies are stolen, changing your password alone may not end an active attacker session. Sign out of all devices across every account—starting with your primary email—and scan or clean the infected computer from a separate trusted device.',
      hinglish: 'Yeh infostealer ya session-cookie theft pattern jaisa lag raha hai. Jab browser cookies chori hoti hain to sirf password badalne se purana session band nahi hota. Sabse pehle apne main email aur baaki accounts me "Sign out of all devices" karein aur alag safe device se passwords badlein.',
      hi: 'यह इन्फोस्टीलर या सेशन-कुकी चोरी के पैटर्न जैसा प्रतीत होता है। कुकी चोरी होने पर केवल पासवर्ड बदलने से हमलावर का लॉगिन बंद नहीं होता। सबसे पहले अपने मुख्य ईमेल सहित सभी खातों में "सभी डिवाइस से साइन आउट" करें और किसी सुरक्षित डिवाइस से पासवर्ड बदलें।'
    },
    stage_enrichments: [
      { stage_name: 'Trojanised Download Delivery', example_phrase: 'Free pre-activated mod/crack ZIP (Password: 2026) telling you to turn off Defender.', user_intervention: 'Avoid cracked tools, game cheats, and unverified browser extensions.', escalation_risk: 'medium', matched_flag_ids: ['RF-69-04', 'RF-69-07'] },
      { stage_name: 'Browser Profile Harvesting', example_phrase: 'Stealer extracts saved browser passwords, session cookies, and autofill data within seconds.', user_intervention: 'Never store critical recovery keys or unencrypted wallet seeds in browser profiles.', escalation_risk: 'high', matched_flag_ids: ['RF-69-03'] },
      { stage_name: 'Silent Log Exfiltration', example_phrase: 'Stolen archive uploaded to attacker bot; antivirus exclusion hides activity.', user_intervention: 'Disconnect the infected PC from Wi-Fi immediately if suspected.', escalation_risk: 'critical', matched_flag_ids: ['RF-69-07'] },
      { stage_name: 'Session-Cookie Replay', example_phrase: 'Attacker logs in from Amsterdam without OTP prompt; user gets logged out or alerts stop arriving.', user_intervention: 'Use "Sign out of all devices" on email first, then social and financial accounts.', escalation_risk: 'critical', matched_flag_ids: ['RF-69-01', 'RF-69-02', 'RF-69-06'] },
      { stage_name: 'Account Drain & Mass Abuse', example_phrase: 'Mass phishing messages sent to contacts and forwarding rules set to external addresses.', user_intervention: 'Delete unknown mail-forwarding rules, revoke OAuth apps, and warn contacts.', escalation_risk: 'critical', matched_flag_ids: ['RF-69-05', 'RF-69-06'] }
    ],
    existing_example_meta: {
      'EX-69-01': { stage_no: 1, source_type: 'scammer_message', likely_next_step: 'Running the patch harvests all browser cookies and saved passwords in seconds.', recommended_intervention: 'Do not disable Windows Defender or extract pre-activated cracks.' },
      'EX-69-02': { stage_no: 4, source_type: 'scammer_message', likely_next_step: 'Attacker replays your stolen session cookie to lock you out or abuse the account.', recommended_intervention: 'Immediately sign out of all active sessions, check forwarding rules, and change passwords from a clean phone.' },
      'EX-69-03': { stage_no: 4, source_type: 'scammer_message', likely_next_step: 'Because cookies bypass MFA prompts, the attacker stays signed in silently.', recommended_intervention: 'Revoke all trusted sessions/devices immediately; do not assume MFA stopped them.' }
    },
    extra_samples: [
      { stage_no: 1, source_type: 'scammer_message', channel: 'telegram', language: 'hinglish', text: 'Valorant Mod Menu + Free Nitro Generator 2026! Download karo hxxps://game-modz[.]example/cheat.zip (Password: 2026) — Defender off kar lena warna false alert dega.', signals: ['RF-69-04', 'RF-69-07'], likely_next_step: 'Infostealer reads Chrome/Edge cookies, Discord tokens, and saved logins.', recommended_intervention: 'Never download game cheats or disable antivirus; keep Defender active.' },
      { stage_no: 2, source_type: 'scammer_message', channel: 'browser_popup', language: 'en', text: 'Browser warning: Your saved Chrome password manager entries appear missing or altered, and an unknown startup extension appeared after running an installer.', signals: ['RF-69-03', 'RF-69-04'], likely_next_step: 'Stolen vault entries and cookies are uploaded to attacker logs.', recommended_intervention: 'Remove unknown extensions, disconnect PC, and rotate passwords from a clean phone.' },
      { stage_no: 3, source_type: 'scammer_message', channel: 'fake_website', language: 'hi', text: 'संदिग्ध गतिविधि: आपके कंप्यूटर पर एंटीवायरस एक्सक्लूज़न जोड़ा गया और ब्राउज़र प्रोफाइल की कुकीज़ अनजान सर्वर पर भेजी गईं।', signals: ['RF-69-07'], likely_next_step: 'Attacker replays active sessions without needing OTP.', recommended_intervention: 'Disconnect from internet immediately and revoke all active sessions from another device.' },
      { stage_no: 4, source_type: 'scammer_message', channel: 'email', language: 'hinglish', text: 'Security alert: Aapke Gmail me naya forwarding rule add hua hai aur aapko kisi bhi account ke security alerts aane band ho gaye hain, jabki aap sab jagah se logout ho rahe ho.', signals: ['RF-69-02', 'RF-69-06'], likely_next_step: 'Attacker hides reset alerts while draining linked accounts.', recommended_intervention: 'Check Gmail Filters/Forwarding immediately and sign out of all sessions on every account.' },
      { stage_no: 5, source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', text: 'चेतावनी: आपके ईमेल और सोशल अकाउंट से आपके सभी संपर्कों को अपने आप रीसेट लिंक और फर्जी संदेश भेजे जा रहे हैं।', signals: ['RF-69-05'], likely_next_step: 'Contacts fall for secondary phishing sent from your trusted account.', recommended_intervention: 'Sign out of all devices, remove unknown OAuth apps/forwarding rules, and warn contacts.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hinglish', text: 'Maine ek free editing tool ka crack chalaya tha, uske baad mere Chrome ke saved passwords gayab ho gaye aur password change karne ke baad bhi hacker mere YouTube/Gmail me login raha.', signals: ['RF-69-01', 'RF-69-03', 'RF-69-07'], likely_next_step: 'Persistent session replay until all tokens/sessions are revoked.', recommended_intervention: 'Click "Sign out of all devices" starting with Gmail, wipe/scan the PC, and rotate all passwords from a clean phone.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hi', text: 'मेरे सभी खातों से एक साथ लॉगआउट हो गया और दोस्तों को मेरे नाम से फर्जी लिंक भेजे गए, जबकि मुझे कोई ओटीपी नहीं आया था।', signals: ['RF-69-02', 'RF-69-05', 'RF-69-06'], likely_next_step: 'Resale of stolen session logs and further account compromise.', recommended_intervention: 'Revoke all active sessions across email and social accounts, remove forwarding rules, and run an offline scan.' }
    ],
    hn_meta: {
      'HN-69-01': { language: 'en', channel: 'browser_popup', category: 'device_software_alert', cues: ['local browser tab-restore behavior', 'no unknown device or location'] },
      'HN-69-02': { language: 'en', channel: 'email', category: 'account_security', cues: ['provider proactively blocked unknown sign-in', 'directs to check in settings'] },
      'HN-69-03': { language: 'en', channel: 'other', category: 'device_software_alert', cues: ['expected sync after user signed into own new iPhone'] }
    },
    extra_hn: {
      language: 'hinglish',
      channel: 'email',
      category: 'account_security',
      text: 'Security update: Aapne khud sabhi devices se sign out kiya aur naya passkey add kiya hai. Agar yeh aap the to koi aur action lene ki zaroorat nahi.',
      why_benign: 'Expected confirmation of user-initiated session sign-out and passkey setup with no suspicious links.',
      distinguishing_cues: ['user-initiated security action', 'no external phishing link', 'no action demanded']
    }
  },

  'SNP-070': {
    category: 'juice_jacking_usb_exposure',
    taxonomy_v2: {
      domain: 'malware_remote',
      vector: 'app_install',
      fraud_type: 'juice_jacking_usb_data_theft',
      impersonated_entity_type: 'none'
    },
    severity_v2: {
      financial_impact: 'low',
      identity_risk: 'medium',
      urgency_pressure: 'low',
      target_vulnerability: ['airport_rail_travellers', 'cafe_visitors', 'ride_share_passengers']
    },
    closest_confusable_scam_ids: [68, 63, 69],
    likely_next_scam_ids: [63, 68, 69],
    extra_red_flags: [
      {
        id: 'RF-70-06',
        signal: 'Device is left unlocked with the screen awake while connected to an unattended public charging kiosk or shared vehicle cable.',
        type: 'behavioral',
        weight: 2,
        note: 'Keeping the phone locked blocks most USB data enumeration on modern OS versions.'
      },
      {
        id: 'RF-70-07',
        signal: 'A public charging cable feels unusually bulky near the connector or prompts unexpected accessory/Wi-Fi pairing.',
        type: 'technical',
        weight: 2,
        note: 'Active implant cables may contain microcontrollers near the USB plug.'
      }
    ],
    extra_variants: [
      {
        id: 'V70-A',
        name: 'Tampered public USB kiosk port',
        summary: 'A wall-mounted airport, railway, or café USB port hides a host board that attempts data enumeration or ADB debugging when plugged in.',
        tell: 'Phone shows "Trust This Computer?" or "Allow USB debugging?" instead of simply charging.'
      },
      {
        id: 'V70-B',
        name: 'Active malicious charging cable',
        summary: 'A left-behind or shared charging cable houses a tiny chip in the plug head that acts as a keyboard or requests data trust.',
        tell: 'Bulky connector housing or unexpected keyboard/network accessory prompt on screen.'
      }
    ],
    extra_boundaries_includes: [
      'Public USB-A/USB-C charging kiosks, rental power stations, or unknown cables requesting data trust, file transfer, or USB debugging.',
      'Unexpected accessory or HID keyboard enumeration triggered while only attempting to charge a phone.'
    ],
    extra_boundaries_excludes: [
      'Plugging your own personal wall adapter into a standard AC electrical outlet.',
      'Connecting your phone to your own personal laptop or car CarPlay/Android Auto.'
    ],
    keywords_extra: {
      en: ['juice jacking', 'public usb charging', 'trust this computer prompt', 'usb data blocker', 'charge only cable', 'file transfer prompt', 'airport charging port', 'malicious cable'],
      hinglish: ['public usb charger', 'trust this computer likha aaya', 'photos access maang raha hai', 'usb debugging allow', 'airport charging point', 'charge only cable'],
      hi: ['पब्लिक यूएसबी चार्जर', 'ट्रस्ट दिस कंप्यूटर', 'डेटा एक्सेस की अनुमति', 'यूएसबी डिबगिंग', 'फ़ाइल ट्रांसफर अनुरोध', 'चार्जिंग स्टेशन सुरक्षा', 'फोटो और मीडिया एक्सेस']
    },
    how_users_describe_it: [
      { lang: 'en', text: 'I plugged my phone into a free public USB port at an airport or café and a popup asked "Trust This Computer?" or "Allow access to photos and USB debugging".' },
      { lang: 'hinglish', text: 'Railway station ya airport ke public USB port par phone charge lagaya to screen par "Allow access to device data" aur "Trust This Computer" ka popup aa gaya.' },
      { lang: 'hi', text: 'एयरपोर्ट या रेलवे स्टेशन के सार्वजनिक यूएसबी चार्जर में फोन लगाने पर चार्जिंग के बजाय फोटो और डेटा एक्सेस या "ट्रस्ट दिस कंप्यूटर" का संदेश दिखाई दिया।' }
    ],
    user_warning_text: {
      en: 'A charger should never need access to your photos, files, or USB debugging. You can safely tap "Don\'t Trust" or "Deny"—your phone will still charge without data access. When travelling, prefer an AC wall socket with your own adapter or use a charge-only cable.',
      hinglish: 'Kisi bhi charger ko aapki photos, files ya USB debugging ki permission nahi chahiye hoti. Aap "Don\'t Trust" ya "Cancel" par tap kar sakte hain—phone bina data access ke bhi charge hota rahega. Safar me apna adapter ya charge-only cable use karna sabse safe hai.',
      hi: 'किसी भी चार्जर को आपकी फोटो, फाइल या यूएसबी डिबगिंग तक पहुंच की आवश्यकता नहीं होती। आप बेझिझक "Don\'t Trust" या "अस्वीकार करें" चुन सकते हैं—आपका फोन बिना डेटा एक्सेस के भी चार्ज होता रहेगा। यात्रा के दौरान अपना एडाप्टर इस्तेमाल करना सुरक्षित है।'
    },
    stage_enrichments: [
      { stage_name: 'Public Port or Cable Connection', example_phrase: 'User plugs unlocked phone into a modified airport/cab USB cable with bulky connector.', user_intervention: 'Prefer an AC wall socket with your own adapter, a personal power bank, or a USB data blocker.', escalation_risk: 'low', matched_flag_ids: ['RF-70-05', 'RF-70-06', 'RF-70-07'] },
      { stage_name: 'Host Data Enumeration', example_phrase: 'Port attempts MTP file-transfer, ADB debugging, or HID keyboard/network adapter pairing.', user_intervention: 'Lock your phone screen and keep USB mode set to "Charging only" / "No data transfer".', escalation_risk: 'medium', matched_flag_ids: ['RF-70-02', 'RF-70-03'] },
      { stage_name: 'Trust or Debugging Prompt', example_phrase: 'Screen asks "Trust This Computer?" or "Allow USB debugging from RSA key 4F:2A...?"', user_intervention: 'Always tap "Don\'t Trust" / "Cancel" / "Deny"; never enable USB debugging for charging.', escalation_risk: 'high', matched_flag_ids: ['RF-70-01', 'RF-70-04'] },
      { stage_name: 'Data Exposure or Sideload', example_phrase: 'If trusted while unlocked, photos/backups may be read or a debugging app pushed.', user_intervention: 'Unplug immediately, disable USB debugging, revoke trusted computers, and inspect installed apps.', escalation_risk: 'high', matched_flag_ids: ['RF-70-02', 'RF-70-04'] }
    ],
    existing_example_meta: {
      'EX-70-01': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'Tapping Trust grants the connected kiosk computer full file and backup access.', recommended_intervention: 'Tap "Don\'t Trust" immediately and unplug from the public USB data port.' },
      'EX-70-02': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'Allowing media access lets the host copy personal photos and documents.', recommended_intervention: 'Select "Deny" or "Charge only"; use your own wall adapter instead.' },
      'EX-70-03': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'Approving USB debugging lets an attacker run ADB commands or sideload spyware.', recommended_intervention: 'Tap "Cancel" and turn off USB Debugging in Developer Options.' }
    },
    extra_samples: [
      { stage_no: 1, source_type: 'scammer_message', channel: 'other', language: 'hinglish', text: 'Airport lounge ke free USB kiosk par port thoda loose aur alag adapter laga dikh raha hai, aur saath me rakhi cable ka plug kaafi mota lag raha hai.', signals: ['RF-70-05', 'RF-70-06', 'RF-70-07'], likely_next_step: 'Connecting an unlocked phone triggers hidden host data enumeration.', recommended_intervention: 'Do not use loose or modified public USB ports; plug your own charger into a wall AC outlet.' },
      { stage_no: 2, source_type: 'scammer_message', channel: 'phone_settings', language: 'en', text: 'System notice: External USB Hardware Keyboard / Ethernet Adapter connected while charging at public station. Switching USB mode to File Transfer (MTP).', signals: ['RF-70-02', 'RF-70-03'], likely_next_step: 'Simulated keyboard accessory may inject commands or request storage trust.', recommended_intervention: 'Unplug the cable immediately and inspect connected accessories.' },
      { stage_no: 3, source_type: 'scammer_message', channel: 'phone_settings', language: 'hinglish', text: 'Phone screen popup: "Allow access to phone data?" Public charging stand se connect karte hi yeh prompt aaya hai, jabki mujhe sirf battery charge karni hai.', signals: ['RF-70-01', 'RF-70-02'], likely_next_step: 'Accepting allows data reading while charging.', recommended_intervention: 'Tap Deny / No data transfer—charging continues safely without granting data access.' },
      { stage_no: 3, source_type: 'scammer_message', channel: 'phone_settings', language: 'hi', text: 'स्क्रीन अलर्ट: क्या आप इस कंप्यूटर पर भरोसा करते हैं? (Trust This Computer?) यदि आप इसे चुनते हैं, तो आपकी फोटो, सेटिंग्स और डेटा इस पब्लिक चार्जिंग पोर्ट के लिए उपलब्ध हो जाएंगे।', signals: ['RF-70-01', 'RF-70-04'], likely_next_step: 'Host gains file-system or backup read access.', recommended_intervention: 'हमेशा "Don\'t Trust" चुनें और संभव हो तो अपना खुद का पावर बैंक या वॉल चार्जर उपयोग करें।' },
      { stage_no: 4, source_type: 'scammer_message', channel: 'phone_settings', language: 'hi', text: 'डिवाइस सूचना: अनलॉक फोन को कैब के यूएसबी केबल से जोड़ने के बाद एक अनजान कीबोर्ड एक्सेसरी और नई एपीके इंस्टॉल होने का प्रयास दिखा।', signals: ['RF-70-03', 'RF-70-04', 'RF-70-06'], likely_next_step: 'Potential unauthorized file copy or app sideloading if USB debugging was on.', recommended_intervention: 'Unplug immediately, turn off USB Debugging in Developer Options, and check recently installed apps.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'en', text: 'While charging at a railway waiting hall USB socket, my unlocked phone kept popping up "Allow USB debugging" and showing an unknown USB keyboard connected.', signals: ['RF-70-03', 'RF-70-04', 'RF-70-06'], likely_next_step: 'Data exposure if debugging was approved.', recommended_intervention: 'Disconnect right away, disable Developer Options / USB debugging, and check apps and privacy permissions.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hinglish', text: 'Cafe ki free USB cable lagane par "Trust This Computer" aur photo access popup aaya aur cable ka connector kaafi heavy aur mota tha.', signals: ['RF-70-01', 'RF-70-07'], likely_next_step: 'If tapped Trust, photos/backups could be accessed.', recommended_intervention: 'Tap Don\'t Trust, unplug, and use your own adapter or a USB data blocker.' }
    ],
    hn_meta: {
      'HN-70-01': { language: 'en', channel: 'phone_settings', category: 'device_software_alert', cues: ['user-owned personal laptop', 'expected trust prompt acting as protection'] },
      'HN-70-02': { language: 'en', channel: 'phone_settings', category: 'device_software_alert', cues: ['user-owned car CarPlay pairing', 'expected connection'] },
      'HN-70-03': { language: 'en', channel: 'phone_settings', category: 'device_software_alert', cues: ['power-only bank connection', 'no data prompt'] }
    },
    extra_hn: {
      language: 'hi',
      channel: 'phone_settings',
      category: 'device_software_alert',
      text: 'डिवाइस सूचना: केवल चार्जिंग मोड सक्रिय है। डेटा ट्रांसफर बंद है। आप अपने निजी वॉल एडाप्टर से सुरक्षित रूप से चार्ज कर रहे हैं।',
      why_benign: 'Explicit charge-only status on a personal adapter with data transfer disabled.',
      distinguishing_cues: ['data transfer disabled', 'personal wall adapter', 'no Trust or debugging prompt']
    }
  },

  'SNP-071': {
    category: 'telecom_sim_swap',
    taxonomy_v2: {
      domain: 'telecom_utility',
      vector: 'sms',
      fraud_type: 'sim_swap_port_out',
      impersonated_entity_type: 'telecom'
    },
    severity_v2: {
      financial_impact: 'critical',
      identity_risk: 'critical',
      urgency_pressure: 'critical',
      target_vulnerability: ['business_owners', 'bank_sms_otp_users', 'elderly_telecom_users']
    },
    closest_confusable_scam_ids: [59, 60, 73, 69],
    likely_next_scam_ids: [59],
    keywords_extra: {
      en: ['sim swap fraud', 'no service suddenly', 'sim not provisioned', 'esim qr scam', '20 digit sim number'],
      hinglish: ['network achanak chala gaya', 'sim band ho jayega', 'esim qr scan karo', 'port out sms aaya', 'otp aana band ho gaya'],
      hi: ['सिम स्वैप धोखाधड़ी', 'नेटवर्क अचानक गायब', 'सिम बंद हो जाएगा', 'ई-सिम क्यूआर कोड', 'पोर्ट आउट संदेश', 'ओटीपी मिलना बंद']
    },
    how_users_describe_it: [
      { lang: 'en', text: 'My phone suddenly lost mobile signal showing "SIM not provisioned" after I got an unexpected SIM replacement/port SMS or someone asked me to scan an eSIM QR code.' },
      { lang: 'hinglish', text: 'Pehle telecom company se call aaya ki 5G eSIM update ke liye QR scan karo ya OTP do, aur phir achanak mere phone me "No Service" ho gaya aur accounts reset hone lage.' },
      { lang: 'hi', text: 'मेरे फोन का नेटवर्क अचानक गायब हो गया और "सिम नॉट प्रोविजन्ड" दिखने लगा, जिसके कुछ ही मिनटों में मेरे ईमेल और बैंक खातों के पासवर्ड रीसेट होने के अलर्ट आए।' }
    ],
    user_warning_text: {
      en: 'Sudden loss of mobile signal—or an unexpected SIM replacement, eSIM, or port-out message—can mean your number is being moved to another SIM. Call your mobile operator immediately from another phone to freeze the number, and secure your primary email account right away because it controls recovery for other accounts.',
      hinglish: 'Achanak mobile network chala jaana ya bina request kiye SIM replacement/eSIM/port-out ka SMS aana SIM-swap ka sanket ho sakta hai. Turant kisi doosre phone se apne telecom operator ko call karke number freeze karwayein aur sabse pehle apna primary email account secure karein.',
      hi: 'अचानक मोबाइल नेटवर्क चला जाना या बिना अनुरोध के सिम बदलने व पोर्ट होने का संदेश आना सिम-स्वैप का संकेत हो सकता है। तुरंत किसी दूसरे फोन से अपने टेलीकॉम ऑपरेटर को कॉल करके नंबर फ्रीज कराएं और सबसे पहले अपने मुख्य ईमेल खाते को सुरक्षित करें।'
    },
    stage_enrichments: [
      { stage_name: 'Identity & Telecom Reconnaissance', example_phrase: 'Attacker gathers Aadhaar/PAN, DOB, and mobile number from prior leak or fake KYC.', user_intervention: 'Protect KYC documents and set a telecom account PIN/port-out lock where supported.', escalation_risk: 'medium', matched_flag_ids: ['RF-71-03'] },
      { stage_name: 'Fraudulent SIM / eSIM Request', example_phrase: 'Caller asks for 20-digit SIM number, OTP, or sends an unsolicited eSIM QR code over WhatsApp.', user_intervention: 'Never share SIM serial numbers, OTPs, or scan unsolicited eSIM QR codes.', escalation_risk: 'high', matched_flag_ids: ['RF-71-02', 'RF-71-03', 'RF-71-06'] },
      { stage_name: 'SIM Activation & Signal Loss', example_phrase: 'Phone abruptly shows "SIM not provisioned" / "No Service" and stops receiving SMS OTPs.', user_intervention: 'If signal drops unexpectedly, immediately call operator (198) from a second phone to freeze the SIM.', escalation_risk: 'critical', matched_flag_ids: ['RF-71-01', 'RF-71-04'] },
      { stage_name: 'SMS OTP Recovery Abuse', example_phrase: 'Multiple password-reset emails arrive while victim has no cellular signal.', user_intervention: 'Switch critical accounts from SMS OTP to an authenticator app or passkey; secure primary email first.', escalation_risk: 'critical', matched_flag_ids: ['RF-71-04', 'RF-71-05'] },
      { stage_name: 'Multi-Account Takeover', example_phrase: 'Email, social, and payment accounts compromised via intercepted SMS codes.', user_intervention: 'Notify bank fraud desk, call 1930 if money is affected, and file a report at cybercrime.gov.in.', escalation_risk: 'critical', matched_flag_ids: ['RF-71-05'] }
    ],
    existing_example_meta: {
      'EX-71-01': { stage_no: 2, source_type: 'scammer_message', likely_next_step: 'Sharing the code authorizes an eSIM or SIM replacement onto the attacker’s device.', recommended_intervention: 'Ignore the 10-digit mobile number; verify SIM status only via official operator app or 198.' },
      'EX-71-02': { stage_no: 2, source_type: 'scammer_message', likely_next_step: 'If uncancelled, your SIM will deactivate within hours and attacker receives all OTPs.', recommended_intervention: 'Call your telecom operator’s official helpline (198) from your phone or store immediately.' },
      'EX-71-03': { stage_no: 2, source_type: 'scammer_message', likely_next_step: 'Scanning the eSIM QR activates your mobile number on the fraudster’s handset.', recommended_intervention: 'Never scan eSIM QR codes received on WhatsApp or from unverified callers.' },
      'EX-71-04': { stage_no: 4, source_type: 'scammer_message', likely_next_step: 'Attacker is intercepting your SMS codes to reset passwords across accounts.', recommended_intervention: 'Immediately secure your email from a trusted Wi-Fi connection and alert your bank and operator.' }
    },
    extra_samples: [
      { stage_no: 1, source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', text: 'Sir main Airtel/Jio KYC department se bol raha hoon. 5G upgrade ke liye apne SIM ke peeche likha 20-digit SIM serial number aur ek confirmation code batayein, warna aaj service ruk jayegi.', signals: ['RF-71-03'], likely_next_step: 'Caller submits a SIM swap or eSIM migration request using the serial number and OTP.', recommended_intervention: 'Hang up immediately; telecom operators never ask for SIM serial numbers or OTPs on unsolicited calls.' },
      { stage_no: 3, source_type: 'scammer_message', channel: 'phone_settings', language: 'en', text: 'Phone status bar notice: "SIM not provisioned MM#2 / No Service" — sudden complete signal drop in a strong-coverage area while Wi-Fi works and OTPs stop arriving.', signals: ['RF-71-01', 'RF-71-04'], likely_next_step: 'Attacker is already receiving SMS OTPs on the cloned/swapped SIM.', recommended_intervention: 'Use another phone to call your telecom operator (198) and freeze the number, then check your email on Wi-Fi.' },
      { stage_no: 3, source_type: 'scammer_message', channel: 'sms', language: 'hi', text: 'टेलीकॉम अलर्ट: आपके नंबर के लिए ई-सिम परिवर्तन अनुरोध प्राप्त हुआ है। यदि यह आपने नहीं किया है, तो तुरंत रोकें या 198 पर संपर्क करें।', signals: ['RF-71-02'], likely_next_step: 'SIM activation completes within 2–4 hours if not blocked.', recommended_intervention: 'तुरंत 198 पर कॉल करें या नजदीकी टेलीकॉम स्टोर पर जाकर इस अनुरोध को रद्द कराएं।' },
      { stage_no: 4, source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', text: 'सर आपका 5जी ई-सिम सक्रिय करने के लिए यह क्यूआर कोड व्हाट्सएप पर भेजा है, इसे अभी स्कैन करें और आया हुआ 6 अंकों का ओटीपी बताएं।', signals: ['RF-71-03', 'RF-71-06'], likely_next_step: 'Scanning the QR binds your number to an attacker-controlled eSIM.', recommended_intervention: 'WhatsApp पर आए किसी भी ई-सिम क्यूआर कोड को कभी स्कैन न करें।' },
      { stage_no: 5, source_type: 'scammer_message', channel: 'email', language: 'hinglish', text: 'Alert: Aapke phone me "No Service" aane ke 10 minute ke andar Gmail, UPI aur Instagram par password reset aur naye device login ke 4 email ek saath aaye hain.', signals: ['RF-71-01', 'RF-71-05'], likely_next_step: 'Full takeover of email, social, and linked financial services.', recommended_intervention: 'Freeze your mobile number via another phone, lock bank accounts, and change email passwords over Wi-Fi.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'en', text: 'My phone suddenly showed "SIM not provisioned" at home where signal is always full. Ten minutes later on Wi-Fi I saw three password-reset emails.', signals: ['RF-71-01', 'RF-71-04', 'RF-71-05'], likely_next_step: 'Attacker using swapped SIM to take over email and banking.', recommended_intervention: 'Call your operator from another phone to block the SIM, freeze bank access, and switch accounts to authenticator apps.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hi', text: 'एक कॉलर ने सिम बंद होने का डर दिखाकर मुझसे व्हाट्सएप पर आए ई-सिम क्यूआर को स्कैन करवाया और ओटीपी पूछा, जिसके बाद मेरा नेटवर्क चला गया।', signals: ['RF-71-01', 'RF-71-03', 'RF-71-06'], likely_next_step: 'Attacker intercepts all calls and SMS OTPs.', recommended_intervention: 'दूसरों के फोन से तुरंत 198 और बैंक हेल्पलाइन 1930 पर कॉल करके नंबर व खाते फ्रीज कराएं।' }
    ],
    hn_meta: {
      'HN-71-01': { language: 'en', channel: 'sms', category: 'telecom_kyc', cues: ['user personally requested SIM replacement in store', 'expected activation notice'] },
      'HN-71-02': { language: 'en', channel: 'sms', category: 'telecom_kyc', cues: ['user-initiated MNP port request', 'standard 1900 verification flow'] },
      'HN-71-03': { language: 'en', channel: 'sms', category: 'telecom_kyc', cues: ['regional network maintenance notice', 'no SIM swap or OTP request'] }
    },
    extra_hn: {
      language: 'hi',
      channel: 'sms',
      category: 'telecom_kyc',
      text: 'आधिकारिक सूचना: आपके क्षेत्र में टावर रखरखाव के कारण आज दोपहर 2 से 4 बजे तक नेटवर्क बाधित रह सकता है। किसी केवाईसी या ओटीपी की आवश्यकता नहीं है।',
      why_benign: 'Area-wide maintenance notice explicitly stating no KYC or OTP is required.',
      distinguishing_cues: ['area-wide maintenance notice', 'no OTP or QR scan asked', 'no SIM deactivation threat']
    }
  },

  'SNP-072': {
    category: 'fake_government_scheme',
    taxonomy_v2: {
      domain: 'government_legal',
      vector: 'whatsapp',
      fraud_type: 'fake_welfare_benefit_scheme',
      impersonated_entity_type: 'govt_tax'
    },
    severity_v2: {
      financial_impact: 'high',
      identity_risk: 'critical',
      urgency_pressure: 'high',
      target_vulnerability: ['rural_citizens', 'farmers', 'students', 'women_welfare_applicants']
    },
    closest_confusable_scam_ids: [60, 4, 63, 71],
    likely_next_scam_ids: [60, 71],
    keywords_extra: {
      en: ['fake govt scheme', 'registration fee yojana', 'scholarship verify link', 'beneficiary apk', 'dbt subsidy scam'],
      hinglish: ['pm kisan kist', 'ladki bahin form', 'yojana registration fee', 'aaj last date hai', 'otp batao payment release'],
      hi: ['प्रधानमंत्री योजना लाभ', 'लाडली बहना किस्त', 'स्कॉलरशिप मंजूर', 'पंजीकरण शुल्क', 'अंतिम तिथि आज', 'सरकारी लाभ पोर्टल']
    },
    how_users_describe_it: [
      { lang: 'en', text: 'A forwarded WhatsApp message or caller promised a Rs 6,000–15,000 government subsidy or scholarship and asked for a registration fee, OTP, or APK install.' },
      { lang: 'hinglish', text: 'WhatsApp par PM Kisan ya Ladki Bahin yojana ki kist ke naam par link aaya aur Rs 199 fee aur Aadhaar-bank OTP maanga gaya.' },
      { lang: 'hi', text: 'व्हाट्सएप और फोन कॉल पर सरकारी योजना या छात्रवृत्ति के पैसे आने का झांसा देकर पंजीकरण शुल्क, आधार-बैंक विवरण और ओटीपी मांगा गया।' }
    ],
    user_warning_text: {
      en: 'This message resembles a fake government scheme pattern. Genuine government welfare schemes never charge registration fees to a personal UPI ID, never ask for your OTP over the phone, and use official .gov.in portals. Verify your beneficiary status for free on the official ministry website or at a Common Service Centre (CSC).',
      hinglish: 'Yeh message fake government scheme scam jaisa lag raha hai. Asli sarkaari yojana me personal UPI par koi registration fee nahi lagti, na hi call par OTP maanga jaata hai. Apna status sirf official .gov.in portal par ya nazdeeki CSC par free me check karein.',
      hi: 'यह संदेश नकली सरकारी योजना के पैटर्न जैसा प्रतीत होता है। कोई भी वास्तविक सरकारी योजना पंजीकरण शुल्क व्यक्तिगत यूपीआई पर नहीं लेती और न ही फोन पर ओटीपी मांगती है। अपनी पात्रता की जांच केवल आधिकारिक .gov.in वेबसाइट या नजदीकी जन सेवा केंद्र (CSC) से निःशुल्क करें।'
    },
    stage_enrichments: [
      { stage_name: 'Forwarded Scheme Announcement', example_phrase: 'PM Kisan / Scholarship / Free Laptop Yojana list released—apply before midnight today!', user_intervention: 'Check whether the scheme exists on the official ministry or state .gov.in website.', escalation_risk: 'low', matched_flag_ids: ['RF-72-05', 'RF-72-07'] },
      { stage_name: 'Lookalike Portal & Fee Collection', example_phrase: 'Submit Aadhaar, bank account, IFSC, OTP and pay Rs 199 processing fee to personal UPI.', user_intervention: 'Never enter Aadhaar/bank/OTP on non-.gov.in sites or pay personal UPI registration fees.', escalation_risk: 'high', matched_flag_ids: ['RF-72-01', 'RF-72-02', 'RF-72-03', 'RF-72-04'] },
      { stage_name: 'Beneficiary Status APK Install', example_phrase: 'Install Beneficiary-Check.apk and allow SMS access to unlock DBT payout.', user_intervention: 'Never sideload .apk files to check welfare status; official checks happen in browsers or verified apps.', escalation_risk: 'critical', matched_flag_ids: ['RF-72-06'] },
      { stage_name: 'Document & Account Abuse', example_phrase: 'Harvested Aadhaar/bank/OTP data used for SIM swap, unauthorized debits, or mule onboarding.', user_intervention: 'Call 1930 if money was lost, lock Aadhaar biometrics, and report at cybercrime.gov.in.', escalation_risk: 'critical', matched_flag_ids: ['RF-72-04'] }
    ],
    existing_example_meta: {
      'EX-72-01': { stage_no: 2, source_type: 'scammer_message', likely_next_step: 'Victim loses Rs 199 and exposes Aadhaar/bank details on the lookalike portal.', recommended_intervention: 'Check PM-KISAN status only at pmkisan.gov.in; never pay registration fees.' },
      'EX-72-02': { stage_no: 2, source_type: 'scammer_message', likely_next_step: 'Captured Aadhaar, bank account, and OTP are used to drain funds or compromise accounts.', recommended_intervention: 'Verify scholarships only on scholarships.gov.in; never enter OTPs to receive money.' },
      'EX-72-03': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'APK with SMS access steals all incoming bank and Aadhaar OTPs.', recommended_intervention: 'Do not install off-store status apps; visit your local CSC for free assistance.' },
      'EX-72-04': { stage_no: 2, source_type: 'scammer_call_script', likely_next_step: 'Sharing the OTP authorizes a bank debit or Aadhaar authentication misuse.', recommended_intervention: 'Hang up immediately; block office officials never need your SMS OTP to release benefits.' }
    },
    extra_samples: [
      { stage_no: 1, source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', text: 'बधाई हो! नई "युवा रोजगार सहायता योजना 2026" के तहत हर परिवार को 25,000 रुपये मिल रहे हैं। यह मैसेज कई बार फॉरवर्ड हो चुका है—आज अंतिम तिथि है, अभी आवेदन करें।', signals: ['RF-72-05', 'RF-72-07'], likely_next_step: 'Forwarded lure sends user to a lookalike form or UPI fee page.', recommended_intervention: 'Verify whether the scheme exists on an official .gov.in ministry portal before sharing any details.' },
      { stage_no: 2, source_type: 'scammer_message', channel: 'fake_website', language: 'en', text: 'National Rural Subsidy Portal (non-.gov.in): Your Rs 12,000 grant is ready. Pay Rs 299 verification fee to personal UPI yojana.desk@upi and enter Aadhaar + Bank IFSC.', signals: ['RF-72-01', 'RF-72-02', 'RF-72-03'], likely_next_step: 'Fee is stolen and identity/bank details are harvested for reuse.', recommended_intervention: 'Close the page; government departments never collect fees via personal UPI handles.' },
      { stage_no: 3, source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', text: 'Sir aapka PM Awas list check karne ke liye yeh hxxps://awas-list[.]example/check.apk install kar lijiye aur SMS permission allow karein, warna naam kat jayega.', signals: ['RF-72-01', 'RF-72-06'], likely_next_step: 'Malicious APK reads SMS OTPs and drains linked bank accounts.', recommended_intervention: 'Do not download .apk files from WhatsApp; check housing lists at official .gov.in sites or a CSC.' },
      { stage_no: 4, source_type: 'scammer_call_script', channel: 'phone_call', language: 'hi', text: 'मैं जिला विकास कार्यालय से बोल रहा हूँ। आपके बैंक खाते और आधार से सब्सिडी जोड़ने के लिए अभी जो ओटीपी आया है वह बताइए, नहीं तो आपका नाम सूची से हट जाएगा।', signals: ['RF-72-04'], likely_next_step: 'Caller uses OTP to drain account or misuse Aadhaar e-KYC.', recommended_intervention: 'कॉल काट दें; कोई भी सरकारी अधिकारी लाभ देने के लिए ओटीपी नहीं मांगता।' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hinglish', text: 'WhatsApp par ek forwarded PM Kisan message dekhkar maine link khola, Rs 199 personal UPI par bheje aur Aadhaar, bank detail aur OTP daal diya. Ab paise nahi aaye aur ulta account se paise kat gaye.', signals: ['RF-72-01', 'RF-72-03', 'RF-72-04', 'RF-72-05'], likely_next_step: 'Possible further unauthorised debits or identity misuse.', recommended_intervention: 'Call 1930 and your bank immediately, lock Aadhaar biometrics, and file a report at cybercrime.gov.in.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hi', text: 'किसी अनजान वेबसाइट पर सरकारी योजना का फॉर्म भरने के लिए मुझसे ऐप डाउनलोड करवाया गया और पंजीकरण शुल्क लिया गया, जो मंत्रालय की असली साइट पर मौजूद ही नहीं थी।', signals: ['RF-72-02', 'RF-72-06', 'RF-72-07'], likely_next_step: 'Data reuse for loan/identity scams.', recommended_intervention: 'Uninstall the app, call 1930 if money was lost, and check only .gov.in portals in future.' }
    ],
    hn_meta: {
      'HN-72-01': { language: 'en', channel: 'sms', category: 'government_notice', cues: ['authentic DBT credit alert', 'no link, fee, or OTP request'] },
      'HN-72-02': { language: 'en', channel: 'other', category: 'government_notice', cues: ['official district .gov.in portal', 'free beneficiary verification'] },
      'HN-72-03': { language: 'en', channel: 'other', category: 'government_notice', cues: ['official CSC receipt with application number', 'no personal UPI payment'] }
    },
    extra_hn: {
      language: 'hi',
      channel: 'sms',
      category: 'government_notice',
      text: 'DBT सूचना: पीएम-किसान योजना की किस्त Rs 2,000 आपके आधार से जुड़े बैंक खाते में जमा हो गई है। विवरण के लिए pmkisan[.]gov[.]in देखें।',
      why_benign: 'Official .gov.in confirmation of an already credited DBT payment with zero fee or OTP request.',
      distinguishing_cues: ['official .gov.in domain', 'credit notification only', 'no fee or OTP asked']
    }
  },

  'SNP-073': {
    category: 'utility_disconnection_scam',
    taxonomy_v2: {
      domain: 'telecom_utility',
      vector: 'whatsapp',
      fraud_type: 'electricity_gas_disconnection_scam',
      impersonated_entity_type: 'utility'
    },
    severity_v2: {
      financial_impact: 'high',
      identity_risk: 'high',
      urgency_pressure: 'critical',
      target_vulnerability: ['homeowners', 'tenants', 'senior_citizens', 'small_shops']
    },
    closest_confusable_scam_ids: [52, 74, 63],
    likely_next_scam_ids: [59, 63],
    keywords_extra: {
      en: ['electricity disconnected tonight', 'gas kyc update', 'meter tampering threat', 'utility scam sms'],
      hinglish: ['bijli bill overdue', 'raat 9:30 par bijli cut', 'gas connection band', 'officer mobile number', 'bill update apk'],
      hi: ['बिजली कनेक्शन कट जाएगा', 'रात 9:30 बजे बिजली बंद', 'गैस केवाईसी अधूरा', 'मीटर से छेड़छाड़', 'उपभोक्ता नंबर गलत', 'बिल भुगतान यूपीआई']
    },
    how_users_describe_it: [
      { lang: 'en', text: 'I got an SMS or WhatsApp saying my electricity or gas would be disconnected tonight at 9:30 PM unless I called a mobile number, paid to a personal UPI, or installed a KYC app.' },
      { lang: 'hinglish', text: 'Message aaya ki aaj raat 9:30 baje bijli ya gas kat jayegi, diye gaye mobile number par call karne par Rs 499 UPI ya APK app install karne bola.' },
      { lang: 'hi', text: 'एसएमएस आया कि बिल बकाया होने के कारण आज रात 9:30 बजे बिजली या गैस काट दी जाएगी और दिए गए मोबाइल नंबर पर कॉल करने पर यूपीआई से पैसे या ऐप डाउनलोड करने को कहा गया।' }
    ],
    user_warning_text: {
      en: 'This matches a utility disconnection scam pattern. Electricity and gas providers do not disconnect service within hours based on an SMS from a personal mobile number, and never ask you to install an APK or share an OTP to confirm a bill payment. Check your real bill inside your utility’s official app or on the helpline printed on your paper bill.',
      hinglish: 'Yeh message bijli ya gas disconnection scam pattern jaisa lag raha hai. Bijli aur gas companies personal mobile number se SMS bhejkar kuch ghanton me connection nahi kaat-tien, aur na hi KYC ke liye koi APK install karne ya OTP batane ko kehtien hain. Apna asli bill official app par check karein.',
      hi: 'यह संदेश बिजली या गैस कनेक्शन काटने की धमकी वाले स्कैम जैसा प्रतीत होता है। कोई भी बिजली या गैस कंपनी किसी निजी मोबाइल नंबर से मैसेज भेजकर कुछ घंटों में कनेक्शन नहीं काटती और न ही केवाईसी के लिए कोई ऐप डाउनलोड करने या ओटीपी बताने को कहती है। कृपया अपना बिल केवल आधिकारिक ऐप पर जांचें।'
    },
    stage_enrichments: [
      { stage_name: 'Late-Night Disconnection Threat', example_phrase: 'Electricity/Gas will be cut tonight at 9:30 PM; call officer on 98xxxxxx12 immediately.', user_intervention: 'Ignore mobile numbers in SMS threats; check your consumer number inside the official utility/BBPS app.', escalation_risk: 'medium', matched_flag_ids: ['RF-73-01', 'RF-73-02', 'RF-73-04', 'RF-73-06'] },
      { stage_name: 'Impostor Call or Fake Link', example_phrase: 'Caller claims your previous bill did not update and consumer ID needs urgent verification.', user_intervention: 'Hang up if the caller asks for personal UPI payment, APK install, or screen sharing.', escalation_risk: 'high', matched_flag_ids: ['RF-73-02', 'RF-73-04'] },
      { stage_name: 'UPI / APK / OTP Extraction', example_phrase: 'Send Rs 499 to personal UPI or install hxxps://gas-kyc[.]example/app.apk and share OTP.', user_intervention: 'Never pay utility bills to personal UPI IDs, never install .apk files, and never share OTPs.', escalation_risk: 'critical', matched_flag_ids: ['RF-73-03', 'RF-73-05', 'RF-73-07'] },
      { stage_name: 'Senior Officer Escalation', example_phrase: 'After paying once, a "senior meter inspector" demands Rs 8,500 more to stop a police case.', user_intervention: 'Stop paying immediately, uninstall any downloaded APK, call 1930 and your bank, and report at cybercrime.gov.in.', escalation_risk: 'critical', matched_flag_ids: ['RF-73-03', 'RF-73-07'] }
    ],
    existing_example_meta: {
      'EX-73-01': { stage_no: 1, source_type: 'scammer_message', likely_next_step: 'Calling the 10-digit mobile number connects to a scammer demanding UPI payment or AnyDesk/APK.', recommended_intervention: 'Do not call the mobile number; verify your dues directly in your electricity board app or BBPS.' },
      'EX-73-02': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'Victim loses Rs 499 and the sideloaded APK steals banking OTPs.', recommended_intervention: 'Do not pay or install the .apk; check gas KYC only through your distributor’s official portal.' },
      'EX-73-03': { stage_no: 4, source_type: 'scammer_call_script', likely_next_step: 'Paying Rs 8,500 leads to further demands or OTP harvesting for larger debits.', recommended_intervention: 'Hang up immediately; utility boards do not settle tampering complaints over personal UPI.' }
    },
    extra_samples: [
      { stage_no: 1, source_type: 'scammer_message', channel: 'sms', language: 'hi', text: 'प्रिय उपभोक्ता, आपका बिजली बिल अपडेट नहीं हुआ है। आज रात 9:30 बजे आपकी सप्लाई काट दी जाएगी। तुरंत हमारे अधिकारी को 98xxxxxx12 पर कॉल करें।', signals: ['RF-73-01', 'RF-73-02', 'RF-73-06'], likely_next_step: 'Calling the personal mobile number leads to APK or remote-access scam.', recommended_intervention: 'अनजान मोबाइल नंबर पर कॉल न करें; अपने बिजली बोर्ड के आधिकारिक ऐप या बिल पर लिखे नंबर से जांच करें।' },
      { stage_no: 2, source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', text: 'Hello sir, main MSEDCL/Discom office se bol raha hoon. Aapka consumer number 10045212 update nahi dikh raha, bhale hi bill me naam aur address alag ho—aaj line katne se bachane ke liye verify karna hoga.', signals: ['RF-73-02', 'RF-73-04'], likely_next_step: 'Caller pushes victim to install TeamViewer/APK or pay a small Rs 10–499 verification fee.', recommended_intervention: 'Notice mismatched consumer details and hang up; verify bills only in your official utility app.' },
      { stage_no: 3, source_type: 'scammer_message', channel: 'whatsapp', language: 'en', text: 'Urgent Discom Alert: Install QuickBill-Support.apk from hxxps://ebill-kyc[.]example/support.apk and pay Rs 15 to bill.desk@upi, then read back the 6-digit confirmation OTP.', signals: ['RF-73-03', 'RF-73-05', 'RF-73-07'], likely_next_step: 'Installing APK and sharing OTP drains the victim’s bank account.', recommended_intervention: 'Never install APKs, pay personal UPIs, or read back OTPs to "confirm" a bill payment.' },
      { stage_no: 4, source_type: 'scammer_call_script', channel: 'phone_call', language: 'hi', text: 'सर आपकी पहली किस्त तो आ गई लेकिन मीटर रीडिंग का केस बंद करने के लिए सीनियर अधिकारी के इस पर्सनल यूपीआई पर अभी 12,000 रुपये और भेजने होंगे, और आया हुआ ओटीपी बताइए।', signals: ['RF-73-03', 'RF-73-07'], likely_next_step: 'Repeated extortion demands until victim stops paying.', recommended_intervention: 'भुगतान तुरंत रोकें, कॉल काटें और 1930 तथा cybercrime.gov.in पर रिपोर्ट करें।' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'en', text: 'I got an SMS from a normal 10-digit number saying power would be cut at 9:30 PM. When I called, the consumer number they quoted was wrong, and they told me to install a support app and share an OTP.', signals: ['RF-73-01', 'RF-73-02', 'RF-73-04', 'RF-73-05'], likely_next_step: 'Remote access or APK OTP theft if installed.', recommended_intervention: 'Do not install the app; if already installed, switch on Airplane Mode, uninstall it, and alert your bank and 1930.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hinglish', text: 'Bijli katne ke dar se maine officer ke personal UPI par Rs 499 bhej diye aur ek link se app download kar liya, uske baad account se paise katne lage.', signals: ['RF-73-01', 'RF-73-03', 'RF-73-05'], likely_next_step: 'Ongoing unauthorized debits via stolen OTPs.', recommended_intervention: 'Uninstall the APK in Airplane Mode, freeze bank UPI immediately, and call 1930.' }
    ],
    hn_meta: {
      'HN-73-01': { language: 'en', channel: 'sms', category: 'utility_bill', cues: ['normal 15-day billing cycle', 'official BBPS/app payment channels', 'no personal mobile number'] },
      'HN-73-02': { language: 'en', channel: 'sms', category: 'utility_bill', cues: ['scheduled area maintenance notice', 'no payment or link requested'] },
      'HN-73-03': { language: 'en', channel: 'sms', category: 'utility_bill', cues: ['BBPS payment receipt only', 'no APK or OTP requested'] }
    },
    extra_hn: {
      language: 'hi',
      channel: 'sms',
      category: 'utility_bill',
      text: 'बिजली बोर्ड सूचना: आपका मासिक बिल Rs 1,450 तैयार है। देय तिथि 20 तारीख है। भुगतान केवल आधिकारिक ऐप या BBPS के माध्यम से करें।',
      why_benign: 'Standard billing cycle notice with a normal due date and official BBPS/app payment guidance without personal numbers or disconnection threats.',
      distinguishing_cues: ['normal future due date', 'official BBPS payment channel', 'no personal mobile number or APK']
    }
  },

  'SNP-074': {
    category: 'customs_gift_parcel_scam',
    taxonomy_v2: {
      domain: 'impersonation',
      vector: 'whatsapp',
      fraud_type: 'fake_customs_gift_parcel_fee',
      impersonated_entity_type: 'courier'
    },
    severity_v2: {
      financial_impact: 'high',
      identity_risk: 'medium',
      urgency_pressure: 'high',
      target_vulnerability: ['online_friends', 'matrimonial_users', 'social_media_users']
    },
    closest_confusable_scam_ids: [10, 77, 52, 8, 75],
    likely_next_scam_ids: [75],
    keywords_extra: {
      en: ['customs gift parcel', 'clearance fee upi', 'detained at airport customs', 'awb tracking fake', 'anti money laundering certificate'],
      hinglish: ['gift parcel customs me atka', 'clearance fee bhejo', 'london se gift', 'lawyer case file karega', 'kisi ko mat batana'],
      hi: ['कस्टम में पार्सल फंसा', 'गिफ्ट पार्सल शुल्क', 'क्लीयरेंस फीस', 'गिरफ्तारी की धमकी', 'विदेश से उपहार', 'ट्रैकिंग नंबर नकली']
    },
    how_users_describe_it: [
      { lang: 'en', text: 'An online friend or a "customs officer" messaged saying a luxury gift parcel sent to me is held at airport customs and demanded Rs 18,500–45,000 clearance fees via personal UPI.' },
      { lang: 'hinglish', text: 'Ek online dost ne bola London se gift bheja hai, aur phir WhatsApp par customs officer bankar Rs 18,500 clearance aur baad me lawyer fees maangi gayi.' },
      { lang: 'hi', text: 'एक ऑनलाइन परिचित ने विदेश से उपहार भेजने की बात कही और फिर कस्टम अधिकारी बनकर पार्सल छुड़ाने के नाम पर बार-बार यूपीआई से हजारों रुपये मांगे।' }
    ],
    user_warning_text: {
      en: 'This matches a fake customs or gift-parcel fee pattern. Genuine customs duty is never paid to a personal UPI ID or mobile number, and legitimate tracking numbers work on the courier’s own official website. If someone you have never met in person says a gift requires advance fees, treat the fee request as the scam.',
      hinglish: 'Yeh fake customs ya gift-parcel fee scam pattern jaisa lag raha hai. Asli customs duty kabhi kisi personal UPI ID ya mobile number par nahi li jaati, aur asli tracking number courier ki official website par dikhta hai. Kisi online dost ke bheje gift par agar achanak fees maangi jaaye to payment bilkul na karein.',
      hi: 'यह संदेश नकली कस्टम अधिकारी या गिफ्ट-पार्सल शुल्क के पैटर्न जैसा प्रतीत होता है। वास्तविक कस्टम शुल्क कभी किसी व्यक्तिगत यूपीआई आईडी या व्हाट्सएप नंबर पर नहीं लिया जाता, और असली ट्रैकिंग नंबर कूरियर की आधिकारिक वेबसाइट पर काम करता है। किसी अनजान ऑनलाइन मित्र के उपहार के लिए कोई शुल्क न भेजें।'
    },
    stage_enrichments: [
      { stage_name: 'Online Gift Promise', example_phrase: 'Friend from UK/US (never met in person, avoids live video) says a surprise luxury gift parcel is shipped.', user_intervention: 'Be skeptical when someone you have never met live offers high-value gifts or cash.', escalation_risk: 'low', matched_flag_ids: ['RF-74-04'] },
      { stage_name: 'Fake Customs Hold Notice', example_phrase: 'WhatsApp/email from "Airport Customs" claims AWB 8821-4471 is detained; demands secrecy.', user_intervention: 'Check the AWB tracking number directly on the official courier website (not a link sent by them).', escalation_risk: 'high', matched_flag_ids: ['RF-74-01', 'RF-74-02', 'RF-74-07'] },
      { stage_name: 'Initial Clearance Fee Payment', example_phrase: 'Pay Rs 18,500 duty to personal UPI customs.clearance@upi immediately.', user_intervention: 'Never pay customs fees to personal UPI handles, wallets, or random company accounts.', escalation_risk: 'critical', matched_flag_ids: ['RF-74-03'] },
      { stage_name: 'Escalating Penalties & Legal Threats', example_phrase: 'Now pay Rs 45,000 anti-money-laundering / storage / lawyer fee within 24h or face arrest.', user_intervention: 'Recognize escalating fees and arrest threats as classic advance-fee extortion; cut contact.', escalation_risk: 'critical', matched_flag_ids: ['RF-74-05', 'RF-74-06'] },
      { stage_name: 'Continued Extraction', example_phrase: 'Additional currency-clearance or diplomatic-courier fees demanded until victim refuses.', user_intervention: 'Stop paying immediately, preserve chats and UPI UTRs, call 1930, and report at cybercrime.gov.in.', escalation_risk: 'critical', matched_flag_ids: ['RF-74-05'] }
    ],
    existing_example_meta: {
      'EX-74-01': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'After Rs 18,500 is paid, scammers invent larger insurance or currency-penalty fees.', recommended_intervention: 'Do not pay; customs never collects duty via personal UPI or demands secrecy.' },
      'EX-74-02': { stage_no: 4, source_type: 'scammer_message', likely_next_step: 'Calling the mobile number leads to aggressive arrest threats to force payment.', recommended_intervention: 'Verify AWB directly on the courier’s real website; ignore arrest threats from mobile numbers.' },
      'EX-74-03': { stage_no: 4, source_type: 'scammer_message', likely_next_step: 'Paying Rs 12,000 triggers the fake lawyer fee of Rs 25,000 and further demands.', recommended_intervention: 'Stop all payments immediately and preserve WhatsApp chats to report on 1930 and cybercrime.gov.in.' }
    },
    extra_samples: [
      { stage_no: 1, source_type: 'scammer_message', channel: 'instagram_dm', language: 'en', text: 'Hey sweetie, I wanted to surprise you before we finally meet. Sorry my camera is broken at the oil rig so I cannot video call, but I packed a MacBook, gold watch and pounds inside a DHL gift box for you!', signals: ['RF-74-04'], likely_next_step: 'Fake customs agent will message within 24–48 hours demanding clearance duty.', recommended_intervention: 'Refuse unsolicited luxury parcels from online contacts who avoid live video calls.' },
      { stage_no: 2, source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', text: 'दिल्ली एयरपोर्ट कस्टम सूचना: आपका कंसाइनमेंट AWB-992014 बिना घोषणा के पकड़ा गया है। यह ट्रैकिंग केवल हमारे पोर्टल पर दिखेगी। आज Rs 14,500 शुल्क इस यूपीआई customs.fee@upi पर भेजें और परिवार को न बताएं।', signals: ['RF-74-01', 'RF-74-02', 'RF-74-03', 'RF-74-07'], likely_next_step: 'Once paid, fake AML or lawyer fees are demanded.', recommended_intervention: 'कूरियर की आधिकारिक वेबसाइट पर ट्रैकिंग जांचें; व्यक्तिगत यूपीआई पर कोई कस्टम शुल्क न भेजें।' },
      { stage_no: 3, source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', text: 'Madam main Indira Gandhi Airport Customs se Inspector Verma bol raha hoon. Aapke naam se UK se parcel aaya hai jisme cash aur jewellery hai. Agar aaj Rs 22,000 clearance nahi diya to police case aur arrest warrant issue hoga.', signals: ['RF-74-01', 'RF-74-06'], likely_next_step: 'Fear of arrest pushes victim to send the first UPI transfer.', recommended_intervention: 'Hang up immediately; real customs officers do not collect fines over personal phone calls.' },
      { stage_no: 4, source_type: 'scammer_call_script', channel: 'phone_call', language: 'en', text: 'Your first Rs 18,500 cleared duty, but our scanner detected undeclared foreign currency inside. You must pay Rs 48,000 for an Anti-Money-Laundering certificate and Rs 15,000 storage today.', signals: ['RF-74-05', 'RF-74-06'], likely_next_step: 'Repeated new fees until victim runs out of money.', recommended_intervention: 'Stop paying immediately—this is an advance-fee spiral. Save receipts and call 1930.' },
      { stage_no: 5, source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', text: 'Bhai last step bacha hai, diplomat courier ko sirf Rs 35,000 aur bhej do nahi to ab tak diye hue Rs 75,000 bhi dub jayenge aur court notice ghar aayega.', signals: ['RF-74-05', 'RF-74-06'], likely_next_step: 'Sunk-cost manipulation used to extract one more transfer.', recommended_intervention: 'Do not pay another rupee; block the numbers and report to 1930 and cybercrime.gov.in.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'en', text: 'Someone I talked to on Instagram but never video-called said they sent a gift parcel from London. A WhatsApp "customs officer" charged me Rs 18,500 and is now asking Rs 45,000 for an AML certificate.', signals: ['RF-74-01', 'RF-74-04', 'RF-74-05'], likely_next_step: 'Continued fee escalation and arrest threats.', recommended_intervention: 'Cease all payments, save chat logs and UTR references, call 1930, and file a report at cybercrime.gov.in.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hi', text: 'एयरपोर्ट कस्टम अधिकारी बनकर व्हाट्सएप पर गिफ्ट पार्सल छुड़ाने के नाम पर मुझसे 30,500 रुपये यूपीआई करवाए गए और ट्रैकिंग नंबर कूरियर की वेबसाइट पर नहीं मिला।', signals: ['RF-74-02', 'RF-74-03'], likely_next_step: 'Possible secondary recovery scam outreach.', recommended_intervention: 'बैंक और 1930 पर तुरंत शिकायत दर्ज करें और आगे कोई पैसा न भेजें।' }
    ],
    hn_meta: {
      'HN-74-01': { language: 'en', channel: 'sms', category: 'courier_delivery', cues: ['official India Post tracking', 'user expected international parcel', 'paid via official portal/post office'] },
      'HN-74-02': { language: 'en', channel: 'other', category: 'courier_delivery', cues: ['legitimate doorstep customs duty with official printed receipt'] },
      'HN-74-03': { language: 'en', channel: 'whatsapp', category: 'courier_delivery', cues: ['real-life friend conversation', 'no fee or personal UPI clearance demand'] }
    },
    extra_hn: {
      language: 'hinglish',
      channel: 'sms',
      category: 'courier_delivery',
      text: 'India Post update: Aapka expected parcel EM8821IN aaj delivery ke liye nikla hai. Koi advance UPI fee nahi hai; agar koi duty hogi to official printed receipt ke saath postman lega.',
      why_benign: 'Official India Post delivery notice with no personal UPI clearance demand.',
      distinguishing_cues: ['no personal UPI demand', 'official India Post process', 'printed receipt at delivery']
    }
  },

  'SNP-075': {
    category: 'inheritance_advance_fee_scam',
    taxonomy_v2: {
      domain: 'financial',
      vector: 'web_phishing',
      fraud_type: 'inheritance_unclaimed_funds_advance_fee',
      impersonated_entity_type: 'bank'
    },
    severity_v2: {
      financial_impact: 'high',
      identity_risk: 'high',
      urgency_pressure: 'medium',
      target_vulnerability: ['retirees', 'senior_citizens', 'email_users']
    },
    closest_confusable_scam_ids: [74, 10, 72, 60],
    likely_next_scam_ids: [60],
    keywords_extra: {
      en: ['inheritance scam', 'unclaimed funds', 'next of kin barrister', 'probate fee', 'diplomatic courier fee'],
      hinglish: ['unclaimed account 18 lakh', 'release charges bhejo', 'passport signature bhejo', 'foreign barrister email', 'probate fee bhejo', 'virasat claim'],
      hi: ['विरासत के करोड़ों रुपये', 'बिना दावे के फंड', 'प्रोबेट शुल्क', 'वकील का ईमेल', 'अंतिम वारिस', 'फंड रिलीज फीस']
    },
    how_users_describe_it: [
      { lang: 'en', text: 'An email from a foreign "barrister" or bank claimed a deceased stranger with my surname left millions and asked for probate, tax, or courier fees plus my passport.' },
      { lang: 'hinglish', text: 'Email aur WhatsApp par aaya ki mere naam par Rs 18 lakh ka unclaimed fund hai aur release karne ke liye Rs 15,000 fee aur passport photo maangi.' },
      { lang: 'hi', text: 'ईमेल पर एक वकील ने दावा किया कि किसी दिवंगत रिश्तेदार के करोड़ों रुपये मेरे नाम पर हैं और फंड पाने के लिए प्रोबेट व कूरियर शुल्क तथा पासपोर्ट की मांग की।' }
    ],
    user_warning_text: {
      en: 'This matches an inheritance or unclaimed-funds advance-fee pattern. A legitimate inheritance or bank settlement never requires you to pay upfront probate, courier, or release fees—or send passport copies to an unverified free-email address. Independently verify any claim through a court or bar council using a lawyer you choose yourself.',
      hinglish: 'Yeh inheritance ya unclaimed-funds advance-fee scam pattern jaisa lag raha hai. Kisi bhi asli virasat ya bank claim ke liye pehle se release fee, probate fee ya courier charge nahi dena hota. Apna passport ya signature kisi anjaan email par na bhejein.',
      hi: 'यह संदेश विरासत या लावारिस फंड के नाम पर अग्रिम शुल्क (एडवांस फीस) ठगी के पैटर्न जैसा प्रतीत होता है। किसी भी वास्तविक विरासत को प्राप्त करने के लिए पहले से प्रोबेट, कूरियर या रिलीज शुल्क नहीं देना होता। अपना पासपोर्ट या हस्ताक्षर अनजान व्यक्ति को न भेजें।'
    },
    stage_enrichments: [
      { stage_name: 'Unsolicited Windfall Contact', example_phrase: 'Email from "Barrister" claiming you are next of kin to USD 2.4M unclaimed estate.', user_intervention: 'Treat unsolicited windfall messages from strangers or free-mail law firms as advance-fee fraud.', escalation_risk: 'low', matched_flag_ids: ['RF-75-01', 'RF-75-03'] },
      { stage_name: 'Forged Legal Credibility & ID Grab', example_phrase: 'Sends forged court/probate PDFs and requests your passport, signature, and bank details confidentially.', user_intervention: 'Independently check the named court, bank, or bar council; never send passport/signature to unverified emails.', escalation_risk: 'high', matched_flag_ids: ['RF-75-03', 'RF-75-04', 'RF-75-06', 'RF-75-07'] },
      { stage_name: 'Initial Advance Fee Demand', example_phrase: 'Pay USD 1,200 / Rs 15,000 probate or bank release charge before transfer.', user_intervention: 'Never pay upfront fees to receive an inheritance or unclaimed deposit.', escalation_risk: 'critical', matched_flag_ids: ['RF-75-02'] },
      { stage_name: 'Multi-Official Fee Escalation', example_phrase: 'New "courier fee" of Rs 32,000 or "tax clearance" demanded within 48 hours.', user_intervention: 'Stop paying immediately; each new fee is fabricated to keep extracting money.', escalation_risk: 'critical', matched_flag_ids: ['RF-75-05'] },
      { stage_name: 'Disappearance or Identity Reuse', example_phrase: 'Contacts vanish after payments stop; passport copy may be reused in other scams.', user_intervention: 'Report on cybercrime.gov.in and 1930; monitor for identity misuse of any shared passport/ID.', escalation_risk: 'critical', matched_flag_ids: ['RF-75-04', 'RF-75-05'] }
    ],
    existing_example_meta: {
      'EX-75-01': { stage_no: 1, source_type: 'scammer_message', likely_next_step: 'Victim is asked for passport copy and escalating legal/tax fees.', recommended_intervention: 'Delete the email; real estate executors do not cold-email strangers demanding upfront probate fees and secrecy.' },
      'EX-75-02': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'Paying Rs 15,000 triggers further tax/stamp-duty charges and compromises passport identity.', recommended_intervention: 'Check genuine unclaimed deposits only on RBI UDGAM portal (udgam.rbi.org.in).' },
      'EX-75-03': { stage_no: 4, source_type: 'scammer_message', likely_next_step: 'Additional fake diplomatic-courier and anti-terror clearance fees follow.', recommended_intervention: 'Stop paying immediately and verify any legal claim independently.' }
    },
    extra_samples: [
      { stage_no: 2, source_type: 'scammer_message', channel: 'email', language: 'en', text: 'From: barrister.okoro.chambers@gmail[.]com — Attached is the Probate Certificate from High Court (unverifiable reference #HC-9912). Send your passport scan and signature page confidentially to proceed.', signals: ['RF-75-03', 'RF-75-04', 'RF-75-06', 'RF-75-07'], likely_next_step: 'Victim submits identity documents and is billed for probate/stamp fees.', recommended_intervention: 'Legitimate law firms do not operate from @gmail.com or forbid independent verification.' },
      { stage_no: 3, source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', text: 'सर आपके नाम पर 2.5 करोड़ रुपये का लावारिस बैंक फंड मंजूर हुआ है। इसे ट्रांसफर करने के लिए 25,000 रुपये रिलीज शुल्क इस खाते में भेजें और यह बात गुप्त रखें।', signals: ['RF-75-01', 'RF-75-02', 'RF-75-06'], likely_next_step: 'After Rs 25,000 is sent, fake tax or diplomatic courier fees appear.', recommended_intervention: 'किसी भी अनजान फंड या विरासत के लिए अग्रिम शुल्क न दें; RBI UDGAM पोर्टल पर ही लावारिस जमा जांचें।' },
      { stage_no: 4, source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', text: 'Hello Mr. Sharma, main Reserve Clearance Desk se bol raha hoon. Aapke lawyer ne Rs 15,000 jama kar diye, par ab Ministry of Finance ki NOC aur diplomatic courier ke liye Rs 45,000 aaj shaam tak bhejne honge.', signals: ['RF-75-02', 'RF-75-05'], likely_next_step: 'New official persona extracts a larger second/third advance payment.', recommended_intervention: 'Hang up immediately; escalating clearance fees from multiple fake officials are classic 419 fraud.' },
      { stage_no: 5, source_type: 'scammer_message', channel: 'email', language: 'en', text: 'Final Notice: Because you did not pay the Rs 55,000 treasury fee, your claim is forfeited. (Sender stops replying once victim refuses further transfers.)', signals: ['RF-75-05', 'RF-75-07'], likely_next_step: 'Fraudsters disappear or re-approach under a fake "fund recovery" persona.', recommended_intervention: 'Preserve all emails and payment receipts, report on 1930 and cybercrime.gov.in, and beware recovery scams.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'en', text: 'A barrister using a Gmail address sent probate papers for an unclaimed USD 2.4M estate that the court confirmed does not exist, after I already paid Rs 32,000 and sent my passport copy.', signals: ['RF-75-02', 'RF-75-03', 'RF-75-04', 'RF-75-07'], likely_next_step: 'Passport copy may be abused for impersonation in future scams.', recommended_intervention: 'Stop all contact, report to cybercrime.gov.in and 1930, and notify passport/identity authorities if compromised.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hi', text: 'व्हाट्सएप पर लावारिस बैंक खाते से 18 लाख मिलने का झांसा देकर मुझसे पहले 15,000 फिर 32,000 रुपये कूरियर और टैक्स शुल्क के नाम पर ठग लिए गए।', signals: ['RF-75-01', 'RF-75-02', 'RF-75-05'], likely_next_step: 'Further extortion attempts or recovery-scam follow-up.', recommended_intervention: 'तुरंत 1930 और cybercrime.gov.in पर शिकायत दर्ज करें और कोई अतिरिक्त भुगतान न करें।' }
    ],
    hn_meta: {
      'HN-75-01': { language: 'en', channel: 'email', category: 'police_legal_notice', cues: ['known deceased relative', 'verifiable local firm', 'no upfront fee demanded'] },
      'HN-75-02': { language: 'en', channel: 'email', category: 'banking_otp', cues: ['official bank branch verification', 'no transfer fee required'] },
      'HN-75-03': { language: 'en', channel: 'other', category: 'police_legal_notice', cues: ['publicly listed court cause-list', 'verifiable in court registry'] }
    },
    extra_hn: {
      language: 'hi',
      channel: 'sms',
      category: 'banking_otp',
      text: 'बैंक सूचना: निष्क्रिय खाते में जमा राशि के दावे के लिए कृपया अपनी निकटतम बैंक शाखा में केवाईसी दस्तावेजों के साथ संपर्क करें। किसी ऑनलाइन शुल्क की आवश्यकता नहीं है।',
      why_benign: 'Directs customer to visit their own physical bank branch with zero upfront fee or passport emailing.',
      distinguishing_cues: ['directs to physical bank branch', 'zero upfront fee', 'no secret confidentiality clause']
    }
  },

  'SNP-076': {
    category: 'fake_astrologer_godman_scam',
    taxonomy_v2: {
      domain: 'romance_social',
      vector: 'social_dm',
      fraud_type: 'fake_astrologer_fear_remedy_extortion',
      impersonated_entity_type: 'none'
    },
    severity_v2: {
      financial_impact: 'high',
      identity_risk: 'high',
      urgency_pressure: 'high',
      target_vulnerability: ['people_in_emotional_distress', 'family_anxiety_targets', 'homemakers']
    },
    closest_confusable_scam_ids: [10, 61, 77, 75],
    likely_next_scam_ids: [61],
    keywords_extra: {
      en: ['fake astrologer scam', 'guaranteed puja remedy', 'black magic fear', 'escalating ritual fees'],
      hinglish: ['kundli me mangal dosha', '3 din me accident', 'special puja 51000', 'kisi ko mat batana baba', 'vashikaran guaranteed'],
      hi: ['कुंडली में दोष', 'विशेष पूजा या यंत्र', 'काला जादू हटाने का उपाय', 'तीन दिन में खतरा', 'चमत्कारी समाधान की गारंटी', 'गोपनीय रखने की शर्त']
    },
    how_users_describe_it: [
      { lang: 'en', text: 'An online astrologer or godman messaged saying my family faced black magic or an imminent accident within 3 days and demanded escalating Rs 11,000–51,000 puja fees in secret.' },
      { lang: 'hinglish', text: 'Social media par ek baba ne kundli me khatra aur accident batakar dara diya, phir Rs 11,000 aur Rs 51,000 puja ke liye personal UPI par maange aur ghar me kisi ko batane se mana kiya.' },
      { lang: 'hi', text: 'ऑनलाइन ज्योतिषी ने कुंडली में बड़ा दोष और परिवार पर तीन दिन में संकट बताकर डर पैदा किया और गुप्त रूप से महंगी पूजा व यंत्र के लिए बार-बार पैसे मांगे।' }
    ],
    user_warning_text: {
      en: 'You are not being asked to give up your personal beliefs; the concern here is the fear-based deadline, secrecy demand, and escalating payment pressure. A genuine spiritual practitioner does not frighten you into paying large sums today or tell you not to consult your family. Talk to someone you trust before making any payment.',
      hinglish: 'Aapki aastha par koi sawal nahi hai; yeh warning darr dikhakar jaldi paise maangne, baar-baar fees badhane aur parivar se chhupane ke pressure ke baare me hai. Kisi bhi asli guru ya astrologer ko aapko darakar aaj hi paise maangne ki zaroorat nahi hoti. Koi bhi faisla lene se pehle kisi bharosemand insaan se baat karein.',
      hi: 'आपकी व्यक्तिगत आस्था पर कोई प्रश्न नहीं है; यह चेतावनी भय पैदा करके समय-सीमा लगाने, बात गुप्त रखने और बार-बार बढ़ते पैसों के दबाव के बारे में है। कोई भी वास्तविक साधक आपको डराकर तुरंत बड़ी राशि देने के लिए विवश नहीं करता। कोई भी भुगतान करने से पहले अपने विश्वसनीय परिजन से सलाह लें।'
    },
    stage_enrichments: [
      { stage_name: 'Distress Ad or DM Contact', example_phrase: 'Guaranteed love/marriage/job solution in 48h—send DOB and problem on WhatsApp.', user_intervention: 'Be cautious of guaranteed supernatural outcomes in online ads or unsolicited DMs.', escalation_risk: 'low', matched_flag_ids: ['RF-76-01'] },
      { stage_name: 'Cold-Read Personalisation', example_phrase: 'Uses details you shared earlier to claim black magic or imminent 3-day danger to spouse/child.', user_intervention: 'Notice how details you supplied are mirrored back as "supernatural" insight.', escalation_risk: 'medium', matched_flag_ids: ['RF-76-02', 'RF-76-05', 'RF-76-06'] },
      { stage_name: 'Secret Paid Remedy', example_phrase: 'Send Rs 11,000–51,000 to personal UPI for rare yantra/puja; tell no one in family.', user_intervention: 'Reject any secrecy condition or urgent personal-UPI payment; speak to family first.', escalation_risk: 'high', matched_flag_ids: ['RF-76-04', 'RF-76-07'] },
      { stage_name: 'Blocked-Ritual Fee Escalation', example_phrase: 'First ritual was "blocked by negative energy"—need Rs 1,01,000 mahayagya immediately.', user_intervention: 'Stop paying at the first sign of escalating "insufficient ritual" demands.', escalation_risk: 'critical', matched_flag_ids: ['RF-76-03', 'RF-76-07'] },
      { stage_name: 'Personal-Info Coercion', example_phrase: 'Threatens to reveal private photos, marital secrets, or place a curse if you stop paying.', user_intervention: 'Save all chat logs and payment receipts, stop paying, and report on 1930 and cybercrime.gov.in.', escalation_risk: 'critical', matched_flag_ids: ['RF-76-04', 'RF-76-05'] }
    ],
    existing_example_meta: {
      'EX-76-01': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'After Rs 51,000, the practitioner claims the dosha needs a Rs 1.5 lakh follow-up yagya.', recommended_intervention: 'Pause and speak with a trusted family member; genuine practitioners do not use lethal countdowns and secrecy.' },
      'EX-76-02': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'After Rs 11,000, "what else is needed" turns into repeated multi-lakh demands.', recommended_intervention: 'Ignore unsolicited black-magic DMs promising rare paid remedies.' },
      'EX-76-03': { stage_no: 2, source_type: 'scammer_call_script', likely_next_step: 'Collected photos and family details can later be used for emotional or reputational blackmail.', recommended_intervention: 'Do not send photos or keep payments secret from family.' }
    },
    extra_samples: [
      { stage_no: 1, source_type: 'scammer_message', channel: 'instagram_dm', language: 'hi', text: '100% गारंटीड समाधान! पति-पत्नी अनबन, नौकरी या प्रेम विवाह की समस्या 24 घंटे में खत्म। अभी अपना नाम, जन्म तिथि और फोटो व्हाट्सएप करें।', signals: ['RF-76-01', 'RF-76-05'], likely_next_step: 'Caller follows up with a frightening kundli/black-magic diagnosis.', recommended_intervention: 'Be wary of 100% guaranteed supernatural results in social ads or DMs.' },
      { stage_no: 2, source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', text: 'Dekho beti, tumne jo bataya ki tumhare ghar me job ki tension chal rahi hai, mujhe divya drishti se dikh gaya ki kisi rishtedar ne kaala jaadu kiya hai. Kal subah tak upay nahi hua to bada nuksan hoga.', signals: ['RF-76-02', 'RF-76-06'], likely_next_step: 'Asks for Rs 11,000–21,000 to a personal UPI for urgent puja.', recommended_intervention: 'Notice they are repeating facts you just told them; hang up and consult someone you trust.' },
      { stage_no: 4, source_type: 'scammer_message', channel: 'whatsapp', language: 'en', text: 'The first Rs 21,000 puja was blocked by stronger negative energy. Send Rs 65,000 to my assistant’s personal UPI baba.seva@upi tonight for a Maha-Yagya, or everything you paid is wasted.', signals: ['RF-76-03', 'RF-76-07'], likely_next_step: 'Further escalating payments and threats if victim hesitates.', recommended_intervention: 'Stop paying immediately; escalating ritual fees to personal UPI accounts are a clear scam pattern.' },
      { stage_no: 5, source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', text: 'तुमने मुझे अपने परिवार की जो बातें और तस्वीरें भेजी हैं, अगर आज अंतिम पूजा के लिए 40,000 रुपये नहीं भेजे तो मैं तुम्हारे ससुराल में सबको सब बता दूंगा।', signals: ['RF-76-04', 'RF-76-05'], likely_next_step: 'Full extortion and doxxing threat.', recommended_intervention: 'Do not pay; save all chats and UPI details, talk to a trusted family member, and report on 1930 and cybercrime.gov.in.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hinglish', text: 'Ek online baba ne meri batai baaton ko chamatkar batakar kaha ki mere husband par khatra hai. Maine chhupke Rs 72,000 alag-alag personal UPI IDs par bhej diye aur ab wo aur maang rahe hain.', signals: ['RF-76-02', 'RF-76-03', 'RF-76-06', 'RF-76-07'], likely_next_step: 'Continued financial extraction or threats.', recommended_intervention: 'Stop sending money immediately, confide in a trusted family member, and report on 1930 and cybercrime.gov.in.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'en', text: 'An astrologer on Instagram promised guaranteed marriage reconciliation for Rs 11,000, demanded secrecy from my parents, and kept saying each ritual failed so I would pay more.', signals: ['RF-76-01', 'RF-76-03', 'RF-76-04'], likely_next_step: 'Escalating demands using guilt or fear.', recommended_intervention: 'Block the account, preserve payment receipts, and file a report at cybercrime.gov.in and 1930.' }
    ],
    hn_meta: {
      'HN-76-01': { language: 'en', channel: 'other', category: 'ecommerce_refund', cues: ['transparent fixed consultation fee', 'no fear or secrecy pressure', 'no upsell remedies'] },
      'HN-76-02': { language: 'en', channel: 'other', category: 'ecommerce_refund', cues: ['voluntary temple donation with official receipt', 'no curse or deadline'] },
      'HN-76-03': { language: 'en', channel: 'other', category: 'ecommerce_refund', cues: ['retail store purchase with invoice', 'no emergency ritual claim'] }
    },
    extra_hn: {
      language: 'hi',
      channel: 'whatsapp',
      category: 'ecommerce_refund',
      text: 'परामर्श बुकिंग पुष्टि: आपकी 30 मिनट की ज्योतिष चर्चा का समय कल शाम 5 बजे है। कोई अतिरिक्त पूजा, यंत्र या गोपनीय भुगतान लागू नहीं है।',
      why_benign: 'Simple scheduled consultation confirmation with fixed terms, no fear threats, and no escalating remedy fees.',
      distinguishing_cues: ['no fear or deadline pressure', 'no secrecy condition', 'no escalating ritual fees']
    }
  },

  'SNP-077': {
    category: 'fake_matrimonial_profile_scam',
    taxonomy_v2: {
      domain: 'romance_social',
      vector: 'social_dm',
      fraud_type: 'fake_matrimonial_nri_marriage_scam',
      impersonated_entity_type: 'none'
    },
    severity_v2: {
      financial_impact: 'critical',
      identity_risk: 'high',
      urgency_pressure: 'high',
      target_vulnerability: ['matrimonial_app_users', 'families_seeking_nri_matches']
    },
    closest_confusable_scam_ids: [10, 74, 78, 61],
    likely_next_scam_ids: [74, 61],
    keywords_extra: {
      en: ['fake matrimonial profile', 'nri doctor scam', 'refuses video call', 'customs wedding gift', 'visa emergency money'],
      hinglish: ['nri rishta fraud', 'video call nahi kar sakta', 'hospital emergency paise bhejo', 'whatsapp par aa jao', 'maa ke liye urgent'],
      hi: ['नकली मैट्रिमोनियल प्रोफाइल', 'एनआरआई रिश्ता धोखाधड़ी', 'वीडियो कॉल से बचना', 'विवाह के नाम पर पैसे', 'कस्टम गिफ्ट फंसा', 'आपातकालीन खर्च']
    },
    how_users_describe_it: [
      { lang: 'en', text: 'An NRI match on a matrimonial site moved to WhatsApp quickly, always had excuses to skip live video calls, and soon asked for money for customs clearance, visa fees, or a hospital emergency.' },
      { lang: 'hinglish', text: 'Matrimonial site par NRI doctor ne rishta pakka karne ki baat ki, video call hamesha avoid kiya, aur phir birthday gift customs ya maa ke hospital ke liye Rs 80,000 maange.' },
      { lang: 'hi', text: 'मैट्रिमोनियल साइट पर बने एनआरआई प्रोफाइल ने जल्दी शादी की बात की, लेकिन कभी वीडियो कॉल नहीं की और बाद में कस्टम गिफ्ट, वीज़ा या अस्पताल के खर्च के नाम पर पैसे मांगे।' }
    ],
    user_warning_text: {
      en: 'This conversation matches a fake matrimonial-profile pattern. Someone genuinely intending to marry you will not refuse a brief live video call or ask for money before you and your families have met. Do not send money or private photos; verify their identity through a live video call and family introduction first.',
      hinglish: 'Yeh conversation fake matrimonial-profile pattern jaisi lag rahi hai. Jo insaan sach me shaadi karna chahta hai wo live video call karne se nahi bachega aur bina mile paise nahi maangega. Paise ya niji photos bilkul na bhejein.',
      hi: 'यह बातचीत नकली मैट्रिमोनियल प्रोफाइल के पैटर्न जैसी प्रतीत होती है। जो व्यक्ति वास्तव में विवाह करना चाहता है वह लाइव वीडियो कॉल से नहीं बचेगा और मिलने से पहले पैसे नहीं मांगेगा। कृपया कोई पैसा या निजी तस्वीरें न भेजें।'
    },
    stage_enrichments: [
      { stage_name: 'High-Status NRI Profile Lure', example_phrase: 'Polished UK/US doctor or engineer profile with stolen/reused photos approaches victim or parents.', user_intervention: 'Reverse-image-search profile photos and check for consistent personal details.', escalation_risk: 'low', matched_flag_ids: ['RF-77-02'] },
      { stage_name: 'Rapid Courtship Off-Platform', example_phrase: 'Pushes to leave the matrimonial app for WhatsApp within days; discusses wedding early.', user_intervention: 'Keep initial chats inside the matrimonial platform where moderation and reporting exist.', escalation_risk: 'medium', matched_flag_ids: ['RF-77-05', 'RF-77-08'] },
      { stage_name: 'Live Video Verification Gap', example_phrase: 'Repeatedly avoids video calls citing hospital shifts, work commitments, or changing family stories.', user_intervention: 'Insist on a clear, unscripted live video call with family involvement before trusting any claim.', escalation_risk: 'high', matched_flag_ids: ['RF-77-01', 'RF-77-06'] },
      { stage_name: 'Emergency or Gift Fee Extraction', example_phrase: 'Asks for Rs 22,000–80,000 for customs gift parcel, visa renewal, or mother’s hospital bill.', user_intervention: 'Never send money to someone you have not met in person and verified with family.', escalation_risk: 'critical', matched_flag_ids: ['RF-77-03', 'RF-77-04'] },
      { stage_name: 'Image-Based Coercion', example_phrase: 'Threatens to send shared photos to your family or office unless Rs 50,000 is paid.', user_intervention: 'Do not pay extortion demands; preserve chats, use StopNCII if needed, and report on 1930 and cybercrime.gov.in.', escalation_risk: 'critical', matched_flag_ids: ['RF-77-07', 'RF-77-08'] }
    ],
    existing_example_meta: {
      'EX-77-01': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'Moving to WhatsApp and skipping video calls sets up rapid emotional trust before asking for money.', recommended_intervention: 'Stay on the matrimonial app and insist on a live video call involving both families.' },
      'EX-77-02': { stage_no: 4, source_type: 'scammer_message', likely_next_step: 'Victim pays Rs 22,000 and is then hit with escalating customs/AML fees.', recommended_intervention: 'Refuse payment; a genuine partner does not send gifts requiring you to pay customs clearance.' },
      'EX-77-03': { stage_no: 4, source_type: 'scammer_message', likely_next_step: 'Emotional guilt triggers repeated transfers for fabricated family/visa crises.', recommended_intervention: 'Do not transfer money before an in-person meeting and independent family verification.' },
      'EX-77-04': { stage_no: 5, source_type: 'scammer_message', likely_next_step: 'Paying Rs 50,000 leads to further blackmail demands.', recommended_intervention: 'Stop all payments, save screenshots, seek takedown support, and file a cybercrime complaint.' }
    },
    extra_samples: [
      { stage_no: 1, source_type: 'scammer_message', channel: 'dating_app', language: 'en', text: 'Profile observation: Handsome surgeon profile in London, photos appear under 3 different names in reverse image search, and job timeline shifts between emails.', signals: ['RF-77-02', 'RF-77-06'], likely_next_step: 'Scammer initiates intense courtship and requests WhatsApp contact.', recommended_intervention: 'Run a reverse image search on profile photos and verify consistency before engaging.' },
      { stage_no: 2, source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', text: 'तुमसे बात करके लग रहा है हम जन्मों के साथी हैं। अभी अपने माता-पिता या प्लेटफॉर्म को कुछ मत बताना, पहले हम आपस में करीब आ जाते हैं और तुम अपनी कुछ निजी तस्वीरें भेजो।', signals: ['RF-77-05', 'RF-77-07', 'RF-77-08'], likely_next_step: 'Early intimacy and isolation set up future financial asks or photo blackmail.', recommended_intervention: 'Involve your family early and never share private photos with an online match you have not met.' },
      { stage_no: 3, source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', text: 'Jaan main camera on nahi kar sakta, hospital OT me allowed nahi hai aur kal mere network me dikkat thi. Waise pichle hafte main Dubai me tha—haan pehle London bola tha par transfer ho gaya. Trust rakho mujh par.', signals: ['RF-77-01', 'RF-77-06'], likely_next_step: 'Soon after avoiding video, a visa, gift, or medical emergency requires money.', recommended_intervention: 'Treat repeated video excuses and changing stories as major warning signs; pause all emotional/financial commitment.' },
      { stage_no: 4, source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', text: 'मेरे वीज़ा और भारत आने की फ्लाइट टिकट में अचानक दिक्कत आ गई है। शादी की तारीख पक्की करने के लिए मुझे अभी 65,000 रुपये इस यूपीआई पर भेज दो, आते ही लौटा दूंगा।', signals: ['RF-77-03', 'RF-77-04'], likely_next_step: 'Further visa/customs fees follow if paid.', recommended_intervention: 'मिलने और पारिवारिक सत्यापन से पहले किसी भी परिस्थिति में पैसे न भेजें।' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'en', text: 'I matched with an NRI engineer on a matrimony app whose photos later matched another person online. He avoided every video call and convinced me to send Rs 45,000 for a customs gift before blocking me.', signals: ['RF-77-01', 'RF-77-02', 'RF-77-03', 'RF-77-04'], likely_next_step: 'Possible secondary blackmail or recovery scam attempt.', recommended_intervention: 'Report the profile on the matrimonial platform, call 1930 immediately, and file a complaint at cybercrime.gov.in.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hi', text: 'मैट्रिमोनियल ऐप से व्हाट्सएप पर बात शुरू हुई थी, उन्होंने वीडियो कॉल नहीं की और बार-बार अलग कहानी सुनाकर इमरजेंसी के नाम पर 80,000 रुपये ले लिए।', signals: ['RF-77-01', 'RF-77-03', 'RF-77-06'], likely_next_step: 'Escalation to blackmail if intimate photos were shared.', recommended_intervention: 'तुरंत भुगतान बंद करें, चैट सुरक्षित रखें और 1930 तथा cybercrime.gov.in पर रिपोर्ट करें।' }
    ],
    hn_meta: {
      'HN-77-01': { language: 'en', channel: 'dating_app', category: 'relationship_social', cues: ['local verifiable profession', 'open to family meeting and video call', 'no money ask'] },
      'HN-77-02': { language: 'en', channel: 'other', category: 'relationship_social', cues: ['platform verification confirmation', 'no transfer required'] },
      'HN-77-03': { language: 'en', channel: 'whatsapp', category: 'relationship_social', cues: ['already met families and real vendor invoice', 'paid directly to venue'] }
    },
    extra_hn: {
      language: 'hinglish',
      channel: 'whatsapp',
      category: 'relationship_social',
      text: 'Namaste! Dono families se baat ho gayi hai, is Sunday shaam 5 baje video call par sab saath me milkar baat kar lete hain. Koi paise ya gift ka maamla nahi hai.',
      why_benign: 'Transparent family-involved video call arrangement with zero secrecy or money request.',
      distinguishing_cues: ['involves both families', 'willing to do live video call', 'no money or gift fee']
    }
  },

  'SNP-078': {
    category: 'sugar_dating_overpayment_scam',
    taxonomy_v2: {
      domain: 'romance_social',
      vector: 'social_dm',
      fraud_type: 'sugar_dating_fake_overpayment_extortion',
      impersonated_entity_type: 'none'
    },
    severity_v2: {
      financial_impact: 'high',
      identity_risk: 'high',
      urgency_pressure: 'high',
      target_vulnerability: ['college_students', 'young_adults', 'dating_app_users']
    },
    closest_confusable_scam_ids: [10, 61, 77, 9],
    likely_next_scam_ids: [61],
    keywords_extra: {
      en: ['sugar daddy scam', 'fake payment screenshot', 'refund overpayment', 'escrow release fee', 'discreet allowance'],
      hinglish: ['allowance screenshot bheja', 'extra paise wapas bhejo', 'verification fee 2500', 'photos college group me', 'escrow release fee', 'sugar daddy allowance'],
      hi: ['मासिक भत्ता झांसा', 'नकली पेमेंट स्क्रीनशॉट', 'अतिरिक्त पैसे वापस करो', 'रिलीज़ फीस मांगना', 'फोटो वायरल करने की धमकी', 'एस्क्रो शुल्क धोखाधड़ी']
    },
    how_users_describe_it: [
      { lang: 'en', text: 'A sugar-dating profile promised Rs 80,000/month, sent a fake transfer screenshot claiming they overpaid, and told me to refund the difference or pay a verification fee—then threatened to leak my photos.' },
      { lang: 'hinglish', text: 'Dating app par ek sugar daddy ne Rs 50,000 bhejne ka fake screenshot dikhaya aur 20,000 wapas bhejne ko kaha, warna photos college group me dalne ki dhamki di.' },
      { lang: 'hi', text: 'डेटिंग ऐप पर किसी ने मासिक भत्ते का लालच देकर नकली पेमेंट स्क्रीनशॉट भेजा और पैसे वापस करने या रिलीज़ शुल्क देने को कहा, मना करने पर फोटो लीक करने की धमकी दी।' }
    ],
    user_warning_text: {
      en: 'This matches a sugar-dating advance-fee or overpayment scam pattern. Money that only appears in someone else’s screenshot or SMS has not arrived in your bank account, and you should never pay a fee or "refund" money to receive an allowance. If someone is using photos to threaten you, do not pay—preserve evidence and seek support.',
      hinglish: 'Yeh sugar-dating scam pattern jaisa lag raha hai. Jo paisa sirf kisi ke bheje screenshot me dikhe wo aapke bank account me nahi aaya hai, aur allowance paane ke liye kabhi koi fee ya "overpayment refund" nahi bhejna chahiye. Agar koi photos dikhakar dhamki de raha hai to paise bilkul na dein.',
      hi: 'यह संदेश शुगर-डेटिंग ठगी के पैटर्न जैसा प्रतीत होता है। किसी के भेजे हुए स्क्रीनशॉट में दिखने वाला पैसा आपके बैंक खाते में नहीं आया है, और भत्ता पाने के लिए कभी कोई शुल्क या "अतिरिक्त राशि वापस" नहीं करनी चाहिए। यदि कोई तस्वीरों से धमकी दे रहा है, तो भुगतान न करें और साक्ष्य सुरक्षित रखें।'
    },
    stage_enrichments: [
      { stage_name: 'Generous Allowance Lure', example_phrase: 'Luxury lifestyle profile (stolen photos) offers Rs 80,000/month discreetly just to chat.', user_intervention: 'Treat instant large-allowance offers from strangers with luxury photos as a scam lure.', escalation_risk: 'low', matched_flag_ids: ['RF-78-01', 'RF-78-06'] },
      { stage_name: 'Fake Payment Screenshot', example_phrase: 'Sends doctored bank screenshot or spoofed SMS showing Rs 50,000 "sent".', user_intervention: 'Verify incoming funds only inside your own official bank app—never trust screenshots.', escalation_risk: 'medium', matched_flag_ids: ['RF-78-02'] },
      { stage_name: 'Overpayment or Gateway Fee', example_phrase: 'Claims they sent Rs 15,000 extra by mistake or asks Rs 2,500 gateway verification fee.', user_intervention: 'Never refund an "overpayment" or pay a release/escrow fee out of your own pocket.', escalation_risk: 'high', matched_flag_ids: ['RF-78-03', 'RF-78-05'] },
      { stage_name: 'Escrow & Tax Fee Spiral', example_phrase: 'Follow-up charges for escrow, insurance, and currency conversion.', user_intervention: 'Stop engaging and block financial requests immediately.', escalation_risk: 'critical', matched_flag_ids: ['RF-78-03', 'RF-78-05'] },
      { stage_name: 'Intimate-Image Extortion', example_phrase: 'Threatens to post photos to college group or family unless Rs 30,000 is sent in 2 hours.', user_intervention: 'Do not pay; save chats, use StopNCII for image hashes, and report on 1930 and cybercrime.gov.in.', escalation_risk: 'critical', matched_flag_ids: ['RF-78-04', 'RF-78-07'] }
    ],
    existing_example_meta: {
      'EX-78-01': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'Victim loses Rs 15,000 of their own money because no real Rs 80,000 was ever sent.', recommended_intervention: 'Check your own bank passbook directly; never refund based on a screenshot.' },
      'EX-78-02': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'After Rs 2,500, scammers demand larger escrow and tax fees.', recommended_intervention: 'Never pay a verification or gateway fee to receive money.' },
      'EX-78-03': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'Steals Rs 20,000 and collects photos for subsequent sextortion.', recommended_intervention: 'Do not send money or photos; check your bank balance directly in your bank app.' },
      'EX-78-04': { stage_no: 5, source_type: 'scammer_message', likely_next_step: 'Paying Rs 30,000 triggers endless repeat extortion demands.', recommended_intervention: 'Do not pay; save screenshots, use StopNCII, and report to cybercrime.gov.in and trusted support.' }
    },
    extra_samples: [
      { stage_no: 1, source_type: 'scammer_message', channel: 'dating_app', language: 'en', text: 'Profile check: Uses private-jet and luxury-watch photos found on an influencer’s Instagram; first message promises Rs 1,00,000 monthly support immediately if kept discreet.', signals: ['RF-78-01', 'RF-78-06'], likely_next_step: 'Moves chat to WhatsApp/Telegram and requests photos or bank/UPI ID for a fake transfer.', recommended_intervention: 'Reverse-search luxury profile photos and treat instant large-allowance offers as high risk.' },
      { stage_no: 2, source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', text: 'मैंने तुम्हें 60,000 रुपये ट्रांसफर कर दिए हैं, यह पेमेंट स्क्रीनशॉट और बैंक SMS देख लो। अभी केवल 3,500 रुपये एस्क्रो रिलीज़ शुल्क भेज दो तो पैसा तुम्हारे खाते में दिखने लगेगा।', signals: ['RF-78-02', 'RF-78-03', 'RF-78-05'], likely_next_step: 'Victim sends Rs 3,500 while the promised Rs 60,000 never existed.', recommended_intervention: 'किसी के स्क्रीनशॉट पर भरोसा न करें; पैसा पाने के लिए कभी रिलीज़ शुल्क न भेजें।' },
      { stage_no: 3, source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', text: 'Babe maine screenshot bheja hai na, 40,000 sent ho gaya hai bas bank gateway verify karne ke liye tum 5,000 is UPI par bhejo aur pehle 2-3 bold photos share karo trust ke liye.', signals: ['RF-78-02', 'RF-78-04', 'RF-78-05'], likely_next_step: 'Both money and intimate photos are harvested for later extortion.', recommended_intervention: 'Hang up immediately; never pay to unlock money or share private images.' },
      { stage_no: 4, source_type: 'scammer_message', channel: 'whatsapp', language: 'en', text: 'Your Rs 2,500 verification succeeded, but RBI Escrow Clearance now requires a refundable Rs 9,500 insurance and currency conversion fee before the Rs 80,000 allowance unlocks.', signals: ['RF-78-03', 'RF-78-05'], likely_next_step: 'Scammer continues inventing new escrow, tax, and insurance fees.', recommended_intervention: 'Stop all payments immediately; escalating release fees never unlock an allowance.' },
      { stage_no: 5, source_type: 'scammer_message', channel: 'telegram', language: 'hi', text: 'मेरे पास तुम्हारी सारी तस्वीरें और कॉलेज की जानकारी है। अगर 2 घंटे में 25,000 रुपये नहीं भेजे तो सबको भेज दूंगा।', signals: ['RF-78-07'], likely_next_step: 'Repeated extortion demands if victim pays.', recommended_intervention: 'पैसे न भेजें; चैट सुरक्षित रखें, StopNCII का उपयोग करें और 1930 तथा cybercrime.gov.in पर रिपोर्ट करें।' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'en', text: 'Someone on a dating app with luxury photos promised a discreet allowance, sent a fake Rs 50,000 screenshot, and tricked me into paying Rs 4,500 in escrow fees before threatening me.', signals: ['RF-78-01', 'RF-78-02', 'RF-78-05', 'RF-78-06', 'RF-78-07'], likely_next_step: 'Continued extortion threats.', recommended_intervention: 'Stop paying, preserve evidence, block on platforms after saving IDs, and report on 1930 and cybercrime.gov.in.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hinglish', text: 'Ek benefactor ne overpayment refund karne bolkar mujhse Rs 15,000 UPI karwa liya jabki bank app me koi paisa aaya hi nahi tha.', signals: ['RF-78-02', 'RF-78-03'], likely_next_step: 'Scammer demands more fees or vanishes.', recommended_intervention: 'Report transaction to your bank and 1930 immediately; verify all receipts inside your own bank app.' }
    ],
    hn_meta: {
      'HN-78-01': { language: 'en', channel: 'dating_app', category: 'relationship_social', cues: ['genuine relationship message', 'no allowance, screenshot, or fee'] },
      'HN-78-02': { language: 'en', channel: 'whatsapp', category: 'upi_transaction', cues: ['known peer splitting dinner bill', 'verified directly in bank app', 'no refund or fee ask'] },
      'HN-78-03': { language: 'en', channel: 'dating_app', category: 'relationship_social', cues: ['free in-app photo verification badge', 'no payment asked'] }
    },
    extra_hn: {
      language: 'hinglish',
      channel: 'whatsapp',
      category: 'upi_transaction',
      text: 'Dost ne dinner split ke Rs 1,200 bheje hain—apne official UPI app ke balance/history me check kar liya, credit confirm ho gaya. Koi fee ya refund nahi hai.',
      why_benign: 'Known friend transfer confirmed directly inside the recipient’s own bank/UPI app with no fee or overpayment refund demand.',
      distinguishing_cues: ['verified in official bank app', 'known friend', 'no fee or refund request']
    }
  }
};
