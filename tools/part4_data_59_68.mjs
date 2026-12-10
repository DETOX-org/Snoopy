/**
 * Curated Part 4 Canonical Enrichments & Multilingual Samples for Scams 59–68 (SNP-059..SNP-068).
 * 100% synthetic, defanged URLs (hxxps://...[.]...), masked phones (98xxxxxx12), calm non-verdict copy.
 */

export const DATA_59_68 = {
  'SNP-059': {
    category: 'identity_account_takeover',
    taxonomy_v2: {
      domain: 'impersonation',
      vector: 'web_phishing',
      fraud_type: 'account_takeover_non_financial',
      impersonated_entity_type: 'none'
    },
    severity_v2: {
      financial_impact: 'medium',
      identity_risk: 'critical',
      urgency_pressure: 'high',
      target_vulnerability: ['social_media_users', 'small_business_owners', 'reused_password_users']
    },
    closest_confusable_scam_ids: [69, 71],
    likely_next_scam_ids: [61, 56],
    keywords_extra: {
      en: ['account takeover', 'recovery email changed', 'app password', 'oauth consent', 'forwarding rule', 'impersonation profile'],
      hinglish: ['naya number hai', '6 digit code bhej de', 'account hack ho gaya', 'instagram login code', 'recovery email badal gaya', 'fake id banayi hai', 'otp share mat karo'],
      hi: ['खाता बंद हो जाएगा', 'छह अंकों का कोड', 'नया नंबर है', 'रिकवरी ईमेल बदला गया', 'पहचान की चोरी', 'नकली प्रोफाइल', 'अकाउंट वेरिफाई करें']
    },
    how_users_describe_it: [
      { lang: 'en', text: 'Someone pretended to be my friend from a new number and asked me to forward a 6-digit login code, or I got a fake alert saying my email would be suspended.' },
      { lang: 'hinglish', text: 'Mere dost ke naam se naye number se message aaya ki phone kho gaya hai, Instagram ka 6-digit code bhej do, aur phir mera account hijack ho gaya.' },
      { lang: 'hi', text: 'एक अनजान नंबर से मेरे दोस्त बनकर मैसेज आया और लॉगिन का छह अंकों का कोड मांगा, या ईमेल बंद होने की चेतावनी वाला नकली लिंक मिला।' }
    ],
    user_warning_text: {
      en: 'This message resembles an account-takeover pattern because it urges you to share a login code or open a verification link. No genuine friend or support agent needs a one-time code sent to your phone. Open the app directly or type the official address yourself to check account security.',
      hinglish: 'Yeh message ek jaane-pehchaane account-takeover pattern se milta-julta lag raha hai kyunki isme login code maanga ja raha hai ya verification link par click karne ko kaha gaya hai. Kisi bhi asli dost ya support agent ko aapke phone par aaya code nahi chahiye hota. App khud kholkar security settings check karein.',
      hi: 'यह संदेश अकाउंट टेकओवर के पैटर्न जैसा प्रतीत होता है क्योंकि इसमें लॉगिन कोड साझा करने या किसी लिंक पर जाकर सत्यापन करने को कहा गया है। किसी भी वास्तविक मित्र या सहायता टीम को आपके फ़ोन पर आया ओटीपी कोड नहीं चाहिए होता। कृपया सीधे आधिकारिक ऐप खोलकर अपनी सुरक्षा सेटिंग्स जांचें।'
    },
    stage_enrichments: [
      { stage_name: 'Target Reconnaissance', example_phrase: 'Hi, is this Rahul from the alumni batch? Found your email in our old list.', user_intervention: 'Limit public exposure of phone numbers and email addresses; use unique passwords.', escalation_risk: 'low', matched_flag_ids: ['RF-59-03', 'RF-59-06'] },
      { stage_name: 'Credential & Code Access', example_phrase: 'Your mailbox will suspend in 24h; verify at hxxps://mailbox-verify[.]example/login or send the 6-digit SMS code.', user_intervention: 'Never forward OTPs or tap login links in alerts; open the app directly.', escalation_risk: 'high', matched_flag_ids: ['RF-59-01', 'RF-59-02', 'RF-59-04', 'RF-59-05'] },
      { stage_name: 'Persistence Setup', example_phrase: 'Recovery email changed to r****@mail.example and external mail forwarding enabled.', user_intervention: 'Audit recovery email/phone, app passwords, OAuth grants, and forwarding rules immediately.', escalation_risk: 'critical', matched_flag_ids: ['RF-59-07'] },
      { stage_name: 'Contact Impersonation', example_phrase: 'Urgent help needed, sending you a link from my account—please vote/check this.', user_intervention: 'Warn contacts immediately via an alternate channel not to trust messages or links from the account.', escalation_risk: 'high', matched_flag_ids: ['RF-59-08'] },
      { stage_name: 'Downstream Monetisation', example_phrase: 'Claim your giveaway prize or send Rs 5,000 urgently—I will return it tonight.', user_intervention: 'Report the hijacked account via platform security centre and file a report at cybercrime.gov.in if contacts lost money.', escalation_risk: 'critical', matched_flag_ids: ['RF-59-08'] }
    ],
    existing_example_meta: {
      'EX-59-01': { stage_no: 2, source_type: 'scammer_message', likely_next_step: 'Lookalike login page captures password and OTP to take over the mailbox.', recommended_intervention: 'Do not tap the link; open your email provider directly via a trusted bookmark.' },
      'EX-59-02': { stage_no: 2, source_type: 'scammer_message', likely_next_step: 'Attacker uses your 6-digit code to reset your Instagram password and lock you out.', recommended_intervention: 'Never share or screenshot any 6-digit code; call your friend on their old number to verify.' },
      'EX-59-03': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'Lookalike cancel link harvests your password while attacker locks in recovery changes.', recommended_intervention: 'Ignore the shortened link and check recovery settings inside the official app.' },
      'EX-59-04': { stage_no: 4, source_type: 'scammer_message', likely_next_step: 'Attacker hijacks your account and messages all your contacts with similar code or money requests.', recommended_intervention: 'Refuse the code request and report the cloned or suspicious profile inside the app.' }
    },
    extra_samples: [
      { stage_no: 1, source_type: 'scammer_message', channel: 'whatsapp', language: 'en', text: 'Hey, I noticed your email in our college directory. Did you get the shared album invite? Confirm which email you still use so I can resend access.', signals: ['RF-59-03'], likely_next_step: 'Attacker follows up with a targeted credential-phishing link or OTP relay request.', recommended_intervention: 'Verify the sender through a known mutual contact before confirming active emails.' },
      { stage_no: 2, source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', text: 'Hello sir, main support team se bol raha hoon. Aapke account par unauthorized login detect hua hai. Abhi jo 6 digit verification code SMS par aaya hai wo batayein taaki hum session block kar sakein.', signals: ['RF-59-02', 'RF-59-06'], likely_next_step: 'Caller enters your OTP to take over your account and change recovery details.', recommended_intervention: 'Hang up immediately; genuine support teams never ask for SMS OTPs over the phone.' },
      { stage_no: 3, source_type: 'scammer_message', channel: 'email', language: 'hi', text: 'चेतावनी: आपके खाते का रिकवरी ईमेल और पासवर्ड बदल दिया गया है और एक नया फॉरवर्डिंग नियम जोड़ा गया है। यदि यह आपने नहीं किया है, तो तुरंत hxxps://sec-cancel[.]example/auth पर रद्द करें।', signals: ['RF-59-04', 'RF-59-05', 'RF-59-07'], likely_next_step: 'Clicking the fake cancel link steals your current credentials even if persistence was not yet set.', recommended_intervention: 'Open your email security settings directly without clicking the link and remove unknown forwarding rules.' },
      { stage_no: 4, source_type: 'scammer_message', channel: 'instagram_dm', language: 'hi', text: 'अरे यार, मेरा पुराना अकाउंट रिपोर्ट हो गया है, यह मेरी नई आईडी है। मुझे अपने दोस्तों को जोड़ने के लिए तुम्हारे फोन पर आया छह अंकों का कोड चाहिए, प्लीज स्क्रीनशॉट भेज दो।', signals: ['RF-59-02', 'RF-59-03', 'RF-59-08'], likely_next_step: 'The hijacked or cloned profile targets your followers for money or further account takeovers.', recommended_intervention: 'Do not send codes or screenshots; warn mutual friends about the impersonation account.' },
      { stage_no: 5, source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', text: 'Bhai urgent medical emergency hai, mere UPI me limit aa gayi hai. Mere is dost ke account se link bhej raha hoon, hxxps://prize-claim[.]example/win par check karo ya 5000 bhej do.', signals: ['RF-59-08'], likely_next_step: 'Victim or contacts lose money or click secondary phishing/giveaway links pushed from the hijacked account.', recommended_intervention: 'Always confirm urgent money or link messages via an independent voice call.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hi', text: 'मेरा इंस्टाग्राम अकाउंट लॉगआउट हो गया और मेरे सभी दोस्तों को मेरे अकाउंट से पैसे और ओटीपी मांगने के मैसेज जा रहे हैं। मैंने अनजान लिंक पर लॉगिन किया था।', signals: ['RF-59-01', 'RF-59-08'], likely_next_step: 'Attacker may change recovery phone/email permanently and target contacts with secondary scams.', recommended_intervention: 'Use the platform account-recovery flow, revoke active sessions, and warn contacts immediately.' }
    ],
    hn_meta: {
      'HN-59-01': { language: 'en', channel: 'email', category: 'account_security', cues: ['official accounts.google.com sender', 'no link or credential request', 'explicitly says no action needed'] },
      'HN-59-02': { language: 'en', channel: 'email', category: 'account_security', cues: ['internal corporate SSO domain', 'expected password lifecycle notice', 'no OTP relay to third party'] },
      'HN-59-03': { language: 'en', channel: 'whatsapp', category: 'account_security', cues: ['number-change note with zero request', 'no link or urgency', 'no code or money asked'] }
    },
    extra_hn: {
      language: 'hinglish',
      channel: 'sms',
      category: 'account_security',
      text: 'Google security alert: Aapke account me naye phone par sign-in hua hai. Agar yeh aap the to kuch karne ki zaroorat nahi hai. Account settings me jaakar activity check karein.',
      why_benign: 'Informational alert directing the user to check inside their own account settings without any external link, deadline, or OTP request.',
      distinguishing_cues: ['no external URL', 'directs to in-app account settings', 'no OTP or password request']
    }
  },

  'SNP-060': {
    category: 'identity_document_misuse',
    taxonomy_v2: {
      domain: 'government_legal',
      vector: 'whatsapp',
      fraud_type: 'kyc_document_harvesting',
      impersonated_entity_type: 'govt_tax'
    },
    severity_v2: {
      financial_impact: 'medium',
      identity_risk: 'critical',
      urgency_pressure: 'high',
      target_vulnerability: ['job_seekers', 'tenants', 'senior_citizens', 'welfare_applicants']
    },
    closest_confusable_scam_ids: [59, 63, 71, 72],
    likely_next_scam_ids: [59, 71],
    keywords_extra: {
      en: ['aadhaar misuse', 'pan card kyc', 'selfie with id', 'virtual id', 'biometric lock', 'document harvesting'],
      hinglish: ['aadhaar pan photo bhejo', 'kyc pending hai', 'sim band ho jayega', 'aadhaar otp batao', 'selfie ke saath pan', 'masked aadhaar'],
      hi: ['आधार कार्ड केवाईसी', 'पैन कार्ड की फोटो', 'ओटीपी बताएं', 'सिम बंद हो जाएगा', 'बायोमेट्रिक लॉक', 'दस्तावेज़ सत्यापन']
    },
    how_users_describe_it: [
      { lang: 'en', text: 'Someone claiming to be a broker, HR, or KYC agent asked for front-and-back photos of my Aadhaar and PAN plus an OTP over WhatsApp.' },
      { lang: 'hinglish', text: 'Broker ya bank KYC team bolkar WhatsApp par Aadhaar aur PAN ki dono side ki photo aur mobile OTP maanga gaya.' },
      { lang: 'hi', text: 'व्हाट्सएप या एसएमएस पर केवाईसी अपडेट या नौकरी के नाम पर आधार, पैन कार्ड की फोटो और ओटीपी मांगा गया।' }
    ],
    user_warning_text: {
      en: 'This request resembles an identity-document harvesting pattern because it asks for full Aadhaar or PAN photos, an OTP, or an app install over chat. Genuine KYC does not happen via personal chat or unofficial links. Use Masked Aadhaar or a Virtual ID where needed, and verify directly in the official portal.',
      hinglish: 'Yeh request identity-document misuse pattern jaisi lag rahi hai kyunki chat par Aadhaar/PAN ki poori photo, OTP ya anjaan app install karne ko kaha gaya hai. Asli KYC personal WhatsApp chat ya anjaan link se nahi hoti. Zaroorat hone par Masked Aadhaar ya Virtual ID ka istemal karein.',
      hi: 'यह अनुरोध आधार या पैन के दुरुपयोग के पैटर्न जैसा प्रतीत होता है क्योंकि इसमें चैट पर दस्तावेज़ों की फोटो, ओटीपी या अनजान ऐप इंस्टॉल करने को कहा गया है। वास्तविक केवाईसी प्रक्रिया कभी पर्सनल चैट से नहीं होती। आवश्यकता होने पर केवल मास्क्ड आधार या वर्चुअल आईडी का उपयोग करें।'
    },
    stage_enrichments: [
      { stage_name: 'Document Collection', example_phrase: 'Send front and back Aadhaar/PAN photos and selfie on WhatsApp for quick rent/job verification.', user_intervention: 'Never send unmasked Aadhaar/PAN photos over chat to unverified contacts; use Masked Aadhaar.', escalation_risk: 'medium', matched_flag_ids: ['RF-60-01', 'RF-60-06'] },
      { stage_name: 'e-KYC Verification Abuse', example_phrase: 'Share the 6-digit Aadhaar OTP or install hxxps://bank-kyc[.]example/app.apk to finish video KYC.', user_intervention: 'Never share Aadhaar OTPs or install KYC APKs outside official app stores.', escalation_risk: 'high', matched_flag_ids: ['RF-60-02', 'RF-60-03', 'RF-60-04', 'RF-60-05'] },
      { stage_name: 'Unauthorised Onboarding', example_phrase: 'Please delete this chat now; your KYC is done and no need to tell anyone.', user_intervention: 'Lock Aadhaar biometrics via mAadhaar/myAadhaar and check authentication history immediately.', escalation_risk: 'critical', matched_flag_ids: ['RF-60-07'] },
      { stage_name: 'Identity Kit Resale', example_phrase: 'Multiple unknown SIMs or wallets show up registered under your PAN/Aadhaar months later.', user_intervention: 'Check Sanchar Saathi TAFCOP for unknown SIMs and monitor credit/PAN activity.', escalation_risk: 'critical', matched_flag_ids: ['RF-60-01', 'RF-60-07'] }
    ],
    existing_example_meta: {
      'EX-60-01': { stage_no: 2, source_type: 'scammer_message', likely_next_step: 'Fake UIDAI lookalike page harvests Aadhaar number, OTP, and personal details.', recommended_intervention: 'Verify SIM/Aadhaar status only on myaadhaar.uidai.gov.in or your telecom provider app.' },
      'EX-60-02': { stage_no: 1, source_type: 'scammer_message', likely_next_step: 'Collected photos and Aadhaar OTP are used to issue an unauthorised SIM or wallet account.', recommended_intervention: 'Provide only Masked Aadhaar in person after verifying the broker/owner; never share OTPs.' },
      'EX-60-03': { stage_no: 2, source_type: 'scammer_message', likely_next_step: 'Attacker collects selfie-with-ID kit plus Rs 499 fee and resells documents.', recommended_intervention: 'Verify the company on its official careers domain; legitimate employers do not charge UPI verification fees.' },
      'EX-60-04': { stage_no: 2, source_type: 'scammer_message', likely_next_step: 'Sideloaded KYC APK reads SMS OTPs to complete fraudulent e-KYC elsewhere.', recommended_intervention: 'Do not install .apk files from WhatsApp; banks conduct KYC only inside their official app or branch.' }
    },
    extra_samples: [
      { stage_no: 1, source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', text: 'Namaste sir, main telecom verification desk se bol raha hoon. Aapka Aadhaar re-KYC pending hai. Abhi WhatsApp par Aadhaar front-back aur PAN card bhej dijiye, warna aaj shaam ko number band ho jayega.', signals: ['RF-60-01', 'RF-60-06'], likely_next_step: 'Caller requests the Aadhaar OTP next to authorize a SIM or wallet KYC.', recommended_intervention: 'Hang up and check your connection status in the official telecom app or at a store.' },
      { stage_no: 2, source_type: 'scammer_message', channel: 'sms', language: 'hi', text: 'प्रिय ग्राहक, आपका पैन और आधार ई-केवाईसी अधूरा है। पेनल्टी से बचने के लिए आज ही hxxps://pan-uidai-kyc[.]example/update पर दस्तावेज़ अपलोड करें और Rs 199 शुल्क दें।', signals: ['RF-60-04', 'RF-60-05'], likely_next_step: 'Fake government lookalike site collects full KYC kit and small fee.', recommended_intervention: 'Check official domains (.gov.in); UIDAI and Income Tax never use unofficial links or personal UPI fees.' },
      { stage_no: 3, source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', text: 'Aapka KYC verify ho gaya hai, bas security ke liye yeh chat delete kar dijiye aur kisi ko mat batana ki aapne selfie aur OTP share kiya tha.', signals: ['RF-60-02', 'RF-60-07'], likely_next_step: 'Attacker opens unauthorised SIMs or wallets before the victim notices.', recommended_intervention: 'Do not delete the chat; lock your Aadhaar biometrics immediately and check authentication history.' },
      { stage_no: 4, source_type: 'scammer_message', channel: 'telegram', language: 'en', text: 'Fresh verified KYC sets available: Aadhaar front-back + PAN + live selfie holding card. DM for bulk rates; ready for wallet and SIM activation.', signals: ['RF-60-01', 'RF-60-07'], likely_next_step: 'Harvested identity kits are sold to downstream scammers for SIM swaps and mule accounts.', recommended_intervention: 'Report identity document exposure on cybercrime.gov.in and monitor TAFCOP for unknown mobile numbers.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'en', text: 'I sent my Aadhaar, PAN, and selfie for a flat rental inquiry on WhatsApp and shared one OTP. Now I see two unknown mobile numbers registered on my name.', signals: ['RF-60-01', 'RF-60-02'], likely_next_step: 'Unknown SIMs may be used for impersonation or financial scams under your identity.', recommended_intervention: 'Lock Aadhaar biometrics on myAadhaar, flag unknown numbers on Sanchar Saathi TAFCOP, and file a cybercrime report.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hi', text: 'नौकरी के इंटरव्यू से पहले मुझसे आधार, पैन और सेल्फी व्हाट्सएप पर मंगवाई गई और 499 रुपये यूपीआई से लिए गए। अब वे लोग कॉल नहीं उठा रहे हैं।', signals: ['RF-60-01', 'RF-60-05', 'RF-60-06'], likely_next_step: 'Documents may be bundled and reused for unauthorised onboarding.', recommended_intervention: 'Lock Aadhaar biometrics, preserve chat screenshots, and report on cybercrime.gov.in.' }
    ],
    hn_meta: {
      'HN-60-01': { language: 'en', channel: 'sms', category: 'government_notice', cues: ['authentic UIDAI transactional alert', 'no link or request to forward OTP', 'user-initiated authentication'] },
      'HN-60-02': { language: 'en', channel: 'sms', category: 'telecom_kyc', cues: ['post-completion confirmation only', 'no upload link or OTP ask', 'no fee demanded'] },
      'HN-60-03': { language: 'en', channel: 'email', category: 'job_offer', cues: ['official internal HR portal', 'already onboarded employee context', 'no personal WhatsApp upload'] }
    },
    extra_hn: {
      language: 'hi',
      channel: 'sms',
      category: 'government_notice',
      text: 'UIDAI सूचना: आपका आधार बायोमेट्रिक लॉक सक्रिय है। यदि आप इसे अनलॉक करना चाहते हैं, तो केवल आधिकारिक mAadhaar ऐप या myaadhaar[.]uidai[.]gov[.]in का उपयोग करें।',
      why_benign: 'Informational notice referencing the official .gov.in domain and official app without requesting documents, OTPs, or payments.',
      distinguishing_cues: ['official .gov.in reference', 'no document upload request', 'no OTP or fee ask']
    }
  },

  'SNP-061': {
    category: 'doxxing_cyberstalking_harassment',
    taxonomy_v2: {
      domain: 'romance_social',
      vector: 'social_dm',
      fraud_type: 'doxxing_and_cyberstalking',
      impersonated_entity_type: 'none'
    },
    severity_v2: {
      financial_impact: 'medium',
      identity_risk: 'critical',
      urgency_pressure: 'critical',
      target_vulnerability: ['young_adults', 'women', 'public_creators', 'ex_partners_targets']
    },
    closest_confusable_scam_ids: [10, 78, 67],
    likely_next_scam_ids: [78, 67],
    keywords_extra: {
      en: ['doxxing', 'cyberstalking', 'address leaked', 'intimate photos threat', 'new account after block', 'tag everyone'],
      hinglish: ['tera address mil gaya', 'photos viral kar dunga', 'family ko bhej dunga', 'block karne se kuch nahi hoga', 'paise bhej warna post karunga'],
      hi: ['घर का पता मिल गया', 'फोटो वायरल कर दूंगा', 'परिवार को भेज दूंगा', 'ब्लॉक करने से कुछ नहीं होगा', 'पीछा करना', 'धमकी भरा संदेश']
    },
    how_users_describe_it: [
      { lang: 'en', text: 'Someone posted my home area, workplace, and phone number online or keeps messaging from new accounts threatening to send photos to my family.' },
      { lang: 'hinglish', text: 'Koi baar-baar naye account banakar dhamki de raha hai ki mera address aur photos family aur office me bhej dega agar paise nahi diye.' },
      { lang: 'hi', text: 'एक व्यक्ति अलग-अलग अकाउंट से मुझे मैसेज कर रहा है और मेरे घर का पता तथा निजी फोटो परिवार या ऑफिस में भेजने की धमकी दे रहा है।' }
    ],
    user_warning_text: {
      en: 'This message shows signs of doxxing or targeted harassment. What is happening is not your fault, and paying rarely stops demands. Save screenshots, URLs, and timestamps before blocking or deleting, and contact local police or a trusted person immediately if physical safety or your address is involved.',
      hinglish: 'Yeh message doxxing ya cyberstalking ke pattern jaisa lag raha hai. Isme aapki koi galti nahi hai, aur paise dene se dhamkiyaan aksar band nahi hoti. Block ya delete karne se pehle screenshots aur links save karein, aur agar physical safety ka khatra ho to turant police aur bharosemand parivar se madad lein.',
      hi: 'यह संदेश डॉक्सिंग या ऑनलाइन पीछा करने (साइबरस्टॉकिंग) के पैटर्न जैसा प्रतीत होता है। इसमें आपकी कोई गलती नहीं है और पैसे देने से ऐसी धमकियाँ आमतौर पर नहीं रुकतीं। ब्लॉक करने से पहले स्क्रीनशॉट और यूआरएल सुरक्षित रखें तथा सुरक्षा का जोखिम होने पर तुरंत पुलिस व विश्वसनीय व्यक्ति से संपर्क करें।'
    },
    stage_enrichments: [
      { stage_name: 'Identifier Collection', example_phrase: 'Found your LinkedIn, tagged café photo, and old delivery slip—nice neighbourhood.', user_intervention: 'Lock down social privacy settings, remove home/workplace clues from public posts, and audit breach exposure.', escalation_risk: 'medium', matched_flag_ids: ['RF-61-05'] },
      { stage_name: 'Profile Aggregation', example_phrase: 'I have your full home address, office timings, and your sister’s college details saved.', user_intervention: 'Document every message with full screen captures showing handles and timestamps.', escalation_risk: 'high', matched_flag_ids: ['RF-61-01', 'RF-61-05'] },
      { stage_name: 'Publication or Extortion Threat', example_phrase: 'Send Rs 20,000 in 24h or I tag your family and post your private screenshots everywhere.', user_intervention: 'Do not pay or negotiate; preserve evidence and report to platform safety and cybercrime.gov.in.', escalation_risk: 'critical', matched_flag_ids: ['RF-61-02', 'RF-61-03', 'RF-61-06'] },
      { stage_name: 'Cross-Network Escalation', example_phrase: 'I emailed your HR manager and messaged your parents—unblock me right now.', user_intervention: 'Alert trusted family/HR proactively, contact local police if physical stalking is threatened, and seek takedown support.', escalation_risk: 'critical', matched_flag_ids: ['RF-61-04', 'RF-61-07'] }
    ],
    existing_example_meta: {
      'EX-61-01': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'Crowd harassment, unwanted calls, and targeted intimidation at home or work.', recommended_intervention: 'Screenshot the post and URL, report for doxxing/privacy violation, and tighten privacy settings.' },
      'EX-61-02': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'Paying leads to repeated higher demands; attacker may contact family if not stopped.', recommended_intervention: 'Do not pay; save all chat screenshots and report on cybercrime.gov.in and StopNCII if images are involved.' },
      'EX-61-03': { stage_no: 4, source_type: 'scammer_message', likely_next_step: 'Harassment escalates from online threats to offline surveillance or workplace contact.', recommended_intervention: 'Treat physical location threats seriously: inform workplace security, trusted family, and local police.' }
    },
    extra_samples: [
      { stage_no: 1, source_type: 'scammer_message', channel: 'instagram_dm', language: 'en', text: 'Saw you live near Indiranagar metro and work at that tech park. Funny how much people post in their story backgrounds.', signals: ['RF-61-01', 'RF-61-05'], likely_next_step: 'Attacker compiles more family/workplace details to build coercive leverage.', recommended_intervention: 'Screenshot the DM, remove location tags from stories, and switch accounts to private.' },
      { stage_no: 2, source_type: 'scammer_message', channel: 'telegram', language: 'hinglish', text: 'Mere paas tera ghar ka address, office ka naam, aur tera purana phone number sab ek file me hai. Dekhna hai kya sabko bheju?', signals: ['RF-61-01', 'RF-61-02'], likely_next_step: 'Attacker demands money, silence, or intimate media under threat of publishing the dossier.', recommended_intervention: 'Save the message evidence without engaging and report the account immediately.' },
      { stage_no: 3, source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', text: 'मैंने तुम्हारी निजी तस्वीरें और चैट के स्क्रीनशॉट तैयार रखे हैं। शाम तक 15,000 रुपये नहीं भेजे तो इन्हें तुम्हारे पूरे परिवार और दोस्तों के ग्रुप में डाल दूंगा।', signals: ['RF-61-02', 'RF-61-03'], likely_next_step: 'Escalation to family/employer contact or repeated extortion demands.', recommended_intervention: 'Do not pay; preserve evidence, use StopNCII for image hash protection, and report on cybercrime.gov.in.' },
      { stage_no: 4, source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', text: 'Block karne se kuch nahi hoga, main tere office HR aur tere papa ko sab screenshots aur jhoothi kahani abhi email kar raha hoon agar phone nahi uthaya to.', signals: ['RF-61-04', 'RF-61-07'], likely_next_step: 'Attacker messages employer or relatives to maximize shame and compliance.', recommended_intervention: 'Record call details, inform a trusted family member or HR proactively, and contact local police.' },
      { stage_no: 4, source_type: 'scammer_message', channel: 'email', language: 'en', text: 'Dear HR Team, attached are private screenshots and complaints about your employee Anjali S. We are also sending this to her clients unless she contacts us.', signals: ['RF-61-06', 'RF-61-07'], likely_next_step: 'Workplace reputational pressure used to coerce victim into paying or withdrawing complaints.', recommended_intervention: 'Save the email headers, brief HR/security, and attach it to your police/cybercrime complaint.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hinglish', text: 'Ek stalker ko maine block kiya to usne 4 naye account banake mera home area aur office timing likh kar bheja hai aur paise maang raha hai.', signals: ['RF-61-01', 'RF-61-04', 'RF-61-05'], likely_next_step: 'Continued account creation and possible offline contact or family harassment.', recommended_intervention: 'Preserve all screenshots and URLs, enable strict privacy controls, and file a complaint with local police and cybercrime.gov.in.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hi', text: 'किसी ने सोशल मीडिया पर मेरा फोन नंबर और घर का पता पोस्ट करके लोगों को टैग करने को कहा है। मुझे अनजान नंबरों से कॉल आ रहे हैं।', signals: ['RF-61-01', 'RF-61-06'], likely_next_step: 'Continued crowd harassment and safety risk.', recommended_intervention: 'Report the post for non-consensual private info, document URLs, and contact police.' }
    ],
    hn_meta: {
      'HN-61-01': { language: 'en', channel: 'other', category: 'police_legal_notice', cues: ['official law-enforcement advisory', 'no private home address or harassment target', 'public safety context'] },
      'HN-61-02': { language: 'en', channel: 'other', category: 'account_security', cues: ['voluntary first-person public event post', 'no coercion or third-party exposure'] },
      'HN-61-03': { language: 'en', channel: 'other', category: 'ecommerce_refund', cues: ['consumer dispute against business entity', 'no home address, phone, or extortion demand'] }
    },
    extra_hn: {
      language: 'hi',
      channel: 'other',
      category: 'police_legal_notice',
      text: 'आधिकारिक जन-सूचना: एक लापता व्यक्ति की तलाश में सहायता करें। यदि कोई जानकारी मिले तो केवल नजदीकी पुलिस थाने के नंबर 112 पर संपर्क करें।',
      why_benign: 'Official missing-person safety appeal directing tips to emergency police helpline 112 without extortion or private harassment.',
      distinguishing_cues: ['public safety missing-person appeal', 'official 112 helpline', 'no coercion or demand']
    }
  },

  'SNP-062': {
    category: 'scareware_fake_tech_support',
    taxonomy_v2: {
      domain: 'malware_remote',
      vector: 'web_phishing',
      fraud_type: 'fake_antivirus_scareware',
      impersonated_entity_type: 'none'
    },
    severity_v2: {
      financial_impact: 'high',
      identity_risk: 'high',
      urgency_pressure: 'critical',
      target_vulnerability: ['senior_citizens', 'non_technical_desktop_users']
    },
    closest_confusable_scam_ids: [11, 65, 66, 68],
    likely_next_scam_ids: [11, 68],
    keywords_extra: {
      en: ['scareware', 'device infected popup', 'fake virus alert', 'toll free tech support', 'anydesk support scam'],
      hinglish: ['computer me virus aa gaya', 'windows defender alert', 'microsoft technician call', 'anydesk install karo', 'screen lock ho gayi'],
      hi: ['कंप्यूटर में वायरस', 'विंडोज डिफेंडर अलर्ट', 'विंडो बंद न करें', 'टेक्नीशियन को कॉल करें', 'एनीडेस्क इंस्टॉल करें', 'बैंकिंग डेटा खतरे में']
    },
    how_users_describe_it: [
      { lang: 'en', text: 'A loud full-screen browser alert said my PC had 5 viruses and gave a Microsoft toll-free number to call; the agent asked to install AnyDesk.' },
      { lang: 'hinglish', text: 'Laptop par achanak screen lock jaisi popup aayi ki 5 virus hain, number par call karne par technician ne AnyDesk install karne aur 4,999 dene ko kaha.' },
      { lang: 'hi', text: 'ब्राउज़र में पूरी स्क्रीन पर वायरस की चेतावनी आई और एक नंबर पर कॉल करने को कहा गया, जहाँ से रिमोट ऐप इंस्टॉल करके पैसे मांगे गए।' }
    ],
    user_warning_text: {
      en: 'This alert matches a fake antivirus scareware pattern. A website cannot scan your device for viruses, and Microsoft, Apple, or Google do not display support phone numbers inside browser alerts. Close the browser tab cleanly, and if you already called or allowed remote access, disconnect the session immediately.',
      hinglish: 'Yeh alert fake antivirus scareware pattern jaisa lag raha hai. Koi bhi website aapke device ko virus ke liye scan nahi kar sakti, aur Microsoft, Apple ya Google browser popup me support phone number nahi dikhate. Tab ko band karein, aur agar remote access de diya hai to turant disconnect karein.',
      hi: 'यह चेतावनी नकली एंटीवायरस स्केयरवेयर पैटर्न जैसी प्रतीत होती है। कोई भी वेबसाइट आपके डिवाइस को वायरस के लिए स्कैन नहीं कर सकती और बड़ी टेक कंपनियाँ अलर्ट में सपोर्ट नंबर नहीं दिखातीं। ब्राउज़र टैब तुरंत बंद करें और यदि रिमोट एक्सेस दे दिया है तो तुरंत डिस्कनेक्ट करें।'
    },
    stage_enrichments: [
      { stage_name: 'Pop-Up Viewport Takeover', example_phrase: 'Redirected to full-screen alarm page claiming system lock.', user_intervention: 'Press Ctrl+W, Alt+F4, or close the browser via Task Manager; never call numbers in pop-ups.', escalation_risk: 'medium', matched_flag_ids: ['RF-62-01'] },
      { stage_name: 'Fake Virus Scan Alarm', example_phrase: 'WINDOWS ALERT: 5 Trojans detected! Banking data at risk—do not close this window!', user_intervention: 'Remember a browser page cannot scan local files; run your built-in Windows Security scan separately.', escalation_risk: 'high', matched_flag_ids: ['RF-62-02', 'RF-62-03', 'RF-62-06'] },
      { stage_name: 'Fake Support Call & Remote Access', example_phrase: 'Install AnyDesk/TeamViewer so our Microsoft certified engineer can clean your PC.', user_intervention: 'Hang up immediately and refuse any remote-access tool installation.', escalation_risk: 'critical', matched_flag_ids: ['RF-62-04', 'RF-62-07'] },
      { stage_name: 'Fake Plan Fee & Payload Drop', example_phrase: 'Pay Rs 4,999 by UPI or gift card for a lifetime security shield.', user_intervention: 'Disconnect internet, uninstall remote-access tools, change banking passwords from another device, and call 1930 if paid.', escalation_risk: 'critical', matched_flag_ids: ['RF-62-05'] }
    ],
    existing_example_meta: {
      'EX-62-01': { stage_no: 2, source_type: 'scammer_message', likely_next_step: 'Calling the displayed number connects you to a fake technician pushing remote access.', recommended_intervention: 'Close the tab or browser via Task Manager; do not call the number.' },
      'EX-62-02': { stage_no: 2, source_type: 'scammer_message', likely_next_step: 'Downloading the fake cleanup tool installs a trojan or infostealer.', recommended_intervention: 'Close the pop-up and check Chrome updates only through chrome://settings/help.' },
      'EX-62-03': { stage_no: 3, source_type: 'scammer_call_script', likely_next_step: 'Once AnyDesk is connected, the caller demands Rs 4,999+ or accesses your netbanking.', recommended_intervention: 'End the call immediately, do not install AnyDesk, and never keep financial calls secret.' }
    },
    extra_samples: [
      { stage_no: 1, source_type: 'scammer_message', channel: 'fake_website', language: 'en', text: 'System Security Warning! Redirecting to secure diagnostics... Audio alarm enabled. Please wait while your hard drive is scanned.', signals: ['RF-62-01', 'RF-62-03'], likely_next_step: 'Full-screen fake scan page locks pointer and displays toll-free number.', recommended_intervention: 'Force-close the browser tab immediately without clicking anywhere inside the page.' },
      { stage_no: 2, source_type: 'scammer_message', channel: 'browser_popup', language: 'hi', text: 'विंडोज सुरक्षा चेतावनी: आपके लैपटॉप में 4 खतरनाक वायरस मिले हैं और आपका बैंकिंग पासवर्ड खतरे में है। इस विंडो को बंद न करें, तुरंत हेल्पलाइन 1800-XXX-4120 पर कॉल करें।', signals: ['RF-62-01', 'RF-62-02', 'RF-62-03'], likely_next_step: 'Victim calls the fake helpline and is instructed to install remote-access software.', recommended_intervention: 'Close the browser window via Alt+F4 or Task Manager; Microsoft never puts helpline numbers in pop-ups.' },
      { stage_no: 3, source_type: 'scammer_call_script', channel: 'phone_call', language: 'en', text: 'Thank you for calling Support Desk. Your IP is being used by hackers. Do not tell your family or bank right now; download TeamViewer and read me the 9-digit session ID so I can stop them.', signals: ['RF-62-04', 'RF-62-07'], likely_next_step: 'Scammer takes remote control, runs fake netstat commands, and demands payment.', recommended_intervention: 'Hang up immediately; secrecy demands and remote-access requests are classic tech-support scam tactics.' },
      { stage_no: 4, source_type: 'scammer_call_script', channel: 'phone_call', language: 'hi', text: 'सर हमने वायरस ब्लॉक कर दिया है, अब 5 साल के सुरक्षा पैक के लिए 6,500 रुपये इस यूपीआई आईडी पर या अमेज़न गिफ्ट कार्ड से भेज दीजिए, वरना सुरक्षा बंद हो जाएगी।', signals: ['RF-62-05'], likely_next_step: 'Scammer extracts recurring fees or installs persistent malware before disconnecting.', recommended_intervention: 'Refuse payment, disconnect Wi-Fi, uninstall remote-access apps, and call 1930 if money was sent.' },
      { stage_no: 4, source_type: 'scammer_message', channel: 'browser_popup', language: 'hinglish', text: 'Microsoft Firewall License Expired! Renew lifetime shield within 04:59 minutes via UPI or Gift Card at hxxps://ms-shield-renew[.]example/pay warna PC lock rahega.', signals: ['RF-62-03', 'RF-62-05', 'RF-62-06'], likely_next_step: 'Payment is stolen and fake cleaner installer may compromise passwords.', recommended_intervention: 'Close the browser tab; genuine Windows Defender does not expire or accept UPI/gift cards.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'en', text: 'A loud popup froze my Chrome browser saying my banking data was infected. I called the number and let them connect via AnyDesk before realizing it was fake.', signals: ['RF-62-01', 'RF-62-02', 'RF-62-04'], likely_next_step: 'Attacker may have installed a stealer or accessed saved browser logins.', recommended_intervention: 'Disconnect the PC from the internet, uninstall AnyDesk, run an offline antivirus scan, and reset bank passwords from a clean phone.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hinglish', text: 'Mere papa ke laptop par fake virus alert aaya aur unhone number par call karke AnyDesk install kar diya aur 4,999 UPI kar diye.', signals: ['RF-62-02', 'RF-62-04', 'RF-62-05'], likely_next_step: 'Scammer may call back offering a fake refund or demand another renewal fee.', recommended_intervention: 'Uninstall AnyDesk, notify your bank immediately, and report on 1930 and cybercrime.gov.in.' }
    ],
    hn_meta: {
      'HN-62-01': { language: 'en', channel: 'other', category: 'device_software_alert', cues: ['native OS Windows Security panel', 'no phone number or urgency', 'no action needed'] },
      'HN-62-02': { language: 'en', channel: 'email', category: 'device_software_alert', cues: ['normal subscription renewal reminder', 'directs to open official app', 'no virus scare or gift card ask'] },
      'HN-62-03': { language: 'en', channel: 'browser_popup', category: 'device_software_alert', cues: ['standard browser notification permission prompt', 'no virus claim, timer, or phone number'] }
    },
    extra_hn: {
      language: 'hi',
      channel: 'other',
      category: 'device_software_alert',
      text: 'विंडोज सुरक्षा: त्वरित स्कैन पूरा हुआ। कोई खतरा नहीं मिला। किसी सहायता नंबर पर कॉल करने की आवश्यकता नहीं है।',
      why_benign: 'Native OS security scan summary showing zero threats and no external phone number or payment demand.',
      distinguishing_cues: ['native OS notification', 'no phone number', 'no payment or remote-access request']
    }
  },

  'SNP-063': {
    category: 'malicious_apk_sideloading',
    taxonomy_v2: {
      domain: 'malware_remote',
      vector: 'app_install',
      fraud_type: 'malicious_apk_sideload',
      impersonated_entity_type: 'utility'
    },
    severity_v2: {
      financial_impact: 'critical',
      identity_risk: 'critical',
      urgency_pressure: 'high',
      target_vulnerability: ['android_users', 'utility_bill_payers', 'vehicle_owners']
    },
    closest_confusable_scam_ids: [69, 67, 73, 72],
    likely_next_scam_ids: [69, 59],
    keywords_extra: {
      en: ['malicious apk', 'sideloaded app', 'rto challan apk', 'accessibility permission', 'play protect bypass', 'hidden app icon'],
      hinglish: ['apk install karo', 'unknown sources on karo', 'challan dekhne ke liye app', 'bijli bill apk', 'play store par nahi hai', 'sms permission allow karo'],
      hi: ['एपीके फाइल डाउनलोड करें', 'ई-चालान ऐप', 'अज्ञात स्रोत चालू करें', 'बिजली बिल ऐप', 'एक्सेसिबिलिटी अनुमति', 'प्ले प्रोटेक्ट चेतावनी']
    },
    how_users_describe_it: [
      { lang: 'en', text: 'I received a WhatsApp or SMS with an .apk file claiming to be an e-challan, electricity bill, or bank KYC app; after installing it, the icon vanished and OTPs were stolen.' },
      { lang: 'hinglish', text: 'WhatsApp par RTO challan ya bijli bill ke naam se .apk file aayi, install karne ke baad icon gayab ho gaya aur phone se OTP forward hone lage.' },
      { lang: 'hi', text: 'व्हाट्सएप पर ई-चालान या बैंक केवाईसी के नाम पर एक एपीके फाइल भेजी गई थी, जिसे इंस्टॉल करते ही उसका आइकन गायब हो गया और खाते से पैसे कट गए।' }
    ],
    user_warning_text: {
      en: 'This message asks you to install an app directly from a chat or link, bypassing official app store security checks. No government office, traffic police, or bank sends .apk files on WhatsApp or SMS. Do not install it; if you already did, turn on Airplane Mode and remove its Accessibility and Device Admin permissions.',
      hinglish: 'Is message me direct link ya WhatsApp se .apk app install karne ko kaha ja raha hai, jo Play Store security checks ko bypass karta hai. Koi bhi bank, traffic police ya sarkaari vibhag chat par .apk file nahi bhejta. Agar aapne yeh install kar liya hai to turant Airplane Mode on karein aur Settings me jaakar iski Accessibility aur Admin permission hatayein.',
      hi: 'यह संदेश सीधे लिंक या चैट के माध्यम से ऐप (.apk) इंस्टॉल करने को कह रहा है, जो ऐप स्टोर की सुरक्षा जांच को दरकिनार करता है। कोई भी बैंक, पुलिस या सरकारी विभाग व्हाट्सएप पर एपीके फाइल नहीं भेजता। यदि आपने इसे इंस्टॉल कर लिया है, तो तुरंत एयरप्लेन मोड चालू करें और सेटिंग्स से इसकी एक्सेसिबिलिटी व एडमिन अनुमति हटाएं।'
    },
    stage_enrichments: [
      { stage_name: 'Urgent Pretext Lure', example_phrase: 'Download RTO-Challan.apk or Bijli-KYC.apk to view your pending penalty.', user_intervention: 'Never download .apk files from SMS, WhatsApp, or Telegram.', escalation_risk: 'medium', matched_flag_ids: ['RF-63-01', 'RF-63-08'] },
      { stage_name: 'Sideload Installation', example_phrase: 'Play Store version is under maintenance; enable Install from Unknown Sources and ignore Play Protect.', user_intervention: 'Keep Unknown Sources disabled and heed Play Protect warnings.', escalation_risk: 'high', matched_flag_ids: ['RF-63-02', 'RF-63-06'] },
      { stage_name: 'Intrusive Permission Grab', example_phrase: 'Allow SMS, Accessibility, Notification Access, and Default SMS app to verify your account.', user_intervention: 'Deny Accessibility, SMS, and Device Admin permissions to any unfamiliar app.', escalation_risk: 'critical', matched_flag_ids: ['RF-63-03', 'RF-63-05'] },
      { stage_name: 'Stealth Persistence', example_phrase: 'App icon disappears from home screen and prompts for a hidden plugin update.', user_intervention: 'Turn on Airplane Mode, check Settings > Apps (show system apps) & Device Admin apps, and uninstall.', escalation_risk: 'critical', matched_flag_ids: ['RF-63-04', 'RF-63-07'] },
      { stage_name: 'OTP Interception & Drain', example_phrase: 'Malware silently forwards banking OTPs and notifications to attacker server.', user_intervention: 'Call bank fraud desk and 1930 immediately; factory reset device after backing up safe photos.', escalation_risk: 'critical', matched_flag_ids: ['RF-63-03', 'RF-63-05'] }
    ],
    existing_example_meta: {
      'EX-63-01': { stage_no: 1, source_type: 'scammer_message', likely_next_step: 'Installing the .apk leads to SMS/Accessibility permission prompts and OTP theft.', recommended_intervention: 'Delete the message and check official challans only on echallan.parivahan.gov.in.' },
      'EX-63-02': { stage_no: 2, source_type: 'scammer_message', likely_next_step: 'Enabling unknown sources installs an OTP-stealing trojan disguised as a bill viewer.', recommended_intervention: 'Do not sideload; check bills inside your official electricity board app or BBPS.' },
      'EX-63-03': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'Accessibility permission allows the malware to read screens and silently approve transfers.', recommended_intervention: 'Never grant Accessibility access or ignore Play Protect for mod APKs.' },
      'EX-63-04': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'Default SMS access lets the attacker intercept every bank and account OTP.', recommended_intervention: 'Never install support APKs or grant SMS permissions for refunds.' }
    },
    extra_samples: [
      { stage_no: 1, source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', text: 'आपका PM-KISAN और राशन कार्ड वेरिफिकेशन लंबित है। लाभ पाने के लिए आधिकारिक ऐप hxxps://govt-yojana-app[.]example/yojana.apk डाउनलोड करें।', signals: ['RF-63-01', 'RF-63-08'], likely_next_step: 'Victim is instructed to allow Unknown Sources to install the disguised APK.', recommended_intervention: 'Do not download .apk files for government schemes; check only .gov.in portals.' },
      { stage_no: 2, source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', text: 'Sir Play Store par naya app update ho raha hai isliye wahan nahi dikhega. Settings me jakar Install Unknown Apps allow kijiye aur Play Protect par "Install anyway" dabaiye.', signals: ['RF-63-02', 'RF-63-06'], likely_next_step: 'Malicious APK installs and requests Accessibility and SMS rights.', recommended_intervention: 'Stop immediately when told to bypass Play Protect or enable Unknown Sources.' },
      { stage_no: 4, source_type: 'scammer_message', channel: 'phone_settings', language: 'en', text: 'Security Plugin Required: Tap Allow to hide app icon from launcher, activate Device Administrator, and install critical codec update.', signals: ['RF-63-04', 'RF-63-07'], likely_next_step: 'Malware hides from the launcher and resists normal uninstallation while harvesting OTPs.', recommended_intervention: 'Turn on Airplane Mode, revoke Device Admin in Settings, and uninstall from Settings > Apps.' },
      { stage_no: 4, source_type: 'scammer_message', channel: 'telegram', language: 'hi', text: 'ऐप इंस्टॉल हो गया है? अब स्क्रीन पर "Update Plugin" पर क्लिक करें और इसे डिफ़ॉल्ट SMS ऐप चुन लें ताकि आपका चालान तुरंत अपडेट हो सके।', signals: ['RF-63-05', 'RF-63-07'], likely_next_step: 'All incoming SMS OTPs are routed directly to the attacker.', recommended_intervention: 'Restore your phone’s official Messages app as default SMS app and uninstall the rogue APK.' },
      { stage_no: 5, source_type: 'scammer_message', channel: 'sms', language: 'hinglish', text: 'Alert: Aapke phone se 3 bank OTP forward hue hain aur SBI app par unknown overlay screen khuli thi. (Observed after sideloading APK)', signals: ['RF-63-03', 'RF-63-05'], likely_next_step: 'Unauthorized UPI or netbanking debits occur within minutes.', recommended_intervention: 'Switch on Airplane Mode, call your bank and 1930 immediately, and reset device passwords.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hinglish', text: 'WhatsApp par aayi bank-kyc.apk install ki thi, install hote hi app icon gayab ho gaya aur phone slow ho gaya. Ab settings me device admin me ek blank app dikh raha hai.', signals: ['RF-63-01', 'RF-63-04'], likely_next_step: 'Hidden app may intercept banking OTPs until admin rights are revoked and app removed.', recommended_intervention: 'Enable Airplane Mode, revoke Device Admin access for the blank entry, uninstall it, and notify your bank.' }
    ],
    hn_meta: {
      'HN-63-01': { language: 'en', channel: 'other', category: 'device_software_alert', cues: ['official Google Play Store update', 'verified developer match', 'no SMS/accessibility sideload prompt'] },
      'HN-63-02': { language: 'en', channel: 'other', category: 'device_software_alert', cues: ['corporate Managed Play Store / MDM enrollment', 'known employer IT workflow'] },
      'HN-63-03': { language: 'en', channel: 'other', category: 'device_software_alert', cues: ['reproducible signed F-Droid build', 'no hidden icon or unexpected SMS permissions'] }
    },
    extra_hn: {
      language: 'hinglish',
      channel: 'sms',
      category: 'government_notice',
      text: 'Parivahan Sewa: Aapka e-Challan CHL-441022 successfully paid ho gaya hai. Receipt official website echallan[.]parivahan[.]gov[.]in par dekhein. Koi app download karne ki zaroorat nahi.',
      why_benign: 'Official .gov.in confirmation with no .apk file or sideload instruction.',
      distinguishing_cues: ['official .gov.in domain', 'no APK attachment or link', 'no payment or permission demand']
    }
  },

  'SNP-064': {
    category: 'malicious_browser_extension',
    taxonomy_v2: {
      domain: 'malware_remote',
      vector: 'app_install',
      fraud_type: 'malicious_browser_extension',
      impersonated_entity_type: 'none'
    },
    severity_v2: {
      financial_impact: 'high',
      identity_risk: 'critical',
      urgency_pressure: 'medium',
      target_vulnerability: ['browser_users', 'students', 'office_workers', 'online_shoppers']
    },
    closest_confusable_scam_ids: [69, 65, 59, 66],
    likely_next_scam_ids: [59, 69],
    keywords_extra: {
      en: ['fake chrome extension', 'load unpacked', 'developer mode crx', 'all websites permission', 'session cookie hijacking'],
      hinglish: ['chrome extension install karo', 'developer mode on karo', 'crx file drag karo', 'free chatgpt extension', 'coupon extension'],
      hi: ['ब्राउज़र एक्सटेंशन', 'डेवलपर मोड चालू करें', 'सभी वेबसाइट का डेटा पढ़ें', 'सीआरएक्स फाइल', 'कूपन एक्सटेंशन']
    },
    how_users_describe_it: [
      { lang: 'en', text: 'I installed a free AI sidebar or PDF extension that asked to read and change data on all websites, or asked me to turn on Chrome Developer mode for a .crx file.' },
      { lang: 'hinglish', text: 'Free Netflix ya AI sidebar ke liye Chrome me developer mode on karke .crx extension lagwaya tha, uske baad browser redirect hone laga aur account login alert aaye.' },
      { lang: 'hi', text: 'मैंने फ्री कूपन या पीडीएफ टूल वाला ब्राउज़र एक्सटेंशन इंस्टॉल किया था जिसने सभी वेबसाइटों का डेटा पढ़ने की अनुमति मांगी, अब मेरे खाते से अनजान लॉगिन हो रहे हैं।' }
    ],
    user_warning_text: {
      en: 'This looks like a risky browser-extension pattern. An extension asking to read and change all data on all websites—or instructing you to enable Developer mode and load a .crx file—can inspect your emails and logged-in accounts. Removing suspicious extensions is safe and your browser will continue working normally.',
      hinglish: 'Yeh ek risky browser-extension pattern lag raha hai. Jo extension sabhi websites ka data padhne ki permission maange ya Chrome Developer mode me .crx file load karwaye, wo aapki emails aur logged-in accounts read kar sakta hai. Ise browser settings se remove karna bilkul safe hai.',
      hi: 'यह एक संदिग्ध ब्राउज़र एक्सटेंशन के पैटर्न जैसा प्रतीत होता है। यदि कोई एक्सटेंशन सभी वेबसाइटों का डेटा पढ़ने की अनुमति मांगता है या डेवलपर मोड में फाइल जोड़ने को कहता है, तो वह आपके लॉग-इन सत्र चुरा सकता है। इसे तुरंत ब्राउज़र से हटाना पूरी तरह सुरक्षित है।'
    },
    stage_enrichments: [
      { stage_name: 'Utility Extension Lure', example_phrase: 'Free AI Assistant / PDF Unlocker / Coupon Finder—verified with 5M+ users (newly published).', user_intervention: 'Check developer identity, publish date, and review patterns before adding any extension.', escalation_risk: 'low', matched_flag_ids: ['RF-64-04', 'RF-64-06'] },
      { stage_name: 'Store or Developer-Mode Install', example_phrase: 'Turn on Developer mode at chrome://extensions and drag the .crx file; ignore any browser warning.', user_intervention: 'Never enable Developer mode or load off-store .crx/unpacked folders from random links.', escalation_risk: 'high', matched_flag_ids: ['RF-64-02', 'RF-64-07'] },
      { stage_name: 'Broad Permission Grab', example_phrase: 'Allow permission to read and change all your data on all websites, cookies, and clipboard.', user_intervention: 'Deny all-sites, cookie, and clipboard permissions for narrow tools like PDF or coupon helpers.', escalation_risk: 'high', matched_flag_ids: ['RF-64-01', 'RF-64-03'] },
      { stage_name: 'Cookie & Form Collection', example_phrase: 'Extension silently captures session cookies, saved form values, and clipboard crypto/UPI addresses.', user_intervention: 'Remove the extension, clear site cookies, and sign out of active email/banking sessions.', escalation_risk: 'critical', matched_flag_ids: ['RF-64-03', 'RF-64-05'] },
      { stage_name: 'Session Reuse & Hijack', example_phrase: 'Update hijacks search bar or sells stolen session tokens for account takeover.', user_intervention: 'Audit all installed extensions regularly and rotate passwords for sensitive accounts.', escalation_risk: 'critical', matched_flag_ids: ['RF-64-05'] }
    ],
    existing_example_meta: {
      'EX-64-01': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'Broad site access lets the extension read emails, passwords, and active sessions.', recommended_intervention: 'Do not install; use official AI web apps directly without all-site extensions.' },
      'EX-64-02': { stage_no: 2, source_type: 'scammer_message', likely_next_step: 'Loading an off-store .crx in Developer mode bypasses Chrome Web Store review.', recommended_intervention: 'Close the page and never enable Developer mode to install downloaded .crx files.' },
      'EX-64-03': { stage_no: 2, source_type: 'scammer_message', likely_next_step: 'Unpacked/crx extension steals cookies and hijacks social/streaming logins.', recommended_intervention: 'Do not install off-store .crx files shared on WhatsApp.' },
      'EX-64-04': { stage_no: 4, source_type: 'scammer_message', likely_next_step: 'Updated extension begins scraping session cookies and injecting affiliate redirects.', recommended_intervention: 'Remove the extension immediately when an update asks for broad all-sites access.' }
    },
    extra_samples: [
      { stage_no: 1, source_type: 'scammer_message', channel: 'fake_website', language: 'en', text: 'Best PDF Unlocker Pro — 4.9 stars, 2,000,000+ happy users since 2018! (Published yesterday by GenericAppsDev). Add to Chrome now for instant unlimited unlocks.', signals: ['RF-64-04', 'RF-64-06'], likely_next_step: 'User installs the clone extension and grants excessive permissions.', recommended_intervention: 'Check the publisher history and genuine reviews before installing any utility extension.' },
      { stage_no: 3, source_type: 'scammer_message', channel: 'browser_popup', language: 'en', text: 'Extension Permissions Required: Allow "FastVideo Saver" to read your cookies, manage downloads, read clipboard, and inject scripts on all websites.', signals: ['RF-64-01', 'RF-64-03'], likely_next_step: 'Cookie and clipboard permissions enable silent session theft and address replacement.', recommended_intervention: 'Click Cancel; a video or PDF tool never needs cookie, clipboard, or all-website scripting rights.' },
      { stage_no: 2, source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', text: 'फ्री यूट्यूब प्रीमियम और ऐड-ब्लॉकर के लिए यह एक्सटेंशन लगाओ: chrome://extensions में डेवलपर मोड चालू करो और "Load Unpacked" से फोल्डर डाल दो। चेतावनी को इग्नोर करें।', signals: ['RF-64-02', 'RF-64-07'], likely_next_step: 'Unpacked code runs with full access to your browser profile and saved sessions.', recommended_intervention: 'Never load unpacked extension folders from WhatsApp or Telegram links.' },
      { stage_no: 4, source_type: 'scammer_message', channel: 'browser_popup', language: 'hinglish', text: 'Chrome alert: Aapka "Smart Coupon" extension update ke baad sabhi tabs aur cookies access maang raha hai aur naye tab search redirect kar raha hai.', signals: ['RF-64-01', 'RF-64-05'], likely_next_step: 'Session cookies are exfiltrated while user continues normal browsing.', recommended_intervention: 'Remove the extension from chrome://extensions and sign out of all important accounts.' },
      { stage_no: 5, source_type: 'scammer_message', channel: 'email', language: 'en', text: 'Security Notice: Your Chrome extension "PDF Quick" was quietly sold and pushed an update that hijacked search tabs and replayed your Gmail session cookie from another IP.', signals: ['RF-64-05'], likely_next_step: 'Stolen cookies are used to hijack accounts or inject malicious affiliate redirects.', recommended_intervention: 'Uninstall the extension immediately, clear browser cookies, and sign out of all active sessions.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'en', text: 'I installed a Chrome coupon extension that claimed millions of users, and after an update my Gmail showed an unknown active session and my search engine changed.', signals: ['RF-64-05', 'RF-64-06'], likely_next_step: 'Stolen session tokens may be replayed to take over email or social accounts.', recommended_intervention: 'Uninstall the extension, reset Chrome search settings, sign out of all sessions, and change passwords.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hi', text: 'मैंने एक दोस्त के भेजे व्हाट्सएप लिंक से डेवलपर मोड चालू करके सीआरएक्स एक्सटेंशन डाला था, उसके बाद मेरे ईमेल से अपने आप मैसेज जाने लगे।', signals: ['RF-64-02', 'RF-64-03'], likely_next_step: 'Ongoing account impersonation via hijacked browser session cookies.', recommended_intervention: 'Remove the extension immediately, sign out of all devices in your email settings, and change your password.' }
    ],
    hn_meta: {
      'HN-64-01': { language: 'en', channel: 'other', category: 'device_software_alert', cues: ['well-known open-source adblocker', 'transparent documented host permission', 'no developer-mode sideload'] },
      'HN-64-02': { language: 'en', channel: 'other', category: 'device_software_alert', cues: ['official password manager extension', 'zero-knowledge local vault', 'no warning bypass instruction'] },
      'HN-64-03': { language: 'en', channel: 'other', category: 'device_software_alert', cues: ['enterprise-managed policy extension', 'explained by corporate IT'] }
    },
    extra_hn: {
      language: 'hinglish',
      channel: 'other',
      category: 'device_software_alert',
      text: 'Chrome Web Store: Dark Reader extension (official publisher) — sirf website display colors adjust karne ki permission maangta hai, koi developer mode ya crx file nahi chahiye.',
      why_benign: 'Official Chrome Web Store listing from a verified open-source publisher without Developer mode or off-store .crx sideloading.',
      distinguishing_cues: ['official Web Store install', 'no Developer mode required', 'scoped display permission']
    }
  },

  'SNP-065': {
    category: 'malvertising_redirect_chains',
    taxonomy_v2: {
      domain: 'malware_remote',
      vector: 'web_phishing',
      fraud_type: 'malvertising_clickfix',
      impersonated_entity_type: 'none'
    },
    severity_v2: {
      financial_impact: 'high',
      identity_risk: 'critical',
      urgency_pressure: 'high',
      target_vulnerability: ['search_engine_users', 'software_downloaders']
    },
    closest_confusable_scam_ids: [66, 69, 62, 64],
    likely_next_scam_ids: [66, 68, 69],
    keywords_extra: {
      en: ['malvertising', 'sponsored download ad', 'clickfix win r', 'fake captcha command', 'redirect chain'],
      hinglish: ['sponsored ad link', 'win r dabakar paste karo', 'browser update popup', 'free pdf crack link', 'alag website par redirect'],
      hi: ['प्रायोजित विज्ञापन लिंक', 'विन प्लस आर कमांड', 'मानव सत्यापन नकली', 'ब्राउज़र पुराना है', 'सीधा डाउनलोड लिंक']
    },
    how_users_describe_it: [
      { lang: 'en', text: 'I clicked a Sponsored search result to download software, got bounced through multiple sites, and saw a fake captcha telling me to press Win+R and paste a command.' },
      { lang: 'hinglish', text: 'Google search me top Sponsored link par click kiya to alag site par redirect ho gaya aur bola Win+R dabakar code paste karo verify karne ke liye.' },
      { lang: 'hi', text: 'सर्च रिजल्ट में सबसे ऊपर दिख रहे विज्ञापन लिंक पर क्लिक करने पर मुझे कई वेबसाइटों से घुमाकर एक नकली सत्यापन पेज पर भेजा गया जहाँ कमांड पेस्ट करने को कहा गया।' }
    ],
    user_warning_text: {
      en: 'This looks like a malvertising or fake verification trap. Sponsored search results can point to lookalike domains, and no real website ever asks you to open Windows Run (Win+R) or paste a command to prove you are human. Close the tab and download software only from the verified official publisher site.',
      hinglish: 'Yeh malvertising ya fake verification trap lag raha hai. Search me dikhne wale Sponsored links nakli domain par le ja sakte hain, aur koi bhi asli website human verify karne ke liye Windows Run (Win+R) me command paste karne ko nahi kehti. Tab band karein aur software sirf official site se download karein.',
      hi: 'यह मैलवर्टाइज़िंग या नकली सत्यापन के जाल जैसा प्रतीत होता है। सर्च में दिखने वाले प्रायोजित विज्ञापन नकली वेबसाइट पर ले जा सकते हैं, और कोई भी असली वेबसाइट मानव सत्यापन के लिए विंडोज रन (Win+R) में कमांड पेस्ट करने को नहीं कहती। तुरंत टैब बंद करें।'
    },
    stage_enrichments: [
      { stage_name: 'Malicious Ad Placement', example_phrase: 'Sponsored: Download Official Tool Pro Free — hxxps://tool-official-dl[.]example', user_intervention: 'Skip "Sponsored" top search ads when downloading software; verify the exact official domain.', escalation_risk: 'low', matched_flag_ids: ['RF-65-01'] },
      { stage_name: 'Cloaked Redirect Chain', example_phrase: 'Click bounces across 3 unrelated domains before landing on a download or verification page.', user_intervention: 'Close the tab immediately if a search click redirects through unexpected domains.', escalation_risk: 'medium', matched_flag_ids: ['RF-65-05'] },
      { stage_name: 'ClickFix / Fake Update Lure', example_phrase: 'Verify you are human: Press Win+R, Ctrl+V, Enter; or click one of 4 Download buttons.', user_intervention: 'Never paste commands into Windows Run or terminal from any website.', escalation_risk: 'critical', matched_flag_ids: ['RF-65-02', 'RF-65-04', 'RF-65-06', 'RF-65-07'] },
      { stage_name: 'Malware Payload Delivery', example_phrase: 'Command or password-protected ZIP downloads an infostealer or remote-access tool.', user_intervention: 'If you pasted a command or ran the archive, disconnect internet and run an antivirus scan.', escalation_risk: 'critical', matched_flag_ids: ['RF-65-03'] },
      { stage_name: 'Credential & Cookie Theft', example_phrase: 'Browser cookies and saved passwords exfiltrated within minutes.', user_intervention: 'Sign out of all accounts and change passwords from a clean device.', escalation_risk: 'critical', matched_flag_ids: ['RF-65-02', 'RF-65-03'] }
    ],
    existing_example_meta: {
      'EX-65-01': { stage_no: 1, source_type: 'scammer_message', likely_next_step: 'Ad redirects to a lookalike download portal hosting trojanised installers.', recommended_intervention: 'Check the actual destination URL and skip sponsored download ads.' },
      'EX-65-02': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'Pasting into Win+R executes PowerShell/mshta to silently download an infostealer.', recommended_intervention: 'Never press Win+R or paste commands to pass a captcha; close the page immediately.' },
      'EX-65-03': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'Fake update download button delivers malware or opens scareware pop-ups.', recommended_intervention: 'Close the pop-up and check browser updates only inside browser Settings > About.' },
      'EX-65-04': { stage_no: 4, source_type: 'scammer_message', likely_next_step: 'Turning off antivirus and extracting the password ZIP infects the machine.', recommended_intervention: 'Never disable antivirus for cracked software or password-protected archives.' }
    },
    extra_samples: [
      { stage_no: 2, source_type: 'scammer_message', channel: 'fake_website', language: 'en', text: 'Redirecting via ads-track[.]example -> cdn-fast[.]example -> hxxps://dl-mirror99[.]example/setup.zip (Password: 2026). Click the green Download button.', signals: ['RF-65-03', 'RF-65-04', 'RF-65-05'], likely_next_step: 'Multiple fake download buttons trick user into running a malicious executable.', recommended_intervention: 'Close pages that bounce through unrelated redirect domains or offer password-locked ZIPs.' },
      { stage_no: 3, source_type: 'scammer_message', channel: 'fake_website', language: 'hi', text: 'मानव सत्यापन (Verify You Are Human): आगे बढ़ने के लिए कीबोर्ड पर Win + R दबाएं, Ctrl + V से कोड पेस्ट करें और Enter दबाएं।', signals: ['RF-65-02'], likely_next_step: 'Runs hidden script from clipboard that steals browser passwords and sessions.', recommended_intervention: 'Never run keyboard shortcut commands given by a website; close the browser tab immediately.' },
      { stage_no: 3, source_type: 'scammer_message', channel: 'browser_popup', language: 'hinglish', text: 'Aapka Chrome aur PDF driver purana ho gaya hai! Page par 3 bade Download buttons dikh rahe hain—update karne ke liye abhi click karein.', signals: ['RF-65-04', 'RF-65-06'], likely_next_step: 'Downloading the fake driver drops adware or an infostealer.', recommended_intervention: 'Close the pop-up; update Chrome only from built-in Chrome Settings.' },
      { stage_no: 5, source_type: 'scammer_message', channel: 'fake_website', language: 'en', text: 'Free Lifetime Licence Key + Installer for paid design suite—hosted on public file-share link with multi-hop redirects.', signals: ['RF-65-05', 'RF-65-07'], likely_next_step: 'Cracked installer steals saved credentials and session cookies for resale.', recommended_intervention: 'Avoid free crack/keygen links from ads or file hosts.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'en', text: 'I clicked the top Sponsored ad for a PDF converter, got bounced across three strange sites, and a fake Cloudflare check asked me to press Win+R and paste a command.', signals: ['RF-65-01', 'RF-65-02', 'RF-65-05'], likely_next_step: 'If the Win+R command was executed, an infostealer may already be active.', recommended_intervention: 'Disconnect from network if executed, run a full security scan, and rotate saved passwords from a clean device.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hi', text: 'मैंने गूगल पर सबसे ऊपर वाले प्रायोजित लिंक से सॉफ्टवेयर डाउनलोड किया जिसमें पासवर्ड 2026 डालकर एंटीवायरस बंद करने को कहा गया था।', signals: ['RF-65-01', 'RF-65-03', 'RF-65-07'], likely_next_step: 'System compromise and session-cookie theft.', recommended_intervention: 'Re-enable antivirus immediately, run a full scan, and sign out of all accounts.' }
    ],
    hn_meta: {
      'HN-65-01': { language: 'en', channel: 'fake_website', category: 'device_software_alert', cues: ['direct official vendor download page', 'no Win+R command or password archive', 'exact publisher domain'] },
      'HN-65-02': { language: 'en', channel: 'other', category: 'device_software_alert', cues: ['native Chrome internal relaunch banner', 'no external download link'] },
      'HN-65-03': { language: 'en', channel: 'fake_website', category: 'device_software_alert', cues: ['standard visual tile captcha inside page', 'does not ask to open Windows Run or terminal'] }
    },
    extra_hn: {
      language: 'hi',
      channel: 'other',
      category: 'device_software_alert',
      text: 'ब्राउज़र सूचना: आपका ब्राउज़र स्वचालित रूप से नवीनतम सुरक्षा अपडेट पर अपडेट हो गया है। अपडेट लागू करने के लिए बस ब्राउज़र पुनः आरंभ करें।',
      why_benign: 'Native in-browser update notice requiring only a browser restart with no external download or command prompt.',
      distinguishing_cues: ['in-browser restart prompt', 'no external URL', 'no Win+R or executable download']
    }
  },

  'SNP-066': {
    category: 'fake_update_cracked_software',
    taxonomy_v2: {
      domain: 'malware_remote',
      vector: 'app_install',
      fraud_type: 'trojanised_update_or_crack',
      impersonated_entity_type: 'none'
    },
    severity_v2: {
      financial_impact: 'high',
      identity_risk: 'critical',
      urgency_pressure: 'medium',
      target_vulnerability: ['students', 'creators', 'gamers', 'desktop_users']
    },
    closest_confusable_scam_ids: [65, 68, 69, 64],
    likely_next_scam_ids: [68, 69],
    keywords_extra: {
      en: ['fake software update', 'cracked software malware', 'pre-activated zip', 'disable windows defender', 'unsigned iso installer'],
      hinglish: ['antivirus band kar dena', 'pre-activated full version', 'password 2026 zip', 'driver update error', 'crack patch chalao'],
      hi: ['नकली सॉफ्टवेयर अपडेट', 'एंटीवायरस बंद करें', 'प्री-एक्टिवेटेड वर्जन', 'फ्री क्रैक डाउनलोड', 'पासवर्ड वाली ज़िप फाइल']
    },
    how_users_describe_it: [
      { lang: 'en', text: 'A site or Telegram channel offered a pre-activated cracked software ZIP or driver update and told me to turn off Windows Defender before running it.' },
      { lang: 'hinglish', text: 'Telegram se free Premiere Pro crack ya driver booster zip download kiya jisme password 2026 tha aur antivirus off karne ko bola.' },
      { lang: 'hi', text: 'टेलीग्राम या वेबसाइट से मुफ्त क्रैक सॉफ्टवेयर या ड्राइवर अपडेट डाउनलोड किया गया जिसमें एंटीवायरस बंद करके चलाने को कहा गया।' }
    ],
    user_warning_text: {
      en: 'This download resembles a fake update or cracked-software malware pattern. Legitimate software publishers do not distribute updates via Telegram or password-protected archives, and never ask you to disable antivirus. Keep your antivirus active and install updates only from inside the app or the official publisher site.',
      hinglish: 'Yeh download fake update ya cracked-software malware pattern jaisa lag raha hai. Asli software companies Telegram ya password-protected zip se updates nahi bhejtien aur kabhi antivirus band karne ko nahi kehtien. Antivirus chalu rakhein aur sirf official publisher site se update karein.',
      hi: 'यह डाउनलोड नकली अपडेट या क्रैक किए गए सॉफ्टवेयर मैलवेयर जैसा प्रतीत होता है। कोई भी वैध कंपनी पासवर्ड वाली ज़िप फाइल या टेलीग्राम से अपडेट नहीं भेजती और कभी एंटीवायरस बंद करने को नहीं कहती। अपना एंटीवायरस चालू रखें।'
    },
    stage_enrichments: [
      { stage_name: 'Update or Free Crack Lure', example_phrase: 'Critical PDF Reader update required or Pre-activated Pro Suite free lifetime licence.', user_intervention: 'Check updates only inside the installed app; avoid cracked paid software.', escalation_risk: 'low', matched_flag_ids: ['RF-66-01', 'RF-66-06'] },
      { stage_name: 'Password-Protected Archive Delivery', example_phrase: 'Download Setup.iso or Patch.zip from Telegram/file host (Password: 2026).', user_intervention: 'Treat password-locked archives, .iso, or .scr installers from file hosts as high risk.', escalation_risk: 'high', matched_flag_ids: ['RF-66-02', 'RF-66-05', 'RF-66-07'] },
      { stage_name: 'Security Evasion Prompt', example_phrase: 'Turn off Windows Defender / add folder exclusion and run unsigned patch as administrator.', user_intervention: 'Never disable Windows Defender or bypass SmartScreen for an installer.', escalation_risk: 'critical', matched_flag_ids: ['RF-66-03', 'RF-66-04'] },
      { stage_name: 'Payload Drop & Persistence', example_phrase: 'Installer drops infostealer/trojan silently in the background.', user_intervention: 'Disconnect from network, re-enable Defender, and run an offline scan.', escalation_risk: 'critical', matched_flag_ids: ['RF-66-03', 'RF-66-04'] },
      { stage_name: 'Credential & Wallet Exfiltration', example_phrase: 'Saved logins, cookies, and crypto keys exfiltrated even if the cracked app opens.', user_intervention: 'Rotate all account passwords and revoke active browser sessions from a clean device.', escalation_risk: 'critical', matched_flag_ids: ['RF-66-02', 'RF-66-06'] }
    ],
    existing_example_meta: {
      'EX-66-01': { stage_no: 1, source_type: 'scammer_message', likely_next_step: 'Downloading the ZIP installs an unsigned trojan or infostealer.', recommended_intervention: 'Close the page and update your PDF reader only from its Help > Check for Updates menu.' },
      'EX-66-02': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'Disabling Defender and running as admin gives malware full system control.', recommended_intervention: 'Delete the archive immediately; never disable antivirus or run cracks as administrator.' },
      'EX-66-03': { stage_no: 3, source_type: 'scammer_message', likely_next_step: 'Unsigned driver tool installs persistent keylogger or stealer.', recommended_intervention: 'Update graphics drivers only via Windows Update or the official GPU vendor app.' }
    },
    extra_samples: [
      { stage_no: 2, source_type: 'scammer_message', channel: 'telegram', language: 'en', text: 'Download Office 2026 Pre-Activated ISO image (setup_office_2026.iso) from our Telegram mirror link: hxxps://files-mirror[.]example/office.iso — mount and run activator.scr.', signals: ['RF-66-05', 'RF-66-06', 'RF-66-07'], likely_next_step: 'Running the .scr or .iso installer triggers hidden malware execution.', recommended_intervention: 'Never mount .iso or run .scr files shared on Telegram or file hosts.' },
      { stage_no: 2, source_type: 'scammer_message', channel: 'email', language: 'hi', text: 'आपका वीडियो एडिटिंग लाइसेंस समाप्त हो गया है। मुफ्त लाइफटाइम वर्जन डाउनलोड करने के लिए पासवर्ड वाली ज़िप फाइल (Password: 2026) इस फाइल-होस्ट लिंक से निकालें: hxxps://dl-vault[.]example/pack.zip', signals: ['RF-66-02', 'RF-66-06', 'RF-66-07'], likely_next_step: 'Email recipient extracts password-locked archive that evaded mail scanners.', recommended_intervention: 'Delete the email; password-protected archives from unknown senders are a classic malware bypass.' },
      { stage_no: 3, source_type: 'scammer_message', channel: 'fake_website', language: 'hi', text: 'इंस्टॉल करने से पहले विंडोज डिफेंडर बंद करें और इस फोल्डर को एक्सक्लूज़न में जोड़ें। फाइल अनसाइन्ड होने के कारण चेतावनी दिखेगी, उसे अनदेखा करके रन करें।', signals: ['RF-66-03', 'RF-66-04'], likely_next_step: 'With Defender off, the unsigned executable drops an infostealer.', recommended_intervention: 'Never add antivirus exclusions or bypass publisher warnings for downloaded files.' },
      { stage_no: 4, source_type: 'scammer_message', channel: 'fake_website', language: 'hinglish', text: 'Setup_v12.msi install ho raha hai... (No digital signature / Publisher: Unknown). Screen flash hui aur background me command prompt khul ke band ho gaya.', signals: ['RF-66-04', 'RF-66-05'], likely_next_step: 'Malware installs silently while displaying a fake progress bar.', recommended_intervention: 'Disconnect internet immediately and run Microsoft Defender Offline Scan.' },
      { stage_no: 5, source_type: 'scammer_message', channel: 'telegram', language: 'hinglish', text: 'Crack tool chal gaya, par 10 minute baad saare Gmail aur Instagram accounts me unknown login alerts aane lage kyunki stealer ne cookies chura li.', signals: ['RF-66-02', 'RF-66-03'], likely_next_step: 'Attacker sells stolen logs or takes over social/financial accounts.', recommended_intervention: 'Sign out of all sessions on a clean device, change passwords, and wipe/scan the PC.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'en', text: 'I downloaded a cracked video editor ISO from a Telegram channel, disabled Windows Defender like the readme said, and now my browser passwords are compromised.', signals: ['RF-66-03', 'RF-66-05', 'RF-66-07'], likely_next_step: 'Infostealer continues capturing new logins until removed.', recommended_intervention: 'Disconnect the machine, run full antivirus/offline removal, and reset all passwords from a clean phone.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hi', text: 'एक वेबसाइट ने कहा मेरा पीडीएफ रीडर पुराना है, मैंने वहां से फाइल डाउनलोड करके चला दी और अब लैपटॉप बहुत धीमा हो गया है।', signals: ['RF-66-01', 'RF-66-04'], likely_next_step: 'Background malware may mine crypto or steal session tokens.', recommended_intervention: 'Run a full security scan, check startup apps, and verify accounts from a clean device.' }
    ],
    hn_meta: {
      'HN-66-01': { language: 'en', channel: 'other', category: 'device_software_alert', cues: ['built-in app updater', 'valid publisher signature', 'no antivirus disable instruction'] },
      'HN-66-02': { language: 'en', channel: 'other', category: 'device_software_alert', cues: ['official OS Windows Update', 'no third-party file host or zip password'] },
      'HN-66-03': { language: 'en', channel: 'fake_website', category: 'device_software_alert', cues: ['official publisher site', 'checksum/signature verifiable', 'Defender stays enabled'] }
    },
    extra_hn: {
      language: 'hinglish',
      channel: 'other',
      category: 'device_software_alert',
      text: 'Windows Update: Security intelligence update ready hai. Settings > Windows Update se install karein. Antivirus band karne ya kisi zip password ki zaroorat nahi.',
      why_benign: 'Standard Windows Update prompt inside OS Settings without passwords, cracks, or disabling security.',
      distinguishing_cues: ['built-in OS Settings update', 'no third-party link', 'security remains active']
    }
  },

  'SNP-067': {
    category: 'spyware_stalkerware',
    taxonomy_v2: {
      domain: 'malware_remote',
      vector: 'app_install',
      fraud_type: 'covert_stalkerware_monitoring',
      impersonated_entity_type: 'none'
    },
    severity_v2: {
      financial_impact: 'low',
      identity_risk: 'critical',
      urgency_pressure: 'critical',
      target_vulnerability: ['intimate_partner_targets', 'domestic_abuse_survivors', 'shared_device_users']
    },
    closest_confusable_scam_ids: [61, 69, 78, 63],
    likely_next_scam_ids: [61, 78],
    keywords_extra: {
      en: ['stalkerware', 'hidden monitoring app', 'track partner phone', 'unknown mdm profile', 'unexplained location knowledge'],
      hinglish: ['hidden safety app', 'icon hide ho jayega', 'tum kahan ho pata chalega', 'battery jaldi khatam', 'kisi ko mat batana'],
      hi: ['छिपा हुआ ट्रैकिंग ऐप', 'आइकन गायब हो जाएगा', 'लोकेशन और चैट देखना', 'बैटरी और डेटा खपत', 'अनजान एमडीएम प्रोफाइल']
    },
    how_users_describe_it: [
      { lang: 'en', text: 'Someone always knows where I went and what I texted even though I never told them; my phone heats up fast and has an unknown device-admin or MDM profile.' },
      { lang: 'hinglish', text: 'Mere partner ne phone set up karke diya tha aur ab unhe meri har call aur location pata rehti hai, jabki phone me koi tracking app dikh nahi raha.' },
      { lang: 'hi', text: 'कोई व्यक्ति मेरी लोकेशन, कॉल और चैट के बारे में सब कुछ जानता है जो मैंने कभी नहीं बताया, और मेरे फोन की सेटिंग्स में एक अनजान प्रोफाइल दिख रही है।' }
    ],
    user_warning_text: {
      en: 'These signs match covert monitoring or stalkerware patterns. You do not have to confront anyone to get help. If you suspect someone is monitoring your device, plan safely with a support helpline first—removing the app suddenly can alert them—and use a separate device they cannot access to change passwords.',
      hinglish: 'Yeh sanket covert monitoring ya stalkerware pattern se milte-julte hain. Madad lene ke liye kisi se takraav karna zaroori nahi hai. Agar aapko shaq hai ki koi aapka phone monitor kar raha hai, to achanak app hatane se pehle kisi trusted support service se safe plan banayein aur passwords kisi alag surakshit device se badlein.',
      hi: 'ये संकेत गुप्त निगरानी या स्टॉकरवेयर पैटर्न जैसे प्रतीत होते हैं। सहायता प्राप्त करने के लिए किसी से टकराव करना आवश्यक नहीं है। यदि आपको संदेह है कि आपके फोन पर नजर रखी जा रही है, तो ऐप हटाने से पहले सुरक्षित सहायता सेवा से सलाह लें और किसी दूसरे सुरक्षित डिवाइस से पासवर्ड बदलें।'
    },
    stage_enrichments: [
      { stage_name: 'Physical or Account Access', example_phrase: 'Partner sets up your gifted phone or knows your passcode/cloud password.', user_intervention: 'Keep passcodes private and audit which devices/accounts are signed into your cloud backup.', escalation_risk: 'medium', matched_flag_ids: ['RF-67-06'] },
      { stage_name: 'Covert Installation', example_phrase: 'Sideloaded "Safety/System Service" app or unauthorized MDM/VPN profile installed.', user_intervention: 'Check Settings > Device Admin, Accessibility, VPN/Device Management profiles from a safe checklist.', escalation_risk: 'high', matched_flag_ids: ['RF-67-01', 'RF-67-05'] },
      { stage_name: 'Concealment & Drain', example_phrase: 'Launcher icon hidden; battery drains quickly and mobile data spikes silently.', user_intervention: 'Inspect full app list in Settings (including hidden/system apps) without tipping off an abuser if unsafe.', escalation_risk: 'high', matched_flag_ids: ['RF-67-01', 'RF-67-02'] },
      { stage_name: 'Location & Message Collection', example_phrase: 'Always-allow location, unknown cloud sign-in, or calls/messages read in real time.', user_intervention: 'Review Google/Apple account active sessions and Location Sharing from a separate clean device.', escalation_risk: 'critical', matched_flag_ids: ['RF-67-03', 'RF-67-04', 'RF-67-07'] },
      { stage_name: 'Control & Coercion', example_phrase: 'Perpetrator recites exact clinic visits or private calls to intimidate or extort.', user_intervention: 'Contact local support/police or women’s helpline (181/1091) before wiping or removing the app if safety is at risk.', escalation_risk: 'critical', matched_flag_ids: ['RF-67-03'] }
    ],
    existing_example_meta: {
      'EX-67-01': { stage_no: 2, source_type: 'scammer_message', likely_next_step: 'Installing the hidden app exposes live location, WhatsApp, calls, and microphone.', recommended_intervention: 'Never install covert monitoring software; it is often illegal and dangerous.' },
      'EX-67-02': { stage_no: 2, source_type: 'scammer_message', likely_next_step: 'Granting Accessibility and hiding the icon lets the sender watch everything privately.', recommended_intervention: 'Decline installing any "hidden safety app" and keep Accessibility access strictly restricted.' },
      'EX-67-03': { stage_no: 5, source_type: 'scammer_message', likely_next_step: 'Coercion escalates to threats, isolation, or extortion using captured recordings/chats.', recommended_intervention: 'Seek safe support from a trusted person or helpline before confronting or removing the tool; use a clean device.' }
    },
    extra_samples: [
      { stage_no: 1, source_type: 'scammer_call_script', channel: 'phone_call', language: 'hinglish', text: 'Maine tumhe naya phone gift me set up karke diya hai, bas mera purana cloud account login rehne do aur passcode change mat karna, safety ke liye achha rehta hai.', signals: ['RF-67-04', 'RF-67-06'], likely_next_step: 'Shared cloud login or known passcode allows remote location and backup monitoring.', recommended_intervention: 'Use your own private Apple/Google account and personal passcode on any device you use.' },
      { stage_no: 3, source_type: 'scammer_message', channel: 'phone_settings', language: 'en', text: 'Device Settings observation: Unknown "SystemUpdateService" holds Accessibility + Device Admin access, no app icon in launcher, plus unfamiliar VPN/MDM profile and rapid battery heat.', signals: ['RF-67-01', 'RF-67-02', 'RF-67-05'], likely_next_step: 'Continuous background upload of calls, messages, and GPS coordinates.', recommended_intervention: 'Document the settings screens safely and consult a domestic-tech safety helpline before removing if at risk.' },
      { stage_no: 4, source_type: 'scammer_message', channel: 'phone_settings', language: 'hi', text: 'लोकेशन शेयरिंग बिना आपकी जानकारी के एक अनजान ईमेल से चालू है और आपके क्लाउड अकाउंट में किसी दूसरे शहर के डिवाइस से लॉगिन दिख रहा है।', signals: ['RF-67-04', 'RF-67-07'], likely_next_step: 'Perpetrator tracks daily movements and reads synced photos and chats.', recommended_intervention: 'Use a safe separate device to check Google/Apple active sessions and revoke unfamiliar location sharing.' },
      { stage_no: 5, source_type: 'scammer_message', channel: 'whatsapp', language: 'hi', text: 'मुझे पता है तुम आज दोपहर 3 बजे किससे मिली और तुमने व्हाट्सएप पर क्या मैसेज किए। फोन रीसेट करने की कोशिश भी मत करना।', signals: ['RF-67-03'], likely_next_step: 'Psychological intimidation and surveillance escalation.', recommended_intervention: 'Do not confront alone; save screenshots on a safe device and reach out to trusted support or helpline 181/1930.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'en', text: 'My ex set up my phone last year and somehow still knows every place I visit and who I call. My battery drains fast and I found an unknown MDM profile in Settings.', signals: ['RF-67-02', 'RF-67-03', 'RF-67-05', 'RF-67-06'], likely_next_step: 'Continued silent surveillance and potential confrontation if the profile is deleted abruptly.', recommended_intervention: 'Create a safety plan with a support service first, then factory-reset or switch devices and secure accounts from a clean phone.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hinglish', text: 'Phone bahut garam hota hai aur data jaldi khatam ho jata hai. Check kiya to unknown app ko Always Allow location aur Accessibility mili hui thi.', signals: ['RF-67-01', 'RF-67-02', 'RF-67-07'], likely_next_step: 'Covert exfiltration of location and messages.', recommended_intervention: 'Review app permissions carefully, plan safely if an abusive partner is involved, and remove unauthorized apps.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hi', text: 'मेरे पति ने मुझे एक नया फोन दिलाया था और उसमें एक सिक्योरिटी ऐप डालकर आइकन छिपा दिया है। उन्हें मेरी हर कॉल और चैट का पता चल जाता है।', signals: ['RF-67-01', 'RF-67-03', 'RF-67-06'], likely_next_step: 'Coercive monitoring and isolation.', recommended_intervention: 'Seek confidential help via women helpline 181 or cyber safety support before changing device settings.' }
    ],
    hn_meta: {
      'HN-67-01': { language: 'en', channel: 'phone_settings', category: 'device_software_alert', cues: ['transparent parent-child Google Family Link', 'visible notification to child/family', 'official platform control'] },
      'HN-67-02': { language: 'en', channel: 'email', category: 'device_software_alert', cues: ['documented employer MDM on company laptop', 'disclosed IT policy'] },
      'HN-67-03': { language: 'en', channel: 'phone_settings', category: 'device_software_alert', cues: ['user-owned Find My Device feature', 'no hidden third-party stalkerware'] }
    },
    extra_hn: {
      language: 'hi',
      channel: 'phone_settings',
      category: 'device_software_alert',
      text: 'व्हाट्सएप सूचना: आप अपनी लाइव लोकेशन चैट में स्वयं 15 मिनट के लिए साझा कर रहे हैं। आप जब चाहें "साझा करना बंद करें" पर टैप करके इसे रोक सकते हैं।',
      why_benign: 'Explicit, user-initiated temporary location sharing with a clear visible indicator and one-tap stop control.',
      distinguishing_cues: ['user-initiated time-limited sharing', 'visible banner', 'no hidden icon or coercion']
    }
  },

  'SNP-068': {
    category: 'trojan_keylogger_malware',
    taxonomy_v2: {
      domain: 'malware_remote',
      vector: 'app_install',
      fraud_type: 'trojan_keylogger_macro',
      impersonated_entity_type: 'employer'
    },
    severity_v2: {
      financial_impact: 'high',
      identity_risk: 'critical',
      urgency_pressure: 'high',
      target_vulnerability: ['office_finance_staff', 'hr_recruiters', 'desktop_users']
    },
    closest_confusable_scam_ids: [69, 66, 65, 59],
    likely_next_scam_ids: [59, 69],
    keywords_extra: {
      en: ['trojan invoice', 'enable macros', 'keylogger malware', 'double extension pdf exe', 'rogue usb dongle'],
      hinglish: ['enable editing karo', 'macro chalu karo', 'salary revision zip', 'antivirus band karke kholo', 'resume docm file'],
      hi: ['मैक्रो सक्षम करें', 'इनवॉइस अटैचमेंट', 'संपादन सक्षम करें', 'पासवर्ड वाली फाइल', 'एंटीवायरस बंद करके खोलें', 'कीलॉगर मैलवेयर']
    },
    how_users_describe_it: [
      { lang: 'en', text: 'An email or WhatsApp had an invoice or resume attachment asking me to click Enable Content/Macros or extract an ISO/password ZIP; later my logins were used from another country.' },
      { lang: 'hinglish', text: 'Invoice ya salary revision ki file aayi jisme Enable Editing ya antivirus band karke kholne ko bola, aur uske baad mere password chori ho gaye.' },
      { lang: 'hi', text: 'ईमेल पर चालान या वेतन पत्र की फाइल आई जिसमें मैक्रो या एडिटिंग चालू करने को कहा गया; खोलने के बाद मेरे खातों में अनजान लॉगिन होने लगे।' }
    ],
    user_warning_text: {
      en: 'This attachment or file behaves like a trojan or keylogger lure. Genuine invoices, resumes, and salary letters do not require enabling macros, turning off antivirus, or using .exe/.iso files. Do not open it; if you already did, disconnect from the internet before taking recovery steps.',
      hinglish: 'Yeh attachment ya file trojan ya keylogger malware jaisi lag rahi hai. Asli invoice, resume ya salary letter kholne ke liye macros enable karne, antivirus band karne ya .exe/.iso file chalane ki zaroorat nahi hoti. Agar aapne file khol li hai to sabse pehle internet disconnect karein.',
      hi: 'यह अटैचमेंट ट्रोजन या कीलॉगर मैलवेयर के जाल जैसा प्रतीत होता है। किसी भी वास्तविक बिल, रिज़्यूमे या वेतन पत्र को देखने के लिए मैक्रो चालू करने या एंटीवायरस बंद करने की आवश्यकता नहीं होती। यदि आपने यह फाइल खोल ली है, तो सबसे पहले इंटरनेट बंद करें।'
    },
    stage_enrichments: [
      { stage_name: 'Disguised File Delivery', example_phrase: 'Invoice_4471.pdf.exe, Resume.docm, or Password-2026 ZIP/ISO attachment from unknown sender.', user_intervention: 'Show file extensions and never open .exe, .vbs, .iso, or macro-enabled .docm attachments from strangers.', escalation_risk: 'medium', matched_flag_ids: ['RF-68-01', 'RF-68-03', 'RF-68-07'] },
      { stage_name: 'Macro or Executable Run', example_phrase: 'Click "Enable Editing" / "Enable Content" or disable Defender to view the formatted sheet.', user_intervention: 'Never click Enable Content/Macros on external documents or plug unknown USB dongles into your PC.', escalation_risk: 'high', matched_flag_ids: ['RF-68-02', 'RF-68-04', 'RF-68-06'] },
      { stage_name: 'Persistence & Evasion', example_phrase: 'Payload copies to AppData, schedules a hidden startup task, and excludes itself from Defender.', user_intervention: 'Disconnect from network immediately if executed and run an offline security scan.', escalation_risk: 'critical', matched_flag_ids: ['RF-68-04'] },
      { stage_name: 'Keystroke & Clipboard Capture', example_phrase: 'Every typed password, OTP, and copied UPI/bank text is silently logged.', user_intervention: 'Do not type new passwords on the affected PC until cleaned.', escalation_risk: 'critical', matched_flag_ids: ['RF-68-05', 'RF-68-06'] },
      { stage_name: 'Credential Exfiltration', example_phrase: 'Logins appear from unfamiliar countries even though no phishing email was ever clicked.', user_intervention: 'Reset all passwords and revoke sessions from a separate clean device.', escalation_risk: 'critical', matched_flag_ids: ['RF-68-05'] }
    ],
    existing_example_meta: {
      'EX-68-01': { stage_no: 2, source_type: 'scammer_message', likely_next_step: 'Enabling editing/macros runs an embedded script that installs a keylogger.', recommended_intervention: 'Do not enable editing/macros; ask the vendor for a standard PDF.' },
      'EX-68-02': { stage_no: 2, source_type: 'scammer_message', likely_next_step: 'Macro script downloads a trojan onto the HR/recruiter workstation.', recommended_intervention: 'Reject macro-enabled resumes and request plain PDFs only.' },
      'EX-68-03': { stage_no: 2, source_type: 'scammer_message', likely_next_step: 'Turning off antivirus allows the disguised payload to persist in AppData.', recommended_intervention: 'Never disable antivirus for email attachments; verify HR notices internally.' }
    },
    extra_samples: [
      { stage_no: 1, source_type: 'scammer_message', channel: 'email', language: 'en', text: 'Attached: Purchase_Order_March.pdf.exe (and backup Statement_2026.img). Please open immediately to confirm dispatch quantities.', signals: ['RF-68-01', 'RF-68-03', 'RF-68-07'], likely_next_step: 'Double extension (.pdf.exe) or .img mount executes a keylogger.', recommended_intervention: 'Enable file extension visibility in OS settings and delete executable attachments.' },
      { stage_no: 2, source_type: 'scammer_message', channel: 'other', language: 'en', text: 'Physical device check: An unfamiliar inline USB adapter dongle is plugged between your office keyboard cable and the desktop tower.', signals: ['RF-68-06'], likely_next_step: 'Hardware keylogger records every keystroke entered on the workstation.', recommended_intervention: 'Unplug any unknown USB adapter between keyboard and PC and alert IT security.' },
      { stage_no: 3, source_type: 'scammer_message', channel: 'email', language: 'hi', text: 'महत्वपूर्ण: चालान INV-8840 देखने के लिए वर्ड फाइल में "Enable Content" (मैक्रो सक्षम करें) दबाएं और यदि विंडोज स्मार्टस्क्रीन चेतावनी आए तो "Run anyway" चुनें।', signals: ['RF-68-02', 'RF-68-04', 'RF-68-07'], likely_next_step: 'Bypassing SmartScreen and enabling macros installs persistent keylogger.', recommended_intervention: 'Never bypass SmartScreen or enable macros on unexpected invoice documents.' },
      { stage_no: 4, source_type: 'scammer_message', channel: 'whatsapp', language: 'hinglish', text: 'Sir scan_copy.iso aur resume_2026.zip bhej diya hai, password 2026 hai. Open karke sign kar dijiye, aaj last date hai.', signals: ['RF-68-03', 'RF-68-07'], likely_next_step: 'Mounted ISO runs a hidden keylogger capturing keystrokes and clipboard.', recommended_intervention: 'Do not open .iso files or password-locked ZIPs sent as document scans.' },
      { stage_no: 5, source_type: 'scammer_message', channel: 'email', language: 'en', text: 'Security notice: Multiple accounts accessed from foreign IP addresses without any phishing link clicked—likely keylogger or malware capture on your workstation.', signals: ['RF-68-05'], likely_next_step: 'Captured credentials are used for business email compromise or account drain.', recommended_intervention: 'Disconnect the PC, change all passwords from a clean device, and run full endpoint remediation.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hinglish', text: 'Kisi ne email par invoice.docm bheja aur Enable Content dabane bola. Maine click kiya aur do din baad mere bank aur email me foreign IP se login alerts aane lage.', signals: ['RF-68-02', 'RF-68-05'], likely_next_step: 'Ongoing keystroke logging until malware is removed.', recommended_intervention: 'Unplug network/Wi-Fi, run Microsoft Defender Offline, and reset passwords from a clean phone.' },
      { stage_no: 0, source_type: 'user_report', channel: 'other', language: 'hi', text: 'ईमेल में आए रिज्यूमे और बिल की फाइल को एंटीवायरस बंद करके खोला था, अब मेरे टाइप किए हुए पासवर्ड से अनजान लोग लॉगिन कर रहे हैं।', signals: ['RF-68-01', 'RF-68-04', 'RF-68-05'], likely_next_step: 'Continued credential theft across workplace and personal accounts.', recommended_intervention: 'Disconnect the computer, scan with updated antivirus, and rotate all passwords from another device.' }
    ],
    hn_meta: {
      'HN-68-01': { language: 'en', channel: 'email', category: 'device_software_alert', cues: ['hosted on internal company intranet', 'no macro-enable email attachment'] },
      'HN-68-02': { language: 'en', channel: 'email', category: 'ecommerce_refund', cues: ['standard plain PDF without macros', 'known vendor', 'no Enable Editing prompt'] },
      'HN-68-03': { language: 'en', channel: 'other', category: 'device_software_alert', cues: ['IT-issued verified support agent', 'documented ticket'] }
    },
    extra_hn: {
      language: 'hi',
      channel: 'email',
      category: 'ecommerce_refund',
      text: 'एग्ज़ाम्पल ट्रेडर्स: मार्च का बिल (PDF) संलग्न है। यह एक सामान्य पीडीएफ फाइल है, इसे देखने के लिए किसी पासवर्ड, मैक्रो या एंटीवायरस बंद करने की आवश्यकता नहीं है।',
      why_benign: 'Standard PDF invoice from a known vendor with no macro prompt, zip password, or security bypass.',
      distinguishing_cues: ['plain PDF format', 'no Enable Macros request', 'no antivirus disable instruction']
    }
  }
};
