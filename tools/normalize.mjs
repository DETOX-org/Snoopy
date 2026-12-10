/**
 * Snoopy Deterministic Text Normalizer & Signal Extractor (Zero-Dependency ES Module)
 * Dual-target platform-agnostic utility used identically at corpus build time and inference time.
 */

const SHORTENER_DOMAINS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'cutt.ly', 'rb.gy', 'shorturl.at', 'bit.example', 'tiny.cc', 'rebrand.ly'
]);

const SUSPICIOUS_TLDS = new Set([
  '.top', '.xyz', '.click', '.tk', '.ml', '.ga', '.cf', '.gq', '.buzz',
  '.shop', '.club', '.online', '.site', '.live', '.icu', '.vip', '.work', '.apk'
]);

const OFFICIAL_GOV_TLDS = ['.gov.in', '.nic.in', '.ac.in', '.res.in'];

const BRAND_LOOKALIKE_HINTS = [
  'sbi', 'hdfc', 'icici', 'axis', 'kotak', 'paytm', 'phonepe', 'gpay',
  'upi', 'kyc', 'aadhaar', 'uidai', 'pan', 'parivahan', 'echallan', 'challan',
  'indiapost', 'bluedart', 'delhivery', 'amazon', 'flipkart', 'google', 'microsoft',
  'whatsapp', 'irctc', 'epfo', 'rbi', 'customs', 'ebill', 'gas', 'pmkisan'
];

const EMAIL_DOMAINS = new Set([
  'gmail.com', 'yahoo.com', 'yahoo.in', 'outlook.com', 'hotmail.com',
  'proton.me', 'protonmail.com', 'icloud.com', 'rediffmail.com', 'mail.example',
  'accounts.google.com', 'microsoft.com', 'company.internal', 'example.com'
]);

/**
 * Converts defanged URL notation (hxxp://, [.], (.), [:]) into standard string form
 * strictly for deterministic regex matching and feature extraction (never fetched).
 */
export function refangForMatching(text) {
  if (!text || typeof text !== 'string') return '';
  return text
    .normalize('NFKC')
    .replace(/\bhxxps?:\/\//gi, (m) => (m.toLowerCase().startsWith('hxxps') ? 'https://' : 'http://'))
    .replace(/\[\.\]|\[dot\]|\(\.\)/gi, '.')
    .replace(/\[:\]/g, ':')
    .replace(/\[@\]/g, '@');
}

/**
 * Extracts structured URL, phone, UPI, email, amount, and OTP features BEFORE placeholder replacement.
 */
export function extractFeatures(rawText) {
  const refanged = refangForMatching(rawText);
  const lower = refanged.toLowerCase();

  const urlRegex = /\b(?:https?:\/\/|www\.)[^\s<>"{}|\\^`[\]]+|\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{2,})+(?:\/[^\s<>"{}|\\^`[\]]*)?/gi;
  const rawUrls = [];
  let match;
  while ((match = urlRegex.exec(refanged)) !== null) {
    const candidate = match[0].replace(/[.,;:!?)]+$/, '');
    // Skip pure decimal numbers like 2.4 or version strings like 1.0.0
    if (/^\d+(?:\.\d+)+$/.test(candidate)) continue;
    // Skip email addresses matched without scheme
    const idx = match.index;
    if (idx > 0 && refanged[idx - 1] === '@') continue;
    // Require either scheme/www, path, or known TLD
    if (
      /^https?:\/\//i.test(candidate) ||
      /^www\./i.test(candidate) ||
      /\//.test(candidate) ||
      /\.(com|in|org|net|example|top|xyz|click|info|co|gov|edu|apk|ly|gg|me|io|vip|icu|shop|online|site)\b/i.test(candidate)
    ) {
      rawUrls.push(candidate);
    }
  }

  const urlTlds = new Set();
  const urlCues = new Set();

  for (const u of rawUrls) {
    const hostMatch = u.replace(/^https?:\/\//i, '').split('/')[0].split('?')[0].toLowerCase();
    if (!hostMatch) continue;

    if (/^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?$/.test(hostMatch)) {
      urlCues.add('ip_literal');
    }
    if (SHORTENER_DOMAINS.has(hostMatch)) {
      urlCues.add('shortener');
    }
    if (/\.apk\b/i.test(u)) {
      urlCues.add('apk_download');
    }
    if (/xn--/i.test(hostMatch)) {
      urlCues.add('punycode_idn');
    }
    if (hostMatch.split('.').length >= 4 && !OFFICIAL_GOV_TLDS.some((g) => hostMatch.endsWith(g))) {
      urlCues.add('subdomain_stacking');
    }

    const tldMatch = hostMatch.match(/(\.[a-z]{2,}(?:\.[a-z]{2,})?)$/);
    if (tldMatch) {
      const fullTld = tldMatch[1];
      const lastTld = '.' + hostMatch.split('.').pop();
      urlTlds.add(fullTld);

      if (OFFICIAL_GOV_TLDS.some((g) => hostMatch.endsWith(g))) {
        urlCues.add('official_gov_tld');
      } else if (lastTld === '.example') {
        urlCues.add('synthetic_example_domain');
      } else if (SUSPICIOUS_TLDS.has(lastTld)) {
        urlCues.add('suspicious_tld');
      }

      if (
        !OFFICIAL_GOV_TLDS.some((g) => hostMatch.endsWith(g)) &&
        BRAND_LOOKALIKE_HINTS.some((b) => hostMatch.includes(b)) &&
        !['accounts.google.com', 'microsoft.com'].includes(hostMatch)
      ) {
        urlCues.add('brand_lookalike_domain');
      }
    }
  }

  const hasPlaceholderUrl = /\[LINK\]|<URL>/i.test(rawText);
  const hasUrl = rawUrls.length > 0 || hasPlaceholderUrl;
  if (hasPlaceholderUrl && rawUrls.length === 0) {
    urlCues.add('placeholder_link');
  }

  const emailRegex = /\b[a-z0-9._*+-]+@[a-z0-9.-]+\.[a-z]{2,}\b/gi;
  const hasEmail = emailRegex.test(refanged) || /<EMAIL>/i.test(rawText);

  const upiRegex = /\b[a-z0-9._-]{2,}@(?:oksbi|okicici|okhdfcbank|okaxis|ybl|ibl|axl|paytm|upi|apl|fbl|icici|sbi|hdfcbank|kotak|barodampay|jio|airtel|freecharge|slice)\b/gi;
  const hasUpi = upiRegex.test(refanged) || /<UPI_ID>/i.test(rawText);

  const phoneRegex = /(?:\+?\d{1,3}[\s-]?)?(?:[6-9]\d{9}|1800[\s-]?(?:\d{3}|X{3})[\s-]?(?:\d{4}|X{4})|[6-9]\d?[xX*]{4,8}\d{0,4}|\d{3,4}[\s-]?X{3,4}[\s-]?\d{3,4})/g;
  const hasPhone = phoneRegex.test(refanged) || /\[PHONE\]|<PHONE>/i.test(rawText);

  const amountRegex = /(?:₹|Rs\.?|INR|USD|\$)\s?[\d,]+(?:\.\d+)?(?:\s?(?:lakh|lac|crore|cr|million|k))?|\b\d+(?:,\d+)*(?:\.\d+)?\s?(?:rupaye|rupees|lakh|crore)\b/gi;
  const hasAmount = amountRegex.test(refanged) || /\[AMOUNT\]|<AMOUNT>/i.test(rawText);

  const hasOtp = /\b(?:otp|pin|cvv|mpin|upi\s*pin)\b/i.test(refanged) || /<OTP>/i.test(rawText);

  return {
    has_url: hasUrl,
    url_tlds: Array.from(urlTlds),
    url_cues: Array.from(urlCues),
    has_phone: hasPhone,
    has_upi: hasUpi,
    has_email: hasEmail,
    has_amount: hasAmount,
    has_otp: hasOtp
  };
}

/**
 * Normalizes text for multilingual vector embeddings while preserving English, Hinglish, and Devanagari Hindi.
 */
export function normalizeForEmbedding(rawText) {
  if (!rawText || typeof rawText !== 'string') return '';
  let text = refangForMatching(rawText);

  // Legacy placeholder unification
  text = text
    .replace(/\[LINK\]|\[URL\]/gi, '<URL>')
    .replace(/\[PHONE\]/gi, '<PHONE>')
    .replace(/\[AMOUNT\]/gi, '<AMOUNT>')
    .replace(/\[ID\]/gi, '<ID>')
    .replace(/\[OTP\]/gi, '<OTP>')
    .replace(/\[EMAIL\]/gi, '<EMAIL>')
    .replace(/\[UPI_ID\]|\[UPI\]/gi, '<UPI_ID>');

  // 1. URLs (scheme/www or clear domain/path with valid TLD, avoiding decimals)
  text = text.replace(
    /\b(?:https?:\/\/|www\.)[^\s<>"{}|\\^`[\]]+/gi,
    '<URL>'
  );
  text = text.replace(
    /(?<![@\w.])\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{2,})+(?:\/[^\s<>"{}|\\^`[\]]*)?\b/gi,
    (m) => {
      if (/^\d+(?:\.\d+)+$/.test(m)) return m;
      if (/\.(com|in|org|net|example|top|xyz|click|info|co|gov|edu|apk|ly|gg|me|io|vip|icu|shop|online|site)\b/i.test(m) || m.includes('/')) {
        return '<URL>';
      }
      return m;
    }
  );

  // 2. UPI IDs (before generic emails so @upi/@ybl handles stay <UPI_ID>)
  text = text.replace(
    /\b[a-z0-9._-]{2,}@(?:oksbi|okicici|okhdfcbank|okaxis|ybl|ibl|axl|paytm|upi|apl|fbl|icici|sbi|hdfcbank|kotak|barodampay|jio|airtel|freecharge|slice)\b/gi,
    '<UPI_ID>'
  );

  // 3. Emails (including masked r****@mail.example)
  text = text.replace(
    /\b[a-z0-9._*+-]+@[a-z0-9.-]+\.[a-z]{2,}\b/gi,
    (m) => {
      const domain = m.split('@')[1]?.toLowerCase() || '';
      if (EMAIL_DOMAINS.has(domain) || domain.includes('.')) return '<EMAIL>';
      return '<UPI_ID>';
    }
  );

  // 4. Phone numbers (raw, masked 98xxxxxx12, +91-9XXXXXXXXX, 1800-XXX-XXXX)
  text = text.replace(
    /(?:\+91[\s-]?|\+1[\s-]?)?(?:1800[\s-]?(?:\d{3}|X{3})[\s-]?(?:\d{4}|X{4})|[6-9]\d?[xX*]{4,8}\d{0,4}|[6-9]\d{9})\b/g,
    '<PHONE>'
  );
  text = text.replace(/\+?\d{1,3}[\s-]\d{3,4}[\s-]X{3,4}[\s-]?\d{0,4}/gi, '<PHONE>');

  // 5. Amounts (Rs. 2,500 / ₹25,000 / USD 1,200 / 25000 rupaye)
  text = text.replace(
    /(?:₹|Rs\.?|INR|USD|\$)\s?[\d,]+(?:\.\d+)?(?:\s?(?:lakh|lac|crore|cr|million|k))?/gi,
    '<AMOUNT>'
  );
  text = text.replace(/\b[\d,]+\s?(?:rupaye|rupees)\b/gi, '<AMOUNT>');

  // 6. Contextual OTP / PIN codes (4-6 digits immediately preceded or followed by OTP/PIN/code)
  text = text.replace(
    /\b(otp|pin|cvv|code)\b(\s*(?:is|hai|:|-)?\s*)\b\d{4,6}\b/gi,
    '$1$2<OTP>'
  );

  // 7. Contextual reference / tracking / PAN / Aadhaar / e-challan IDs
  text = text.replace(
    /\b(?:[A-Z]{5}\d{4}[A-Z]|IN\d{4}X{2,4}|\d{4}\s?\d{4}\s?\d{4}|[A-Z]{2,5}[-/]?\d{4,}[-/]?\d*)\b/g,
    '<ID>'
  );

  // Collapse repeated whitespace
  return text.replace(/\s+/g, ' ').trim();
}
