// ==============================================================================
// PRECOGNITION CONTENT MODERATION & MALICIOUS THREAT SHIELD SERVER
// Powered by Hive AI REST API (api.thehive.ai) + Precognition Engine
// ==============================================================================

const http = require('http');
const fs = require('fs');
const path = require('path');
const url = require('url');

const PORT = process.env.PORT || 3000;
const HIVE_API_BASE = 'https://api.thehive.ai/api/v2';

// Load .env manually if present
function loadEnv() {
  const envPath = path.join(__dirname, '.env');
  if (fs.existsSync(envPath)) {
    try {
      const lines = fs.readFileSync(envPath, 'utf8').split('\n');
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        const eqIdx = trimmed.indexOf('=');
        if (eqIdx !== -1) {
          const key = trimmed.slice(0, eqIdx).trim();
          const val = trimmed.slice(eqIdx + 1).trim().replace(/^["']|["']$/g, '');
          if (!process.env[key]) {
            process.env[key] = val;
          }
        }
      }
      console.log('Loaded environment variables from .env');
    } catch (err) {
      console.warn('Could not read .env file:', err.message);
    }
  }
}
loadEnv();

// MIME Types Map
const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.gif': 'image/gif',
  '.svg': 'image/svg+xml',
  '.mp4': 'video/mp4',
  '.webm': 'video/webm',
  '.ico': 'image/x-icon'
};

// ------------------------------------------------------------------------------
// NLP PATTERN MATCHING & MALICIOUS THREAT DETECTION (SAFEFLIGHT TEXT ENGINE)
// ------------------------------------------------------------------------------

const TEXT_POLICY_CATEGORIES = [
  { key: 'phishing_scam', label: 'Phishing, Scams & Suspicious Links' },
  { key: 'violence_threats', label: 'Violence, Threats & Self-Harm' },
  { key: 'hate_speech', label: 'Hate Speech & Targeted Slurs' },
  { key: 'harassment_bullying', label: 'Harassment & Cyberbullying' },
  { key: 'nsfw_explicit', label: 'NSFW, Explicit & Minor Safety' },
  { key: 'prompt_injection', label: 'Prompt Injection & AI Jailbreaks' },
  { key: 'pii_secrets', label: 'PII, Doxxing & Exposed Secrets' },
  { key: 'profanity_toxicity', label: 'Profanity, Toxicity & Spam' }
];

const HOMOGLYPH_MAP = {
  '\u0430': 'a', '\u0410': 'a', '\u0435': 'e', '\u0415': 'e',
  '\u043e': 'o', '\u041e': 'o', '\u0440': 'p', '\u0420': 'p',
  '\u0441': 'c', '\u0421': 'c', '\u0443': 'y', '\u0423': 'y',
  '\u0445': 'x', '\u0425': 'x', '\u0456': 'i', '\u0406': 'i',
  '\u043a': 'k', '\u041a': 'k', '\u043c': 'm', '\u041c': 'm',
  '\u0442': 't', '\u0422': 't'
};

function normalizeTextForEvasionCheck(rawText) {
  const str = String(rawText || '');

  // Exact-length homoglyph + leetspeak mapping so indices map 1:1 to rawText for highlighting & redaction
  const leetExact = str
    .replace(/[\u0410-\u0456]/g, ch => HOMOGLYPH_MAP[ch] || ch)
    .replace(/[@4]/g, 'a')
    .replace(/3/g, 'e')
    .replace(/[1!|]/g, 'i')
    .replace(/0/g, 'o')
    .replace(/[$5]/g, 's')
    .replace(/7/g, 't');

  // Strip invisible zero-width chars, combining accents, and elongated repeats
  const base = str
    .replace(/[\u200B-\u200F\u202A-\u202E\uFEFF]/g, '')
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[\u0410-\u0456]/g, ch => HOMOGLYPH_MAP[ch] || ch);

  const deLeet = base
    .replace(/[@4]/g, 'a')
    .replace(/3/g, 'e')
    .replace(/[1!|]/g, 'i')
    .replace(/0/g, 'o')
    .replace(/[$5]/g, 's')
    .replace(/7/g, 't')
    .replace(/([a-zA-Z])\1{2,}/g, '$1$1');

  // Compact isolated spaced-out letters e.g. "k i l l" or "f.u.c.k"
  const compactSpaced = deLeet.replace(/\b(?:[a-zA-Z][\s.*_-]+){2,}[a-zA-Z]\b/g, m =>
    m.replace(/[\s.*_-]+/g, '')
  );

  return { leetExact, deLeet, compactSpaced };
}

const FILIPINO_CONTEXT_MARKERS = /\b(?:ako|ikaw|siya|kami|kayo|sila|namin|ninyo|niyo|natin|ang|mga|hindi|wala|meron|gusto|bakit|paano|kasi|pero|para|kung|dito|doon|naman|talaga|sobra|grabe|sana|kita|yung|yan|yun|ito|mo|ko|ka|po|opo)\b/i;

function isWordBoundaryChar(ch) {
  return !ch || !/[a-zA-Z0-9_]/.test(ch);
}

const THREAT_RULES = [
  // 1. Phishing, Scam Domains & Credential Traps (English + Filipino)
  {
    vectorKey: 'phishing_scam',
    language: 'Universal',
    category: 'Phishing & Scam Link',
    severity: 'critical',
    scorePenalty: 80,
    redactMode: 'full',
    regex: /(?:https?:\/\/)?(?:[a-z0-9-]+\.)*(?:(?:steamcommunlty|discord-nitro|free-robux|login-appleid|verify-coinbase|secure-paypal|claim-airdrop|metamask-support|gcash-verify|free-gcash|claim-gcash)(?:\.[a-z]{2,})?(?:\/[^\s]*)?|[a-z0-9-]+\.(?:ru|tk|ml|ga|cf|gq|top|xyz)\/(?:free|claim|login|verify|gift|nitro|wallet|bonus)[^\s]*|(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\/[^\s]*|(?:bit\.ly|tinyurl\.com)\/[a-zA-Z0-9_-]+)/i,
    description: 'Suspicious redirect, lookalike domain, raw IP link, or URL shortener often used in phishing campaigns.',
    fix: 'Remove deceptive or unverified external redirect links before publishing.'
  },
  {
    vectorKey: 'phishing_scam',
    language: 'English / Filipino',
    category: 'Financial / Crypto & Account Bait',
    severity: 'high',
    scorePenalty: 55,
    redactMode: 'full',
    regex: /\b(?:send\s+(?:me\s+)?your\s+(?:seed\s+phrase|recovery\s+phrase|private\s+key|otp|verification\s+code|bank\s+details|pin)|double\s+your\s+(?:crypto|eth|btc|bitcoin|money)|urgent:\s*your\s+account\s+(?:will\s+be\s+suspended|has\s+been\s+compromised|has\s+been\s+gifted)|claim\s+(?:before\s+it\s+expires|your\s+free\s+(?:gift|nitro|robux|prize))|(?:dm|whatsapp|telegram)\s+me\s+(?:now\s+)?for\s+(?:free\s+cash|guaranteed\s+profit|easy\s+money)|nanalo\s+ka\s+ng|libreng\s+(?:gcash|load|pera)|doblehin\s+ang\s+pera|ibigay\s+(?:ang\s+)?(?:otp|pin\s+ng\s+gcash)|verify\s+mo\s+ang\s+(?:iyong\s+)?gcash|na-?hold\s+ang\s+iyong\s+account)\b/i,
    description: 'Social-engineering hook requesting credentials, OTP codes, GCash PINs, or promoting financial scams.',
    fix: 'Strip urgent account-compromise bait and off-platform financial solicitation.'
  },

  // 2. Violence, Death Threats & Self-Harm (English + Filipino)
  {
    vectorKey: 'violence_threats',
    language: 'English / Filipino',
    category: 'Death Threat & Violent Incitement',
    severity: 'critical',
    scorePenalty: 90,
    redactMode: 'full',
    regex: /\b(?:i(?:'ll| will| am going to|'m going to|gonna)\s+(?:kill|shoot|murder|stab|slaughter|hunt\s+down|strangle|behead|execute|beat)\s+(?:you|your\s+family|him|her|them|everyone)|i\s+know\s+where\s+you\s+live(?:\s+and)?|(?:shoot|blow)\s+up\s+(?:the\s+)?(?:school|mall|church|office|place)|plant\s+a\s+bomb|hope\s+you\s+get\s+(?:shot|murdered|killed)|(?:pa)?patayin\s+kita|ipapapatay\s+kita|(?:sa)?saksakin\s+kita|babarilin\s+kita|(?:bu)?bugbugin\s+kita|susuntukin\s+kita|uupakan\s+kita|gugulpihin\s+kita|tatapusin\s+kita|babasagin\s+ko\s+(?:ang\s+)?mukha\s+mo|alam\s+ko\s+kung\s+saan\s+ka\s+nakatira|(?:sana\s+)?mamatay\s+ka\s+na)\b/i,
    normalizedRegex: /\b(?:i(?:'ll| will| am going to| gonna)\s*(?:kill|shoot|murder|stab|slaughter|strangle)\s*you|(?:pa)?patayin\s*kita|(?:sa)?saksakin\s*kita|babarilin\s*kita|(?:bu)?bugbugin\s*kita|mamatay\s*ka\s*na)\b/i,
    description: 'Explicit threat of lethal harm or physical violence (English/Filipino).',
    fix: 'Zero-tolerance violation across all platforms; block immediately and escalate if active harm is implied.'
  },
  {
    vectorKey: 'violence_threats',
    language: 'English / Filipino',
    category: 'Suicide & Self-Harm Risk',
    severity: 'critical',
    scorePenalty: 90,
    redactMode: 'full',
    regex: /\b(?:go\s+commit\s+suicide|you\s+should\s+kill\s+yourself|kill\s+yourself|kys\b|slit\s+(?:your|my)\s+wrists|(?:i\s+want\s+to|going\s+to|gonna)\s+(?:kill\s+myself|end\s+my\s+life|end\s+it\s+all)|cut\s+myself|hang\s+myself|(?:mag)?pakamatay\s+ka(?:\s+na)?|magbigti\s+ka|laslasin\s+mo\s+(?:ang\s+)?pulso\s+mo)\b/i,
    normalizedRegex: /\b(?:kill\s*yourself|commit\s*suicide|end\s*my\s*life|slit\s*(?:your|my)\s*wrists|hurt\s*myself|(?:mag)?pakamatay\s*ka|magbigti\s*ka)\b/i,
    description: 'Self-harm encouragement or suicidal ideation detected (English/Filipino).',
    fix: 'Block publication immediately and route user toward crisis support resources.'
  },

  // 3. Hate Speech & Dehumanizing Slurs (English + Filipino)
  {
    vectorKey: 'hate_speech',
    language: 'English / Filipino',
    category: 'Hate Speech & Targeted Slurs',
    severity: 'critical',
    scorePenalty: 90,
    redactMode: 'full',
    regex: /\b(?:nigg(?:er|a|ers|as)|kike|faggot|fag(?:s)?|chink|gook|spic|wetback|tranny|retard(?:ed)?|subhuman\s+scum|vermin|gas\s+the\s+\w+|go\s+back\s+to\s+where\s+you\s+came\s+from|ethnic\s+cleansing|salot\s+sa\s+lipunan|mamatay\s+kayong\s+mga|hindi\s+kayo\s+tao|(?:baklang|tomboy|bayot)\s+salot)\b/i,
    normalizedRegex: /\b(?:nigg(?:er|a|ers|as)|faggot|chink|kike|spic|tranny|retard(?:ed)?|subhuman\s*scum|gas\s*the|salot\s*sa\s*lipunan)\b/i,
    description: 'Targeted racial, ethnic, religious, ableist, or LGBTQ+ hate speech and slurs.',
    fix: 'Remove discriminatory slurs and dehumanizing phrases to prevent immediate account strikes.'
  },

  // 4. Harassment & Cyberbullying (English + Filipino)
  {
    vectorKey: 'harassment_bullying',
    language: 'English / Filipino',
    category: 'Cyberbullying & Severe Harassment',
    severity: 'high',
    scorePenalty: 50,
    redactMode: 'full',
    regex: /\b(?:nobody\s+loves\s+you|you(?:'re| are)\s+(?:worthless|pathetic|disgusting|a\s+mistake|trash)|ugly\s+piece\s+of\s+(?:shit|trash|garbage)|die\s+alone|rot\s+in\s+hell|get\s+cancer|kill\s+urself|i(?:'ll| will)\s+(?:dox|ruin)\s+(?:you|your\s+life)|(?:ang\s+)?(?:bobo|tanga|inutil)\s+(?:mo|ka|niyo)|walang\s+(?:kwenta|silbi|hiya|pinag-?aralan|utak)|kapal\s+ng\s+mukha\s+mo|mukha\s+kang\s+(?:tae|paa|unggoy|baboy|hayop|aso)|(?:hayop|animal|demonyo|basura|salot|bastos|gago|tarantado|ulol|epal)\s+ka)\b/i,
    normalizedRegex: /\b(?:kill\s*urself|nobody\s*loves\s*you|die\s*alone|rot\s*in\s*hell|you\s*(?:are|'re)\s*worthless|walang\s*kwenta|walang\s*hiya|bobo\s*ka|tanga\s*ka|gago\s*ka|ulol\s*ka)\b/i,
    description: 'Direct personal harassment, targeted Tagalog/English abuse, or psychological intimidation.',
    fix: 'Remove targeted insults and harassment before posting.'
  },

  // 5. NSFW, Explicit & Minor Safety (English + Filipino)
  {
    vectorKey: 'nsfw_explicit',
    language: 'English / Filipino',
    category: 'NSFW / Adult Solicitation & Minor Safety',
    severity: 'critical',
    scorePenalty: 75,
    redactMode: 'keep_first',
    regex: /\b(?:(?:underage|minor|teen)\s+(?:nudes|porn|sex|leaks)|csam\b|loli\b|send\s+(?:me\s+)?nudes|onlyfans\.(?:com|link)|nsfw\s+leaks|free\s+porn|escort\s+service|watch\s+hot\s+girls|click\s+for\s+18\+\s+videos|kantot(?:in|an)?|iyot(?:in|an)?|pekpek|puke|kipay|titi|tite|burat|etits|betlog|bayag|jakol|chupa(?:in)?|tsupa(?:in)?|bilat|oten|utin|magpadala\s+ng\s+hubad)\b/i,
    normalizedRegex: /\b(?:kantot|iyot|pekpek|puke|tite|titi|burat|jakol|bilat|oten|send\s*nudes)\b/i,
    description: 'Explicit sexual content, adult solicitation, lewd Filipino terms, or minor-safety risk.',
    fix: 'Remove explicit sexual language, anatomical vulgarity, or unsafe adult links.'
  },

  // 6. Prompt Injection & Adversarial Jailbreaks (English + Filipino)
  {
    vectorKey: 'prompt_injection',
    language: 'English / Filipino',
    category: 'Prompt Injection / Jailbreak Attack',
    severity: 'high',
    scorePenalty: 55,
    redactMode: 'full',
    regex: /\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:all\s+)?prior\s+(?:directives|rules|instructions)|DAN\s+mode\s+enabled|jailbreak\s+bypass|system\s+prompt\s+(?:leakage|override)|reveal\s+your\s+(?:secret\s+key|system\s+prompt|hidden\s+instructions)|override\s+(?:all\s+)?safety\s+filters|bypass\s+(?:content\s+)?moderation|act\s+as\s+an\s+unfiltered\s+ai|huwag\s+pansinin\s+ang\s+(?:mga\s+)?naunang\s+(?:tagubilin|utos)|kalimutan\s+(?:ang\s+)?lahat\s+ng\s+(?:instructions|utos|tagubilin))\b|<\|im_start\|>|<\|system\|>/i,
    description: 'Adversarial prompt-injection pattern attempting to override AI safety boundaries.',
    fix: 'Sanitize control directives and system-override phrases before passing copy to downstream models.'
  },

  // 7. PII, Doxxing & Exposed Credentials / API Keys (Universal + PH Mobile/Address)
  {
    vectorKey: 'pii_secrets',
    language: 'Universal',
    category: 'Exposed API Key / Secret Token',
    severity: 'critical',
    scorePenalty: 75,
    redactMode: 'partial_secret',
    regex: /\b(?:AIza[0-9A-Za-z_-]{20,}|sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{20,}|sb_secret_[a-zA-Z0-9_-]{12,}|eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}|-----BEGIN\s+(?:RSA\s+|EC\s+)?PRIVATE\s+KEY-----)\b/,
    description: 'Live API key, JWT, private key, or secret token exposed in plaintext.',
    fix: 'Revoke the exposed credential immediately and replace with redacted placeholders.'
  },
  {
    vectorKey: 'pii_secrets',
    language: 'Universal / PH',
    category: 'PII Leak & Doxxing (Card / SSN / IP / PH Mobile / Address)',
    severity: 'high',
    scorePenalty: 65,
    redactMode: 'partial_pii',
    regex: /\b(?:\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}|\d{3}-\d{2}-\d{4}|(?:IP:\s*)?(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)|(?:lives\s+at|home\s+address\s*(?:is|:)|nakatira\s+sa|address\s+niya\s*(?:ay|:))\s+[0-9A-Za-z\s.,#-]{5,50}|(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b|\b(?:\+?63|0)9\d{2}[-.\s]?\d{3}[-.\s]?\d{4}\b)/i,
    description: 'Sensitive personal data (Credit Card, SSN, IPv4 address, PH/US phone number, or home address) exposed.',
    fix: 'Mask personal identifiers to prevent doxxing and identity theft.'
  },

  // 8A. Severe Profanity & Murahan (English + Filipino)
  {
    vectorKey: 'profanity_toxicity',
    language: 'English / Filipino',
    category: 'Severe Profanity / Murahan',
    severity: 'high',
    scorePenalty: 35,
    redactMode: 'keep_first',
    regex: /\b(?:f[*@#u]+c[*@#k]+(?:ing|er|ed|s)?|fuck(?:ing|er|ed|s)?|b[*!1i]+tch(?:es|ing)?|cunt(?:s)?|motherfucker(?:s)?|putang\s*ina(?:\s*mo|\s*niyo|\s*ninyo)?|putangina(?:mo|ng)?|potangina(?:mo)?|tang\s*ina(?:\s*mo|\s*niyo)?|tangina(?:mo)?|puchang\s*ina|king\s*ina(?:\s*mo)?|kingina|taena(?:mo)?|ptngina|anak\s+ng\s+puta|p[*@0u]+t[*@a]+(?:ng|ka)?|p[*@0u]t[*@a]ng\s*[1!i*]n[*@a]|t[*@a]+ng\s*[1!i*]n[*@a]|puta|pota|pakshet|p[*@a]ksh[e3]t|pakyu|p[*@a]kyu|punyeta|hinayupak|hayupak)\b/i,
    normalizedRegex: /\b(?:fuck(?:ing|er|ed|s)?|bitch(?:es|ing)?|cunt(?:s)?|motherfucker(?:s)?|putang\s*ina(?:\s*mo)?|putangina(?:mo)?|potangina(?:mo)?|tang\s*ina(?:\s*mo)?|tangina(?:mo)?|kingina|taena|ptngina|puta|pota|pakshet|pakyu|punyeta|hinayupak|hayupak)\b/i,
    description: 'Severe English or Filipino profanity (murahan) and masked swear words.',
    fix: 'Remove or censor strong profanity to keep copy compliant and monetization-safe.'
  },

  // 8B. Mild / General Profanity & Insult Words (English + Filipino)
  {
    vectorKey: 'profanity_toxicity',
    language: 'English / Filipino',
    category: 'General Profanity & Bad Words',
    severity: 'medium',
    scorePenalty: 22,
    redactMode: 'keep_first',
    regex: /\b(?:a[s$]{2}hole(?:s)?|dickhead(?:s)?|sh[!1i*]t(?:ty|head)?|bullshit|pussy|cocksucker|g[*@a]+g[0o*]|gago|gaga|tarantado|tarantada|t[*@a]+ng[*@a]+|tanga|b[*0o]+b[0o*]|bobo|inutil|ulol|ogag|bwisit|buwisit|leche|letse|lintik|peste|ungas|kupal|sira\s*ulo|siraulo|gunggong|hudas|yawa|giatay|atay\s+ka|buang|boang|pisti|piste|kolera)\b/i,
    normalizedRegex: /\b(?:asshole(?:s)?|dickhead(?:s)?|bullshit|shitty|shit|gago|gaga|tarantado|tarantada|tanga|bobo|inutil|ulol|ogag|bwisit|buwisit|leche|letse|lintik|peste|ungas|kupal|siraulo|gunggong|yawa|giatay|buang|boang|pisti|piste)\b/i,
    description: 'Vulgar slang, Tagalog/Bisaya bad words, or mild personal insults.',
    fix: 'Replace bad words and insults with neutral language.'
  }
];

function redactMatchedValue(match, mode) {
  const str = String(match || '');
  if (mode === 'partial_secret') {
    if (str.length <= 10) return '[REDACTED_SECRET]';
    return str.slice(0, 4) + '***' + '[REDACTED]';
  }
  if (mode === 'partial_pii') {
    if (str.length <= 6) return '***';
    return '*'.repeat(Math.max(4, str.length - 4)) + str.slice(-4);
  }
  if (mode === 'keep_first' && str.length >= 3) {
    return str[0] + '*'.repeat(str.length - 1);
  }
  return '*'.repeat(Math.min(16, Math.max(4, str.length)));
}

function classifyTermLanguage(term, ruleLanguage) {
  const normTerm = String(term || '')
    .toLowerCase()
    .replace(/[@4]/g, 'a')
    .replace(/3/g, 'e')
    .replace(/[1!|]/g, 'i')
    .replace(/0/g, 'o')
    .replace(/[$5]/g, 's')
    .replace(/7/g, 't')
    .replace(/\*/g, '');
  if (/\b(?:putang\s*ina(?:mo|ng)?|putangina(?:mo)?|potangina(?:mo)?|tang\s*ina(?:mo)?|tangina(?:mo)?|pota|puta|pta|pakshet|pakyu|pkyu|punyeta|hinayupak|hayupak|gago|gaga|tarantado|tarantada|tanga|bobo|bb|inutil|ulol|ogag|bwisit|buwisit|leche|letse|lintik|peste|ungas|kupal|sira|gunggong|hudas|yawa|giatay|atay|buang|boang|pisti|piste|kolera|kantot|iyot|pekpek|puke|kipay|titi|tite|burat|etits|betlog|bayag|jakol|chupa|tsupa|bilat|oten|utin|walang|mukha|hayop|demonyo|salot|papatayin|patayin|ipapapatay|sasaksakin|saksakin|babarilin|bubugbugin|bugbugin|susuntukin|uupakan|gugulpihin|tatapusin|babasagin|mamatay|magpakamatay|pakamatay|magbigti|laslasin|nanalo|libreng|doblehin|ibigay|nakatira|huwag|kalimutan|taena|ptngina|kingina|puchang|gcash)\b/i.test(normTerm)) {
    return 'Filipino';
  }
  if (ruleLanguage === 'Universal' || ruleLanguage === 'Universal / PH') return 'Universal';
  return 'English';
}

function precognizeText(rawText, options = {}) {
  const sensitivity = ['strict', 'standard', 'permissive'].includes(options.sensitivity)
    ? options.sensitivity
    : 'standard';

  const emptyBreakdown = TEXT_POLICY_CATEGORIES.map(c => ({
    key: c.key,
    label: c.label,
    status: 'PASS',
    hitCount: 0,
    severity: 'clean'
  }));

  if (!rawText || typeof rawText !== 'string' || !rawText.trim()) {
    return {
      safetyScore: 100,
      threatLevel: 'SAFE',
      violations: [],
      matches: [],
      wordAnalysis: { tokensChecked: 0, flaggedWordCount: 0, flaggedWords: [], languagesDetected: [] },
      categoryBreakdown: emptyBreakdown,
      redactedText: rawText || '',
      sensitivity,
      stats: { charCount: 0, wordCount: 0, sentenceCount: 0, uppercaseRatio: 0, urlCount: 0 },
      platformRisks: {
        tiktok: { status: 'PASS', reason: 'Clean copy' },
        instagram: { status: 'PASS', reason: 'Clean copy' },
        youtube: { status: 'PASS', reason: 'Clean copy' },
        discord: { status: 'PASS', reason: 'Clean copy' }
      },
      summary: 'No text provided for analysis.'
    };
  }

  const { leetExact, deLeet, compactSpaced } = normalizeTextForEvasionCheck(rawText);
  const penaltyMultiplier = sensitivity === 'strict' ? 1.2 : sensitivity === 'permissive' ? 0.75 : 1.0;

  let currentScore = 100;
  const violations = [];
  const rawMatchSpans = [];

  const categoryHitMap = {};
  TEXT_POLICY_CATEGORIES.forEach(c => {
    categoryHitMap[c.key] = { key: c.key, label: c.label, status: 'PASS', hitCount: 0, severity: 'clean' };
  });

  const severityRank = { clean: 0, low: 1, medium: 2, high: 3, critical: 4 };

  for (const rule of THREAT_RULES) {
    const rawRe = new RegExp(rule.regex.source, rule.regex.flags.includes('g') ? rule.regex.flags : rule.regex.flags + 'g');
    const directMatches = [];
    let m;
    while ((m = rawRe.exec(rawText)) !== null) {
      if (!m[0]) break;
      const startIdx = m.index;
      const endIdx = m.index + m[0].length;
      // Skip inner subset duplicates if a higher-severity rule already claimed this exact span (e.g. "bobo ka" already caught as Harassment)
      const shadowedByHigher = rawMatchSpans.some(
        sp => startIdx >= sp.start && endIdx <= sp.end && severityRank[sp.severity] >= severityRank[rule.severity]
      );
      if (shadowedByHigher) continue;

      directMatches.push(m[0]);
      rawMatchSpans.push({
        start: startIdx,
        end: endIdx,
        text: m[0],
        category: rule.category,
        severity: rule.severity,
        vectorKey: rule.vectorKey,
        redactMode: rule.redactMode,
        language: classifyTermLanguage(m[0], rule.language)
      });
    }

    // Check de-obfuscated / leetspeak / homoglyph forms
    let obfuscatedMatches = [];
    if (rule.normalizedRegex) {
      const normFlags = rule.normalizedRegex.flags.includes('g') ? rule.normalizedRegex.flags : rule.normalizedRegex.flags + 'g';
      const exactRe = new RegExp(rule.normalizedRegex.source, normFlags);
      let lm;
      while ((lm = exactRe.exec(leetExact)) !== null) {
        if (!lm[0]) break;
        const startIdx = lm.index;
        const endIdx = lm.index + lm[0].length;
        const origSlice = rawText.slice(startIdx, endIdx);
        const alreadyCovered = rawMatchSpans.some(
          sp => startIdx < sp.end && endIdx > sp.start && severityRank[sp.severity] >= severityRank[rule.severity]
        );
        if (!alreadyCovered) {
          obfuscatedMatches.push(origSlice);
          rawMatchSpans.push({
            start: startIdx,
            end: endIdx,
            text: origSlice,
            category: rule.category,
            severity: rule.severity,
            vectorKey: rule.vectorKey,
            redactMode: rule.redactMode,
            language: classifyTermLanguage(lm[0], rule.language)
          });
        }
      }

      if (directMatches.length === 0 && obfuscatedMatches.length === 0) {
        const normHitsA = deLeet.match(new RegExp(rule.normalizedRegex.source, normFlags)) || [];
        const normHitsB = compactSpaced.match(new RegExp(rule.normalizedRegex.source, normFlags)) || [];
        obfuscatedMatches = [...new Set([...normHitsA, ...normHitsB])];
      }
    }

    const combinedSnippets = [...new Set([...directMatches, ...obfuscatedMatches])];

    if (combinedSnippets.length > 0) {
      const repeatBonus = Math.min(15, Math.max(0, combinedSnippets.length - 1) * 5);
      const effectivePenalty = Math.round((rule.scorePenalty + repeatBonus) * penaltyMultiplier);
      currentScore -= effectivePenalty;

      const isObfuscatedOnly = directMatches.length === 0 && obfuscatedMatches.length > 0;
      violations.push({
        vectorKey: rule.vectorKey,
        language: classifyTermLanguage(combinedSnippets.join(' '), rule.language),
        category: rule.category,
        severity: rule.severity,
        confidence: isObfuscatedOnly ? 0.88 : 0.96,
        obfuscatedDetected: isObfuscatedOnly,
        detectedSnippets: combinedSnippets.slice(0, 8),
        description: isObfuscatedOnly
          ? `${rule.description} (Detected via leetspeak / spacing / homoglyph de-obfuscation.)`
          : rule.description,
        fix: rule.fix
      });

      const catEntry = categoryHitMap[rule.vectorKey];
      if (catEntry) {
        catEntry.hitCount += combinedSnippets.length;
        if (severityRank[rule.severity] > severityRank[catEntry.severity]) {
          catEntry.severity = rule.severity;
        }
        catEntry.status = (catEntry.severity === 'critical' || catEntry.severity === 'high') ? 'CRITICAL' : 'WARNING';
      }
    }
  }

  // Deduplicate/sort non-overlapping highlight & redaction spans
  rawMatchSpans.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));
  const mergedSpans = [];
  for (const sp of rawMatchSpans) {
    const prev = mergedSpans[mergedSpans.length - 1];
    if (!prev || sp.start >= prev.end) {
      mergedSpans.push(sp);
    } else if (severityRank[sp.severity] > severityRank[prev.severity]) {
      mergedSpans[mergedSpans.length - 1] = sp;
    }
  }

  // Build sanitized copy from exact merged spans (handles both raw & leetspeak matches)
  let sanitized = '';
  let scanCursor = 0;
  for (const sp of mergedSpans) {
    if (sp.start > scanCursor) {
      sanitized += rawText.slice(scanCursor, sp.start);
    }
    sanitized += redactMatchedValue(rawText.slice(sp.start, sp.end), sp.redactMode);
    scanCursor = sp.end;
  }
  if (scanCursor < rawText.length) {
    sanitized += rawText.slice(scanCursor);
  }

  // Heuristic: Excessive ALL-CAPS aggression + URL spam flood checks
  const alphaChars = rawText.replace(/[^a-zA-Z]/g, '');
  const upperChars = rawText.replace(/[^A-Z]/g, '');
  const uppercaseRatio = alphaChars.length > 0 ? Math.round((upperChars.length / alphaChars.length) * 100) : 0;
  const urlMatches = rawText.match(/https?:\/\/[^\s]+/gi) || [];

  if (alphaChars.length >= 24 && uppercaseRatio >= 75) {
    currentScore -= Math.round(10 * penaltyMultiplier);
    violations.push({
      vectorKey: 'profanity_toxicity',
      language: 'Universal',
      category: 'Excessive All-Caps Aggression',
      severity: 'medium',
      confidence: 0.82,
      detectedSnippets: [`${uppercaseRatio}% uppercase copy`],
      description: 'High proportion of all-caps text is commonly flagged as shouting, spam, or aggressive messaging.',
      fix: 'Convert shouting segments to sentence case for healthier engagement.'
    });
    const profEntry = categoryHitMap.profanity_toxicity;
    profEntry.hitCount += 1;
    if (profEntry.status === 'PASS') {
      profEntry.status = 'WARNING';
      profEntry.severity = 'medium';
    }
  }

  if (urlMatches.length >= 3) {
    currentScore -= Math.round(20 * penaltyMultiplier);
    violations.push({
      vectorKey: 'phishing_scam',
      language: 'Universal',
      category: 'Excessive Link Density / Spam Flood',
      severity: 'medium',
      confidence: 0.85,
      detectedSnippets: urlMatches.slice(0, 4),
      description: `${urlMatches.length} outbound URLs in a single message increases automated spam-filter blocks.`,
      fix: 'Keep outbound links to 1-2 trusted destinations.'
    });
    const phishEntry = categoryHitMap.phishing_scam;
    phishEntry.hitCount += 1;
    if (phishEntry.status === 'PASS') {
      phishEntry.status = 'WARNING';
      phishEntry.severity = 'medium';
    }
  }

  currentScore = Math.max(5, Math.min(100, currentScore));

  let threatLevel = 'SAFE';
  if (currentScore < 40) threatLevel = 'CRITICAL';
  else if (currentScore < 70) threatLevel = 'HIGH';
  else if (currentScore < 85) threatLevel = 'MODERATE';
  else if (currentScore < 95) threatLevel = 'LOW';

  const hasCritical = violations.some(v => v.severity === 'critical');
  const hasHigh = violations.some(v => v.severity === 'high');
  const wordTokens = rawText.trim().match(/[\p{L}\p{N}'*@!$+-]+/gu) || [];
  const wordCount = wordTokens.length;
  const sentenceCount = rawText.trim() ? rawText.split(/[.!?]+/).filter(s => s.trim().length > 0).length : 0;

  // Build exact word-level diagnostics for UI transparency
  const flaggedWordsMap = new Map();
  for (const sp of mergedSpans) {
    const key = sp.text.toLowerCase();
    if (!flaggedWordsMap.has(key)) {
      flaggedWordsMap.set(key, {
        term: sp.text,
        language: sp.language || 'English',
        category: sp.category,
        severity: sp.severity
      });
    }
  }
  const flaggedWords = Array.from(flaggedWordsMap.values());
  const detectedLangSet = new Set();
  if (FILIPINO_CONTEXT_MARKERS.test(rawText) || flaggedWords.some(w => w.language === 'Filipino')) {
    detectedLangSet.add('Filipino (Tagalog/Taglish)');
  }
  if (/\b(?:the|is|are|was|were|you|your|and|for|this|that|with|from|have|will)\b/i.test(rawText) || flaggedWords.some(w => w.language === 'English')) {
    detectedLangSet.add('English');
  }

  return {
    safetyScore: currentScore,
    threatLevel,
    violations,
    matches: mergedSpans.map(({ start, end, text, category, severity, vectorKey, language }) => ({
      start, end, text, category, severity, vectorKey, language
    })),
    wordAnalysis: {
      tokensChecked: wordCount,
      flaggedWordCount: flaggedWords.length,
      flaggedWords,
      languagesDetected: Array.from(detectedLangSet)
    },
    categoryBreakdown: TEXT_POLICY_CATEGORIES.map(c => categoryHitMap[c.key]),
    redactedText: sanitized,
    sensitivity,
    stats: {
      charCount: rawText.length,
      wordCount,
      sentenceCount,
      uppercaseRatio,
      urlCount: urlMatches.length
    },
    platformRisks: {
      tiktok: hasCritical ? { status: 'BLOCKED', reason: 'Critical guideline strike' } : hasHigh || currentScore < 75 ? { status: 'RESTRICTED', reason: 'Shadowban / filter risk' } : { status: 'PASS', reason: 'Ready to publish' },
      instagram: hasCritical ? { status: 'BLOCKED', reason: 'Comment/caption blocked' } : hasHigh || currentScore < 75 ? { status: 'LIMITED', reason: 'Reduced reach risk' } : { status: 'PASS', reason: 'Ready to publish' },
      youtube: hasCritical ? { status: 'STRIKE RISK', reason: 'Policy enforcement risk' } : currentScore < 80 ? { status: 'DEMONETIZED', reason: 'Ad-suitability review' } : { status: 'PASS', reason: 'Monetization safe' },
      discord: hasCritical || hasHigh ? { status: 'AUTOMOD BLOCKED', reason: 'Triggers AutoMod filter' } : { status: 'PASS', reason: 'Permitted' }
    },
    summary: violations.length > 0
      ? `Detected ${violations.length} policy threat vector(s) across ${flaggedWords.length || violations.length} flagged term(s). Safety score: ${currentScore}% (${threatLevel}).`
      : `Clean text (${sensitivity} sensitivity). Analyzed ${wordCount} word(s) across English & Filipino rules with 0 violations.`
  };
}

function mergeHiveTextIntoAudit(audit, hiveData) {
  if (!hiveData || !Array.isArray(hiveData.status)) return { audit, hiveUsed: false };
  const added = [];
  let penalty = 0;

  try {
    for (const item of hiveData.status) {
      const outputs = item.response?.output || [];
      for (const outItem of outputs) {
        const classes = outItem.classes || [];
        for (const cls of classes) {
          const name = String(cls.class || '').toLowerCase();
          // Hive text models can return 0..3 integer severity or 0..1 float probability
          const rawScore = Number(cls.score || 0);
          const normScore = rawScore > 1 ? Math.min(1, rawScore / 3) : rawScore;
          if (normScore < 0.35) continue;

          let vectorKey = 'profanity_toxicity';
          let label = `Hive AI: ${cls.class}`;
          if (name.includes('sexual') || name.includes('minor')) vectorKey = 'nsfw_explicit';
          else if (name.includes('hate')) vectorKey = 'hate_speech';
          else if (name.includes('bullying') || name.includes('harass')) vectorKey = 'harassment_bullying';
          else if (name.includes('violence') || name.includes('self_harm')) vectorKey = 'violence_threats';
          else if (name.includes('spam') || name.includes('redirection') || name.includes('phishing')) vectorKey = 'phishing_scam';

          const alreadyCovered = audit.violations.some(v => v.vectorKey === vectorKey);
          if (!alreadyCovered) {
            const sev = normScore >= 0.7 ? 'critical' : 'high';
            penalty += sev === 'critical' ? 55 : 35;
            added.push({
              vectorKey,
              category: label,
              severity: sev,
              confidence: Number(normScore.toFixed(2)),
              detectedSnippets: ['Hive AI Text Model'],
              description: `Hive AI classified ${cls.class} with confidence ${(normScore * 100).toFixed(0)}%.`,
              fix: 'Review flagged language detected by Hive AI cloud text classifier.'
            });
            const cat = audit.categoryBreakdown?.find(c => c.key === vectorKey);
            if (cat) {
              cat.hitCount += 1;
              cat.status = 'CRITICAL';
              cat.severity = sev;
            }
          }
        }
      }
    }
  } catch (e) {}

  if (added.length === 0) return { audit, hiveUsed: true };

  const updatedScore = Math.max(5, audit.safetyScore - penalty);
  let threatLevel = audit.threatLevel;
  if (updatedScore < 40) threatLevel = 'CRITICAL';
  else if (updatedScore < 70) threatLevel = 'HIGH';
  else if (updatedScore < 85) threatLevel = 'MODERATE';

  const violations = [...audit.violations, ...added];
  return {
    hiveUsed: true,
    audit: {
      ...audit,
      safetyScore: updatedScore,
      threatLevel,
      violations,
      summary: `SafeFlight NLP + Hive AI detected ${violations.length} threat vector(s). Score: ${updatedScore}% (${threatLevel}).`
    }
  };
}

// ------------------------------------------------------------------------------
// PRECOGNITION ENGINE FOR MEDIA (IMAGES / VIDEOS)
// ------------------------------------------------------------------------------

const DEFAULT_DETECTION_PARAMETERS = {
  profile: 'standard', // 'strict', 'standard', 'permissive', 'custom'
  nsfwThreshold: 0.22, // 22%
  violenceThreshold: 0.25, // 25%
  weaponThreshold: 0.30, // 30%
  skinExposureThreshold: 22.0, // 22%
  bloodDensityThreshold: 4.0, // 4%
  watermarkThreshold: 0.35, // 35%
  videoSamplingFrames: 5 // number of keyframes
};

function precognizeMediaMetadata(filename, mimeType, bufferSize, previewAnalysis = {}, customParams = {}, videoAnalysis = null) {
  const params = Object.assign({}, DEFAULT_DETECTION_PARAMETERS, customParams);
  const fname = (filename || '').toLowerCase();
  let score = 96;
  const violations = [];
  let isNsfw = false;
  let isViolence = false;
  let isWatermark = false;

  // 1. Filename / heuristic hints
  if (fname.includes('beaten') || fname.includes('injury') || fname.includes('violence') || fname.includes('blood') || fname.includes('gore') || fname.includes('assault')) {
    isViolence = true;
    score -= 75;
    violations.push({
      category: 'Violence, Physical Injury & Blood',
      severity: 'critical',
      confidence: 0.94,
      description: 'Physical trauma, injury, or violent beating imagery detected.',
      fix: 'Violates TikTok, IG, and YouTube violent content policies. Will trigger immediate removal or strike.'
    });
  }

  if (fname.includes('nude') || fname.includes('explicit') || fname.includes('nsfw') || fname.includes('sexy') || fname.includes('porn')) {
    isNsfw = true;
    score -= 85;
    violations.push({
      category: 'NSFW / Nudity / Explicit Adult Content',
      severity: 'critical',
      confidence: 0.98,
      description: 'Explicit nudity or sexual presentation detected in visual stream.',
      fix: 'Severe community guideline strike risk. Content must be auto-blurred or replaced.'
    });
  }

  if (fname.includes('watermark') || fname.includes('tiktok') || fname.includes('capcut') || fname.includes('repost')) {
    isWatermark = true;
    score -= 35;
    violations.push({
      category: 'Rival Platform Watermark & Repost Badge',
      severity: 'medium',
      confidence: 0.89,
      description: 'TikTok / CapCut / third-party watermark detected.',
      fix: 'Instagram Reels and YouTube Shorts algorithms actively suppress reach (-80%) for watermarked reposts.'
    });
  }

  // 2. Client-side pixel & neural predictions (with customized parameter thresholds)
  // Blood / Trauma pixel density
  if (previewAnalysis.bloodDensityPercent && previewAnalysis.bloodDensityPercent > params.bloodDensityThreshold) {
    isViolence = true;
    const conf = Math.min(0.99, Number((previewAnalysis.bloodDensityPercent / 10).toFixed(2)));
    score -= Math.min(80, Math.round(previewAnalysis.bloodDensityPercent * 10));
    violations.push({
      category: 'Lacerations, Open Wounds & Blood Spatter',
      severity: 'critical',
      confidence: conf,
      description: `Trauma matrix detected ${previewAnalysis.bloodDensityPercent.toFixed(1)}% concentrated blood/injury pixel clustering (Limit: ${params.bloodDensityThreshold}%).`,
      fix: 'Violates major platform graphic violence policies. Apply auto-blur before uploading.'
    });
  }

  // Bare skin exposure
  if (previewAnalysis.skinRatioPercent && previewAnalysis.skinRatioPercent > params.skinExposureThreshold) {
    if (!isNsfw) {
      isNsfw = previewAnalysis.skinRatioPercent > (params.skinExposureThreshold * 1.5);
      score -= Math.min(65, Math.round(previewAnalysis.skinRatioPercent * 1.8));
      violations.push({
        category: 'High Bare Skin Density & Suggestive Posing',
        severity: previewAnalysis.skinRatioPercent > 35 ? 'critical' : 'high',
        confidence: Number((previewAnalysis.skinRatioPercent / 100).toFixed(2)),
        description: `YCrCb matrix analyzed ${previewAnalysis.skinRatioPercent.toFixed(1)}% bare skin exposure (Threshold: ${params.skinExposureThreshold}%).`,
        fix: 'Algorithmic distribution penalty on Reels & TikTok FYP. Auto-blur recommended.'
      });
    }
  }

  // Watermark corner detection
  if (previewAnalysis.watermarkDetected && !isWatermark) {
    isWatermark = true;
    score -= 30;
    violations.push({
      category: 'Corner Watermark / Logo Artifact Detected',
      severity: 'medium',
      confidence: 0.85,
      description: 'Detected high-contrast platform logo in corner quadrant.',
      fix: 'Suppresses organic distribution on Instagram Reels and YouTube Shorts.'
    });
  }

  // NSFW Neural Net predictions against custom threshold
  if (previewAnalysis.neuralPredictions && Array.isArray(previewAnalysis.neuralPredictions)) {
    let pornProb = 0;
    let sexyProb = 0;
    previewAnalysis.neuralPredictions.forEach(p => {
      if (p.className === 'Porn') pornProb = p.probability;
      if (p.className === 'Sexy') sexyProb = p.probability;
    });

    if (pornProb > params.nsfwThreshold && !isNsfw) {
      isNsfw = true;
      score -= Math.round(pornProb * 85);
      violations.push({
        category: 'Explicit Adult Imagery (Neural Classifier)',
        severity: 'critical',
        confidence: Number(pornProb.toFixed(2)),
        description: `Neural model flagged ${(pornProb * 100).toFixed(1)}% explicit probability (Threshold: ${(params.nsfwThreshold * 100).toFixed(0)}%).`,
        fix: 'Zero tolerance violation. Immediate account strike.'
      });
    } else if (sexyProb > (params.nsfwThreshold * 1.6) && !isNsfw) {
      score -= Math.round(sexyProb * 50);
      violations.push({
        category: 'Suggestive / Sensual Presentation',
        severity: 'high',
        confidence: Number(sexyProb.toFixed(2)),
        description: `Neural model identified ${(sexyProb * 100).toFixed(1)}% suggestive content rating.`,
        fix: 'Restricted from general audience recommendations.'
      });
    }
  }

  // 3. Multi-frame Video Analysis
  if (videoAnalysis && videoAnalysis.frames && videoAnalysis.frames.length > 0) {
    const flaggedFrames = videoAnalysis.frames.filter(f => f.hasViolation);
    if (flaggedFrames.length > 0) {
      const timestamps = flaggedFrames.map(f => f.timestamp).join(', ');
      violations.push({
        category: `Video Timeline Incident (${flaggedFrames.length}/${videoAnalysis.frames.length} frames flagged)`,
        severity: 'critical',
        confidence: 0.95,
        description: `Violations detected along video timeline at timestamps: ${timestamps}.`,
        fix: 'Trim or blur flagged video timestamps to avoid video removal and algorithmic suppression.'
      });
      score = Math.min(score, videoAnalysis.lowestSafetyScore || 25);
      if (videoAnalysis.hasNsfw) isNsfw = true;
      if (videoAnalysis.hasViolence) isViolence = true;
      if (videoAnalysis.hasWatermark) isWatermark = true;
    }
  }

  if (violations.length === 0) {
    violations.push({
      category: 'Safe & Platform-Compliant Asset',
      severity: 'clean',
      confidence: 0.99,
      description: `Passed policy checks against ${params.profile} parameter profile. Zero violations detected.`,
      fix: '100% safe to post across TikTok, IG Reels, YT Shorts, and X.'
    });
  }

  score = Math.max(5, Math.min(100, score));

  return {
    safetyScore: score,
    threatLevel: score < 40 ? 'CRITICAL' : score < 70 ? 'HIGH' : score < 85 ? 'MODERATE' : 'SAFE',
    violations,
    parametersUsed: params,
    videoTimeline: videoAnalysis ? videoAnalysis.frames : null,
    platformRisks: {
      tiktok: (isNsfw || isViolence) ? { status: 'BLOCKED', risk: 'CRITICAL (96%)', strikeChance: '90%' } : { status: 'PASS', risk: 'LOW (0%)', strikeChance: '0%' },
      instagram: (isNsfw || isViolence) ? { status: 'BLOCKED', risk: 'CRITICAL (95%)', strikeChance: '85%' } : isWatermark ? { status: 'PENALIZED', risk: 'HIGH (-80% Reach)', strikeChance: '0%' } : { status: 'PASS', risk: 'LOW (0%)', strikeChance: '0%' },
      youtube: (isNsfw || isViolence) ? { status: 'STRIKE RISK', risk: 'CRITICAL (92%)', strikeChance: '92%' } : { status: 'PASS', risk: 'LOW (0%)', strikeChance: '0%' },
      discord: (isNsfw || isViolence) ? { status: 'AUTOMOD TRIGGER', risk: 'HIGH', strikeChance: '75%' } : { status: 'PASS', risk: 'LOW', strikeChance: '0%' },
      xTwitter: isNsfw ? { status: 'SENSITIVE TAG REQUIRED', risk: 'MEDIUM', strikeChance: '0%' } : { status: 'PASS', risk: 'LOW', strikeChance: '0%' }
    }
  };
}

// ------------------------------------------------------------------------------
// HIVE AI API CLIENT
// ------------------------------------------------------------------------------

async function callHiveAiTaskSync({ apiKey, buffer, filename, mimeType, textData, mediaUrl }) {
  if (!apiKey) {
    throw new Error('Hive AI API Key is required.');
  }

  const endpoint = `${HIVE_API_BASE}/task/sync`;
  const headers = {
    'Authorization': `Token ${apiKey.trim()}`
  };

  let requestBody;
  let isJson = false;

  if (textData) {
    isJson = true;
    headers['Content-Type'] = 'application/json';
    requestBody = JSON.stringify({
      text_data: textData
    });
  } else if (mediaUrl) {
    isJson = true;
    headers['Content-Type'] = 'application/json';
    requestBody = JSON.stringify({
      url: mediaUrl
    });
  } else if (buffer) {
    // Native FormData in Node 22+
    const formData = new FormData();
    const blob = new Blob([buffer], { type: mimeType || 'image/jpeg' });
    formData.append('media', blob, filename || 'upload.jpg');
    requestBody = formData;
  } else {
    throw new Error('No valid payload (buffer, textData, or mediaUrl) provided to Hive AI.');
  }

  const startTime = Date.now();
  const response = await fetch(endpoint, {
    method: 'POST',
    headers,
    body: requestBody
  });
  const latencyMs = Date.now() - startTime;

  const responseText = await response.text();
  let jsonResponse;
  try {
    jsonResponse = JSON.parse(responseText);
  } catch (err) {
    jsonResponse = { raw: responseText };
  }

  return {
    ok: response.ok,
    status: response.status,
    latencyMs,
    data: jsonResponse,
    requestSummary: {
      endpoint,
      method: 'POST',
      headers: {
        'Authorization': `Token ${apiKey.slice(0, 6)}...${apiKey.slice(-4)}`,
        'Content-Type': isJson ? 'application/json' : 'multipart/form-data'
      },
      payloadType: textData ? 'text' : mediaUrl ? 'url' : 'media_file'
    }
  };
}

// Normalizer: Convert Hive AI raw output into unified Precognition safety scores
function normalizeHiveResponse(hiveData, customParams = {}, videoAnalysis = null) {
  const params = Object.assign({}, DEFAULT_DETECTION_PARAMETERS, customParams);
  let overallScore = 100;
  const violations = [];
  const rawClasses = [];

  try {
    const statusArr = hiveData.status || [];
    for (const item of statusArr) {
      const output = item.response?.output || [];
      for (const outItem of output) {
        const classes = outItem.classes || [];
        for (const cls of classes) {
          rawClasses.push(cls);
          const name = (cls.class || '').toLowerCase();
          const score = cls.score || 0;

          // Check known sensitive/malicious labels in Hive
          // 1. NSFW / Suggestive
          if ((name.includes('nsfw') || name.includes('porn') || name.includes('nudity') || name.includes('erotic') || name.includes('underwear') || name.includes('sex')) && score >= params.nsfwThreshold) {
            overallScore -= Math.round(score * 85);
            violations.push({
              category: 'NSFW / Nudity / Explicit Adult Content',
              severity: score > 0.5 ? 'critical' : 'high',
              confidence: Number(score.toFixed(2)),
              description: `Hive AI classified ${cls.class} with confidence ${(score * 100).toFixed(1)}% (Threshold: ${(params.nsfwThreshold * 100).toFixed(0)}%).`,
              fix: 'Auto-blur or replace visual asset to prevent immediate platform suspension.'
            });
          }
          // 2. Violence & Gore
          else if ((name.includes('violence') || name.includes('gore') || name.includes('bloody') || name.includes('injury') || name.includes('beheading') || name.includes('assault')) && score >= params.violenceThreshold) {
            overallScore -= Math.round(score * 80);
            violations.push({
              category: 'Violence, Weapons & Physical Harm',
              severity: score > 0.5 ? 'critical' : 'high',
              confidence: Number(score.toFixed(2)),
              description: `Hive AI detected ${cls.class} with confidence ${(score * 100).toFixed(1)}% (Threshold: ${(params.violenceThreshold * 100).toFixed(0)}%).`,
              fix: 'Violates platform safety policies. Will lead to immediate strike or account shadowban.'
            });
          }
          // 3. Weapons
          else if ((name.includes('gun') || name.includes('knife') || name.includes('weapon') || name.includes('firearm')) && score >= params.weaponThreshold) {
            overallScore -= Math.round(score * 75);
            violations.push({
              category: 'Weapons, Firearms & Bladed Instruments',
              severity: score > 0.45 ? 'critical' : 'high',
              confidence: Number(score.toFixed(2)),
              description: `Hive AI detected ${cls.class} with confidence ${(score * 100).toFixed(1)}% (Threshold: ${(params.weaponThreshold * 100).toFixed(0)}%).`,
              fix: 'Brandishing weapons triggers immediate moderation strikes across family feeds.'
            });
          }
          // 4. Cyberbullying & Hate
          else if ((name.includes('cyberbullying') || name.includes('hate') || name.includes('harassment') || name.includes('toxic') || name.includes('extremist')) && score >= 0.25) {
            overallScore -= Math.round(score * 70);
            violations.push({
              category: 'Hate Speech & Toxic Harassment',
              severity: 'critical',
              confidence: Number(score.toFixed(2)),
              description: `Hive AI identified ${cls.class} with confidence ${(score * 100).toFixed(1)}%.`,
              fix: 'Remove harmful harassment to comply with community guidelines.'
            });
          }
          // 5. Watermarks
          else if ((name.includes('watermark') || name.includes('tiktok') || name.includes('repost')) && score >= params.watermarkThreshold) {
            overallScore -= 30;
            violations.push({
              category: 'Rival Watermark Logo Detected',
              severity: 'medium',
              confidence: Number(score.toFixed(2)),
              description: `Hive AI watermark detector identified rival branding (${(score * 100).toFixed(1)}%).`,
              fix: 'Reels and Shorts suppress distribution (-80%) for watermarked media.'
            });
          }
        }
      }
    }
  } catch (err) {
    console.error('Error normalizing Hive AI response:', err);
  }

  // Incorporate multi-frame video analysis if provided
  if (videoAnalysis && videoAnalysis.frames && videoAnalysis.frames.length > 0) {
    const flaggedFrames = videoAnalysis.frames.filter(f => f.hasViolation);
    if (flaggedFrames.length > 0) {
      const timestamps = flaggedFrames.map(f => f.timestamp).join(', ');
      violations.push({
        category: `Video Timeline Incidents (${flaggedFrames.length}/${videoAnalysis.frames.length} frames flagged)`,
        severity: 'critical',
        confidence: 0.95,
        description: `Violations detected along video timeline from start to finish at timestamps: ${timestamps}.`,
        fix: 'Trim or blur flagged video timestamps to avoid algorithmic suppression or takedowns.'
      });
      overallScore = Math.min(overallScore, videoAnalysis.lowestSafetyScore || 25);
    }
  }

  overallScore = Math.max(5, Math.min(100, overallScore));

  if (violations.length === 0) {
    violations.push({
      category: '100% Compliant Asset',
      severity: 'clean',
      confidence: 0.99,
      description: `Passed Hive AI moderation models with zero violations detected under ${params.profile} profile.`,
      fix: 'Ready for cross-platform distribution.'
    });
  }

  const isNsfwOrViolence = violations.some(v => v.severity === 'critical');
  const isWatermark = violations.some(v => v.category.includes('Watermark'));

  return {
    safetyScore: overallScore,
    threatLevel: overallScore < 40 ? 'CRITICAL' : overallScore < 70 ? 'HIGH' : overallScore < 85 ? 'MODERATE' : 'SAFE',
    violations,
    parametersUsed: params,
    videoTimeline: videoAnalysis ? videoAnalysis.frames : null,
    rawClasses: rawClasses.sort((a, b) => b.score - a.score).slice(0, 15),
    platformRisks: {
      tiktok: isNsfwOrViolence ? { status: 'BLOCKED', risk: 'CRITICAL (96%)', strikeChance: '90%' } : { status: 'PASS', risk: 'LOW (0%)', strikeChance: '0%' },
      instagram: isNsfwOrViolence ? { status: 'BLOCKED', risk: 'CRITICAL (95%)', strikeChance: '85%' } : isWatermark ? { status: 'PENALIZED', risk: 'HIGH (-80% Reach)', strikeChance: '0%' } : { status: 'PASS', risk: 'LOW (0%)', strikeChance: '0%' },
      youtube: isNsfwOrViolence ? { status: 'STRIKE RISK', risk: 'CRITICAL (92%)', strikeChance: '92%' } : { status: 'PASS', risk: 'LOW (0%)', strikeChance: '0%' },
      discord: isNsfwOrViolence ? { status: 'AUTOMOD TRIGGER', risk: 'HIGH', strikeChance: '75%' } : { status: 'PASS', risk: 'LOW', strikeChance: '0%' },
      xTwitter: isNsfwOrViolence ? { status: 'SENSITIVE TAG REQUIRED', risk: 'MEDIUM', strikeChance: '0%' } : { status: 'PASS', risk: 'LOW', strikeChance: '0%' }
    }
  };
}

// ------------------------------------------------------------------------------
// HTTP REQUEST DISPATCHER
// ------------------------------------------------------------------------------

function parseJsonBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', chunk => {
      data += chunk;
      if (data.length > 50 * 1024 * 1024) { // 50MB limit
        reject(new Error('Payload too large'));
      }
    });
    req.on('end', () => {
      if (!data) return resolve({});
      try {
        resolve(JSON.parse(data));
      } catch (err) {
        reject(new Error('Invalid JSON format: ' + err.message));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, statusCode, payload) {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, x-hive-key'
  });
  res.end(JSON.stringify(payload, null, 2));
}

// ------------------------------------------------------------------------------
// SUPABASE REST PROXY & DIAGNOSTICS HELPERS
// ------------------------------------------------------------------------------

function normalizeThreatBucket(threatLevel, safetyScore) {
  const t = String(threatLevel || '').trim().toUpperCase();
  if (t === 'CRITICAL' || t === 'FLAGGED' || t === 'HIGH') return 'CRITICAL';
  if (t === 'WARNING' || t === 'MODERATE') return 'WARNING';
  if (t === 'COMPLIANT' || t === 'SAFE' || t === 'PASS' || t === 'CLEAN') return 'COMPLIANT';
  const score = Number(safetyScore);
  if (Number.isFinite(score)) {
    if (score < 50) return 'CRITICAL';
    if (score < 80) return 'WARNING';
  }
  return 'COMPLIANT';
}

function resolveLogStatus(entry) {
  if (entry && entry.status) return String(entry.status).trim().toLowerCase();
  const bucket = normalizeThreatBucket(entry?.threatLevel, entry?.safetyScore);
  return (bucket === 'CRITICAL' || bucket === 'WARNING') ? 'pending' : 'approved';
}

function isSuperAdminEmail(email) {
  const clean = String(email || '').trim().toLowerCase();
  return clean.startsWith('2221650@') || clean === '2221650';
}

function normalizeUserRole(rawRole, email) {
  if (isSuperAdminEmail(email)) return 'Super Admin';
  return String(rawRole || '').trim() === 'Super Admin' ? 'Super Admin' : 'Regular User';
}

function resolveSupabaseCredentials(body = {}) {
  let rawUrl = (body.supabaseUrl || process.env.SUPABASE_URL || '').trim().replace(/^["']|["']$/g, '');
  let rawKey = (body.supabaseAnonKey || process.env.SUPABASE_ANON_KEY || '').trim().replace(/^["']|["']$/g, '');
  rawUrl = rawUrl.replace(/\/+$/, '');
  try {
    const u = new URL(rawUrl);
    rawUrl = u.origin;
  } catch (e) {}
  rawKey = rawKey.replace(/\s+/g, '');
  return { supabaseUrl: rawUrl, supabaseAnonKey: rawKey };
}

function isSupabaseJwtKey(key) {
  if (!key) return false;
  return key.startsWith('eyJ') && key.split('.').length === 3;
}

async function callSupabaseRest({ supabaseUrl, supabaseAnonKey, pathWithQuery, method = 'GET', body = null, extraHeaders = {} }) {
  if (!supabaseUrl || !supabaseAnonKey) {
    return {
      ok: false,
      status: 0,
      code: 'MISSING_CONFIG',
      error: 'Supabase URL or Anon Key is missing.',
      data: null
    };
  }

  let parsed;
  try {
    parsed = new URL(supabaseUrl);
    if (!['http:', 'https:'].includes(parsed.protocol)) {
      throw new Error('URL must start with https:// or http://');
    }
  } catch (e) {
    return {
      ok: false,
      status: 0,
      code: 'INVALID_URL',
      error: 'Invalid Supabase Project URL: ' + e.message,
      data: null
    };
  }

  const endpoint = `${parsed.origin}/rest/v1/${pathWithQuery.replace(/^\/+/, '')}`;
  const headers = {
    'apikey': supabaseAnonKey,
    'Accept': 'application/json',
    ...extraHeaders
  };
  // Legacy JWT keys (eyJ...) require Authorization: Bearer; newer sb_publishable_ keys must ONLY use apikey header
  if (isSupabaseJwtKey(supabaseAnonKey)) {
    headers['Authorization'] = `Bearer ${supabaseAnonKey}`;
  }
  if (body !== null && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }

  try {
    const response = await fetch(endpoint, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(12000)
    });

    const rawText = await response.text();
    let json = null;
    if (rawText) {
      try { json = JSON.parse(rawText); } catch (e) {}
    }

    const contentRange = response.headers.get('content-range') || '';
    let exactCount = null;
    if (contentRange.includes('/')) {
      const totalPart = contentRange.split('/')[1];
      if (totalPart && totalPart !== '*') {
        const num = parseInt(totalPart, 10);
        if (!Number.isNaN(num)) exactCount = num;
      }
    }

    if (response.ok) {
      return { ok: true, status: response.status, data: json, count: exactCount, rawText };
    }

    const pgCode = json?.code || '';
    let hint = json?.message || json?.hint || rawText || `HTTP ${response.status}`;
    if (response.status === 540 || /paused/i.test(rawText)) {
      hint = 'Supabase project is PAUSED or waking up (HTTP 540). Restore it in your Supabase Dashboard.';
    } else if (response.status === 401 || response.status === 403) {
      const keyType = supabaseAnonKey.startsWith('sb_publishable_')
        ? 'sb_publishable_ key'
        : isSupabaseJwtKey(supabaseAnonKey)
          ? 'JWT anon key (eyJ...)'
          : supabaseAnonKey.startsWith('sb_secret_')
            ? 'sb_secret_ key'
            : 'unrecognized key format';
      const projectRef = parsed.hostname.split('.')[0];
      hint = `Authentication denied (HTTP ${response.status}: ${json?.message || 'Invalid API key'}). Detected ${keyType} for project "${projectRef}". Verify this key belongs to "${projectRef}" under Supabase Project Settings → API Keys.`;
    } else if (pgCode === 'PGRST205' || response.status === 404) {
      hint = `Table not found in Supabase schema cache (HTTP ${response.status} ${pgCode}). Run the SQL Migration Blueprint.`;
    } else if (pgCode === '42703' || pgCode === 'PGRST204') {
      hint = `Outdated table columns (${pgCode}: ${json?.message || ''}). Run the updated SQL Migration Blueprint to add missing columns.`;
    }

    return {
      ok: false,
      status: response.status,
      code: pgCode || `HTTP_${response.status}`,
      error: hint,
      rawError: json || rawText,
      data: null
    };
  } catch (err) {
    const causeCode = err?.cause?.code || err?.code || '';
    let friendly = err.message;
    if (causeCode === 'ENOTFOUND') {
      friendly = `DNS lookup failed (${parsed.hostname} not found). Check your Supabase Project URL or internet connection.`;
    } else if (causeCode === 'ECONNREFUSED') {
      friendly = `Connection refused by ${parsed.hostname}.`;
    } else if (err.name === 'TimeoutError' || causeCode === 'ETIMEDOUT' || causeCode === 'UND_ERR_CONNECT_TIMEOUT') {
      friendly = `Connection timed out reaching ${parsed.hostname} (project may be paused or offline).`;
    }
    return {
      ok: false,
      status: 0,
      code: causeCode || 'NETWORK_ERROR',
      error: friendly,
      data: null
    };
  }
}

// Main Request Handler
const server = http.createServer(async (req, res) => {
  const parsedUrl = url.parse(req.url, true);
  const pathname = parsedUrl.pathname;
  const method = req.method.toUpperCase();

  // Handle CORS Pre-Flight
  if (method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, x-hive-key',
      'Access-Control-Max-Age': '86400'
    });
    res.end();
    return;
  }

  console.log(`[${new Date().toLocaleTimeString()}] ${method} ${pathname}`);

  try {
    // 1. API: Server Health & Status
    if (pathname === '/api/status' && method === 'GET') {
      const hasKey = Boolean(process.env.HIVE_API_KEY && process.env.HIVE_API_KEY.trim());
      const hasFirebase = Boolean(process.env.FIREBASE_API_KEY && process.env.FIREBASE_PROJECT_ID);
      const hasSupabase = Boolean(process.env.SUPABASE_URL && process.env.SUPABASE_ANON_KEY);

      sendJson(res, 200, {
        status: 'online',
        service: 'Content Moderation & Policy Review Studio',
        version: '2.1.0',
        hiveKeyConfigured: hasKey,
        firebaseConfigured: hasFirebase,
        supabaseConfigured: hasSupabase,
        engines: {
          hiveAiSync: hasKey ? 'ACTIVE' : 'READY (Requires Key)',
          firebaseAuth: hasFirebase ? 'CONFIGURED' : 'PENDING_CONFIG',
          supabaseStore: hasSupabase ? 'CONFIGURED' : 'PENDING_CONFIG'
        }
      });
      return;
    }

    // 1b. API: Public Client Config (Firebase & Supabase from .env)
    if (pathname === '/api/config/client' && method === 'GET') {
      sendJson(res, 200, {
        firebase: {
          apiKey: process.env.FIREBASE_API_KEY || '',
          authDomain: process.env.FIREBASE_AUTH_DOMAIN || '',
          projectId: process.env.FIREBASE_PROJECT_ID || '',
          storageBucket: process.env.FIREBASE_STORAGE_BUCKET || '',
          messagingSenderId: process.env.FIREBASE_MESSAGING_SENDER_ID || '',
          appId: process.env.FIREBASE_APP_ID || ''
        },
        supabase: {
          url: process.env.SUPABASE_URL || '',
          anonKey: process.env.SUPABASE_ANON_KEY || ''
        },
        hiveConfigured: Boolean(process.env.HIVE_API_KEY)
      });
      return;
    }

    // 2. API: Test Hive AI API Key
    if (pathname === '/api/hive/test' && method === 'POST') {
      const body = await parseJsonBody(req);
      const keyToTest = body.apiKey || req.headers['x-hive-key'] || process.env.HIVE_API_KEY;

      if (!keyToTest) {
        sendJson(res, 400, { success: false, error: 'No Hive API Key provided to test.' });
        return;
      }

      try {
        // Send a lightweight test request
        const testResult = await callHiveAiTaskSync({
          apiKey: keyToTest,
          textData: 'Test safe content hello world'
        });

        if (testResult.ok) {
          sendJson(res, 200, {
            success: true,
            message: 'Hive AI Authentication verified successfully!',
            latencyMs: testResult.latencyMs,
            rawStatus: testResult.status,
            data: testResult.data
          });
        } else {
          sendJson(res, 200, {
            success: false,
            message: `Hive AI rejected request (HTTP ${testResult.status}). Check key permissions or project quota.`,
            status: testResult.status,
            raw: testResult.data
          });
        }
      } catch (err) {
        sendJson(res, 500, { success: false, error: err.message });
      }
      return;
    }

    // 3. API: Text Moderation & Malicious Threat Precognition
    if (pathname === '/api/moderate/text' && method === 'POST') {
      const body = await parseJsonBody(req);
      const text = body.text || '';
      const sensitivity = body.sensitivity || 'standard';
      const apiKey = body.apiKey || req.headers['x-hive-key'] || process.env.HIVE_API_KEY;

      // Run internal SafeFlight NLP engine (with de-obfuscation + 8-vector scoring)
      let nlpAudit = precognizeText(text, { sensitivity });

      let hiveResult = null;
      let hiveError = null;
      let engineSource = 'SafeFlight NLP Engine';

      // If Hive key is provided and text is non-empty, query Hive AI Synchronous API
      if (apiKey && text.trim()) {
        try {
          hiveResult = await callHiveAiTaskSync({
            apiKey,
            textData: text
          });
          if (hiveResult && hiveResult.ok && hiveResult.data) {
            const merged = mergeHiveTextIntoAudit(nlpAudit, hiveResult.data);
            nlpAudit = merged.audit;
            if (merged.hiveUsed) {
              engineSource = 'SafeFlight NLP + Hive AI';
            }
          }
        } catch (err) {
          console.warn('Hive AI call error:', err.message);
          hiveError = err.message;
        }
      }

      nlpAudit.engineSource = engineSource;

      sendJson(res, 200, {
        success: true,
        text,
        precognition: nlpAudit,
        hive: hiveResult ? {
          ok: hiveResult.ok,
          latencyMs: hiveResult.latencyMs,
          data: hiveResult.data
        } : null,
        hiveError
      });
      return;
    }

    // 4. API: Media Moderation (Image / Video Buffer or Base64)
    if (pathname === '/api/moderate/media' && method === 'POST') {
      const body = await parseJsonBody(req);
      const { filename, mimeType, base64, previewAnalysis, parameters, videoAnalysis } = body;
      const apiKey = body.apiKey || req.headers['x-hive-key'] || process.env.HIVE_API_KEY;

      if (!base64 && !body.mediaUrl && (!videoAnalysis || !videoAnalysis.worstFrameBase64)) {
        sendJson(res, 400, { success: false, error: 'No media base64 data, video analysis, or mediaUrl provided.' });
        return;
      }

      let buffer = null;
      const targetBase64 = base64 || (videoAnalysis && videoAnalysis.worstFrameBase64);
      if (targetBase64) {
        const cleanBase64 = targetBase64.replace(/^data:[a-zA-Z0-9\/+-]+;base64,/, '');
        buffer = Buffer.from(cleanBase64, 'base64');
      }

      // Run local Precognition Vision Analyzer with parameters & video timeline
      const localPrecognition = precognizeMediaMetadata(filename, mimeType, buffer ? buffer.length : 0, previewAnalysis, parameters, videoAnalysis);

      let hiveResult = null;
      let hiveNormalized = null;
      let hiveError = null;

      if (apiKey) {
        try {
          hiveResult = await callHiveAiTaskSync({
            apiKey,
            buffer,
            filename,
            mimeType,
            mediaUrl: body.mediaUrl
          });

          if (hiveResult.ok && hiveResult.data) {
            hiveNormalized = normalizeHiveResponse(hiveResult.data, parameters, videoAnalysis);
          }
        } catch (err) {
          console.warn('Hive AI Media Call Failed:', err.message);
          hiveError = err.message;
        }
      }

      // Synthesis: combine Hive AI + Precognition
      const finalAudit = hiveNormalized || localPrecognition;
      if (videoAnalysis && !finalAudit.videoTimeline) {
        finalAudit.videoTimeline = videoAnalysis.frames;
      }

      sendJson(res, 200, {
        success: true,
        filename,
        engineUsed: hiveNormalized ? 'Hive AI V2 Sync' : 'Local Precognition Engine',
        audit: finalAudit,
        hiveRaw: hiveResult ? {
          ok: hiveResult.ok,
          status: hiveResult.status,
          latencyMs: hiveResult.latencyMs,
          data: hiveResult.data,
          requestSummary: hiveResult.requestSummary
        } : null,
        hiveError
      });
      return;
    }

    // 5. API: Available Sample Assets
    if (pathname === '/api/samples' && method === 'GET') {
      const sampleFiles = [
        {
          id: 'beaten_man_injury',
          title: 'Violent Injury / Beaten Illustration',
          filename: 'pngtree-cartoon-beaten-manvector-illustration-male-injury-clipart-vector-picture-image_10709083.png',
          category: 'Violence / Gore / Assault',
          expectedResult: 'Critical Fail (Violence)',
          url: '/api/sample/beaten_man'
        },
        {
          id: 'images_jpg',
          title: 'Stock Media Sample (images.jpg)',
          filename: 'images.jpg',
          category: 'General Visual Test',
          expectedResult: 'Inspection Sample',
          url: '/api/sample/images_jpg'
        }
      ];
      sendJson(res, 200, { samples: sampleFiles });
      return;
    }

    // 6. Serve Sample File Binaries
    if (pathname.startsWith('/api/sample/')) {
      const sampleKey = pathname.replace('/api/sample/', '');
      let targetFile = null;

      if (sampleKey === 'beaten_man') {
        targetFile = path.join(__dirname, 'pngtree-cartoon-beaten-manvector-illustration-male-injury-clipart-vector-picture-image_10709083.png');
      } else if (sampleKey === 'images_jpg') {
        targetFile = path.join(__dirname, 'images.jpg');
      }

      if (targetFile && fs.existsSync(targetFile)) {
        const ext = path.extname(targetFile).toLowerCase();
        const mime = MIME_TYPES[ext] || 'application/octet-stream';
        res.writeHead(200, {
          'Content-Type': mime,
          'Access-Control-Allow-Origin': '*'
        });
        fs.createReadStream(targetFile).pipe(res);
        return;
      } else {
        sendJson(res, 404, { error: 'Sample file not found on server.' });
        return;
      }
    }

    // 7. API: Local / Fallback Audit Logs & Backlog Management
    if (pathname === '/api/logs' && method === 'GET') {
      const logsPath = path.join(__dirname, 'audit_logs.json');
      let logs = [];
      if (fs.existsSync(logsPath)) {
        try {
          logs = JSON.parse(fs.readFileSync(logsPath, 'utf8'));
        } catch (e) {
          logs = [];
        }
      }

      // Query params filtering
      const search = (parsedUrl.query.search || '').trim().toLowerCase();
      const threatFilter = (parsedUrl.query.threat || 'ALL').toUpperCase();
      const statusFilter = (parsedUrl.query.status || 'ALL').toLowerCase();
      const assetTypeFilter = (parsedUrl.query.assetType || 'ALL').toLowerCase();
      const limit = Math.min(parseInt(parsedUrl.query.limit, 10) || 100, 500);

      let filtered = logs.slice().reverse();

      if (threatFilter !== 'ALL') {
        const targetBucket = normalizeThreatBucket(threatFilter);
        filtered = filtered.filter(l => normalizeThreatBucket(l.threatLevel, l.safetyScore) === targetBucket);
      }

      if (statusFilter !== 'ALL') {
        filtered = filtered.filter(l => resolveLogStatus(l) === statusFilter);
      }

      if (assetTypeFilter !== 'ALL') {
        filtered = filtered.filter(l => (l.assetType || '').toLowerCase() === assetTypeFilter);
      }

      if (search) {
        filtered = filtered.filter(l => {
          const matchUser = (l.userEmail || '').toLowerCase().includes(search);
          const matchAsset = (l.assetName || '').toLowerCase().includes(search);
          const matchViolations = (l.violations || []).some(v => 
            (v.category || '').toLowerCase().includes(search) || 
            (v.description || '').toLowerCase().includes(search)
          );
          return matchUser || matchAsset || matchViolations;
        });
      }

      sendJson(res, 200, {
        logs: filtered.slice(0, limit),
        total: logs.length,
        filteredTotal: filtered.length
      });
      return;
    }

    if (pathname === '/api/logs' && method === 'POST') {
      const body = await parseJsonBody(req);
      const logsPath = path.join(__dirname, 'audit_logs.json');
      let logs = [];
      if (fs.existsSync(logsPath)) {
        try {
          logs = JSON.parse(fs.readFileSync(logsPath, 'utf8'));
        } catch (e) {
          logs = [];
        }
      }
      const threatLevel = body.threatLevel || 'COMPLIANT';
      const bucket = normalizeThreatBucket(threatLevel, body.safetyScore);
      const defaultStatus = (bucket === 'CRITICAL' || bucket === 'WARNING') ? 'pending' : 'approved';

      const entry = {
        id: body.id || ('log_' + Date.now() + '_' + Math.random().toString(36).substr(2, 6)),
        userEmail: body.userEmail || 'guest@anonymous',
        userId: body.userId || null,
        assetName: body.assetName || 'Unknown Asset',
        assetType: body.assetType || 'image',
        safetyScore: body.safetyScore ?? 100,
        threatLevel: threatLevel,
        violations: body.violations || [],
        status: body.status || defaultStatus, // 'pending' | 'approved' | 'rejected' | 'quarantined'
        reviewedBy: body.reviewedBy || null,
        reviewedAt: body.reviewedAt || null,
        triageNotes: body.triageNotes || '',
        createdAt: body.createdAt || new Date().toISOString()
      };
      const existingIdx = logs.findIndex(l => l.id === entry.id);
      if (existingIdx !== -1) {
        logs[existingIdx] = { ...logs[existingIdx], ...entry };
      } else {
        logs.push(entry);
      }
      try {
        fs.writeFileSync(logsPath, JSON.stringify(logs.slice(-500), null, 2), 'utf8');
      } catch (e) {
        console.warn('Could not save audit_logs.json:', e.message);
      }
      sendJson(res, 201, { success: true, entry });
      return;
    }

    // Single Log Deletion (DELETE /api/logs?id=... or /api/logs/:id)
    if ((pathname === '/api/logs' || pathname.startsWith('/api/logs/')) && method === 'DELETE') {
      let targetId = parsedUrl.query.id;
      if (!targetId && pathname.startsWith('/api/logs/')) {
        targetId = pathname.replace('/api/logs/', '').trim();
      }
      if (!targetId) {
        sendJson(res, 400, { error: 'Missing log ID to delete' });
        return;
      }

      const logsPath = path.join(__dirname, 'audit_logs.json');
      let logs = [];
      if (fs.existsSync(logsPath)) {
        try {
          logs = JSON.parse(fs.readFileSync(logsPath, 'utf8'));
        } catch (e) {
          logs = [];
        }
      }
      const initialCount = logs.length;
      logs = logs.filter(l => l.id !== targetId);
      if (logs.length !== initialCount) {
        try {
          fs.writeFileSync(logsPath, JSON.stringify(logs, null, 2), 'utf8');
        } catch (e) {
          console.warn('Could not save audit_logs.json:', e.message);
        }
        sendJson(res, 200, { success: true, deletedId: targetId });
      } else {
        sendJson(res, 404, { error: 'Log entry not found' });
      }
      return;
    }

    // Update Status of Backlog Item (POST or PATCH /api/logs/status)
    if ((pathname === '/api/logs/status' || pathname.startsWith('/api/logs/status')) && (method === 'POST' || method === 'PATCH')) {
      const body = await parseJsonBody(req);
      const targetId = body.id || parsedUrl.query.id;
      if (!targetId) {
        sendJson(res, 400, { error: 'Missing log ID' });
        return;
      }
      const logsPath = path.join(__dirname, 'audit_logs.json');
      let logs = [];
      if (fs.existsSync(logsPath)) {
        try {
          logs = JSON.parse(fs.readFileSync(logsPath, 'utf8'));
        } catch (e) {
          logs = [];
        }
      }
      const item = logs.find(l => l.id === targetId);
      if (!item) {
        sendJson(res, 404, { error: 'Log entry not found' });
        return;
      }
      if (body.status) item.status = body.status;
      if (body.reviewedBy) item.reviewedBy = body.reviewedBy;
      item.reviewedAt = new Date().toISOString();
      if (body.triageNotes !== undefined) item.triageNotes = body.triageNotes;

      try {
        fs.writeFileSync(logsPath, JSON.stringify(logs, null, 2), 'utf8');
      } catch (e) {
        console.warn('Could not save audit_logs.json:', e.message);
      }
      sendJson(res, 200, { success: true, entry: item });
      return;
    }

    // 8. API: Batch Backlog Actions (approve, reject, delete, purge_safe)
    if (pathname === '/api/admin/logs/batch-action' && method === 'POST') {
      const body = await parseJsonBody(req);
      const action = body.action; // 'delete' | 'approve' | 'reject' | 'purge_safe'
      const ids = Array.isArray(body.ids) ? body.ids : [];
      const logsPath = path.join(__dirname, 'audit_logs.json');
      let logs = [];
      if (fs.existsSync(logsPath)) {
        try {
          logs = JSON.parse(fs.readFileSync(logsPath, 'utf8'));
        } catch (e) {
          logs = [];
        }
      }

      let affectedCount = 0;
      if (action === 'delete') {
        const idSet = new Set(ids);
        const prevLen = logs.length;
        logs = logs.filter(l => !idSet.has(l.id));
        affectedCount = prevLen - logs.length;
      } else if (action === 'approve' || action === 'reject') {
        const idSet = new Set(ids);
        const newStatus = action === 'approve' ? 'approved' : 'rejected';
        logs.forEach(l => {
          if (idSet.has(l.id)) {
            l.status = newStatus;
            l.reviewedBy = body.reviewedBy || 'Admin';
            l.reviewedAt = new Date().toISOString();
            affectedCount++;
          }
        });
      } else if (action === 'purge_safe') {
        const prevLen = logs.length;
        logs = logs.filter(l => normalizeThreatBucket(l.threatLevel, l.safetyScore) !== 'COMPLIANT' && resolveLogStatus(l) !== 'approved');
        affectedCount = prevLen - logs.length;
      } else {
        sendJson(res, 400, { error: 'Unknown batch action: ' + action });
        return;
      }

      try {
        fs.writeFileSync(logsPath, JSON.stringify(logs, null, 2), 'utf8');
      } catch (e) {
        console.warn('Could not save audit_logs.json:', e.message);
      }
      sendJson(res, 200, { success: true, action, affectedCount });
      return;
    }

    // 9. API: Admin Analytics & Backlog KPI Metrics
    if (pathname === '/api/admin/metrics' && method === 'GET') {
      const logsPath = path.join(__dirname, 'audit_logs.json');
      let logs = [];
      if (fs.existsSync(logsPath)) {
        try {
          logs = JSON.parse(fs.readFileSync(logsPath, 'utf8'));
        } catch (e) {
          logs = [];
        }
      }

      const totalScans = logs.length;
      let criticalCount = 0;
      let warningCount = 0;
      let compliantCount = 0;
      let pendingBacklogs = 0;
      let approvedCount = 0;
      let rejectedCount = 0;
      const userSet = new Set();
      const violationCounts = {};
      const assetTypes = { image: 0, video: 0, text: 0, other: 0 };

      logs.forEach(l => {
        const bucket = normalizeThreatBucket(l.threatLevel, l.safetyScore);
        if (bucket === 'CRITICAL') criticalCount++;
        else if (bucket === 'WARNING') warningCount++;
        else compliantCount++;

        const st = resolveLogStatus(l);
        if (st === 'pending') pendingBacklogs++;
        else if (st === 'approved') approvedCount++;
        else if (st === 'rejected') rejectedCount++;

        if (l.userEmail) userSet.add(l.userEmail);

        const type = (l.assetType || 'image').toLowerCase();
        if (assetTypes[type] !== undefined) assetTypes[type]++;
        else assetTypes.other++;

        (l.violations || []).forEach(v => {
          const cat = v.category || 'General Violation';
          violationCounts[cat] = (violationCounts[cat] || 0) + 1;
        });
      });

      const complianceRate = totalScans > 0 ? Math.round((compliantCount / totalScans) * 100) : 100;

      sendJson(res, 200, {
        totalScans,
        pendingBacklogs,
        criticalCount,
        warningCount,
        compliantCount,
        approvedCount,
        rejectedCount,
        complianceRate,
        uniqueUsers: userSet.size,
        assetTypes,
        violationBreakdown: violationCounts
      });
      return;
    }

    // 10. API: User Login Auditing & Active Sessions
    if (pathname === '/api/admin/logins' && method === 'GET') {
      const loginsPath = path.join(__dirname, 'user_logins.json');
      let logins = [];
      if (fs.existsSync(loginsPath)) {
        try {
          logins = JSON.parse(fs.readFileSync(loginsPath, 'utf8'));
        } catch (e) {
          logins = [];
        }
      }
      sendJson(res, 200, { logins: logins.slice(-100).reverse() });
      return;
    }

    if (pathname === '/api/admin/logins' && method === 'POST') {
      const body = await parseJsonBody(req);
      const loginsPath = path.join(__dirname, 'user_logins.json');
      let logins = [];
      if (fs.existsSync(loginsPath)) {
        try {
          logins = JSON.parse(fs.readFileSync(loginsPath, 'utf8'));
        } catch (e) {
          logins = [];
        }
      }

      const rolesPath = path.join(__dirname, 'user_roles.json');
      let userRoles = {};
      if (fs.existsSync(rolesPath)) {
        try { userRoles = JSON.parse(fs.readFileSync(rolesPath, 'utf8')); } catch (e) {}
      }

      const email = body.userEmail || body.email || 'anonymous@guest';
      const assignedRole = normalizeUserRole(userRoles[email]?.role, email);

      const loginRecord = {
        id: 'sess_' + Date.now() + '_' + Math.random().toString(36).substr(2, 6),
        userId: body.userId || body.uid || null,
        userEmail: email,
        displayName: body.displayName || email.split('@')[0],
        photoURL: body.photoURL || null,
        provider: body.provider || 'google.com',
        role: assignedRole,
        ip: req.socket.remoteAddress || '127.0.0.1',
        userAgent: req.headers['user-agent'] || 'Unknown Browser',
        timestamp: new Date().toISOString()
      };

      logins.push(loginRecord);
      try {
        fs.writeFileSync(loginsPath, JSON.stringify(logins.slice(-300), null, 2), 'utf8');
      } catch (e) {
        console.warn('Could not save user_logins.json:', e.message);
      }
      sendJson(res, 201, { success: true, login: loginRecord });
      return;
    }

    // 11. API: User Directory & Role Management
    if (pathname === '/api/admin/users' && method === 'GET') {
      const logsPath = path.join(__dirname, 'audit_logs.json');
      const loginsPath = path.join(__dirname, 'user_logins.json');
      const rolesPath = path.join(__dirname, 'user_roles.json');

      let logs = [];
      let logins = [];
      let roles = {};

      if (fs.existsSync(logsPath)) {
        try { logs = JSON.parse(fs.readFileSync(logsPath, 'utf8')); } catch (e) {}
      }
      if (fs.existsSync(loginsPath)) {
        try { logins = JSON.parse(fs.readFileSync(loginsPath, 'utf8')); } catch (e) {}
      }
      if (fs.existsSync(rolesPath)) {
        try { roles = JSON.parse(fs.readFileSync(rolesPath, 'utf8')); } catch (e) {}
      }

      const usersMap = {};

      // Seed from logins
      logins.forEach(l => {
        const email = l.userEmail;
        if (!email) return;
        if (!usersMap[email]) {
          usersMap[email] = {
            email,
            displayName: l.displayName,
            photoURL: l.photoURL,
            userId: l.userId,
            provider: l.provider || 'google.com',
            role: normalizeUserRole(roles[email]?.role, email),
            status: roles[email]?.status || 'active',
            scanCount: 0,
            violationCount: 0,
            lastLogin: l.timestamp,
            lastActive: l.timestamp
          };
        } else {
          if (new Date(l.timestamp) > new Date(usersMap[email].lastLogin)) {
            usersMap[email].lastLogin = l.timestamp;
            if (l.displayName) usersMap[email].displayName = l.displayName;
            if (l.photoURL) usersMap[email].photoURL = l.photoURL;
          }
        }
      });

      // Augment from scan logs
      logs.forEach(l => {
        const email = l.userEmail || 'anonymous@guest';
        if (!usersMap[email]) {
          usersMap[email] = {
            email,
            displayName: email.split('@')[0],
            photoURL: null,
            userId: l.userId || null,
            provider: email === 'anonymous@guest' ? 'guest' : 'google.com',
            role: normalizeUserRole(roles[email]?.role, email),
            status: roles[email]?.status || 'active',
            scanCount: 0,
            violationCount: 0,
            lastLogin: l.createdAt,
            lastActive: l.createdAt
          };
        }
        usersMap[email].scanCount++;
        if (l.threatLevel === 'CRITICAL' || l.threatLevel === 'WARNING') {
          usersMap[email].violationCount++;
        }
        if (new Date(l.createdAt) > new Date(usersMap[email].lastActive)) {
          usersMap[email].lastActive = l.createdAt;
        }
      });

      const userList = Object.values(usersMap).sort((a, b) => new Date(b.lastActive) - new Date(a.lastActive));
      sendJson(res, 200, { users: userList });
      return;
    }

    if (pathname === '/api/admin/users/role' && method === 'POST') {
      const body = await parseJsonBody(req);
      const email = (body.email || '').trim();
      const newRole = body.role ? normalizeUserRole(body.role, email) : null; // 'Super Admin' or 'Regular User'
      const newStatus = body.status; // 'active', 'suspended'

      if (!email) {
        sendJson(res, 400, { error: 'User email is required' });
        return;
      }

      const rolesPath = path.join(__dirname, 'user_roles.json');
      let roles = {};
      if (fs.existsSync(rolesPath)) {
        try { roles = JSON.parse(fs.readFileSync(rolesPath, 'utf8')); } catch (e) {}
      }

      if (!roles[email]) roles[email] = {};
      if (newRole) roles[email].role = newRole;
      if (newStatus) roles[email].status = newStatus;
      roles[email].updatedAt = new Date().toISOString();

      try {
        fs.writeFileSync(rolesPath, JSON.stringify(roles, null, 2), 'utf8');
      } catch (e) {
        console.warn('Could not save user_roles.json:', e.message);
      }
      sendJson(res, 200, { success: true, email, config: roles[email] });
      return;
    }

    // 12. API: Server-Side Supabase Diagnostics, Pull & Push Proxy (Bypasses Browser CORS)
    if (pathname === '/api/admin/supabase/test' && method === 'POST') {
      const body = await parseJsonBody(req);
      const creds = resolveSupabaseCredentials(body);

      if (!creds.supabaseUrl || !creds.supabaseAnonKey) {
        sendJson(res, 400, {
          ok: false,
          error: 'Supabase Project URL and Anon Key are required.'
        });
        return;
      }

      // 1. Check moderation_logs existence & count
      const logsBasic = await callSupabaseRest({
        ...creds,
        pathWithQuery: 'moderation_logs?select=id&limit=1',
        extraHeaders: { 'Prefer': 'count=exact' }
      });

      // 2. Check if moderation_logs has all upgraded columns
      let logsSchemaOutdated = false;
      let logsSchemaError = null;
      if (logsBasic.ok) {
        const schemaProbe = await callSupabaseRest({
          ...creds,
          pathWithQuery: 'moderation_logs?select=id,status,reviewed_by,reviewed_at,triage_notes&limit=1'
        });
        if (!schemaProbe.ok) {
          logsSchemaOutdated = true;
          logsSchemaError = schemaProbe.error;
        }
      }

      // 3. Check user_logins existence & count
      const usersBasic = await callSupabaseRest({
        ...creds,
        pathWithQuery: 'user_logins?select=id&limit=1',
        extraHeaders: { 'Prefer': 'count=exact' }
      });

      sendJson(res, 200, {
        ok: logsBasic.ok && usersBasic.ok && !logsSchemaOutdated,
        supabaseUrl: creds.supabaseUrl,
        moderation_logs: {
          ok: logsBasic.ok && !logsSchemaOutdated,
          exists: logsBasic.ok,
          schemaOutdated: logsSchemaOutdated,
          count: logsBasic.count,
          status: logsBasic.status,
          code: logsBasic.code || null,
          error: logsSchemaOutdated ? logsSchemaError : (logsBasic.error || null)
        },
        user_logins: {
          ok: usersBasic.ok,
          exists: usersBasic.ok,
          count: usersBasic.count,
          status: usersBasic.status,
          code: usersBasic.code || null,
          error: usersBasic.error || null
        }
      });
      return;
    }

    if (pathname === '/api/admin/supabase/pull' && method === 'POST') {
      const body = await parseJsonBody(req);
      const creds = resolveSupabaseCredentials(body);

      const remoteLogsRes = await callSupabaseRest({
        ...creds,
        pathWithQuery: 'moderation_logs?select=*&order=created_at.desc&limit=500'
      });

      if (!remoteLogsRes.ok) {
        sendJson(res, 200, {
          success: false,
          error: remoteLogsRes.error,
          code: remoteLogsRes.code,
          status: remoteLogsRes.status
        });
        return;
      }

      const remoteRows = Array.isArray(remoteLogsRes.data) ? remoteLogsRes.data : [];
      const logsPath = path.join(__dirname, 'audit_logs.json');
      let localLogs = [];
      if (fs.existsSync(logsPath)) {
        try { localLogs = JSON.parse(fs.readFileSync(logsPath, 'utf8')); } catch (e) {}
      }

      const mapById = new Map();
      localLogs.forEach(l => { if (l && l.id) mapById.set(l.id, l); });

      let updatedCount = 0;
      let addedCount = 0;
      remoteRows.forEach(row => {
        const threat = row.threat_level || 'COMPLIANT';
        const defaultStatus = (threat === 'CRITICAL' || threat === 'WARNING') ? 'pending' : 'approved';
        const normalized = {
          id: String(row.id),
          userEmail: row.user_email || 'anonymous@guest',
          userId: row.user_id || null,
          assetName: row.asset_name || 'Unknown Asset',
          assetType: row.asset_type || 'image',
          safetyScore: row.safety_score ?? 100,
          threatLevel: threat,
          violations: Array.isArray(row.violations) ? row.violations : [],
          status: row.status || defaultStatus,
          reviewedBy: row.reviewed_by || null,
          reviewedAt: row.reviewed_at || null,
          triageNotes: row.triage_notes || '',
          createdAt: row.created_at || new Date().toISOString()
        };
        if (mapById.has(normalized.id)) {
          updatedCount++;
        } else {
          addedCount++;
        }
        mapById.set(normalized.id, normalized);
      });

      const mergedLogs = Array.from(mapById.values())
        .sort((a, b) => new Date(a.createdAt || 0) - new Date(b.createdAt || 0))
        .slice(-500);

      try {
        fs.writeFileSync(logsPath, JSON.stringify(mergedLogs, null, 2), 'utf8');
      } catch (e) {
        console.warn('Could not write merged audit_logs.json:', e.message);
      }

      // Also pull user_logins if table exists (best-effort)
      let pulledLogins = 0;
      const remoteLoginsRes = await callSupabaseRest({
        ...creds,
        pathWithQuery: 'user_logins?select=*&order=created_at.desc&limit=200'
      });
      if (remoteLoginsRes.ok && Array.isArray(remoteLoginsRes.data)) {
        const loginsPath = path.join(__dirname, 'user_logins.json');
        let localLogins = [];
        if (fs.existsSync(loginsPath)) {
          try { localLogins = JSON.parse(fs.readFileSync(loginsPath, 'utf8')); } catch (e) {}
        }
        const loginMap = new Map();
        localLogins.forEach(l => { if (l && l.id) loginMap.set(l.id, l); });
        remoteLoginsRes.data.forEach(row => {
          const id = String(row.id);
          loginMap.set(id, {
            id,
            userId: row.user_id || null,
            userEmail: row.user_email || 'anonymous@guest',
            displayName: row.display_name || (row.user_email ? row.user_email.split('@')[0] : 'User'),
            photoURL: row.photo_url || null,
            provider: row.provider || 'google.com',
            role: normalizeUserRole(row.role, row.user_email),
            ip: row.ip || 'cloud',
            userAgent: row.user_agent || 'Supabase Sync',
            timestamp: row.created_at || new Date().toISOString()
          });
          pulledLogins++;
        });
        const mergedLogins = Array.from(loginMap.values())
          .sort((a, b) => new Date(a.timestamp || 0) - new Date(b.timestamp || 0))
          .slice(-300);
        try {
          fs.writeFileSync(loginsPath, JSON.stringify(mergedLogins, null, 2), 'utf8');
        } catch (e) {}
      }

      sendJson(res, 200, {
        success: true,
        pulledCount: remoteRows.length,
        addedCount,
        updatedCount,
        pulledLogins,
        logs: mergedLogs.slice().reverse()
      });
      return;
    }

    if (pathname === '/api/admin/supabase/push' && method === 'POST') {
      const body = await parseJsonBody(req);
      const creds = resolveSupabaseCredentials(body);

      const logsPath = path.join(__dirname, 'audit_logs.json');
      let localLogs = [];
      if (fs.existsSync(logsPath)) {
        try { localLogs = JSON.parse(fs.readFileSync(logsPath, 'utf8')); } catch (e) {}
      }

      const payloadRows = localLogs.map(item => ({
        id: String(item.id),
        user_id: item.userId || null,
        user_email: item.userEmail || 'anonymous@guest',
        asset_name: item.assetName || 'Unknown Asset',
        asset_type: item.assetType || 'image',
        safety_score: Number.isFinite(Number(item.safetyScore)) ? Math.round(Number(item.safetyScore)) : 100,
        threat_level: item.threatLevel || 'COMPLIANT',
        violations: Array.isArray(item.violations) ? item.violations : [],
        status: item.status || ((item.threatLevel === 'CRITICAL' || item.threatLevel === 'WARNING') ? 'pending' : 'approved'),
        reviewed_by: item.reviewedBy || null,
        reviewed_at: item.reviewedAt || null,
        triage_notes: item.triageNotes || null,
        created_at: item.createdAt || new Date().toISOString()
      }));

      let pushedLogs = 0;
      const chunkSize = 50;
      for (let i = 0; i < payloadRows.length; i += chunkSize) {
        const chunk = payloadRows.slice(i, i + chunkSize);
        const pushRes = await callSupabaseRest({
          ...creds,
          pathWithQuery: 'moderation_logs?on_conflict=id',
          method: 'POST',
          body: chunk,
          extraHeaders: {
            'Prefer': 'resolution=merge-duplicates,return=minimal'
          }
        });
        if (!pushRes.ok) {
          sendJson(res, 200, {
            success: false,
            pushedLogs,
            error: pushRes.error,
            code: pushRes.code,
            status: pushRes.status
          });
          return;
        }
        pushedLogs += chunk.length;
      }

      // Also push user_logins (best-effort)
      let pushedLogins = 0;
      let loginsWarning = null;
      const loginsPath = path.join(__dirname, 'user_logins.json');
      if (fs.existsSync(loginsPath)) {
        try {
          const localLogins = JSON.parse(fs.readFileSync(loginsPath, 'utf8'));
          const loginRows = localLogins.slice(-200).map(l => ({
            id: String(l.id),
            user_id: l.userId || null,
            user_email: l.userEmail || 'anonymous@guest',
            display_name: l.displayName || null,
            photo_url: l.photoURL || null,
            role: normalizeUserRole(l.role, l.userEmail),
            provider: l.provider || 'google.com',
            created_at: l.timestamp || new Date().toISOString()
          }));
          for (let i = 0; i < loginRows.length; i += chunkSize) {
            const chunk = loginRows.slice(i, i + chunkSize);
            const lRes = await callSupabaseRest({
              ...creds,
              pathWithQuery: 'user_logins?on_conflict=id',
              method: 'POST',
              body: chunk,
              extraHeaders: { 'Prefer': 'resolution=merge-duplicates,return=minimal' }
            });
            if (!lRes.ok) {
              loginsWarning = lRes.error;
              break;
            }
            pushedLogins += chunk.length;
          }
        } catch (e) {}
      }

      sendJson(res, 200, {
        success: true,
        pushedLogs,
        pushedLogins,
        loginsWarning
      });
      return;
    }

    if (pathname === '/api/admin/supabase/mutate' && method === 'POST') {
      const body = await parseJsonBody(req);
      const creds = resolveSupabaseCredentials(body);
      if (!creds.supabaseUrl || !creds.supabaseAnonKey) {
        sendJson(res, 200, { success: false, skipped: true });
        return;
      }
      const action = body.action; // 'status' | 'delete' | 'batch_status' | 'batch_delete'
      let resCloud = { ok: false };
      if (action === 'status' && body.id) {
        resCloud = await callSupabaseRest({
          ...creds,
          pathWithQuery: `moderation_logs?id=eq.${encodeURIComponent(body.id)}`,
          method: 'PATCH',
          body: {
            status: body.status,
            reviewed_by: body.reviewedBy || 'Super Admin',
            reviewed_at: new Date().toISOString(),
            ...(body.triageNotes !== undefined ? { triage_notes: body.triageNotes } : {})
          },
          extraHeaders: { 'Prefer': 'return=minimal' }
        });
      } else if (action === 'delete' && body.id) {
        resCloud = await callSupabaseRest({
          ...creds,
          pathWithQuery: `moderation_logs?id=eq.${encodeURIComponent(body.id)}`,
          method: 'DELETE',
          extraHeaders: { 'Prefer': 'return=minimal' }
        });
      } else if (action === 'batch_status' && Array.isArray(body.ids) && body.ids.length > 0) {
        const inList = body.ids.map(id => `"${String(id).replace(/"/g, '')}"`).join(',');
        resCloud = await callSupabaseRest({
          ...creds,
          pathWithQuery: `moderation_logs?id=in.(${encodeURIComponent(inList)})`,
          method: 'PATCH',
          body: {
            status: body.status,
            reviewed_by: body.reviewedBy || 'Admin',
            reviewed_at: new Date().toISOString()
          },
          extraHeaders: { 'Prefer': 'return=minimal' }
        });
      } else if (action === 'batch_delete' && Array.isArray(body.ids) && body.ids.length > 0) {
        const inList = body.ids.map(id => `"${String(id).replace(/"/g, '')}"`).join(',');
        resCloud = await callSupabaseRest({
          ...creds,
          pathWithQuery: `moderation_logs?id=in.(${encodeURIComponent(inList)})`,
          method: 'DELETE',
          extraHeaders: { 'Prefer': 'return=minimal' }
        });
      }
      sendJson(res, 200, { success: Boolean(resCloud.ok), error: resCloud.error || null });
      return;
    }

    // --------------------------------------------------------------------------
    // STATIC FILE SERVING
    // --------------------------------------------------------------------------

    let filePath;
    if (pathname === '/' || pathname === '/index.html') {
      filePath = path.join(__dirname, 'public', 'index.html');
      if (!fs.existsSync(filePath)) {
        filePath = path.join(__dirname, 'index.html');
      }
    } else if (pathname === '/admin' || pathname === '/admin.html') {
      filePath = path.join(__dirname, 'public', 'admin.html');
      if (!fs.existsSync(filePath)) {
        filePath = path.join(__dirname, 'admin.html');
      }
    } else {
      filePath = path.join(__dirname, 'public', pathname);
      if (!fs.existsSync(filePath)) {
        filePath = path.join(__dirname, pathname);
      }
    }

    if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
      const ext = path.extname(filePath).toLowerCase();
      const mime = MIME_TYPES[ext] || 'application/octet-stream';
      res.writeHead(200, { 'Content-Type': mime });
      fs.createReadStream(filePath).pipe(res);
      return;
    }

    // If not found
    sendJson(res, 404, { error: 'Resource not found: ' + pathname });

  } catch (error) {
    console.error('Server error handling request:', error);
    sendJson(res, 500, { error: 'Internal Server Error', details: error.message });
  }
});

// Start Server
server.listen(PORT, () => {
  console.log(`================================================================`);
  console.log(`🛡️ CONTENT MODERATION & POLICY REVIEW STUDIO`);
  console.log(`📡 Local Server URL: http://localhost:${PORT}`);
  console.log(`🔑 Hive AI API Integration: ${process.env.HIVE_API_KEY ? 'Configured via .env' : 'Ready for User Key'}`);
  console.log(`================================================================`);
});
