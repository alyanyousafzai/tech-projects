"use strict";

(() => {
// Configure only a same-origin server-side proxy here; provider secrets stay on the server.
const REPUTATION_PROXY_ENDPOINT = "";
  const HISTORY_KEY = "phishguard.scan-history.v1";
  const MAX_HISTORY = 10;
  const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "is.gd", "shorturl.at", "ow.ly", "buff.ly", "cutt.ly", "rebrand.ly", "tiny.cc", "rb.gy", "youtu.be"]);
  const SUSPICIOUS_TLDS = new Set(["zip", "mov", "top", "xyz", "click", "work", "country", "gq", "tk", "ml", "cf", "ga", "rest", "fit", "support"]);
  const COMMON_TLDS = new Set(["com", "org", "net", "edu", "gov", "mil", "int", "io", "co", "us", "uk", "ca", "au", "nz", "de", "fr", "jp", "in", "info", "biz", "app", "dev", "me", "ai", "tech", "cloud", "shop", "online", "site", "pro", "museum", "travel", "test", "example", "invalid", "localhost"]);
  const BRAND_RULES = [
    { id: "edit-distance", name: "Typographical similarity (Damerau–Levenshtein)", example: "one transposition, omission or insertion in the base label" },
    { id: "character-substitution", name: "Lookalike character substitution", example: "a digit or confusable letter replacing a brand character" },
    { id: "repeated-character", name: "Repeated or adjacent extra character", example: "a duplicated character in the brand-like label" },
    { id: "hyphenation", name: "Hyphenated brand variation", example: "brand token split or joined with an extra hyphen" },
    { id: "brand-keyword", name: "Brand combined with unrelated label", example: "brand token combined with an unrelated word in the registrable label" },
    { id: "login-path", name: "Brand plus login / credential path", example: "brand-like host with a login or password path" },
    { id: "verification-path", name: "Brand plus verification terminology", example: "brand-like host with a verify or recovery path" },
    { id: "deceptive-subdomain", name: "Brand in a deceptive subdomain", example: "brand token before the registrable domain example.test" },
    { id: "unicode-homograph", name: "Unicode / Punycode homograph", example: "a confusable Unicode character represented as Punycode" },
    { id: "embedded-brand", name: "Brand embedded in unrelated hostname", example: "brand token embedded beside unrelated text in the host" },
    { id: "multiple-brands", name: "Multiple protected brand tokens", example: "two unrelated protected brand names in one hostname" },
    { id: "path-only", name: "Brand mention in URL path (context only)", example: "example.test/brand/login — path text is not domain ownership" }
  ];
  const BRAND_RECORDS = [
    ["Google","google.com","Technology and Search","google|gmail","google.co.uk|google.ca|google.de|google.fr|google.co.jp|gmail.com"],
    ["Microsoft","microsoft.com","Technology and Search","microsoft|office|outlook|windows|live","microsoftonline.com|live.com|outlook.com|office.com|windows.com|azure.com"],
    ["Apple","apple.com","Technology and Search","apple|icloud","icloud.com"],
    ["Amazon","amazon.com","Technology and Search","amazon|aws","amazon.co.uk|amazon.ca|amazon.de|amazon.co.jp|amazonaws.com"],
    ["Yahoo","yahoo.com","Technology and Search","yahoo","yahoo.co.uk|yahoo.ca|yahoo.co.jp"],
    ["Bing","bing.com","Technology and Search","bing","bing.co.uk"],
    ["Adobe","adobe.com","Technology and Search","adobe|acrobat","acrobat.com"],
    ["Intel","intel.com","Technology and Search","intel"],
    ["NVIDIA","nvidia.com","Technology and Search","nvidia|geforce","geforce.com"],
    ["OpenAI","openai.com","Technology and Search","openai|chatgpt","chatgpt.com"],
    ["Facebook","facebook.com","Social Media and Communication","facebook|fb|meta","fb.com|meta.com"],
    ["Instagram","instagram.com","Social Media and Communication","instagram"],
    ["WhatsApp","whatsapp.com","Social Media and Communication","whatsapp","whatsapp.net"],
    ["Telegram","telegram.org","Social Media and Communication","telegram","t.me"],
    ["Discord","discord.com","Social Media and Communication","discord","discord.gg"],
    ["X (Twitter)","x.com","Social Media and Communication","twitter|x","twitter.com"],
    ["Snapchat","snapchat.com","Social Media and Communication","snapchat"],
    ["TikTok","tiktok.com","Social Media and Communication","tiktok"],
    ["LinkedIn","linkedin.com","Social Media and Communication","linkedin"],
    ["Reddit","reddit.com","Social Media and Communication","reddit"],
    ["PayPal","paypal.com","Banking and Financial Services","paypal","paypal.me"],
    ["Wise","wise.com","Banking and Financial Services","wise|transferwise","transferwise.com"],
    ["Stripe","stripe.com","Banking and Financial Services","stripe"],
    ["Payoneer","payoneer.com","Banking and Financial Services","payoneer"],
    ["Revolut","revolut.com","Banking and Financial Services","revolut"],
    ["Binance","binance.com","Banking and Financial Services","binance","binance.us"],
    ["Coinbase","coinbase.com","Banking and Financial Services","coinbase"],
    ["Skrill","skrill.com","Banking and Financial Services","skrill"],
    ["Visa","visa.com","Banking and Financial Services","visa"],
    ["Mastercard","mastercard.com","Banking and Financial Services","mastercard"],
    ["eBay","ebay.com","E-commerce and Shopping","ebay","ebay.co.uk|ebay.ca|ebay.de"],
    ["Walmart","walmart.com","E-commerce and Shopping","walmart"],
    ["AliExpress","aliexpress.com","E-commerce and Shopping","aliexpress","aliexpress.us"],
    ["Etsy","etsy.com","E-commerce and Shopping","etsy"],
    ["Shopify","shopify.com","E-commerce and Shopping","shopify"],
    ["Temu","temu.com","E-commerce and Shopping","temu"],
    ["Flipkart","flipkart.com","E-commerce and Shopping","flipkart"],
    ["Daraz","daraz.pk","E-commerce and Shopping","daraz","daraz.com.bd|daraz.lk|daraz.com.np"],
    ["Alibaba","alibaba.com","E-commerce and Shopping","alibaba|aliexpress","alibaba.co.uk"],
    ["Mercado Libre","mercadolibre.com","E-commerce and Shopping","mercadolibre|mercadolivre","mercadolibre.com.mx|mercadolibre.com.br|mercadolibre.com.ar"],
    ["Netflix","netflix.com","Entertainment and Streaming","netflix"],
    ["Spotify","spotify.com","Entertainment and Streaming","spotify"],
    ["YouTube","youtube.com","Entertainment and Streaming","youtube|youtu","youtu.be"],
    ["Twitch","twitch.tv","Entertainment and Streaming","twitch","twitch.com"],
    ["Disney+","disneyplus.com","Entertainment and Streaming","disneyplus|disney","disney.com"],
    ["Steam","steampowered.com","Entertainment and Streaming","steam|steampowered","steamcommunity.com"],
    ["PlayStation","playstation.com","Entertainment and Streaming","playstation|playstationnetwork","psn.com"],
    ["Xbox","xbox.com","Entertainment and Streaming","xbox|microsoftgaming"],
    ["Epic Games","epicgames.com","Entertainment and Streaming","epicgames|epic"],
    ["Roblox","roblox.com","Entertainment and Streaming","roblox"],
    ["Dropbox","dropbox.com","Cloud, Education and Other Services","dropbox"],
    ["GitHub","github.com","Cloud, Education and Other Services","github"],
    ["GitLab","gitlab.com","Cloud, Education and Other Services","gitlab"],
    ["Cloudflare","cloudflare.com","Cloud, Education and Other Services","cloudflare"],
    ["Zoom","zoom.us","Cloud, Education and Other Services","zoom","zoom.com"],
    ["Canva","canva.com","Cloud, Education and Other Services","canva"],
    ["WordPress","wordpress.com","Cloud, Education and Other Services","wordpress","wordpress.org"],
    ["Notion","notion.so","Cloud, Education and Other Services","notion","notion.com"],
    ["Coursera","coursera.org","Cloud, Education and Other Services","coursera","coursera.com"],
    ["Wikipedia","wikipedia.org","Cloud, Education and Other Services","wikipedia","wikimedia.org"]
  ];
  const BRAND_DATABASE = BRAND_RECORDS.map(([name, officialDomain, category, aliases, otherDomains]) => ({
    name,
    officialDomain,
    legitimateDomains: [officialDomain, ...(otherDomains || "").split("|").filter(Boolean)],
    category,
    aliases: aliases.split("|"),
    patterns: BRAND_RULES.map((rule) => ({ ...rule }))
  }));
  const BRAND_ALIAS_INDEX = BRAND_DATABASE.flatMap((brand) => brand.aliases
    .map((alias) => ({ brand, alias: alias.toLowerCase().replace(/[^a-z0-9]/g, "") }))
    .filter((entry) => entry.alias.length >= 4));
  const BRAND_LOOKUP_CACHE = new Map();
  const CONFUSABLES = Object.freeze({ "0": "o", "1": "l", "!": "i", "|": "l", "rn": "m", "vv": "w", "cl": "d", "ο": "o", "о": "o", "а": "a", "е": "e", "і": "i", "ι": "i", "ѕ": "s", "с": "c", "р": "p", "х": "x", "у": "y", "к": "k", "м": "m", "т": "t", "ν": "v", "ⅼ": "l" });
  const SUSPICIOUS_TERMS = ["login", "verify", "secure", "account", "password", "update", "confirm", "wallet", "banking", "authentication", "recovery", "payment"];
  const $ = (selector) => document.querySelector(selector);
  const elements = {
    form: $("#url-form"),
    input: $("#url-input"),
    inputError: $("#input-error"),
    progress: $("#progress-track"),
    progressBar: $("#progress-bar"),
    analyze: $("#analyze-button"),
    results: $("#results-section"),
    riskRing: $("#risk-ring"),
    riskScore: $("#risk-score"),
    riskStatus: $("#risk-status"),
    riskExplanation: $("#risk-explanation"),
    scannedUrl: $("#scanned-url"),
    scanTime: $("#scan-time"),
    checkCount: $("#check-count"),
    checkList: $("#checks-list"),
    toast: $("#toast"),
    historyList: $("#history-list"),
    historyEmpty: $("#history-empty")
  };
  let toastTimer;
  let activeReport = null;

  function validateURL(value) {
    if (typeof value !== "string" || !value.trim()) return { valid: false, reason: "Enter a URL to analyze." };
    const trimmed = value.trim();
    if (trimmed.length > 16384) return { valid: false, reason: "This URL is too long to analyze safely. Try a shorter address." };
    if (/[\u0000-\u001f\u007f]/.test(trimmed)) return { valid: false, reason: "The URL contains control characters and cannot be safely analyzed." };
    const scheme = trimmed.match(/^([a-z][a-z\d+.-]*):\/\//i);
    if (scheme && !/^https?$/i.test(scheme[1])) return { valid: false, reason: "Only HTTP and HTTPS URLs can be analyzed." };
    const candidate = scheme ? trimmed : `https://${trimmed}`;
    try {
      const parsed = new URL(candidate);
      if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname) return { valid: false, reason: "This URL does not have a supported web address." };
      return { valid: true, url: parsed, normalized: parsed.href };
    } catch {
      return { valid: false, reason: "This URL format could not be safely analyzed. Check it and try again." };
    }
  }

  function normalizeURL(value) {
    const validation = validateURL(value);
    return validation.valid ? validation.url : null;
  }

  function isIPAddress(hostname) {
    const host = hostname.replace(/^\[|\]$/g, "");
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host)) return host.split(".").every((part) => Number(part) <= 255);
    return host.includes(":") && /^[\da-f:]+$/i.test(host);
  }

  function checkHTTPS(url) {
    return url.protocol === "https:";
  }

  function detectIPAddress(url) {
    return isIPAddress(url.hostname);
  }

  function detectShortener(url) {
    return SHORTENERS.has(url.hostname.toLowerCase().replace(/^www\./, ""));
  }

  function getRegistrableDomain(hostname) {
    const labels = hostname.toLowerCase().replace(/\.$/, "").split(".");
    if (labels.length <= 2) return hostname.toLowerCase().replace(/\.$/, "");
    const commonSecondLevel = new Set([
      "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "edu.au",
      "co.nz", "org.nz", "co.jp", "ne.jp", "com.br", "com.sg", "com.in", "co.in",
      "firm.in", "net.in", "org.in", "co.za", "com.mx", "com.tr", "com.cn", "com.hk",
      "com.tw", "com.ar", "com.pl", "com.ua", "com.my", "com.ph", "com.pk", "com.bd", "com.np",
      "com.eg", "com.ng", "com.sa", "com.co", "com.pe", "com.ve", "com.vn", "com.ru",
      "com.de", "com.fr", "com.es", "com.it", "com.pt", "com.nl", "com.be", "com.ch"
    ]);
    const lastTwo = labels.slice(-2).join(".");
    return commonSecondLevel.has(lastTwo) && labels.length >= 3 ? labels.slice(-3).join(".") : lastTwo;
  }

  function getRawHostname(value, fallback) {
    try {
      const authority = value.trim().replace(/^[a-z][a-z\d+.-]*:\/\//i, "").split(/[/?#]/, 1)[0];
      const hostPort = authority.slice(authority.lastIndexOf("@") + 1);
      if (hostPort.startsWith("[")) return hostPort.slice(1, hostPort.indexOf("]"));
      return hostPort.replace(/:\d+$/, "").toLowerCase().replace(/\.$/, "");
    } catch {
      return fallback;
    }
  }

  function decodePunycodeLabel(label) {
    if (!label.toLowerCase().startsWith("xn--") || label.length > 256) return label;
    const input = label.slice(4);
    const output = [];
    const delimiter = input.lastIndexOf("-");
    let index = 0;
    if (delimiter >= 0) {
      for (const char of input.slice(0, delimiter)) output.push(char.codePointAt(0));
      index = delimiter + 1;
    }
    let n = 128;
    let bias = 72;
    let i = 0;
    const digitValue = (char) => {
      const code = char.toLowerCase().charCodeAt(0);
      if (code >= 97 && code <= 122) return code - 97;
      if (code >= 48 && code <= 57) return code - 22;
      return 36;
    };
    const adapt = (delta, points, first) => {
      let adjusted = first ? Math.floor(delta / 700) : Math.floor(delta / 2);
      adjusted += Math.floor(adjusted / points);
      let k = 0;
      while (adjusted > 455) {
        adjusted = Math.floor(adjusted / 35);
        k += 36;
      }
      return k + Math.floor((36 * adjusted) / (adjusted + 38));
    };
    try {
      while (index < input.length) {
        const oldI = i;
        let weight = 1;
        for (let k = 36; ; k += 36) {
          if (index >= input.length) return label;
          const digit = digitValue(input[index++]);
          if (digit >= 36 || digit > Math.floor((Number.MAX_SAFE_INTEGER - i) / weight)) return label;
          i += digit * weight;
          const threshold = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
          if (digit < threshold) break;
          const factor = 36 - threshold;
          if (weight > Math.floor(Number.MAX_SAFE_INTEGER / factor)) return label;
          weight *= factor;
        }
        const points = output.length + 1;
        bias = adapt(i - oldI, points, oldI === 0);
        n += Math.floor(i / points);
        i %= points;
        output.splice(i, 0, n);
        i++;
      }
      return output.length <= 256 ? String.fromCodePoint(...output) : label;
    } catch {
      return label;
    }
  }

  function decodeDomainPunycode(hostname) {
    return hostname.split(".").map(decodePunycodeLabel).join(".");
  }

  function normalizeLookalikes(value) {
    return value.normalize("NFKC").toLowerCase()
      .replace(/[01!|οо０１ааеіїιѕсрхуктνⅼ]/g, (char) => CONFUSABLES[char] || char)
      .replace(/[^a-z0-9]/g, "");
  }

  function hasCompoundLookalikes(value, alias) {
    const folded = normalizeLookalikes(value).replace(/rn/g, "m").replace(/vv/g, "w").replace(/cl/g, "d");
    return folded === alias;
  }

  function damerauLevenshtein(left, right) {
    const rows = left.length + 1;
    const columns = right.length + 1;
    const matrix = Array.from({ length: rows }, () => new Array(columns).fill(0));
    for (let i = 0; i < rows; i++) matrix[i][0] = i;
    for (let j = 0; j < columns; j++) matrix[0][j] = j;
    for (let i = 1; i < rows; i++) {
      for (let j = 1; j < columns; j++) {
        const cost = left[i - 1] === right[j - 1] ? 0 : 1;
        matrix[i][j] = Math.min(matrix[i - 1][j] + 1, matrix[i][j - 1] + 1, matrix[i - 1][j - 1] + cost);
        if (i > 1 && j > 1 && left[i - 1] === right[j - 2] && left[i - 2] === right[j - 1]) {
          matrix[i][j] = Math.min(matrix[i][j], matrix[i - 2][j - 2] + cost);
        }
      }
    }
    return matrix[left.length][right.length];
  }

  function getBrandSimilarity(label) {
    const normalized = normalizeLookalikes(label);
    const compoundNormalized = normalized.replace(/rn/g, "m").replace(/vv/g, "w").replace(/cl/g, "d");
    const cacheKey = `${normalized}\u0000${compoundNormalized}`;
    if (Math.max(normalized.length, compoundNormalized.length) > 64) return null;
    let best = BRAND_LOOKUP_CACHE.get(cacheKey) || null;
    if (!BRAND_LOOKUP_CACHE.has(cacheKey)) {
      for (const entry of BRAND_ALIAS_INDEX) {
        const distance = Math.min(damerauLevenshtein(normalized, entry.alias), damerauLevenshtein(compoundNormalized, entry.alias));
        const maxDistance = Math.max(1, Math.floor(entry.alias.length * 0.25));
        if (distance > maxDistance) continue;
        if (!best || distance < best.distance) best = { brand: entry.brand, alias: entry.alias, distance, exact: distance === 0 };
      }
      if (BRAND_LOOKUP_CACHE.size > 256) BRAND_LOOKUP_CACHE.clear();
      BRAND_LOOKUP_CACHE.set(cacheKey, best);
    }
    if (!best) return null;
    const observedDistance = damerauLevenshtein(label.toLowerCase(), best.alias);
    const similarity = Math.max(0, Math.round((1 - observedDistance / Math.max(label.length, best.alias.length)) * 100));
    return { ...best, similarity };
  }

  function makeFinding(id, title, status, detail, weight) {
    return { id, title, status, detail, weight: weight || 0 };
  }

  function analyzeDomain(url, findings) {
    const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
    const asciiHostname = hostname;
    const unicodeHostname = (() => {
      try { return new URL(`https://${hostname}`).hostname; } catch { return hostname; }
    })();
    const labels = hostname.split(".");
    const domain = getRegistrableDomain(hostname);
    const tld = labels[labels.length - 1] || "";
    const unicodeOrPunycode = /xn--/i.test(hostname) || /[^\x00-\x7F]/.test(unicodeHostname);
    const subdomains = labels.slice(0, Math.max(0, labels.length - domain.split(".").length));
    const deepSubdomain = subdomains.length >= 3;
    const longestSubdomain = subdomains.reduce((max, label) => Math.max(max, label.length), 0);

    findings.push(makeFinding("domain-shape", "Domain structure", (deepSubdomain || longestSubdomain > 25) ? "warning" : "pass",
      deepSubdomain ? `This address has ${subdomains.length} subdomain levels. Deep nesting can make the registered domain harder to spot.` :
        longestSubdomain > 25 ? "A subdomain label is unusually long, which can obscure the actual domain." :
          subdomains.length ? `${subdomains.length} subdomain level${subdomains.length === 1 ? "" : "s"} found; check that the registered domain is the one you expect.` : "No unusually deep or long subdomain structure was detected.",
      deepSubdomain ? 11 : longestSubdomain > 25 ? 8 : 0));

    const hyphenCount = domain.split(".")[0].split("-").length - 1;
    findings.push(makeFinding("domain-punctuation", "Domain punctuation", hyphenCount >= 3 ? "warning" : "pass",
      hyphenCount >= 3 ? `The registered domain contains ${hyphenCount} hyphens, which may be used to imitate a familiar address.` : "The registered domain does not contain an unusually high number of hyphens.",
      hyphenCount >= 3 ? 7 : 0));

    if (unicodeOrPunycode) {
      findings.push(makeFinding("unicode-domain", "Unicode / Punycode domain", "warning",
        /xn--/i.test(asciiHostname) ? "This hostname uses Punycode encoding. Internationalized domains can be legitimate, but visually similar characters may be deceptive." : "This hostname includes non-ASCII characters. Internationalized domain names can contain lookalike characters.",
        12));
    } else {
      findings.push(makeFinding("unicode-domain", "Unicode / Punycode domain", "pass", "No Unicode or Punycode hostname characters were detected.", 0));
    }

    if (SUSPICIOUS_TLDS.has(tld)) {
      findings.push(makeFinding("domain-extension", "Domain extension", "warning", `The .${tld} extension is commonly seen in disposable or abuse-prone domains. An extension alone does not establish risk.`, 8));
    } else if (!COMMON_TLDS.has(tld) && !/^[a-z]{2}$/.test(tld)) {
      findings.push(makeFinding("domain-extension", "Domain extension", "warning", `The .${tld || "(missing)"} extension is uncommon in the local reference list. This is not proof of abuse.`, 5));
    } else {
      findings.push(makeFinding("domain-extension", "Domain extension", "pass", `The .${tld} extension is not on the local list of higher-risk or uncommon extensions.`, 0));
    }

    return { hostname, domain, tld, subdomainCount: subdomains.length, subdomains, unicodeOrPunycode };
  }

  function detectBrandImpersonation(url, domainInfo, originalValue) {
    const rootDomain = domainInfo.domain.toLowerCase();
    const fullHost = domainInfo.hostname.toLowerCase();
    const rootLabel = rootDomain.split(".")[0];
    const rawHost = getRawHostname(originalValue, fullHost);
    const decodedHost = decodeDomainPunycode(rawHost);
    const decodedRoot = getRegistrableDomain(decodedHost);
    const decodedRootLabel = decodedRoot.split(".")[0];
    const hasUnicode = /[^\x00-\x7F]/.test(rawHost) || /xn--/i.test(fullHost);
    const labels = fullHost.split(".");
    const rawLabels = decodedHost.split(".");
    const sensitiveTerms = new Set([...SUSPICIOUS_TERMS, "signin", "sign-in", "unlock", "support"]);
    const pathText = safeDecode(url.pathname).toLowerCase();
    const queryText = safeDecode(url.search).toLowerCase();
    const pathAndQuery = `${pathText} ${queryText}`;
    const credentialPath = ["login", "signin", "sign-in", "password", "account", "authentication", "wallet", "banking", "payment", "secure"]
      .some((term) => pathAndQuery.includes(term));
    const verificationPath = ["verify", "verification", "confirm", "update", "recovery", "unlock"]
      .some((term) => pathAndQuery.includes(term));
    const loginPath = credentialPath || verificationPath;
    const official = BRAND_DATABASE.find((brand) => brand.legitimateDomains.some((candidate) =>
      rootDomain === candidate || rootDomain.endsWith(`.${candidate}`)));
    if (official) {
      return {
        detected: false, official: true, brand: official, similarity: 100, rootDomain,
        patterns: [], indicators: ["The registrable domain matches a configured legitimate domain for this brand."],
        boundary: `The registrable domain is ${rootDomain}; this matches a recognized domain for ${official.name}.`,
        recommendation: "Confirm the spelling and continue to use your normal security checks. A recognized domain does not guarantee every page is safe."
      };
    }

    const candidateMap = new Map();
    const addCandidate = (brand, similarity, kind, alias, points, note) => {
      const prior = candidateMap.get(brand.name);
      const candidate = { brand, similarity, kind, alias, points, note };
      if (!prior || candidate.points > prior.points) candidateMap.set(brand.name, candidate);
    };
    const approximate = getBrandSimilarity(rootLabel);
    if (approximate) {
      const substituted = (normalizeLookalikes(rootLabel) === approximate.alias || hasCompoundLookalikes(rootLabel, approximate.alias)) &&
        rootLabel.toLowerCase() !== approximate.alias;
      const points = substituted ? 25 : approximate.distance === 0 ? 13 : 25;
      addCandidate(approximate.brand, approximate.similarity, substituted ? "substitution" : approximate.distance === 0 ? "brand-label" : "typosquat", approximate.alias, points,
        substituted ? `The domain label contains lookalike substitutions that normalize to “${approximate.alias}”.` :
          approximate.distance === 0 ? `The registrable label exactly matches the protected brand token “${approximate.alias}”, but the registrable domain is not a configured official domain.` :
            `The registrable label is ${approximate.similarity}% similar to the protected token “${approximate.alias}” (${approximate.distance} edit${approximate.distance === 1 ? "" : "s"}).`);
    }

    const subdomainCount = Math.max(0, labels.length - rootDomain.split(".").length);
    const subdomainLabels = labels.slice(0, subdomainCount);
    const decodedSubdomains = rawLabels.slice(0, subdomainCount);
    for (let index = 0; index < subdomainLabels.length; index++) {
      const label = subdomainLabels[index];
      const decodedLabel = decodedSubdomains[index] || label;
      const pieces = decodedLabel.split(/[-_.\d]+/).filter(Boolean);
      const exactToken = pieces.map(getBrandSimilarity).find((match) => match && match.distance === 0);
      const wholeLabel = getBrandSimilarity(decodedLabel);
      const match = exactToken || (wholeLabel && wholeLabel.distance === 0 ? wholeLabel : null);
      if (match) {
        addCandidate(match.brand, 100, "deceptive-subdomain", match.alias, 35,
          `The hostname places the brand token “${match.alias}” in a subdomain, while the registrable domain is ${rootDomain}. A subdomain does not transfer ownership of the registrable domain.`);
      } else if (wholeLabel && wholeLabel.distance <= 1) {
        addCandidate(wholeLabel.brand, wholeLabel.similarity, hasUnicode ? "homograph" : "typosquat", wholeLabel.alias, 15,
          `A subdomain label is ${wholeLabel.similarity}% similar to “${wholeLabel.alias}”, but the registrable domain is ${rootDomain}. This is only a similarity signal.`);
      }
    }

    const baseNormalized = normalizeLookalikes(rootLabel);
    for (const entry of BRAND_ALIAS_INDEX) {
      const tokenBoundary = new RegExp(`(^|[-_])${entry.alias}($|[-_])`).test(rootLabel);
      const joinedWithAction = baseNormalized.startsWith(entry.alias) && sensitiveTerms.has(baseNormalized.slice(entry.alias.length)) ||
        baseNormalized.endsWith(entry.alias) && sensitiveTerms.has(baseNormalized.slice(0, -entry.alias.length));
      if ((tokenBoundary || joinedWithAction) && baseNormalized !== entry.alias) {
        addCandidate(entry.brand, Math.round((entry.alias.length / Math.max(baseNormalized.length, entry.alias.length)) * 100), "embedded", entry.alias, joinedWithAction ? 16 : 12,
          `The non-official registrable label combines or embeds “${entry.alias}” with other hostname text${loginPath ? " and the URL also contains account-related path or query terms" : ""}.`);
      }
    }

    const exactHostTokens = new Set(rawLabels.flatMap((label) => label.toLowerCase().split(/[-_.\d]+/).filter(Boolean)));
    const mentionedBrands = BRAND_DATABASE.filter((brand) => brand.aliases.some((alias) =>
      alias.length >= 4 && exactHostTokens.has(alias.toLowerCase())));
    const rootParts = rootLabel.split(/[-_.]+/).filter(Boolean);
    for (const entry of BRAND_ALIAS_INDEX) {
      const nearBrandPart = rootParts.some((part) => getBrandSimilarity(part)?.alias === entry.alias);
      const adjacentAction = rootParts.some((part) => sensitiveTerms.has(part.toLowerCase())) || loginPath;
      if (nearBrandPart && adjacentAction) {
        addCandidate(entry.brand, 85, "embedded", entry.alias, 16,
          `The registrable label combines a brand-like token “${entry.alias}” with account-related wording. This combination is a signal, not proof of impersonation.`);
      }
    }
    const decodedSimilarity = getBrandSimilarity(decodedRootLabel) ||
      decodedSubdomains.map((label) => getBrandSimilarity(label)).find((match) => match && match.distance <= 1);
    if (hasUnicode && decodedSimilarity) {
      addCandidate(decodedSimilarity.brand, decodedSimilarity.similarity, "homograph", decodedSimilarity.alias, 30,
        `A Unicode/Punycode hostname decodes to a label ${decodedSimilarity.similarity}% similar to “${decodedSimilarity.alias}”. Unicode names can be legitimate; inspect the displayed hostname carefully.`);
    }

    const candidates = [...candidateMap.values()].sort((a, b) => b.points - a.points || b.similarity - a.similarity);
    const selected = candidates[0] || null;
    const pathBrands = BRAND_DATABASE.filter((brand) =>
      brand.aliases.some((alias) => alias.length >= 4 && new RegExp(`(^|[^a-z0-9])${alias}([^a-z0-9]|$)`, "i").test(pathText)));
    if (!selected) {
      const pathOnly = pathBrands.length > 0;
      return {
        detected: false, official: false, brand: pathBrands[0] || null, similarity: null, rootDomain,
        patterns: pathOnly ? ["Brand mention in URL path (context only)"] : [],
        indicators: pathOnly ? [`The path mentions ${pathBrands.map((brand) => brand.name).join(", ")}, but path text does not establish domain ownership.`] : [],
        boundary: `The registrable domain is ${rootDomain}. ${pathOnly ? "Brand names appearing only in paths do not mean the site belongs to those brands." : "No protected brand was sufficiently similar in the registrable domain or deceptive subdomains."}`,
        recommendation: "No known brand impersonation pattern detected. This does not guarantee that the URL is safe."
      };
    }

    const patterns = new Set();
    if (selected.kind === "typosquat") patterns.add("Typographical similarity (Damerau–Levenshtein)");
    if (selected.kind === "substitution") patterns.add("Lookalike character substitution");
    if (selected.kind === "deceptive-subdomain" || (selected.kind === "typosquat" && selected.note.includes("subdomain label"))) patterns.add("Brand in a deceptive subdomain");
    if (selected.kind === "homograph") patterns.add("Unicode / Punycode homograph");
    if (selected.kind === "embedded") patterns.add("Brand combined with unrelated label");
    if (selected.kind === "brand-label") patterns.add("Brand embedded in unrelated hostname");
    if (loginPath) {
      if (credentialPath) patterns.add("Brand plus login / credential path");
      if (verificationPath) patterns.add("Brand plus verification terminology");
    }
    if (rootLabel.includes("-") && !hasUnicode) patterns.add("Hyphenated brand variation");
    if (mentionedBrands.length > 1) patterns.add("Multiple protected brand tokens");
    if (pathBrands.length && !patterns.has("Brand plus login / credential path")) patterns.add("Brand mention in URL path (context only)");
    if (selected.kind === "typosquat" || selected.kind === "substitution") {
      if (selected.alias.length - normalizeLookalikes(rootLabel).length === 1) patterns.add("Missing or extra character");
      if (selected.similarity >= 80) patterns.add("Adjacent-character transposition or substitution");
    }

    const independentBonus = (loginPath ? 8 : 0) + (hasUnicode && selected.kind !== "homograph" ? 10 : 0) +
      (mentionedBrands.length > 1 ? 6 : 0) + (pathBrands.length ? 3 : 0);
    const weight = Math.min(55, selected.points + independentBonus);
    const confidence = selected.kind === "deceptive-subdomain" || selected.kind === "homograph" || selected.kind === "typosquat" ||
      selected.kind === "substitution" || (selected.kind === "brand-label" && selected.alias === normalizeLookalikes(rootLabel));
    return {
      detected: confidence || selected.kind === "embedded", official: false, brand: selected.brand,
      similarity: selected.similarity, rootDomain, submittedDomain: fullHost,
      patterns: [...patterns], indicators: [selected.note,
        ...(loginPath ? ["Account, login, verification or recovery terminology appears in the path or query."] : []),
        ...(mentionedBrands.length > 1 ? [`Multiple protected brand tokens appear in the hostname: ${mentionedBrands.map((brand) => brand.name).join(", ")}.`] : []),
        ...(pathBrands.length ? ["A protected brand name also appears in the URL path; this is contextual only."] : [])],
      boundary: `The browser's registrable-domain heuristic identifies ${rootDomain} as the site boundary. The hostname is ${fullHost}; brand text in a subdomain or path does not prove that the brand owns it. This is not a verified ownership lookup.`,
      recommendation: "Do not enter passwords or financial information until the domain has been independently verified.",
      weight
    };
  }

  function safeDecode(value) {
    try { return decodeURIComponent(value); } catch { return value; }
  }

  function detectSuspiciousKeywords(url, findings) {
    const target = `${url.pathname} ${url.search}`.toLowerCase();
    const matched = [...new Set(SUSPICIOUS_TERMS.filter((term) => target.includes(term)))];
    findings.push(makeFinding("suspicious-keywords", "Sensitive-action keywords", matched.length >= 3 ? "warning" : matched.length ? "warning" : "pass",
      matched.length ? `Found ${matched.length} sensitive-action term${matched.length === 1 ? "" : "s"} (${matched.join(", ")}) in the path or query. These words are common on legitimate sites too and are not treated as proof by themselves.` :
        "No common account, credential, or payment terms were found in the path or query.",
      matched.length >= 3 ? 8 : matched.length ? 3 : 0));
  }

  function analyzeURL(url, originalValue) {
    const findings = [];
    const hostname = url.hostname.toLowerCase();
    const userInfo = Boolean(url.username || url.password);
    const ipAddress = detectIPAddress(url);
    const shortener = detectShortener(url);
    const https = checkHTTPS(url);
    const length = url.href.length;

    findings.push(makeFinding("url-validity", "URL validity", "pass", "The address has a valid HTTP(S) format and can be inspected without visiting it.", 0));
    findings.push(makeFinding("https", "HTTPS encryption", https ? "pass" : "warning",
      https ? "This URL uses HTTPS, which encrypts the connection. HTTPS does not verify that the site itself is legitimate." : "This URL uses HTTP, so the connection is not encrypted. HTTPS alone would not prove the site is legitimate.",
      https ? 0 : 10));

    findings.push(makeFinding("ip-address", "IP-address URL", ipAddress ? "flagged" : "pass",
      ipAddress ? "The host is a raw IP address rather than a recognizable domain. Verify the destination carefully before trusting it." : "The host is a domain name, not a raw IP address.",
      ipAddress ? 28 : 0));
    findings.push(makeFinding("shortener", "URL shortener", shortener ? "warning" : "pass",
      shortener ? `The host ${hostname} is a known URL-shortening service. The final destination is hidden; verify it with the sender or a trusted preview service.` : "The host does not match the local list of common URL-shortening services.",
      shortener ? 10 : 0));

    if (userInfo) {
      findings.push(makeFinding("at-symbol", "Misleading @ / user info", "flagged", "This URL includes user information before the @ symbol. Browsers navigate to the hostname after @, which can be used to mislead readers.", 22));
    } else {
      findings.push(makeFinding("at-symbol", "Misleading @ / user info", url.href.includes("@") ? "warning" : "pass",
        url.href.includes("@") ? "An @ symbol occurs in the URL but is not parsed as hostname credentials. Check its position carefully." : "No @ symbol is used to disguise the destination host.", url.href.includes("@") ? 6 : 0));
    }

    if (length > 500) {
      findings.push(makeFinding("url-length", "URL length", "warning", `This URL is ${length} characters long, making its destination harder to inspect.`, 14));
    } else if (length > 200) {
      findings.push(makeFinding("url-length", "URL length", "warning", `This URL is ${length} characters long, which is longer than typical and may obscure its destination.`, 8));
    } else {
      findings.push(makeFinding("url-length", "URL length", "pass", `The URL is ${length} characters long; no excessive length was detected.`, 0));
    }

    const punctuationCount = (url.pathname + url.search + url.hash).match(/[!$()*+,;=\[\]{}|\\]/g) || [];
    const encodedCount = (url.pathname + url.search + url.hash).match(/%[0-9a-f]{2}/gi) || [];
    const doubleEncoding = /%25(?:[0-9a-f]{2})/i.test(url.href);
    const unusualStructure = doubleEncoding || punctuationCount.length >= 5;
    findings.push(makeFinding("encoding", "Encoding & URL characters", unusualStructure || encodedCount.length >= 8 ? "warning" : "pass",
      doubleEncoding ? "Nested percent-encoding was detected. This can hide the intended path or query value." :
        punctuationCount.length >= 5 ? `The path or query contains ${punctuationCount.length} unusual punctuation characters.` :
          encodedCount.length >= 8 ? `The URL contains ${encodedCount.length} percent-encoded characters, which may make its contents harder to read.` :
            encodedCount.length ? `${encodedCount.length} percent-encoded character${encodedCount.length === 1 ? "" : "s"} found; no excessive or nested encoding detected.` : "No excessive punctuation or suspicious nested encoding was detected.",
      doubleEncoding ? 12 : punctuationCount.length >= 5 ? 7 : encodedCount.length >= 8 ? 7 : 0));

    const domainInfo = analyzeDomain(url, findings);
    const brandAnalysis = detectBrandImpersonation(url, domainInfo, originalValue);
    findings.push(makeFinding("brand-impersonation", "Brand impersonation", brandAnalysis.detected ? (brandAnalysis.weight >= 25 ? "flagged" : "warning") : "pass",
      brandAnalysis.indicators[0] || brandAnalysis.recommendation, brandAnalysis.weight || 0));
    detectSuspiciousKeywords(url, findings);
    findings.push(makeFinding("protocol-format", "Protocol & hostname", "pass",
      `The address uses ${url.protocol.replace(":", "").toUpperCase()} and resolves syntactically to ${hostname}. This does not confirm that the host exists or is trustworthy.`, 0));

    return { url, original: originalValue.trim(), normalized: url.href, valid: true, https, ipAddress, shortener, domainInfo, brandAnalysis, findings, score: calculateRiskScore(findings), scannedAt: new Date().toISOString() };
  }

  function calculateRiskScore(findings) {
    const total = findings.reduce((sum, finding) => sum + Math.max(0, finding.weight), 0);
    return Math.min(100, Math.max(0, total));
  }

  function getRisk(score) {
    if (score >= 75) return { label: "HIGH RISK", tier: "Critical risk", color: "var(--red)", className: "high", explanation: "Several strong indicators were detected. Avoid interacting with this URL unless you can independently verify it." };
    if (score >= 50) return { label: "HIGH RISK", tier: "High risk", color: "var(--red)", className: "high", explanation: "Multiple concerning indicators were detected. Verify the destination using a trusted source before proceeding." };
    if (score >= 25) return { label: "SUSPICIOUS", tier: "Moderate risk", color: "var(--yellow)", className: "moderate", explanation: "Some indicators need attention. This is a heuristic assessment, not confirmation of phishing." };
    return { label: "LOW RISK", tier: "Low risk", color: "var(--green)", className: "low", explanation: "Few known risk indicators were detected. This is not a safety certification; the site may still be unsafe." };
  }

  async function checkExternalReputation(normalizedURL, consent) {
    if (!consent) return { status: "not_requested" };
    if (!REPUTATION_PROXY_ENDPOINT) return { status: "not_configured" };
    const endpoint = new URL(REPUTATION_PROXY_ENDPOINT, window.location.href);
    if (endpoint.origin !== window.location.origin || !["http:", "https:"].includes(endpoint.protocol)) {
      throw new Error("The reputation proxy must be a same-origin HTTP(S) endpoint.");
    }
    const response = await fetch(endpoint.href, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: normalizedURL })
    });
    if (!response.ok) throw new Error(`Reputation proxy returned HTTP ${response.status}.`);
    const data = await response.json();
    if (!data || !Array.isArray(data.providers) || data.providers.length > 10) throw new Error("The reputation proxy returned an invalid response.");
    const providers = data.providers.map((provider) => {
      if (!provider || typeof provider.service !== "string" || typeof provider.summary !== "string" ||
          !["clean", "suspicious", "malicious", "unknown"].includes(provider.verdict)) {
        throw new Error("The reputation proxy returned an unsupported provider result.");
      }
      return { service: provider.service.slice(0, 80), verdict: provider.verdict, summary: provider.summary.slice(0, 500) };
    });
    return { status: "checked", providers };
  }

  function generateReport(report) {
    if (!report.valid) return `PHISHGUARD URL ANALYSIS\n\nURL: ${report.original}\nResult: NOT ANALYZED\nReason: ${report.reason}\n\n${getDisclaimer()}`;
    const risk = getRisk(report.score);
    const checks = report.findings.map((item) => `${item.status.toUpperCase()} — ${item.title}: ${item.detail}`).join("\n");
    const externalSummary = report.external && report.external.status === "checked"
      ? report.external.providers.length
        ? `External provider results: ${report.external.providers.map((provider) => `${provider.service}: ${provider.verdict.toUpperCase()} — ${provider.summary}`).join(" | ")}`
        : "External reputation: the proxy returned no provider results; reputation remains unknown."
      : report.external && report.external.status === "not_configured"
        ? "External reputation: not performed because no server-side proxy is configured."
        : report.external && report.external.status === "error"
          ? `External reputation: the configured check failed (${report.external.message || "unknown error"}); local results are shown.`
        : "External reputation: not queried; this report uses local browser heuristics only.";
    return [
      "PHISHGUARD URL ANALYSIS",
      `Scanned: ${new Date(report.scannedAt).toLocaleString()}`,
      `URL: ${report.normalized}`,
      `Assessment: ${risk.label} (${risk.tier})`,
      `Heuristic risk score: ${report.score}/100`,
      `Hostname: ${report.domainInfo.hostname}`,
      `Protocol: ${report.url.protocol.replace(":", "").toUpperCase()}`,
      "",
      "SECURITY CHECKS",
      checks,
      "",
      "BRAND IMPERSONATION ANALYSIS",
      report.brandAnalysis ? report.brandAnalysis.indicators.join("\n") : "No known brand impersonation pattern detected.",
      report.brandAnalysis ? `Domain boundary: ${report.brandAnalysis.boundary}` : "",
      report.brandAnalysis ? `Recommendation: ${report.brandAnalysis.recommendation}` : "",
      "",
      externalSummary,
      getDisclaimer()
    ].join("\n");
  }

  function getDisclaimer() {
    return "PHISHGUARD provides preliminary URL risk assessments based on available indicators. A low-risk result does not guarantee that a website is safe. Always verify website addresses before entering passwords, financial information, or personal data.";
  }

  function displayResults(report) {
    activeReport = report;
    elements.results.hidden = false;
    elements.results.setAttribute("aria-busy", "false");
    if (!report.valid) {
      showInvalidResult(report);
      return;
    }
    const risk = getRisk(report.score);
    elements.riskRing.style.setProperty("--risk-color", risk.color);
    elements.riskRing.setAttribute("aria-label", `${risk.tier}, score ${report.score} out of 100`);
    elements.riskStatus.textContent = risk.label;
    elements.riskStatus.style.color = risk.color;
    elements.riskExplanation.textContent = `${risk.tier}. ${risk.explanation}`;
    elements.scannedUrl.textContent = report.normalized;
    elements.scanTime.textContent = `Scanned ${new Date(report.scannedAt).toLocaleString()} · Local analysis`;
    const externalSource = $("#external-source");
    if (report.external && report.external.status === "checked") {
      externalSource.textContent = report.external.providers.length
        ? `External reputation: ${report.external.providers.map((provider) => `${provider.service} — ${provider.verdict.toUpperCase()}`).join("; ")}`
        : "Proxy returned no provider results; reputation remains unknown.";
    } else if (report.external && report.external.status === "not_configured") {
      externalSource.textContent = "External check not performed: no server-side reputation proxy is configured.";
    } else if (report.external && report.external.status === "error") {
      externalSource.textContent = "External check failed; results below are local heuristics only.";
    } else {
      externalSource.textContent = "Source: local browser heuristics only; no external service was queried.";
    }
    $("#domain-host").textContent = report.domainInfo.hostname;
    $("#domain-protocol").textContent = report.url.protocol.replace(":", "").toUpperCase();
    $("#domain-validity").textContent = "Valid format";
    $("#assessment-disclaimer").textContent = getDisclaimer();
    renderBrandAnalysis(report.brandAnalysis);
    renderFindings(report.findings);
    animateScore(report.score);
    elements.results.scrollIntoView({ behavior: "smooth", block: "start" });
    saveScanHistory(report);
  }

  function showInvalidResult(report) {
    elements.riskRing.style.setProperty("--risk-color", "var(--yellow)");
    elements.riskRing.style.background = "conic-gradient(var(--yellow) 0%, #25344a 0)";
    elements.riskRing.setAttribute("aria-label", "URL could not be safely analyzed");
    elements.riskScore.textContent = "—";
    elements.riskStatus.textContent = "NOT ANALYZED";
    elements.riskStatus.style.color = "var(--yellow)";
    elements.riskExplanation.textContent = report.reason;
    elements.scannedUrl.textContent = report.original || "(empty input)";
    elements.scanTime.textContent = "No URL was visited or submitted to an external service.";
    $("#domain-host").textContent = "Unavailable";
    $("#domain-protocol").textContent = "Unavailable";
    $("#domain-validity").textContent = "Could not analyze";
    $("#assessment-disclaimer").textContent = "The address could not be safely parsed, so no risk score is available. Correct the URL and try again. No URL was opened.";
    renderBrandAnalysis(null);
    renderFindings([makeFinding("url-validity", "URL validity", "flagged", report.reason, 0)]);
    elements.checkCount.textContent = "1 check";
    elements.riskRing.style.background = "";
    elements.results.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function animateScore(target) {
    const start = performance.now();
    const duration = 620;
    elements.riskScore.textContent = "0";
    function frame(now) {
      const progress = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      const value = Math.round(target * eased);
      elements.riskScore.textContent = String(value);
      elements.riskRing.style.background = `conic-gradient(var(--risk-color) ${value * 3.6}deg, #25344a 0)`;
      if (progress < 1) requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  }

  function renderFindings(findings) {
    elements.checkList.replaceChildren();
    for (const finding of findings) {
      const details = document.createElement("details");
      details.className = `check-item status-${finding.status}`;
      const summary = document.createElement("summary");
      const icon = document.createElement("span");
      icon.className = "check-icon";
      icon.setAttribute("aria-hidden", "true");
      icon.textContent = finding.status === "pass" ? "✓" : finding.status === "warning" ? "!" : "×";
      const title = document.createElement("span");
      title.className = "check-title";
      title.textContent = finding.title;
      const status = document.createElement("span");
      status.className = "check-status";
      status.textContent = finding.status.toUpperCase();
      summary.append(icon, title, status);
      const detail = document.createElement("p");
      detail.textContent = finding.detail;
      details.append(summary, detail);
      elements.checkList.append(details);
    }
    elements.checkCount.textContent = `${findings.length} checks`;
  }

  function renderBrandAnalysis(analysis) {
    const state = $("#brand-result-state");
    const patterns = $("#brand-matching-patterns");
    patterns.replaceChildren();
    if (!analysis) {
      state.textContent = "NOT ANALYZED";
      state.className = "brand-result-state is-warning";
      $("#brand-result-name").textContent = "—";
      $("#brand-official-domain").textContent = "—";
      $("#brand-submitted-domain").textContent = "—";
      $("#brand-similarity").textContent = "—";
      $("#brand-boundary").textContent = "Domain boundary is unavailable because the URL could not be parsed.";
      $("#brand-recommendation").textContent = "Correct the URL before relying on any brand assessment.";
      return;
    }
    if (analysis.official) {
      state.textContent = "RECOGNIZED DOMAIN";
      state.className = "brand-result-state";
    } else if (analysis.detected) {
      state.textContent = "POTENTIAL IMPERSONATION";
      state.className = "brand-result-state is-flagged";
    } else {
      state.textContent = "NO MATCH DETECTED";
      state.className = "brand-result-state is-warning";
    }
    $("#brand-result-name").textContent = analysis.brand ? analysis.brand.name : "None identified";
    $("#brand-official-domain").textContent = analysis.brand ? analysis.brand.officialDomain : "—";
    $("#brand-submitted-domain").textContent = analysis.submittedDomain || analysis.rootDomain;
    $("#brand-similarity").textContent = analysis.similarity === null ? "Not applicable" : `${analysis.similarity}%`;
    $("#brand-boundary").textContent = analysis.boundary;
    $("#brand-recommendation").textContent = analysis.recommendation;
    const messages = analysis.patterns.length ? analysis.patterns : analysis.indicators.length ? analysis.indicators : [analysis.recommendation];
    for (const message of messages) {
      const item = document.createElement("li");
      item.textContent = message;
      patterns.append(item);
    }
  }

  function makeSyntheticCases(brand) {
    const alias = brand.aliases.find((value) => value.length >= 5) || brand.aliases[0];
    const safeAlias = alias.toLowerCase().replace(/[^a-z0-9]/g, "");
    const omit = safeAlias.slice(0, -1) || safeAlias;
    const repeated = `${safeAlias}${safeAlias.slice(-1)}`;
    const transposed = safeAlias.length > 3 ? `${safeAlias.slice(0, 1)}${safeAlias[2]}${safeAlias[1]}${safeAlias.slice(3)}` : `${safeAlias}x`;
    const substituted = safeAlias.replace(/[aeiol]/, (char) => ({ a: "4", e: "3", i: "1", o: "0", l: "1" })[char]);
    const secondBrand = BRAND_DATABASE.find((item) => item.name !== brand.name);
    return [
      `${substituted}.example.test`,
      `${omit}.example.test`,
      `${repeated}.example.test`,
      `${transposed}.example.test`,
      `${safeAlias}-extra.example.test`,
      `${safeAlias}-account.example.test`,
      `${safeAlias}-verify.example.test`,
      `${safeAlias}.example.test`,
      `unicode-lookalike-${safeAlias}.example.test`,
      `example.test/${safeAlias}/login`,
      `service-${safeAlias}-help.example.test`,
      `${safeAlias}-${secondBrand.aliases[0]}.example.test`
    ];
  }

  function renderBrandDatabase() {
    const list = $("#brand-database-list");
    const categorySelect = $("#brand-category");
    const search = $("#brand-search");
    const categories = [...new Set(BRAND_DATABASE.map((brand) => brand.category))];
    for (const category of categories) {
      const option = document.createElement("option");
      option.value = category;
      option.textContent = category;
      categorySelect.append(option);
    }
    $("#brand-count").textContent = String(BRAND_DATABASE.length);
    $("#brand-rule-count").textContent = String(BRAND_DATABASE.reduce((total, brand) => total + brand.patterns.length, 0));

    function render() {
      const query = search.value.trim().toLowerCase();
      const category = categorySelect.value;
      const filtered = BRAND_DATABASE.filter((brand) => {
        const searchable = `${brand.name} ${brand.officialDomain} ${brand.aliases.join(" ")}`.toLowerCase();
        return (!query || searchable.includes(query)) && (!category || brand.category === category);
      });
      list.replaceChildren();
      $("#brand-database-empty").hidden = filtered.length !== 0;
      for (const brand of filtered) {
        const details = document.createElement("details");
        details.className = "brand-entry";
        const summary = document.createElement("summary");
        const name = document.createElement("span");
        name.className = "brand-entry-name";
        name.textContent = brand.name;
        const domain = document.createElement("span");
        domain.className = "brand-entry-domain";
        domain.textContent = brand.officialDomain;
        const categoryLabel = document.createElement("span");
        categoryLabel.className = "brand-entry-category";
        categoryLabel.textContent = brand.category;
        summary.append(name, domain, categoryLabel);
        const content = document.createElement("div");
        content.className = "brand-entry-content";
        appendBrandList(content, "Recognized legitimate domains", brand.legitimateDomains, "brand-domain-list");
        appendBrandList(content, `Detection techniques (${brand.patterns.length})`, brand.patterns.map((pattern) => pattern.name), "brand-technique-list");
        appendBrandList(content, "Synthetic test cases — reserved .test examples, not links", makeSyntheticCases(brand), "brand-test-list");
        details.append(summary, content);
        list.append(details);
      }
    }
    search.addEventListener("input", render);
    categorySelect.addEventListener("change", render);
    render();
  }

  function appendBrandList(parent, title, values, className) {
    const heading = document.createElement("h4");
    heading.textContent = title;
    const list = document.createElement("ul");
    list.className = className;
    for (const value of values) {
      const item = document.createElement("li");
      item.textContent = value;
      list.append(item);
    }
    parent.append(heading, list);
  }

  function readHistory() {
    try {
      const stored = localStorage.getItem(HISTORY_KEY);
      if (!stored) return [];
      const parsed = JSON.parse(stored);
      return Array.isArray(parsed) ? parsed.filter((item) => item && typeof item.url === "string" && Number.isFinite(item.score) && typeof item.scannedAt === "string").slice(0, MAX_HISTORY) : [];
    } catch {
      showToast("Could not read scan history from this browser.");
      return [];
    }
  }

  function saveScanHistory(report) {
    const entry = { url: report.normalized, score: report.score, scannedAt: report.scannedAt };
    const history = [entry, ...readHistory().filter((item) => item.url !== entry.url)].slice(0, MAX_HISTORY);
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(history));
      renderHistory(history);
    } catch {
      showToast("Analysis completed, but browser storage is unavailable; this scan was not saved.");
    }
  }

  function renderHistory(history) {
    elements.historyList.replaceChildren();
    elements.historyEmpty.hidden = history.length > 0;
    for (const item of history) {
      const risk = getRisk(item.score);
      const row = document.createElement("li");
      row.className = "history-row";
      const dot = document.createElement("span");
      dot.className = `history-risk ${risk.className}`;
      dot.setAttribute("aria-hidden", "true");
      const loadButton = document.createElement("button");
      loadButton.type = "button";
      loadButton.className = "history-open";
      loadButton.textContent = item.url;
      loadButton.title = "Load this URL into the analyzer";
      loadButton.addEventListener("click", () => {
        elements.input.value = item.url;
        elements.input.focus();
        window.scrollTo({ top: 0, behavior: "smooth" });
      });
      const score = document.createElement("span");
      score.className = "history-score";
      score.textContent = `${item.score}/100`;
      const date = document.createElement("time");
      date.className = "history-date";
      date.dateTime = item.scannedAt;
      date.textContent = new Date(item.scannedAt).toLocaleString();
      row.append(dot, loadButton, score, date);
      elements.historyList.append(row);
    }
  }

  function showToast(message) {
    elements.toast.textContent = message;
    elements.toast.classList.add("visible");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => elements.toast.classList.remove("visible"), 2800);
  }

  async function copyText(text, successMessage) {
    try {
      if (!navigator.clipboard || !navigator.clipboard.writeText) throw new Error("Clipboard API unavailable");
      await navigator.clipboard.writeText(text);
      showToast(successMessage);
    } catch {
      showToast("Could not copy to clipboard. Check browser permissions and try again.");
    }
  }

  function clearResults() {
    elements.results.hidden = true;
    elements.results.setAttribute("aria-busy", "false");
    activeReport = null;
  }

  async function handleSubmit(event) {
    event.preventDefault();
    elements.inputError.textContent = "";
    const inputValue = elements.input.value.trim();
    const validation = validateURL(inputValue);
    if (!validation.valid) {
      elements.inputError.textContent = validation.reason;
      elements.input.focus();
      if (inputValue) {
        displayResults({ valid: false, original: inputValue, reason: validation.reason });
      } else {
        clearResults();
      }
      return;
    }
    elements.analyze.disabled = true;
    elements.analyze.querySelector("span:nth-child(2)").textContent = "ANALYZING…";
    elements.results.setAttribute("aria-busy", "true");
    elements.progress.classList.add("active");
    elements.progressBar.style.width = "15%";
    await new Promise((resolve) => setTimeout(resolve, 180));
    elements.progressBar.style.width = "72%";
    const normalized = normalizeURL(inputValue);
    const report = analyzeURL(normalized, inputValue);
    try {
      report.external = await checkExternalReputation(report.normalized, $("#external-consent").checked);
      if (report.external.status === "checked") {
        const externalDetails = report.external.providers.map((provider) => `${provider.service}: ${provider.verdict.toUpperCase()} — ${provider.summary}`).join(" | ");
        const hasMalicious = report.external.providers.some((provider) => provider.verdict === "malicious");
        const hasSuspicious = report.external.providers.some((provider) => provider.verdict === "suspicious");
        const externalWeight = hasMalicious ? 35 : hasSuspicious ? 18 : 0;
        const noProviderResults = report.external.providers.length === 0;
        report.findings.push(makeFinding("external-reputation", "External reputation services", hasMalicious ? "flagged" : hasSuspicious || noProviderResults ? "warning" : "pass",
          externalDetails || "The configured proxy returned no provider results; reputation remains unknown.", externalWeight));
        report.score = calculateRiskScore(report.findings);
      }
    } catch (error) {
      report.external = { status: "error", message: error.message };
      showToast(`External check failed: ${error.message}`);
    }
    elements.progressBar.style.width = "100%";
    await new Promise((resolve) => setTimeout(resolve, 170));
    displayResults(report);
    elements.progress.classList.remove("active");
    elements.progressBar.style.width = "0";
    elements.analyze.disabled = false;
    elements.analyze.querySelector("span:nth-child(2)").textContent = "ANALYZE URL";
  }

  elements.form.addEventListener("submit", handleSubmit);
  $("#clear-input").addEventListener("click", () => {
    elements.input.value = "";
    elements.inputError.textContent = "";
    elements.input.focus();
  });
  $("#sample-button").addEventListener("click", () => {
    elements.input.value = "https://example.com/account/verify?session=demo";
    elements.input.focus();
    elements.inputError.textContent = "";
  });
  $("#clear-results").addEventListener("click", clearResults);
  $("#analyze-another").addEventListener("click", () => {
    clearResults();
    elements.input.focus();
    window.scrollTo({ top: 0, behavior: "smooth" });
  });
  $("#copy-url-button").addEventListener("click", () => {
    if (activeReport) copyText(activeReport.normalized || activeReport.original, "Analyzed URL copied.");
  });
  $("#copy-report-button").addEventListener("click", () => {
    if (activeReport) copyText(generateReport(activeReport), "Analysis report copied.");
  });
  $("#export-button").addEventListener("click", () => {
    if (!activeReport) return;
    const blob = new Blob([generateReport(activeReport)], { type: "text/plain;charset=utf-8" });
    const downloadUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = downloadUrl;
    link.download = "phishguard-analysis.txt";
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(downloadUrl), 1000);
    showToast("Analysis report exported.");
  });
  $("#clear-history").addEventListener("click", () => {
    try {
      localStorage.removeItem(HISTORY_KEY);
      renderHistory([]);
      showToast("Scan history cleared from this browser.");
    } catch {
      showToast("Could not clear scan history; browser storage is unavailable.");
    }
  });

  renderHistory(readHistory());
  renderBrandDatabase();

  // Expose the local engine for focused validation without making network requests.
  window.PHISHGUARD = Object.freeze({ validateURL, normalizeURL, analyzeURL, calculateRiskScore, detectIPAddress, detectShortener, analyzeDomain, detectSuspiciousKeywords, detectBrandImpersonation, checkHTTPS, checkExternalReputation, generateReport, brandDatabase: BRAND_DATABASE, brandRules: BRAND_RULES, syntheticCases: makeSyntheticCases, damerauLevenshtein, getBrandSimilarity, getRegistrableDomain });
})();
