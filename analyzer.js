/**
 * ╔══════════════════════════════════════════════════════════════╗
 * ║  ShieldScan — Analyzer Engine                               ║
 * ║  Pure logic module. NO DOM, NO UI, NO side effects.         ║
 * ║  Can be ported 1:1 to Java as AnalyzerService.java          ║
 * ╚══════════════════════════════════════════════════════════════╝
 *
 * Architecture note:
 *   This module is intentionally isolated from the UI layer.
 *   It exports a single function: ShieldAnalyzer.analyze(url, checks)
 *   All results are plain objects — the UI (app.js) decides how to render them.
 *
 *   Java equivalent structure:
 *     public class AnalyzerService {
 *       public AnalysisResult analyze(String url, Set<String> checks) { ... }
 *     }
 */

const ShieldAnalyzer = (() => {

  // ══════════════════════════════════════════════════════════
  // KNOWLEDGE BASE — Brand registry & threat lists
  // ══════════════════════════════════════════════════════════

  /**
   * Brand registry: maps brand keyword → canonical domain
   * Rule: if a URL contains the brand name but is NOT the canonical domain → critical flag
   */
  const BRAND_REGISTRY = Object.freeze({
    paypal:       'paypal.com',
    google:       'google.com',
    gmail:        'google.com',
    youtube:      'youtube.com',
    amazon:       'amazon.com',
    microsoft:    'microsoft.com',
    outlook:      'outlook.com',
    office:       'microsoft.com',
    apple:        'apple.com',
    icloud:       'icloud.com',
    netflix:      'netflix.com',
    facebook:     'facebook.com',
    instagram:    'instagram.com',
    whatsapp:     'whatsapp.com',
    twitter:      'twitter.com',
    tiktok:       'tiktok.com',
    spotify:      'spotify.com',
    linkedin:     'linkedin.com',
    dropbox:      'dropbox.com',
    airbnb:       'airbnb.com',
    roblox:       'roblox.com',
    steam:        'steampowered.com',
    discord:      'discord.com',
    twitch:       'twitch.tv',
    ebay:         'ebay.com',
    binance:      'binance.com',
    coinbase:     'coinbase.com',
    kraken:       'kraken.com',
    mercadopago:  'mercadopago.com',
    mercadolibre: 'mercadolibre.com',
    bbva:         'bbva.com',
    santander:    'santander.com',
    banamex:      'banamex.com',
    citibank:     'citibank.com',
    wellsfargo:   'wellsfargo.com',
    chase:        'chase.com',
    bankofamerica:'bankofamerica.com',
    americanexpress: 'americanexpress.com',
    dhl:          'dhl.com',
    fedex:        'fedex.com',
    ups:          'ups.com',
    usps:         'usps.com',
  });

  /**
   * Character confusables: attacker char → legitimate char
   * Used for normalization before brand comparison (typosquatting detection)
   *
   * Examples:
   *   paypa1.com  → paypal.com  (1 → l)
   *   g00gle.com  → google.com  (0 → o)
   *   rnicrosoft  → microsoft   (rn → m)
   */
  const CHAR_CONFUSABLES = Object.freeze({
    // Numbers as letters
    '0': 'o',
    '1': 'l',
    '3': 'e',
    '4': 'a',
    '5': 's',
    '6': 'b',
    '7': 't',
    '8': 'b',
    // Symbols as letters
    '@': 'a',
    '$': 's',
    '!': 'i',
    '|': 'l',
    // Cyrillic lookalikes (common in IDN homograph attacks)
    '\u0430': 'a', // а
    '\u0435': 'e', // е
    '\u043e': 'o', // о
    '\u0440': 'p', // р
    '\u0441': 'c', // с
    '\u0445': 'x', // х
    '\u0443': 'y', // у
    '\u0456': 'i', // і
  });

  // Multi-char confusables (must be replaced before single-char)
  const MULTI_CONFUSABLES = Object.freeze([
    ['rn', 'm'],
    ['vv', 'w'],
    ['cl', 'd'],
    ['li', 'h'],
  ]);

  /**
   * High-risk TLDs — frequently abused in phishing campaigns
   * Source: APWG Phishing Activity Trends, Spamhaus
   */
  const HIGH_RISK_TLDS = new Set([
    '.xyz', '.tk', '.ml', '.ga', '.cf', '.gq',
    '.top', '.click', '.link', '.work', '.loan',
    '.win', '.stream', '.gdn', '.racing', '.download',
    '.zip', '.mov', '.py', '.sh', '.php', '.exe',
    '.icu', '.buzz', '.surf', '.rest', '.bar',
    '.monster', '.cyou', '.cfd', '.bond',
  ]);

  /**
   * URL shortener domains — hide destination, used in phishing
   */
  const SHORTENER_DOMAINS = new Set([
    'bit.ly', 'tinyurl.com', 't.co', 'ow.ly', 'goo.gl',
    'short.io', 'rebrand.ly', 'cutt.ly', 'is.gd', 'buff.ly',
    'tiny.cc', 'bc.vc', 'v.gd', 'tr.im', 'snip.ly',
  ]);

  /**
   * Phishing keywords — common in malicious URL paths/params
   * Rule: 1 keyword = warning | 2+ keywords = critical
   */
  const PHISHING_KEYWORDS = [
    'login', 'signin', 'sign-in', 'sign_in',
    'account', 'accounts', 'verify', 'verification',
    'secure', 'security', 'update', 'confirm',
    'password', 'passwd', 'billing', 'payment',
    'wallet', 'recover', 'recovery', 'suspend',
    'suspended', 'unusual', 'activity', 'validate',
    'reactivate', 'alert', 'notice', 'urgent',
    'claim', 'prize', 'winner', 'reward',
    'free', 'unlock', 'limited', 'expire',
  ];

  // ══════════════════════════════════════════════════════════
  // UTILITY FUNCTIONS
  // ══════════════════════════════════════════════════════════

  /**
   * Normalize a domain string for brand comparison.
   * Replaces confusable chars so "paypa1.com" → "paypal.com"
   * @param {string} input
   * @returns {string}
   */
  function normalizeDomain(input) {
    let s = input.toLowerCase().replace(/^www\./, '');
    // Multi-char first (order matters)
    for (const [from, to] of MULTI_CONFUSABLES) {
      s = s.split(from).join(to);
    }
    // Single-char
    for (const [from, to] of Object.entries(CHAR_CONFUSABLES)) {
      s = s.split(from).join(to);
    }
    return s;
  }

  /**
   * Levenshtein distance between two strings.
   * Used for fuzzy brand name matching.
   * @param {string} a
   * @param {string} b
   * @returns {number}
   */
  function levenshtein(a, b) {
    const m = a.length, n = b.length;
    const dp = Array.from({ length: m + 1 }, (_, i) => [i]);
    for (let j = 0; j <= n; j++) dp[0][j] = j;
    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        dp[i][j] = a[i-1] === b[j-1]
          ? dp[i-1][j-1]
          : 1 + Math.min(dp[i-1][j], dp[i][j-1], dp[i-1][j-1]);
      }
    }
    return dp[m][n];
  }

  /**
   * Shannon entropy of a string — measures randomness.
   * High entropy → possibly machine-generated domain (DGA).
   * @param {string} str
   * @returns {number}
   */
  function shannonEntropy(str) {
    if (!str.length) return 0;
    const freq = {};
    for (const c of str) freq[c] = (freq[c] || 0) + 1;
    return -Object.values(freq).reduce((h, n) => {
      const p = n / str.length;
      return h + p * Math.log2(p);
    }, 0);
  }

  /**
   * Highlight character differences between two strings.
   * Returns HTML string with <span class="char-diff"> for changed chars.
   * @param {string} real  - The legitimate brand base domain
   * @param {string} fake  - The analyzed domain base
   * @returns {string}     - HTML string
   */
  function highlightDiff(real, fake) {
    let html = '';
    let ri = 0;
    for (let fi = 0; fi < fake.length; fi++) {
      if (ri < real.length && fake[fi] === real[ri]) {
        html += `<span class="char-match">${escapeHtml(fake[fi])}</span>`;
        ri++;
      } else {
        html += `<span class="char-diff">${escapeHtml(fake[fi])}</span>`;
        // Try to re-align on next iteration
        if (ri < real.length - 1 && fi + 1 < fake.length && fake[fi + 1] === real[ri]) {
          // keep ri as-is
        } else if (ri < real.length) {
          ri++;
        }
      }
    }
    return html;
  }

  function escapeHtml(str) {
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  // ══════════════════════════════════════════════════════════
  // ANALYSIS CHECKS
  // Each check returns: { id, icon, label, detail, severity, score }
  // severity: 'critical' | 'warning' | 'good' | 'info'
  // score: 0–100 (for the card view bar)
  // ══════════════════════════════════════════════════════════

  /**
   * CHECK: Brand suplantation & typosquatting
   * Combines three detection methods:
   *   1. Direct brand name presence in non-official domain
   *   2. Character normalization + exact match
   *   3. Levenshtein distance on normalized base
   */
  function checkBrandSuplantation(domain, domainBase) {
    const normBase = normalizeDomain(domainBase);
    const normFull = normalizeDomain(domain);

    for (const [brand, official] of Object.entries(BRAND_REGISTRY)) {
      const offBase = official.split('.')[0];

      // Method 1: direct brand name in non-official domain
      if (normFull.includes(brand) && domain !== official && !domain.endsWith('.' + official)) {
        return {
          detected: true,
          brand, official, domFake: domain, domFakeBase: domainBase,
          method: 'brand-hijack',
          methodLabel: 'Brand hijacking — nombre de marca insertado',
        };
      }

      // Method 2: normalized base matches official base
      if (normBase === offBase && domain !== official && !domain.endsWith('.' + official)) {
        return {
          detected: true,
          brand, official, domFake: domain, domFakeBase: domainBase,
          method: 'confusable',
          methodLabel: 'Caracteres confusos / typosquatting',
        };
      }

      // Method 3: fuzzy match — distance threshold scales with brand length
      const threshold = Math.max(1, Math.floor(offBase.length * 0.18));
      if (
        levenshtein(normBase, offBase) <= threshold &&
        domain !== official &&
        !domain.endsWith('.' + official) &&
        normBase.length > 3
      ) {
        return {
          detected: true,
          brand, official, domFake: domain, domFakeBase: domainBase,
          method: 'typosquatting',
          methodLabel: `Typosquatting — distancia de similitud ≤ ${threshold}`,
        };
      }
    }

    return { detected: false };
  }

  /**
   * CHECK: SSL/HTTPS protocol
   * Note: HTTPS means encrypted, NOT trusted. We flag HTTP as warning only.
   */
  function checkSSL(url, activeChecks) {
    if (!activeChecks.has('ssl')) return null;
    const hasSSL = url.startsWith('https://');
    return {
      id: 'ssl', icon: hasSSL ? '🔒' : '🔓',
      label: hasSSL ? 'Conexión cifrada HTTPS' : 'Sin cifrado — HTTP plano',
      detail: hasSSL
        ? 'La conexión está cifrada. Importante: HTTPS solo garantiza cifrado, no que el sitio sea legítimo.'
        : 'La URL usa HTTP sin cifrado. Cualquier dato enviado puede ser interceptado. Nota: incluso HTTPS no garantiza seguridad.',
      severity: hasSSL ? 'good' : 'warning',
      score: hasSSL ? 100 : 20,
    };
  }

  /**
   * CHECK: High-risk TLD
   */
  function checkTLD(tld, activeChecks) {
    if (!activeChecks.has('tld')) return null;
    const isBad = HIGH_RISK_TLDS.has(tld);
    return {
      id: 'tld', icon: '🌍',
      label: isBad ? `TLD de alto riesgo: ${tld}` : `TLD convencional: ${tld}`,
      detail: isBad
        ? `Los dominios "${tld}" son gratuitos o de muy bajo costo, frecuentemente registrados masivamente para campañas de phishing.`
        : 'El sufijo del dominio no aparece en listas de alto riesgo conocidas.',
      severity: isBad ? 'critical' : 'good',
      score: isBad ? 0 : 95,
    };
  }

  /**
   * CHECK: IP address used instead of domain name
   */
  function checkIPAddress(domain) {
    const isIP = /^\d{1,3}(\.\d{1,3}){3}$/.test(domain);
    if (!isIP) return null;
    return {
      id: 'ip', icon: '📡',
      label: 'Dirección IP en lugar de dominio',
      detail: `La URL usa la IP "${domain}" directamente. Los sitios legítimos usan nombres de dominio, no IPs.`,
      severity: 'critical',
      score: 0,
    };
  }

  /**
   * CHECK: @ symbol in URL — classic deception technique
   * Example: http://realbank.com@phishing.com → browser goes to phishing.com
   */
  function checkAtSymbol(url) {
    if (!url.includes('@')) return null;
    return {
      id: 'at', icon: '⚠️',
      label: 'Símbolo @ en la URL',
      detail: 'Técnica clásica: todo antes del @ es ignorado por el navegador. Ejemplo: http://banco.com@malicioso.com va al dominio malicioso.',
      severity: 'critical',
      score: 0,
    };
  }

  /**
   * CHECK: Phishing keywords in URL
   * 1 keyword = warning | 2+ = critical
   */
  function checkKeywords(fullUrl, activeChecks) {
    if (!activeChecks.has('keywords')) return null;
    const hits = PHISHING_KEYWORDS.filter(k => fullUrl.includes(k));
    if (hits.length >= 2) {
      return {
        id: 'keywords', icon: '🚨',
        label: `${hits.length} palabras de phishing detectadas`,
        detail: `Palabras encontradas: ${hits.slice(0, 5).join(', ')}. Las URLs legítimas raramente incluyen este vocabulario de urgencia o acción.`,
        severity: 'critical',
        score: 5,
      };
    }
    if (hits.length === 1) {
      return {
        id: 'keywords', icon: '⚠️',
        label: `Palabra de phishing: "${hits[0]}"`,
        detail: 'Una sola palabra es señal débil, pero en combinación con otros indicadores aumenta el riesgo.',
        severity: 'warning',
        score: 50,
      };
    }
    return {
      id: 'keywords', icon: '✅',
      label: 'Sin palabras clave de phishing',
      detail: 'La URL no contiene vocabulario típico de engaño o urgencia.',
      severity: 'good',
      score: 100,
    };
  }

  /**
   * CHECK: URL shorteners — hide real destination
   */
  function checkShortener(domain, activeChecks) {
    if (!activeChecks.has('shortener')) return null;
    const isShort = [...SHORTENER_DOMAINS].some(s => domain.includes(s));
    return {
      id: 'shortener', icon: isShort ? '🔀' : '🔗',
      label: isShort ? 'URL acortada — destino oculto' : 'Sin acortadores detectados',
      detail: isShort
        ? 'Los acortadores ocultan el destino final. Solo abre si confías completamente en quien te lo envió.'
        : 'El dominio es directo y el destino es visible.',
      severity: isShort ? 'warning' : 'good',
      score: isShort ? 30 : 100,
    };
  }

  /**
   * CHECK: Shannon entropy — detects DGA (domain generation algorithm) domains
   */
  function checkEntropy(domainBase, activeChecks) {
    if (!activeChecks.has('entropy')) return null;
    const ent = shannonEntropy(domainBase);
    const isHigh = ent > 3.8 || (ent > 3.0 && domainBase.length > 16);
    return {
      id: 'entropy', icon: '📊',
      label: isHigh ? 'Dominio con alta aleatoriedad (posible DGA)' : 'Entropía normal',
      detail: isHigh
        ? `Entropía: ${ent.toFixed(2)} — el dominio parece generado automáticamente por algoritmo (DGA), técnica usada para crear dominios masivamente en campañas de phishing.`
        : `Entropía: ${ent.toFixed(2)} — el dominio tiene estructura legible y natural.`,
      severity: isHigh ? 'warning' : 'good',
      score: isHigh ? 25 : 90,
    };
  }

  /**
   * CHECK: Excessive subdomain depth
   * Attackers use: paypal.secure.login.evil.com to hide "evil.com" visually
   */
  function checkSubdomains(domain, activeChecks) {
    if (!activeChecks.has('subdomains')) return null;
    const parts = domain.split('.');
    const subCount = parts.length - 2; // e.g. a.b.evil.com → 2 subdomains
    if (subCount > 2) {
      return {
        id: 'subdomains', icon: '🌿',
        label: `Exceso de subdominios (${subCount} niveles)`,
        detail: `Ej: paypal.secure.login.${parts.slice(-2).join('.')} — técnica para camuflar el dominio real al final de la URL.`,
        severity: 'warning',
        score: 20,
      };
    }
    return {
      id: 'subdomains', icon: '🌿',
      label: 'Estructura de subdominios normal',
      detail: `Sin niveles excesivos de subdominio. Dominio real: ${parts.slice(-2).join('.')}`,
      severity: 'good',
      score: 95,
    };
  }

  /**
   * CHECK: URL length — very long URLs can hide the real domain
   */
  function checkUrlLength(url) {
    if (url.length <= 75) return null;
    const level = url.length > 150 ? 'critical' : 'warning';
    return {
      id: 'length', icon: '📏',
      label: `URL inusualmente larga (${url.length} caracteres)`,
      detail: 'Las URLs extremadamente largas pueden ocultar el dominio real. El destino genuino suele ser la primera parte de la URL.',
      severity: level,
      score: url.length > 150 ? 10 : 40,
    };
  }

  /**
   * CHECK: Suspicious URL patterns — rare chars, hex encoding, port abuse
   * Attackers use encoded chars (%2F, %40) and non-standard ports to evade detection
   */
  function checkSuspiciousPatterns(url, fullUrl) {
    const patterns = [];

    // Hex-encoded sensitive chars in path (common evasion: %40 = @, %2F = /)
    if (/%(?:40|2f|3a|7c|60)/i.test(url)) {
      patterns.push('caracteres especiales codificados en hex');
    }

    // Non-standard ports (legit sites almost never use :8080, :8443, :3000, etc.)
    const portMatch = url.match(/:(\d{2,5})\//);
    if (portMatch) {
      const port = parseInt(portMatch[1], 10);
      const standardPorts = new Set([80, 443, 8080, 8443]);
      if (!standardPorts.has(port)) {
        patterns.push(`puerto no estándar (${port})`);
      }
    }

    // Double slash after domain (path confusion technique)
    if (/[^:]\/\//.test(url.replace(/^https?:\/\//, ''))) {
      patterns.push('doble barra en ruta (confusión de path)');
    }

    // Excessive hyphens in domain base (common in fake domains: secure-login-paypal.com)
    const domainPart = url.replace(/^https?:\/\//, '').split('/')[0];
    const hyphens = (domainPart.match(/-/g) || []).length;
    if (hyphens >= 3) {
      patterns.push(`dominio con ${hyphens} guiones (patrón sospechoso)`);
    }

    if (patterns.length === 0) return null;

    const isCritical = patterns.length >= 2 || patterns.some(p => p.includes('hex'));
    return {
      id: 'patterns', icon: '🔎',
      label: `Patrones raros detectados (${patterns.length})`,
      detail: `Señales inusuales en la estructura: ${patterns.join('; ')}. Los sitios legítimos raramente usan estas técnicas.`,
      severity: isCritical ? 'critical' : 'warning',
      score: isCritical ? 5 : 35,
    };
  }

  /**
   * CHECK: Excessive domain label length
   * Legitimate domains rarely have base labels over 30 chars.
   * Phishing domains like "secure-account-verification-paypal" are common.
   */
  function checkDomainLength(domainBase, noWww) {
    const totalLen = noWww.length;
    const baseLen  = domainBase.length;

    if (baseLen > 30 || totalLen > 50) {
      const isCritical = baseLen > 45 || totalLen > 70;
      return {
        id: 'domainlen', icon: '📐',
        label: `Dominio inusualmente largo (${baseLen} chars en etiqueta base)`,
        detail: `"${domainBase}" tiene ${baseLen} caracteres. Los dominios legítimos raramente superan 20 caracteres en su parte principal.`,
        severity: isCritical ? 'critical' : 'warning',
        score: isCritical ? 0 : 30,
      };
    }
    return null;
  }

  /**
   * CHECK: Embedded redirect — URL inside URL
   * e.g. https://evil.com/redirect?url=https://paypal.com
   */
  function checkEmbeddedRedirect(url) {
    if (!/https?:.*https?:/i.test(url)) return null;
    return {
      id: 'redirect', icon: '🔀',
      label: 'Redirección encubierta detectada',
      detail: 'La URL contiene otra URL embebida. Técnica usada para redirigir a destinos maliciosos disfrazados de sitios legítimos.',
      severity: 'warning',
      score: 15,
    };
  }

  // ══════════════════════════════════════════════════════════
  // DECISION ENGINE — Rule-based, NOT average-based
  //
  // Philosophy:
  //   - One CRITICAL flag → DANGER (regardless of other signals)
  //   - 3+ WARNINGS       → DANGER
  //   - 1-2 WARNINGS      → SUSPICIOUS
  //   - 0 WARNINGS        → SAFE
  //
  // The AI is an ADVISOR that explains the decision,
  // not a judge that makes it.
  // ══════════════════════════════════════════════════════════

  function makeDecision(flags, criticalHits) {
    const criticals = flags.filter(f => f.severity === 'critical').length;
    const warnings  = flags.filter(f => f.severity === 'warning').length;

    if (criticalHits.length > 0 || criticals > 0) {
      return {
        riskLevel: 'danger',
        riskLabel: 'PELIGRO',
        riskEmoji: '🚨',
        verdictTitle: criticalHits.length >= 2 ? 'Phishing altamente probable' : 'PROBABLE PHISHING',
        mainReason: criticalHits[0] || flags.find(f => f.severity === 'critical')?.detail,
      };
    }

    if (warnings >= 3) {
      return {
        riskLevel: 'danger',
        riskLabel: 'ALTO RIESGO',
        riskEmoji: '🚨',
        verdictTitle: 'Múltiples señales de alerta',
        mainReason: 'Acumulación de señales de alerta sin ninguna crítica individual, pero suficiente para considerarlo de alto riesgo.',
      };
    }

    if (warnings >= 1) {
      return {
        riskLevel: 'warn',
        riskLabel: 'SOSPECHOSO',
        riskEmoji: '⚠️',
        verdictTitle: 'Precaución — señales de alerta',
        mainReason: flags.find(f => f.severity === 'warning')?.detail || 'Algunas señales de alerta detectadas.',
      };
    }

    return {
      riskLevel: 'safe',
      riskLabel: 'BAJO RIESGO',
      riskEmoji: '✅',
      verdictTitle: 'Sin amenazas detectadas',
      mainReason: 'No se encontraron indicadores conocidos de phishing. Ninguna herramienta garantiza seguridad absoluta.',
    };
  }

  // ══════════════════════════════════════════════════════════
  // PUBLIC API
  // ══════════════════════════════════════════════════════════

  /**
   * Main analysis function.
   *
   * @param {string} rawUrl      - URL to analyze
   * @param {Set<string>} checks - Active check IDs
   * @returns {AnalysisResult|null}
   *
   * AnalysisResult shape:
   * {
   *   url, domain, domainBase, tld,
   *   riskLevel, riskLabel, riskEmoji, verdictTitle, mainReason,
   *   typoInfo: { detected, brand, official, domFake, domFakeBase, method, methodLabel } | null,
   *   flags: Array<Flag>,
   *   criticalHits: string[],
   *   timestamp: number,
   * }
   */
  function analyze(rawUrl, checks = new Set()) {
    const url = rawUrl.trim();
    if (!url) return null;

    let parsed;
    try {
      parsed = new URL(url.startsWith('http') ? url : 'https://' + url);
    } catch {
      return null;
    }

    const domain    = parsed.hostname.toLowerCase();
    const noWww     = domain.replace(/^www\./, '');
    const parts     = noWww.split('.');
    const domBase   = parts[0];
    const tld       = '.' + parts.slice(1).join('.');
    const fullUrl   = url.toLowerCase();

    const flags = [];
    const criticalHits = [];

    // ── Run all checks ──────────────────────────────────────

    // Brand suplantation (always run — most important check)
    const typoResult = checkBrandSuplantation(noWww, domBase);
    if (typoResult.detected) {
      criticalHits.push(`Suplantación de "${typoResult.brand}" — dominio oficial: ${typoResult.official}`);
      flags.push({
        id: 'typo', icon: '🎭', severity: 'critical',
        label: `Suplantación detectada: "${typoResult.brand}"`,
        detail: `El dominio "${typoResult.domFake}" imita a ${typoResult.official}. Técnica: ${typoResult.methodLabel}.`,
        score: 0,
      });
    } else if (checks.has('typo')) {
      flags.push({
        id: 'typo', icon: '🔤', severity: 'good',
        label: 'Sin suplantación de marca',
        detail: 'No se detectaron imitaciones de marcas conocidas mediante análisis de caracteres confusos.',
        score: 100,
      });
    }

    // IP address (always run)
    const ipResult = checkIPAddress(domain);
    if (ipResult) { criticalHits.push(ipResult.detail); flags.push(ipResult); }

    // @ symbol (always run)
    const atResult = checkAtSymbol(fullUrl);
    if (atResult) { criticalHits.push(atResult.detail); flags.push(atResult); }

    // TLD
    const tldResult = checkTLD(tld, checks);
    if (tldResult) {
      if (tldResult.severity === 'critical') criticalHits.push(tldResult.detail);
      flags.push(tldResult);
    }

    // SSL
    const sslResult = checkSSL(url, checks);
    if (sslResult) flags.push(sslResult);

    // Keywords
    const kwResult = checkKeywords(fullUrl, checks);
    if (kwResult) {
      if (kwResult.severity === 'critical') criticalHits.push(kwResult.detail);
      flags.push(kwResult);
    }

    // Shortener
    const shortResult = checkShortener(domain, checks);
    if (shortResult) flags.push(shortResult);

    // Entropy
    const entropyResult = checkEntropy(domBase, checks);
    if (entropyResult) flags.push(entropyResult);

    // Subdomains
    const subResult = checkSubdomains(noWww, checks);
    if (subResult) flags.push(subResult);

    // URL length
    const lenResult = checkUrlLength(url);
    if (lenResult) {
      if (lenResult.severity === 'critical') criticalHits.push(lenResult.detail);
      flags.push(lenResult);
    }

    // Embedded redirect
    const redirResult = checkEmbeddedRedirect(url);
    if (redirResult) flags.push(redirResult);

    // Suspicious patterns (hex encoding, non-standard ports, excessive hyphens)
    const patternResult = checkSuspiciousPatterns(url, fullUrl);
    if (patternResult) {
      if (patternResult.severity === 'critical') criticalHits.push(patternResult.detail);
      flags.push(patternResult);
    }

    // Domain label length
    const domLenResult = checkDomainLength(domBase, noWww);
    if (domLenResult) {
      if (domLenResult.severity === 'critical') criticalHits.push(domLenResult.detail);
      flags.push(domLenResult);
    }

    // Sort: critical → warning → good → info
    const severityOrder = { critical: 0, warning: 1, good: 2, info: 3 };
    flags.sort((a, b) => (severityOrder[a.severity] ?? 9) - (severityOrder[b.severity] ?? 9));

    // Decision
    const decision = makeDecision(flags, criticalHits);

    return {
      url,
      domain: noWww,
      domainBase: domBase,
      tld,
      typoInfo: typoResult.detected ? typoResult : null,
      flags,
      criticalHits,
      ...decision,
      timestamp: Date.now(),
    };
  }

  /**
   * Generates a diff-highlighted HTML string for the compare box.
   * @param {string} realBase - Official domain base (e.g. "paypal")
   * @param {string} fakeBase - Analyzed domain base (e.g. "paypa1")
   * @returns {string} HTML
   */
  function generateDiffHtml(realBase, fakeBase) {
    return highlightDiff(realBase, fakeBase);
  }

  /**
   * Explains what characters were altered.
   * Returns human-readable description of the typosquatting technique.
   * @param {string} realBase
   * @param {string} fakeBase
   * @returns {string}
   */
  function explainTyposquatting(realBase, fakeBase) {
    const changes = [];
    const maxLen = Math.max(realBase.length, fakeBase.length);
    for (let i = 0; i < maxLen; i++) {
      const r = realBase[i] || '(nada)';
      const f = fakeBase[i] || '(nada)';
      if (r !== f) changes.push(`"${f}" en lugar de "${r}"`);
    }

    if (changes.length) {
      return `Caracteres alterados: ${changes.slice(0, 4).join(' | ')}. Esta es la técnica de typosquatting: reemplazar letras por caracteres visualmente similares (como "1" por "l" o "0" por "o") para que el dominio parezca legítimo a simple vista.`;
    }

    return `El dominio contiene la marca pero no es el dominio oficial. Técnica de brand-hijacking: insertar un nombre conocido en un dominio ajeno para generar confianza.`;
  }

  // ── Public exports ──
  return { analyze, generateDiffHtml, explainTyposquatting };

})();
