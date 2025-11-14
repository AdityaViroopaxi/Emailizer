// backend/utils/parser.js
// High-accuracy aggressive email header analysis engine for Emailizer
// Drop-in replacement. Uses DNS checks (MX/A), RDNS, geo lookups and richer heuristics.
// Exports: parseHeader(headerText, bodyText='') -> analysis object

const dns = require('dns').promises;
const fetch = require('node-fetch');

const GEO_API_BASE = 'http://ip-api.com/json/';
const GEO_CACHE = new Map();
const DNS_CACHE = new Map();

// Lists & heuristics
const SUSPICIOUS_TLDS = ['.ru','.top','.pw','.xyz','.info','.club','.cc','.biz','.cm'];
const DANGEROUS_EXT = ['.exe','.msi','.js','.jse','.vbs','.scr','.pif','.bat','.cmd','.hta','.jar','.wsf','.zip','.html','.htm','.php'];
const URGENT_KEYWORDS = ['urgent','immediate','action required','confirm','verify','suspend','locked','password','update','billing','verify your account','unauthorized','security alert','login attempt','account suspended'];
const AUTHORITY_KEYWORDS = ['admin','it','hr','ceo','finance','paypal','bank','support','security','payroll','billing'];
const SUSPICIOUS_ASN_HINTS = ['digitalocean','ovh','hetzner','linode','vultr','cloudflare','amazon','aws','softlayer','hostinger'];

// basic helpers
function isIPv4(ip) { return !!ip && /^\d{1,3}(\.\d{1,3}){3}$/.test(ip); }
function isPrivateIP(ip) {
  if (!isIPv4(ip)) return true;
  const [a,b] = ip.split('.').map(n=>+n);
  if (a===10 || a===127) return true;
  if (a===169 && b===254) return true;
  if (a===172 && b>=16 && b<=31) return true;
  if (a===192 && b===168) return true;
  return false;
}

function extractHeaderLines(headerText='') {
  if (!headerText) return [];
  // normalize CRLF and join folded lines
  const raw = headerText.replace(/\r\n/g,'\n');
  const arr = raw.split('\n');
  const lines = [];
  for (let i=0;i<arr.length;i++){
    const l = arr[i];
    if ((l.startsWith(' ') || l.startsWith('\t')) && lines.length) {
      lines[lines.length - 1] += ' ' + l.trim();
    } else {
      lines.push(l.trim());
    }
  }
  return lines.filter(Boolean);
}

function findHeader(lines, name) {
  if (!lines) return null;
  const rx = new RegExp('^' + name + ':\\s*(.*)','i');
  const match = lines.find(l => rx.test(l));
  return match ? match.replace(rx, '$1').trim() : null;
}

// Received blocks and IP extraction
function extractReceivedBlocks(lines) {
  const blocks = [];
  let cur = null;
  for (const l of lines) {
    if (/^Received:/i.test(l)) {
      if (cur) blocks.push(cur);
      cur = l;
    } else if (cur && (/^\s/.test(l) || /^\t/.test(l))) {
      cur += ' ' + l.trim();
    } else {
      if (cur) { blocks.push(cur); cur = null; }
    }
  }
  if (cur) blocks.push(cur);
  return blocks;
}
function extractIPsFromReceived(blocks) {
  const ips = [];
  const rx = /\[?((?:\d{1,3}\.){3}\d{1,3})\]?/g;
  for (const b of (blocks||[])) {
    let m;
    while ((m = rx.exec(b)) !== null) {
      const ip = m[1];
      if (isIPv4(ip)) ips.push(ip);
    }
  }
  return Array.from(new Set(ips));
}

// DNS & Geo helpers
async function geolocateIP(ip) {
  if (!ip) return null;
  if (GEO_CACHE.has(ip)) return GEO_CACHE.get(ip);
  try {
    if (isPrivateIP(ip)) {
      const res = { ip, private: true };
      GEO_CACHE.set(ip, res);
      return res;
    }
    const r = await fetch(GEO_API_BASE + ip + '?fields=status,country,regionName,city,lat,lon,isp,org,as,query,message');
    const j = await r.json();
    if (j && j.status === 'success') {
      const out = { ip: j.query || ip, country: j.country, region: j.regionName, city: j.city, lat: j.lat, lon: j.lon, isp: j.isp, org: j.org, as: j.as };
      GEO_CACHE.set(ip, out);
      return out;
    } else {
      const out = { ip, error: j && j.message ? j.message : 'geo_failed' };
      GEO_CACHE.set(ip, out);
      return out;
    }
  } catch (e) {
    const out = { ip, error: e.message || 'geo_err' };
    GEO_CACHE.set(ip, out);
    return out;
  }
}

async function reverseDNS(ip) {
  if (!ip) return null;
  const key = 'rdns:' + ip;
  if (DNS_CACHE.has(key)) return DNS_CACHE.get(key);
  try {
    const names = await dns.reverse(ip);
    const r = (names && names.length) ? names[0] : null;
    DNS_CACHE.set(key, r);
    return r;
  } catch (e) {
    DNS_CACHE.set(key, null);
    return null;
  }
}

async function domainHasMX(domain) {
  if (!domain) return false;
  const key = 'mx:' + domain;
  if (DNS_CACHE.has(key)) return DNS_CACHE.get(key);
  try {
    const mx = await dns.resolveMx(domain);
    const ok = Array.isArray(mx) && mx.length > 0;
    DNS_CACHE.set(key, ok);
    return ok;
  } catch (e) {
    DNS_CACHE.set(key, false);
    return false;
  }
}

async function domainResolves(domain) {
  if (!domain) return false;
  const key = 'a:' + domain;
  if (DNS_CACHE.has(key)) return DNS_CACHE.get(key);
  try {
    const addrs = await dns.resolve4(domain);
    const ok = Array.isArray(addrs) && addrs.length > 0;
    DNS_CACHE.set(key, ok);
    return ok;
  } catch (e) {
    DNS_CACHE.set(key, false);
    return false;
  }
}

// small utils
function extractDomainFromEmail(e) {
  if (!e) return null;
  const m = e.match(/@([^\s>]+)/);
  return m ? m[1].toLowerCase() : null;
}
function isPunycode(domain) { return !!domain && domain.startsWith('xn--'); }
function containsSuspiciousChars(s) { return /[^\x00-\x7F]/.test(s) || /[!#$%^&*()+=\[\]{};:'"\\|<>\/?]/.test(s); }

function extractUrls(text='') {
  if (!text) return [];
  const rx = /https?:\/\/[^\s'")<>]+/gi;
  const m = text.match(rx);
  return m ? Array.from(new Set(m)) : [];
}

// simple levenshtein & similarity
function levenshtein(a='', b='') {
  if (a===b) return 0;
  const al = a.length, bl = b.length;
  if (!al) return bl;
  if (!bl) return al;
  const dp = Array.from({length: al+1}, (_,i)=>i);
  for (let j=1;j<=bl;j++) {
    let prev = dp[0];
    dp[0] = j;
    for (let i=1;i<=al;i++) {
      const cur = dp[i];
      const cost = a[i-1] === b[j-1] ? 0 : 1;
      dp[i] = Math.min(dp[i] + 1, dp[i-1] + 1, prev + cost);
      prev = cur;
    }
  }
  return dp[al];
}
function similarity(a='', b='') {
  a = (a||'').toLowerCase(); b = (b||'').toLowerCase();
  if (!a && !b) return 1;
  const d = levenshtein(a,b);
  const max = Math.max(a.length, b.length) || 1;
  return 1 - (d / max);
}

// main parse function (high accuracy rules)
async function parseHeader(headerText, bodyText='') {
  const lines = extractHeaderLines(headerText);

  // metadata extraction
  const from = findHeader(lines,'From') || '';
  const to = findHeader(lines,'To') || '';
  const replyTo = findHeader(lines,'Reply-To') || null;
  const returnPath = findHeader(lines,'Return-Path') || null;
  const subject = findHeader(lines,'Subject') || '';
  const messageId = findHeader(lines,'Message-ID') || findHeader(lines,'Message-Id') || '';
  const date = findHeader(lines,'Date') || '';
  const authRaw = findHeader(lines,'Authentication-Results') || '';
  const dkimRaw = lines.find(l => /^DKIM-Signature:/i.test(l)) || null;
  const xOrigin = findHeader(lines,'X-Originating-IP') || findHeader(lines,'X-Sender-IP') || null;

  // received & hops
  const receivedBlocks = extractReceivedBlocks(lines);
  const ips = extractIPsFromReceived(receivedBlocks);
  // also include X-Originating-IP / X-Sender-IP if present
  if (xOrigin && isIPv4(xOrigin)) {
    if (!ips.includes(xOrigin)) ips.unshift(xOrigin);
  }

  // compute origin IP (last public non-private ip)
  let originIP = null;
  for (let i = ips.length - 1; i >= 0; i--) {
    if (!isPrivateIP(ips[i])) { originIP = ips[i]; break; }
  }

  // parse auth results
  const ar = authRaw.toLowerCase();
  const authResults = {
    spf: /spf\s*=\s*pass/.test(ar) ? 'pass' : (/spf\s*=\s*fail/.test(ar) ? 'fail' : null),
    dkim: /dkim\s*=\s*pass/.test(ar) ? 'pass' : (/dkim\s*=\s*fail/.test(ar) ? 'fail' : null),
    dmarc: /dmarc\s*=\s*pass/.test(ar) ? 'pass' : (/dmarc\s*=\s*fail/.test(ar) ? 'fail' : null)
  };

  const dkimSelectors = (function findDkim() {
    if (!dkimRaw) return [];
    const s = dkimRaw.match(/s=([^;]+)/i);
    const d = dkimRaw.match(/d=([^;]+)/i);
    if (s && d) return [{ selector: s[1].trim(), domain: d[1].trim() }];
    return [];
  })();

  const fromDomain = extractDomainFromEmail(from);
  const returnDomain = extractDomainFromEmail(returnPath);
  const replyDomain = extractDomainFromEmail(replyTo);

  // DNS and geo lookups (parallel)
  const geoPromises = ips.map(ip => geolocateIP(ip));
  const rdnsPromises = ips.map(ip => reverseDNS(ip));
  const mxPromise = domainHasMX(fromDomain);
  const aPromise = domainResolves(fromDomain);

  const dnsResults = await Promise.all([Promise.all(geoPromises), Promise.all(rdnsPromises), mxPromise, aPromise]);
  const geoResults = dnsResults[0] || [];
  const rdnsResults = dnsResults[1] || [];
  const mxExists = !!dnsResults[2];
  const domainResolvesFlag = !!dnsResults[3];

  // assemble hops
  const hops = ips.map((ip, idx) => ({
    ip,
    geo: geoResults[idx] || null,
    reverseDNS: rdnsResults[idx] || null
  }));

  // attachments & urls
  const attachments = [];
  for (const l of lines) {
    const m = l.match(/filename="?([^";>]+)"?/i);
    if (m && m[1]) attachments.push(m[1]);
  }
  const bodyUrls = extractUrls(bodyText || '');
  const urlRisks = bodyUrls.map(u => {
    // basic scoring
    let sc = 40;
    try {
      const h = new URL(u).hostname.toLowerCase();
      if (SUSPICIOUS_TLDS.some(t => h.endsWith(t))) sc += 30;
      if (h.includes('-') || h.includes('login') || h.includes('secure')) sc += 12;
      if (/(login|signin|verify|update|secure|account|confirm)/i.test(u)) sc += 15;
    } catch(e) { sc = 60; }
    return { url: u, score: Math.min(100, Math.round(sc)) };
  });

  // anomalies detection
  const anomalies = [];
  const requiredHeaders = ['Received','From','To','Date','Message-ID','Return-Path'];
  for (const rh of requiredHeaders) {
    if (!lines.some(l => new RegExp('^' + rh + ':','i').test(l))) {
      const sev = rh === 'Received' || rh === 'Return-Path' ? 'HIGH' : 'MEDIUM';
      anomalies.push({ type:'MISSING_HEADER', header:rh, severity:sev, note: `${rh} header missing` });
    }
  }
  if (lines.some(l => /<html|<div|<table|style=|onload=|javascript:/i.test(l))) {
    anomalies.push({ type:'INLINE_HTML_IN_HEADER', severity:'HIGH', note:'HTML-like content in header (suspicious)' });
  }
  // repeated headers or many Received
  const recCount = receivedBlocks.length;
  if (recCount === 0) anomalies.push({ type:'NO_RECEIVED', severity:'HIGH', note:'No Received headers' });
  if (recCount > 30) anomalies.push({ type:'MANY_RECEIVED', severity:'LOW', note:`${recCount} Received headers` });

  // indicators (build incrementally)
  const indicators = [];

  // aggressive rules and scoring components
  let spoofScore = 45;
  let phishScore = 20;
  let socialScore = 10;

  // 1) Authentication presence / absence: aggressive penalization
  if (authResults.spf === 'fail') { spoofScore += 30; indicators.push({ type:'SPF_FAIL', severity:'HIGH', note:'SPF check failed' }); }
  if (authResults.dkim === 'fail') { spoofScore += 28; indicators.push({ type:'DKIM_FAIL', severity:'HIGH', note:'DKIM check failed' }); }
  if (authResults.dmarc === 'fail') { spoofScore += 20; indicators.push({ type:'DMARC_FAIL', severity:'HIGH', note:'DMARC check failed' }); }

  if (!authResults.spf && !mxExists) { spoofScore += 16; indicators.push({ type:'NO_SPF_AND_NO_MX', severity:'HIGH', note:'No SPF result and domain has no accessible MX' }); }
  if (!authResults.dkim && dkimSelectors.length === 0) { spoofScore += 12; indicators.push({ type:'NO_DKIM_SIGNATURE', severity:'MEDIUM', note:'No DKIM signature present' }); }

  // 2) Domain mismatches
  if (fromDomain && returnDomain && fromDomain !== returnDomain) {
    spoofScore += 24;
    indicators.push({ type:'DOMAIN_MISMATCH', severity:'HIGH', note:`From domain (${fromDomain}) differs from Return-Path (${returnDomain})` });
  }
  if (replyDomain && fromDomain && replyDomain !== fromDomain) {
    phishScore += 18;
    indicators.push({ type:'REPLYTO_MISMATCH', severity:'MEDIUM', note:`Reply-To (${replyDomain}) differs from From (${fromDomain})` });
  }

  // 3) Origin IP / X-Originating IP anomalies
  if (!originIP) { spoofScore += 18; indicators.push({ type:'NO_PUBLIC_ORIGIN', severity:'HIGH', note:'No public origin IP discovered in Received headers' }); }
  if (originIP && isPrivateIP(originIP)) { spoofScore += 12; indicators.push({ type:'PRIVATE_ORIGIN', severity:'HIGH', note:'Origin IP is private' }); }

  // 4) ASN and RDNS heuristics (suspicious cloud or hosting providers)
  for (const h of hops) {
    const asnStr = ((h.geo && h.geo.as) || '').toLowerCase();
    const org = ((h.geo && (h.geo.org || h.geo.isp)) || '').toLowerCase();
    for (const s of SUSPICIOUS_ASN_HINTS) {
      if ((asnStr + ' ' + org).includes(s)) {
        spoofScore += 8;
        indicators.push({ type:'SUSPICIOUS_ASN', severity:'MEDIUM', note:`Hop ${h.ip} ASN/org contains hint: ${s}` });
      }
    }
  }

  // 5) Header structural anomalies and inline html
  for (const a of anomalies) {
    if (!indicators.find(i => i.type === a.type)) indicators.push({ type: a.type, severity: a.severity || 'LOW', note: a.note || 'Header anomaly' });
  }

  // 6) Subject / display name heuristics for phishing/social
  const subj = (subject || '').toLowerCase();
  for (const k of URGENT_KEYWORDS) if (subj.includes(k)) phishScore += 22;
  // display name vs domain mismatch
  const display = (from.match(/^"?(.*?)"?\s*</) || [null, null])[1] || '';
  const sim = similarity(display.replace(/\s+/g,''), (fromDomain || ''));
  if (display && sim < 0.3) { phishScore += 10; indicators.push({ type:'DISPLAY_NAME_MISMATCH', severity:'MEDIUM', note:'Display name mismatches From domain' }); }

  // 7) Suspicious TLDs or punycode
  if (fromDomain) {
    if (SUSPICIOUS_TLDS.some(t => fromDomain.endsWith(t))) { phishScore += 18; indicators.push({ type:'SUSPICIOUS_TLD', severity:'HIGH', note:`From domain uses suspicious TLD (${fromDomain})` }); }
    if (isPunycode(fromDomain) || containsSuspiciousChars(fromDomain)) { phishScore += 18; indicators.push({ type:'PUNYCODE_OR_STRANGE_CHARS', severity:'HIGH', note:'Domain contains punycode or unusual characters' }); }
  }

  // 8) Attachments heuristics
  for (const a of attachments) {
    const ext = (a || '').toLowerCase().split('.').pop();
    if (!ext) continue;
    if (DANGEROUS_EXT.includes('.' + ext)) {
      phishScore += 26;
      indicators.push({ type:'DANGEROUS_ATTACHMENT', severity:'HIGH', note:`Attachment ${a} has dangerous extension` });
    } else {
      phishScore += 6;
      indicators.push({ type:'ATTACHMENT_PRESENT', severity:'MEDIUM', note:`Attachment ${a} present` });
    }
  }

  // 9) URL risk aggregation
  const urlRiskAvg = urlRisks.length ? Math.round(urlRisks.reduce((s,u)=>s+u.score,0)/urlRisks.length) : 0;
  if (urlRiskAvg > 70) { phishScore += 26; indicators.push({ type:'HIGH_URL_RISK', severity:'HIGH', note:`Average URL risk ${urlRiskAvg}` }); }
  else if (urlRiskAvg > 40) { phishScore += 12; indicators.push({ type:'URL_RISK', severity:'MEDIUM', note:`Average URL risk ${urlRiskAvg}` }); }

  // 10) Domain reality checks (MX / A)
  if (!mxExists) { spoofScore += 18; indicators.push({ type:'NO_MX', severity:'MEDIUM', note:'From domain has no MX records' }); }
  if (!domainResolvesFlag) { spoofScore += 22; indicators.push({ type:'DOMAIN_NO_A', severity:'HIGH', note:'From domain does not resolve to an A record' }); }

  // 11) Message-ID anomalies (suspicious patterns)
  if (messageId && /ransom|payload|virus|malware|xmr|pay|invoice/i.test(messageId)) {
    spoofScore += 20; phishScore += 20;
    indicators.push({ type:'SUSPICIOUS_MESSAGEID', severity:'HIGH', note:`Message-ID looks suspicious (${messageId})` });
  }
  if (messageId && messageId.indexOf('@') === -1) {
    spoofScore += 8;
    indicators.push({ type:'MALFORMED_MESSAGEID', severity:'MEDIUM', note:'Message-ID missing domain' });
  }

  // 12) final normalization & clamp
  spoofScore = Math.min(100, Math.max(0, Math.round(spoofScore)));
  phishScore = Math.min(100, Math.max(0, Math.round(phishScore)));
  socialScore = Math.min(100, Math.max(0, Math.round(socialScore)));

  // domain reputation rough score
  let domainRep = 50;
  if (!fromDomain) domainRep = 20;
  else {
    domainRep = 50;
    if (SUSPICIOUS_TLDS.some(t => fromDomain.endsWith(t))) domainRep -= 30;
    if (/\d/.test(fromDomain)) domainRep -= 10;
    if ((fromDomain||'').length < 6) domainRep -= 8;
    if (['google.com','paypal.com','microsoft.com','amazon.com','apple.com'].some(s => fromDomain.includes(s))) domainRep += 30;
    domainRep = Math.max(0, Math.min(100, Math.round(domainRep)));
  }

  // composite threat score - aggressive weighting
  // spoof and phishing carry most weight; domain reputation reduces threat
  const threatScore = Math.max(0, Math.min(100,
    Math.round(0.48 * spoofScore + 0.32 * phishScore + 0.12 * socialScore + 0.08 * (100 - domainRep))
  ));
  let threatLevel = 'LOW';
  if (threatScore >= 75) threatLevel = 'HIGH';
  else if (threatScore >= 45) threatLevel = 'MEDIUM';

  // final indicators dedup and sort by severity
  const dedup = {};
  const finalIndicators = [];
  for (const it of indicators) {
    const key = it.type || JSON.stringify(it);
    if (!dedup[key]) { dedup[key] = true; finalIndicators.push(it); }
  }
  finalIndicators.sort((a,b) => {
    const map = { 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1 };
    return (map[b.severity]||0) - (map[a.severity]||0);
  });

  // explainability array: show top contributing rules and numeric contributions
  const explain = [
    { rule: 'auth_spf', score: authResults.spf === 'fail' ? 30 : (authResults.spf === 'pass' ? -14 : 6) },
    { rule: 'auth_dkim', score: authResults.dkim === 'fail' ? 28 : (authResults.dkim === 'pass' ? -14 : 6) },
    { rule: 'return_vs_from', score: (fromDomain && returnDomain && fromDomain !== returnDomain) ? 24 : 0 },
    { rule: 'no_public_origin', score: (!originIP) ? 18 : 0 },
    { rule: 'suspicious_tld', score: (fromDomain && SUSPICIOUS_TLDS.some(t=>fromDomain.endsWith(t))) ? 18 : 0 },
    { rule: 'url_avg_risk', score: urlRiskAvg > 70 ? 26 : (urlRiskAvg > 40 ? 12 : 0) }
  ];

  // return object
  const out = {
    // metadata
    from, to, replyTo, returnPath, subject, messageId, date,
    fromDomain, returnDomain, replyDomain,
    // routing
    receivedCount: receivedBlocks.length,
    receivedBlocks,
    ipTrace: ips,
    originIP,
    hops,
    // auth/dns
    authResults,
    dkimSelectors,
    mxExists,
    domainResolves: domainResolvesFlag,
    // content
    attachments,
    urls: bodyUrls,
    urlRisks,
    // indicators & anomalies
    anomalies,
    indicators: finalIndicators,
    explain,
    // scores
    spoofScore,
    phishingScore: phishScore,
    socialScore,
    domainRep,
    threatScore,
    threatLevel
  };

  // ensure arrays exist
  out.hops = out.hops || [];
  out.urlRisks = out.urlRisks || [];
  out.anomalies = out.anomalies || [];
  out.indicators = out.indicators || [];
  out.attachments = out.attachments || [];

  return out;
}

module.exports = { parseHeader };
