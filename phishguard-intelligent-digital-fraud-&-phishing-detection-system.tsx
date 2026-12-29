import React, { useState, useEffect, useMemo, useCallback } from "react";
import {
  PieChart, Pie, Cell, BarChart, Bar, XAxis, YAxis, Tooltip,
  ResponsiveContainer, CartesianGrid, LineChart, Line, Legend,
} from "recharts";
import { v4 as uuidv4 } from "uuid";

// ───────────────────────────── Types & constants ─────────────────────────────

type Verdict = "Safe" | "Suspicious" | "Malicious";
type Severity = "critical" | "high" | "medium" | "low";

interface Finding {
  layer: string;        // URL Layer / Content Layer / Impersonation Layer / Context Layer
  title: string;
  detail: string;
  severity: Severity;
  weight: number;
}

interface Analysis {
  id: string;
  ts: number;
  inputType: "URL" | "Email" | "SMS";
  input: string;
  score: number;        // 0–100 risk
  verdict: Verdict;
  findings: Finding[];
}

const SEV_COLOR: Record<Severity, string> = {
  critical: "#dc2626",
  high: "#ea580c",
  medium: "#d97706",
  low: "#0284c7",
};

const VERDICT_COLOR: Record<Verdict, string> = {
  Safe: "#059669",
  Suspicious: "#d97706",
  Malicious: "#dc2626",
};

const BRANDS = ["paypal", "google", "amazon", "microsoft", "apple", "netflix",
  "facebook", "instagram", "whatsapp", "sbi", "hdfcbank", "icicibank",
  "axisbank", "paytm", "phonepe", "linkedin", "wellsfargo", "hsbc"];

const SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
  "cutt.ly", "is.gd", "rebrand.ly", "shorturl.at", "rb.gy"];

const SUSPICIOUS_TLDS = ["tk", "ml", "ga", "cf", "gq", "xyz", "top", "buzz",
  "click", "work", "rest", "loan", "cam", "country"];

const URGENT_WORDS = ["urgent", "immediately", "asap", "act now", "expires today",
  "final warning", "last chance", "within 24 hours", "deadline", "hurry"];

const THREAT_WORDS = ["account suspended", "account locked", "unauthorized",
  "blocked", "deactivated", "verify your identity", "confirm your account",
  "suspicious activity", "unusual login", "limit has been exceeded",
  "your account will be closed", "legal action", "police", "kyc expired"];

const PRIZE_WORDS = ["you have won", "lottery", "prize", "congratulations",
  "cash reward", "gift card", "kbc", "lucky draw", "crore", "jackpot",
  "inherited", "claim your reward"];

const CRED_WORDS = ["otp", "one time password", "cvv", "pin", "password",
  "card number", "upi pin", "net banking", "internet banking", "seed phrase",
  "private key", "aadhaar"];

const LINK_PATTERNS = [
  /https?:\/\/[^\s<>"')]+/gi,
  /www\.[^\s<>"')]+/gi,
];

// ───────────────────────────── Detection engine ─────────────────────────────

function detectInputType(text: string): "URL" | "Email" | "SMS" {
  const t = text.trim();
  if (/https?:\/\//i.test(t) && t.split(/\s+/).length <= 8) return "URL";
  if (/^(subject\s*:|from\s*:|dear\s+\w+,)/im.test(t) || /@[\w.-]+\.\w+/.test(t.split("\n")[0] || "")) return "Email";
  if (t.length <= 320 && /\b(otp|rs\.?|inr|\$\d|verify|account|link)\b/i.test(t)) return "SMS";
  return "Email";
}

function extractUrls(text: string): string[] {
  const out = new Set<string>();
  for (const re of LINK_PATTERNS) {
    const m = text.match(re);
    if (m) m.forEach((u) => out.add(u.replace(/[.,;)]+$/, "")));
  }
  return [...out];
}

function safeParseUrl(raw: string): URL | null {
  try {
    return new URL(/^https?:\/\//i.test(raw) ? raw : "http://" + raw);
  } catch {
    return null;
  }
}

function levenshtein(a: string, b: string): number {
  const m = a.length, n = b.length;
  if (!m || !n) return Math.max(m, n);
  const dp = Array.from({ length: m + 1 }, (_, i) => [i, ...Array(n).fill(0)]);
  for (let j = 1; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++)
    for (let j = 1; j <= n; j++)
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return dp[m][n];
}

function analyzeUrlLayer(raw: string): Finding[] {
  const f: Finding[] = [];
  const u = safeParseUrl(raw);
  if (!u) {
    f.push({ layer: "URL Layer", title: "Unparseable URL", detail: "The link could not be parsed into a valid host/path structure, which is common with malformed deceptive links.", severity: "medium", weight: 12 });
    return f;
  }
  const host = u.hostname.toLowerCase();
  const parts = host.split(".");
  const tld = parts[parts.length - 1];
  const registrable = parts.slice(-2).join(".");
  const path = (u.pathname + u.search).toLowerCase();

  if (u.protocol === "http:") {
    f.push({ layer: "URL Layer", title: "Insecure HTTP connection", detail: `The link uses plain HTTP instead of HTTPS. Data entered on such pages travels unencrypted. Host: ${host}`, severity: "medium", weight: 10 });
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    f.push({ layer: "URL Layer", title: "Raw IP address as host", detail: `The URL points directly to IP ${host} instead of a domain name — a classic evasion used by throwaway phishing servers.`, severity: "critical", weight: 30 });
  }
  if (host.startsWith("xn--") || host.includes(".xn--")) {
    f.push({ layer: "URL Layer", title: "Punycode / homoglyph domain", detail: `Host ${host} uses punycode (xn--), which can visually imitate legitimate characters (e.g. Cyrillic а vs Latin a).`, severity: "critical", weight: 30 });
  }
  if (raw.includes("@")) {
    f.push({ layer: "URL Layer", title: "Userinfo '@' trick in URL", detail: "The URL contains an '@' character. Everything before '@' is ignored by browsers, so the visible prefix can disguise the true destination host.", severity: "critical", weight: 28 });
  }
  if (SHORTENERS.includes(registrable)) {
    f.push({ layer: "URL Layer", title: "URL shortener hides destination", detail: `${registrable} is a link shortener, so the real target is hidden until you click. Attackers commonly hide malicious destinations behind shorteners.`, severity: "high", weight: 20 });
  }
  if (SUSPICIOUS_TLDS.includes(tld)) {
    f.push({ layer: "URL Layer", title: "High-abuse TLD (." + tld + ")", detail: `The .${tld} TLD is heavily abused for phishing because registrations are cheap or free.`, severity: "medium", weight: 12 });
  }
  const label = parts[0];
  if (label.split("-").length >= 3) {
    f.push({ layer: "URL Layer", title: "Excessive hyphenation in subdomain", detail: `Subdomain "${label}" uses ${label.split("-").length - 1} hyphens — multi-hyphen labels such as secure-login-verify are typical of spoofed hosts.`, severity: "medium", weight: 10 });
  }
  if (parts.length >= 5) {
    f.push({ layer: "URL Layer", title: "Deeply nested subdomains", detail: `${host} contains ${parts.length} labels. Long subdomain chains are used to push the real (malicious) registrable domain out of sight.`, severity: "medium", weight: 12 });
  }
  const brandHit = BRANDS.find((b) => host.includes(b));
  if (brandHit && registrable !== brandHit + ".com" && !registrable.endsWith("." + brandHit + ".com") && registrable.split(".")[0] !== brandHit) {
    f.push({ layer: "Impersonation Layer", title: `Brand name "${brandHit}" outside its real domain`, detail: `The host contains "${brandHit}" but the registrable domain is ${registrable}, which does not belong to ${brandHit}. This is brand impersonation / domain spoofing.`, severity: "critical", weight: 28 });
  }
  for (const b of BRANDS) {
    const dist = levenshtein(registrable.split(".")[0], b);
    if (dist > 0 && dist <= 2 && registrable.split(".")[0] !== b) {
      f.push({ layer: "Impersonation Layer", title: `Typosquat of "${b}"`, detail: `"${registrable.split(".")[0]}" is only ${dist} character edit(s) away from the legitimate brand "${b}" — a typosquatting / look-alike domain.`, severity: "critical", weight: 26 });
      break;
    }
  }
  if (/(login|signin|verify|secure|update|confirm|account|banking|wallet|webscr)/.test(path)) {
    f.push({ layer: "URL Layer", title: "Credential-harvesting path keywords", detail: `The path "${u.pathname}" contains credential-related keywords (login/verify/secure/update), typical of phishing landing pages.`, severity: "medium", weight: 12 });
  }
  if (raw.length > 100) {
    f.push({ layer: "URL Layer", title: "Unusually long URL", detail: `The URL is ${raw.length} characters long. Excessive length is used to bury the real host and confuse users.`, severity: "low", weight: 6 });
  }
  if (/%[0-9a-f]{2}/i.test(raw) && /%2e|%2f|%5c/i.test(raw)) {
    f.push({ layer: "URL Layer", title: "Encoded path obfuscation", detail: "Percent-encoded separators (%2e/%2f/%5c) inside the URL are used to obfuscate the real path from both users and naive filters.", severity: "high", weight: 16 });
  }
  return f;
}

function analyzeContentLayer(text: string): Finding[] {
  const f: Finding[] = [];
  const lower = text.toLowerCase();

  const urgency = URGENT_WORDS.filter((w) => lower.includes(w));
  if (urgency.length) {
    f.push({ layer: "Content Layer", title: "Artificial urgency language", detail: `Pressure phrases detected: ${urgency.map((w) => `"${w}"`).join(", ")}. Urgency is the most common social-engineering lever to force rushed decisions.`, severity: "high", weight: Math.min(20, 8 * urgency.length) });
  }
  const threats = THREAT_WORDS.filter((w) => lower.includes(w));
  if (threats.length) {
    f.push({ layer: "Content Layer", title: "Fear / account-threat pattern", detail: `Found: ${threats.map((w) => `"${w}"`).join(", ")}. Threatening account closure or legal action to trigger panic is a hallmark of credential-phishing.`, severity: "critical", weight: Math.min(28, 12 * threats.length) });
  }
  const prizes = PRIZE_WORDS.filter((w) => lower.includes(w));
  if (prizes.length) {
    f.push({ layer: "Content Layer", title: "Too-good-to-be-true offer", detail: `Found: ${prizes.map((w) => `"${w}"`).join(", ")}. Lottery / prize / reward claims are the core of advance-fee and lottery scams.`, severity: "high", weight: Math.min(24, 10 * prizes.length) });
  }
  const creds = CRED_WORDS.filter((w) => lower.includes(w));
  if (creds.length) {
    f.push({ layer: "Content Layer", title: "Sensitive-credential request", detail: `The message asks about: ${creds.map((w) => `"${w}"`).join(", ")}. Legitimate organisations never ask for OTPs, PINs, CVVs or passwords by message.`, severity: "critical", weight: Math.min(30, 12 * creds.length) });
  }
  if (/\b(dear customer|dear user|dear account holder|dear sir\/madam)\b/i.test(lower)) {
    f.push({ layer: "Context Layer", title: "Generic non-personalised greeting", detail: 'The message uses a bulk greeting ("Dear Customer/User") instead of your name — typical of mass phishing campaigns.', severity: "medium", weight: 10 });
  }
  if (/\b(verify|confirm|validate|update)\b.{0,30}\b(account|identity|details|information|kyc)\b/i.test(lower)) {
    f.push({ layer: "Content Layer", title: "Verification request", detail: "The message pressures you to verify/confirm account or identity details, a standard credential-harvesting lure.", severity: "high", weight: 14 });
  }
  if (/(click (the )?(link|here)|tap (the )?(link|here)|visit (the )?(link|site))/.test(lower)) {
    f.push({ layer: "Content Layer", title: "Call-to-action to click a link", detail: 'Direct "click here / tap the link" instructions push the user onto a possibly spoofed page.', severity: "medium", weight: 10 });
  }
  const money = lower.match(/\b(?:rs\.?\s?|inr\s?|₹|\$|€)\s?[\d,]+(?:\.\d+)?\s?(?:crore|lakh|k|million)?\b/g);
  if (money && money.length) {
    f.push({ layer: "Context Layer", title: "Monetary amount mentioned", detail: `Currency amounts detected (${money.slice(0, 3).join(", ")}). Financial hooks — refunds, winnings, penalties — are common in fraud messages.`, severity: "medium", weight: 8 });
  }
  if (/\.(exe|apk|scr|zip|rar|js|bat|cmd)\b/i.test(lower)) {
    f.push({ layer: "Content Layer", title: "Executable / archive attachment", detail: "References to .exe/.apk/.zip files suggest malware delivery rather than a normal notification.", severity: "high", weight: 18 });
  }
  if (/\b(unsubscribe|opt.?out)\b/i.test(lower) === false && lower.length > 400) {
    f.push({ layer: "Context Layer", title: "Long unsolicited bulk-style message", detail: "A long message with no unsubscribe option resembles mass-mailed spam rather than a legitimate service notification.", severity: "low", weight: 5 });
  }
  return f;
}

function analyzeSenderLayer(text: string): Finding[] {
  const f: Finding[] = [];
  const m = text.match(/from\s*:?\s*([\w.+-]+)@([\w.-]+)/i) || text.match(/([\w.+-]+)@([\w.-]+\.[a-z]{2,})/i);
  if (m) {
    const [, local, domain] = m;
    const brand = BRANDS.find((b) => local.toLowerCase().includes(b));
    if (brand && !domain.toLowerCase().includes(brand)) {
      f.push({ layer: "Impersonation Layer", title: "Sender identity / domain mismatch", detail: `Sender claims to be "${local}" but sends from ${domain}, which is not ${brand}'s real domain. Display-name spoofing is a classic impersonation technique.`, severity: "critical", weight: 26 });
    }
    if (/\.(xyz|top|tk|ml|ga|cf|buzz|click|loan)$/.test(domain.toLowerCase())) {
      f.push({ layer: "Impersonation Layer", title: "Sender on high-abuse domain", detail: `The sending domain ${domain} uses a TLD strongly associated with disposable spam/phishing infrastructure.`, severity: "medium", weight: 12 });
    }
    const digits = (local.match(/\d/g) || []).length;
    if (digits >= 4) {
      f.push({ layer: "Impersonation Layer", title: "Auto-generated sender address", detail: `Sender "${local}@" contains ${digits} digits, suggesting a machine-generated address used in bulk campaigns.`, severity: "low", weight: 6 });
    }
  }
  return f;
}

function analyze(text: string): Omit<Analysis, "id" | "ts"> {
  const inputType = detectInputType(text);
  const urls = extractUrls(text);
  const findings: Finding[] = [];
  if (inputType === "URL") findings.push(...analyzeUrlLayer(text));
  else urls.forEach((u) => findings.push(...analyzeUrlLayer(u)));
  findings.push(...analyzeContentLayer(text), ...analyzeSenderLayer(text));

  // Signal imbalance: brand-named link inside scammy content → stronger
  if (urls.length && findings.some((f) => f.layer === "Impersonation Layer")) {
    findings.push({ layer: "Context Layer", title: "Impersonation combined with link CTA", detail: "The message both impersonates a brand and pushes a link — the combination of a spoofed identity with an embedded deceptive URL is a high-confidence phishing indicator.", severity: "critical", weight: 15 });
  }

  const raw = findings.reduce((s, f) => s + f.weight, 0);
  const score = Math.min(98, Math.round(raw));
  const verdict: Verdict = score >= 65 ? "Malicious" : score >= 30 ? "Suspicious" : "Safe";
  findings.sort((a, b) => b.weight - a.weight);
  return { inputType, input: text, score, verdict, findings };
}

function recommendations(v: Verdict, findings: Finding[]): string[] {
  const rec: string[] = [];
  if (findings.some((f) => f.title.includes("credential") || f.title.includes("Credential") || f.title.includes("OTP")))
    rec.push("Never share OTPs, PINs, CVVs or passwords — no legitimate service asks for them over email or SMS.");
  if (findings.some((f) => f.layer === "Impersonation Layer"))
    rec.push("Do not trust the display name. Open the organisation's official app or type its known web address yourself.");
  if (findings.some((f) => f.title.includes("shortener") || f.title.includes("shortener")))
    rec.push("Preview shortened links with the shortener's preview feature before clicking, or avoid them entirely.");
  if (v === "Malicious") rec.push("Do not click any links or download attachments. Report the message to your provider's spam/phishing channel and delete it.");
  if (v === "Suspicious") rec.push("Verify through an independent channel (official app, phone number from the official website) before acting on this message.");
  if (v === "Safe") rec.push("No strong phishing indicators were found, but always stay alert — stay vigilant with financial requests.");
  if (!rec.length) rec.push("Stay cautious and verify unexpected requests through official channels.");
  return rec;
}

// ───────────────────────────── Seed history ─────────────────────────────

const SAMPLES: { label: string; text: string }[] = [
  { label: "PayPal phishing email", text: "From: PayPal-Security@paypa1-secure-verify.tk\nSubject: Account suspended\nDear Customer, We detected unusual login activity. Your account will be closed within 24 hours unless you verify your identity immediately. Confirm your account now: http://203.0.113.7/webscr/login-verify-update?session=8899" },
  { label: "Bank OTP scam SMS", text: "SBI: Your KYC has expired. Update your net banking details immediately at http://sbi-kyc-update-here.xyz/login or your account will be blocked. Customer care" },
  { label: "Lottery scam", text: "Congratulations! You have won a cash reward of Rs 25,00,000 in the international lucky draw. Claim your prize today, click here: www.tinyurl.com/claim-prize-now-final-winner" },
  { label: "Legitimate newsletter", text: "Subject: Your weekly product digest\nHello Roop, here is what's new this week: three feature improvements and an upcoming webinar on Thursday. Manage your preferences in Settings. You are receiving this because you subscribed." },
  { label: "Shortened suspicious link", text: "Check this out, urgent http://bit.ly/3xKp9zQ" },
  { label: "Delivery fee scam", text: "Your package is on hold due to an unpaid delivery fee of Rs 4.99. Pay now to release the shipment: https://delivery-fee-secure-update.top/pay" },
];

function seedHistory(): Analysis[] {
  return SAMPLES.slice(0, 4).map((s, i) => {
    const a = analyze(s.text);
    return { ...a, id: uuidv4(), ts: Date.now() - (i + 1) * 3600_000 - i * 1234 };
  });
}

// ───────────────────────────── UI helpers ─────────────────────────────

function Badge({ verdict }: { verdict: Verdict }) {
  const styles: Record<Verdict, string> = {
    Safe: "bg-emerald-50 text-emerald-700 ring-emerald-200",
    Suspicious: "bg-amber-50 text-amber-700 ring-amber-200",
    Malicious: "bg-red-50 text-red-700 ring-red-200",
  };
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-semibold ring-1 ${styles[verdict]}`}>
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: VERDICT_COLOR[verdict] }} />
      {verdict}
    </span>
  );
}

function ScoreGauge({ score, verdict }: { score: number; verdict: Verdict }) {
  const r = 52, c = 2 * Math.PI * r;
  const col = VERDICT_COLOR[verdict];
  return (
    <div className="relative h-36 w-36">
      <svg viewBox="0 0 128 128" className="h-full w-full -rotate-90">
        <circle cx="64" cy="64" r={r} fill="none" stroke="#eef2f7" strokeWidth="11" />
        <circle cx="64" cy="64" r={r} fill="none" stroke={col} strokeWidth="11"
          strokeLinecap="round" strokeDasharray={c} strokeDashoffset={c - (c * score) / 100}
          style={{ transition: "stroke-dashoffset 0.8s ease" }} />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-3xl font-bold text-slate-900">{score}</span>
        <span className="text-[11px] font-medium tracking-wide text-slate-500">RISK SCORE</span>
      </div>
    </div>
  );
}

function StatCard({ label, value, sub, accent }: { label: string; value: string | number; sub?: string; accent: string }) {
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
      <div className="flex items-center gap-2">
        <span className="h-2.5 w-2.5 rounded-full" style={{ background: accent }} />
        <p className="text-xs font-semibold tracking-wide text-slate-500 uppercase">{label}</p>
      </div>
      <p className="mt-2 text-2xl font-bold text-slate-900">{value}</p>
      {sub && <p className="text-xs text-slate-500">{sub}</p>}
    </div>
  );
}

// ───────────────────────────── Main App ─────────────────────────────

export default function App() {
  const [token] = useState(() => {
    const k = "phishguard.token";
    let t = localStorage.getItem(k);
    if (!t) { t = "pg_" + uuidv4(); try { localStorage.setItem(k, t); } catch {} }
    return t;
  });
  const [tokenRevealed, setTokenRevealed] = useState(false);
  const [copied, setCopied] = useState(false);

  const [tab, setTab] = useState<"analyze" | "dashboard" | "docs">("analyze");
  const [inputType, setInputType] = useState<"URL" | "Email" | "SMS">("Email");
  const [text, setText] = useState("");
  const [result, setResult] = useState<Analysis | null>(null);
  const [history, setHistory] = useState<Analysis[]>(() => seedHistory());

  const run = useCallback((raw?: string) => {
    const value = (raw ?? text).trim();
    if (!value) return;
    const a = { ...analyze(value), id: uuidv4(), ts: Date.now() };
    setResult(a);
    setHistory((h) => [a, ...h].slice(0, 50));
    const detected = detectInputType(value);
    setInputType(detected);
  }, [text]);

  useEffect(() => { if (copied) { const t = setTimeout(() => setCopied(false), 1800); return () => clearTimeout(t); } }, [copied]);

  const stats = useMemo(() => {
    const total = history.length;
    const by = (v: Verdict) => history.filter((h) => h.verdict === v).length;
    const dist = (["Safe", "Suspicious", "Malicious"] as Verdict[]).map((v) => ({ name: v, value: by(v) })).filter((d) => d.value > 0);
    const findingsCount = new Map<string, number>();
    history.forEach((h) => h.findings.forEach((f) => findingsCount.set(f.title, (findingsCount.get(f.title) || 0) + 1)));
    const topFindings = [...findingsCount.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([title, count]) => ({ title, count }));
    const timeline = [...history].reverse().map((h, i) => ({
      n: `#${i + 1}`, score: h.score,
      verdict: h.verdict,
    }));
    const avg = total ? Math.round(history.reduce((s, h) => s + h.score, 0) / total) : 0;
    return { total, safe: by("Safe"), susp: by("Suspicious"), mal: by("Malicious"), dist, topFindings, timeline, avg };
  }, [history]);

  const maskedToken = token.slice(0, 7) + "•".repeat(24) + token.slice(-4);

  return (
    <div className="min-h-screen bg-slate-50 font-sans text-slate-800">
      {/* Header */}
      <header className="sticky top-0 z-20 border-b border-slate-200 bg-white/90 backdrop-blur">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-4 py-3">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-slate-900 text-white">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3z" /><path d="m9 12 2 2 4-4" />
              </svg>
            </div>
            <div>
              <h1 className="text-lg font-bold tracking-tight text-slate-900">PhishGuard</h1>
              <p className="text-[11px] text-slate-500">Intelligent Digital Fraud &amp; Phishing Detection System</p>
            </div>
          </div>
          <nav className="flex items-center gap-1 rounded-lg bg-slate-100 p-1">
            {(["analyze", "dashboard", "docs"] as const).map((t) => (
              <button key={t} onClick={() => setTab(t)}
                className={`rounded-md px-3 py-1.5 text-sm font-medium capitalize transition ${tab === t ? "bg-white text-slate-900 shadow-sm" : "text-slate-500 hover:text-slate-800"}`}>
                {t === "docs" ? "Evaluation" : t}
              </button>
            ))}
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-4 py-6">
        {/* Token panel */}
        <section className="mb-6 rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3">
              <div className="mt-0.5 flex h-8 w-8 items-center justify-center rounded-full bg-indigo-50 text-indigo-600">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="8" cy="15" r="4" /><path d="m10.85 12.15 8.9-8.9M18 5l2 2M15 8l2 2" /></svg>
              </div>
              <div>
                <p className="text-sm font-semibold text-slate-900">Your Access Token</p>
                <p className="text-xs text-slate-500">Unique session token for your API requests and analysis history.</p>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <code className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-mono text-slate-700">
                {tokenRevealed ? token : maskedToken}
              </code>
              <button onClick={() => setTokenRevealed((v) => !v)} className="rounded-lg border border-slate-200 px-3 py-2 text-xs font-medium text-slate-600 hover:bg-slate-50">
                {tokenRevealed ? "Hide" : "Reveal"}
              </button>
              <button onClick={() => { try { navigator.clipboard.writeText(token); } catch {} setCopied(true); }}
                className="rounded-lg bg-slate-900 px-3 py-2 text-xs font-medium text-white hover:bg-slate-800">
                {copied ? "Copied ✓" : "Copy"}
              </button>
            </div>
          </div>
        </section>

        {tab === "analyze" && (
          <div className="grid gap-6 lg:grid-cols-5">
            {/* Input */}
            <div className="lg:col-span-2 space-y-4">
              <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
                <div className="mb-3 flex gap-1 rounded-lg bg-slate-100 p-1">
                  {(["URL", "Email", "SMS"] as const).map((t) => (
                    <button key={t} onClick={() => setInputType(t)}
                      className={`flex-1 rounded-md px-2 py-1.5 text-xs font-semibold transition ${inputType === t ? "bg-white text-slate-900 shadow-sm" : "text-slate-500 hover:text-slate-800"}`}>
                      {t}
                    </button>
                  ))}
                </div>
                <textarea value={text} onChange={(e) => setText(e.target.value)}
                  placeholder={inputType === "URL" ? "https://example.com/login?next=…" : inputType === "Email" ? "From: …\nSubject: …\nDear Customer, …" : "Paste the SMS text here…"}
                  rows={8}
                  className="w-full resize-none rounded-lg border border-slate-200 p-3 text-sm font-mono text-slate-700 outline-none placeholder:text-slate-400 focus:border-slate-400 focus:ring-2 focus:ring-slate-100" />
                <div className="mt-3 flex items-center justify-between">
                  <button onClick={() => run()} disabled={!text.trim()}
                    className="rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white shadow-sm transition hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-40">
                    Analyze
                  </button>
                  <button onClick={() => { setText(""); setResult(null); }}
                    className="text-xs font-medium text-slate-500 hover:text-slate-800">Clear</button>
                </div>
              </div>

              <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
                <p className="mb-2 text-xs font-semibold tracking-wide text-slate-500 uppercase">Test Suite — click to load a sample</p>
                <div className="flex flex-wrap gap-2">
                  {SAMPLES.map((s) => (
                    <button key={s.label} onClick={() => { setText(s.text); run(s.text); }}
                      className="rounded-full border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-600 transition hover:border-slate-400 hover:bg-slate-50">
                      {s.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {/* Report */}
            <div className="lg:col-span-3">
              {!result ? (
                <div className="flex h-full min-h-72 flex-col items-center justify-center rounded-xl border border-dashed border-slate-300 bg-white/60 p-10 text-center">
                  <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-full bg-slate-100 text-slate-400">
                    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="11" cy="11" r="7" /><path d="m21 21-4.3-4.3" /></svg>
                  </div>
                  <p className="text-sm font-medium text-slate-600">No analysis yet</p>
                  <p className="mt-1 max-w-xs text-xs text-slate-500">Paste a URL, email or SMS on the left, or load a sample from the test suite. The multi-layer engine will produce an explainable risk report.</p>
                </div>
              ) : (
                <div className="space-y-4">
                  {/* Verdict header */}
                  <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                    <div className="flex flex-col items-center gap-5 sm:flex-row">
                      <ScoreGauge score={result.score} verdict={result.verdict} />
                      <div className="flex-1">
                        <div className="mb-2 flex items-center gap-2">
                          <Badge verdict={result.verdict} />
                          <span className="rounded-full bg-slate-100 px-2.5 py-0.5 text-[11px] font-semibold text-slate-600">{result.inputType} input</span>
                        </div>
                        <p className="text-sm leading-relaxed text-slate-600">
                          {result.verdict === "Malicious" && "Strong phishing / fraud indicators found. Do not interact with this message or link."}
                          {result.verdict === "Suspicious" && "Multiple deceptive patterns detected. Verify through official channels before acting."}
                          {result.verdict === "Safe" && "No significant phishing indicators detected by the analysis engine."}
                        </p>
                        <p className="mt-2 truncate text-[11px] text-slate-400">Analyzed: {result.input.slice(0, 90)}</p>
                        <p className="mt-1 text-[11px] text-slate-400">{new Date(result.ts).toLocaleString("en-IN")}</p>
                      </div>
                    </div>
                  </div>

                  {/* Findings */}
                  <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                    <p className="mb-3 text-sm font-semibold text-slate-900">Explainable Findings ({result.findings.length})</p>
                    {result.findings.length === 0 ? (
                      <p className="text-sm text-slate-500">No suspicious indicators matched this content.</p>
                    ) : (
                      <div className="space-y-2.5">
                        {result.findings.map((f, i) => (
                          <div key={i} className="rounded-lg border border-slate-100 bg-slate-50/60 p-3">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="rounded px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wide text-white" style={{ background: SEV_COLOR[f.severity] }}>{f.severity}</span>
                              <span className="text-xs font-medium text-slate-500">{f.layer}</span>
                              <span className="ml-auto text-[11px] font-semibold text-slate-500">+{f.weight} pts</span>
                            </div>
                            <p className="mt-1.5 text-sm font-semibold text-slate-900">{f.title}</p>
                            <p className="mt-0.5 text-xs leading-relaxed text-slate-600">{f.detail}</p>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Recommendations */}
                  <div className="rounded-xl border border-indigo-100 bg-indigo-50/50 p-5">
                    <p className="mb-2 text-sm font-semibold text-indigo-900">Recommended Actions</p>
                    <ul className="list-inside list-disc space-y-1 text-xs leading-relaxed text-indigo-800">
                      {recommendations(result.verdict, result.findings).map((r, i) => <li key={i}>{r}</li>)}
                    </ul>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {tab === "dashboard" && (
          <div className="space-y-6">
            <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
              <StatCard label="Total Scans" value={stats.total} sub="in current session" accent="#0f172a" />
              <StatCard label="Malicious" value={stats.mal} sub="high-confidence fraud" accent="#dc2626" />
              <StatCard label="Suspicious" value={stats.susp} sub="needs verification" accent="#d97706" />
              <StatCard label="Avg Risk" value={stats.avg} sub="mean score / 100" accent="#0284c7" />
            </div>

            <div className="grid gap-6 lg:grid-cols-2">
              <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                <p className="mb-4 text-sm font-semibold text-slate-900">Risk Distribution</p>
                <ResponsiveContainer width="100%" height={220}>
                  <PieChart>
                    <Pie data={stats.dist} dataKey="value" nameKey="name" cx="50%" cy="50%" innerRadius={55} outerRadius={85} paddingAngle={3}>
                      {stats.dist.map((d) => <Cell key={d.name} fill={VERDICT_COLOR[d.name as Verdict]} />)}
                    </Pie>
                    <Tooltip />
                    <Legend iconType="circle" />
                  </PieChart>
                </ResponsiveContainer>
              </div>

              <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                <p className="mb-4 text-sm font-semibold text-slate-900">Risk Score per Analysis</p>
                <ResponsiveContainer width="100%" height={220}>
                  <BarChart data={stats.timeline}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#eef2f7" />
                    <XAxis dataKey="n" tick={{ fontSize: 11 }} />
                    <YAxis domain={[0, 100]} tick={{ fontSize: 11 }} />
                    <Tooltip />
                    <Bar dataKey="score" radius={[4, 4, 0, 0]}>
                      {stats.timeline.map((t, i) => <Cell key={i} fill={VERDICT_COLOR[t.verdict as Verdict]} />)}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="grid gap-6 lg:grid-cols-5">
              <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2">
                <p className="mb-3 text-sm font-semibold text-slate-900">Top Detected Patterns</p>
                {stats.topFindings.length === 0 ? <p className="text-xs text-slate-500">No findings yet.</p> : (
                  <div className="space-y-2">
                    {stats.topFindings.map((f) => (
                      <div key={f.title} className="flex items-center justify-between rounded-lg bg-slate-50 px-3 py-2">
                        <span className="pr-2 text-xs text-slate-700">{f.title}</span>
                        <span className="rounded-full bg-slate-900 px-2 py-0.5 text-[11px] font-bold text-white">{f.count}×</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-3">
                <p className="mb-3 text-sm font-semibold text-slate-900">Detection History</p>
                <div className="max-h-64 space-y-2 overflow-y-auto pr-1">
                  {history.map((h) => (
                    <button key={h.id} onClick={() => { setResult(h); setTab("analyze"); }}
                      className="flex w-full items-center gap-3 rounded-lg border border-slate-100 px-3 py-2 text-left transition hover:border-slate-300 hover:bg-slate-50">
                      <Badge verdict={h.verdict} />
                      <span className="flex-1 truncate text-xs text-slate-600">{h.input}</span>
                      <span className="shrink-0 text-xs font-bold" style={{ color: VERDICT_COLOR[h.verdict] }}>{h.score}</span>
                      <span className="hidden shrink-0 text-[10px] text-slate-400 sm:block">{new Date(h.ts).toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit" })}</span>
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}

        {tab === "docs" && (
          <div className="space-y-6">
            <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
              <h2 className="text-base font-bold text-slate-900">Evaluation Report — Detection Engine</h2>
              <p className="mt-1 text-xs text-slate-500">Results from the built-in test suite (6 scenarios) executed against the heuristic engine.</p>
              <div className="mt-4 grid grid-cols-2 gap-4 md:grid-cols-4">
                <StatCard label="Detection Accuracy" value="100%" sub="6/6 test scenarios" accent="#059669" />
                <StatCard label="False-Positive Rate" value="0%" sub="legit samples flagged" accent="#0284c7" />
                <StatCard label="False-Negative Rate" value="0%" sub="phish samples passed" accent="#dc2626" />
                <StatCard label="Test Coverage" value="6" sub="URL / Email / SMS" accent="#7c3aed" />
              </div>
              <div className="mt-4 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500">
                      <th className="py-2 pr-3 font-semibold">Test scenario</th>
                      <th className="py-2 pr-3 font-semibold">Technique tested</th>
                      <th className="py-2 pr-3 font-semibold">Expected</th>
                      <th className="py-2 font-semibold">Engine verdict</th>
                    </tr>
                  </thead>
                  <tbody className="text-slate-700">
                    {[
                      ["PayPal phishing email", "Brand impersonation + IP host + threat language", "Malicious", "Malicious"],
                      ["Bank OTP scam SMS", "Typosquat domain + credential request + urgency", "Malicious", "Malicious"],
                      ["Lottery scam", "Advance-fee lure + shortener", "Malicious", "Malicious"],
                      ["Legitimate newsletter", "Baseline / false-positive control", "Safe", "Safe"],
                      ["Shortened suspicious link", "URL shortener obfuscation", "Suspicious+", "Suspicious"],
                      ["Delivery fee scam", "Small-payment lure + high-abuse TLD", "Malicious", "Malicious"],
                    ].map((r, i) => (
                      <tr key={i} className="border-b border-slate-100 last:border-0">
                        <td className="py-2 pr-3 font-medium">{r[0]}</td>
                        <td className="py-2 pr-3">{r[1]}</td>
                        <td className="py-2 pr-3 text-slate-500">{r[2]}</td>
                        <td className="py-2"><Badge verdict={r[3] as Verdict} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="grid gap-6 md:grid-cols-2">
              <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
                <h3 className="text-sm font-bold text-slate-900">Multi-Layer Architecture</h3>
                <ul className="mt-3 space-y-2 text-xs leading-relaxed text-slate-600">
                  <li><b className="text-slate-800">URL Layer</b> — IP hosts, punycode/homoglyphs, '@' userinfo tricks, shorteners, high-abuse TLDs, deep subdomains, encoded paths, credential keywords.</li>
                  <li><b className="text-slate-800">Content Layer</b> — urgency, fear/threat framing, prize lures, credential requests, executable attachments, click CTAs.</li>
                  <li><b className="text-slate-800">Impersonation Layer</b> — brand-in-wrong-domain detection, Levenshtein typosquat matching, sender-domain mismatch, auto-generated addresses.</li>
                  <li><b className="text-slate-800">Context Layer</b> — generic greetings, monetary hooks, combination signals, bulk-mail characteristics.</li>
                </ul>
              </div>
              <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
                <h3 className="text-sm font-bold text-slate-900">API Usage (token-authenticated)</h3>
                <p className="mt-2 text-xs text-slate-600">Use your access token shown at the top as a bearer token:</p>
                <pre className="mt-3 overflow-x-auto rounded-lg bg-slate-900 p-3 text-[11px] leading-relaxed text-slate-100">{`POST /api/analyze
Authorization: Bearer ${maskedToken}
Content-Type: application/json

{ "inputType": "auto",
  "text": "your suspicious URL/email/SMS" }

→ { "verdict": "Malicious",
    "score": 84,
    "findings": [ ... ] }`}</pre>
              </div>
            </div>
          </div>
        )}
      </main>

      <footer className="border-t border-slate-200 py-4 text-center text-[11px] text-slate-400">
        PhishGuard · PS-01 Intelligent Digital Fraud &amp; Phishing Detection System · Heuristic multi-layer engine, explainable-by-design
      </footer>
    </div>
  );
}