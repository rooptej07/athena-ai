import streamlit as st
import re
import sqlite3
import json
import csv
import io
import ipaddress
from urllib.parse import urlparse, unquote
from datetime import datetime, timezone
from collections import Counter
import pandas as pd
import plotly.express as px

st.set_page_config(page_title="ATHENA | Digital Threat Intelligence", page_icon="🛡️", layout="wide")

DB_PATH = "athena_scans.db"
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly"
}
SUSPICIOUS_TLDS = {".top", ".xyz", ".click", ".loan", ".work", ".gq", ".tk", ".ml", ".cf"}
URL_KEYWORDS = {
    "login": 8, "verify": 10, "verification": 10, "secure": 5,
    "account": 5, "update": 7, "password": 10, "wallet": 8,
    "banking": 8, "payment": 6, "confirm": 7, "signin": 8,
    "reset": 7, "unlock": 8, "claim": 7, "bonus": 6
}
BRAND_TERMS = [
    "paypal", "google", "microsoft", "apple", "amazon", "netflix",
    "sbi", "hdfc", "icici", "axisbank", "paytm", "phonepe", "gpay",
    "instagram", "facebook", "whatsapp"
]
SHORTENER_NOTE = "URL shortener hides the final destination; inspect the destination independently."

def init_db():
    with sqlite3.connect(DB_PATH) as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                input_type TEXT NOT NULL,
                input_preview TEXT NOT NULL,
                score INTEGER NOT NULL,
                category TEXT NOT NULL,
                reasons TEXT NOT NULL
            )
        """)
        con.commit()

def normalize_url(raw):
    value = raw.strip().strip("<>\"'()[]{}.,;")
    if not value:
        return None
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "http://" + value
    try:
        p = urlparse(value)
        host = (p.hostname or "").lower().rstrip(".")
        if not host:
            return None
        return p, host, value
    except Exception:
        return None

def analyse_url(raw):
    parsed = normalize_url(raw)
    if not parsed:
        return {"score": 0, "reasons": ["Input could not be parsed as a URL."], "valid": False, "url": raw}
    p, host, normalized = parsed
    reasons, score = [], 0
    def add(points, message):
        nonlocal score
        score += points
        reasons.append(message)

    try:
        ipaddress.ip_address(host)
        add(35, "The URL uses a raw IP address instead of a recognisable domain.")
    except ValueError:
        pass

    if p.scheme != "https":
        add(8, "The URL does not use HTTPS. This alone does not prove fraud.")
    if "@" in p.netloc:
        add(22, "The URL contains an @ symbol, which can obscure the actual destination.")
    if len(host) > 45:
        add(8, "The hostname is unusually long.")
    labels = host.split(".")
    if len(labels) >= 5:
        add(12, "The hostname contains many subdomain levels.")
    if host in URL_SHORTENERS or any(host.endswith("." + s) for s in URL_SHORTENERS):
        add(18, SHORTENER_NOTE)
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        add(12, "The domain uses a TLD sometimes seen in abuse; TLD alone is not proof.")
    decoded = unquote(normalized).lower()
    hits = [k for k in URL_KEYWORDS if k in decoded]
    if hits:
        add(min(24, 5 + 4 * len(hits)), "Suspicious URL terms detected: " + ", ".join(hits[:6]) + ".")
    if re.search(r"%[0-9a-fA-F]{2}", normalized):
        add(5, "URL contains percent-encoded characters; inspect for obfuscation.")
    if host.count("-") >= 3:
        add(8, "Hostname contains multiple hyphens, which can be used in deceptive domains.")
    if re.search(r"xn--", host):
        add(18, "Internationalized/punycode hostname detected; check for lookalike characters.")

    brand_hits = [b for b in BRAND_TERMS if b in host]
    if brand_hits:
        # A brand appearing in a hostname is not automatically impersonation.
        registrable_like = ".".join(labels[-2:]) if len(labels) >= 2 else host
        if not any(host == b + ".com" or host == b + ".co.in" for b in brand_hits):
            add(18, "Brand-like term in hostname (" + ", ".join(brand_hits[:3]) + "); verify the registered domain.")
    score = min(100, score)
    return {"score": score, "reasons": reasons or ["No configured high-risk URL indicators were detected. This is not proof the URL is safe."],
            "valid": True, "url": normalized, "host": host}

MESSAGE_RULES = [
    (r"\b(share|send|tell|provide|enter)\b.{0,35}\b(otp|one[- ]time password|pin|cvv|password)\b", 38, "Requests an OTP, PIN, CVV or password."),
    (r"\b(account|card|bank|wallet)\b.{0,45}\b(blocked|suspended|disabled|closed|frozen)\b", 20, "Uses an account suspension or blocking threat."),
    (r"\b(urgent|immediately|act now|within \d+ hours|last warning|expires today)\b", 12, "Uses urgency or time pressure."),
    (r"\b(prize|lottery|winner|won|reward|gift|claim your)\b", 14, "Contains prize, lottery or reward language."),
    (r"\b(processing fee|registration fee|pay.*to claim|send money|transfer now)\b", 20, "Requests payment or a fee to receive a benefit."),
    (r"\b(verify|confirm|update|unlock).{0,35}\b(account|identity|details|password)\b", 14, "Requests sensitive account or identity verification."),
    (r"\b(kyc|upi|refund|cashback|electricity bill)\b", 6, "Contains a financial-service term that merits context checking.")
]

def extract_urls(text):
    found = re.findall(r'(?i)\b(?:https?://|www\.)[^\s<>"\']+', text or "")
    # Also capture common bare domains.
    found += re.findall(r'(?i)(?<![@\w])(?:[a-z0-9-]+\.)+(?:com|in|net|org|co|xyz|top|info)(?:/[^\s<>"\']*)?', text or "")
    out = []
    for u in found:
        u = u.rstrip(".,;:!?)\"]}")
        if u not in out:
            out.append(u)
    return out[:10]

def analyse_message(message, sender=""):
    reasons, score = [], 0
    text = (message or "").lower()
    for pattern, points, explanation in MESSAGE_RULES:
        if re.search(pattern, text, re.I):
            score += points
            reasons.append(explanation)
    if re.search(r"\b(click here|tap here|open this link)\b", text):
        score += 8
        reasons.append("Encourages the recipient to click an unspecified link.")
    if re.search(r"\b(otp|cvv|pin|password)\b", text) and re.search(r"\b(share|send|reply|provide|enter)\b", text):
        score += 10
        reasons.append("Sensitive authentication information is paired with an action request.")
    if sender.strip():
        s = sender.lower()
        if any(b in s for b in BRAND_TERMS) and re.search(r"@(?:gmail|yahoo|outlook|hotmail)\.", s):
            score += 20
            reasons.append("Sender uses a free-mail domain while appearing to represent a known brand.")
    links = extract_urls(message)
    link_results = [analyse_url(u) for u in links]
    for lr in link_results:
        if lr["score"] >= 18:
            score += min(20, lr["score"] // 3)
            reasons.append("An embedded URL has suspicious indicators: " + lr.get("host", lr["url"]))
    score = min(100, score)
    return {"score": score, "reasons": reasons or ["No configured scam patterns were detected. This is not proof the message is legitimate."],
            "links": link_results}

def classify(score):
    if score >= 70:
        return "Malicious"
    if score >= 30:
        return "Suspicious"
    return "Safe"

def save_scan(kind, raw, result):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    preview = re.sub(r"\s+", " ", raw)[:180]
    with sqlite3.connect(DB_PATH) as con:
        con.execute("INSERT INTO scans(timestamp,input_type,input_preview,score,category,reasons) VALUES(?,?,?,?,?,?)",
                    (now, kind, preview, int(result["score"]), classify(result["score"]), json.dumps(result["reasons"])))
        con.commit()

def load_scans():
    with sqlite3.connect(DB_PATH) as con:
        return pd.read_sql_query("SELECT * FROM scans ORDER BY id DESC", con)

def render_result(result, kind):
    score = int(result["score"])
    category = classify(score)
    color = {"Safe": "green", "Suspicious": "orange", "Malicious": "red"}[category]
    c1, c2, c3 = st.columns(3)
    c1.metric("Risk score", f"{score}/100")
    c2.metric("Classification", category)
    c3.metric("Indicators", len(result["reasons"]))
    st.progress(score / 100)
    if category == "Malicious":
        st.error("High-risk indicators detected. Do not interact with this content.")
    elif category == "Suspicious":
        st.warning("Potentially risky indicators detected. Verify independently.")
    else:
        st.success("Few configured risk indicators detected. This is not a safety guarantee.")
    st.subheader("Why ATHENA flagged this")
    for reason in result["reasons"]:
        st.write("• " + reason)
    if result.get("links"):
        st.subheader("Embedded URL analysis")
        for item in result["links"]:
            st.write(f"**{item.get('url','')}** — {item['score']}/100 ({classify(item['score'])})")
            for r in item["reasons"]:
                st.caption("• " + r)

init_db()

st.markdown("""
<style>
.main {background: #0b1220;}
.block-container {padding-top: 1.6rem; max-width: 1450px;}
.athena-title {font-size: 2.5rem; font-weight: 800; letter-spacing: .12em; color: #e8f2ff;}
.athena-sub {color: #8ea6c5; margin-top: -12px;}
div[data-testid="stMetric"] {background: #111d30; border: 1px solid #263b57; padding: 14px; border-radius: 14px;}
</style>
""", unsafe_allow_html=True)

with st.sidebar:
    st.markdown("## 🛡️ ATHENA")
    st.caption("Digital Threat Intelligence")
    page = st.radio("Navigation", ["Threat Scanner", "Security Dashboard", "Scan History", "Evaluation"])
    st.divider()
    st.caption("ATHENA provides preliminary risk assessments, not a guarantee of safety.")

if page == "Threat Scanner":
    st.markdown('<div class="athena-title">ATHENA</div><div class="athena-sub">Intelligent Digital Fraud & Phishing Detection</div>', unsafe_allow_html=True)
    st.divider()
    mode = st.radio("Choose input type", ["URL", "Email / SMS"], horizontal=True)
    if mode == "URL":
        raw = st.text_input("Enter a URL", placeholder="https://example.com/login")
        if st.button("Analyse URL", type="primary", use_container_width=True):
            if not raw.strip():
                st.warning("Enter a URL to analyse.")
            else:
                result = analyse_url(raw)
                save_scan("URL", raw, result)
                render_result(result, "URL")
    else:
        raw = st.text_area("Paste an email or text message", height=190, placeholder="Paste suspicious email or SMS text here...")
        sender = st.text_input("Sender address / name (optional)", placeholder="alerts@example.com")
        if st.button("Analyse Message", type="primary", use_container_width=True):
            if not raw.strip():
                st.warning("Paste a message to analyse.")
            else:
                result = analyse_message(raw, sender)
                save_scan("Email/SMS", raw, result)
                render_result(result, "Email/SMS")
    st.info("Privacy note: ATHENA stores a shortened input preview and the analysis result in its local SQLite database. Do not submit real OTPs, passwords or confidential messages.")

elif page == "Security Dashboard":
    st.title("Security Dashboard")
    df = load_scans()
    if df.empty:
        st.info("No scans yet. Run a URL or message analysis to populate the dashboard.")
    else:
        total = len(df)
        counts = df["category"].value_counts()
        a,b,c,d = st.columns(4)
        a.metric("Total scans", total)
        b.metric("Safe", int(counts.get("Safe", 0)))
        c.metric("Suspicious", int(counts.get("Suspicious", 0)))
        d.metric("Malicious", int(counts.get("Malicious", 0)))
        left, right = st.columns(2)
        with left:
            fig = px.pie(df, names="category", title="Risk distribution", hole=.48,
                         color="category", color_discrete_map={"Safe":"#22c55e","Suspicious":"#f59e0b","Malicious":"#ef4444"})
            st.plotly_chart(fig, use_container_width=True)
        with right:
            daily = df.copy()
            daily["day"] = pd.to_datetime(daily["timestamp"], errors="coerce").dt.date
            daily = daily.groupby("day").size().reset_index(name="scans")
            fig2 = px.bar(daily, x="day", y="scans", title="Daily scan activity")
            st.plotly_chart(fig2, use_container_width=True)
        st.subheader("Recent activity")
        st.dataframe(df[["timestamp","input_type","input_preview","score","category"]].head(20), use_container_width=True, hide_index=True)

elif page == "Scan History":
    st.title("Scan History")
    df = load_scans()
    if df.empty:
        st.info("No scan history available.")
    else:
        category_filter = st.multiselect("Filter classification", ["Safe","Suspicious","Malicious"], default=["Safe","Suspicious","Malicious"])
        filtered = df[df["category"].isin(category_filter)]
        st.dataframe(filtered[["id","timestamp","input_type","input_preview","score","category"]], use_container_width=True, hide_index=True)
        csv_bytes = filtered.to_csv(index=False).encode("utf-8")
        st.download_button("Download history as CSV", csv_bytes, "athena_scan_history.csv", "text/csv")
        selected = st.number_input("Enter scan ID to inspect reasons", min_value=1, max_value=int(df["id"].max()), step=1)
        row = df[df["id"] == selected]
        if not row.empty:
            st.write("**Input:**", row.iloc[0]["input_preview"])
            for reason in json.loads(row.iloc[0]["reasons"]):
                st.write("• " + reason)
        if st.button("Clear all scan history"):
            with sqlite3.connect(DB_PATH) as con:
                con.execute("DELETE FROM scans")
                con.commit()
            st.success("History cleared. Refresh the page to update the table.")

elif page == "Evaluation":
    st.title("Detection Evaluation")
    st.write("Run the built-in labelled demonstration cases to calculate metrics for the current rule-based detector. These are small test cases, not a representative real-world benchmark.")
    cases = [
        ("URL", "http://192.0.2.10/login", 1),
        ("URL", "https://example.com/about", 0),
        ("MSG", "Your account is blocked. Share your OTP immediately.", 1),
        ("MSG", "Meeting moved to 3 PM. Please review the agenda.", 0),
        ("MSG", "Congratulations you won a prize. Pay processing fee to claim.", 1),
        ("URL", "https://www.wikipedia.org/", 0),
        ("MSG", "Please send your password and PIN now to unlock your bank account.", 1),
        ("MSG", "Your parcel delivery is scheduled for tomorrow.", 0),
    ]
    rows = []
    for kind, sample, actual in cases:
        r = analyse_url(sample) if kind == "URL" else analyse_message(sample)
        pred = 1 if r["score"] >= 30 else 0
        rows.append({"Input type":kind, "Sample":sample, "Actual threat":actual, "Predicted threat":pred, "Score":r["score"]})
    results = pd.DataFrame(rows)
    tp = int(((results["Actual threat"] == 1) & (results["Predicted threat"] == 1)).sum())
    tn = int(((results["Actual threat"] == 0) & (results["Predicted threat"] == 0)).sum())
    fp = int(((results["Actual threat"] == 0) & (results["Predicted threat"] == 1)).sum())
    fn = int(((results["Actual threat"] == 1) & (results["Predicted threat"] == 0)).sum())
    total = len(results)
    accuracy = (tp + tn) / total if total else 0
    fpr = fp / (fp + tn) if fp + tn else 0
    fnr = fn / (fn + tp) if fn + tp else 0
    x1,x2,x3 = st.columns(3)
    x1.metric("Accuracy", f"{accuracy:.1%}")
    x2.metric("False-positive rate", f"{fpr:.1%}")
    x3.metric("False-negative rate", f"{fnr:.1%}")
    st.dataframe(results, use_container_width=True, hide_index=True)
    st.caption(f"Confusion counts: TP={tp}, TN={tn}, FP={fp}, FN={fn}. Results are only for these {total} built-in illustrative cases. Use an independent labelled dataset for meaningful evaluation.")

st.divider()
st.caption("ATHENA • Explainable digital threat screening • Rule-based MVP • Verify suspicious content through trusted channels.")
