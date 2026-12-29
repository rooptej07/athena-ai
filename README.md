# ATHENA — Intelligent Digital Fraud & Phishing Detection

A deployable Streamlit hackathon MVP for preliminary URL, email and SMS risk screening.

## Features
- URL analysis: raw IP host, non-HTTPS, URL shorteners, suspicious keywords, excessive subdomains, punycode, and brand-like hostname indicators.
- Message analysis: OTP/password requests, urgency, account suspension threats, prize/payment scam patterns, sender mismatch heuristic, and embedded URL checks.
- Explainable 0–100 risk score with Safe / Suspicious / Malicious bands.
- SQLite scan history, dashboard, risk distribution, CSV export.
- Built-in illustrative evaluation cases with accuracy, false-positive rate and false-negative rate calculations.

## Run online in GitHub Codespaces
1. Create a GitHub repository and open it in Codespaces.
2. Add `app.py` and `requirements.txt`.
3. In the terminal run:
   ```bash
   pip install -r requirements.txt
   streamlit run app.py --server.address 0.0.0.0
   ```
4. Open the forwarded port 8501.

## Deploy
Push these files to GitHub. In Streamlit Community Cloud, create an app using the repository, branch `main`, and main file `app.py`.

## Important limitations
- This MVP uses transparent heuristics, not a trained ML model or live threat-intelligence feed.
- “Safe” means no configured indicators crossed the threshold; it is not a guarantee.
- Brand-term detection is heuristic and may produce false positives.
- Evaluation metrics in the app are calculated only on a tiny built-in demonstration set and must not be presented as real-world accuracy.
- For robust evaluation, test on a separate labelled dataset such as UCI PhiUSIIL for URLs and UCI SMS Spam Collection for messages.
- Do not submit real OTPs, passwords, private messages or confidential data.
- Submitted URLs are analysed as text and are never opened by the app.
