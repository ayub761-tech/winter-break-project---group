# Intelligent Phishing Email Detection and Threat Intelligence Analysis System

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-Dashboard-FF4B4B?logo=streamlit&logoColor=white)
![SQLite](https://img.shields.io/badge/Database-SQLite-003B57?logo=sqlite&logoColor=white)
![Gmail API](https://img.shields.io/badge/Gmail%20API-OAuth%202.0-EA4335?logo=gmail&logoColor=white)
![VirusTotal](https://img.shields.io/badge/Threat%20Intel-VirusTotal%20API-394EFF)

## 1. Project Overview

Email remains one of the primary entry vectors for credential theft, account takeover, and financial fraud. Attackers routinely impersonate banks, employers, and trusted service providers using urgent social-engineering prompts and obfuscated links (URL shorteners, raw IP hosts, look-alike punycode domains, and uncommon top-level domains). Because active mailboxes accumulate thousands of messages, manual inspection of every email and embedded link is slow, inconsistent, and error-prone.

The **Intelligent Phishing Email Detection and Threat Intelligence Analysis System** is a modular Python and Streamlit application designed to collect emails from one or more Gmail accounts via OAuth 2.0, parse headers, bodies, attachments, URLs, and registered domains, compute an explainable `0–100` risk score, store results locally in SQLite (`phishing.db`), and provide on-demand URL reputation lookups through the VirusTotal API.

Rather than relying on a black-box classifier without labelled ground-truth data, the system uses transparent, measurable lexical, structural, and content indicators so security analysts can immediately see **why** a message was flagged and prioritize high-risk threats first.

---

## 2. System Architecture & Data Pipeline

### Mermaid Architecture Diagram (Renders Natively on GitHub)

```mermaid
flowchart TD
    A[Connected Gmail Accounts<br/>Multi-Mailbox OAuth 2.0 Tokens] --> B[Gmail API Collector<br/>Scan New Emails & Skip Indexed IDs]
    B --> C[Email Parsing Module<br/>Headers, Plain/HTML Body, Attachments]
    C --> D[Feature Extraction<br/>URLs & Registered Domains via tldextract]
    D --> E[Indicator Analysis Engine<br/>Shorteners, Raw IPs, Punycode, Bad TLDs, Urgent Cues]
    E --> F[Risk Scoring Engine<br/>0–100 Score → Risk Level & Classification]
    F --> G[(SQLite Storage<br/>phishing.db)]
    G --> H[Streamlit Interactive Dashboard<br/>Overview, All Emails, Critical, High, Medium, Low/Safe]
    H --> I[Investigate Module<br/>On-Demand URL / Domain Selection]
    I --> J[VirusTotal Threat Intelligence API<br/>Multi-Engine Reputation Verdict]
    J --> K[Security Analyst / User<br/>Prioritized Triage & Verification]

```

### End-to-End Execution Flow

```text
+-----------------------+     OAuth 2.0     +-------------------------+
|  Gmail Mailboxes      | ----------------> |  Gmail API Collector    |
|  (Multi-Account)      |                   |  (gmail_client.py)      |
+-----------------------+                   +-------------------------+
                                                         |
                                                         v
+-----------------------+                   +-------------------------+
|  SQLite Database      | <---------------- |  Email Parser & URL     |
|  (phishing.db)        |   Store Records   |  Extractor (parser.py)  |
+-----------------------+                   +-------------------------+
            |                                            |
            v                                            v
+-----------------------+                   +-------------------------+
|  Streamlit Web UI     | <---------------- |  Indicator & Risk       |
|  (localhost:8501)     |   Score & Label   |  Engine (detector.py)   |
+-----------------------+                   +-------------------------+
            |
            v  (On-Demand Lookup)
+-----------------------+
|  VirusTotal API v3    |
|  (virustotal.py)      |
+-----------------------+

```

---

## 3. Core Modules & Responsibilities

| Module | File | Key Responsibilities |
| --- | --- | --- |
| **Gmail Integration** | `gmail_client.py` | Authenticates multiple Gmail accounts via OAuth 2.0 (`credentials.json` + per-account token files in `tokens/`), fetches new message IDs, and avoids re-scanning stored messages without handling user passwords. |
| **Email Parser** | `parser.py` | Extracts `From`, `Subject`, and `Date` headers, decodes plain-text and HTML MIME payloads, flags attachment presence, and extracts full URLs along with registered domains. |
| **Phishing Detector** | `detector.py` | Evaluates URL shorteners, raw IP hosts, punycode (`xn--`) domains, unusual TLDs, urgent/account-verification wording, attachment flags, and high link density to compute a `0–100` risk score. |
| **Database Layer** | `db.py` | Manages `phishing.db` (SQLite) for persistent storage of emails, extracted URLs, registered domains, risk classifications, account mappings, and cached VirusTotal lookup statistics. |
| **Threat Intelligence** | `virustotal.py` | Queries the VirusTotal API v3 on demand for analyst-selected URLs on the `Investigate` page to stay within public API rate limits. |
| **Streamlit Dashboard** | `app.py` | Serves the web interface at `http://localhost:8501` with sidebar navigation (`Overview`, `All Emails`, `Critical`, `High`, `Medium`, `Low / Safe`, `Investigate`), account selector, summary cards, and `Top Risk Emails` table. |

---

## 4. Risk Scoring & Classification Model

Each incoming email starts at `0` and accumulates weighted points up to a maximum of `100` based on observable phishing indicators:

```text
Score Range   | Risk Level | Classification | Recommended Action
--------------+------------+----------------+-------------------------------------------
80 – 100      | Critical   | Phishing       | Immediate analyst review & VirusTotal check
60 – 79       | High       | Phishing       | High-priority inspection before interaction
35 – 59       | Medium     | Suspicious     | Verify sender domain & tracking links
0  – 34       | Low/Safe   | Safe           | Standard mailbox handling

```

### Indicator Signals Evaluated

* **URL Obfuscation:** Known URL shorteners (`bit.ly`, `tinyurl.com`, `t.co`, `rb.gy`, etc.), raw IPv4/IPv6 hosts in URLs, and internationalized punycode domains (`xn--`).
* **Domain & TLD Anomalies:** Uncommon or high-abuse top-level domains (`.xyz`, `.top`, `.click`, `.zip`, `.mov`, `.work`, `.support`, etc.).
* **Social Engineering Cues:** Urgent or threatening phrases (`URGENT`, `account suspended`, `verify your account`, `update your bank account details`, `work from home job offer`).
* **Structural & Sender Signals:** Presence of attachments, high link density (`>= 8` URLs in one message), and banking display names paired with mismatched domains.

---

## 5. Experimental Setup & Recorded Dashboard Results

### Environment Specifications

* **Host Hardware:** Apple MacBook Air with Apple M2 chip (ARM64)
* **Virtualization & Guest OS:** UTM Virtual Machine running Kali Linux (ARM64)
* **Runtime & Stack:** Python 3 (`venv`), Streamlit, Pandas, Altair, SQLite (`phishing.db`), Mozilla Firefox

### Recorded Session Comparison (2 November 2026)

| Dashboard Metric | Session A (1:58 PM — All Accounts) | Session B (2:40 PM — Single Account) | Description |
| --- | --- | --- | --- |
| **URLs Detected** | `17,614` | `17,871` | Total URLs extracted across scanned emails |
| **Emails Containing URLs** | `1,885` | `1,897` | Messages containing at least one hyperlink |
| **Unique Domains** | `111` | `108` | Distinct registered domains extracted |
| **Suspicious URLs** | `2,316` | `2,383` | Links flagged for shorteners, IP hosts, punycode, or unusual TLDs |
| **Emails with Attachments** | `19` | `19` | Messages carrying one or more attachments |
| **Highest Risk Score** | `94 / 100 (Critical)` | `94 / 100 (Critical)` | Top-ranked phishing email (`URGENT: account suspended - verify your account`) |

### Visual Breakdown of Recorded Metrics

#### A. URL Composition (Session A — All Accounts: 17,614 Total URLs)

```mermaid
pie showData
    title Session A URL Analysis Breakdown (17,614 Total URLs)
    "Standard / Non-Flagged URLs (86.85%)" : 15298
    "Suspicious URLs Flagged (13.15%)" : 2316

```

#### B. Risk Score Distribution Across Top 10 Flagged Emails (Session A)

```mermaid
xychart-beta
    title "Top 10 Risk Emails — Risk Score Comparison (Out of 100)"
    x-axis ["#1 Urgent Suspend", "#2 (No Subject)", "#3 Bank Update", "#4 Tax Fraud Alert", "#5 HDFC SKY", "#6 Free Demat", "#7 Jio IPO", "#8 Upcoming IPOs", "#9 WFH Job Offer", "#10 A/c Update"]
    y-axis "Risk Score (0-100)" 0 --> 100
    bar [94, 70, 65, 58, 56, 56, 51, 51, 43, 36]

```

#### C. Top 10 Risk Emails Recorded in Session A

| Rank | Subject | Sender | Classification | Risk Score | Risk Level |
| --- | --- | --- | --- | --- | --- |
| 1 | `URGENT: account suspended - verify your account` | AYUB | **PHISHING** | `94/100` | **CRITICAL** |
| 2 | `(no subject)` | Bhanuprakash Kota | **PHISHING** | `70/100` | **HIGH** |
| 3 | `Subject: Action required: update your bank account details` | Kota Kota | **PHISHING** | `65/100` | **HIGH** |
| 4 | `Tax Season Alert: Stay Safe from Tax Fraud` | HDFC Bank | **SUSPICIOUS** | `58/100` | **MEDIUM** |
| 5 | `Celebrate Financial Freedom with HDFC SKY!` | HDFC Bank | **SUSPICIOUS** | `56/100` | **MEDIUM** |
| 6 | `Why Open a FREE Demat Account on HDFC SKY?` | HDFC Bank | **SUSPICIOUS** | `56/100` | **MEDIUM** |
| 7 | `Jio Platforms IPO is now open` | HDFC Bank | **SUSPICIOUS** | `51/100` | **MEDIUM** |
| 8 | `Get ready for upcoming IPOS` | HDFC Bank | **SUSPICIOUS** | `51/100` | **MEDIUM** |
| 9 | `Subject: Work from home job offer` | Kota Kota | **SUSPICIOUS** | `43/100` | **MEDIUM** |
| 10 | `View: Account update for your HDFC Bank A/c` | HDFC Bank InstaAlerts | **SUSPICIOUS** | `36/100` | **MEDIUM** |

---

## 6. Key Observations, Limitations & Future Scope

### Analytical Observations

* **Consistent Detection Ratio:** Roughly `13.15%` (`2,316 / 17,614`) in Session A and `13.33%` (`2,383 / 17,871`) in Session B were flagged as suspicious URLs, demonstrating stable rule behavior across account filters.
* **Domain Concentration:** An average of `~9.3` URLs appeared per email containing links, yet only `111` unique registered domains were present—showing heavy URL repetition from recurring senders and marketing mailers.
* **Bulk Marketing False Positives:** Legitimate promotional emails (such as HDFC Bank IPO and Demat campaigns) scored between `36` and `58` (`Medium / Suspicious`) due to high tracking-link counts and alert-style wording.

### Current Limitations

* Evaluates live mailbox streams without a pre-labelled ground-truth dataset, so formal precision, recall, and F1 metrics are not yet benchmarked.
* Relies on rule-based indicator weights rather than a supervised ML classifier.
* Does not yet inspect `SPF`, `DKIM`, and `DMARC` authentication headers or execute attachments in an isolated sandbox.

### Planned Enhancements

1. **Supervised ML Classifier:** Train and evaluate a classifier on a verified labelled phishing corpus to complement heuristic scoring.
2. **Email Authentication Checks:** Parse `Authentication-Results` headers (`SPF`, `DKIM`, `DMARC`) and sender domain reputation.
3. **Trusted-Domain Allowlisting:** Add configurable allowlists and tuned weights to reduce `Medium` false positives on verified bank and newsletter domains.
4. **Automated Response & Multi-Provider Support:** Extend support to IMAP/Outlook mailboxes, attachment sandboxing, and automated quarantine/labelling for `Critical` messages.

---

## 7. Installation & Quick Start

```bash
# 1. Clone the repository
git clone [https://github.com/ayub761-tech/winter-break-project---group.git](https://github.com/ayub761-tech/winter-break-project---group.git)
cd winter-break-project---group

# 2. Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Add your Google Cloud OAuth 2.0 client file as credentials.json in the project root
# (Optional) Export your VirusTotal API key
export VT_API_KEY="your_virustotal_api_key"

# 5. Launch the Streamlit dashboard
streamlit run app.py

```

---

## 8. Project Team & Academic Affiliation

* **Cheruvu Ayub Basha** (`2023BCSE07AED390`) — [GitHub](https://www.google.com/search?q=https://github.com/ayub761-tech) | [LinkedIn](https://www.google.com/search?q=https://www.linkedin.com/in/cheruvu-ayub-basha-7465a943b/)
* **Bhuma Karthikeya Sastha** (`2023BCSE07AED611`)
* **Project Guide:** Swetha
* **Department:** Department of Computer Science and Engineering, Alliance School of Advanced Computing, Alliance University, Bangalore (December 2026)

