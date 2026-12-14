import json
import os
import pandas as pd
import streamlit as st

from db import email_exists, fetch_emails, init_db, insert_email_record, save_vt_result
from detector import analyze_email
from gmail_client import (
    connect_new_account,
    fetch_message_ids,
    get_gmail_service,
    get_raw_message,
    list_connected_accounts,
)
from parser import parse_gmail_message
from virustotal import lookup_url_vt

st.set_page_config(
    page_title="Intelligent Phishing Email Detection & Threat Intelligence",
    layout="wide",
)
init_db()

st.sidebar.title("Navigation")
page = st.sidebar.radio(
    "Views",
    ["Overview", "All Emails", "Critical", "High", "Medium", "Low / Safe", "Investigate"],
)

st.sidebar.markdown("---")
st.sidebar.subheader("Gmail Accounts")
accounts = list_connected_accounts()
account_options = ["All Accounts"] + accounts
selected_account = st.sidebar.selectbox("Viewing emails for", account_options)

if st.sidebar.button("Connect Gmail account"):
    ok, info = connect_new_account()
    if ok:
        st.sidebar.success(f"Connected: {info}")
        st.rerun()
    else:
        st.sidebar.error(info)

if st.sidebar.button("Scan New Emails"):
    target_accounts = accounts if selected_account == "All Accounts" else [selected_account]
    if not target_accounts:
        st.sidebar.warning("Connect at least one Gmail account first.")
    else:
        added_count = 0
        for acc in target_accounts:
            try:
                service = get_gmail_service(acc)
                msg_ids = fetch_message_ids(service, max_results=50)
                for mid in msg_ids:
                    if email_exists(mid, acc):
                        continue
                    raw_msg = get_raw_message(service, mid)
                    parsed = parse_gmail_message(raw_msg)
                    analysis = analyze_email(parsed)
                    insert_email_record(
                        {
                            "gmail_msg_id": mid,
                            "account_email": acc,
                            "sender": parsed["sender"],
                            "subject": parsed["subject"],
                            "email_date": parsed["email_date"],
                            "has_attachment": parsed["has_attachment"],
                            "url_count": len(parsed["urls"]),
                            "suspicious_url_count": analysis["suspicious_url_count"],
                            "domains_json": json.dumps(parsed["domains"]),
                            "urls_json": json.dumps(parsed["urls"]),
                            "reasons_json": json.dumps(analysis["reasons"]),
                            "risk_score": analysis["risk_score"],
                            "risk_level": analysis["risk_level"],
                            "classification": analysis["classification"],
                        }
                    )
                    added_count += 1
            except Exception as exc:
                st.sidebar.error(f"Error scanning {acc}: {exc}")
        st.sidebar.success(f"Scan complete. New emails indexed: {added_count}")
        st.rerun()

st.sidebar.markdown("---")
vt_api_key = st.sidebar.text_input(
    "VirusTotal API Key",
    value=os.getenv("VT_API_KEY", ""),
    type="password",
)

rows = fetch_emails(account_filter=selected_account)
df = pd.DataFrame(rows)

if page == "Overview":
    st.title("Intelligent Phishing Email Detection & Threat Intelligence")

    total_urls = int(df["url_count"].sum()) if not df.empty else 0
    suspicious_urls = int(df["suspicious_url_count"].sum()) if not df.empty else 0
    attachments_count = int(df["has_attachment"].sum()) if not df.empty else 0

    unique_domains = set()
    if not df.empty:
        for d_json in df["domains_json"]:
            unique_domains.update(json.loads(d_json or "[]"))

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("URLs Detected", f"{total_urls:,}")
    c2.metric("Unique Domains", f"{len(unique_domains):,}")
    c3.metric("Suspicious URLs", f"{suspicious_urls:,}")
    c4.metric("Attachments", f"{attachments_count:,}")

    st.subheader("Top Risk Emails")
    if df.empty:
        st.info("No emails stored yet. Connect a Gmail account and click 'Scan New Emails'.")
    else:
        display_df = df[
            ["subject", "sender", "classification", "risk_score", "risk_level", "email_date", "account_email"]
        ].head(10)
        st.dataframe(display_df, use_container_width=True)

elif page in {"All Emails", "Critical", "High", "Medium", "Low / Safe"}:
    level_map = {
        "All Emails": None,
        "Critical": "Critical",
        "High": "High",
        "Medium": "Medium",
        "Low / Safe": "Low/Safe",
    }
    filtered = fetch_emails(account_filter=selected_account, risk_level=level_map[page])
    st.title(f"{page} Emails")
    if not filtered:
        st.info("No matching emails found for this view.")
    else:
        st.dataframe(
            pd.DataFrame(filtered)[
                ["subject", "sender", "classification", "risk_score", "risk_level", "url_count", "account_email"]
            ],
            use_container_width=True,
        )

elif page == "Investigate":
    st.title("Threat Intelligence Investigation (VirusTotal)")
    all_urls = []
    for r in rows:
        all_urls.extend(json.loads(r.get("urls_json") or "[]"))
    unique_urls = list(dict.fromkeys(all_urls))

    if not unique_urls:
        st.info("No URLs available from scanned emails.")
    else:
        chosen_url = st.selectbox("Select a URL to investigate", unique_urls)
        if st.button("Check on VirusTotal"):
            ok, result = lookup_url_vt(chosen_url, vt_api_key)
            if ok and isinstance(result, dict):
                save_vt_result(chosen_url, result)
                st.json(result)
            else:
                st.error(str(result))
