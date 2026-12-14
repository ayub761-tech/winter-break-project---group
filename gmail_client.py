from pathlib import Path
from typing import List, Tuple
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build

SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]
TOKENS_DIR = Path("tokens")
CREDENTIALS_FILE = Path("credentials.json")


def list_connected_accounts() -> List[str]:
    TOKENS_DIR.mkdir(exist_ok=True)
    accounts = []
    for token_path in sorted(TOKENS_DIR.glob("token_*.json")):
        email = token_path.stem.replace("token_", "", 1).replace("_at_", "@")
        accounts.append(email)
    return accounts


def connect_new_account() -> Tuple[bool, str]:
    if not CREDENTIALS_FILE.exists():
        return False, "Missing credentials.json in the project root."

    TOKENS_DIR.mkdir(exist_ok=True)
    flow = InstalledAppFlow.from_client_secrets_file(str(CREDENTIALS_FILE), SCOPES)
    creds = flow.run_local_server(port=0)

    service = build("gmail", "v1", credentials=creds)
    profile = service.users().getProfile(userId="me").execute()
    email_address = profile.get("emailAddress", "unknown_account")

    safe_name = email_address.replace("@", "_at_")
    token_path = TOKENS_DIR / f"token_{safe_name}.json"
    token_path.write_text(creds.to_json(), encoding="utf-8")
    return True, email_address


def get_gmail_service(account_email: str):
    safe_name = account_email.replace("@", "_at_")
    token_path = TOKENS_DIR / f"token_{safe_name}.json"
    if not token_path.exists():
        raise FileNotFoundError(f"Token not found for {account_email}")

    creds = Credentials.from_authorized_user_file(str(token_path), SCOPES)
    if creds and creds.expired and creds.refresh_token:
        creds.refresh(Request())
        token_path.write_text(creds.to_json(), encoding="utf-8")

    return build("gmail", "v1", credentials=creds)


def fetch_message_ids(service, max_results: int = 50) -> List[str]:
    results = (
        service.users()
        .messages()
        .list(userId="me", maxResults=max_results)
        .execute()
    )
    messages = results.get("messages", [])
    return [m["id"] for m in messages if "id" in m]


def get_raw_message(service, msg_id: str) -> dict:
    return (
        service.users()
        .messages()
        .get(userId="me", id=msg_id, format="full")
        .execute()
    )
