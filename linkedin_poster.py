"""
LinkedIn OAuth 2.0 + Post Publisher (Beginner Python Script)
============================================================
Uses only Python's built-in standard library (no pip install needed).

Before running:
1. Create an app in the LinkedIn Developer Portal.
2. Under "Products", add:
   - "Sign In with LinkedIn using OpenID Connect"
   - "Share on LinkedIn"
3. Under "Auth" -> "Authorized redirect URLs for your app", add:
   http://localhost:8000/callback
4. Create a file named ".env" in the same folder as this script with:
   LINKEDIN_CLIENT_ID=your_client_id_here
   LINKEDIN_CLIENT_SECRET=your_client_secret_here
5. Run:
   python3 linkedin_poster.py
"""

import http.server
import json
import os
import secrets
import urllib.error
import urllib.parse
import urllib.request
import webbrowser

REDIRECT_URI = "http://localhost:8000/callback"
SCOPES = "openid profile w_member_social"
TOKEN_FILE = ".linkedin_token.json"


def load_env(filepath: str = ".env") -> None:
    """Load key=value pairs from a local .env file into os.environ."""
    if not os.path.exists(filepath):
        return
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def http_json(url: str, method: str = "GET", headers: dict | None = None, data: bytes | None = None) -> dict:
    """Send an HTTP request and parse the JSON response."""
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        body = err.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {err.code} from {url}: {body}") from err


def get_auth_code(client_id: str) -> str:
    """Open LinkedIn OAuth consent page and wait for the localhost callback."""
    expected_state = secrets.token_urlsafe(16)
    auth_params = urllib.parse.urlencode({
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": REDIRECT_URI,
        "state": expected_state,
        "scope": SCOPES,
    })
    auth_url = f"https://www.linkedin.com/oauth/v2/authorization?{auth_params}"

    result: dict[str, str | None] = {"code": None, "error": None}

    class CallbackHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/callback":
                self.send_response(404)
                self.end_headers()
                return

            qs = urllib.parse.parse_qs(parsed.query)
            state = qs.get("state", [None])[0]
            if state != expected_state:
                result["error"] = "State mismatch (possible CSRF)."
            elif "error" in qs:
                result["error"] = qs.get("error_description", qs["error"])[0]
            else:
                result["code"] = qs.get("code", [None])[0]

            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            msg = "Login complete! You can close this tab and return to your terminal."
            if result["error"]:
                msg = f"Login failed: {result['error']}"
            self.wfile.write(f"<html><body><h2>{msg}</h2></body></html>".encode("utf-8"))

        def log_message(self, format: str, *args: object) -> None:
            return  # Keep terminal output clean

    server = http.server.HTTPServer(("localhost", 8000), CallbackHandler)
    print("Opening LinkedIn login in your browser...")
    webbrowser.open(auth_url)

    while result["code"] is None and result["error"] is None:
        server.handle_request()
    server.server_close()

    if result["error"]:
        raise RuntimeError(result["error"])
    assert result["code"] is not None
    return result["code"]


def exchange_code_for_token(client_id: str, client_secret: str, code: str) -> str:
    """Exchange the authorization code for an OAuth 2.0 access token."""
    payload = urllib.parse.urlencode({
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": REDIRECT_URI,
        "client_id": client_id,
        "client_secret": client_secret,
    }).encode("utf-8")

    data = http_json(
        "https://www.linkedin.com/oauth/v2/accessToken",
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        data=payload,
    )
    return data["access_token"]


def get_person_urn(access_token: str) -> tuple[str, str]:
    """Fetch the authenticated member's name and URN via OpenID user_info."""
    info = http_json(
        "https://api.linkedin.com/v2/userinfo",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    return f"urn:li:person:{info['sub']}", info.get("name", "LinkedIn Member")


def publish_post(access_token: str, author_urn: str, text: str) -> None:
    """Publish a text post to the authenticated member's LinkedIn feed."""
    body = json.dumps({
        "author": author_urn,
        "lifecycleState": "PUBLISHED",
        "specificContent": {
            "com.linkedin.ugc.ShareContent": {
                "shareCommentary": {"text": text},
                "shareMediaCategory": "NONE",
            }
        },
        "visibility": {"com.linkedin.ugc.MemberNetworkVisibility": "PUBLIC"},
    }).encode("utf-8")

    http_json(
        "https://api.linkedin.com/v2/ugcPosts",
        method="POST",
        headers={
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
            "X-recti-Protocol-Version": "2.0.0",
        },
        data=body,
    )


def get_or_refresh_session(client_id: str, client_secret: str) -> tuple[str, str, str]:
    """Load saved token if available, otherwise run OAuth login."""
    if os.path.exists(TOKEN_FILE):
        with open(TOKEN_FILE, "r", encoding="utf-8") as f:
            saved = json.load(f)
        token = saved.get("access_token")
        if token:
            try:
                urn, name = get_person_urn(token)
                return token, urn, name
            except RuntimeError:
                print("Saved token expired; starting a fresh login...")

    code = get_auth_code(client_id)
    token = exchange_code_for_token(client_id, client_secret, code)
    urn, name = get_person_urn(token)

    with open(TOKEN_FILE, "w", encoding="utf-8") as f:
        json.dump({"access_token": token}, f)
    try:
        os.chmod(TOKEN_FILE, 0o600)
    except OSError:
        pass

    return token, urn, name


def main() -> None:
    load_env()
    client_id = os.getenv("LINKEDIN_CLIENT_ID")
    client_secret = os.getenv("LINKEDIN_CLIENT_SECRET")

    if not client_id or not client_secret:
        print("Missing LINKEDIN_CLIENT_ID or LINKEDIN_CLIENT_SECRET in .env or environment.")
        return

    token, author_urn, name = get_or_refresh_session(client_id, client_secret)
    print(f"\nConnected as: {name} ({author_urn})")

    print("\nPaste your LinkedIn post below (press Enter on an empty line to finish):")
    lines: list[str] = []
    while True:
        line = input()
        if line == "":
            break
        lines.append(line)

    post_text = "\n".join(lines).strip()
    if not post_text:
        print("No text entered. Exiting without posting.")
        return

    confirm = input("\nPublish this post to your LinkedIn feed? (y/n): ").strip().lower()
    if confirm != "y":
        print("Cancelled.")
        return

    publish_post(token, author_urn, post_text)
    print("Post published to LinkedIn!")


if __name__ == "__main__":
    main()