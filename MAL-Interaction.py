import argparse
import os
import secrets
import sys
import urllib.parse
from pathlib import Path
from typing import List, Optional

import requests
from dotenv import load_dotenv

load_dotenv()


def _generate_code_verifier(length: int = 96) -> str:
    """Create a PKCE-compliant code verifier (43-128 chars)."""
    verifier = secrets.token_urlsafe(length)
    verifier = verifier[:128]
    while len(verifier) < 43:
        verifier += secrets.token_urlsafe(4)
        verifier = verifier[:128]
    return verifier


def _extract_code_from_input(value: str) -> Optional[str]:
    """Accept either a raw code or a redirect URL and return the code."""
    if not value:
        return None
    value = value.strip()
    if value.startswith("http://") or value.startswith("https://"):
        parsed = urllib.parse.urlparse(value)
        query = urllib.parse.parse_qs(parsed.query)
        return query.get("code", [None])[0]
    return value


class MAL_Interaction:
    def __init__(self):

        #include a way to input that
        self.username = os.getenv('MAL_USERNAME')
        self.client_id = os.getenv('MAL_CLIENT_ID')
        self.client_secret = os.getenv('MAL_CLIENT_SECRET')
        self.redirect_uri = os.getenv('MAL_REDIRECT_URI')
        self.access_token = os.getenv('MAL_ACCESS_TOKEN')
        self.refresh_token = os.getenv('MAL_REFRESH_TOKEN')
        self.token_url = 'https://myanimelist.net/v1/oauth2/token'
        self.auth_url = 'https://myanimelist.net/v1/oauth2/authorize'
        self.code_verifier: Optional[str] = None
        self.env_path = Path(os.getenv('MAL_ENV_PATH', '.env'))
        
    def get_auth_url(self):
        params = {
            'response_type': 'code',
            'client_id': self.client_id,
            'code_challenge': self._prepare_code_challenge(),
            'code_challenge_method': 'plain',
            'state': 'state123'
        }
        if self.redirect_uri:
            params['redirect_uri'] = self.redirect_uri
        return f"{self.auth_url}?{urllib.parse.urlencode(params)}"
    
    def _prepare_code_challenge(self):
        self.code_verifier = _generate_code_verifier()
        return self.code_verifier

    def _persist_tokens(self):
        if not self.env_path.exists():
            return
        try:
            lines = self.env_path.read_text(encoding='utf-8').splitlines()
        except OSError:
            return

        updated_lines = []
        access_set = False
        refresh_set = False

        for line in lines:
            if line.startswith('MAL_ACCESS_TOKEN='):
                updated_lines.append(f"MAL_ACCESS_TOKEN={self.access_token or ''}")
                access_set = True
            elif line.startswith('MAL_REFRESH_TOKEN='):
                updated_lines.append(f"MAL_REFRESH_TOKEN={self.refresh_token or ''}")
                refresh_set = True
            else:
                updated_lines.append(line)

        if not access_set:
            updated_lines.append(f"MAL_ACCESS_TOKEN={self.access_token or ''}")
        if not refresh_set:
            updated_lines.append(f"MAL_REFRESH_TOKEN={self.refresh_token or ''}")

        try:
            self.env_path.write_text("\n".join(updated_lines) + "\n", encoding='utf-8')
            print(f"Updated tokens in {self.env_path}")
        except OSError as exc:
            print(f"Could not write tokens to {self.env_path}: {exc}")

    def exchange_code_for_token(self, auth_code):
        if not self.code_verifier:
            raise ValueError('No PKCE code_verifier found. Call get_auth_url() first in this runtime.')
        data = {
            'client_id': self.client_id,
            'client_secret': self.client_secret,
            'code': auth_code,
            'code_verifier': self.code_verifier,
            'grant_type': 'authorization_code'
        }
        if self.redirect_uri:
            data['redirect_uri'] = self.redirect_uri
        response = requests.post(self.token_url, data=data)
        if response.status_code == 200:
            token_data = response.json()
            self.access_token = token_data['access_token']
            self.refresh_token = token_data['refresh_token']
            print(f"Access Token: {self.access_token}")
            print(f"Refresh Token: {self.refresh_token}")
            self._persist_tokens()
            print("Tokens ready. Stored in memory and .env (if available).")
            return token_data
        else:
            print(f"Error: {response.status_code}")
            print(response.text)
            return None
    
    def refresh_access_token(self):
        if not self.refresh_token:
            print("No refresh token available. Please authenticate first.")
            return None
        
        data = {
            'client_id': self.client_id,
            'client_secret': self.client_secret,
            'refresh_token': self.refresh_token,
            'grant_type': 'refresh_token'
        }
        if self.redirect_uri:
            data['redirect_uri'] = self.redirect_uri
        response = requests.post(self.token_url, data=data)
        if response.status_code == 200:
            token_data = response.json()
            self.access_token = token_data['access_token']
            self.refresh_token = token_data.get('refresh_token', self.refresh_token)
            print(f"New Access Token: {self.access_token}")
            print(f"New Refresh Token: {self.refresh_token}")
            self._persist_tokens()
            print("Tokens refreshed and .env updated (if available).")
            return token_data
        else:
            print(f"Error: {response.status_code}")
            print(response.text)
            return None

    def is_authenticated(self):
        return self.access_token is not None

    def interactive_auth_flow(self, auto_open_browser: bool = False):
        if not self.client_id:
            print('Missing MAL_CLIENT_ID in env/.env. Cannot start OAuth flow.')
            return
        if not self.redirect_uri:
            print('Missing MAL_REDIRECT_URI. Set it to your registered callback URL.')
            return

        auth_url = self.get_auth_url()
        print("MyAnimeList OAuth Setup")
        print("=" * 50)
        print("1. Visit the URL below and authorize the app.")
        print("2. After approving, copy the full redirect URL (or just the code).")
        print("3. Paste it back here when prompted.\n")
        print(f"Authorization URL:\n{auth_url}\n")

        if auto_open_browser:
            try:
                import webbrowser
                webbrowser.open(auth_url)
                print("Opened browser window automatically.")
            except Exception as exc:
                print(f"Could not open browser automatically: {exc}")

        redirected_value = input("Paste redirect URL or code: ").strip()
        auth_code = _extract_code_from_input(redirected_value)
        if not auth_code:
            print("No authorization code detected. Please try again.")
            return

        self.exchange_code_for_token(auth_code)

    def refresh_and_save(self):
        if not self.refresh_token:
            print('No MAL_REFRESH_TOKEN in env/.env. Authenticate first.')
            return
        self.refresh_access_token()


    def main(argv: Optional[List[str]] = None):
        parser = argparse.ArgumentParser(description="MyAnimeList OAuth helper")
        parser.add_argument(
            '--refresh',
            action='store_true',
            help='Refresh access token using MAL_REFRESH_TOKEN from .env.'
        )
        parser.add_argument(
            '--open-browser',
            action='store_true',
            help='Attempt to open the authorization URL in the default browser.'
        )

        args = parser.parse_args(argv)
        mal = MAL_Interaction()

        if args.refresh:
            mal.refresh_and_save()
        else:
            mal.interactive_auth_flow(auto_open_browser=args.open_browser)


class MAL_Forum:
    """
    Docstring for MAL_Forum

    Check the forums from MAL API to find posts from the User / for the title

    """
    def __init__(self):
        pass


if __name__ == "__main__":
    # check if the environment does not have any tokens
    MAL_Interaction.main(sys.argv[1:])
