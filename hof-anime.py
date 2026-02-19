from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import re
import sys
import time
import urllib.parse
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

import requests
from bs4 import BeautifulSoup
from tqdm import tqdm

# -----------------------------
# Config
# -----------------------------

HOF_BASE = "https://anime.jhiday.net"
HOF_CHALLENGE_LIST_URL = f"{HOF_BASE}/hof/challengeList"

# MAL OAuth config
redirect_uri = "http://127.0.0.1:8765/callback"  # must match MAL app config exactly
AUTH_URL = "https://myanimelist.net/v1/oauth2/authorize"
TOKEN_URL = "https://myanimelist.net/v1/oauth2/token"

PORT = 8765
TOKEN_PATH = os.environ.get("TOKEN_PATH", "mal_token.json")

MAL_API_BASE = "https://api.myanimelist.net/v2"

# Polite scraping defaults
DEFAULT_TIMEOUT = 20
REQUEST_SLEEP_SECONDS = 1.0

CHALLENGE_CACHE_PATH = os.environ.get("CHALLENGE_CACHE_PATH", "challenges_cache.json")
CHALLENGE_CACHE_VERSION = 1

UA = (
    "AWC-Optimizer/0.1 (personal script; respectful crawling; "
    "https://github.com/yourname/awc-optimizer)"
)


# data models
@dataclass
class AnimeEntry:
    """Represents a MAL anime entry from the user's list."""
    mal_id: int
    title: str
    media_type: Optional[str] = None
    status: Optional[str] = None  # watching, on_hold, plan_to_watch, completed, dropped
    num_episodes: Optional[int] = None
    average_episode_duration: Optional[int] = None  # seconds
    start_date: Optional[str] = None  # YYYY-MM-DD


@dataclass
class Challenge:
    """Represents a discovered challenge."""
    source: str  # "HOF" or "MAL_FORUM"
    slug_or_url: str
    title: str
    category: Optional[str] = None
    is_time_limited: bool = False
    allows_previously_seen: Optional[bool] = None
    priority_weight: float = 1.0
    # Evidence-based eligible anime IDs discovered from HTML/links
    explicit_mal_ids: Set[int] = dataclasses.field(default_factory=set)


# Utilities
def make_session() -> requests.Session:
    """Create a requests session with a sane User-Agent."""
    s = requests.Session()
    s.headers.update({"User-Agent": UA})
    return s


def polite_get(session: requests.Session, url: str, **kwargs) -> requests.Response:
    """GET with polite sleep and default timeout."""
    time.sleep(REQUEST_SLEEP_SECONDS)
    timeout = kwargs.pop("timeout", DEFAULT_TIMEOUT)
    resp = session.get(url, timeout=timeout, **kwargs)
    resp.raise_for_status()
    return resp


def extract_mal_anime_ids_from_text(text: str) -> Set[int]:
    """
    Extract MAL anime IDs from any text containing MAL anime URLs.
    """
    ids = set()
    # Typical pattern: https://myanimelist.net/anime/12345/...
    for m in re.finditer(r"myanimelist\.net/anime/(\d+)", text):
        try:
            ids.add(int(m.group(1)))
        except ValueError:
            continue
    return ids


def safe_int(x, default=None):
    try:
        return int(x)
    except Exception:
        return default


# MAL OAuth PKCE
# def generate_code_verifier(length: int = 64) -> str:
#     """Generate a PKCE code verifier."""
#     raw = os.urandom(length)
#     return base64.urlsafe_b64encode(raw).decode("utf-8").rstrip("=")


# def generate_code_challenge(code_verifier: str) -> str:
#     """Generate code challenge from verifier using S256."""
#     digest = hashlib.sha256(code_verifier.encode("utf-8")).digest()
#     return base64.urlsafe_b64encode(digest).decode("utf-8").rstrip("=")

import secrets

def generate_code_verifier(length: int = 96) -> str:
    """
    Generate a PKCE code_verifier.

    MAL requires a URL-safe string. Many guides suggest 48–128 chars.
    We'll default to 96 for comfort.
    """
    # token_urlsafe returns a URL-safe base64-ish string
    verifier = secrets.token_urlsafe(length)
    # Trim to a reasonable max length
    return verifier[:128]

def generate_code_challenge(code_verifier: str) -> str:
    """
    MAL PKCE: use the PLAIN method.
    The code_challenge is the same as the code_verifier.
    """
    return code_verifier


# def build_authorize_url(client_id: str, code_challenge: str, redirect_uri: str) -> str:
#     """Construct the MAL OAuth authorization URL."""
#     params = {
#         "response_type": "code",
#         "client_id": client_id,
#         "code_challenge": code_challenge,
#         "code_challenge_method": "S256",
#         "redirect_uri": redirect_uri,
#     }
#     return f"{MAL_AUTHORIZE_URL}?{urllib.parse.urlencode(params)}"
# def build_authorize_url(client_id: str, code_challenge: str, redirect_uri: str) -> str:
#     """Construct the MAL OAuth authorization URL."""
#     params = {
#         "response_type": "code",
#         "client_id": client_id,
#         "code_challenge": code_challenge,
#         "code_challenge_method": "S256",
#         "redirect_uri": redirect_uri,
#     }
#     return f"{AUTH_URL}?{urllib.parse.urlencode(params)}"

def build_authorize_url(client_id: str, code_challenge: str, redirect_uri: str) -> str:
    """
    Build the URL to send the user to MAL's authorization screen.
    """
    params = {
        "response_type": "code",
        "client_id": client_id,
        "code_challenge": code_challenge,
        # Optional, but explicit is nice:
        "code_challenge_method": "plain",
        "redirect_uri": redirect_uri,
    }
    return AUTH_URL + "?" + urllib.parse.urlencode(params)



# def exchange_code_for_token(
#     session: requests.Session,
#     client_id: str,
#     client_secret: Optional[str],
#     code: str,
#     code_verifier: str,
#     redirect_uri: str,
# ) -> Dict:
#     """Exchange auth code for access/refresh token."""
#     data = {
#         "client_id": client_id,
#         "grant_type": "authorization_code",
#         "code": code,
#         "code_verifier": code_verifier,
#         "redirect_uri": redirect_uri,
#     }
#     if client_secret:
#         data["client_secret"] = client_secret

#     resp = session.post(MAL_TOKEN_URL, data=data, timeout=DEFAULT_TIMEOUT)
#     resp.raise_for_status()
#     token = resp.json()
#     token["obtained_at"] = int(time.time())
#     return token


# def refresh_access_token(
#     session: requests.Session,
#     client_id: str,
#     client_secret: Optional[str],
#     refresh_token: str,
# ) -> Dict:
#     """Refresh an access token."""
#     data = {
#         "client_id": client_id,
#         "grant_type": "refresh_token",
#         "refresh_token": refresh_token,
#     }
#     if client_secret:
#         data["client_secret"] = client_secret

#     resp = session.post(MAL_TOKEN_URL, data=data, timeout=DEFAULT_TIMEOUT)
#     resp.raise_for_status()
#     token = resp.json()
#     token["obtained_at"] = int(time.time())
#     return token
def exchange_code_for_token(session, client_id, client_secret, code, code_verifier, redirect_uri):
    """
    Exchange the authorization code for an access token.

    MAL expects x-www-form-urlencoded fields including:
    client_id, (sometimes) client_secret, grant_type, code, redirect_uri, code_verifier.
    """
    data = {
        "client_id": client_id,
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": code_verifier,
    }

    # Client secret is optional only for App Type 'other'
    # but required for some app types. :contentReference[oaicite:4]{index=4}
    if client_secret:
        data["client_secret"] = client_secret

    resp = session.post(
        TOKEN_URL,
        data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=30,
    )

    # Useful debugging before raise_for_status
    if not resp.ok:
        raise RuntimeError(f"Token exchange failed: {resp.status_code} {resp.text}")

    return resp.json()
def exchange_code_for_token(
    session: requests.Session,
    client_id: str,
    client_secret: Optional[str],
    code: str,
    code_verifier: str,
    redirect_uri: str,
) -> Dict:
    """Exchange auth code for access/refresh token."""
    data = {
        "client_id": client_id,
        "grant_type": "authorization_code",
        "code": code,
        "code_verifier": code_verifier,
        "redirect_uri": redirect_uri,
    }
    if client_secret:
        data["client_secret"] = client_secret

    resp = session.post(TOKEN_URL, data=data, timeout=DEFAULT_TIMEOUT)
    resp.raise_for_status()
    token = resp.json()
    token["obtained_at"] = int(time.time())
    return token


def refresh_access_token(
    session: requests.Session,
    client_id: str,
    client_secret: Optional[str],
    refresh_token: str,
) -> Dict:
    """Refresh an access token."""
    data = {
        "client_id": client_id,
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
    }
    if client_secret:
        data["client_secret"] = client_secret

    resp = session.post(TOKEN_URL, data=data, timeout=DEFAULT_TIMEOUT)
    resp.raise_for_status()
    token = resp.json()
    token["obtained_at"] = int(time.time())
    return token



def load_token() -> Optional[Dict]:
    """Load token json from disk."""
    if not os.path.exists(TOKEN_PATH):
        return None
    with open(TOKEN_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def save_token(token: Dict) -> None:
    """Save token json to disk."""
    with open(TOKEN_PATH, "w", encoding="utf-8") as f:
        json.dump(token, f, indent=2)


def token_is_expired(token: Dict, skew: int = 60) -> bool:
    """Check expiry using obtained_at + expires_in."""
    obtained = token.get("obtained_at", 0)
    expires_in = token.get("expires_in", 0)
    now = int(time.time())
    return now >= obtained + int(expires_in) - skew


def get_valid_token(
    session: requests.Session,
    client_id: str,
    client_secret: Optional[str],
    redirect_uri: str,
) -> Dict:
    """
    Load token if present; refresh if expired.
    If no token exists, guide user through a manual PKCE browser flow.
    """

    token = load_token()
    if token and not token_is_expired(token):
        return token

    if token and token.get("refresh_token"):
        try:
            new_token = refresh_access_token(
                session, client_id, client_secret, token["refresh_token"]
            )
            save_token(new_token)
            return new_token
        except Exception as e:
            print(f"[WARN] Refresh failed, re-auth needed: {e}")

    # Manual PKCE flow
    code_verifier = generate_code_verifier()
    code_challenge = generate_code_challenge(code_verifier)

    auth_url = build_authorize_url(client_id, code_challenge, redirect_uri)
    print("\nOpen this URL in your browser and authorize:")
    print(auth_url)
    print("\nAfter authorization, you'll be redirected to your redirect URI.")
    print("Copy the full redirected URL and paste it here.\n")

    redirected = input("Redirected URL: ")
    print(redirected)
    redirected = redirected.strip()
    parsed = urllib.parse.urlparse(redirected)
    q = urllib.parse.parse_qs(parsed.query)
    code = q.get("code", [None])[0]
    if not code:
        raise RuntimeError("Could not find `code` in redirected URL.")

    token = exchange_code_for_token(
        session=session,
        client_id=client_id,
        client_secret=client_secret,
        code=code,
        code_verifier=code_verifier,
        redirect_uri=redirect_uri,
    )
    save_token(token)
    return token


# MAL API
def mal_get(
    session: requests.Session,
    token: Dict,
    path: str,
    params: Optional[Dict] = None,
) -> Dict:
    """Authenticated GET to MAL API."""
    headers = {"Authorization": f"Bearer {token['access_token']}"}
    url = f"{MAL_API_BASE}{path}"
    resp = session.get(url, headers=headers, params=params, timeout=DEFAULT_TIMEOUT)
    resp.raise_for_status()
    return resp.json()


def fetch_user_anime_list(
    session: requests.Session,
    token: Dict,
    statuses: Set[str] = {"watching", "on_hold", "plan_to_watch"},
    limit: int = 100,
) -> List[AnimeEntry]:
    """
    Fetch the user's anime list and filter to selected statuses.

    Note:
    - MAL API fields can evolve. If a field is missing in responses,
      this function will degrade gracefully.
    """
    fields = ",".join(
        [
            "list_status",
            "media_type",
            "num_episodes",
            "average_episode_duration",
            "start_date",
            "title",
        ]
    )

    results: List[AnimeEntry] = []
    offset = 0

    while True:
        data = mal_get(
            session,
            token,
            "/users/@me/animelist",
            params={
                "fields": fields,
                "limit": limit,
                "offset": offset,
                "sort": "list_updated_at",
            },
        )

        for item in data.get("data", []):
            node = item.get("node", {})
            ls = item.get("list_status", {}) or node.get("list_status", {}) or {}
            status = ls.get("status")

            if status not in statuses:
                continue

            results.append(
                AnimeEntry(
                    mal_id=safe_int(node.get("id")),
                    title=node.get("title", ""),
                    media_type=node.get("media_type"),
                    status=status,
                    num_episodes=safe_int(node.get("num_episodes")),
                    average_episode_duration=safe_int(node.get("average_episode_duration")),
                    start_date=node.get("start_date"),
                )
            )

        paging = data.get("paging", {})
        next_url = paging.get("next")
        if not next_url:
            break

        # MAL gives a full next URL; parse offset from it.
        parsed = urllib.parse.urlparse(next_url)
        q = urllib.parse.parse_qs(parsed.query)
        offset = safe_int(q.get("offset", [None])[0], offset + limit)

    return results

# HOF scraping
def fetch_hof_challenge_slugs(session: requests.Session) -> List[str]:
    """
    Fetch the Hall of Fame "challenge list" and extract challenge slugs.

    We attempt a simple HTML scrape:
    - Find links containing '/hof/challenge/'.
    """
    resp = polite_get(session, HOF_CHALLENGE_LIST_URL)
    soup = BeautifulSoup(resp.text, "html.parser")

    slugs = set()
    for a in soup.find_all("a", href=True):
        href = a["href"]
        if "/hof/challenge/" in href:
            # Normalize absolute/relative
            if href.startswith("http"):
                path = urllib.parse.urlparse(href).path
            else:
                path = href
            # Expected: /hof/challenge/<slug>
            parts = path.split("/")
            if len(parts) >= 4 and parts[1] == "hof" and parts[2] == "challenge":
                slugs.add(parts[3])

    return sorted(slugs)


def fetch_hof_challenge_page(session: requests.Session, slug: str) -> str:
    """Return raw HTML of a Hall of Fame challenge page."""
    url = f"{HOF_BASE}/hof/challenge/{slug}"
    resp = polite_get(session, url)
    return resp.text


def infer_time_limited_from_slug_or_title(slug: str, title: str) -> bool:
    """
    Heuristic:
    - Monthly slugs often look like jan2025, feb2025...
    - Titles containing month names + year are likely time-limited.
    """
    if re.match(r"^(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\d{4}$", slug, re.I):
        return True
    if re.search(r"\b20\d{2}\b", title) and re.search(
        r"\b(january|february|march|april|may|june|july|august|"
        r"september|october|november|december)\b",
        title,
        re.I,
    ):
        return True
    return False


def infer_allows_previously_seen(text: str) -> Optional[bool]:
    """
    Heuristic parse of rules text.

    Returns:
    - True if text suggests previously seen/started are allowed.
    - False if text forbids previously seen/started.
    - None if unclear.
    """
    t = " ".join(text.lower().split())
    if "all anime, including previously seen" in t:
        return True
    if "no previously seen" in t or "no previously started" in t:
        return False
    return None


def parse_hof_challenge(slug: str, html: str) -> Challenge:
    """
    Parse a Hall of Fame challenge page for:
    - Title
    - Time-limited heuristic
    - Rules heuristic
    - Explicit MAL anime links on the page
    """
    soup = BeautifulSoup(html, "html.parser")

    # Title heuristic
    title = ""
    h1 = soup.find("h1")
    if h1:
        title = h1.get_text(strip=True)
    if not title:
        title = slug

    full_text = soup.get_text(" ", strip=True)

    explicit_ids = extract_mal_anime_ids_from_text(html)

    ch = Challenge(
        source="HOF",
        slug_or_url=slug,
        title=title,
        category=None,
        is_time_limited=infer_time_limited_from_slug_or_title(slug, title),
        allows_previously_seen=infer_allows_previously_seen(full_text),
        priority_weight=1.0,
        explicit_mal_ids=explicit_ids,
    )
    return ch


# MAL forum scraping (seed-based v0)
#def load_forum_seeds(path: str = FORUM_SEEDS_PATH) -> List[str]:
def load_forum_seeds(path: str = "https://anime.jhiday.net/hof/challenge/dec2025") -> List[str]:
    """
    Load forum thread URLs from a simple text file.
    One URL per line.
    """
    if not os.path.exists(path):
        return []
    urls = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            u = line.strip()
            if u and not u.startswith("#"):
                urls.append(u)
    return urls


def fetch_forum_thread_html(session: requests.Session, url: str) -> str:
    """Fetch a MAL forum thread HTML."""
    resp = polite_get(session, url)
    return resp.text


def extract_op_post_text(soup: BeautifulSoup) -> str:
    """
    Attempt to extract ONLY the OP text.

    MAL forum HTML can change. This function is intentionally conservative:
    - We look for the first post container and grab its text.
    - If structure changes, we fall back to full page text.
    """
    # Heuristic: the first "forum-post" like block
    first_post = None
    for cand in soup.find_all(["div", "table"], limit=10):
        cls = " ".join(cand.get("class", []))
        if "forum" in cls and "post" in cls:
            first_post = cand
            break

    if first_post:
        return first_post.get_text(" ", strip=True)

    # Fallback: take early section of page text
    return soup.get_text(" ", strip=True)


def parse_forum_challenge(url: str, html: str) -> Challenge:
    """
    Parse a forum thread:
    - Use OP-only text for links/ids.
    - Title from <title> tag if available.
    """
    soup = BeautifulSoup(html, "html.parser")

    title = soup.title.get_text(strip=True) if soup.title else url
    op_text = extract_op_post_text(soup)

    # Extract MAL anime IDs from OP area using raw HTML and OP text
    # (OP text may lose links; HTML regex may capture too much)
    explicit_from_html = extract_mal_anime_ids_from_text(html)

    ch = Challenge(
        source="MAL_FORUM",
        slug_or_url=url,
        title=title,
        category="Forum",
        is_time_limited=False,
        allows_previously_seen=infer_allows_previously_seen(op_text),
        priority_weight=1.0,
        explicit_mal_ids=explicit_from_html,
    )
    return ch


# AniDB support Optional
def is_anidb_anime_tag_list(url: str) -> bool:
    """
    Detect AniDB tag URLs that list ANIME entries.
    These often look like:
    - https://anidb.net/tag/<id>/animetb
    """
    return bool(re.search(r"anidb\.net/tag/\d+/animetb", url))


def scrape_anidb_tag_anime_pages(session: requests.Session, tag_url: str, limit: int = 200) -> List[str]:
    """
    Scrape an AniDB anime-tag listing page and return AniDB anime URLs.

    We'll collect links that look like /anime/<id>.
    Note: This is a best-effort parser; AniDB HTML can change.
    """
    resp = polite_get(session, tag_url)
    soup = BeautifulSoup(resp.text, "html.parser")

    anime_urls = []
    for a in soup.find_all("a", href=True):
        href = a["href"]
        if re.match(r"^/anime/\d+", href):
            anime_urls.append(urllib.parse.urljoin("https://anidb.net", href))

    # Deduplicate while preserving order
    seen = set()
    out = []
    for u in anime_urls:
        if u not in seen:
            out.append(u)
            seen.add(u)

    return out[:limit]


def extract_mal_id_from_anidb_anime_page(session: requests.Session, anidb_anime_url: str) -> Optional[int]:
    """
    Visit an AniDB anime page and try to find a MAL anime link.
    """
    resp = polite_get(session, anidb_anime_url)
    ids = extract_mal_anime_ids_from_text(resp.text)
    return next(iter(ids), None)


# Matching + Optimization
def build_anime_index(anime_list: List[AnimeEntry]) -> Dict[int, AnimeEntry]:
    """Index MAL anime entries by ID."""
    return {a.mal_id: a for a in anime_list if a.mal_id}


def assign_default_priority(ch: Challenge) -> float:
    """
    Basic priority weighting:
    - Time-limited challenges get higher weight.
    - Otherwise default 1.0.

    You can expand this once you parse categories more robustly.
    """
    return 3.0 if ch.is_time_limited else 1.0


def build_anime_to_challenges(challenges: List[Challenge]) -> Dict[int, List[Challenge]]:
    """Invert explicit evidence into anime -> challenges."""
    mapping: Dict[int, List[Challenge]] = {}
    for ch in challenges:
        for mid in ch.explicit_mal_ids:
            mapping.setdefault(mid, []).append(ch)
    return mapping


def estimate_anime_cost(a: AnimeEntry) -> float:
    """
    Estimate "watch cost" for optimization.
    We prefer fewer episodes and shorter durations.

    Returns a soft cost number:
    - If we have episode count and duration, approximate total minutes.
    - Else fallback to 1.0 to avoid zero-cost weirdness.
    """
    if a.num_episodes and a.average_episode_duration:
        total_seconds = a.num_episodes * a.average_episode_duration
        return max(total_seconds / 60.0, 1.0)
    if a.num_episodes:
        # Rough fallback: treat each ep as 24 minutes
        return max(a.num_episodes * 24.0, 1.0)
    return 1.0


def greedy_weighted_cover(
    anime_candidates: List[AnimeEntry],
    anime_to_challenges: Dict[int, List[Challenge]],
) -> List[Tuple[AnimeEntry, float, List[Challenge]]]:
    """
    Greedy weighted set cover:
    Each step picks the anime with the best (new weighted challenge coverage / cost).

    Returns an ordered plan of (anime, score, newly_covered_challenges).
    """
    # Precompute challenge weights
    ch_weight: Dict[str, float] = {}
    def key(c: Challenge) -> str:
        return f"{c.source}:{c.slug_or_url}"

    for clist in anime_to_challenges.values():
        for c in clist:
            k = key(c)
            if k not in ch_weight:
                c.priority_weight = assign_default_priority(c)
                ch_weight[k] = c.priority_weight

    covered: Set[str] = set()
    plan: List[Tuple[AnimeEntry, float, List[Challenge]]] = []

    candidates = list(anime_candidates)

    while True:
        best = None
        best_ratio = 0.0
        best_new: List[Challenge] = []

        for a in candidates:
            clist = anime_to_challenges.get(a.mal_id, [])
            if not clist:
                continue

            newly = [c for c in clist if key(c) not in covered]
            if not newly:
                continue

            benefit = sum(ch_weight[key(c)] for c in newly)
            cost = estimate_anime_cost(a)
            ratio = benefit / cost

            if ratio > best_ratio:
                best_ratio = ratio
                best = a
                best_new = newly

        if not best:
            break

        # Mark coverage and record selection
        for c in best_new:
            covered.add(key(c))

        plan.append((best, best_ratio, best_new))
        # Remove selected anime to avoid picking twice
        candidates = [a for a in candidates if a.mal_id != best.mal_id]

    return plan

from collections import Counter, OrderedDict
from typing import Any, Dict, Iterable, List, Mapping, Optional

def count_ptw_themes(
    anime_list: Iterable[Mapping[str, Any]],
    *,
    status_value: str = "plan_to_watch",
    node_key: str = "node",
    list_status_key: str = "list_status",
    genres_key: str = "genres",
) -> Dict[str, int]:
    """
    Count how many of each 'theme' you have in your Plan-to-Watch list.

    Assumes items shaped like MAL API v2 user list entries:
        {
          "node": {
              "id": 123,
              "title": "...",
              "genres": [{"id": 1, "name": "Action"}, ...]
          },
          "list_status": {
              "status": "plan_to_watch",
              ...
          }
        }

    Notes:
    - MAL formally distinguishes genres/themes/demographics in its UI taxonomy,
      but the API commonly exposes a unified `genres` list per anime entry.
      For this function, we count those tags as your "themes".
    - Ensure your fetch includes: fields=genres,list_status
      when calling /users/@me/animelist.

    Args:
        anime_list: Iterable of MAL list entries.
        status_value: The list status we filter on (default: "plan_to_watch").
        node_key: Key containing anime node data.
        list_status_key: Key containing per-user list status.
        genres_key: Key on the node containing tag objects.

    Returns:
        A dict of {theme_name: count}, sorted descending by count.
    """
    counter = Counter()

    for item in anime_list:
        list_status = item.get(list_status_key) or {}
        status = (list_status.get("status") or "").lower()
        if status != status_value:
            continue

        node = item.get(node_key) or {}
        genres = node.get(genres_key) or []

        for g in genres:
            name = (g.get("name") or "").strip()
            if name:
                counter[name] += 1

    # Return sorted dict for nicer printing/inspection
    return dict(OrderedDict(counter.most_common()))


from collections import Counter, OrderedDict
from typing import Dict, List, Any, Optional


def get_ptw_theme_counts(
    session,
    token: Dict[str, Any],
    *,
    limit: int = 100,
    max_items: Optional[int] = None,
) -> Dict[str, int]:
    """
    Fetch your Plan-to-Watch list from MAL and count themes.

    We treat MAL's `genres` tags as "themes" for this summary.
    This uses the authenticated user anime list endpoint with:
      - status=plan_to_watch
      - fields=list_status,genres

    Args:
        session: requests.Session
        token: OAuth token dict with access_token
        limit: page size for MAL pagination
        max_items: optional cap to stop early for quick tests

    Returns:
        Dict of {theme_name: count} sorted by count descending.
    """
    counter = Counter()
    offset = 0
    collected = 0

    while True:
        params = {
            "status": "plan_to_watch",
            "limit": limit,
            "offset": offset,
            "fields": "list_status,genres",
        }

        data = mal_get(session, token, "/users/@me/animelist", params=params)

        items: List[Dict[str, Any]] = data.get("data", [])
        if not items:
            break

        for item in items:
            node = item.get("node") or {}
            genres = node.get("genres") or []

            for g in genres:
                name = (g.get("name") or "").strip()
                if name:
                    counter[name] += 1

            collected += 1
            if max_items and collected >= max_items:
                break

        if max_items and collected >= max_items:
            break

        paging = data.get("paging") or {}
        if not paging.get("next"):
            break

        offset += limit

    return dict(OrderedDict(counter.most_common()))


from typing import Any, Dict, List


def get_ptw_shows_for_theme(
    ptw_items: List[Dict[str, Any]],
    theme_name: str,
) -> List[Dict[str, Any]]:
    """
    Filter PTW entries by a given theme.

    We treat MAL's `genres` tags as "themes".
    This is a pragmatic v0 interpretation based on MAL API list fields. :contentReference[oaicite:1]{index=1}

    Args:
        ptw_items:
            Raw items from MAL /users/@me/animelist?status=plan_to_watch
            with fields including genres.
        theme_name:
            Theme/genre to match (case-insensitive).
            Example: "Action", "School", "Sports"

    Returns:
        A simplified list of dicts:
            [
              {
                "mal_id": 123,
                "title": "Anime Title",
                "media_type": "tv",
                "genres": ["Action", "Drama", ...]
              },
              ...
            ]
    """
    target = theme_name.strip().lower()
    results: List[Dict[str, Any]] = []

    for item in ptw_items:
        node = item.get("node") or {}
        genres = node.get("genres") or []

        genre_names = []
        for g in genres:
            name = (g.get("name") or "").strip()
            if name:
                genre_names.append(name)

        # Case-insensitive match
        if any(name.lower() == target for name in genre_names):
            results.append(
                {
                    "mal_id": int(node.get("id")),
                    "title": node.get("title", ""),
                    "media_type": node.get("media_type"),
                    "genres": genre_names,
                }
            )

    return results

from typing import Any, Dict, List, Tuple


def rank_shows_by_challenge_coverage(
    shows: List[Dict[str, Any]],
    anime_to_challenges: Dict[int, List[Any]],
) -> List[Tuple[Dict[str, Any], int, List[str]]]:
    """
    Rank shows by the number of challenges they appear to help complete.

    This uses your existing evidence-based map:
        anime_to_challenges[mal_id] -> List[Challenge]

    Args:
        shows:
            Output of get_ptw_shows_for_theme().
        anime_to_challenges:
            Mapping of MAL anime ID to challenge objects (from HoF/forum parsing).

    Returns:
        A list sorted descending by coverage:
            [
              (show_dict, challenge_count, [challenge_titles...]),
              ...
            ]
    """
    ranked: List[Tuple[Dict[str, Any], int, List[str]]] = []

    for s in shows:
        mid = s["mal_id"]
        challenges = anime_to_challenges.get(mid, [])

        # Defensive: support either Challenge objects or strings
        titles = []
        for c in challenges:
            if hasattr(c, "title"):
                titles.append(getattr(c, "title"))
            else:
                titles.append(str(c))

        unique_titles = sorted(set(titles))
        ranked.append((s, len(unique_titles), unique_titles))

    ranked.sort(key=lambda x: x[1], reverse=True)
    return ranked

from collections import defaultdict
from typing import Any, DefaultDict, Dict, List


def group_shows_by_challenge(
    shows: List[Dict[str, Any]],
    anime_to_challenges: Dict[int, List[Any]],
) -> Dict[str, List[Dict[str, Any]]]:
    """
    Group a given set of shows by the challenges they help cover.

    Args:
        shows:
            List of show dicts (e.g., from theme filtering).
        anime_to_challenges:
            Mapping MAL ID -> List[Challenge]

    Returns:
        Dict of:
            {
              "Challenge Title": [show_dict, show_dict, ...],
              ...
            }
    """
    grouped: DefaultDict[str, List[Dict[str, Any]]] = defaultdict(list)

    for s in shows:
        mid = s["mal_id"]
        challenges = anime_to_challenges.get(mid, [])

        for c in challenges:
            title = getattr(c, "title", str(c))
            grouped[title].append(s)

    # Sort each list alphabetically by show title for clean output
    for title in grouped:
        grouped[title].sort(key=lambda x: (x.get("title") or "").lower())

    return dict(grouped)

def fetch_ptw_anime_with_genres(
    session,
    token: Dict[str, Any],
    *,
    limit: int = 100,
) -> List[Dict[str, Any]]:
    """
    Fetch the authenticated user's Plan-to-Watch anime entries including genres.

    We request optional fields using `fields=`. MAL's API supports adding
    fields like `genres` and `list_status` to list responses. :contentReference[oaicite:1]{index=1}

    Args:
        session: requests.Session
        token: OAuth token dict with access_token
        limit: page size

    Returns:
        A list of raw MAL list items:
        {
          "node": {"id": ..., "title": ..., "genres": [...]},
          "list_status": {...}
        }
    """
    items: List[Dict[str, Any]] = []
    offset = 0

    while True:
        data = mal_get(
            session,
            token,
            "/users/@me/animelist",
            params={
                "status": "plan_to_watch",
                "limit": limit,
                "offset": offset,
                "fields": "list_status,genres,media_type,num_episodes",
                "sort": "anime_title",
            },
        )

        batch = data.get("data", [])
        if not batch:
            break

        items.extend(batch)

        paging = data.get("paging") or {}
        if not paging.get("next"):
            break

        # next is a full URL; use it to advance offset safely
        parsed = urllib.parse.urlparse(paging["next"])
        q = urllib.parse.parse_qs(parsed.query)
        offset = int(q.get("offset", [offset + limit])[0])

    return items

def format_genres_as_themes(node: Dict[str, Any]) -> str:
    """
    Convert MAL `genres` objects to a readable comma list.
    """
    genres = node.get("genres") or []
    names = [g.get("name", "").strip() for g in genres if g.get("name")]
    return ", ".join(names) if names else "No tags found"

def challenge_to_dict(ch: Challenge) -> Dict:
    """
    Convert Challenge dataclass into a JSON-serializable dict.
    """
    return {
        "source": ch.source,
        "slug_or_url": ch.slug_or_url,
        "title": ch.title,
        "category": ch.category,
        "is_time_limited": ch.is_time_limited,
        "allows_previously_seen": ch.allows_previously_seen,
        "priority_weight": ch.priority_weight,
        "explicit_mal_ids": sorted(list(ch.explicit_mal_ids)),
    }


def challenge_from_dict(d: Dict) -> Challenge:
    """
    Reconstruct Challenge dataclass from a dict.
    """
    return Challenge(
        source=d.get("source", "UNKNOWN"),
        slug_or_url=d.get("slug_or_url", ""),
        title=d.get("title", ""),
        category=d.get("category"),
        is_time_limited=bool(d.get("is_time_limited", False)),
        allows_previously_seen=d.get("allows_previously_seen", None),
        priority_weight=float(d.get("priority_weight", 1.0)),
        explicit_mal_ids=set(d.get("explicit_mal_ids", [])),
    )

def save_challenges_cache(challenges: List[Challenge], path: str = CHALLENGE_CACHE_PATH) -> None:
    """
    Save challenges to a local JSON cache.
    """
    payload = {
        "version": CHALLENGE_CACHE_VERSION,
        "fetched_at": int(time.time()),
        "count": len(challenges),
        "challenges": [challenge_to_dict(c) for c in challenges],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def load_challenges_cache(path: str = CHALLENGE_CACHE_PATH) -> Optional[List[Challenge]]:
    """
    Load challenges from a local JSON cache.
    Returns None if cache does not exist or is incompatible.
    """
    if not os.path.exists(path):
        return None

    try:
        with open(path, "r", encoding="utf-8") as f:
            payload = json.load(f)

        if payload.get("version") != CHALLENGE_CACHE_VERSION:
            return None

        raw = payload.get("challenges", [])
        return [challenge_from_dict(d) for d in raw]
    except Exception:
        return None

def save_challenges_cache(challenges: List[Challenge], path: str = CHALLENGE_CACHE_PATH) -> None:
    """
    Save challenges to a local JSON cache.
    """
    payload = {
        "version": CHALLENGE_CACHE_VERSION,
        "fetched_at": int(time.time()),
        "count": len(challenges),
        "challenges": [challenge_to_dict(c) for c in challenges],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def load_challenges_cache(path: str = CHALLENGE_CACHE_PATH) -> Optional[List[Challenge]]:
    """
    Load challenges from a local JSON cache.
    Returns None if cache does not exist or is incompatible.
    """
    if not os.path.exists(path):
        return None

    try:
        with open(path, "r", encoding="utf-8") as f:
            payload = json.load(f)

        if payload.get("version") != CHALLENGE_CACHE_VERSION:
            return None

        raw = payload.get("challenges", [])
        return [challenge_from_dict(d) for d in raw]
    except Exception:
        return None

def fetch_all_challenges(session: requests.Session) -> List[Challenge]:
    """
    Fetch challenges from:
    A) Hall of Fame challenge pages
    B) Optional MAL forum seed threads

    This function always goes to the network.
    """
    challenges: List[Challenge] = []

    # A) Hall of Fame discovery
    slugs = fetch_hof_challenge_slugs(session)  # index-based discovery :contentReference[oaicite:1]{index=1}
    for slug in tqdm(slugs, desc="HOF challenges"):
        try:
            html = fetch_hof_challenge_page(session, slug)
            ch = parse_hof_challenge(slug, html)
            challenges.append(ch)
        except Exception as e:
            print(f"[WARN] HOF parse failed for {slug}: {e}")

    # B) Forum seeds (if any)
    forum_urls = load_forum_seeds()
    for url in tqdm(forum_urls, desc="Forum threads"):
        try:
            html = fetch_forum_thread_html(session, url)
            ch = parse_forum_challenge(url, html)
            challenges.append(ch)
        except Exception as e:
            print(f"[WARN] Forum parse failed for {url}: {e}")

    return challenges

def get_challenges(
    session: requests.Session,
    *,
    force_refresh: bool = False,
) -> List[Challenge]:
    """
    Return challenges using local cache by default.

    Set force_refresh=True to re-fetch and overwrite cache.
    """
    if not force_refresh:
        cached = load_challenges_cache()
        if cached:
            print(f"[INFO] Using cached challenges ({len(cached)}) from {CHALLENGE_CACHE_PATH}")
            return cached

    print("[INFO] Fetching challenges from network...")
    challenges = fetch_all_challenges(session)
    save_challenges_cache(challenges)
    print(f"[INFO] Cached {len(challenges)} challenges to {CHALLENGE_CACHE_PATH}")
    return challenges


# Orchestration
# def run():
#     """
#     Main entry point.
#     Expects env vars:
#     - MAL_CLIENT_ID (required)
#     - MAL_CLIENT_SECRET (optional)
#     - MAL_REDIRECT_URI (optional)
#     """
#     client_id = "f5f09afc9eb6311efcc22a31407e6e30"#os.getenv("MAL_CLIENT_ID")
#     client_secret = "a4acd507b2da880cc1a07465a324eaa25b0ff7ecda8e56574dbb9fbb51392e6e"#os.getenv("MAL_CLIENT_SECRET")
#     redirect_uri = "http://127.0.0.1:8765/callback"         # must match MAL app config exactly
#     AUTH_URL = "https://myanimelist.net/v1/oauth2/authorize"
#     TOKEN_URL = "https://myanimelist.net/v1/oauth2/token"
#     TOKEN_PATH = os.environ.get("TOKEN_PATH", "mal_token.json")

#     if not client_id:
#         print("Missing MAL_CLIENT_ID env var.")
#         print("Set it like: export MAL_CLIENT_ID='your_client_id'")
#         sys.exit(1)

#     session = make_session()

#     # 1) Auth + list
#     token = get_valid_token(
#         session=session,
#         client_id=client_id,
#         client_secret=client_secret,
#         redirect_uri=redirect_uri,
#     )

#     # 1) Build challenges list
#     challenges = []

#     # A) Hall of Fame discovery -> parse each challenge page
#     slugs = fetch_hof_challenge_slugs(session)  # crawls https://anime.jhiday.net/hof/challengeList :contentReference[oaicite:2]{index=2}
#     for slug in slugs:
#         html = fetch_hof_challenge_page(session, slug)
#         ch = parse_hof_challenge(slug, html)
#         challenges.append(ch)

#     # B) (Optional) MAL forum seeds -> parse OP only
#     for url in load_forum_seeds():
#         html = fetch_forum_thread_html(session, url)
#         ch = parse_forum_challenge(url, html)
#         challenges.append(ch)

#     # 2) Invert to anime -> challenges
#     anime_to_ch = build_anime_to_challenges(challenges)


#     my_list = fetch_user_anime_list(session, token)


#     anime_index = build_anime_index(my_list)

#     # for a in my_list:
#     #     print(f"{a.mal_id}: {a.title} [{a.status}]")

#     #  # Count plan-to-watch themes

#     # theme_counts = count_ptw_themes(
#     #     anime_list=[dataclasses.asdict(a) for a in my_list],
#     #     status_value="plan_to_watch",
#     #     node_key="node",
#     #     list_status_key="list_status",
#     #     genres_key="genres",
#     # )

#     # print("\n=== Your Plan-to-Watch Theme Counts ===")
#     # for theme, count in theme_counts.items():
#     #     print(f"{theme}: {count}")


#     # 2) Hall of Fame
#     challenges: List[Challenge] = []
#     try:
#         slugs = fetch_hof_challenge_slugs(session)
#         print(f"[INFO] Found {len(slugs)} HOF challenge pages.")
#         for slug in tqdm(slugs, desc="HOF challenges"):
#             try:
#                 html = fetch_hof_challenge_page(session, slug)
#                 ch = parse_hof_challenge(slug, html)
#                 challenges.append(ch)
#             except Exception as e:
#                 print(f"[WARN] HOF parse failed for {slug}: {e}")
#     except Exception as e:
#         print(f"[WARN] Could not fetch HOF challenge list: {e}")

#     # 3) Forum seeds (OP-only best-effort)
#     forum_urls = load_forum_seeds()
#     if forum_urls:
#         print(f"[INFO] Loading {len(forum_urls)} forum seeds.")
#     for url in tqdm(forum_urls, desc="Forum threads"):
#         try:
#             html = fetch_forum_thread_html(session, url)
#             ch = parse_forum_challenge(url, html)
#             challenges.append(ch)
#         except Exception as e:
#             print(f"[WARN] Forum parse failed for {url}: {e}")

#     # 4) Build anime -> challenges mapping using explicit evidence
#     anime_to_ch = build_anime_to_challenges(challenges)

#     # Filter to anime you actually have in your list
#     filtered_mapping: Dict[int, List[Challenge]] = {}
#     for mid, clist in anime_to_ch.items():
#         if mid in anime_index:
#             filtered_mapping[mid] = clist

#     # 5) Emit JSON mapping you requested
#     anime_to_ch_titles: Dict[str, List[str]] = {}
#     for mid, clist in filtered_mapping.items():
#         title = anime_index[mid].title or str(mid)
#         anime_to_ch_titles[title] = sorted({c.title for c in clist})

#     with open("anime_to_challenges.json", "w", encoding="utf-8") as f:
#         json.dump(anime_to_ch_titles, f, indent=2, ensure_ascii=False)

#     print("[INFO] Wrote anime_to_challenges.json")

#     # 6) Greedy minimal plan
#     candidates = [anime_index[mid] for mid in filtered_mapping.keys()]
#     plan = greedy_weighted_cover(candidates, filtered_mapping)

#     # 7) Human-readable output
#     print("\n=== Suggested minimal watch plan (greedy) ===")
#     for i, (anime, ratio, newly) in enumerate(plan, start=1):
#         c_titles = ", ".join(sorted({c.title for c in newly}))
#         cost = estimate_anime_cost(anime)
#         print(f"{i:02d}. {anime.title} (cost≈{cost:.0f} min, score={ratio:.4f})")
#         print(f"    New challenges: {c_titles}")

#     # 8) Also write plan JSON
#     plan_out = []
#     for anime, ratio, newly in plan:
#         plan_out.append(
#             {
#                 "mal_id": anime.mal_id,
#                 "title": anime.title,
#                 "estimated_cost_minutes": estimate_anime_cost(anime),
#                 "score": ratio,
#                 "new_challenges": sorted({c.title for c in newly}),
#             }
#         )

#     with open("watch_plan.json", "w", encoding="utf-8") as f:
#         json.dump(plan_out, f, indent=2, ensure_ascii=False)

#     print("\n[INFO] Wrote watch_plan.json")
#     print("[INFO] Done.")


def run():
    """
    Theme-first pipeline:

    1) Auth to MAL
    2) Fetch PTW items WITH genres
    3) Filter PTW by a chosen theme
    4) Crawl/parse challenges (HoF + optional forum seeds)
    5) Build anime -> challenges mapping
    6) Filter mapping to theme anime
    7) Rank + group outputs
    """
    import os
    import sys
    import json
    from typing import List, Dict

    client_id = "f5f09afc9eb6311efcc22a31407e6e30"#os.getenv("MAL_CLIENT_ID")
    client_secret = "a4acd507b2da880cc1a07465a324eaa25b0ff7ecda8e56574dbb9fbb51392e6e"#os.getenv("MAL_CLIENT_SECRET")

    # Your fixed redirect
    redirect_uri = "http://127.0.0.1:8765/callback"

    if not client_id:
        print("Missing MAL_CLIENT_ID env var.")
        sys.exit(1)

    session = make_session()

    # 1) Auth
    token = get_valid_token(
        session=session,
        client_id=client_id,
        client_secret=client_secret,
        redirect_uri=redirect_uri,
    )

    # fetch your full list for indexing
    my_list = fetch_user_anime_list(session, token)
    anime_index = build_anime_index(my_list)

    # --- NEW: pull challenges once, then reuse cache ---
    force_refresh = "--refresh-challenges" in sys.argv
    challenges = get_challenges(session, force_refresh=force_refresh)

    anime_to_ch = build_anime_to_challenges(challenges)

    # Filter to your list
    filtered_mapping: Dict[int, List[Challenge]] = {
        mid: clist for mid, clist in anime_to_ch.items() if mid in anime_index
    }

    # 2) Choose theme (env-driven to keep run() non-interactive)
    # You can run with: THEME="Action" python your_script.py
    # theme = (os.getenv("THEME") or "").strip()
    # if not theme:
    #     theme = "Comedy"  # sensible default
    theme = "Comedy"

    # 3) Fetch PTW with genres + filter by theme
    ptw_items = fetch_ptw_anime_with_genres(session, token)
    theme_shows = get_ptw_shows_for_theme(ptw_items, theme)
    theme_ids = {s["mal_id"] for s in theme_shows}

    print(f"\n=== Theme-first view ===")
    print(f"Theme: {theme}")
    print(f"PTW titles matching theme: {len(theme_shows)}")

    if not theme_shows:
        print("No PTW shows found for this theme (using MAL genres).")
        return

    # 4) Build challenges list (HoF + optional forum seeds)
    challenges: List[Challenge] = []

    # HoF is your discovery backbone for open challenges. :contentReference[oaicite:3]{index=3}
    try:
        slugs = fetch_hof_challenge_slugs(session)
        for slug in slugs:
            try:
                html = fetch_hof_challenge_page(session, slug)
                ch = parse_hof_challenge(slug, html)
                challenges.append(ch)
            except Exception as e:
                print(f"[WARN] HOF parse failed for {slug}: {e}")
    except Exception as e:
        print(f"[WARN] Could not fetch HOF challenge list: {e}")

    # Optional forum seeds
    forum_urls = load_forum_seeds()
    for url in forum_urls:
        try:
            html = fetch_forum_thread_html(session, url)
            ch = parse_forum_challenge(url, html)
            challenges.append(ch)
        except Exception as e:
            print(f"[WARN] Forum parse failed for {url}: {e}")

    # 5) Invert to anime -> challenges
    anime_to_ch = build_anime_to_challenges(challenges)

    # 6) Filter mapping to THIS THEME only
    theme_mapping: Dict[int, List[Challenge]] = {
        mid: anime_to_ch.get(mid, []) for mid in theme_ids
    }

    # 7) Rank shows by how many challenges they cover
    ranked = rank_shows_by_challenge_coverage(theme_shows, anime_to_ch)

    print(f"\n=== Ranked PTW shows for theme '{theme}' by challenge coverage ===")
    for show, count, titles in ranked[:50]:
        print(f"- {show['title']} -> {count} challenges")

    # 8) Group shows by challenge
    grouped = group_shows_by_challenge(theme_shows, anime_to_ch)

    print(f"\n=== Challenges covered by theme '{theme}' PTW shows ===")
    for ch_title, shows in sorted(grouped.items(), key=lambda x: len(x[1]), reverse=True):
        print(f"* {ch_title} ({len(shows)})")

    # 9) Optional: write theme-specific outputs
    theme_safe = theme.lower().replace(" ", "_")

    # anime -> [challenge titles]
    theme_anime_to_ch_titles = {}
    for s in theme_shows:
        mid = s["mal_id"]
        clist = theme_mapping.get(mid, [])
        theme_anime_to_ch_titles[s["title"]] = sorted({c.title for c in clist})

    with open(f"anime_to_challenges_{theme_safe}.json", "w", encoding="utf-8") as f:
        json.dump(theme_anime_to_ch_titles, f, indent=2, ensure_ascii=False)

    with open(f"ranked_theme_{theme_safe}.json", "w", encoding="utf-8") as f:
        json.dump(
            [
                {
                    "mal_id": show["mal_id"],
                    "title": show["title"],
                    "media_type": show.get("media_type"),
                    "genres": show.get("genres", []),
                    "challenge_count": count,
                    "challenges": titles,
                }
                for show, count, titles in ranked
            ],
            f,
            indent=2,
            ensure_ascii=False,
        )

    print(f"\n[INFO] Wrote anime_to_challenges_{theme_safe}.json")
    print(f"[INFO] Wrote ranked_theme_{theme_safe}.json")
    print("[INFO] Done.")


if __name__ == "__main__":
    run()