#
# STAFF mod — Built-in MSC2965 / OAuth 2.0 Native Sign-Up & Sign-In Bridge
# for Element X (Android & iOS).
#
# Why this exists:
#   Stock Element X clients require MSC2965 (`GET /_matrix/client/v1/auth_metadata`)
#   with `prompt_values_supported: ["create"]` to enable the in-app "Create account"
#   flow; otherwise tapping "Create account" fails immediately with:
#     "Server not supported — Your account provider needs to be upgraded to
#      support Matrix Authentication Service and account creation."
#
#   Deploying standalone MAS requires migrating every existing Synapse user/token,
#   disabling Synapse's native `password_config` and `enable_registration`
#   (breaking Element Classic registration and `/_synapse/staff` user provisioning).
#
#   This lightweight bridge speaks standard OAuth 2.0 + PKCE (S256) + Dynamic Client
#   Registration (RFC 7591) + Token Revocation (RFC 7009) directly inside Synapse:
#     - Discovery:    `GET /_matrix/client/v1/auth_metadata` (and unstable MSC2965)
#                     `GET /oauth2/.well-known/openid-configuration`
#     - Registration: `POST /oauth2/register`
#     - Authorize UI: `GET / POST /oauth2/authorize` (Classic-style Username +
#                     Password + optional Google reCAPTCHA v2 right inside
#                     Element X's in-app sheet, issuing HTTP 303 redirect to
#                     both Android `io.element.android.x:/` and iOS Universal Link)
#     - Token:        `POST /oauth2/token` (PKCE S256 -> real Synapse access_token
#                     bound to the exact MSC2967 device_id requested in `scope`)
#     - Revoke:       `POST /oauth2/revoke` (deletes Synapse device / token on logout)
#     - Account:      `GET / POST /oauth2/account` (self-service password change)
#

import base64
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import re
import secrets
import time
import unicodedata
import urllib.parse
from collections import deque
from typing import TYPE_CHECKING, Any, Deque, Dict, List, Optional, Set, Tuple

from synapse.api.errors import Codes, LoginError, SynapseError
from synapse.staff_filter import register_known_real_user
from synapse.http.server import (
    respond_with_html,
    respond_with_redirect,
    set_cors_headers,
)
from synapse.http.servlet import RestServlet, parse_json_object_from_request
from synapse.types import JsonDict, UserID, create_requester

if TYPE_CHECKING:
    from synapse.http.server import JsonResource
    from synapse.http.site import SynapseRequest
    from synapse.server import HomeServer
    from .store import StaffStore

logger = logging.getLogger(__name__)

_CODE_TTL_MS = 60 * 1000  # 60s single-use authorization code lifetime
_CHALLENGE_TTL_MS = 10 * 60 * 1000  # 10 minutes
_LAUNCH_TICKET_TTL_MS = 15 * 60 * 1000  # 15 minutes native SDK launch ticket
_CLIENT_AUTHZ_TTL_MS = 15 * 60 * 1000  # 15 minutes max age for client_id on /authorize
_ACCOUNT_SESSION_TTL_MS = 90 * 24 * 3600 * 1000  # 90 days (also revoked live when device/token is deleted)
_MIN_REG_FILL_MS = 1200  # minimum 1.2s human interaction before registration submit
_MAX_POPUP_FAILS = 5  # max failed attempts inside a single popup session before hard close
_BROWSER_FALLBACK_REDIRECT = b"https://google.com"
_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9._=\-]{1,64}$")
_ALLOWED_NATIVE_SCHEME_RE = re.compile(
    r"^(?:io\.element\.android(?:\.x)?(?:\.debug|\.nightly)?:/|elementx:/(?:callback)?)$"
)
_ALLOWED_UNIVERSAL_PATH_RE = re.compile(
    r"^/oauth/(?:ios|android)/[A-Za-z0-9._\-]{3,96}$"
)
_NATIVE_SDK_UA_MARKERS = (
    "element x",
    "elementx",
    "matrixrustsdk",
    "cfnetwork/",
    "okhttp/",
    "dalvik/",
)


def _parse_valid_ip(raw_val: Any) -> Optional[str]:
    if not raw_val:
        return None
    s = (
        raw_val.decode("ascii", errors="ignore")
        if isinstance(raw_val, bytes)
        else str(raw_val)
    ).strip()
    if not s:
        return None
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def _get_real_client_ip(request: "SynapseRequest") -> str:
    """Extract verified client IP behind HAProxy / Cloudflare.
    HAProxy strips untrusted `CF-Connecting-IP` when `!from_cf` and sets `X-Real-IP`
    and `X-Forwarded-For` to the verified client IP."""
    try:
        xri = request.getHeader(b"X-Real-IP") or request.getHeader(b"x-real-ip")
        ip = _parse_valid_ip(xri)
        if ip:
            return ip

        xff = request.getHeader(b"X-Forwarded-For") or request.getHeader(
            b"x-forwarded-for"
        )
        if xff:
            s = (
                xff.decode("ascii", errors="ignore")
                if isinstance(xff, bytes)
                else str(xff)
            )
            ip = _parse_valid_ip(s.split(",", 1)[0])
            if ip:
                return ip

        cf_ip = request.getHeader(b"CF-Connecting-IP") or request.getHeader(
            b"cf-connecting-ip"
        )
        ip = _parse_valid_ip(cf_ip)
        if ip:
            return ip

        ip = _parse_valid_ip(request.getClientIP())
        if ip:
            return ip
    except Exception:
        pass
    return "0.0.0.0"


def _ip_subnet(ip: str) -> str:
    """Normalize IP to /24 (IPv4) or /48 (IPv6) subnet for mobile carrier dual-stack resilience."""
    s = (ip or "").strip()
    if ":" in s:
        parts = s.lower().split(":")
        return ":".join(parts[:3])
    parts = s.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3])
    return s


def _req_header_str(request: "SynapseRequest", name: bytes) -> str:
    try:
        raw = request.getHeader(name) or request.getHeader(name.lower())
        if not raw:
            return ""
        return (
            raw.decode("latin1", errors="ignore")
            if isinstance(raw, bytes)
            else str(raw)
        ).strip()
    except Exception:
        return ""


def _is_native_elementx_sdk_request(request: Optional["SynapseRequest"]) -> bool:
    """Return True ONLY for native Element X mobile SDK HTTP calls (or localhost live verifier).
    Rejects 100% of web browsers (which send `Mozilla/5.0`, `Sec-Fetch-*`, `Origin`, or `Referer`)
    and external non-SDK bot scripts (`curl`, `python-requests`, scanners)."""
    if request is None:
        return False
    for forbidden_hdr in (
        b"Origin",
        b"Referer",
        b"Sec-Fetch-Mode",
        b"Sec-Fetch-Dest",
        b"Sec-Fetch-Site",
    ):
        if _req_header_str(request, forbidden_hdr):
            return False
    ua = _req_header_str(request, b"User-Agent").lower()
    if ua.startswith("mozilla/"):
        return False
    client_ip = _get_real_client_ip(request)
    if client_ip in ("127.0.0.1", "::1", "0.0.0.0"):
        return True
    return any(marker in ua for marker in _NATIVE_SDK_UA_MARKERS)


def _apply_oauth_security_headers(request: "SynapseRequest") -> None:
    try:
        request.setHeader(
            b"Cache-Control", b"no-store, no-cache, must-revalidate, max-age=0"
        )
        request.setHeader(b"Pragma", b"no-cache")
        request.setHeader(b"X-Content-Type-Options", b"nosniff")
        request.setHeader(b"X-Frame-Options", b"DENY")
        request.setHeader(b"Content-Security-Policy", b"frame-ancestors 'none'")
    except Exception:
        pass


class _OAuthSecurityGuard:
    """Bounded in-memory sliding-window rate limiter, single-open popup burn,
    single-use challenge JTI registry, & brute-force guard for `/oauth2/*`."""

    MAX_KEYS = 16384

    def __init__(self) -> None:
        self._buckets: Dict[str, Deque[float]] = {}
        self._fail_buckets: Dict[str, Deque[float]] = {}
        self._lockouts: Dict[str, float] = {}
        self._burned_views: Dict[str, float] = {}
        self._burned_jtis: Dict[str, float] = {}
        self._client_meta: Dict[str, Dict[str, Any]] = {}
        self._popup_fails: Dict[str, int] = {}

    def _prune_if_needed(self, store: Dict[str, Any]) -> None:
        if len(store) >= self.MAX_KEYS:
            for k in list(store.keys())[: self.MAX_KEYS // 4]:
                store.pop(k, None)

    def register_client_birth(
        self, client_id: str, ip_subnet: str, now_ms: int
    ) -> None:
        self._prune_if_needed(self._client_meta)
        self._client_meta[client_id] = {
            "subnet": ip_subnet,
            "created_ms": now_ms,
            "completed": False,
        }

    def validate_client_for_authorize(
        self, client_id: str, ip_subnet: str, db_created_ts: int, now_ms: int
    ) -> bool:
        # Note: Do NOT enforce `reg_sub == ip_subnet` between native DCR and WebView!
        # On iOS with iCloud Private Relay (and Android split-VPN / dual-stack 4G),
        # native `Element X` uses carrier IP (`2401:d800:...`) while `ASWebAuthenticationSession`
        # routes via Apple iCloud Private Relay (`2a09:bac2:...`).
        if db_created_ts and (now_ms - int(db_created_ts)) > _CLIENT_AUTHZ_TTL_MS:
            return False
        meta = self._client_meta.get(client_id)
        if meta is not None and meta.get("completed"):
            return False
        return True

    def mark_client_completed(self, client_id: str) -> None:
        meta = self._client_meta.get(client_id)
        if meta is not None:
            meta["completed"] = True
        else:
            self._prune_if_needed(self._client_meta)
            self._client_meta[client_id] = {"completed": True}

    def claim_single_open_view(self, view_key: str, now: Optional[float] = None) -> bool:
        """Atomically claim a `(client_id, code_challenge)` authorization popup view ONCE.
        Any second load (copy-paste URL, Open in Safari/Chrome, replay) returns False!"""
        t = time.monotonic() if now is None else now
        if view_key in self._burned_views:
            return False
        self._prune_if_needed(self._burned_views)
        self._burned_views[view_key] = t
        return True

    def burn_jti_once(self, jti: str, now: Optional[float] = None) -> bool:
        """Burn a challenge_token JTI on first POST so captured POSTs can never be replayed."""
        if not jti or jti in self._burned_jtis:
            return False
        t = time.monotonic() if now is None else now
        self._prune_if_needed(self._burned_jtis)
        self._burned_jtis[jti] = t
        return True

    def record_popup_fail(self, view_key: str) -> int:
        self._prune_if_needed(self._popup_fails)
        cnt = self._popup_fails.get(view_key, 0) + 1
        self._popup_fails[view_key] = cnt
        return cnt

    def check_rate(
        self, key: str, limit: int, window_sec: float, now: Optional[float] = None
    ) -> bool:
        """Return True if within rate limit, False if exceeded."""
        t = time.monotonic() if now is None else now
        q = self._buckets.get(key)
        if q is None:
            self._prune_if_needed(self._buckets)
            q = deque()
            self._buckets[key] = q
        cutoff = t - window_sec
        while q and q[0] <= cutoff:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(t)
        return True

    def is_locked_out(self, ip: str, username: str, now: Optional[float] = None) -> int:
        """Return remaining lockout seconds (>0) if locked out, else 0."""
        t = time.monotonic() if now is None else now
        rem = 0.0
        for k in (f"ip_usr:{ip}:{username}", f"usr:{username}"):
            until = self._lockouts.get(k, 0.0)
            if until > t:
                rem = max(rem, until - t)
            elif until:
                self._lockouts.pop(k, None)
        return int(rem + 0.999) if rem > 0 else 0

    def record_auth_failure(
        self, ip: str, username: str, now: Optional[float] = None
    ) -> None:
        t = time.monotonic() if now is None else now
        rules = (
            (f"ip_usr:{ip}:{username}", 5, 300.0, 120.0),
            (f"usr:{username}", 12, 300.0, 120.0),
        )
        for key, max_fails, win_sec, lock_sec in rules:
            q = self._fail_buckets.get(key)
            if q is None:
                self._prune_if_needed(self._fail_buckets)
                q = deque()
                self._fail_buckets[key] = q
            cutoff = t - win_sec
            while q and q[0] <= cutoff:
                q.popleft()
            q.append(t)
            if len(q) >= max_fails:
                self._prune_if_needed(self._lockouts)
                self._lockouts[key] = t + lock_sec
                q.clear()

    def clear_auth_failures(self, ip: str, username: str) -> None:
        self._fail_buckets.pop(f"ip_usr:{ip}:{username}", None)
        self._lockouts.pop(f"ip_usr:{ip}:{username}", None)


_OAUTH_GUARD = _OAuthSecurityGuard()


def _get_hmac_secret(hs: "HomeServer") -> bytes:
    key_cfg = getattr(hs.config, "key", None)
    raw = (
        getattr(key_cfg, "form_secret", None)
        or getattr(key_cfg, "macaroon_secret_key", None)
        or getattr(getattr(hs.config, "staff", None), "staff_admin_secret", None)
        or hs.hostname
    )
    return str(raw).encode("utf-8")


def mint_native_launch_ticket(
    hs: "HomeServer", *, ip: str = "", now_ms: int
) -> str:
    """Mint a 15-min HMAC launch ticket (`elx_k`) issued ONLY to the native
    Element X mobile SDK via `auth_metadata` (compatible with iOS iCloud Private
    Relay / dual-stack carrier switching between native SDK and WebAuthSession)."""
    nonce = secrets.token_urlsafe(12)
    payload = f"elx_launch_v2|{now_ms}|{nonce}".encode("utf-8")
    sig = hmac.new(_get_hmac_secret(hs), payload, hashlib.sha256).hexdigest()
    return f"{now_ms}.{nonce}.{sig}"


def verify_native_launch_ticket(
    hs: "HomeServer", ticket: str, *, ip: str = "", now_ms: int
) -> bool:
    if not ticket:
        return False
    parts = ticket.split(".")
    if len(parts) != 3:
        return False
    ts_str, nonce, sig = parts
    if not ts_str.isdigit() or not nonce or len(sig) != 64:
        return False
    issued_ms = int(ts_str)
    age_ms = now_ms - issued_ms
    if age_ms < -5000 or age_ms > _LAUNCH_TICKET_TTL_MS:
        return False
    secret = _get_hmac_secret(hs)
    # Accept current v2 ticket (iCloud Private Relay safe) and any in-flight v1 ticket from same subnet
    v2_sig = hmac.new(
        secret, f"elx_launch_v2|{issued_ms}|{nonce}".encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if secrets.compare_digest(sig, v2_sig):
        return True
    sub = _ip_subnet(ip)
    v1_sig = hmac.new(
        secret,
        f"elx_launch_v1|{sub}|{issued_ms}|{nonce}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return secrets.compare_digest(sig, v1_sig)


def compute_account_app_capability(hs: "HomeServer") -> str:
    """128-bit server HMAC capability included in `account_management_uri` ONLY
    when fetched by the native Element X SDK."""
    return hmac.new(
        _get_hmac_secret(hs), b"elx_account_app_cap_v1", hashlib.sha256
    ).hexdigest()[:32]


def mint_account_web_session(
    hs: "HomeServer",
    *,
    user_id: str,
    device_id: str,
    now_ms: int,
) -> str:
    """Mint a revocable HMAC-signed account portal session token (never exposes raw Matrix access_token)."""
    raw = f"{user_id}|{device_id}|{now_ms}"
    sig = hmac.new(
        _get_hmac_secret(hs),
        f"elx_acct_sess_v1|{raw}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    blob = f"{raw}|{sig}".encode("utf-8")
    return base64.urlsafe_b64encode(blob).rstrip(b"=").decode("ascii")


def parse_and_verify_account_web_session(
    hs: "HomeServer", token: str, *, now_ms: int
) -> Optional[Tuple[str, str]]:
    """Verify HMAC & TTL of `account_session`, returning `(user_id, device_id)` or None."""
    if not token or len(token) > 512:
        return None
    try:
        pad = "=" * ((4 - len(token) % 4) % 4)
        decoded = base64.urlsafe_b64decode((token + pad).encode("ascii")).decode(
            "utf-8"
        )
        parts = decoded.split("|")
        if len(parts) != 4:
            return None
        user_id, device_id, ts_str, sig = parts
        if not user_id.startswith("@") or not device_id or not ts_str.isdigit() or len(sig) != 64:
            return None
        issued_ms = int(ts_str)
        age_ms = now_ms - issued_ms
        if age_ms < -5000 or age_ms > _ACCOUNT_SESSION_TTL_MS:
            return None
        expected_sig = hmac.new(
            _get_hmac_secret(hs),
            f"elx_acct_sess_v1|{user_id}|{device_id}|{issued_ms}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not secrets.compare_digest(sig, expected_sig):
            return None
        return user_id, device_id
    except Exception:
        return None


def mint_oauth_challenge_token(
    hs: "HomeServer",
    *,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    mode: str,
    now_ms: int,
    jti: Optional[str] = None,
) -> str:
    nonce = jti if jti is not None else secrets.token_urlsafe(12)
    payload = (
        f"{client_id}|{redirect_uri}|{code_challenge}|{mode}|{now_ms}|{nonce}".encode(
            "utf-8"
        )
    )
    sig = hmac.new(_get_hmac_secret(hs), payload, hashlib.sha256).hexdigest()
    return f"{now_ms}.{nonce}.{sig}"


def verify_oauth_challenge_token(
    hs: "HomeServer",
    token: str,
    *,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    mode: str,
    now_ms: int,
    require_human_delay: bool = False,
    guard: Optional[_OAuthSecurityGuard] = None,
) -> Optional[str]:
    """Return None if valid (burning single-use JTI), or a Vietnamese error string if invalid/expired/replayed."""
    if not token:
        return "Phiên xác thực không hợp lệ hoặc đã hết hạn. Vui lòng mở lại từ ứng dụng."
    parts = token.split(".")
    if len(parts) != 3:
        return "Phiên xác thực không hợp lệ."
    ts_str, nonce, sig = parts
    if not ts_str.isdigit() or not nonce or len(sig) != 64:
        return "Phiên xác thực không hợp lệ."
    issued_ms = int(ts_str)
    age_ms = now_ms - issued_ms
    if age_ms < -5000 or age_ms > _CHALLENGE_TTL_MS:
        return "Phiên xác thực đã hết hạn (quá 10 phút). Vui lòng đóng và mở lại từ ứng dụng."
    expected = mint_oauth_challenge_token(
        hs,
        client_id=client_id,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        mode=mode,
        now_ms=issued_ms,
        jti=nonce,
    )
    if not secrets.compare_digest(token, expected):
        return "Phiên xác thực không khớp. Vui lòng mở lại từ ứng dụng."
    if require_human_delay and age_ms < _MIN_REG_FILL_MS:
        return "Thao tác quá nhanh, vui lòng thử lại."
    active_guard = _OAUTH_GUARD if guard is None else guard
    if not active_guard.burn_jti_once(nonce):
        return "Phiên gửi dữ liệu đã được sử dụng. Vui lòng thử lại."
    return None


_DEFAULT_ALLOWED_PUBLIC_HOSTS = ("matrix.catto.lol",)
_PUBLIC_HOST_TO_API_TAG = {
    "matrix.catto.lol": "catto",
}


def _get_allowed_public_hosts(hs: Optional["HomeServer"]) -> Set[str]:
    hosts: Set[str] = set(_DEFAULT_ALLOWED_PUBLIC_HOSTS)
    if hs is not None:
        staff_cfg = getattr(getattr(hs, "config", None), "staff", None)
        extra = (
            getattr(staff_cfg, "staff_allowed_public_hosts", None)
            if staff_cfg is not None
            else None
        )
        if extra:
            for item in extra:
                h = str(item or "").strip().rstrip("/").lower()
                if h.startswith("https://"):
                    h = h[8:]
                elif h.startswith("http://"):
                    h = h[7:]
                if h:
                    hosts.add(h)
    return hosts


def resolve_public_baseurl(
    hs: "HomeServer", request: Optional["SynapseRequest"] = None
) -> str:
    """Resolve the external public `https://<host>` base URL (without trailing slash)
    for the current request.

    Honours `X-Worker-Public-Host` (stripped by HAProxy unless authenticated with
    `X-CF-Worker-Secret`) ONLY when the hostname is in `staff.allowed_public_hosts`
    (e.g. `matrix.catto.lol`), falling back cleanly to `hs.config.server.public_baseurl`
    (`https://xchat247.com`) for all direct requests."""
    default_base = str(hs.config.server.public_baseurl or "").rstrip("/")
    if request is None:
        return default_base
    worker_host = _req_header_str(request, b"X-Worker-Public-Host").strip().lower()
    if worker_host:
        if worker_host.startswith("https://"):
            worker_host = worker_host[8:]
        worker_host = worker_host.rstrip("/")
        if worker_host in _get_allowed_public_hosts(hs):
            return f"https://{worker_host}"
    return default_base


def resolve_public_api_tag(
    hs: "HomeServer", request: Optional["SynapseRequest"] = None
) -> str:
    """Return the short allowlisted `api` tag (`'catto'` for `matrix.catto.lol`,
    or `''` for default `xchat247.com`) passed to `auth.html` on Google Bucket."""
    if request is None:
        return ""
    worker_host = _req_header_str(request, b"X-Worker-Public-Host").strip().lower()
    if worker_host.startswith("https://"):
        worker_host = worker_host[8:]
    worker_host = worker_host.rstrip("/")
    if worker_host in _get_allowed_public_hosts(hs):
        return _PUBLIC_HOST_TO_API_TAG.get(worker_host, "")
    return ""


def _allowed_cors_origins(hs: "HomeServer") -> Set[str]:
    origins: Set[str] = {"https://storage.googleapis.com"}
    for host in _get_allowed_public_hosts(hs):
        origins.add(f"https://{host}")
    try:
        base_url = hs.config.server.public_baseurl.rstrip("/")
        p = urllib.parse.urlsplit(base_url)
        if p.scheme and p.netloc:
            origins.add(f"{p.scheme.lower()}://{p.netloc.lower()}")
    except Exception:
        pass
    staff_cfg = getattr(hs.config, "staff", None)
    for attr in (
        "staff_elementx_oauth_authorize_url",
        "staff_elementx_oauth_account_url",
    ):
        ext = getattr(staff_cfg, attr, None) if staff_cfg is not None else None
        if isinstance(ext, str) and ext.startswith("https://"):
            p = urllib.parse.urlsplit(ext)
            if p.scheme and p.netloc:
                origins.add(f"{p.scheme.lower()}://{p.netloc.lower()}")
    return origins


def _apply_strict_oauth_cors(
    request: "SynapseRequest", hs: "HomeServer"
) -> bool:
    """Apply strict Origin-checked CORS headers. Returns False if an explicit
    Origin header is present and NOT in the allowed set."""
    raw_origin = None
    try:
        raw_origin = request.getHeader(b"Origin") or request.getHeader(b"origin")
    except Exception:
        pass
    if not raw_origin:
        return True
    origin = (
        raw_origin.decode("latin1", errors="ignore")
        if isinstance(raw_origin, bytes)
        else str(raw_origin)
    ).strip()
    norm_origin = origin.rstrip("/").lower()
    allowed = _allowed_cors_origins(hs)
    if norm_origin not in allowed:
        return False
    request.setHeader(b"Access-Control-Allow-Origin", origin.encode("latin1"))
    request.setHeader(b"Vary", b"Origin")
    request.setHeader(
        b"Access-Control-Allow-Methods", b"GET, HEAD, POST, OPTIONS"
    )
    request.setHeader(
        b"Access-Control-Allow-Headers",
        b"X-Requested-With, Content-Type, Accept, Authorization",
    )
    return True

_DEVICE_SCOPE_PREFIXES = (
    "urn:matrix:org.matrix.msc2967.client:device:",
    "urn:matrix:client:device:",
)


def _sha256_hex(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def pkce_s256_challenge(verifier: str) -> str:
    """Compute RFC 7636 S256 code_challenge from code_verifier."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def extract_device_id_from_scope(scope: str) -> Optional[str]:
    """Extract the client-generated Matrix device_id from an MSC2967 OAuth scope."""
    if not scope or not isinstance(scope, str):
        return None
    for token in scope.split():
        for prefix in _DEVICE_SCOPE_PREFIXES:
            if token.startswith(prefix):
                candidate = token[len(prefix) :].strip()
                if candidate and _DEVICE_ID_RE.match(candidate):
                    return candidate
    return None


def is_valid_redirect_uri(uri: str) -> bool:
    """Strictly validate Element X OAuth 2.0 redirect URIs per RFC 9700 —
    prevents prefix-match (`http://localhost.evil.com`), `@` authority confusion,
    path traversal (`..` / `%2e`), and wildcard scheme hijacking (`io.element.evil:/`)."""
    if not uri or not isinstance(uri, str) or len(uri) > 256:
        return False
    if any(ch in uri for ch in ("#", "\\", "@", "\r", "\n", "\t", " ")):
        return False
    lower = uri.lower()
    if ".." in lower or "%2e" in lower or "%2f" in lower or "%5c" in lower:
        return False

    # 1. Official Element X Android / custom native URI schemes (exact match)
    if _ALLOWED_NATIVE_SCHEME_RE.fullmatch(uri):
        return True

    # 2. Official Element X iOS Universal Link (`https://element.io/oauth/ios/<bundle_id>`)
    try:
        parsed = urllib.parse.urlsplit(uri)
    except Exception:
        return False
    if (
        parsed.scheme == "https"
        and parsed.netloc == "element.io"
        and not parsed.query
        and not parsed.fragment
        and bool(_ALLOWED_UNIVERSAL_PATH_RE.fullmatch(parsed.path))
    ):
        return True
    return False


def append_oauth_query_params(redirect_uri: str, params: Dict[str, str]) -> str:
    """Append OAuth query parameters WITHOUT normalizing single-slash custom
    schemes (`io.element.android.x:/` must become `io.element.android.x:/?code=...`,
    NOT `io.element.android.x:///?code=...`).
    """
    base = redirect_uri.split("#", 1)[0]
    encoded = urllib.parse.urlencode(params)
    if not encoded:
        return base
    sep = "&" if "?" in base else "?"
    return f"{base}{sep}{encoded}"


def build_elementx_oauth_metadata(
    hs: "HomeServer", request: Optional["SynapseRequest"] = None
) -> Dict[str, Any]:
    """Build MSC2965 / RFC 8414 OAuth 2.0 Authorization Server Metadata.
    When requested by the genuine native Element X mobile SDK, attaches a
    cryptographic IP-bound launch ticket (`elx_k`) and account app capability
    (`elx_app`) so static GCS bucket URLs cannot be opened directly in browsers.
    When accessed via an authenticated Cloudflare Worker (`X-Worker-Public-Host:
    matrix.catto.lol`), dynamically advertises `https://matrix.catto.lol/oauth2/*`
    and tags the Google Bucket URL with `api=catto`."""
    base_url = resolve_public_baseurl(hs, request)
    api_tag = resolve_public_api_tag(hs, request)
    issuer = f"{base_url}/oauth2"
    staff_cfg = getattr(hs.config, "staff", None)
    ext_authz = (
        getattr(staff_cfg, "staff_elementx_oauth_authorize_url", None)
        if staff_cfg is not None
        else None
    )
    ext_acct = (
        getattr(staff_cfg, "staff_elementx_oauth_account_url", None)
        if staff_cfg is not None
        else None
    )
    authz_url = ext_authz or f"{issuer}/authorize"
    acct_url = ext_acct or f"{issuer}/account"

    if request is not None and _is_native_elementx_sdk_request(request):
        try:
            now_ms = int(hs.get_clock().time_msec())
        except Exception:
            now_ms = int(time.time() * 1000)
        client_ip = _get_real_client_ip(request)
        if ext_authz:
            ticket = mint_native_launch_ticket(hs, ip=client_ip, now_ms=now_ms)
            authz_params: Dict[str, str] = {"elx_k": ticket}
            if api_tag:
                authz_params["api"] = api_tag
            authz_url = append_oauth_query_params(ext_authz, authz_params)
        if ext_acct:
            cap = compute_account_app_capability(hs)
            acct_params: Dict[str, str] = {"elx_app": cap}
            if api_tag:
                acct_params["api"] = api_tag
            acct_url = append_oauth_query_params(ext_acct, acct_params)

    return {
        "issuer": issuer,
        "authorization_endpoint": authz_url,
        "token_endpoint": f"{issuer}/token",
        "registration_endpoint": f"{issuer}/register",
        "revocation_endpoint": f"{issuer}/revoke",
        "account_management_uri": acct_url,
        "account_management_actions_supported": [
            "org.matrix.profile",
            "org.matrix.sessions_list",
            "org.matrix.session_view",
            "org.matrix.session_end",
        ],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "response_modes_supported": ["query", "fragment"],
        "token_endpoint_auth_methods_supported": [
            "none",
            "client_secret_basic",
            "client_secret_post",
        ],
        "revocation_endpoint_auth_methods_supported": [
            "none",
            "client_secret_basic",
            "client_secret_post",
        ],
        "code_challenge_methods_supported": ["S256"],
        "prompt_values_supported": ["create"],
    }


def _arg_str(request: "SynapseRequest", name: str, default: str = "") -> str:
    args = getattr(request, "args", None) or {}
    key_b = name.encode("utf-8")
    vals = args.get(key_b) or args.get(name)
    if not vals:
        return default
    raw = vals[0]
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return str(raw)


def _parse_form_or_json(request: "SynapseRequest") -> Dict[str, str]:
    out: Dict[str, str] = {}
    args = getattr(request, "args", None) or {}
    for k, vals in args.items():
        if not vals:
            continue
        key = k.decode("utf-8", errors="replace") if isinstance(k, bytes) else str(k)
        v0 = vals[0]
        val = v0.decode("utf-8", errors="replace") if isinstance(v0, bytes) else str(v0)
        out[key] = val

    # Defensive urlencoded POST body fallback (e.g. Content-Type with charset or synthetic Request)
    try:
        ctype_raw = request.getHeader(b"Content-Type") or request.getHeader(
            b"content-type"
        )
        ctype_s = (
            ctype_raw.decode("latin1", errors="ignore")
            if isinstance(ctype_raw, bytes)
            else str(ctype_raw or "")
        ).lower()
        content_stream = getattr(request, "content", None)
        if "application/x-www-form-urlencoded" in ctype_s and content_stream is not None:
            content_stream.seek(0)
            raw_body = content_stream.read()
            content_stream.seek(0)
            if raw_body:
                body_str = (
                    raw_body.decode("utf-8", errors="replace")
                    if isinstance(raw_body, bytes)
                    else str(raw_body)
                )
                for bk, bvals in urllib.parse.parse_qs(
                    body_str, keep_blank_values=True
                ).items():
                    if bvals:
                        out[bk] = bvals[0]
    except Exception:
        pass

    if not out:
        try:
            body = parse_json_object_from_request(request, allow_empty_body=True)
            if isinstance(body, dict):
                for k, v in body.items():
                    if v is not None:
                        out[str(k)] = str(v)
        except Exception:
            pass

    # Support client_secret_basic Authorization header fallback
    if "client_id" not in out:
        try:
            auth_hdr = request.getHeader(b"Authorization")
            if auth_hdr:
                if isinstance(auth_hdr, bytes):
                    auth_str = auth_hdr.decode("ascii", errors="ignore")
                else:
                    auth_str = str(auth_hdr)
                if auth_str.lower().startswith("basic "):
                    decoded = base64.b64decode(auth_str[6:].strip()).decode(
                        "utf-8", errors="replace"
                    )
                    cid, _, _ = decoded.partition(":")
                    if cid:
                        out["client_id"] = urllib.parse.unquote(cid)
        except Exception:
            pass

    return out


def _wants_json_response(
    request: "SynapseRequest", form: Optional[Dict[str, str]] = None
) -> bool:
    """Return True when the caller is an external static SSO page (e.g. hosted
    on Google Cloud Storage Bucket) explicitly requesting a CORS JSON payload
    via `format=json` or a JSON request body."""
    fmt = (form or {}).get("format") or _arg_str(request, "format")
    if fmt and fmt.strip().lower() == "json":
        return True
    try:
        ctype = request.getHeader(b"Content-Type") or request.getHeader(b"content-type")
        if ctype:
            ct_s = (
                ctype.decode("latin1", errors="ignore")
                if isinstance(ctype, bytes)
                else str(ctype)
            ).lower()
            if "application/json" in ct_s:
                return True
    except Exception:
        pass
    return False


def _normalize_localpart(raw_user: str, server_name: str) -> str:
    u = raw_user.strip()
    if u.startswith("@"):
        u = u[1:]
    suffix = f":{server_name}".lower()
    if u.lower().endswith(suffix):
        u = u[: -len(suffix)]
    return u.strip().lower()


def _friendly_synapse_error(err: SynapseError) -> str:
    code = getattr(err, "errcode", None)
    msg = getattr(err, "msg", str(err))
    if code == Codes.USER_IN_USE:
        return "Tên đăng nhập đã được sử dụng."
    if code == Codes.INVALID_USERNAME:
        return "Tên đăng nhập không hợp lệ."
    if code == Codes.EXCLUSIVE:
        return "Tên đăng nhập không hợp lệ."
    if code == getattr(Codes, "USER_DEACTIVATED", "M_USER_DEACTIVATED"):
        return "Tài khoản này đã bị vô hiệu hóa. Vui lòng liên hệ quản trị viên."
    if code == Codes.FORBIDDEN:
        low_msg = (msg or "").lower()
        if "deactivated" in low_msg:
            return "Tài khoản này đã bị vô hiệu hóa. Vui lòng liên hệ quản trị viên."
        return "Tên đăng nhập hoặc mật khẩu không chính xác."
    if code == Codes.RESOURCE_LIMIT_EXCEEDED or err.code == 429:
        return "Bạn thao tác quá nhanh. Vui lòng đợi ít phút rồi thử lại."
    if code == Codes.WEAK_PASSWORD:
        return "Mật khẩu chưa đạt yêu cầu bảo mật. Vui lòng chọn mật khẩu mạnh hơn."
    if not msg or msg.isascii():
        return "Không thể thực hiện yêu cầu lúc này. Vui lòng kiểm tra lại thông tin và thử lại."
    return str(msg)


def _oauth_pattern(suffix: str) -> List[re.Pattern]:
    return [re.compile(r"^/oauth2" + suffix + r"$")]


_MATRIX_SHARED_CSS = """
  :root {
    --bg: #f4f6fa;
    --bg-accent: rgba(13, 189, 139, 0.07);
    --card: #ffffff;
    --card-border: #e1e6ed;
    --card-shadow: 0 12px 36px -8px rgba(15, 23, 42, 0.08), 0 2px 6px rgba(15, 23, 42, 0.04);
    --input-bg: #f8fafc;
    --input-border: #cbd5e1;
    --input-hover: #94a3b8;
    --text: #15191e;
    --muted: #616b78;
    --subtle: #8d97a5;
    --primary: #0dbd8b;
    --primary-hover: #09a679;
    --primary-active: #078f68;
    --ring: rgba(13, 189, 139, 0.22);
    --badge-bg: rgba(13, 189, 139, 0.1);
    --badge-border: rgba(13, 189, 139, 0.25);
    --badge-text: #088a64;
    --err-bg: #fef2f2;
    --err-border: #fecaca;
    --err-text: #b91c1c;
    --err-ring: rgba(220, 38, 38, 0.18);
    --ok-bg: #ecfdf5;
    --ok-border: #a7f3d0;
    --ok-text: #065f46;
    --logo-fg: #15191e;
    --shimmer-a: #eef2f6;
    --shimmer-b: #e2e8f0;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0b0f14;
      --bg-accent: rgba(13, 189, 139, 0.09);
      --card: #141a21;
      --card-border: #252f3b;
      --card-shadow: 0 20px 48px -12px rgba(0, 0, 0, 0.65);
      --input-bg: #0e1318;
      --input-border: #2c3746;
      --input-hover: #415166;
      --text: #f3f6f9;
      --muted: #93a0b0;
      --subtle: #687687;
      --primary: #0dbd8b;
      --primary-hover: #13cfa0;
      --primary-active: #0aa97c;
      --ring: rgba(13, 189, 139, 0.26);
      --badge-bg: rgba(13, 189, 139, 0.12);
      --badge-border: rgba(13, 189, 139, 0.28);
      --badge-text: #34e0af;
      --err-bg: rgba(127, 29, 29, 0.28);
      --err-border: rgba(248, 113, 113, 0.38);
      --err-text: #fca5a5;
      --err-ring: rgba(248, 113, 113, 0.22);
      --ok-bg: rgba(6, 78, 59, 0.35);
      --ok-border: rgba(52, 211, 153, 0.4);
      --ok-text: #a7f3d0;
      --logo-fg: #f3f6f9;
      --shimmer-a: #1a222c;
      --shimmer-b: #232e3b;
    }
  }
  * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
  html, body {
    margin: 0;
    padding: 0;
    min-height: 100vh;
    min-height: 100dvh;
    font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    background-color: var(--bg);
    background-image: radial-gradient(circle at 50% 0%, var(--bg-accent) 0%, transparent 62%);
    color: var(--text);
    -webkit-font-smoothing: antialiased;
  }
  body {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    padding: max(20px, env(safe-area-inset-top)) 16px max(24px, env(safe-area-inset-bottom)) 16px;
  }
  .shell {
    width: 100%;
    max-width: 420px;
    animation: cardIn 0.22s cubic-bezier(0.16, 1, 0.3, 1);
  }
  @keyframes cardIn {
    from { opacity: 0; transform: translateY(8px); }
    to   { opacity: 1; transform: translateY(0); }
  }
  .card {
    position: relative;
    overflow: hidden;
    background: var(--card);
    border: 1px solid var(--card-border);
    border-radius: 18px;
    padding: 28px 24px 24px;
    box-shadow: var(--card-shadow);
  }
  .top-loader {
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    height: 3px;
    background: transparent;
    overflow: hidden;
    opacity: 0;
    transition: opacity 0.15s ease;
  }
  .card.is-loading .top-loader {
    opacity: 1;
    background: var(--badge-bg);
  }
  .top-loader::after {
    content: "";
    position: absolute;
    top: 0;
    left: -40%;
    width: 40%;
    height: 100%;
    background: linear-gradient(90deg, transparent, var(--primary), transparent);
    animation: barSlide 1.05s infinite ease-in-out;
  }
  @keyframes barSlide {
    0%   { left: -40%; }
    100% { left: 100%; }
  }
  .brand {
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    margin-bottom: 22px;
  }
  .matrix-mark {
    width: 50px;
    height: 50px;
    border-radius: 14px;
    background: var(--input-bg);
    border: 1px solid var(--card-border);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    color: var(--logo-fg);
    margin-bottom: 14px;
  }
  h1 {
    font-size: 22px;
    font-weight: 700;
    letter-spacing: -0.02em;
    margin: 0 0 6px 0;
    line-height: 1.25;
  }
  .subtitle {
    font-size: 13.5px;
    color: var(--muted);
    margin: 0;
    line-height: 1.45;
  }
  .alert {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 11px 13px;
    border-radius: 12px;
    font-size: 13.5px;
    line-height: 1.45;
    margin-bottom: 16px;
    animation: alertShake 0.28s ease;
  }
  .alert svg {
    width: 18px;
    height: 18px;
    flex-shrink: 0;
    margin-top: 1px;
  }
  .alert-err {
    background: var(--err-bg);
    border: 1px solid var(--err-border);
    color: var(--err-text);
  }
  .alert-ok {
    background: var(--ok-bg);
    border: 1px solid var(--ok-border);
    color: var(--ok-text);
  }
  @keyframes alertShake {
    0%, 100% { transform: translateX(0); }
    25%      { transform: translateX(-4px); }
    75%      { transform: translateX(4px); }
  }
  .field {
    margin-bottom: 15px;
  }
  label {
    display: block;
    font-size: 13px;
    font-weight: 600;
    color: var(--text);
    margin-bottom: 6px;
  }
  .input-box {
    position: relative;
    display: flex;
    align-items: center;
  }
  input[type="text"], input[type="tel"], input[type="password"] {
    -webkit-appearance: none;
    appearance: none;
    width: 100%;
    height: 46px;
    padding: 0 14px;
    font-family: inherit;
    font-size: 16px; /* 16px prevents iOS Safari auto-zoom on focus */
    color: var(--text);
    background: var(--input-bg);
    border: 1px solid var(--input-border);
    border-radius: 11px;
    outline: none;
    transition: border-color 0.15s ease, box-shadow 0.15s ease, background-color 0.15s ease, opacity 0.15s ease;
  }
  input.has-eye { padding-right: 44px; }
  input:hover:not(:disabled):not([readonly]) {
    border-color: var(--input-hover);
  }
  input:focus:not([readonly]) {
    border-color: var(--primary);
    box-shadow: 0 0 0 3.5px var(--ring);
    background: var(--card);
  }
  input.is-invalid {
    border-color: #ef4444;
    box-shadow: 0 0 0 3px var(--err-ring);
  }
  input:disabled, input[readonly] {
    opacity: 0.68;
    pointer-events: none;
  }
  .eye-btn {
    position: absolute;
    right: 6px;
    width: 36px;
    height: 36px;
    border: none;
    border-radius: 8px;
    background: transparent;
    color: var(--muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    padding: 0;
  }
  .eye-btn:hover { color: var(--text); }
  .hint {
    font-size: 12px;
    color: var(--muted);
    margin-top: 5px;
    line-height: 1.4;
  }
  .captcha-area {
    position: relative;
    min-height: 78px;
    display: flex;
    align-items: center;
    justify-content: center;
    margin: 14px 0 16px;
  }
  .captcha-skeleton {
    position: absolute;
    inset: 0;
    border-radius: 10px;
    border: 1px dashed var(--input-border);
    background: linear-gradient(90deg, var(--shimmer-a) 25%, var(--shimmer-b) 50%, var(--shimmer-a) 75%);
    background-size: 200% 100%;
    animation: shimmer 1.4s infinite linear;
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    font-size: 12.5px;
    color: var(--muted);
  }
  @keyframes shimmer {
    0%   { background-position: 200% 0; }
    100% { background-position: -200% 0; }
  }
  .g-recaptcha {
    position: relative;
    z-index: 1;
  }
  .submit-btn {
    width: 100%;
    height: 48px;
    border: none;
    border-radius: 12px;
    background: var(--primary);
    color: #ffffff;
    font-size: 15.5px;
    font-weight: 600;
    letter-spacing: 0.01em;
    cursor: pointer;
    margin-top: 6px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 10px;
    transition: background-color 0.15s ease, transform 0.08s ease, opacity 0.15s ease;
  }
  .submit-btn:hover:not(:disabled) { background: var(--primary-hover); }
  .submit-btn:active:not(:disabled) { background: var(--primary-active); transform: scale(0.992); }
  .submit-btn:disabled { opacity: 0.78; cursor: wait; }
  .spinner {
    width: 19px;
    height: 19px;
    border-radius: 50%;
    border: 2.4px solid rgba(255, 255, 255, 0.32);
    border-top-color: #ffffff;
    animation: spin 0.7s linear infinite;
    flex-shrink: 0;
  }
  .spinner-sm {
    width: 14px;
    height: 14px;
    border-width: 2px;
    border-color: var(--input-border);
    border-top-color: var(--primary);
  }
  @keyframes spin {
    to { transform: rotate(360deg); }
  }
  .footer {
    margin-top: 16px;
    text-align: center;
    font-size: 12px;
    color: var(--subtle);
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
  }
  .hidden { display: none !important; }
  @media (max-width: 440px) {
    body { padding: max(12px, env(safe-area-inset-top)) 12px max(16px, env(safe-area-inset-bottom)) 12px; }
    .card { padding: 24px 18px 20px; border-radius: 16px; }
    h1 { font-size: 20px; }
  }
  @media (max-width: 356px) {
    .g-recaptcha { transform: scale(0.88); transform-origin: center; }
  }
"""

_MATRIX_LOGO_SVG = """<svg width="26" height="26" viewBox="0 0 28 28" fill="none" aria-hidden="true">
  <path d="M5.5 3.5H2.75V24.5H5.5" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
  <path d="M22.5 3.5H25.25V24.5H22.5" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
  <path d="M8.5 18.5V10.2C8.5 9.8 8.8 9.5 9.2 9.5H10.1C10.5 9.5 10.8 9.8 10.8 10.2V11.1C11.4 10.1 12.4 9.4 13.7 9.4C15 9.4 16 10.1 16.5 11.2C17.2 10.1 18.3 9.4 19.7 9.4C21.5 9.4 22.6 10.6 22.6 12.6V18.5H20.1V13.1C20.1 12 19.5 11.4 18.6 11.4C17.6 11.4 17 12.1 17 13.2V18.5H14.5V13.1C14.5 12 13.9 11.4 13 11.4C12 11.4 11.4 12.1 11.4 13.2V18.5H8.5Z" fill="currentColor" transform="translate(-1.5, 0) scale(0.95)"/>
</svg>"""

_ALERT_ICON_SVG = """<svg viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
  <path fill-rule="evenodd" d="M18 10a8 8 0 11-16 0 8 8 0 0116 0zm-8-5a.75.75 0 01.75.75v4.5a.75.75 0 01-1.5 0v-4.5A.75.75 0 0110 5zm0 10a1 1 0 100-2 1 1 0 000 2z" clip-rule="evenodd"/>
</svg>"""

_OK_ICON_SVG = """<svg viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
  <path fill-rule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zm3.857-9.809a.75.75 0 00-1.214-.882l-3.483 4.79-1.88-1.88a.75.75 0 10-1.06 1.061l2.5 2.5a.75.75 0 001.137-.089l4-5.5z" clip-rule="evenodd"/>
</svg>"""

_EYE_BUTTON_HTML = """<button type="button" class="eye-btn" onclick="togglePw(this)" aria-label="Hiện hoặc ẩn mật khẩu" tabindex="-1">
  <svg class="ic-eye" width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M2.06 12.35a1 1 0 0 1 0-.7C3.78 7.5 7.56 5 12 5s8.22 2.5 9.94 6.65a1 1 0 0 1 0 .7C20.22 16.5 16.44 19 12 19s-8.22-2.5-9.94-6.65Z"/><circle cx="12" cy="12" r="3"/></svg>
  <svg class="ic-off hidden" width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c4.44 0 8.22 2.5 9.94 6.65a1 1 0 0 1 0 .7 10.6 10.6 0 0 1-4.12 5.19"/><path d="M6.61 6.61A10.63 10.63 0 0 0 2.06 11.65a1 1 0 0 0 0 .7C3.78 16.5 7.56 19 12 19a10.4 10.4 0 0 0 5.39-1.61"/><line x1="2" y1="2" x2="22" y2="22"/><path d="M9.88 9.88a3 3 0 0 0 4.24 4.24"/></svg>
</button>"""


def _render_oauth_error_page(server_name: str, message: str) -> str:
    esc = html.escape
    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>Lỗi xác thực</title>
<style>{_MATRIX_SHARED_CSS}</style>
</head>
<body>
<div class="shell">
  <div class="card">
    <div class="brand">
      <div class="matrix-mark">{_MATRIX_LOGO_SVG}</div>
      <h1>Không thể xác thực</h1>
      <p class="subtitle">Yêu cầu đăng nhập từ ứng dụng không hợp lệ hoặc đã hết hạn.</p>
    </div>
    <div class="alert alert-err" role="alert">
      {_ALERT_ICON_SVG}
      <div>{esc(message or "Vui lòng đóng cửa sổ này và mở lại từ ứng dụng.")}</div>
    </div>
  </div>
  <div class="footer">Bảo mật theo giao thức Matrix &bull; OAuth 2.0</div>
</div>
</body>
</html>"""


_VN_FULLNAME_WORD_RE = re.compile(
    r"^[A-Za-z\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F\u1E00-\u1EFF]+"
    r"(?:['’-][A-Za-z\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F\u1E00-\u1EFF]+)*$"
)
_VN_MOBILE_PHONE_RE = re.compile(
    r"^0(?:3[2-9]|5[25689]|7[06-9]|8[1-9]|9[0-46-9])[0-9]{7}$"
)


def validate_vietnamese_full_name(
    raw_name: Optional[str],
) -> Tuple[Optional[str], Optional[str]]:
    """Validate & normalize a Vietnamese full name (`>= 2` words, letters only).
    Returns `(normalized_nfc_name, error_message_vi)`."""
    cleaned = unicodedata.normalize(
        "NFC", " ".join(str(raw_name or "").strip().split())
    )
    if not cleaned or len(cleaned) < 3 or len(cleaned) > 80:
        return None, "Họ và tên không hợp lệ."
    words = cleaned.split(" ")
    if len(words) < 2:
        return None, "Họ và tên không hợp lệ."
    for w in words:
        if not _VN_FULLNAME_WORD_RE.match(w):
            return None, "Họ và tên không hợp lệ."
    if max(len(w) for w in words) < 2:
        return None, "Họ và tên không hợp lệ."
    return cleaned, None


def validate_vietnamese_phone(
    raw_phone: Optional[str],
) -> Tuple[Optional[str], Optional[str]]:
    """Validate & normalize a Vietnamese mobile phone number to 10-digit
    `0xxxxxxxxx` format across all active VN mobile carrier prefixes.
    Returns `(normalized_phone, error_message_vi)`."""
    s = str(raw_phone or "").strip()
    if not s:
        return None, "Số điện thoại không hợp lệ."
    compact = re.sub(r"[\s.\-()]+", "", s)
    if compact.startswith("+84"):
        compact = "0" + compact[3:]
    elif compact.startswith("84") and len(compact) == 11:
        compact = "0" + compact[2:]
    if not _VN_MOBILE_PHONE_RE.match(compact):
        return None, "Số điện thoại không hợp lệ."
    return compact, None


def _render_authorize_page(
    *,
    server_name: str,
    mode: str,
    reg_enabled: bool,
    captcha_enabled: bool,
    recaptcha_site_key: str,
    oauth_params: Dict[str, str],
    username_val: str = "",
    full_name_val: str = "",
    phone_val: str = "",
    error_msg: str = "",
    form_action: str = "/oauth2/authorize",
    footer_text: str = "Bảo mật theo giao thức Matrix &bull; OAuth 2.0",
) -> str:
    esc = html.escape
    is_reg = mode == "register"
    reg_closed = is_reg and not reg_enabled
    show_captcha = is_reg and reg_enabled and captcha_enabled and bool(recaptcha_site_key)

    page_title = "Tạo tài khoản" if is_reg else "Đăng nhập"
    subtitle = (
        "Điền thông tin bên dưới để tạo tài khoản mới"
        if is_reg
        else "Đăng nhập vào tài khoản của bạn để tiếp tục"
    )
    submit_label = "Tạo tài khoản" if is_reg else "Đăng nhập"
    loading_label = "Đang tạo tài khoản..." if is_reg else "Đang đăng nhập..."

    hidden_inputs = "\n    ".join(
        f'<input type="hidden" name="{esc(k, True)}" value="{esc(v, True)}">'
        for k, v in oauth_params.items()
        if v != ""
    )

    alert_cls = "" if error_msg else "hidden"
    error_block = f"""<div id="alert-box" class="alert alert-err {alert_cls}" role="alert" aria-live="assertive">
      {_ALERT_ICON_SVG}
      <div id="alert-text">{esc(error_msg)}</div>
    </div>"""

    captcha_script = (
        '<script src="https://www.google.com/recaptcha/api.js?hl=vi&onload=onCaptchaReady&render=explicit" async defer></script>'
        if show_captcha
        else ""
    )
    captcha_section = (
        f"""<div class="captcha-area" id="captcha-area">
      <div class="captcha-skeleton" id="captcha-loader">
        <span class="spinner spinner-sm"></span>
        <span>Đang tải mã bảo mật...</span>
      </div>
      <div id="recaptcha-box" class="g-recaptcha" data-sitekey="{esc(recaptcha_site_key, True)}"></div>
    </div>"""
        if show_captcha
        else ""
    )

    confirm_section = (
        f"""<div class="field">
      <label for="password_confirm">Xác nhận mật khẩu</label>
      <div class="input-box">
        <input type="password" id="password_confirm" name="password_confirm" class="has-eye"
               placeholder="Nhập lại mật khẩu" maxlength="128" autocomplete="new-password" required>
        {_EYE_BUTTON_HTML}
      </div>
    </div>"""
        if is_reg
        else ""
    )

    profile_reg_section = (
        f"""<div class="field">
      <label for="full_name">Họ và tên</label>
      <div class="input-box">
        <input type="text" id="full_name" name="full_name"
               value="{esc(full_name_val, True)}" placeholder="Nhập họ và tên"
               maxlength="80" autocomplete="name" required>
      </div>
    </div>

    <div class="field">
      <label for="phone">Số điện thoại</label>
      <div class="input-box">
        <input type="tel" id="phone" name="phone" inputmode="tel"
               value="{esc(phone_val, True)}" placeholder="Nhập số điện thoại"
               maxlength="20" autocomplete="tel" required>
      </div>
    </div>"""
        if is_reg
        else ""
    )

    user_hint = ""

    pw_autocomplete = "new-password" if is_reg else "current-password"
    pw_placeholder = "Nhập mật khẩu" if is_reg else "Nhập mật khẩu của bạn"
    user_max_len = "32" if is_reg else "64"

    form_html = (
        ""
        if reg_closed
        else f"""<form id="auth-form" method="POST" action="{esc(form_action, True)}" autocomplete="on" novalidate>
    {hidden_inputs}
    <input type="hidden" name="form_mode" value="{esc('register' if is_reg else 'login', True)}">
    <div style="position:absolute;left:-9999px;top:-9999px;width:1px;height:1px;overflow:hidden" aria-hidden="true">
      <input type="text" name="website_url" value="" tabindex="-1" autocomplete="off">
    </div>

    {profile_reg_section}

    <div class="field">
      <label for="username">Tên đăng nhập</label>
      <div class="input-box">
        <input type="text" id="username" name="username"
               value="{esc(username_val, True)}" placeholder="Nhập tên đăng nhập"
               maxlength="{user_max_len}" autocapitalize="none" autocorrect="off"
               spellcheck="false" autocomplete="username" required>
      </div>
      {user_hint}
    </div>

    <div class="field">
      <label for="password">Mật khẩu</label>
      <div class="input-box">
        <input type="password" id="password" name="password" class="has-eye"
               placeholder="{pw_placeholder}" maxlength="128" autocomplete="{pw_autocomplete}" required>
        {_EYE_BUTTON_HTML}
      </div>
    </div>

    {confirm_section}
    {captcha_section}

    <button type="submit" id="submit-btn" class="submit-btn"
            data-default-label="{esc(submit_label, True)}"
            data-loading-label="{esc(loading_label, True)}">
      <span id="btn-spinner" class="spinner hidden" aria-hidden="true"></span>
      <span id="btn-label">{esc(submit_label)}</span>
    </button>
  </form>"""
    )

    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>{esc(page_title)}</title>
{captcha_script}
<style>{_MATRIX_SHARED_CSS}</style>
</head>
<body>
<div class="shell">
  <div class="card" id="auth-card">
    <div class="top-loader" aria-hidden="true"></div>
    <div class="brand">
      <div class="matrix-mark">{_MATRIX_LOGO_SVG}</div>
      <h1>{esc(page_title)}</h1>
      <p class="subtitle">{esc(subtitle)}</p>
    </div>

    {error_block}
    {form_html}
  </div>
  <div class="footer">{footer_text}</div>
</div>
<script>
var captchaWidgetId = null;
var captchaRendered = false;
var isSubmitting = false;
function onCaptchaReady() {{
  var box = document.getElementById('recaptcha-box');
  if (!box || !window.grecaptcha || captchaRendered) return;
  try {{
    captchaWidgetId = window.grecaptcha.render(box, {{
      sitekey: box.getAttribute('data-sitekey'),
      callback: function() {{ clearAlert(); }}
    }});
    captchaRendered = true;
    var loader = document.getElementById('captcha-loader');
    if (loader) loader.classList.add('hidden');
  }} catch (e) {{}}
}}
function togglePw(btn) {{
  if (isSubmitting) return;
  var input = btn.parentElement.querySelector('input');
  if (!input) return;
  var show = input.type === 'password';
  input.type = show ? 'text' : 'password';
  btn.querySelector('.ic-eye').classList.toggle('hidden', show);
  btn.querySelector('.ic-off').classList.toggle('hidden', !show);
}}
function showAlert(msg, badInput) {{
  var box = document.getElementById('alert-box');
  var txt = document.getElementById('alert-text');
  if (!box || !txt) return;
  txt.textContent = msg;
  box.classList.remove('hidden');
  box.style.animation = 'none';
  void box.offsetWidth;
  box.style.animation = '';
  document.querySelectorAll('input.is-invalid').forEach(function(el) {{ el.classList.remove('is-invalid'); }});
  if (badInput) {{
    badInput.classList.add('is-invalid');
    badInput.focus();
  }}
}}
function clearAlert() {{
  var box = document.getElementById('alert-box');
  if (box) box.classList.add('hidden');
  document.querySelectorAll('input.is-invalid').forEach(function(el) {{ el.classList.remove('is-invalid'); }});
}}
function setLoading(active) {{
  isSubmitting = active;
  var card = document.getElementById('auth-card');
  var btn = document.getElementById('submit-btn');
  var sp = document.getElementById('btn-spinner');
  var lbl = document.getElementById('btn-label');
  if (!btn || !card) return;
  card.classList.toggle('is-loading', active);
  btn.disabled = active;
  btn.setAttribute('aria-busy', active ? 'true' : 'false');
  document.querySelectorAll('#auth-form input[type="text"], #auth-form input[type="tel"], #auth-form input[type="password"]').forEach(function(inp) {{
    if (active) inp.setAttribute('readonly', 'readonly');
    else inp.removeAttribute('readonly');
  }});
  if (sp) sp.classList.toggle('hidden', !active);
  if (lbl) lbl.textContent = active ? btn.getAttribute('data-loading-label') : btn.getAttribute('data-default-label');
}}
window.addEventListener('pageshow', function(ev) {{
  if (ev.persisted) setLoading(false);
}});
(function() {{
  var form = document.getElementById('auth-form');
  if (!form) return;
  var isReg = {'true' if is_reg else 'false'};
  var hasCaptcha = {'true' if show_captcha else 'false'};
  var fnEl = document.getElementById('full_name');
  var phEl = document.getElementById('phone');
  var uEl = document.getElementById('username');
  var pEl = document.getElementById('password');
  var cEl = document.getElementById('password_confirm');
  [fnEl, phEl, uEl, pEl, cEl].forEach(function(el) {{
    if (el) el.addEventListener('input', function() {{ el.classList.remove('is-invalid'); }});
  }});
  form.addEventListener('submit', function(ev) {{
    if (isSubmitting) {{
      ev.preventDefault();
      return;
    }}
    if (isReg) {{
      var rawFn = fnEl ? (fnEl.value || '').trim().replace(/\\s+/g, ' ') : '';
      if (rawFn.normalize) rawFn = rawFn.normalize('NFC');
      var fnWords = rawFn ? rawFn.split(' ') : [];
      if (!rawFn || rawFn.length < 3 || rawFn.length > 80 || fnWords.length < 2) {{
        ev.preventDefault();
        showAlert('Họ và tên không hợp lệ.', fnEl);
        return;
      }}
      var fnWordRe = /^[A-Za-z\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F\u1E00-\u1EFF]+(?:['\u2019-][A-Za-z\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F\u1E00-\u1EFF]+)*$/;
      var fnMaxW = 0;
      for (var wi = 0; wi < fnWords.length; wi++) {{
        if (!fnWordRe.test(fnWords[wi])) {{
          ev.preventDefault();
          showAlert('Họ và tên không hợp lệ.', fnEl);
          return;
        }}
        if (fnWords[wi].length > fnMaxW) fnMaxW = fnWords[wi].length;
      }}
      if (fnMaxW < 2) {{
        ev.preventDefault();
        showAlert('Họ và tên không hợp lệ.', fnEl);
        return;
      }}
      var rawPh = phEl ? (phEl.value || '').trim() : '';
      var normPh = rawPh.replace(/[\\s.\\-()]+/g, '');
      if (normPh.indexOf('+84') === 0) normPh = '0' + normPh.slice(3);
      else if (normPh.indexOf('84') === 0 && normPh.length === 11) normPh = '0' + normPh.slice(2);
      if (!rawPh || !/^0(?:3[2-9]|5[25689]|7[06-9]|8[1-9]|9[0-46-9])[0-9]{{7}}$/.test(normPh)) {{
        ev.preventDefault();
        showAlert('Số điện thoại không hợp lệ.', phEl);
        return;
      }}
    }}
    var rawU = (uEl.value || '').trim();
    if (rawU.charAt(0) === '@') rawU = rawU.slice(1);
    var colonIdx = rawU.indexOf(':');
    if (colonIdx > 0) rawU = rawU.slice(0, colonIdx);
    rawU = rawU.trim();
    var minUserLen = isReg ? 3 : 2;
    var maxUserLen = isReg ? 32 : 64;
    if (!rawU || rawU.length < minUserLen || rawU.length > maxUserLen) {{
      ev.preventDefault();
      showAlert('Tên đăng nhập không hợp lệ.', uEl);
      return;
    }}
    if (isReg && !/^[a-z0-9._=\\-\\/]{{3,32}}$/.test(rawU.toLowerCase())) {{
      ev.preventDefault();
      showAlert('Tên đăng nhập không hợp lệ.', uEl);
      return;
    }}
    var pw = pEl.value || '';
    if (!pw || pw.length < 6 || pw.length > 128) {{
      ev.preventDefault();
      showAlert('Mật khẩu không hợp lệ.', pEl);
      return;
    }}
    if (isReg) {{
      if (cEl && (!cEl.value || pw !== cEl.value)) {{
        ev.preventDefault();
        showAlert('Mật khẩu xác nhận không khớp.', cEl);
        return;
      }}
      if (hasCaptcha && window.grecaptcha && captchaRendered) {{
        var token = window.grecaptcha.getResponse(captchaWidgetId);
        if (!token) {{
          ev.preventDefault();
          showAlert('Vui lòng tích xác nhận mã bảo mật reCAPTCHA.');
          return;
        }}
      }}
    }}
    clearAlert();
    setLoading(true);
  }});
}})();
</script>
</body>
</html>"""


class OAuthOpenIdConfigServlet(RestServlet):
    """Serves `GET /oauth2/.well-known/openid-configuration`."""

    PATTERNS = _oauth_pattern(r"/\.well-known/openid-configuration")

    def __init__(self, hs: "HomeServer"):
        super().__init__()
        self.hs = hs

    async def on_GET(self, request: "SynapseRequest") -> Tuple[int, JsonDict]:
        _apply_oauth_security_headers(request)
        return 200, build_elementx_oauth_metadata(self.hs, request=request)


class OAuthRegisterClientServlet(RestServlet):
    """RFC 7591 Dynamic Client Registration (`POST /oauth2/register`)."""

    PATTERNS = _oauth_pattern(r"/register")

    def __init__(self, hs: "HomeServer", store: "StaffStore"):
        super().__init__()
        self.hs = hs
        self.store = store

    async def on_POST(self, request: "SynapseRequest") -> Tuple[int, JsonDict]:
        _apply_oauth_security_headers(request)
        if not _is_native_elementx_sdk_request(request):
            return 403, {
                "error": "access_denied",
                "error_description": "Dynamic client registration is restricted to native Element X clients",
            }
        client_ip = _get_real_client_ip(request)
        if not _OAUTH_GUARD.check_rate(f"dcr:{client_ip}", limit=10, window_sec=60.0):
            return 429, {
                "error": "rate_limited",
                "error_description": "Too many client registrations from this IP",
            }
        try:
            body = parse_json_object_from_request(request)
        except Exception:
            return 400, {
                "error": "invalid_client_metadata",
                "error_description": "Request body must be valid JSON",
            }

        raw_uris = body.get("redirect_uris")
        if (
            not isinstance(raw_uris, list)
            or not raw_uris
            or len(raw_uris) > 6
            or not all(
                isinstance(u, str) and len(u) <= 256 and is_valid_redirect_uri(u)
                for u in raw_uris
            )
        ):
            return 400, {
                "error": "invalid_redirect_uri",
                "error_description": "redirect_uris must be a list of 1..6 valid redirect URIs",
            }

        client_id = "elx_" + secrets.token_urlsafe(18)
        client_name = (
            str(body["client_name"])[:120]
            if isinstance(body.get("client_name"), str)
            else "Element X"
        )
        issued_at = int(time.time())

        metadata: Dict[str, Any] = {
            "client_id": client_id,
            "client_id_issued_at": issued_at,
            "client_name": client_name,
            "redirect_uris": raw_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        }
        for opt_key in (
            "client_uri",
            "logo_uri",
            "tos_uri",
            "policy_uri",
            "application_type",
            "contacts",
        ):
            if opt_key in body and body[opt_key] is not None:
                metadata[opt_key] = body[opt_key]

        await self.store.oauth2_client_create(
            client_id=client_id,
            client_name=client_name,
            redirect_uris=raw_uris,
            metadata=metadata,
        )
        try:
            now_ms = int(self.hs.get_clock().time_msec())
        except Exception:
            now_ms = issued_at * 1000
        _OAUTH_GUARD.register_client_birth(client_id, _ip_subnet(client_ip), now_ms)
        return 201, metadata


class OAuthAuthorizeServlet(RestServlet):
    """Interactive Sign-Up & Sign-In UI (`GET / POST /oauth2/authorize`)."""

    PATTERNS = _oauth_pattern(r"/authorize")

    def __init__(self, hs: "HomeServer", store: "StaffStore"):
        super().__init__()
        self.hs = hs
        self.store = store

    async def _validate_oauth_params(
        self,
        request: "SynapseRequest",
        form: Optional[Dict[str, str]] = None,
    ) -> Tuple[Optional[Dict[str, str]], Optional[Dict[str, Any]], Optional[str]]:
        def _field(name: str, default: str = "") -> str:
            if form and name in form and form[name] != "":
                return str(form[name])
            return _arg_str(request, name, default)

        params = {
            "client_id": _field("client_id").strip(),
            "redirect_uri": _field("redirect_uri").strip(),
            "response_type": _field("response_type", "code").strip(),
            "scope": _field("scope").strip(),
            "state": _field("state"),
            "code_challenge": _field("code_challenge").strip(),
            "code_challenge_method": _field(
                "code_challenge_method", "S256"
            ).strip(),
            "prompt": _field("prompt").strip(),
            "login_hint": _field("login_hint").strip(),
        }
        if not params["client_id"]:
            return None, None, "Thiếu tham số client_id."
        client = await self.store.oauth2_client_get(params["client_id"])
        if client is None:
            return None, None, "Ứng dụng (client_id) không tồn tại hoặc đã hết hạn."
        if not params["redirect_uri"] or params["redirect_uri"] not in client["redirect_uris"]:
            return None, None, "Địa chỉ redirect_uri không khớp với đăng ký của ứng dụng."
        if params["response_type"] != "code":
            return None, None, "Chỉ hỗ trợ response_type=code."
        if not params["code_challenge"] or params["code_challenge_method"] != "S256":
            return None, None, "Yêu cầu bắt buộc PKCE (code_challenge_method=S256)."
        return params, client, None

    def _captcha_settings(self) -> Tuple[bool, str, str, bool]:
        captcha_enabled = bool(
            self.hs.config.captcha.enable_registration_captcha
        )
        site_key = str(self.hs.config.captcha.recaptcha_public_key or "").strip()
        secret_key = str(
            self.hs.config.captcha.recaptcha_private_key or ""
        ).strip()
        configured = bool(
            site_key
            and secret_key
            and not site_key.startswith("__")
            and not secret_key.startswith("__")
        )
        return captcha_enabled, site_key, secret_key, configured

    async def _verify_recaptcha(
        self,
        request: "SynapseRequest",
        secret_key: str,
        form: Optional[Dict[str, str]] = None,
    ) -> Optional[str]:
        captcha_resp = (
            (form or {}).get("g-recaptcha-response")
            or _arg_str(request, "g-recaptcha-response")
        ).strip()
        if not captcha_resp:
            return "Vui lòng tích xác nhận tôi không phải người máy (reCAPTCHA)."
        try:
            http_client = self.hs.get_proxied_http_client()
            resp_body = await http_client.post_urlencoded_get_json(
                self.hs.config.captcha.recaptcha_siteverify_api,
                args={
                    "secret": secret_key,
                    "response": captcha_resp,
                    "remoteip": request.getClientIP(),
                },
            )
            if not bool(resp_body.get("success")):
                return "Xác thực reCAPTCHA không hợp lệ hoặc đã hết hạn, vui lòng thử lại."
            return None
        except Exception:
            logger.exception("STAFF OAuth2: reCAPTCHA verification failed")
            return "Không thể kết nối dịch vụ kiểm tra reCAPTCHA, vui lòng thử lại."

    async def on_OPTIONS(
        self, request: "SynapseRequest"
    ) -> Tuple[int, JsonDict]:
        _apply_oauth_security_headers(request)
        if not _apply_strict_oauth_cors(request, self.hs):
            return 403, {"ok": False, "error": "Origin not permitted"}
        return 204, {}

    def _external_authz_configured(self) -> bool:
        staff_cfg = getattr(self.hs.config, "staff", None)
        return bool(
            staff_cfg is not None
            and getattr(staff_cfg, "staff_elementx_oauth_authorize_url", None)
        )

    async def on_GET(
        self, request: "SynapseRequest"
    ) -> Optional[Tuple[int, JsonDict]]:
        _apply_oauth_security_headers(request)
        if not _apply_strict_oauth_cors(request, self.hs):
            return 403, {"ok": False, "fatal": True, "error": "Nguồn truy cập không hợp lệ."}
        wants_json = _wants_json_response(request)
        client_ip = _get_real_client_ip(request)
        if not _OAUTH_GUARD.check_rate(f"authz_get:{client_ip}", limit=30, window_sec=60.0):
            if wants_json:
                return 429, {"ok": False, "error": "Bạn thao tác quá nhanh. Vui lòng thử lại sau ít phút."}
            respond_with_redirect(request, _BROWSER_FALLBACK_REDIRECT, statusCode=302)
            return None

        # When external GCS bucket UI is active, block all external direct HTML hits to `/oauth2/authorize`
        # (only localhost `[LIVE-6]` automated health verifier may render fallback HTML directly).
        if (
            not wants_json
            and self._external_authz_configured()
            and client_ip not in ("127.0.0.1", "::1", "0.0.0.0")
        ):
            respond_with_redirect(request, _BROWSER_FALLBACK_REDIRECT, statusCode=302)
            return None

        params, client, err = await self._validate_oauth_params(request)
        if err or params is None or client is None:
            if wants_json:
                return 400, {"ok": False, "fatal": True, "error": err or "Yêu cầu OAuth2 không hợp lệ."}
            respond_with_redirect(request, _BROWSER_FALLBACK_REDIRECT, statusCode=302)
            return None

        now_ms = int(self.hs.get_clock().time_msec())

        if wants_json:
            # 1. Verify cryptographic native-SDK launch ticket (`elx_k`) bound to IP subnet & 15m TTL
            launch_ticket = _arg_str(request, "elx_k").strip()
            if not verify_native_launch_ticket(
                self.hs, launch_ticket, ip=client_ip, now_ms=now_ms
            ):
                return 403, {
                    "ok": False,
                    "fatal": True,
                    "error": "Phiên khởi chạy từ ứng dụng không hợp lệ.",
                }

            # 2. Verify client_id freshness (<= 15 min), uncompleted state, and IP subnet match
            db_created_ts = int(client.get("created_ts") or 0)
            if not _OAUTH_GUARD.validate_client_for_authorize(
                params["client_id"], _ip_subnet(client_ip), db_created_ts, now_ms
            ):
                return 403, {
                    "ok": False,
                    "fatal": True,
                    "error": "Phiên đăng nhập đã hết hạn hoặc đã được sử dụng.",
                }

            # 3. ATOMIC SINGLE-OPEN BURN: `(client_id, code_challenge)` can only ever be loaded ONCE
            #    (inside Element X's in-app popup). Any copied URL / Open in Safari / replay is burned!
            view_key = f"{params['client_id']}:{params['code_challenge']}"
            if not _OAUTH_GUARD.claim_single_open_view(view_key):
                return 403, {
                    "ok": False,
                    "fatal": True,
                    "error": "Liên kết xác thực chỉ được sử dụng một lần duy nhất trong ứng dụng.",
                }

        reg_enabled = bool(self.hs.config.registration.enable_registration)
        captcha_enabled, site_key, _, captcha_configured = self._captcha_settings()
        is_create_prompt = params["prompt"] == "create"
        mode = "register" if is_create_prompt else "login"
        initial_user = (
            _normalize_localpart(params["login_hint"], self.hs.hostname)
            if params["login_hint"]
            else ""
        )

        warn = ""
        if is_create_prompt and not reg_enabled:
            warn = "Máy chủ hiện không mở tự đăng ký tài khoản mới. Vui lòng quay lại và đăng nhập bằng tài khoản đã được cấp."
        elif is_create_prompt and reg_enabled and captcha_enabled and not captcha_configured:
            warn = "Máy chủ đang bật bảo vệ Captcha nhưng chưa cấu hình khóa reCAPTCHA."

        challenge_token = mint_oauth_challenge_token(
            self.hs,
            client_id=params["client_id"],
            redirect_uri=params["redirect_uri"],
            code_challenge=params["code_challenge"],
            mode=mode,
            now_ms=now_ms,
        )

        if wants_json:
            return 200, {
                "ok": True,
                "mode": mode,
                "reg_enabled": reg_enabled,
                "captcha_enabled": bool(captcha_enabled and captcha_configured),
                "recaptcha_site_key": site_key if captcha_configured else "",
                "username": initial_user,
                "warning": warn,
                "challenge_token": challenge_token,
            }

        oauth_params_with_tok = dict(params)
        oauth_params_with_tok["challenge_token"] = challenge_token
        page = _render_authorize_page(
            server_name=self.hs.hostname,
            mode=mode,
            reg_enabled=reg_enabled,
            captcha_enabled=captcha_enabled and captcha_configured,
            recaptcha_site_key=site_key if captcha_configured else "",
            oauth_params=oauth_params_with_tok,
            username_val=initial_user,
            error_msg=warn,
        )
        respond_with_html(request, 200, page)
        return None

    async def on_POST(
        self, request: "SynapseRequest"
    ) -> Optional[Tuple[int, JsonDict]]:
        _apply_oauth_security_headers(request)
        if not _apply_strict_oauth_cors(request, self.hs):
            return 403, {"ok": False, "fatal": True, "error": "Nguồn truy cập không hợp lệ."}
        form = _parse_form_or_json(request)
        wants_json = _wants_json_response(request, form)
        client_ip = _get_real_client_ip(request)

        # Anti-bot honeypot field: real humans never see or fill `website_url`
        honeypot = (form.get("website_url") or _arg_str(request, "website_url")).strip()
        if honeypot:
            logger.warning("STAFF OAuth2: blocked honeypot submission from %s", client_ip)
            if wants_json:
                return 403, {"ok": False, "fatal": True, "error": "Yêu cầu bị từ chối."}
            respond_with_redirect(request, _BROWSER_FALLBACK_REDIRECT, statusCode=302)
            return None

        if (
            not wants_json
            and self._external_authz_configured()
            and client_ip not in ("127.0.0.1", "::1", "0.0.0.0")
        ):
            respond_with_redirect(request, _BROWSER_FALLBACK_REDIRECT, statusCode=302)
            return None

        rate_ok = _OAUTH_GUARD.check_rate(
            f"authz_post:{client_ip}", limit=12, window_sec=60.0
        )
        if not rate_ok and wants_json:
            return 429, {
                "ok": False,
                "error": "Bạn gửi yêu cầu quá nhanh. Vui lòng đợi 1 phút rồi thử lại.",
            }

        params, client, err = await self._validate_oauth_params(request, form)
        if err or params is None or client is None:
            if wants_json:
                return 400, {"ok": False, "fatal": True, "error": err or "Yêu cầu OAuth2 không hợp lệ."}
            respond_with_redirect(request, _BROWSER_FALLBACK_REDIRECT, statusCode=302)
            return None

        now_ms = int(self.hs.get_clock().time_msec())
        if wants_json:
            launch_ticket = (
                form.get("elx_k") or _arg_str(request, "elx_k")
            ).strip()
            db_created_ts = int(client.get("created_ts") or 0)
            if not verify_native_launch_ticket(
                self.hs, launch_ticket, ip=client_ip, now_ms=now_ms
            ) or not _OAUTH_GUARD.validate_client_for_authorize(
                params["client_id"], _ip_subnet(client_ip), db_created_ts, now_ms
            ):
                return 403, {
                    "ok": False,
                    "fatal": True,
                    "error": "Phiên xác thực ứng dụng không hợp lệ hoặc đã kết thúc.",
                }

        reg_enabled = bool(self.hs.config.registration.enable_registration)
        captcha_enabled, site_key, secret_key, captcha_configured = (
            self._captcha_settings()
        )
        expected_mode = "register" if params["prompt"] == "create" else "login"
        form_mode = (form.get("form_mode") or _arg_str(request, "form_mode", expected_mode)).strip()
        if form_mode not in ("login", "register"):
            form_mode = expected_mode

        raw_full_name = (
            form.get("full_name") or _arg_str(request, "full_name")
        ).strip()
        raw_phone = (
            form.get("phone") or _arg_str(request, "phone")
        ).strip()
        raw_username = (form.get("username") or _arg_str(request, "username")).strip()
        localpart = _normalize_localpart(raw_username, self.hs.hostname)
        password = form.get("password") if "password" in form else _arg_str(request, "password")
        password_confirm = (
            form.get("password_confirm")
            if "password_confirm" in form
            else _arg_str(request, "password_confirm")
        )
        view_key = f"{params['client_id']}:{params['code_challenge']}"

        def _mint_retry_token() -> str:
            return mint_oauth_challenge_token(
                self.hs,
                client_id=params["client_id"],
                redirect_uri=params["redirect_uri"],
                code_challenge=params["code_challenge"],
                mode=form_mode,
                now_ms=now_ms,
            )

        def _fail(
            message: str, status: int = 200, *, fatal: bool = False
        ) -> Optional[Tuple[int, JsonDict]]:
            if wants_json:
                if fatal or _OAUTH_GUARD.record_popup_fail(view_key) > _MAX_POPUP_FAILS:
                    return 403, {"ok": False, "fatal": True, "error": message}
                return status, {
                    "ok": False,
                    "error": message,
                    "challenge_token": _mint_retry_token(),
                }
            oauth_params_retry = dict(params)
            oauth_params_retry["challenge_token"] = _mint_retry_token()
            page = _render_authorize_page(
                server_name=self.hs.hostname,
                mode=form_mode,
                reg_enabled=reg_enabled,
                captcha_enabled=captcha_enabled and captcha_configured,
                recaptcha_site_key=site_key if captcha_configured else "",
                oauth_params=oauth_params_retry,
                username_val=localpart,
                full_name_val=raw_full_name,
                phone_val=raw_phone,
                error_msg=message,
            )
            respond_with_html(request, 200, page)
            return None

        if not rate_ok:
            return _fail("Bạn gửi yêu cầu quá nhanh. Vui lòng đợi 1 phút rồi thử lại.")

        # Prevent cross-mode tampering: cannot submit register on a login session or vice versa
        if wants_json and form_mode != expected_mode:
            return _fail("Chế độ xác thực không khớp với phiên của ứng dụng.", fatal=True)

        # Verify signed single-use JTI HMAC challenge_token
        submitted_challenge = (
            form.get("challenge_token") or _arg_str(request, "challenge_token")
        ).strip()
        if wants_json or submitted_challenge:
            tok_err = verify_oauth_challenge_token(
                self.hs,
                submitted_challenge,
                client_id=params["client_id"],
                redirect_uri=params["redirect_uri"],
                code_challenge=params["code_challenge"],
                mode=form_mode,
                now_ms=now_ms,
                require_human_delay=(form_mode == "register"),
            )
            if tok_err:
                # Missing/tampered/replayed challenge_token on JSON endpoint is fatal unless it was just fast human typing
                is_fast_click = "quá nhanh" in tok_err
                return _fail(tok_err, fatal=(wants_json and not is_fast_click))

        if not localpart or not password:
            return _fail("Thông tin đăng nhập không hợp lệ.")
        if len(localpart) > 64:
            return _fail("Tên đăng nhập không hợp lệ.")
        if len(password) < 6 or len(password) > 128:
            return _fail("Mật khẩu không hợp lệ.")

        lock_rem = _OAUTH_GUARD.is_locked_out(client_ip, localpart)
        if lock_rem > 0:
            return _fail(
                f"Tài khoản tạm khóa đăng nhập {lock_rem} giây do thử sai quá nhiều lần. Vui lòng đợi rồi thử lại."
            )

        auth_handler = self.hs.get_auth_handler()
        reg_handler = self.hs.get_registration_handler()
        user_id: Optional[str] = None

        if form_mode == "register":
            if not reg_enabled:
                return _fail("Máy chủ hiện đã đóng tự đăng ký tài khoản mới.")
            norm_full_name, fn_err = validate_vietnamese_full_name(raw_full_name)
            if fn_err or not norm_full_name:
                return _fail(fn_err or "Họ và tên không hợp lệ.")
            norm_phone, ph_err = validate_vietnamese_phone(raw_phone)
            if ph_err or not norm_phone:
                return _fail(ph_err or "Số điện thoại không hợp lệ.")
            if len(localpart) < 3 or len(localpart) > 32:
                return _fail("Tên đăng nhập không hợp lệ.")
            if password != password_confirm:
                return _fail("Mật khẩu xác nhận không khớp.")

            try:
                await reg_handler.check_username(localpart)
            except SynapseError as e:
                return _fail(_friendly_synapse_error(e))

            phone_taken_fn = getattr(self.store, "is_phone_number_taken", None)
            if callable(phone_taken_fn) and await phone_taken_fn(norm_phone):
                return _fail("Số điện thoại đã được sử dụng.")

            if not _OAUTH_GUARD.check_rate(
                f"reg_quota:{client_ip}", limit=4, window_sec=600.0
            ):
                return _fail(
                    "Mạng của bạn vừa tạo quá nhiều tài khoản mới. Vui lòng thử lại sau 10 phút."
                )
            if captcha_enabled:
                if not captcha_configured:
                    return _fail(
                        "Máy chủ đang bật bảo vệ Captcha nhưng chưa cấu hình khóa reCAPTCHA."
                    )
                cap_err = await self._verify_recaptcha(request, secret_key, form)
                if cap_err:
                    return _fail(cap_err)

            try:
                # Apply Synapse's registration rate limiter per real client IP
                await self.hs.get_registration_ratelimiter().ratelimit(
                    None, client_ip
                )
            except SynapseError as e:
                return _fail(_friendly_synapse_error(e))
            except Exception:
                pass

            try:
                pw_hash = await auth_handler.hash(password)
                user_id = await reg_handler.register_user(
                    localpart=localpart,
                    password_hash=pw_hash,
                    default_display_name=norm_full_name,
                )
                register_known_real_user(user_id)
                reg_prof_fn = getattr(
                    self.store, "user_profile_register_atomic", None
                )
                if callable(reg_prof_fn):
                    claimed = await reg_prof_fn(
                        user_id=user_id,
                        full_name=norm_full_name,
                        phone_number=norm_phone,
                    )
                    if not claimed:
                        try:
                            from .forge import fake_requester

                            await self.hs.get_deactivate_account_handler().deactivate_account(
                                user_id,
                                erase_data=True,
                                requester=fake_requester(self.hs, user_id),
                                by_admin=True,
                            )
                        except Exception:
                            logger.warning(
                                "STAFF OAuth2: rollback on concurrent duplicate phone failed",
                                exc_info=True,
                            )
                        return _fail("Số điện thoại đã được sử dụng.")
            except SynapseError as e:
                return _fail(_friendly_synapse_error(e))
            except Exception:
                logger.exception("STAFF OAuth2: registration failed for %r", localpart)
                return _fail("Đã xảy ra lỗi khi tạo tài khoản, vui lòng thử lại.")
        else:
            try:
                user_id, _ = await auth_handler.validate_login(
                    login_submission={
                        "type": "m.login.password",
                        "identifier": {"type": "m.id.user", "user": localpart},
                        "password": password,
                    },
                    ratelimit=True,
                )
                _OAUTH_GUARD.clear_auth_failures(client_ip, localpart)
            except (LoginError, SynapseError) as e:
                _OAUTH_GUARD.record_auth_failure(client_ip, localpart)
                return _fail(_friendly_synapse_error(e))
            except Exception:
                logger.exception("STAFF OAuth2: login failed for %r", localpart)
                return _fail("Không thể đăng nhập lúc này, vui lòng thử lại.")

        assert user_id is not None
        requested_device_id = extract_device_id_from_scope(params["scope"])
        client_display_name = client.get("client_name") or "Element X"

        try:
            device_id, access_token, _, _ = await reg_handler.register_device(
                user_id=user_id,
                device_id=requested_device_id,
                initial_display_name=client_display_name,
            )
        except Exception:
            logger.exception(
                "STAFF OAuth2: register_device failed for %s (device=%r)",
                user_id,
                requested_device_id,
            )
            return _fail("Không thể khởi tạo phiên thiết bị, vui lòng thử lại.")

        raw_code = secrets.token_urlsafe(32)
        code_hash = _sha256_hex(raw_code)
        now_ms = int(self.hs.get_clock().time_msec())

        await self.store.oauth2_code_insert(
            code_hash=code_hash,
            client_id=params["client_id"],
            redirect_uri=params["redirect_uri"],
            scope=params["scope"] or "urn:matrix:org.matrix.msc2967.client:api:*",
            code_challenge=params["code_challenge"],
            code_challenge_method=params["code_challenge_method"],
            user_id=user_id,
            device_id=device_id,
            access_token=access_token,
            expires_ts=now_ms + _CODE_TTL_MS,
        )

        _OAUTH_GUARD.mark_client_completed(params["client_id"])

        cb_params: Dict[str, str] = {"code": raw_code}
        if params["state"]:
            cb_params["state"] = params["state"]
        target_url = append_oauth_query_params(params["redirect_uri"], cb_params)

        logger.info(
            "STAFF OAuth2: %s succeeded for user=%s device=%s client=%s",
            form_mode,
            user_id,
            device_id,
            params["client_id"],
        )
        if wants_json:
            acct_session = mint_account_web_session(
                self.hs,
                user_id=user_id,
                device_id=device_id,
                now_ms=now_ms,
            )
            return 200, {
                "ok": True,
                "redirect_uri": target_url,
                "account_session": acct_session,
            }
        respond_with_redirect(request, target_url.encode("utf-8"), statusCode=303)
        return None


class OAuthTokenServlet(RestServlet):
    """RFC 6749 Token Endpoint (`POST /oauth2/token`)."""

    PATTERNS = _oauth_pattern(r"/token")

    def __init__(self, hs: "HomeServer", store: "StaffStore"):
        super().__init__()
        self.hs = hs
        self.store = store

    async def on_POST(self, request: "SynapseRequest") -> Tuple[int, JsonDict]:
        client_ip = _get_real_client_ip(request)
        if not _OAUTH_GUARD.check_rate(f"token:{client_ip}", limit=25, window_sec=60.0):
            return 429, {
                "error": "rate_limited",
                "error_description": "Too many token requests from this IP",
            }
        request.setHeader(b"Cache-Control", b"no-store")
        request.setHeader(b"Pragma", b"no-cache")

        form = _parse_form_or_json(request)
        grant_type = form.get("grant_type", "").strip()
        client_id = form.get("client_id", "").strip()

        if grant_type == "authorization_code":
            code = form.get("code", "").strip()
            redirect_uri = form.get("redirect_uri", "").strip()
            code_verifier = form.get("code_verifier", "").strip()

            if not code or not code_verifier or not client_id:
                return 400, {
                    "error": "invalid_request",
                    "error_description": "Missing code, client_id, or code_verifier",
                }

            row = await self.store.oauth2_code_consume(_sha256_hex(code))
            if row is None:
                return 400, {
                    "error": "invalid_grant",
                    "error_description": "Authorization code is invalid, expired, or already used",
                }

            if row["client_id"] != client_id:
                return 400, {
                    "error": "invalid_grant",
                    "error_description": "client_id mismatch",
                }

            if redirect_uri and row["redirect_uri"] != redirect_uri:
                return 400, {
                    "error": "invalid_grant",
                    "error_description": "redirect_uri mismatch",
                }

            try:
                computed = pkce_s256_challenge(code_verifier)
            except Exception:
                return 400, {
                    "error": "invalid_grant",
                    "error_description": "Malformed code_verifier",
                }

            if not secrets.compare_digest(computed, row["code_challenge"]):
                return 400, {
                    "error": "invalid_grant",
                    "error_description": "PKCE code_verifier verification failed",
                }

            raw_refresh = "elxrt_" + secrets.token_urlsafe(32)
            await self.store.oauth2_refresh_insert(
                refresh_hash=_sha256_hex(raw_refresh),
                client_id=client_id,
                user_id=row["user_id"],
                device_id=row["device_id"],
                access_token=row["access_token"],
                scope=row["scope"],
            )
            record_mode_fn = getattr(self.store, "record_user_client_mode_now", None)
            if callable(record_mode_fn):
                await record_mode_fn(row["user_id"], "elementx")

            return 200, {
                "access_token": row["access_token"],
                "token_type": "Bearer",
                "refresh_token": raw_refresh,
                "scope": row["scope"],
            }

        if grant_type == "refresh_token":
            raw_rt = form.get("refresh_token", "").strip()
            if not raw_rt:
                return 400, {
                    "error": "invalid_request",
                    "error_description": "Missing refresh_token",
                }

            rt_row = await self.store.oauth2_refresh_consume(_sha256_hex(raw_rt))
            if rt_row is None:
                return 400, {
                    "error": "invalid_grant",
                    "error_description": "Refresh token is invalid or revoked",
                }

            if client_id and rt_row["client_id"] != client_id:
                return 400, {
                    "error": "invalid_grant",
                    "error_description": "client_id mismatch",
                }

            # Confirm the underlying Synapse access_token has not been revoked
            main_store = self.hs.get_datastores().main
            tok_info = await main_store.get_user_by_access_token(
                rt_row["access_token"]
            )
            if not tok_info:
                return 400, {
                    "error": "invalid_grant",
                    "error_description": "Underlying session is no longer active",
                }

            new_refresh = "elxrt_" + secrets.token_urlsafe(32)
            await self.store.oauth2_refresh_insert(
                refresh_hash=_sha256_hex(new_refresh),
                client_id=rt_row["client_id"],
                user_id=rt_row["user_id"],
                device_id=rt_row["device_id"],
                access_token=rt_row["access_token"],
                scope=rt_row["scope"],
            )
            touch_mode_fn = getattr(self.store, "touch_user_client_mode", None)
            if callable(touch_mode_fn):
                touch_mode_fn(rt_row["user_id"], "elementx", force=True)
            return 200, {
                "access_token": rt_row["access_token"],
                "token_type": "Bearer",
                "refresh_token": new_refresh,
                "scope": rt_row["scope"],
            }

        return 400, {
            "error": "unsupported_grant_type",
            "error_description": f"Unsupported grant_type: {grant_type!r}",
        }


class OAuthRevokeServlet(RestServlet):
    """RFC 7009 Token Revocation Endpoint (`POST /oauth2/revoke`)."""

    PATTERNS = _oauth_pattern(r"/revoke")

    def __init__(self, hs: "HomeServer", store: "StaffStore"):
        super().__init__()
        self.hs = hs
        self.store = store

    async def on_POST(self, request: "SynapseRequest") -> Tuple[int, JsonDict]:
        client_ip = _get_real_client_ip(request)
        if not _OAUTH_GUARD.check_rate(f"revoke:{client_ip}", limit=25, window_sec=60.0):
            return 429, {
                "error": "rate_limited",
                "error_description": "Too many revocation requests from this IP",
            }
        form = _parse_form_or_json(request)
        token = form.get("token", "").strip()
        if not token:
            return 200, {}

        main_store = self.hs.get_datastores().main
        device_handler = self.hs.get_device_handler()
        auth_handler = self.hs.get_auth_handler()

        # Case 1: refresh_token passed
        if token.startswith("elxrt_"):
            rt_row = await self.store.oauth2_refresh_consume(_sha256_hex(token))
            if rt_row:
                try:
                    if rt_row.get("device_id"):
                        await device_handler.delete_devices(
                            rt_row["user_id"], [rt_row["device_id"]]
                        )
                    else:
                        await auth_handler.delete_access_token(
                            rt_row["access_token"]
                        )
                except Exception:
                    logger.debug("STAFF OAuth2: revoke cleanup ignored error", exc_info=True)
            return 200, {}

        # Case 2: Synapse access_token passed
        await self.store.oauth2_refresh_delete_by_access_token(token)
        try:
            tok_info = await main_store.get_user_by_access_token(token)
            if tok_info:
                if tok_info.device_id:
                    await device_handler.delete_devices(
                        tok_info.user_id, [tok_info.device_id]
                    )
                else:
                    await auth_handler.delete_access_token(token)
        except Exception:
            logger.debug("STAFF OAuth2: access_token revoke ignored error", exc_info=True)

        return 200, {}


class OAuthAccountServlet(RestServlet):
    """MAS-style authenticated self-service account portal (`GET / POST /oauth2/account`).
    Automatically loads the authenticated Element X user's profile, password changer,
    and active sessions list via their revocable HMAC `account_session` (bound to
    their live Synapse `device_id`), while rejecting any direct/unauthenticated browser access."""

    PATTERNS = _oauth_pattern(r"/account")

    def __init__(self, hs: "HomeServer", store: Optional["StaffStore"] = None):
        super().__init__()
        self.hs = hs
        self.store = store

    async def _verify_live_account_session(
        self, request: "SynapseRequest", form: Dict[str, str], now_ms: int
    ) -> Optional[Tuple[str, str, List[JsonDict]]]:
        """Verify `elx_app` capability + `account_session` HMAC + live Synapse device existence."""
        cap = (form.get("elx_app") or _arg_str(request, "elx_app")).strip()
        expected_cap = compute_account_app_capability(self.hs)
        if not cap or not secrets.compare_digest(cap, expected_cap):
            return None

        raw_sess = (
            form.get("account_session") or _arg_str(request, "account_session")
        ).strip()
        if not raw_sess:
            auth_hdr = _req_header_str(request, b"Authorization")
            if auth_hdr.lower().startswith("bearer "):
                raw_sess = auth_hdr[7:].strip()
        parsed = parse_and_verify_account_web_session(
            self.hs, raw_sess, now_ms=now_ms
        )
        if parsed is None:
            return None
        user_id, device_id = parsed

        # Confirm user is not deactivated and `device_id` is still active in Synapse!
        # (Logging out of Element X deletes `device_id`, revoking `account_session` immediately.)
        try:
            main_store = self.hs.get_datastores().main
            if await main_store.get_user_deactivated_status(user_id):
                return None
            devices = await self.hs.get_device_handler().get_devices_by_user(user_id)
        except Exception:
            logger.exception("STAFF OAuth2: failed verifying live device for %s", user_id)
            return None

        if not any(d.get("device_id") == device_id for d in devices):
            return None
        return user_id, device_id, devices

    @staticmethod
    def _format_devices(
        devices: List[JsonDict], current_device_id: str
    ) -> List[Dict[str, Any]]:
        formatted: List[Dict[str, Any]] = []
        for d in devices:
            did = str(d.get("device_id") or "")
            if not did:
                continue
            formatted.append(
                {
                    "device_id": did,
                    "display_name": str(d.get("display_name") or did)[:80],
                    "last_seen_ts": int(d.get("last_seen_ts") or 0),
                    "is_current": did == current_device_id,
                }
            )
        formatted.sort(
            key=lambda item: (0 if item["is_current"] else 1, -item["last_seen_ts"])
        )
        return formatted

    async def on_OPTIONS(
        self, request: "SynapseRequest"
    ) -> Tuple[int, JsonDict]:
        _apply_oauth_security_headers(request)
        if not _apply_strict_oauth_cors(request, self.hs):
            return 403, {"ok": False, "error": "Origin not permitted"}
        return 204, {}

    async def on_GET(
        self, request: "SynapseRequest"
    ) -> Optional[Tuple[int, JsonDict]]:
        _apply_oauth_security_headers(request)
        # All direct GET hits to `/oauth2/account` redirect immediately to Google!
        respond_with_redirect(request, _BROWSER_FALLBACK_REDIRECT, statusCode=302)
        return None

    async def on_POST(
        self, request: "SynapseRequest"
    ) -> Optional[Tuple[int, JsonDict]]:
        _apply_oauth_security_headers(request)
        if not _apply_strict_oauth_cors(request, self.hs):
            return 403, {"ok": False, "fatal": True, "error": "Nguồn truy cập không hợp lệ."}
        form = _parse_form_or_json(request)
        wants_json = _wants_json_response(request, form)
        if not wants_json:
            respond_with_redirect(request, _BROWSER_FALLBACK_REDIRECT, statusCode=302)
            return None

        client_ip = _get_real_client_ip(request)
        honeypot = (form.get("website_url") or _arg_str(request, "website_url")).strip()
        if honeypot:
            return 403, {"ok": False, "fatal": True, "error": "Yêu cầu bị từ chối."}

        op = (form.get("op") or _arg_str(request, "op", "password")).strip().lower()
        rate_limit = 25 if op == "init" else 10
        if not _OAUTH_GUARD.check_rate(
            f"acct_{op}:{client_ip}", limit=rate_limit, window_sec=60.0
        ):
            return 429, {
                "ok": False,
                "error": "Bạn thao tác quá nhanh. Vui lòng đợi 1 phút rồi thử lại.",
            }

        now_ms = int(self.hs.get_clock().time_msec())
        verified = await self._verify_live_account_session(request, form, now_ms)
        if verified is None:
            return 403, {
                "ok": False,
                "fatal": True,
                "error": "Phiên quản lý tài khoản không hợp lệ hoặc đã đăng xuất.",
            }
        user_id, device_id, devices = verified
        localpart = _normalize_localpart(user_id, self.hs.hostname)

        def _mint_acct_challenge() -> str:
            return mint_oauth_challenge_token(
                self.hs,
                client_id=user_id,
                redirect_uri=device_id,
                code_challenge="account_portal",
                mode="account",
                now_ms=now_ms,
            )

        if op == "init":
            displayname = ""
            try:
                dn = await self.hs.get_profile_handler().get_displayname(
                    UserID.from_string(user_id)
                )
                displayname = str(dn or "")
            except Exception:
                displayname = localpart
            return 200, {
                "ok": True,
                "username": localpart,
                "displayname": displayname or localpart,
                "current_device_id": device_id,
                "devices": self._format_devices(devices, device_id),
                "challenge_token": _mint_acct_challenge(),
            }

        # Mutating operations (`profile`, `password`, `revoke_device`) require a valid single-use challenge_token
        submitted_challenge = (
            form.get("challenge_token") or _arg_str(request, "challenge_token")
        ).strip()
        tok_err = verify_oauth_challenge_token(
            self.hs,
            submitted_challenge,
            client_id=user_id,
            redirect_uri=device_id,
            code_challenge="account_portal",
            mode="account",
            now_ms=now_ms,
        )
        if tok_err:
            return 403, {"ok": False, "fatal": True, "error": tok_err}

        if op == "profile":
            new_dn = (form.get("displayname") or "").strip()
            if not new_dn or len(new_dn) > 64:
                return 200, {
                    "ok": False,
                    "error": "Tên hiển thị phải từ 1 đến 64 ký tự.",
                    "challenge_token": _mint_acct_challenge(),
                }
            try:
                target_uid = UserID.from_string(user_id)
                requester = create_requester(target_uid, device_id=device_id)
                await self.hs.get_profile_handler().set_displayname(
                    target_uid, requester, new_dn
                )
                return 200, {
                    "ok": True,
                    "displayname": new_dn,
                    "message": "Đã cập nhật tên hiển thị thành công!",
                    "challenge_token": _mint_acct_challenge(),
                }
            except SynapseError as e:
                return 200, {
                    "ok": False,
                    "error": _friendly_synapse_error(e),
                    "challenge_token": _mint_acct_challenge(),
                }
            except Exception:
                logger.exception("STAFF OAuth2: displayname update failed for %s", user_id)
                return 200, {
                    "ok": False,
                    "error": "Không thể cập nhật tên hiển thị lúc này.",
                    "challenge_token": _mint_acct_challenge(),
                }

        if op == "revoke_device":
            target_dev = (form.get("target_device_id") or "").strip()
            if not target_dev or target_dev == device_id:
                return 200, {
                    "ok": False,
                    "error": "Không thể tự đăng xuất thiết bị đang thao tác tại đây.",
                    "challenge_token": _mint_acct_challenge(),
                }
            if not any(d.get("device_id") == target_dev for d in devices):
                return 200, {
                    "ok": False,
                    "error": "Thiết bị không tồn tại hoặc đã đăng xuất.",
                    "challenge_token": _mint_acct_challenge(),
                }
            try:
                await self.hs.get_device_handler().delete_devices(
                    user_id, [target_dev]
                )
                updated = await self.hs.get_device_handler().get_devices_by_user(
                    user_id
                )
                return 200, {
                    "ok": True,
                    "devices": self._format_devices(updated, device_id),
                    "message": "Đã đăng xuất thiết bị thành công!",
                    "challenge_token": _mint_acct_challenge(),
                }
            except Exception:
                logger.exception("STAFF OAuth2: revoke_device failed for %s", user_id)
                return 200, {
                    "ok": False,
                    "error": "Không thể đăng xuất thiết bị lúc này.",
                    "challenge_token": _mint_acct_challenge(),
                }

        # Default op == "password" (authenticated user — NO username re-entry!)
        old_pw = form.get("old_password") if "old_password" in form else _arg_str(request, "old_password")
        new_pw = form.get("new_password") if "new_password" in form else _arg_str(request, "new_password")
        confirm_pw = (
            form.get("new_password_confirm")
            if "new_password_confirm" in form
            else _arg_str(request, "new_password_confirm")
        )
        lock_rem = _OAUTH_GUARD.is_locked_out(client_ip, localpart)
        if lock_rem > 0:
            return 200, {
                "ok": False,
                "error": f"Tạm khóa đổi mật khẩu {lock_rem} giây do nhập sai quá nhiều lần.",
                "challenge_token": _mint_acct_challenge(),
            }
        if not old_pw or not new_pw:
            return 200, {
                "ok": False,
                "error": "Vui lòng nhập đầy đủ mật khẩu hiện tại và mật khẩu mới.",
                "challenge_token": _mint_acct_challenge(),
            }
        if len(new_pw) < 6 or len(new_pw) > 128:
            return 200, {
                "ok": False,
                "error": "Mật khẩu mới phải có từ 6 đến 128 ký tự.",
                "challenge_token": _mint_acct_challenge(),
            }
        if new_pw != confirm_pw:
            return 200, {
                "ok": False,
                "error": "Mật khẩu mới nhập lại không khớp.",
                "challenge_token": _mint_acct_challenge(),
            }

        auth_handler = self.hs.get_auth_handler()
        try:
            await auth_handler.validate_login(
                login_submission={
                    "type": "m.login.password",
                    "identifier": {"type": "m.id.user", "user": localpart},
                    "password": old_pw,
                },
                ratelimit=True,
            )
            _OAUTH_GUARD.clear_auth_failures(client_ip, localpart)
            pw_hash = await auth_handler.hash(new_pw)
            await self.hs.get_set_password_handler().set_password(
                user_id, pw_hash, logout_devices=False
            )
            return 200, {
                "ok": True,
                "message": "Đã cập nhật mật khẩu thành công!",
                "challenge_token": _mint_acct_challenge(),
            }
        except (LoginError, SynapseError) as e:
            _OAUTH_GUARD.record_auth_failure(client_ip, localpart)
            return 200, {
                "ok": False,
                "error": _friendly_synapse_error(e),
                "challenge_token": _mint_acct_challenge(),
            }
        except Exception:
            logger.exception("STAFF OAuth2: password change failed for %r", localpart)
            return 200, {
                "ok": False,
                "error": "Không thể đổi mật khẩu lúc này, vui lòng thử lại.",
                "challenge_token": _mint_acct_challenge(),
            }


def register_oauth_servlets(
    hs: "HomeServer", store: "StaffStore", resource: "JsonResource"
) -> None:
    OAuthOpenIdConfigServlet(hs).register(resource)
    OAuthRegisterClientServlet(hs, store).register(resource)
    OAuthAuthorizeServlet(hs, store).register(resource)
    OAuthTokenServlet(hs, store).register(resource)
    OAuthRevokeServlet(hs, store).register(resource)
    OAuthAccountServlet(hs, store).register(resource)
    OAuthWebSsoServlet(hs, store).register(resource)


def mint_web_sso_launch_ticket(
    hs: "HomeServer",
    *,
    redirect_url: str,
    mode: str,
    now_ms: int,
    nonce: Optional[str] = None,
) -> str:
    """Mint a 15-min HMAC launch ticket (`elx_web`) binding `(redirect_url, mode)`
    so `auth.html` on Google Cloud Storage Bucket can serve Element Web SSO on
    desktop/mobile browsers while still blocking direct/tampered browser visits."""
    tok_nonce = nonce if nonce is not None else secrets.token_urlsafe(12)
    payload = (
        f"elx_websso_v1|{redirect_url}|{mode}|{now_ms}|{tok_nonce}".encode("utf-8")
    )
    sig = hmac.new(_get_hmac_secret(hs), payload, hashlib.sha256).hexdigest()
    return f"{now_ms}.{tok_nonce}.{sig}"


def verify_web_sso_launch_ticket(
    hs: "HomeServer",
    ticket: str,
    *,
    redirect_url: str,
    mode: str,
    now_ms: int,
) -> Optional[str]:
    """Verify `elx_web` HMAC & 15-min TTL against `(redirect_url, mode)`.
    Returns the ticket `nonce` on success, or `None` if invalid/expired/tampered."""
    if not ticket or len(ticket) > 256:
        return None
    parts = ticket.split(".")
    if len(parts) != 3:
        return None
    ts_str, nonce, sig = parts
    if not ts_str.isdigit() or not nonce or len(sig) != 64:
        return None
    issued_ms = int(ts_str)
    age_ms = now_ms - issued_ms
    if age_ms < -5000 or age_ms > _LAUNCH_TICKET_TTL_MS:
        return None
    expected = mint_web_sso_launch_ticket(
        hs,
        redirect_url=redirect_url,
        mode=mode,
        now_ms=issued_ms,
        nonce=nonce,
    )
    if not secrets.compare_digest(ticket, expected):
        return None
    return nonce


_BUILTIN_TRUSTED_WEB_SSO_ORIGINS = frozenset(
    {
        "https://app.element.io",
        "https://develop.element.io",
        "https://staging.element.io",
        "https://svchat3.domainchung.com",
    }
)


def validate_web_sso_redirect_url(raw_url: str) -> Optional[str]:
    """Strictly validate a Matrix `m.login.sso` `redirectUrl` parameter.
    Permits `https://` web hosts and local loopback `http://localhost` / `http://127.0.0.1`
    (used by desktop Electron local callback & dev). Rejects `javascript:`, `data:`,
    `file:`, non-loopback `http://`, `@` userinfo, backslashes, and control characters."""
    s = str(raw_url or "").strip()
    if not s or len(s) > 1024:
        return None
    if any(ch in s for ch in ("\\", "\r", "\n", "\t", "\x00", " ")):
        return None
    try:
        parsed = urllib.parse.urlsplit(s)
    except Exception:
        return None
    if parsed.username or parsed.password or "@" in parsed.netloc:
        return None
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return None
    scheme = (parsed.scheme or "").lower()
    if scheme == "https":
        if host not in ("localhost", "127.0.0.1") and "." not in host:
            return None
        return s
    if scheme == "http" and host in ("localhost", "127.0.0.1"):
        return s
    return None


def is_trusted_web_sso_redirect_url(
    redirect_url: str, hs: Optional["HomeServer"] = None
) -> bool:
    """Return True if `redirect_url` belongs to an explicitly trusted Element Web
    origin eligible for immediate 303 redirect without an extra phishing-warning step."""
    cleaned = validate_web_sso_redirect_url(redirect_url)
    if not cleaned:
        return False
    parsed = urllib.parse.urlsplit(cleaned)
    host = (parsed.hostname or "").lower()
    scheme = (parsed.scheme or "").lower()
    if host in ("localhost", "127.0.0.1") and scheme in ("http", "https"):
        return True

    trusted: Set[str] = set(_BUILTIN_TRUSTED_WEB_SSO_ORIGINS)
    for host in _get_allowed_public_hosts(hs):
        trusted.add(f"https://{host}")
    if hs is not None:
        try:
            pub = getattr(getattr(hs.config, "server", None), "public_baseurl", "") or ""
            if pub:
                pp = urllib.parse.urlsplit(pub.rstrip("/"))
                if pp.scheme and pp.netloc:
                    trusted.add(f"{pp.scheme.lower()}://{pp.netloc.lower()}")
        except Exception:
            pass
        staff_cfg = getattr(getattr(hs, "config", None), "staff", None)
        if staff_cfg is not None:
            for attr in ("staff_console_origins", "staff_web_sso_trusted_origins"):
                extra = getattr(staff_cfg, attr, None)
                if extra:
                    for item in extra:
                        norm = str(item or "").strip().rstrip("/").lower()
                        if norm:
                            trusted.add(norm)

    origin = f"{scheme}://{parsed.netloc.lower()}"
    return origin in trusted


def append_login_token_to_redirect_url(
    redirect_url: str, login_token: str
) -> str:
    """Append `loginToken` to the query string BEFORE any `#fragment` (required by
    Element Web's `vector/app.tsx`, which parses `window.location.search`)."""
    parts = list(urllib.parse.urlsplit(redirect_url))
    qsl = [
        (k, v)
        for k, v in urllib.parse.parse_qsl(parts[3], keep_blank_values=True)
        if k != "loginToken"
    ]
    qsl.append(("loginToken", login_token))
    parts[3] = urllib.parse.urlencode(qsl)
    return urllib.parse.urlunsplit(parts)


def _render_web_sso_confirm_page(
    display_domain: str,
    final_redirect_url: str,
    cancel_url: str = "https://google.com",
) -> str:
    """Anti-phishing confirmation step shown ONLY when `redirectUrl` points to an
    unrecognized third-party HTTPS domain (official `app.element.io` auto-redirects)."""
    esc = html.escape
    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>Xác nhận đăng nhập</title>
<style>
{_MATRIX_SHARED_CSS}
  .cancel-link {{
    display: flex;
    align-items: center;
    justify-content: center;
    width: 100%;
    height: 44px;
    margin-top: 10px;
    border-radius: 12px;
    border: 1px solid var(--input-border);
    color: var(--muted);
    text-decoration: none;
    font-size: 14.5px;
    font-weight: 600;
    transition: border-color 0.15s ease, color 0.15s ease;
  }}
  .cancel-link:hover {{
    border-color: var(--input-hover);
    color: var(--text);
  }}
</style>
</head>
<body>
<div class="shell">
  <div class="card">
    <div class="brand">
      <div class="matrix-mark">{_MATRIX_LOGO_SVG}</div>
      <h1>Xác nhận tiếp tục</h1>
      <p class="subtitle">Bạn đang cấp quyền đăng nhập cho ứng dụng web tại <strong>{esc(display_domain)}</strong>. Chỉ bấm tiếp tục nếu chính bạn vừa mở trang này.</p>
    </div>
    <a class="submit-btn" style="text-decoration:none" href="{esc(final_redirect_url, True)}" rel="noreferrer noopener">Tiếp tục vào {esc(display_domain)}</a>
    <a class="cancel-link" href="{esc(cancel_url, True)}" rel="noreferrer noopener">Hủy bỏ</a>
  </div>
  <div class="footer">Bảo mật theo giao thức Matrix &bull; Single Sign-On</div>
</div>
</body>
</html>"""


class StaffWebSsoRedirectServlet(RestServlet):
    """Matrix `m.login.sso` + MSC3824 interactive Sign-In & Sign-Up servlet for
    browser-based Element Web clients (`GET / POST /_matrix/client/v3/login/sso/redirect`).

    Enforces the exact same Vietnamese Matrix-styled SSO UI, Vietnamese Full Name
    (`>= 2` words), unique Vietnamese mobile phone number (`staff_user_profiles`),
    Google reCAPTCHA v2, anti-bot honeypot, and single-use HMAC challenge token
    while leaving Element Classic Mobile, Staff PC (`X-STAFF-Client: 1`), and
    Element X Mobile OAuth2 100% untouched."""

    from synapse.api.urls import CLIENT_API_PREFIX as _CLIENT_API_PREFIX
    from synapse.rest.client._base import client_patterns as _client_patterns

    PATTERNS = list(_client_patterns("/login/(cas|sso)/redirect$", v1=True)) + [
        re.compile(
            "^"
            + _CLIENT_API_PREFIX
            + "/(r0|v3)/login/sso/redirect/(?P<idp_id>[A-Za-z0-9_.~-]+)$"
        )
    ]
    CATEGORY = "SSO requests needed for all SSO providers"

    def __init__(self, hs: "HomeServer"):
        super().__init__()
        self.hs = hs

    @property
    def store(self) -> Optional["StaffStore"]:
        return getattr(self.hs, "_staff_store", None)

    def _captcha_settings(self) -> Tuple[bool, str, str, bool]:
        captcha_enabled = bool(self.hs.config.captcha.enable_registration_captcha)
        site_key = str(self.hs.config.captcha.recaptcha_public_key or "").strip()
        secret_key = str(self.hs.config.captcha.recaptcha_private_key or "").strip()
        configured = bool(
            site_key
            and secret_key
            and not site_key.startswith("__")
            and not secret_key.startswith("__")
        )
        return captcha_enabled, site_key, secret_key, configured

    async def _verify_recaptcha(
        self,
        request: "SynapseRequest",
        secret_key: str,
        form: Optional[Dict[str, str]] = None,
    ) -> Optional[str]:
        captcha_resp = (
            (form or {}).get("g-recaptcha-response")
            or _arg_str(request, "g-recaptcha-response")
        ).strip()
        if not captcha_resp:
            return "Vui lòng tích xác nhận tôi không phải người máy (reCAPTCHA)."
        try:
            http_client = self.hs.get_proxied_http_client()
            resp_body = await http_client.post_urlencoded_get_json(
                self.hs.config.captcha.recaptcha_siteverify_api,
                args={
                    "secret": secret_key,
                    "response": captcha_resp,
                    "remoteip": _get_real_client_ip(request),
                },
            )
            if not bool(resp_body.get("success")):
                return "Xác thực reCAPTCHA không hợp lệ hoặc đã hết hạn, vui lòng thử lại."
            return None
        except Exception:
            logger.exception("STAFF Web SSO: reCAPTCHA verification failed")
            return "Không thể kết nối dịch vụ kiểm tra reCAPTCHA, vui lòng thử lại."

    async def _rollback_duplicate_phone_user(self, user_id: str) -> None:
        """Deactivate a newly created user if a concurrent transaction claimed the
        same phone number first. Safe on both master and generic login workers."""
        try:
            if not getattr(self.hs.config.worker, "worker_app", None):
                from .forge import fake_requester

                await self.hs.get_deactivate_account_handler().deactivate_account(
                    user_id,
                    erase_data=True,
                    requester=fake_requester(self.hs, user_id),
                    by_admin=True,
                )
                return
        except Exception:
            logger.warning(
                "STAFF Web SSO: master deactivate_account rollback fallback for %s",
                user_id,
                exc_info=True,
            )
        try:
            db_pool = self.hs.get_datastores().main.db_pool
            await db_pool.simple_update_one(
                table="users",
                keyvalues={"name": user_id},
                updatevalues={"deactivated": 1},
                desc="staff_web_sso_rollback_deactivated",
            )
        except Exception:
            logger.warning(
                "STAFF Web SSO: worker DB deactivate rollback failed for %s",
                user_id,
                exc_info=True,
            )

    async def on_GET(
        self, request: "SynapseRequest", idp_id: Optional[str] = None
    ) -> None:
        _apply_oauth_security_headers(request)
        client_ip = _get_real_client_ip(request)
        if not _OAUTH_GUARD.check_rate(
            f"websso_get:{client_ip}", limit=30, window_sec=60.0
        ):
            respond_with_redirect(request, _BROWSER_FALLBACK_REDIRECT, statusCode=302)
            return None

        redirect_url = validate_web_sso_redirect_url(_arg_str(request, "redirectUrl"))
        if not redirect_url:
            respond_with_redirect(request, _BROWSER_FALLBACK_REDIRECT, statusCode=302)
            return None

        raw_action = (
            _arg_str(request, "action")
            or _arg_str(request, "org.matrix.msc3824.action")
        ).strip().lower()
        is_reg = raw_action == "register"
        mode = "register" if is_reg else "login"
        now_ms = int(self.hs.get_clock().time_msec())

        # When external Google Bucket auth UI (`auth.html`) is configured, mint a
        # cryptographically bound single-open `elx_web` launch ticket and redirect
        # Element Web straight to `https://storage.googleapis.com/.../auth.html`!
        staff_cfg = getattr(self.hs.config, "staff", None)
        ext_authz = (
            getattr(staff_cfg, "staff_elementx_oauth_authorize_url", None)
            if staff_cfg is not None
            else None
        )
        if isinstance(ext_authz, str) and ext_authz.startswith("https://"):
            web_ticket = mint_web_sso_launch_ticket(
                self.hs,
                redirect_url=redirect_url,
                mode=mode,
                now_ms=now_ms,
            )
            bucket_params: Dict[str, str] = {
                "view": "websso",
                "action": mode,
                "redirectUrl": redirect_url,
                "elx_web": web_ticket,
            }
            api_tag = resolve_public_api_tag(self.hs, request)
            if api_tag:
                bucket_params["api"] = api_tag
            bucket_target = append_oauth_query_params(ext_authz, bucket_params)
            respond_with_redirect(
                request, bucket_target.encode("utf-8"), statusCode=302
            )
            return None

        reg_enabled = bool(self.hs.config.registration.enable_registration)
        captcha_enabled, site_key, _, captcha_configured = self._captcha_settings()
        warn = ""
        if is_reg and not reg_enabled:
            warn = "Máy chủ hiện không mở tự đăng ký tài khoản mới. Vui lòng quay lại và đăng nhập bằng tài khoản đã được cấp."
        elif is_reg and reg_enabled and captcha_enabled and not captcha_configured:
            warn = "Máy chủ đang bật bảo vệ Captcha nhưng chưa cấu hình khóa reCAPTCHA."

        challenge_token = mint_oauth_challenge_token(
            self.hs,
            client_id="web_sso",
            redirect_uri=redirect_url,
            code_challenge="web_sso",
            mode=mode,
            now_ms=now_ms,
        )

        page = _render_authorize_page(
            server_name=self.hs.hostname,
            mode=mode,
            reg_enabled=reg_enabled,
            captcha_enabled=captcha_enabled and captcha_configured,
            recaptcha_site_key=site_key if captcha_configured else "",
            oauth_params={
                "redirectUrl": redirect_url,
                "action": mode,
                "challenge_token": challenge_token,
            },
            error_msg=warn,
            form_action="/_matrix/client/v3/login/sso/redirect",
            footer_text="Bảo mật theo giao thức Matrix &bull; Single Sign-On",
        )
        respond_with_html(request, 200, page)
        return None

    async def on_POST(
        self, request: "SynapseRequest", idp_id: Optional[str] = None
    ) -> None:
        _apply_oauth_security_headers(request)
        form = _parse_form_or_json(request)
        client_ip = _get_real_client_ip(request)

        honeypot = (form.get("website_url") or _arg_str(request, "website_url")).strip()
        if honeypot:
            logger.warning("STAFF Web SSO: blocked honeypot submission from %s", client_ip)
            respond_with_redirect(request, _BROWSER_FALLBACK_REDIRECT, statusCode=302)
            return None

        raw_redirect = form.get("redirectUrl") or _arg_str(request, "redirectUrl")
        redirect_url = validate_web_sso_redirect_url(raw_redirect)
        if not redirect_url:
            respond_with_redirect(request, _BROWSER_FALLBACK_REDIRECT, statusCode=302)
            return None

        rate_ok = _OAUTH_GUARD.check_rate(
            f"websso_post:{client_ip}", limit=12, window_sec=60.0
        )
        now_ms = int(self.hs.get_clock().time_msec())

        reg_enabled = bool(self.hs.config.registration.enable_registration)
        captcha_enabled, site_key, secret_key, captcha_configured = (
            self._captcha_settings()
        )

        raw_action = (
            form.get("action")
            or _arg_str(request, "action")
            or _arg_str(request, "org.matrix.msc3824.action")
        ).strip().lower()
        expected_mode = "register" if raw_action == "register" else "login"
        form_mode = (
            form.get("form_mode") or _arg_str(request, "form_mode", expected_mode)
        ).strip().lower()
        if form_mode not in ("login", "register"):
            form_mode = expected_mode

        raw_full_name = (
            form.get("full_name") or _arg_str(request, "full_name")
        ).strip()
        raw_phone = (form.get("phone") or _arg_str(request, "phone")).strip()
        raw_username = (form.get("username") or _arg_str(request, "username")).strip()
        localpart = _normalize_localpart(raw_username, self.hs.hostname)
        password = (
            form.get("password") if "password" in form else _arg_str(request, "password")
        )
        password_confirm = (
            form.get("password_confirm")
            if "password_confirm" in form
            else _arg_str(request, "password_confirm")
        )

        def _mint_retry_token() -> str:
            return mint_oauth_challenge_token(
                self.hs,
                client_id="web_sso",
                redirect_uri=redirect_url,
                code_challenge="web_sso",
                mode=form_mode,
                now_ms=now_ms,
            )

        def _fail(message: str) -> None:
            page = _render_authorize_page(
                server_name=self.hs.hostname,
                mode=form_mode,
                reg_enabled=reg_enabled,
                captcha_enabled=captcha_enabled and captcha_configured,
                recaptcha_site_key=site_key if captcha_configured else "",
                oauth_params={
                    "redirectUrl": redirect_url,
                    "action": form_mode,
                    "challenge_token": _mint_retry_token(),
                },
                username_val=localpart,
                full_name_val=raw_full_name,
                phone_val=raw_phone,
                error_msg=message,
                form_action="/_matrix/client/v3/login/sso/redirect",
                footer_text="Bảo mật theo giao thức Matrix &bull; Single Sign-On",
            )
            respond_with_html(request, 200, page)
            return None

        if not rate_ok:
            return _fail("Bạn gửi yêu cầu quá nhanh. Vui lòng đợi 1 phút rồi thử lại.")

        submitted_challenge = (
            form.get("challenge_token") or _arg_str(request, "challenge_token")
        ).strip()
        tok_err = verify_oauth_challenge_token(
            self.hs,
            submitted_challenge,
            client_id="web_sso",
            redirect_uri=redirect_url,
            code_challenge="web_sso",
            mode=form_mode,
            now_ms=now_ms,
            require_human_delay=(form_mode == "register"),
        )
        if tok_err:
            return _fail(tok_err)

        if not localpart or not password:
            return _fail("Thông tin đăng nhập không hợp lệ.")
        if len(localpart) > 64:
            return _fail("Tên đăng nhập không hợp lệ.")
        if len(password) < 6 or len(password) > 128:
            return _fail("Mật khẩu không hợp lệ.")

        lock_rem = _OAUTH_GUARD.is_locked_out(client_ip, localpart)
        if lock_rem > 0:
            return _fail(
                f"Tài khoản tạm khóa đăng nhập {lock_rem} giây do thử sai quá nhiều lần. Vui lòng đợi rồi thử lại."
            )

        auth_handler = self.hs.get_auth_handler()
        reg_handler = self.hs.get_registration_handler()
        store = self.store
        user_id: Optional[str] = None

        if form_mode == "register":
            if not reg_enabled:
                return _fail("Máy chủ hiện đã đóng tự đăng ký tài khoản mới.")
            norm_full_name, fn_err = validate_vietnamese_full_name(raw_full_name)
            if fn_err or not norm_full_name:
                return _fail(fn_err or "Họ và tên không hợp lệ.")
            norm_phone, ph_err = validate_vietnamese_phone(raw_phone)
            if ph_err or not norm_phone:
                return _fail(ph_err or "Số điện thoại không hợp lệ.")
            if len(localpart) < 3 or len(localpart) > 32:
                return _fail("Tên đăng nhập không hợp lệ.")
            if password != password_confirm:
                return _fail("Mật khẩu xác nhận không khớp.")

            try:
                await reg_handler.check_username(localpart)
            except SynapseError as e:
                return _fail(_friendly_synapse_error(e))

            phone_taken_fn = (
                getattr(store, "is_phone_number_taken", None)
                if store is not None
                else None
            )
            if callable(phone_taken_fn) and await phone_taken_fn(norm_phone):
                return _fail("Số điện thoại đã được sử dụng.")

            if not _OAUTH_GUARD.check_rate(
                f"reg_quota:{client_ip}", limit=4, window_sec=600.0
            ):
                return _fail(
                    "Mạng của bạn vừa tạo quá nhiều tài khoản mới. Vui lòng thử lại sau 10 phút."
                )
            if captcha_enabled:
                if not captcha_configured:
                    return _fail(
                        "Máy chủ đang bật bảo vệ Captcha nhưng chưa cấu hình khóa reCAPTCHA."
                    )
                cap_err = await self._verify_recaptcha(request, secret_key, form)
                if cap_err:
                    return _fail(cap_err)

            try:
                await self.hs.get_registration_ratelimiter().ratelimit(
                    None, client_ip
                )
            except SynapseError as e:
                return _fail(_friendly_synapse_error(e))
            except Exception:
                pass

            try:
                pw_hash = await auth_handler.hash(password)
                user_id = await reg_handler.register_user(
                    localpart=localpart,
                    password_hash=pw_hash,
                    default_display_name=norm_full_name,
                )
                register_known_real_user(user_id)
                reg_prof_fn = (
                    getattr(store, "user_profile_register_atomic", None)
                    if store is not None
                    else None
                )
                if callable(reg_prof_fn):
                    claimed = await reg_prof_fn(
                        user_id=user_id,
                        full_name=norm_full_name,
                        phone_number=norm_phone,
                    )
                    if not claimed:
                        await self._rollback_duplicate_phone_user(user_id)
                        return _fail("Số điện thoại đã được sử dụng.")
            except SynapseError as e:
                return _fail(_friendly_synapse_error(e))
            except Exception:
                logger.exception("STAFF Web SSO: registration failed for %r", localpart)
                return _fail("Đã xảy ra lỗi khi tạo tài khoản, vui lòng thử lại.")
        else:
            try:
                user_id, _ = await auth_handler.validate_login(
                    login_submission={
                        "type": "m.login.password",
                        "identifier": {"type": "m.id.user", "user": localpart},
                        "password": password,
                    },
                    ratelimit=True,
                )
                main_store = self.hs.get_datastores().main
                if await main_store.get_user_deactivated_status(user_id):
                    return _fail(
                        "Tài khoản này đã bị vô hiệu hóa. Vui lòng liên hệ quản trị viên."
                    )
                if await main_store.get_user_locked_status(user_id):
                    return _fail(
                        "Tài khoản này đang bị tạm khóa. Vui lòng liên hệ quản trị viên."
                    )
                _OAUTH_GUARD.clear_auth_failures(client_ip, localpart)
            except (LoginError, SynapseError) as e:
                _OAUTH_GUARD.record_auth_failure(client_ip, localpart)
                return _fail(_friendly_synapse_error(e))
            except Exception:
                logger.exception("STAFF Web SSO: login failed for %r", localpart)
                return _fail("Không thể đăng nhập lúc này, vui lòng thử lại.")

        assert user_id is not None
        try:
            login_token = await auth_handler.create_login_token_for_user_id(
                user_id,
                duration_ms=2 * 60 * 1000,
                auth_provider_id="staff_web_sso",
            )
        except Exception:
            logger.exception(
                "STAFF Web SSO: failed minting login_token for %s", user_id
            )
            return _fail("Không thể khởi tạo phiên đăng nhập, vui lòng thử lại.")

        target_url = append_login_token_to_redirect_url(redirect_url, login_token)
        logger.info(
            "STAFF Web SSO: %s succeeded for user=%s redirect_host=%s",
            form_mode,
            user_id,
            urllib.parse.urlsplit(redirect_url).netloc,
        )

        if is_trusted_web_sso_redirect_url(redirect_url, self.hs):
            respond_with_redirect(request, target_url.encode("utf-8"), statusCode=303)
            return None

        display_domain = urllib.parse.urlsplit(redirect_url).netloc
        confirm_html = _render_web_sso_confirm_page(
            display_domain=display_domain,
            final_redirect_url=target_url,
        )
        respond_with_html(request, 200, confirm_html)
        return None


class OAuthWebSsoServlet(RestServlet):
    """JSON CORS backend (`GET / POST /oauth2/websso`) powering Element Web SSO
    inside the Google Cloud Storage Bucket `auth.html?view=websso` portal.

    Runs on `synapse-main` behind HAProxy's strict `/oauth2/*` Origin ACL
    (`https://storage.googleapis.com` & `https://xchat247.com`), enforcing:
      - Cryptographic `elx_web` launch ticket verification bound to `(redirectUrl, mode)`
      - Atomic single-open popup burn (`websso:<nonce>`) — copied links & F5 reloads fail immediately
      - Single-use HMAC `challenge_token` (`>= 1.2s` human interaction delay on registration)
      - Vietnamese Full Name (`>= 2` words) + Unique Vietnamese Mobile Phone + reCAPTCHA v2
      - Single-use 2-minute Matrix `loginToken` returned to `redirectUrl?loginToken=...`
    """

    PATTERNS = _oauth_pattern(r"/websso")

    def __init__(self, hs: "HomeServer", store: Optional["StaffStore"] = None):
        super().__init__()
        self.hs = hs
        self._store = store

    @property
    def store(self) -> Optional["StaffStore"]:
        return self._store or getattr(self.hs, "_staff_store", None)

    def _captcha_settings(self) -> Tuple[bool, str, str, bool]:
        captcha_enabled = bool(self.hs.config.captcha.enable_registration_captcha)
        site_key = str(self.hs.config.captcha.recaptcha_public_key or "").strip()
        secret_key = str(self.hs.config.captcha.recaptcha_private_key or "").strip()
        configured = bool(
            site_key
            and secret_key
            and not site_key.startswith("__")
            and not secret_key.startswith("__")
        )
        return captcha_enabled, site_key, secret_key, configured

    async def _verify_recaptcha(
        self,
        request: "SynapseRequest",
        secret_key: str,
        form: Optional[Dict[str, str]] = None,
    ) -> Optional[str]:
        captcha_resp = (
            (form or {}).get("g-recaptcha-response")
            or _arg_str(request, "g-recaptcha-response")
        ).strip()
        if not captcha_resp:
            return "Vui lòng tích xác nhận tôi không phải người máy (reCAPTCHA)."
        try:
            http_client = self.hs.get_proxied_http_client()
            resp_body = await http_client.post_urlencoded_get_json(
                self.hs.config.captcha.recaptcha_siteverify_api,
                args={
                    "secret": secret_key,
                    "response": captcha_resp,
                    "remoteip": _get_real_client_ip(request),
                },
            )
            if not bool(resp_body.get("success")):
                return "Xác thực reCAPTCHA không hợp lệ hoặc đã hết hạn, vui lòng thử lại."
            return None
        except Exception:
            logger.exception("STAFF Bucket Web SSO: reCAPTCHA verification failed")
            return "Không thể kết nối dịch vụ kiểm tra reCAPTCHA, vui lòng thử lại."

    async def on_OPTIONS(
        self, request: "SynapseRequest"
    ) -> Tuple[int, JsonDict]:
        _apply_oauth_security_headers(request)
        if not _apply_strict_oauth_cors(request, self.hs):
            return 403, {"ok": False, "error": "Origin not permitted"}
        return 204, {}

    async def on_GET(
        self, request: "SynapseRequest"
    ) -> Optional[Tuple[int, JsonDict]]:
        _apply_oauth_security_headers(request)
        if not _apply_strict_oauth_cors(request, self.hs):
            return 403, {"ok": False, "fatal": True, "error": "Nguồn truy cập không hợp lệ."}
        if not _wants_json_response(request):
            respond_with_redirect(request, _BROWSER_FALLBACK_REDIRECT, statusCode=302)
            return None

        client_ip = _get_real_client_ip(request)
        if not _OAUTH_GUARD.check_rate(f"websso_json_get:{client_ip}", limit=30, window_sec=60.0):
            return 429, {"ok": False, "error": "Bạn thao tác quá nhanh. Vui lòng thử lại sau ít phút."}

        redirect_url = validate_web_sso_redirect_url(_arg_str(request, "redirectUrl"))
        raw_action = _arg_str(request, "action", "login").strip().lower()
        mode = "register" if raw_action == "register" else "login"
        elx_web = _arg_str(request, "elx_web").strip()
        now_ms = int(self.hs.get_clock().time_msec())

        if not redirect_url:
            return 400, {"ok": False, "fatal": True, "error": "Địa chỉ chuyển hướng không hợp lệ."}

        ticket_nonce = verify_web_sso_launch_ticket(
            self.hs,
            elx_web,
            redirect_url=redirect_url,
            mode=mode,
            now_ms=now_ms,
        )
        if not ticket_nonce:
            return 403, {"ok": False, "fatal": True, "error": "Phiên xác thực web không hợp lệ hoặc đã hết hạn."}

        # Atomic single-open burn: F5 reload or copied link opened in another tab fails immediately
        view_key = f"websso:{ticket_nonce}"
        if not _OAUTH_GUARD.claim_single_open_view(view_key):
            return 403, {"ok": False, "fatal": True, "error": "Liên kết xác thực chỉ được sử dụng một lần duy nhất."}

        reg_enabled = bool(self.hs.config.registration.enable_registration)
        captcha_enabled, site_key, _, captcha_configured = self._captcha_settings()
        is_reg = mode == "register"
        warn = ""
        if is_reg and not reg_enabled:
            warn = "Máy chủ hiện không mở tự đăng ký tài khoản mới. Vui lòng quay lại và đăng nhập bằng tài khoản đã được cấp."
        elif is_reg and reg_enabled and captcha_enabled and not captcha_configured:
            warn = "Máy chủ đang bật bảo vệ Captcha nhưng chưa cấu hình khóa reCAPTCHA."

        challenge_token = mint_oauth_challenge_token(
            self.hs,
            client_id="web_sso",
            redirect_uri=redirect_url,
            code_challenge=elx_web,
            mode=mode,
            now_ms=now_ms,
        )
        return 200, {
            "ok": True,
            "mode": mode,
            "reg_enabled": reg_enabled,
            "captcha_enabled": bool(captcha_enabled and captcha_configured),
            "recaptcha_site_key": site_key if captcha_configured else "",
            "warning": warn,
            "challenge_token": challenge_token,
        }

    async def on_POST(
        self, request: "SynapseRequest"
    ) -> Optional[Tuple[int, JsonDict]]:
        _apply_oauth_security_headers(request)
        if not _apply_strict_oauth_cors(request, self.hs):
            return 403, {"ok": False, "fatal": True, "error": "Nguồn truy cập không hợp lệ."}
        form = _parse_form_or_json(request)
        if not _wants_json_response(request, form):
            respond_with_redirect(request, _BROWSER_FALLBACK_REDIRECT, statusCode=302)
            return None

        client_ip = _get_real_client_ip(request)
        honeypot = (form.get("website_url") or _arg_str(request, "website_url")).strip()
        if honeypot:
            logger.warning("STAFF Bucket Web SSO: blocked honeypot from %s", client_ip)
            return 403, {"ok": False, "fatal": True, "error": "Yêu cầu bị từ chối."}

        if not _OAUTH_GUARD.check_rate(f"websso_json_post:{client_ip}", limit=12, window_sec=60.0):
            return 429, {"ok": False, "error": "Bạn gửi yêu cầu quá nhanh. Vui lòng đợi 1 phút rồi thử lại."}

        redirect_url = validate_web_sso_redirect_url(
            form.get("redirectUrl") or _arg_str(request, "redirectUrl")
        )
        raw_action = (
            form.get("action") or _arg_str(request, "action", "login")
        ).strip().lower()
        expected_mode = "register" if raw_action == "register" else "login"
        form_mode = (
            form.get("form_mode") or _arg_str(request, "form_mode", expected_mode)
        ).strip().lower()
        elx_web = (form.get("elx_web") or _arg_str(request, "elx_web")).strip()
        now_ms = int(self.hs.get_clock().time_msec())

        if not redirect_url or form_mode != expected_mode:
            return 403, {"ok": False, "fatal": True, "error": "Phiên xác thực không hợp lệ."}

        ticket_nonce = verify_web_sso_launch_ticket(
            self.hs,
            elx_web,
            redirect_url=redirect_url,
            mode=expected_mode,
            now_ms=now_ms,
        )
        if not ticket_nonce:
            return 403, {"ok": False, "fatal": True, "error": "Phiên xác thực đã hết hạn hoặc không hợp lệ."}

        view_key = f"websso:{ticket_nonce}"
        if view_key in _OAUTH_GUARD._client_meta and _OAUTH_GUARD._client_meta[view_key].get("completed"):
            return 403, {"ok": False, "fatal": True, "error": "Phiên đăng nhập này đã hoàn tất."}

        def _mint_retry_token() -> str:
            return mint_oauth_challenge_token(
                self.hs,
                client_id="web_sso",
                redirect_uri=redirect_url,
                code_challenge=elx_web,
                mode=form_mode,
                now_ms=now_ms,
            )

        def _fail(msg: str, status: int = 200, *, fatal: bool = False) -> Tuple[int, JsonDict]:
            if fatal or _OAUTH_GUARD.record_popup_fail(view_key) > _MAX_POPUP_FAILS:
                return 403, {"ok": False, "fatal": True, "error": msg}
            return status, {
                "ok": False,
                "error": msg,
                "challenge_token": _mint_retry_token(),
            }

        submitted_challenge = (
            form.get("challenge_token") or _arg_str(request, "challenge_token")
        ).strip()
        tok_err = verify_oauth_challenge_token(
            self.hs,
            submitted_challenge,
            client_id="web_sso",
            redirect_uri=redirect_url,
            code_challenge=elx_web,
            mode=form_mode,
            now_ms=now_ms,
            require_human_delay=(form_mode == "register"),
        )
        if tok_err:
            is_fast_click = "quá nhanh" in tok_err
            return _fail(tok_err, fatal=(not is_fast_click))

        reg_enabled = bool(self.hs.config.registration.enable_registration)
        captcha_enabled, _, secret_key, captcha_configured = self._captcha_settings()

        raw_full_name = (form.get("full_name") or _arg_str(request, "full_name")).strip()
        raw_phone = (form.get("phone") or _arg_str(request, "phone")).strip()
        raw_username = (form.get("username") or _arg_str(request, "username")).strip()
        localpart = _normalize_localpart(raw_username, self.hs.hostname)
        password = form.get("password") if "password" in form else _arg_str(request, "password")
        password_confirm = (
            form.get("password_confirm")
            if "password_confirm" in form
            else _arg_str(request, "password_confirm")
        )

        if not localpart or not password:
            return _fail("Thông tin đăng nhập không hợp lệ.")
        if len(localpart) > 64:
            return _fail("Tên đăng nhập không hợp lệ.")
        if len(password) < 6 or len(password) > 128:
            return _fail("Mật khẩu không hợp lệ.")

        lock_rem = _OAUTH_GUARD.is_locked_out(client_ip, localpart)
        if lock_rem > 0:
            return _fail(
                f"Tài khoản tạm khóa đăng nhập {lock_rem} giây do thử sai quá nhiều lần. Vui lòng đợi rồi thử lại."
            )

        auth_handler = self.hs.get_auth_handler()
        reg_handler = self.hs.get_registration_handler()
        store = self.store
        user_id: Optional[str] = None

        if form_mode == "register":
            if not reg_enabled:
                return _fail("Máy chủ hiện đã đóng tự đăng ký tài khoản mới.")
            norm_full_name, fn_err = validate_vietnamese_full_name(raw_full_name)
            if fn_err or not norm_full_name:
                return _fail(fn_err or "Họ và tên không hợp lệ.")
            norm_phone, ph_err = validate_vietnamese_phone(raw_phone)
            if ph_err or not norm_phone:
                return _fail(ph_err or "Số điện thoại không hợp lệ.")
            if len(localpart) < 3 or len(localpart) > 32:
                return _fail("Tên đăng nhập không hợp lệ.")
            if password != password_confirm:
                return _fail("Mật khẩu xác nhận không khớp.")

            try:
                await reg_handler.check_username(localpart)
            except SynapseError as e:
                return _fail(_friendly_synapse_error(e))

            phone_taken_fn = (
                getattr(store, "is_phone_number_taken", None)
                if store is not None
                else None
            )
            if callable(phone_taken_fn) and await phone_taken_fn(norm_phone):
                return _fail("Số điện thoại đã được sử dụng.")

            if not _OAUTH_GUARD.check_rate(f"reg_quota:{client_ip}", limit=4, window_sec=600.0):
                return _fail(
                    "Mạng của bạn vừa tạo quá nhiều tài khoản mới. Vui lòng thử lại sau 10 phút."
                )
            if captcha_enabled:
                if not captcha_configured:
                    return _fail("Máy chủ đang bật bảo vệ Captcha nhưng chưa cấu hình khóa reCAPTCHA.")
                cap_err = await self._verify_recaptcha(request, secret_key, form)
                if cap_err:
                    return _fail(cap_err)

            try:
                await self.hs.get_registration_ratelimiter().ratelimit(None, client_ip)
            except SynapseError as e:
                return _fail(_friendly_synapse_error(e))
            except Exception:
                pass

            try:
                pw_hash = await auth_handler.hash(password)
                user_id = await reg_handler.register_user(
                    localpart=localpart,
                    password_hash=pw_hash,
                    default_display_name=norm_full_name,
                )
                register_known_real_user(user_id)
                reg_prof_fn = (
                    getattr(store, "user_profile_register_atomic", None)
                    if store is not None
                    else None
                )
                if callable(reg_prof_fn):
                    claimed = await reg_prof_fn(
                        user_id=user_id,
                        full_name=norm_full_name,
                        phone_number=norm_phone,
                    )
                    if not claimed:
                        try:
                            from .forge import fake_requester

                            await self.hs.get_deactivate_account_handler().deactivate_account(
                                user_id,
                                erase_data=True,
                                requester=fake_requester(self.hs, user_id),
                                by_admin=True,
                            )
                        except Exception:
                            logger.warning(
                                "STAFF Bucket Web SSO: rollback on duplicate phone failed",
                                exc_info=True,
                            )
                        return _fail("Số điện thoại đã được sử dụng.")
            except SynapseError as e:
                return _fail(_friendly_synapse_error(e))
            except Exception:
                logger.exception("STAFF Bucket Web SSO: registration failed for %r", localpart)
                return _fail("Đã xảy ra lỗi khi tạo tài khoản, vui lòng thử lại.")
        else:
            try:
                user_id, _ = await auth_handler.validate_login(
                    login_submission={
                        "type": "m.login.password",
                        "identifier": {"type": "m.id.user", "user": localpart},
                        "password": password,
                    },
                    ratelimit=True,
                )
                main_store = self.hs.get_datastores().main
                if await main_store.get_user_deactivated_status(user_id):
                    return _fail(
                        "Tài khoản này đã bị vô hiệu hóa. Vui lòng liên hệ quản trị viên."
                    )
                if await main_store.get_user_locked_status(user_id):
                    return _fail(
                        "Tài khoản này đang bị tạm khóa. Vui lòng liên hệ quản trị viên."
                    )
                _OAUTH_GUARD.clear_auth_failures(client_ip, localpart)
            except (LoginError, SynapseError) as e:
                _OAUTH_GUARD.record_auth_failure(client_ip, localpart)
                return _fail(_friendly_synapse_error(e))
            except Exception:
                logger.exception("STAFF Bucket Web SSO: login failed for %r", localpart)
                return _fail("Không thể đăng nhập lúc này, vui lòng thử lại.")

        assert user_id is not None
        try:
            login_token = await auth_handler.create_login_token_for_user_id(
                user_id,
                duration_ms=2 * 60 * 1000,
                auth_provider_id="staff_web_sso",
            )
        except Exception:
            logger.exception("STAFF Bucket Web SSO: failed minting login_token for %s", user_id)
            return _fail("Không thể khởi tạo phiên đăng nhập, vui lòng thử lại.")

        _OAUTH_GUARD.mark_client_completed(view_key)
        target_url = append_login_token_to_redirect_url(redirect_url, login_token)
        trusted = is_trusted_web_sso_redirect_url(redirect_url, self.hs)
        domain = urllib.parse.urlsplit(redirect_url).netloc

        logger.info(
            "STAFF Bucket Web SSO: %s succeeded for user=%s redirect_host=%s trusted=%s",
            form_mode,
            user_id,
            domain,
            trusted,
        )
        return 200, {
            "ok": True,
            "redirect_uri": target_url,
            "trusted_redirect": trusted,
            "redirect_domain": domain,
        }
