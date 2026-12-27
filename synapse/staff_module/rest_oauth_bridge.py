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
import html
import json
import logging
import re
import secrets
import time
import urllib.parse
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from synapse.api.errors import Codes, LoginError, SynapseError
from synapse.http.server import respond_with_html, respond_with_redirect
from synapse.http.servlet import RestServlet, parse_json_object_from_request
from synapse.types import JsonDict

if TYPE_CHECKING:
    from synapse.http.server import JsonResource
    from synapse.http.site import SynapseRequest
    from synapse.server import HomeServer
    from .store import StaffStore

logger = logging.getLogger(__name__)

_CODE_TTL_MS = 5 * 60 * 1000  # 5 minutes
_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9._=\-]{1,64}$")
_REDIRECT_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*:/")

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
    """Validate an OAuth 2.0 native/web redirect URI (forbids fragments & javascript:)."""
    if not uri or not isinstance(uri, str) or "#" in uri:
        return False
    lower = uri.lower()
    if lower.startswith(("javascript:", "data:", "vbscript:", "file:")):
        return False
    if lower.startswith("https://"):
        return len(uri) > len("https://")
    if lower.startswith(("http://127.0.0.1", "http://localhost", "http://[::1]")):
        return True
    # Native mobile custom URI schemes such as `io.element.android.x:/` or `elementx://callback`
    return bool(_REDIRECT_SCHEME_RE.match(uri))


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


def build_elementx_oauth_metadata(hs: "HomeServer") -> Dict[str, Any]:
    """Build MSC2965 / RFC 8414 OAuth 2.0 Authorization Server Metadata."""
    base_url = hs.config.server.public_baseurl.rstrip("/")
    issuer = f"{base_url}/oauth2"
    return {
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}/authorize",
        "token_endpoint": f"{issuer}/token",
        "registration_endpoint": f"{issuer}/register",
        "revocation_endpoint": f"{issuer}/revoke",
        "account_management_uri": f"{issuer}/account",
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
        return "Tên đăng nhập này đã có người sử dụng. Vui lòng chọn tên khác."
    if code == Codes.INVALID_USERNAME:
        return "Tên đăng nhập không hợp lệ (chỉ dùng chữ thường a-z, số 0-9 và ký tự . _ = -)."
    if code == Codes.EXCLUSIVE:
        return "Tên đăng nhập này thuộc danh sách bảo lưu của hệ thống."
    if code == Codes.FORBIDDEN:
        return "Sai tên đăng nhập hoặc mật khẩu."
    if code == Codes.RESOURCE_LIMIT_EXCEEDED or err.code == 429:
        return "Thao tác quá nhanh, vui lòng đợi ít phút rồi thử lại."
    if code == Codes.WEAK_PASSWORD:
        return f"Mật khẩu chưa đạt yêu cầu bảo mật: {msg}"
    return str(msg or "Không thể thực hiện yêu cầu.")


def _oauth_pattern(suffix: str) -> List[re.Pattern]:
    return [re.compile(r"^/oauth2" + suffix + r"$")]


def _render_authorize_page(
    *,
    server_name: str,
    mode: str,
    reg_enabled: bool,
    captcha_enabled: bool,
    recaptcha_site_key: str,
    oauth_params: Dict[str, str],
    username_val: str = "",
    error_msg: str = "",
) -> str:
    esc = html.escape
    is_reg = mode == "register"
    hidden_inputs = "\n".join(
        f'<input type="hidden" name="{esc(k, True)}" value="{esc(v, True)}">'
        for k, v in oauth_params.items()
        if v != ""
    )
    error_block = (
        f'<div class="err" role="alert">{esc(error_msg)}</div>' if error_msg else ""
    )
    captcha_script = (
        '<script src="https://www.google.com/recaptcha/api.js?hl=vi" async defer></script>'
        if (reg_enabled and captcha_enabled and recaptcha_site_key)
        else ""
    )
    captcha_widget = (
        f'<div class="captcha-wrap"><div class="g-recaptcha" data-sitekey="{esc(recaptcha_site_key, True)}"></div></div>'
        if (reg_enabled and captcha_enabled and recaptcha_site_key)
        else ""
    )

    reg_tab_btn = (
        f'<button type="button" id="tab-reg" class="tab {"active" if is_reg else ""}" '
        f'onclick="switchMode(\'register\')">Tạo tài khoản</button>'
        if reg_enabled
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1">
<title>{esc(server_name)} — Tài khoản</title>
{captcha_script}
<style>
  :root {{
    --bg: #f4f6fb;
    --card: #ffffff;
    --text: #0f172a;
    --muted: #64748b;
    --border: #cbd5e1;
    --primary: #0dbd8b;
    --primary-hover: #0aa377;
    --err-bg: #fef2f2;
    --err-border: #fecaca;
    --err-text: #b91c1c;
    --tab-bg: #e2e8f0;
  }}
  @media (prefers-color-scheme: dark) {{
    :root {{
      --bg: #0f1419;
      --card: #182028;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --border: #334155;
      --primary: #0dbd8b;
      --primary-hover: #14d49d;
      --err-bg: #3b1219;
      --err-border: #7f1d1d;
      --err-text: #fca5a5;
      --tab-bg: #0b1015;
    }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    min-height: 100vh;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 16px;
  }}
  .card {{
    width: 100%;
    max-width: 400px;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 22px 20px;
    box-shadow: 0 10px 30px rgba(0,0,0,0.12);
  }}
  .server-badge {{
    font-size: 12px;
    font-weight: 600;
    color: var(--primary);
    text-align: center;
    letter-spacing: 0.03em;
    margin-bottom: 4px;
  }}
  h1 {{
    font-size: 20px;
    margin: 0 0 16px 0;
    text-align: center;
  }}
  .tabs {{
    display: flex;
    background: var(--tab-bg);
    border-radius: 10px;
    padding: 4px;
    margin-bottom: 16px;
    gap: 4px;
  }}
  .tab {{
    flex: 1;
    border: none;
    background: transparent;
    color: var(--muted);
    font-size: 14px;
    font-weight: 600;
    padding: 9px 10px;
    border-radius: 8px;
    cursor: pointer;
  }}
  .tab.active {{
    background: var(--card);
    color: var(--text);
    box-shadow: 0 1px 4px rgba(0,0,0,0.12);
  }}
  .err {{
    background: var(--err-bg);
    border: 1px solid var(--err-border);
    color: var(--err-text);
    padding: 10px 12px;
    border-radius: 10px;
    font-size: 13.5px;
    margin-bottom: 14px;
    line-height: 1.4;
  }}
  label {{
    display: block;
    font-size: 13px;
    font-weight: 600;
    margin-bottom: 5px;
    color: var(--muted);
  }}
  .field {{
    margin-bottom: 13px;
  }}
  input[type="text"], input[type="password"] {{
    width: 100%;
    padding: 11px 12px;
    font-size: 15px;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: transparent;
    color: var(--text);
    outline: none;
  }}
  input:focus {{
    border-color: var(--primary);
  }}
  .hint {{
    font-size: 11.5px;
    color: var(--muted);
    margin-top: 4px;
  }}
  .captcha-wrap {{
    display: flex;
    justify-content: center;
    margin: 12px 0 14px 0;
    overflow-x: auto;
  }}
  .submit-btn {{
    width: 100%;
    border: none;
    border-radius: 10px;
    background: var(--primary);
    color: #ffffff;
    font-size: 15.5px;
    font-weight: 700;
    padding: 12px;
    cursor: pointer;
    margin-top: 4px;
  }}
  .submit-btn:hover {{
    background: var(--primary-hover);
  }}
  .hidden {{ display: none !important; }}
</style>
</head>
<body>
<div class="card">
  <div class="server-badge">{esc(server_name)}</div>
  <h1 id="page-title">{"Tạo tài khoản mới" if is_reg else "Đăng nhập"}</h1>

  <div class="tabs {'hidden' if not reg_enabled else ''}">
    <button type="button" id="tab-login" class="tab {"" if is_reg else "active"}" onclick="switchMode('login')">Đăng nhập</button>
    {reg_tab_btn}
  </div>

  {error_block}

  <form method="POST" action="/oauth2/authorize" autocomplete="on">
    {hidden_inputs}
    <input type="hidden" id="form_mode" name="form_mode" value="{esc('register' if is_reg else 'login', True)}">

    <div class="field">
      <label for="username">Tên đăng nhập</label>
      <input type="text" id="username" name="username" value="{esc(username_val, True)}"
             placeholder="vd: nguyenvana" autocapitalize="none" autocorrect="off" required>
      <div id="user-hint" class="hint {'' if is_reg else 'hidden'}">Chỉ dùng chữ thường (a-z), số (0-9) và . _ -</div>
    </div>

    <div class="field">
      <label for="password">Mật khẩu</label>
      <input type="password" id="password" name="password" placeholder="Nhập mật khẩu" required>
    </div>

    <div id="confirm-wrap" class="field {'' if is_reg else 'hidden'}">
      <label for="password_confirm">Nhập lại mật khẩu</label>
      <input type="password" id="password_confirm" name="password_confirm" placeholder="Nhập lại mật khẩu">
    </div>

    <div id="captcha-section" class="{'' if is_reg else 'hidden'}">
      {captcha_widget}
    </div>

    <button type="submit" id="submit-btn" class="submit-btn">{"Tạo tài khoản" if is_reg else "Đăng nhập"}</button>
  </form>
</div>
<script>
function switchMode(m) {{
  var isReg = (m === 'register');
  document.getElementById('form_mode').value = isReg ? 'register' : 'login';
  document.getElementById('page-title').textContent = isReg ? 'Tạo tài khoản mới' : 'Đăng nhập';
  document.getElementById('submit-btn').textContent = isReg ? 'Tạo tài khoản' : 'Đăng nhập';
  document.getElementById('confirm-wrap').classList.toggle('hidden', !isReg);
  document.getElementById('user-hint').classList.toggle('hidden', !isReg);
  var cap = document.getElementById('captcha-section');
  if (cap) cap.classList.toggle('hidden', !isReg);
  var tl = document.getElementById('tab-login');
  var tr = document.getElementById('tab-reg');
  if (tl) tl.classList.toggle('active', !isReg);
  if (tr) tr.classList.toggle('active', isReg);
}}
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
        return 200, build_elementx_oauth_metadata(self.hs)


class OAuthRegisterClientServlet(RestServlet):
    """RFC 7591 Dynamic Client Registration (`POST /oauth2/register`)."""

    PATTERNS = _oauth_pattern(r"/register")

    def __init__(self, hs: "HomeServer", store: "StaffStore"):
        super().__init__()
        self.hs = hs
        self.store = store

    async def on_POST(self, request: "SynapseRequest") -> Tuple[int, JsonDict]:
        try:
            body = parse_json_object_from_request(request)
        except Exception:
            return 400, {
                "error": "invalid_client_metadata",
                "error_description": "Request body must be valid JSON",
            }

        raw_uris = body.get("redirect_uris")
        if not isinstance(raw_uris, list) or not raw_uris or not all(
            isinstance(u, str) and is_valid_redirect_uri(u) for u in raw_uris
        ):
            return 400, {
                "error": "invalid_redirect_uri",
                "error_description": "redirect_uris must be a non-empty list of valid redirect URIs",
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
        return 201, metadata


class OAuthAuthorizeServlet(RestServlet):
    """Interactive Sign-Up & Sign-In UI (`GET / POST /oauth2/authorize`)."""

    PATTERNS = _oauth_pattern(r"/authorize")

    def __init__(self, hs: "HomeServer", store: "StaffStore"):
        super().__init__()
        self.hs = hs
        self.store = store

    async def _validate_oauth_params(
        self, request: "SynapseRequest"
    ) -> Tuple[Optional[Dict[str, str]], Optional[Dict[str, Any]], Optional[str]]:
        params = {
            "client_id": _arg_str(request, "client_id").strip(),
            "redirect_uri": _arg_str(request, "redirect_uri").strip(),
            "response_type": _arg_str(request, "response_type", "code").strip(),
            "scope": _arg_str(request, "scope").strip(),
            "state": _arg_str(request, "state"),
            "code_challenge": _arg_str(request, "code_challenge").strip(),
            "code_challenge_method": _arg_str(
                request, "code_challenge_method", "S256"
            ).strip(),
            "prompt": _arg_str(request, "prompt").strip(),
            "login_hint": _arg_str(request, "login_hint").strip(),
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
        self, request: "SynapseRequest", secret_key: str
    ) -> Optional[str]:
        captcha_resp = _arg_str(request, "g-recaptcha-response").strip()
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

    async def on_GET(self, request: "SynapseRequest") -> None:
        params, _, err = await self._validate_oauth_params(request)
        if err or params is None:
            respond_with_html(
                request,
                400,
                f"<!DOCTYPE html><html><meta charset='utf-8'><body><h3>Lỗi yêu cầu OAuth2</h3><p>{html.escape(err or '')}</p></body></html>",
            )
            return None

        reg_enabled = bool(self.hs.config.registration.enable_registration)
        captcha_enabled, site_key, _, captcha_configured = self._captcha_settings()
        want_register = params["prompt"] == "create" and reg_enabled
        mode = "register" if want_register else "login"
        initial_user = _normalize_localpart(params["login_hint"], self.hs.hostname) if params["login_hint"] else ""

        warn = ""
        if params["prompt"] == "create" and not reg_enabled:
            warn = "Máy chủ hiện chỉ cho phép đăng nhập bằng tài khoản đã được cấp."
        elif want_register and captcha_enabled and not captcha_configured:
            warn = "Máy chủ đang bật Captcha nhưng chưa cấu hình khóa reCAPTCHA."

        page = _render_authorize_page(
            server_name=self.hs.hostname,
            mode=mode,
            reg_enabled=reg_enabled,
            captcha_enabled=captcha_enabled and captcha_configured,
            recaptcha_site_key=site_key if captcha_configured else "",
            oauth_params=params,
            username_val=initial_user,
            error_msg=warn,
        )
        respond_with_html(request, 200, page)
        return None

    async def on_POST(self, request: "SynapseRequest") -> None:
        params, client, err = await self._validate_oauth_params(request)
        if err or params is None or client is None:
            respond_with_html(
                request,
                400,
                f"<!DOCTYPE html><html><meta charset='utf-8'><body><h3>Lỗi yêu cầu OAuth2</h3><p>{html.escape(err or '')}</p></body></html>",
            )
            return None

        reg_enabled = bool(self.hs.config.registration.enable_registration)
        captcha_enabled, site_key, secret_key, captcha_configured = (
            self._captcha_settings()
        )
        form_mode = _arg_str(request, "form_mode", "login").strip()
        if form_mode not in ("login", "register"):
            form_mode = "login"

        raw_username = _arg_str(request, "username").strip()
        localpart = _normalize_localpart(raw_username, self.hs.hostname)
        password = _arg_str(request, "password")
        password_confirm = _arg_str(request, "password_confirm")

        def _render_err(message: str) -> None:
            page = _render_authorize_page(
                server_name=self.hs.hostname,
                mode=form_mode,
                reg_enabled=reg_enabled,
                captcha_enabled=captcha_enabled and captcha_configured,
                recaptcha_site_key=site_key if captcha_configured else "",
                oauth_params=params,
                username_val=localpart,
                error_msg=message,
            )
            respond_with_html(request, 200, page)

        if not localpart or not password:
            _render_err("Vui lòng nhập đầy đủ tên đăng nhập và mật khẩu.")
            return None

        auth_handler = self.hs.get_auth_handler()
        reg_handler = self.hs.get_registration_handler()
        user_id: Optional[str] = None

        if form_mode == "register":
            if not reg_enabled:
                _render_err("Máy chủ hiện đã đóng tự đăng ký tài khoản mới.")
                return None
            if len(password) < 6:
                _render_err("Mật khẩu phải có ít nhất 6 ký tự.")
                return None
            if password_confirm and password != password_confirm:
                _render_err("Mật khẩu nhập lại không khớp.")
                return None
            if captcha_enabled:
                if not captcha_configured:
                    _render_err(
                        "Máy chủ đang bật bảo vệ Captcha nhưng chưa cấu hình khóa reCAPTCHA."
                    )
                    return None
                cap_err = await self._verify_recaptcha(request, secret_key)
                if cap_err:
                    _render_err(cap_err)
                    return None

            try:
                # Apply Synapse's registration rate limiter per client IP
                await self.hs.get_registration_ratelimiter().ratelimit(
                    None, request.getClientIP()
                )
            except SynapseError as e:
                _render_err(_friendly_synapse_error(e))
                return None
            except Exception:
                pass

            try:
                await reg_handler.check_username(localpart)
                pw_hash = await auth_handler.hash(password)
                user_id = await reg_handler.register_user(
                    localpart=localpart,
                    password_hash=pw_hash,
                )
            except SynapseError as e:
                _render_err(_friendly_synapse_error(e))
                return None
            except Exception:
                logger.exception("STAFF OAuth2: registration failed for %r", localpart)
                _render_err("Đã xảy ra lỗi khi tạo tài khoản, vui lòng thử lại.")
                return None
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
            except (LoginError, SynapseError) as e:
                _render_err(_friendly_synapse_error(e))
                return None
            except Exception:
                logger.exception("STAFF OAuth2: login failed for %r", localpart)
                _render_err("Không thể đăng nhập lúc này, vui lòng thử lại.")
                return None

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
            _render_err("Không thể khởi tạo phiên thiết bị, vui lòng thử lại.")
            return None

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
    """Self-service password management page (`GET / POST /oauth2/account`)."""

    PATTERNS = _oauth_pattern(r"/account")

    def __init__(self, hs: "HomeServer"):
        super().__init__()
        self.hs = hs

    def _render(self, msg: str = "", ok: bool = False, username: str = "") -> str:
        esc = html.escape
        banner = ""
        if msg:
            cls = "ok" if ok else "err"
            banner = f'<div class="{cls}">{esc(msg)}</div>'
        return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1">
<title>{esc(self.hs.hostname)} — Quản lý tài khoản</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: #0f1419; color: #f1f5f9; display: flex; justify-content: center;
         align-items: center; min-height: 100vh; margin: 0; padding: 16px; }}
  .card {{ width: 100%; max-width: 400px; background: #182028; border: 1px solid #334155;
           border-radius: 16px; padding: 22px 20px; }}
  h1 {{ font-size: 19px; margin: 0 0 16px 0; text-align: center; }}
  label {{ display: block; font-size: 13px; color: #94a3b8; margin-bottom: 5px; font-weight: 600; }}
  input {{ width: 100%; box-sizing: border-box; padding: 11px 12px; margin-bottom: 13px;
           border-radius: 10px; border: 1px solid #334155; background: transparent; color: #f1f5f9; font-size: 15px; }}
  button {{ width: 100%; padding: 12px; border: none; border-radius: 10px; background: #0dbd8b;
            color: #fff; font-weight: 700; font-size: 15px; cursor: pointer; }}
  .err {{ background: #3b1219; border: 1px solid #7f1d1d; color: #fca5a5; padding: 10px 12px; border-radius: 10px; margin-bottom: 14px; font-size: 13.5px; }}
  .ok  {{ background: #064e3b; border: 1px solid #059669; color: #a7f3d0; padding: 10px 12px; border-radius: 10px; margin-bottom: 14px; font-size: 13.5px; }}
</style>
</head>
<body>
<div class="card">
  <h1>Đổi mật khẩu tài khoản</h1>
  {banner}
  <form method="POST" action="/oauth2/account">
    <label for="username">Tên đăng nhập</label>
    <input type="text" id="username" name="username" value="{esc(username, True)}" autocapitalize="none" required>
    <label for="old_password">Mật khẩu hiện tại</label>
    <input type="password" id="old_password" name="old_password" required>
    <label for="new_password">Mật khẩu mới</label>
    <input type="password" id="new_password" name="new_password" required>
    <label for="new_password_confirm">Nhập lại mật khẩu mới</label>
    <input type="password" id="new_password_confirm" name="new_password_confirm" required>
    <button type="submit">Cập nhật mật khẩu</button>
  </form>
</div>
</body>
</html>"""

    async def on_GET(self, request: "SynapseRequest") -> None:
        respond_with_html(request, 200, self._render())
        return None

    async def on_POST(self, request: "SynapseRequest") -> None:
        localpart = _normalize_localpart(_arg_str(request, "username"), self.hs.hostname)
        old_pw = _arg_str(request, "old_password")
        new_pw = _arg_str(request, "new_password")
        confirm_pw = _arg_str(request, "new_password_confirm")

        if not localpart or not old_pw or not new_pw:
            respond_with_html(request, 200, self._render("Vui lòng điền đầy đủ thông tin.", username=localpart))
            return None
        if len(new_pw) < 6:
            respond_with_html(request, 200, self._render("Mật khẩu mới phải có ít nhất 6 ký tự.", username=localpart))
            return None
        if new_pw != confirm_pw:
            respond_with_html(request, 200, self._render("Mật khẩu mới nhập lại không khớp.", username=localpart))
            return None

        auth_handler = self.hs.get_auth_handler()
        try:
            user_id, _ = await auth_handler.validate_login(
                login_submission={
                    "type": "m.login.password",
                    "identifier": {"type": "m.id.user", "user": localpart},
                    "password": old_pw,
                },
                ratelimit=True,
            )
            pw_hash = await auth_handler.hash(new_pw)
            await self.hs.get_set_password_handler().set_password(
                user_id, pw_hash, logout_devices=False
            )
            respond_with_html(
                request,
                200,
                self._render("Đã cập nhật mật khẩu thành công!", ok=True, username=localpart),
            )
        except (LoginError, SynapseError) as e:
            respond_with_html(
                request,
                200,
                self._render(_friendly_synapse_error(e), username=localpart),
            )
        except Exception:
            logger.exception("STAFF OAuth2: password change failed for %r", localpart)
            respond_with_html(
                request,
                200,
                self._render("Không thể đổi mật khẩu lúc này, vui lòng thử lại.", username=localpart),
            )
        return None


def register_oauth_servlets(
    hs: "HomeServer", store: "StaffStore", resource: "JsonResource"
) -> None:
    OAuthOpenIdConfigServlet(hs).register(resource)
    OAuthRegisterClientServlet(hs, store).register(resource)
    OAuthAuthorizeServlet(hs, store).register(resource)
    OAuthTokenServlet(hs, store).register(resource)
    OAuthRevokeServlet(hs, store).register(resource)
    OAuthAccountServlet(hs).register(resource)
