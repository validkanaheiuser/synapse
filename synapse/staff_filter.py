#
# STAFF mod — shared filter helpers
#
# This module is imported by the core patches (visibility.py, sync.py,
# pagination.py, room.py REST servlets, user_directory.py REST servlet,
# relations.py REST servlet).  All STAFF-mode decisions go through here so
# the patches stay short and the conflict surface during git updates stays
# small.
#

import hashlib
import json
import logging
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Dict, FrozenSet, Iterable, List, Optional

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from synapse.server import HomeServer
    from synapse.types import Requester
    from twisted.web.iweb import IRequest


# === AGENT I (S15): memoisation slot for `get_hidden_state_types(hs)`.
# We cache the computed frozenset on the HomeServer so the override is
# read from config exactly once per process.  Stored under a dunder
# attribute name to avoid colliding with anything user-facing.
_HIDDEN_STATE_TYPES_ATTR = "_staff_hidden_state_types_cached"
# === END AGENT I ===


# Default header that the STAFF element-desktop variant sends on every
# request.  Configurable via `staff.staff_header_name` / `staff_header_value`
# in homeserver.yaml.
STAFF_HEADER_NAME = b"X-STAFF-Client"
STAFF_HEADER_VALUE = b"1"


# State event types that Element clients render as visible "system messages"
# in the timeline.  When a non-staff client reads /sync, events of these
# types are relocated from `timeline.events` into `state.events` so the
# client's room model still updates but no system-message tile appears.
# Verified safe on element-web (shouldHideEvent.ts, MessagePanel.tsx),
# element-android (RoomSyncHandler.kt), element-ios (RoomBubbleCellData.m).
HIDDEN_STATE_TYPES = frozenset(
    {
        "m.room.member",
        "m.room.power_levels",
        "m.room.join_rules",
        "m.room.history_visibility",
        "m.room.guest_access",
        "m.room.encryption",
        "m.room.canonical_alias",
        "m.room.name",
        "m.room.topic",
        "m.room.avatar",
        "m.room.create",
        "m.room.server_acl",
        "m.room.pinned_events",
        # widgets — F16/F17.  Element renders "X added a widget" notices
        # otherwise (NoticeEventFormatter.kt, EventFormatter.m).
        "im.vector.modular.widgets",
        "m.widget",
    }
)


def _read_header_bytes(request: "IRequest", name: bytes) -> Optional[bytes]:
    if request is None:
        return None
    try:
        val = request.getHeader(name)
        if val is None:
            val = request.getHeader(name.lower())
        if val is None and isinstance(name, bytes):
            val = request.getHeader(name.decode("ascii", errors="ignore"))
        if val is None and isinstance(name, str):
            val = request.getHeader(name.encode("ascii", errors="ignore"))
        return val
    except Exception:
        return None


def has_staff_header(
    request: "IRequest",
    header_name: bytes = STAFF_HEADER_NAME,
    header_value: bytes = STAFF_HEADER_VALUE,
) -> bool:
    """Cheap, sync header check.  Does NOT consult the DB allowlist."""
    raw = _read_header_bytes(request, header_name)
    if raw is None:
        raw = _read_header_bytes(request, b"x-staff-client")
    if raw is None:
        raw = _read_header_bytes(request, b"X-STAFF-Client")
    if raw is None:
        return False
    if isinstance(raw, str):
        raw = raw.encode("ascii", errors="ignore")
    val = raw.strip()
    return val in (header_value, header_value.lower(), b"1", b"true", b"True")


def is_staff_client_http_request(
    request: Optional["IRequest"],
    hs: Optional["HomeServer"] = None,
) -> bool:
    """Return True if `request` carries the configured STAFF client header
    (default `X-STAFF-Client: 1`), regardless of whether the authenticated
    account is in `staff_users`."""
    if request is None:
        return False
    header_name = STAFF_HEADER_NAME
    header_value = STAFF_HEADER_VALUE
    if hs is not None:
        staff_cfg = getattr(getattr(hs, "config", None), "staff", None)
        if staff_cfg is not None:
            if not getattr(staff_cfg, "staff_enabled", True):
                return False
            cfg_name = getattr(staff_cfg, "staff_header_name", None)
            cfg_val = getattr(staff_cfg, "staff_header_value", None)
            if isinstance(cfg_name, str) and cfg_name:
                header_name = cfg_name.encode("ascii", errors="ignore")
            if isinstance(cfg_val, str) and cfg_val:
                header_value = cfg_val.encode("ascii", errors="ignore")
    return has_staff_header(request, header_name, header_value)


def mark_current_context_staff_client(
    request: Optional["IRequest"],
    hs: Optional["HomeServer"] = None,
) -> bool:
    """Propagate the HTTP request's STAFF client flag onto the active
    `LoggingContext.request` (if present) and return the resolved boolean."""
    flag = is_staff_client_http_request(request, hs)
    try:
        from synapse.logging.context import current_context

        ctx = current_context()
        req_ctx = getattr(ctx, "request", None)
        if req_ctx is not None:
            req_ctx.is_staff_client = flag
    except Exception:
        pass
    return flag


def is_current_context_staff_client(
    hs: Optional["HomeServer"] = None,
) -> bool:
    """Return True when the active `LoggingContext` belongs to an HTTP request
    from the STAFF client (`X-STAFF-Client: 1`)."""
    if hs is not None:
        staff_cfg = getattr(getattr(hs, "config", None), "staff", None)
        if staff_cfg is not None and not getattr(staff_cfg, "staff_enabled", True):
            return False
    try:
        from synapse.logging.context import current_context

        ctx = current_context()
        req_ctx = getattr(ctx, "request", None)
        return bool(getattr(req_ctx, "is_staff_client", False))
    except Exception:
        return False


async def is_staff_request(
    request: Optional["IRequest"],
    hs: "HomeServer",
    requester: Optional["Requester"] = None,
) -> bool:
    """Definitive STAFF check: header present AND requester user_id is in
    the staff_users DB allowlist.

    Both halves must succeed.  If staff mode is disabled in config, always
    returns False (callers behave like upstream Synapse).

    `requester` is optional — if not provided and the request has been
    authenticated, callers should still pass it; we fall back to None which
    causes the result to be False (no staff for unauthenticated requests).
    """
    config = hs.config.staff
    if not config.staff_enabled:
        return False

    header_name = config.staff_header_name.encode("ascii")
    header_value = config.staff_header_value.encode("ascii")
    if not has_staff_header(request, header_name, header_value):
        return False

    if requester is None:
        return False

    user_id = requester.user.to_string()
    # The staff allowlist lives on the StaffStore (attached as
    # `hs._staff_store` by the staff_module init), NOT on the main
    # DataStore.  is_staff_user is a synchronous in-memory set lookup,
    # so no `await` is needed here.
    staff_store = getattr(hs, "_staff_store", None)
    if staff_store is None:
        return False
    return staff_store.is_staff_user(user_id)


async def can_requester_contact_masked_user(
    request: Optional["IRequest"],
    hs: "HomeServer",
    requester: Optional["Requester"],
) -> bool:
    """Return True only when requester is allowed to start a chat or send an
    invite targeting a masked MXID (`unmask_user_id(target) != target`).

    Regular non-staff users MUST NOT be able to DM or invite masked accounts;
    only allowlisted staff users (via STAFF console or mobile Element X /
    Element Classic) may contact masked accounts.
    """
    staff_cfg = getattr(getattr(hs, "config", None), "staff", None)
    if staff_cfg is not None and not getattr(staff_cfg, "staff_enabled", True):
        return True
    if requester is None:
        return False
    if await is_staff_request(request, hs, requester):
        return True
    staff_store = getattr(hs, "_staff_store", None)
    if staff_store is None:
        return False
    uid = requester.user.to_string()
    try:
        if staff_store.is_staff_user(uid):
            return True
        fresh_fn = getattr(staff_store, "is_staff_user_fresh", None)
        if callable(fresh_fn) and await fresh_fn(uid):
            return True
    except Exception:
        pass
    return False


async def is_elementx_client_request(
    request: Any, hs: "HomeServer", requester: Optional["Requester"]
) -> bool:
    """Detect stock Element X / matrix-rust-sdk requests so pagination endpoints
    (`/messages`, `/context`) preserve media `m.replace` events needed by
    `matrix-rust-sdk`'s `EventCache` (which deduplicates pre-edit original event IDs)
    while Element Classic keeps its existing clean history without `(edited)` badges."""
    if has_staff_header(request):
        return False
    ua_raw = None
    if request is not None and hasattr(request, "getHeader"):
        try:
            ua_raw = request.getHeader(b"User-Agent") or request.getHeader(
                b"user-agent"
            )
        except Exception:
            ua_raw = None
    if ua_raw:
        ua_str = (
            ua_raw.decode("latin1", errors="ignore").lower()
            if isinstance(ua_raw, bytes)
            else str(ua_raw).lower()
        )
        if (
            "element x" in ua_str
            or "elementx" in ua_str
            or "matrixrustsdk" in ua_str
            or "matrix-rust-sdk" in ua_str
        ):
            return True
        if (
            "element classic" in ua_str
            or "mozilla/" in ua_str
            or "element/1." in ua_str
            or "riot/" in ua_str
        ):
            return False
    staff_store = getattr(hs, "_staff_store", None)
    if staff_store is not None and requester is not None and getattr(requester, "device_id", None):
        try:
            return await staff_store.is_oauth2_device(
                requester.user.to_string(), requester.device_id
            )
        except Exception:
            return False
    return False


_DEFAULT_CONSOLE_ORIGINS = frozenset({"https://svchat3.domainchung.com"})
_MOBILE_NATIVE_UA_EXCLUSIONS = (
    "element classic",
    "matrixandroidsdk",
    "element x",
    "elementx",
    "matrixrustsdk",
    "matrix-rust-sdk",
    "riot.im/",
)


def _decode_req_header_str(request: Any, name: bytes) -> str:
    raw = _read_header_bytes(request, name)
    if not raw:
        return ""
    if isinstance(raw, bytes):
        return raw.decode("latin1", errors="ignore").strip()
    return str(raw).strip()


def should_force_web_sso_request(
    request: Optional["IRequest"],
    hs: Optional["HomeServer"] = None,
) -> bool:
    """Return True when `request` originates from a regular web browser / Element Web
    (or unpatched desktop Electron client without `X-STAFF-Client: 1`) and must
    authenticate/register exclusively via SSO.

    Exempts:
      - STAFF desktop client (`X-STAFF-Client: 1` on `element-desktop-hihi`)
      - Admin / operator console origins (`https://svchat3.domainchung.com` / `staff.console_origins`)
      - Element Classic Mobile (Android & iOS)
      - Element X Mobile (Android & iOS — uses native MSC2965 OAuth2)
      - Non-browser server-side CLI / health scripts (`curl`, `Python-urllib`, etc.)
    """
    if request is None:
        return False
    staff_cfg = getattr(getattr(hs, "config", None), "staff", None) if hs is not None else None
    if staff_cfg is not None:
        if not getattr(staff_cfg, "staff_enabled", True):
            return False
        if not getattr(staff_cfg, "staff_force_web_sso", True):
            return False

    # 1. Staff PC (`element-desktop-hihi` sending `X-STAFF-Client: 1`) is never forced onto web SSO.
    if is_staff_client_http_request(request, hs):
        return False

    # 2. Operator console / Ketesa synapse-admin (`https://svchat3.domainchung.com`) is exempt.
    raw_console = (
        getattr(staff_cfg, "staff_console_origins", None)
        if staff_cfg is not None
        else None
    )
    console_origins = (
        {str(o).strip().rstrip("/").lower() for o in raw_console if str(o).strip()}
        if raw_console
        else set(_DEFAULT_CONSOLE_ORIGINS)
    )

    origin = _decode_req_header_str(request, b"Origin").rstrip("/").lower()
    if origin and origin in console_origins:
        return False

    referer = _decode_req_header_str(request, b"Referer").lower()
    if not origin and referer:
        for co in console_origins:
            if referer == co or referer.startswith(co + "/"):
                return False

    ua_low = _decode_req_header_str(request, b"User-Agent").lower()
    if ua_low and any(marker in ua_low for marker in _MOBILE_NATIVE_UA_EXCLUSIONS):
        return False

    # 3. Any browser request (CORS `Origin`, Fetch Metadata `Sec-Fetch-*`, or `Mozilla/5.0` UA)
    #    without `X-STAFF-Client: 1` is treated as Element Web / regular browser client.
    if origin:
        return True
    for sec_hdr in (b"Sec-Fetch-Mode", b"Sec-Fetch-Dest", b"Sec-Fetch-Site"):
        if _decode_req_header_str(request, sec_hdr):
            return True
    if ua_low.startswith("mozilla/"):
        return True
    return False


def is_hidden_state_event(event_type: str) -> bool:
    return event_type in HIDDEN_STATE_TYPES


# === AGENT I (S15): config-aware hidden-state lookup ===
# Reads `hs.config.staff.staff_hidden_state_types` (set up by
# `synapse.config.staff`) the first time it is called and memoises the
# resulting frozenset on the HomeServer.  Callers that don't have an `hs`
# handy (e.g. the patch in `rest/client/sync.py`) can stay on the
# module-level `HIDDEN_STATE_TYPES` constant which carries the default;
# callers that DO have `hs` should prefer `get_hidden_state_types(hs)` to
# pick up operator overrides.  Both spellings stay in sync if no override
# is configured.
def get_hidden_state_types(hs: "HomeServer") -> FrozenSet[str]:
    cached = getattr(hs, _HIDDEN_STATE_TYPES_ATTR, None)
    if cached is not None:
        return cached
    try:
        configured = hs.config.staff.staff_hidden_state_types
    except AttributeError:
        configured = None
    if configured is None:
        result = HIDDEN_STATE_TYPES
    else:
        result = frozenset(configured)
    setattr(hs, _HIDDEN_STATE_TYPES_ATTR, result)
    return result


def is_hidden_state_event_for(hs: "HomeServer", event_type: str) -> bool:
    """Like `is_hidden_state_event` but honours the per-deployment
    override at `staff.hidden_state_types`.  Cheap after the first call."""
    return event_type in get_hidden_state_types(hs)
# === END AGENT I ===


def partition_timeline_for_relocation(
    events: Iterable,
) -> "tuple[List, List]":
    """Split a list of timeline events into (visible, relocate_to_state).

    A state event whose type is in HIDDEN_STATE_TYPES is relocated.  All
    other events (including content events like m.room.message) stay
    visible.  Caller is responsible for merging the relocated batch into
    the response's `state.events` field, de-duplicated by (type, state_key).
    """
    visible: List = []
    relocate: List = []
    for ev in events:
        # Synapse FrozenEvent has both .type and a stable .state_key only
        # when it's a state event.  is_state() is the safe check.
        try:
            is_state = ev.is_state()
        except Exception:
            is_state = bool(getattr(ev, "state_key", None) is not None)
        if is_state and is_hidden_state_event(ev.type):
            relocate.append(ev)
        else:
            visible.append(ev)
    return visible, relocate


MEDIA_MSGTYPES = frozenset({"m.image", "m.video", "m.file", "m.audio"})
_MEDIA_REPLACE_CACHE: dict[str, tuple[str, bool, float]] = {}
_MEDIA_REPLACE_TABLE_READY = False


def is_replace_relation(content: dict) -> bool:
    rel = (content or {}).get("m.relates_to") or {}
    return rel.get("rel_type") == "m.replace"


def is_media_replace_content(content: Optional[Mapping[str, Any]]) -> bool:
    """Return True if `content` is an `m.replace` edit carrying media (`m.image`, etc.)
    rather than a text edit or an empty stealth-redact edit.
    Note: Synapse freezes `EventBase.content` into `immutabledict` (`Mapping`, NOT `dict`)."""
    if not isinstance(content, Mapping) or not is_replace_relation(content):
        return False
    new_c = content.get("m.new_content")
    if isinstance(new_c, Mapping):
        msgtype = new_c.get("msgtype") or content.get("msgtype")
        has_url = bool(new_c.get("url") or new_c.get("file") or content.get("url") or content.get("file"))
    else:
        msgtype = content.get("msgtype")
        has_url = bool(content.get("url") or content.get("file"))
    return bool(msgtype in MEDIA_MSGTYPES and has_url)


def extract_local_mxc_media_id(mxc_url: Any, server_name: str) -> Optional[str]:
    if not isinstance(mxc_url, str) or not mxc_url.startswith("mxc://"):
        return None
    rest = mxc_url[6:]
    if "/" not in rest:
        return None
    host, media_id = rest.split("/", 1)
    media_id = media_id.split("?", 1)[0].split("#", 1)[0].strip()
    if host != server_name or not media_id or "/" in media_id:
        return None
    return media_id


async def record_media_replacement_for_edit(
    hs: "HomeServer",
    original_event: Any,
    new_content: Optional[Mapping[str, Any]],
) -> None:
    """Record `old_media_id -> new_media_id` (including original `thumbnail_url`)
    in `staff_media_replacements` so any stale or cached `mxc://` download/thumbnail
    fetch on any worker serves the replacement media."""
    global _MEDIA_REPLACE_TABLE_READY
    if original_event is None or not isinstance(new_content, Mapping):
        return
    server_name = getattr(hs, "hostname", None)
    if not server_name:
        return
    new_media_id = extract_local_mxc_media_id(new_content.get("url"), server_name)
    if not new_media_id:
        return

    orig_content = getattr(original_event, "content", None) or {}
    if not isinstance(orig_content, Mapping):
        return
    old_ids: set[str] = set()
    orig_main_id = extract_local_mxc_media_id(orig_content.get("url"), server_name)
    if orig_main_id and orig_main_id != new_media_id:
        old_ids.add(orig_main_id)
    orig_info = orig_content.get("info")
    if isinstance(orig_info, Mapping):
        orig_thumb_id = extract_local_mxc_media_id(
            orig_info.get("thumbnail_url"), server_name
        )
        if orig_thumb_id and orig_thumb_id != new_media_id:
            old_ids.add(orig_thumb_id)

    # Also check if original_event was previously edited so prior intermediate media IDs
    # are transitively updated to `new_media_id` as well.
    if not old_ids and not getattr(original_event, "event_id", None):
        return

    try:
        db_pool = hs.get_datastores().main.db_pool
    except Exception:
        return

    import time as _time

    now_ms = int(_time.time() * 1000)
    room_id = getattr(original_event, "room_id", None)
    event_id = getattr(original_event, "event_id", None)

    def _upsert_txn(txn: Any) -> None:
        global _MEDIA_REPLACE_TABLE_READY
        if not _MEDIA_REPLACE_TABLE_READY:
            txn.execute(
                "CREATE TABLE IF NOT EXISTS staff_media_replacements ("
                "    old_media_id TEXT PRIMARY KEY,"
                "    new_media_id TEXT NOT NULL,"
                "    room_id TEXT,"
                "    event_id TEXT,"
                "    updated_ts BIGINT NOT NULL"
                ")"
            )
            _MEDIA_REPLACE_TABLE_READY = True

        # Find any media IDs already pointing to an edit of this same event_id
        if event_id:
            txn.execute(
                "SELECT old_media_id, new_media_id FROM staff_media_replacements WHERE event_id = ?",
                (event_id,),
            )
            for prev_old, prev_new in txn.fetchall():
                if prev_old and prev_old != new_media_id:
                    old_ids.add(prev_old)
                if prev_new and prev_new != new_media_id:
                    old_ids.add(prev_new)

        for oid in old_ids:
            if oid == new_media_id:
                continue
            db_pool.simple_upsert_txn(
                txn,
                table="staff_media_replacements",
                keyvalues={"old_media_id": oid},
                values={
                    "new_media_id": new_media_id,
                    "room_id": room_id,
                    "event_id": event_id,
                    "updated_ts": now_ms,
                },
            )
            txn.execute(
                "UPDATE staff_media_replacements SET new_media_id = ?, updated_ts = ? "
                "WHERE new_media_id = ? AND old_media_id != ?",
                (new_media_id, now_ms, oid, new_media_id),
            )

    try:
        await db_pool.runInteraction("staff_record_media_replacement", _upsert_txn)
        _MEDIA_REPLACE_CACHE.clear()
    except Exception:
        logger.warning("STAFF: failed recording media replacement", exc_info=True)


async def resolve_replaced_local_media_id(
    db_pool: Any, media_id: str
) -> "tuple[str, bool]":
    """Resolve `media_id` through `staff_media_replacements` with a 2s worker-local cache.
    Returns `(effective_media_id, was_replaced)`."""
    if not media_id or db_pool is None:
        return media_id, False

    import time as _time

    now_mono = _time.monotonic()
    cached = _MEDIA_REPLACE_CACHE.get(media_id)
    if cached is not None and cached[2] > now_mono:
        return cached[0], cached[1]

    def _lookup_txn(txn: Any) -> str:
        cur = media_id
        seen = {cur}
        for _ in range(4):
            txn.execute(
                "SELECT new_media_id FROM staff_media_replacements WHERE old_media_id = ?",
                (cur,),
            )
            row = txn.fetchone()
            if not row or not row[0] or row[0] in seen:
                break
            cur = row[0]
            seen.add(cur)
        return cur

    try:
        resolved = await db_pool.runInteraction(
            "staff_resolve_media_replacement", _lookup_txn
        )
    except Exception:
        return media_id, False

    was_replaced = resolved != media_id
    if len(_MEDIA_REPLACE_CACHE) > 4096:
        _MEDIA_REPLACE_CACHE.clear()
    _MEDIA_REPLACE_CACHE[media_id] = (resolved, was_replaced, now_mono + 2.0)
    return resolved, was_replaced


def is_redaction_event(event_type: str) -> bool:
    return event_type == "m.room.redaction"


async def filter_and_relocate_timeline_for_non_staff(
    hs: "HomeServer",
    store: Any,
    timeline_events: List[Any],
    state_events: List[Any],
    num_live: Optional[int] = None,
) -> "tuple[List[Any], List[Any], Optional[int]]":
    """Filter timeline events for non-staff viewers and relocate hidden state events.

    Shared between Sync v2 (`SyncRestServlet`) and Simplified Sliding Sync
    (`SlidingSyncRestServlet`) so both protocols enforce identical rules:
    1. Drop staff stealth-redaction `m.room.redaction` events (normal user
       redactions remain visible).
    2. Drop events stealth-redacted by staff.
    3. Drop empty-edit `m.replace` events targeting a stealth-redacted parent.
    4. Move state events whose type is in `get_hidden_state_types(hs)` from
       `timeline_events` into `state_events` (deduplicated by `(type, state_key)`,
       where later timeline events win over earlier state events).
    5. Recalculate `num_live` accurately for Sliding Sync so `0 <= num_live <= len(kept)`.
    """
    kept: List[Any] = []
    relocated: List[Any] = []
    staff_store = getattr(hs, "_staff_store", None)
    hidden_types = get_hidden_state_types(hs)

    total_orig = len(timeline_events)
    live_start_idx = (
        max(0, total_orig - num_live)
        if num_live is not None
        else total_orig
    )
    kept_num_live = 0 if num_live is not None else None

    for idx, fe in enumerate(timeline_events):
        ev = getattr(fe, "event", fe)
        ev_type = ev.type
        if is_redaction_event(ev_type):
            redacts = getattr(ev, "redacts", None) or (ev.content or {}).get("redacts")
            if staff_store and (
                staff_store.is_stealth_redaction(redacts, ev.event_id, ev.sender)
                or await staff_store.is_stealth_redacted(redacts, ev.event_id)
            ):
                continue
        try:
            if ev.internal_metadata.is_redacted():
                redacted_by = getattr(ev.internal_metadata, "redacted_by", None)
                if staff_store and (
                    await staff_store.is_stealth_redacted(ev.event_id, redacted_by)
                    or await staff_store.is_redacted_by_staff(redacted_by, store)
                ):
                    continue
        except Exception:
            pass

        if ev_type == "m.room.message" and is_replace_relation(ev.content):
            rel = (ev.content or {}).get("m.relates_to") or {}
            rel_target = rel.get("event_id")
            if rel_target and staff_store and (
                await staff_store.is_stealth_redacted(rel_target)
            ):
                continue

        try:
            is_state = ev.is_state()
        except Exception:
            is_state = getattr(ev, "state_key", None) is not None

        if is_state and ev_type in hidden_types:
            relocated.append(ev)
        else:
            kept.append(fe)
            if kept_num_live is not None and idx >= live_start_idx:
                kept_num_live += 1

    if relocated:
        merged_map = {(e.type, e.state_key): e for e in state_events}
        for e in relocated:
            merged_map[(e.type, e.state_key)] = e
        state_events = list(merged_map.values())

    return kept, state_events, kept_num_live


_MASK_SALT = "elm_random_user_salt_v1"
# Members at or above this room power level keep their real username for
# non-staff viewers in group rooms; below it the localpart is masked.
# Kept equal to the member-list visibility threshold in get_visible_member_ids.
MASK_POWER_THRESHOLD = 11
DM_NO_MASK_SENTINEL = "__dm_no_mask__"
DM_NO_MASK_USERS = {DM_NO_MASK_SENTINEL: 100}
_DIRECT_INVITE_ROOM_CACHE: set[str] = set()

# Meaningful 3- and 4-letter lowercase words appended when a username's
# trailing alphanumeric character is a letter.
# Constructed as a suffix-free code (`w4[1:] not in _MASK_WORDS_3` for every
# 4-letter word `w4`) so stateless cross-worker `unmask_user_id` never has
# ambiguity between a 3-letter suffix and a 4-letter suffix.
_RAW_MASK_WORDS_3: tuple[str, ...] = (
    "anh", "bao", "bin", "cat", "chi", "dai", "dan", "dao", "dat", "duc",
    "duy", "gia", "hai", "han", "hao", "hau", "huy", "kha", "kim", "lam",
    "lan", "loc", "loi", "luc", "mai", "man", "min", "mya", "nam", "nga",
    "nha", "nhi", "nhu", "phu", "quy", "son", "tai", "tam", "tan", "tha",
    "thi", "tho", "thu", "tin", "tri", "van", "yen", "zen", "max", "sky",
    "sun", "ace", "win", "leo", "kai", "roy", "sam", "tom", "ben", "ken",
    "jay", "ray", "lux", "neo", "rio", "sol", "via",
)

_RAW_MASK_WORDS_4: tuple[str, ...] = (
    "binh", "cong", "dang", "dinh", "dong", "dung", "giap", "hien", "hieu",
    "hoai", "hoan", "hong", "hung", "khoa", "khoi", "kien", "kiet", "linh",
    "loan", "long", "minh", "ngan", "ngoc", "nhat", "phat", "phuc", "quan",
    "quoc", "sang", "sinh", "thao", "thuy", "tien", "toan", "truc", "tuan",
    "tung", "uyen", "viet", "vinh", "xuan", "gold", "star", "moon", "blue",
    "rose", "jade", "ruby", "nova", "plus", "next", "tech", "home", "life",
    "luck", "aura", "elan", "iris", "luna", "mila", "nina", "vera", "zara",
)

_MASK_WORDS_3: FrozenSet[str] = frozenset(
    w for w in _RAW_MASK_WORDS_3 if len(w) == 3 and w.isascii() and w.isalpha() and w.islower()
)
_MASK_WORDS_4: FrozenSet[str] = frozenset(
    w
    for w in _RAW_MASK_WORDS_4
    if len(w) == 4
    and w.isascii()
    and w.isalpha()
    and w.islower()
    and w[1:] not in _MASK_WORDS_3
)
_MEANINGFUL_MASK_WORDS: tuple[str, ...] = tuple(sorted(_MASK_WORDS_3)) + tuple(
    sorted(_MASK_WORDS_4)
)

# In-memory registry of real localparts on this single-homeserver deployment
# (<500 KB RAM for tens of thousands of accounts) + O(1) bidirectional mask map.
# Guarantees:
#   1. A generated masked username NEVER collides with a real registered account.
#   2. `unmask_user_id` NEVER alters a real registered account's username.
_KNOWN_REAL_LOCALPARTS: set[str] = set()
_SUFFIX_BY_LOCALPART: dict[str, str] = {}
_UNMASK_LOCALPART_MAP: dict[str, str] = {}


def register_known_real_localparts(localparts: Iterable[str]) -> None:
    """Prime or extend `_KNOWN_REAL_LOCALPARTS` with real account localparts."""
    added = False
    for raw in localparts:
        if not raw or not isinstance(raw, str):
            continue
        s = raw.strip()
        if s.startswith("@") and ":" in s:
            s = s[1:].split(":", 1)[0]
        s = s.lower()
        if s and s not in _KNOWN_REAL_LOCALPARTS:
            _KNOWN_REAL_LOCALPARTS.add(s)
            added = True
    if added and _SUFFIX_BY_LOCALPART:
        # Invalidate any cached mask whose output might collide with a newly registered real user
        for real_lp, sfx in list(_SUFFIX_BY_LOCALPART.items()):
            masked_lp = f"{real_lp}{sfx}"
            if masked_lp in _KNOWN_REAL_LOCALPARTS:
                _SUFFIX_BY_LOCALPART.pop(real_lp, None)
                if _UNMASK_LOCALPART_MAP.get(masked_lp) == real_lp:
                    _UNMASK_LOCALPART_MAP.pop(masked_lp, None)


def register_known_real_user(user_id: str) -> None:
    """Record a single newly registered or observed real MXID / localpart."""
    if user_id:
        register_known_real_localparts((user_id,))


def clear_mask_caches_for_test() -> None:
    """Reset in-memory mask caches between isolated unit tests."""
    _KNOWN_REAL_LOCALPARTS.clear()
    _SUFFIX_BY_LOCALPART.clear()
    _UNMASK_LOCALPART_MAP.clear()


def _localpart_ends_with_digit(localpart: str) -> bool:
    """Return True if the last ASCII alphanumeric character of `localpart` is a digit (`0-9`)."""
    for ch in reversed(localpart):
        if "0" <= ch <= "9":
            return True
        if ("a" <= ch <= "z") or ("A" <= ch <= "Z"):
            return False
    return False


def _get_legacy_mask_suffix(localpart: str) -> str:
    """Pre-v2 4-character lowercase suffix kept only for backward-compatible
    `unmask_user_id` of already-cached mobile timeline items."""
    h = hashlib.sha256(f"{localpart}:{_MASK_SALT}".encode("utf-8")).hexdigest()
    return "".join(
        chr(ord("a") + (int(h[i * 2 : i * 2 + 2], 16) % 26)) for i in range(4)
    )


def get_mask_suffix(localpart: str) -> str:
    """Deterministically derive a natural mask suffix for `localpart`:
    - Trailing digit  -> 3 digits (`000`..`999`), e.g. `test001` -> `test001739`
    - Trailing letter -> 3-4 letter meaningful word, e.g. `nguyenlan` -> `nguyenlanminh`
    Automatically skips any candidate that would collide with an existing real
    localpart or another cached masked localpart."""
    if not localpart:
        return ""
    norm_lp = localpart.lower()
    cached = _SUFFIX_BY_LOCALPART.get(norm_lp)
    if cached is not None:
        masked_cached = f"{norm_lp}{cached}"
        if masked_cached not in _KNOWN_REAL_LOCALPARTS:
            return cached

    ends_digit = _localpart_ends_with_digit(norm_lp)
    chosen = ""
    for nonce in range(64):
        digest = hashlib.sha256(
            f"{norm_lp}:{_MASK_SALT}:v2:{nonce}".encode("utf-8")
        ).digest()
        num = int.from_bytes(digest[:8], "big")
        if ends_digit:
            cand_sfx = f"{num % 1000:03d}"
        else:
            cand_sfx = _MEANINGFUL_MASK_WORDS[num % len(_MEANINGFUL_MASK_WORDS)]

        masked_lp = f"{norm_lp}{cand_sfx}"
        if masked_lp in _KNOWN_REAL_LOCALPARTS:
            continue
        existing_owner = _UNMASK_LOCALPART_MAP.get(masked_lp)
        if existing_owner is not None and existing_owner != norm_lp:
            continue
        chosen = cand_sfx
        break

    if not chosen:
        # Ultra-rare fallback (>64 consecutive collisions): deterministic legacy 4-char
        chosen = _get_legacy_mask_suffix(norm_lp)

    if len(_SUFFIX_BY_LOCALPART) > 65536:
        _SUFFIX_BY_LOCALPART.clear()
        _UNMASK_LOCALPART_MAP.clear()
    _SUFFIX_BY_LOCALPART[norm_lp] = chosen
    _UNMASK_LOCALPART_MAP[f"{norm_lp}{chosen}"] = norm_lp
    return chosen


def mask_user_id(user_id: str) -> str:
    """Append a natural deterministic suffix (3 digits if trailing digit, or a
    3-4 letter meaningful word if trailing letter) to a Matrix user ID."""
    if not user_id or not isinstance(user_id, str):
        return user_id
    if not user_id.startswith("@") or ":" not in user_id:
        return user_id
    localpart, domain = user_id[1:].split(":", 1)
    suffix = get_mask_suffix(localpart)
    return f"@{localpart}{suffix}:{domain}"


def unmask_user_id(user_id: str) -> str:
    """Reverse a masked Matrix user ID back to the real Matrix user ID.

    1. Never alters a known real registered localpart (`_KNOWN_REAL_LOCALPARTS`).
    2. Resolves O(1) via `_UNMASK_LOCALPART_MAP` when masked on this worker.
    3. Statelessly decodes 3-digit or suffix-free 3/4-letter word suffixes across
       multi-worker deployments, with backward-compatible fallback for legacy
       4-character suffixes cached on mobile clients."""
    if not user_id or not isinstance(user_id, str):
        return user_id
    if not user_id.startswith("@") or ":" not in user_id:
        return user_id
    localpart, domain = user_id[1:].split(":", 1)
    lp_lower = localpart.lower()

    # 1. Real account protection: a registered real account is never unmasked
    if lp_lower in _KNOWN_REAL_LOCALPARTS:
        return user_id

    # 2. Fast O(1) map lookup
    mapped_real = _UNMASK_LOCALPART_MAP.get(lp_lower)
    if mapped_real is not None:
        return f"@{mapped_real}:{domain}"

    # 3a. Trailing 3-digit suffix (valid only when base localpart also ends with a digit).
    # Statelessly decodes even on workers whose periodic real-user registry refresh
    # has not ticked yet for a brand-new user created moments ago on `synapse-main`.
    if len(lp_lower) > 3 and lp_lower[-3:].isdigit():
        cand = lp_lower[:-3]
        if _localpart_ends_with_digit(cand) and get_mask_suffix(cand) == lp_lower[-3:]:
            return f"@{cand}:{domain}"

    # 3b. Suffix-free 4-letter meaningful word
    if len(lp_lower) > 4 and lp_lower[-4:] in _MASK_WORDS_4:
        cand = lp_lower[:-4]
        if (
            not _localpart_ends_with_digit(cand)
            and get_mask_suffix(cand) == lp_lower[-4:]
        ):
            return f"@{cand}:{domain}"

    # 3c. Suffix-free 3-letter meaningful word
    if len(lp_lower) > 3 and lp_lower[-3:] in _MASK_WORDS_3:
        cand = lp_lower[:-3]
        if (
            not _localpart_ends_with_digit(cand)
            and get_mask_suffix(cand) == lp_lower[-3:]
        ):
            return f"@{cand}:{domain}"

    # 4. Backward compatibility for pre-upgrade 4-letter hashes still cached in mobile apps
    if len(lp_lower) > 4 and lp_lower[-4:].isascii() and lp_lower[-4:].isalpha():
        cand_legacy = lp_lower[:-4]
        if _get_legacy_mask_suffix(cand_legacy) == lp_lower[-4:]:
            return f"@{cand_legacy}:{domain}"

    return user_id


def should_mask_user(
    target_user: str,
    requester_user: Optional[str],
    is_staff: bool,
    staff_store: Optional[Any],
    room_pl_users: Optional[dict] = None,
) -> bool:
    """Determine whether target_user should have their username masked.

    Rules:
    1. If requester is staff (is_staff == True), NEVER mask (staff sees real usernames).
    2. If target_user is the requester themselves, do NOT mask (user sees own real username).
    3. If target_user is a staff member, do NOT mask (staff members show real username).
    4. If in a room/group and target_user has power level >= 11, do NOT mask
       (same threshold as member-list visibility; members below 11 are masked).
    5. Otherwise, mask (add 4 random characters to localpart).
    """
    if is_staff:
        return False
    if not target_user or not isinstance(target_user, str):
        return False
    if requester_user and target_user == requester_user:
        return False
    if staff_store is not None:
        try:
            if staff_store.is_staff_user(target_user):
                return False
        except Exception:
            pass
    if room_pl_users is not None and isinstance(room_pl_users, dict):
        if room_pl_users.get(DM_NO_MASK_SENTINEL):
            return False
        pl = room_pl_users.get(target_user)
        if pl is not None:
            try:
                if int(pl) >= MASK_POWER_THRESHOLD:
                    return False
            except (ValueError, TypeError):
                pass
    return True


def mask_user_if_needed(
    user_id: str,
    requester_user: Optional[str],
    is_staff: bool,
    staff_store: Optional[Any],
    room_pl_users: Optional[dict] = None,
) -> str:
    if not should_mask_user(user_id, requester_user, is_staff, staff_store, room_pl_users):
        return user_id
    return mask_user_id(user_id)


# Only hidden MatrixRTC membership state events need raw MXIDs so that
# event.sender matches MSC3401 state_key (_<mxid>_<device>_m.call) and
# LiveKit SFU OpenID JWT participant identities.  Timeline call notification
# events (org.matrix.msc4075.rtc.notification, m.call.invite, etc.) MUST
# still be masked so chat list previews and incoming call banners never leak
# real usernames between non-staff users.
CALL_SIGNALING_EVENT_TYPES = frozenset(
    {
        "org.matrix.msc3401.call",
        "org.matrix.msc3401.call.member",
        "m.call",
        "m.call.member",
    }
)


def mask_event_dict_for_non_staff(
    ev: dict,
    requester_user: Optional[str],
    is_staff: bool,
    staff_store: Optional[Any],
    room_pl_users: Optional[dict] = None,
) -> dict:
    """Mask sender, state_key, and displayname on a serialized event dict if requester is non-staff."""
    if is_staff or not isinstance(ev, dict):
        return ev

    # Preserve real MXIDs on MatrixRTC & VoIP call signaling events so that
    # event.sender matches MSC3401 state_key (_<mxid>_<device>_m.call),
    # content.membershipID, and LiveKit SFU OpenID participant identity.
    if ev.get("type") in CALL_SIGNALING_EVENT_TYPES:
        return ev

    sender = ev.get("sender")
    if sender and isinstance(sender, str):
        ev["sender"] = mask_user_if_needed(sender, requester_user, is_staff, staff_store, room_pl_users)

    user_id = ev.get("user_id")
    if user_id and isinstance(user_id, str):
        ev["user_id"] = mask_user_if_needed(user_id, requester_user, is_staff, staff_store, room_pl_users)

    state_key = ev.get("state_key")
    if state_key is not None and isinstance(state_key, str) and state_key.startswith("@"):
        ev["state_key"] = mask_user_if_needed(state_key, requester_user, is_staff, staff_store, room_pl_users)

    content = ev.get("content")
    if isinstance(content, dict):
        ev_type = ev.get("type")
        if ev_type == "m.room.member":
            target = state_key if state_key is not None else sender
            if target and should_mask_user(target, requester_user, is_staff, staff_store, room_pl_users):
                dn = content.get("displayname")
                if target.startswith("@") and ":" in target:
                    lp = target[1:].split(":", 1)[0]
                    domain_part = target[1:].split(":", 1)[1]
                    sfx = get_mask_suffix(lp)
                    if dn is None or dn == "" or dn == lp:
                        content["displayname"] = f"{lp}{sfx}"
                    elif dn == target:
                        content["displayname"] = f"@{lp}{sfx}:{domain_part}"

                    # Ensure unsigned.prev_content / top-level prev_content never
                    # leaks a prior displayname that was equal to the raw localpart
                    # or raw MXID, without mutating cached immutable mappings.
                    unsigned_obj = ev.get("unsigned")
                    raw_prev = (
                        unsigned_obj.get("prev_content")
                        if isinstance(unsigned_obj, dict)
                        else None
                    ) or ev.get("prev_content")
                    if raw_prev is not None and hasattr(raw_prev, "get"):
                        prev_dn = raw_prev.get("displayname")
                        masked_prev_dn = None
                        if prev_dn == lp:
                            masked_prev_dn = f"{lp}{sfx}"
                        elif prev_dn == target:
                            masked_prev_dn = f"@{lp}{sfx}:{domain_part}"
                        if masked_prev_dn is not None:
                            new_prev = dict(raw_prev)
                            new_prev["displayname"] = masked_prev_dn
                            if isinstance(unsigned_obj, dict) and "prev_content" in unsigned_obj:
                                unsigned_obj["prev_content"] = new_prev
                            if "prev_content" in ev:
                                ev["prev_content"] = new_prev
        elif ev_type == "m.room.power_levels":
            users = content.get("users")
            if isinstance(users, dict):
                new_users = {}
                for u, pl in users.items():
                    new_users[mask_user_if_needed(u, requester_user, is_staff, staff_store, room_pl_users)] = pl
                content["users"] = new_users
        elif ev_type == "m.room.create":
            creator = content.get("creator")
            if isinstance(creator, str) and creator.startswith("@"):
                content["creator"] = mask_user_if_needed(
                    creator, requester_user, is_staff, staff_store, room_pl_users
                )

    unsigned = ev.get("unsigned")
    if isinstance(unsigned, dict):
        redacted_because = unsigned.get("redacted_because")
        if isinstance(redacted_because, dict):
            mask_event_dict_for_non_staff(redacted_because, requester_user, is_staff, staff_store, room_pl_users)
        relations = unsigned.get("m.relations")
        if isinstance(relations, dict):
            for rel_val in relations.values():
                if isinstance(rel_val, dict):
                    if "chunk" in rel_val and isinstance(rel_val["chunk"], list):
                        for sub_ev in rel_val["chunk"]:
                            if isinstance(sub_ev, dict):
                                mask_event_dict_for_non_staff(sub_ev, requester_user, is_staff, staff_store, room_pl_users)
                    else:
                        mask_event_dict_for_non_staff(rel_val, requester_user, is_staff, staff_store, room_pl_users)
    return ev


def mask_ephemeral_events_for_non_staff(
    ephemeral_events: list,
    requester_user: Optional[str],
    is_staff: bool,
    staff_store: Optional[Any],
    room_pl_users: Optional[dict] = None,
) -> list:
    if is_staff or not ephemeral_events:
        return ephemeral_events
    for ev in ephemeral_events:
        if not isinstance(ev, dict):
            continue
        ev_type = ev.get("type")
        content = ev.get("content")
        if not isinstance(content, dict):
            continue
        if ev_type == "m.typing":
            uids = content.get("user_ids")
            if isinstance(uids, list):
                content["user_ids"] = [
                    mask_user_if_needed(u, requester_user, is_staff, staff_store, room_pl_users)
                    for u in uids
                ]
        elif ev_type == "m.receipt":
            for evt_id, r_types in list(content.items()):
                if isinstance(r_types, dict):
                    for r_name, u_map in list(r_types.items()):
                        if isinstance(u_map, dict):
                            new_u_map = {}
                            for u, r_val in u_map.items():
                                masked_u = mask_user_if_needed(u, requester_user, is_staff, staff_store, room_pl_users)
                                new_u_map[masked_u] = r_val
                            r_types[r_name] = new_u_map
    return ephemeral_events


def mask_summary_for_non_staff(
    summary: dict,
    requester_user: Optional[str],
    is_staff: bool,
    staff_store: Optional[Any],
    room_pl_users: Optional[dict] = None,
) -> dict:
    if is_staff or not isinstance(summary, dict):
        return summary
    heroes = summary.get("m.heroes")
    if isinstance(heroes, list):
        summary["m.heroes"] = [
            mask_user_if_needed(u, requester_user, is_staff, staff_store, room_pl_users)
            for u in heroes
        ]
    return summary


def mask_sliding_sync_heroes_for_non_staff(
    heroes: list,
    requester_user: Optional[str],
    is_staff: bool,
    staff_store: Optional[Any],
    room_pl_users: Optional[dict] = None,
) -> list:
    """Mask hero user_id and fallback displayname entries in MSC4186 Sliding Sync room responses."""
    if is_staff or not isinstance(heroes, list):
        return heroes
    for hero in heroes:
        if not isinstance(hero, dict):
            continue
        uid = hero.get("user_id")
        if not uid or not isinstance(uid, str):
            continue
        if should_mask_user(uid, requester_user, is_staff, staff_store, room_pl_users):
            hero["user_id"] = mask_user_id(uid)
            if uid.startswith("@") and ":" in uid:
                lp, domain = uid[1:].split(":", 1)
                sfx = get_mask_suffix(lp)
                dn = hero.get("displayname")
                if dn == "" or dn == lp:
                    hero["displayname"] = f"{lp}{sfx}"
                elif dn == uid:
                    hero["displayname"] = f"@{lp}{sfx}:{domain}"
    return heroes


def mask_m_direct_for_non_staff(
    direct_map: dict,
    requester_user: Optional[str],
    is_staff: bool,
    staff_store: Optional[Any],
) -> dict:
    """Mask peer MXID keys in `m.direct` account data for non-staff clients so
    their room-list / user-profile DM lookup matches masked member MXIDs and
    never leaks real usernames."""
    if is_staff or not isinstance(direct_map, dict):
        return direct_map
    out: Dict[str, Any] = {}
    for peer_id, room_list in direct_map.items():
        if isinstance(peer_id, str):
            masked_peer = mask_user_if_needed(
                peer_id, requester_user, is_staff, staff_store, None
            )
        else:
            masked_peer = peer_id
        if (
            masked_peer in out
            and isinstance(out[masked_peer], list)
            and isinstance(room_list, (list, tuple))
        ):
            merged = list(out[masked_peer])
            for rid in room_list:
                if rid not in merged:
                    merged.append(rid)
            out[masked_peer] = merged
        elif isinstance(room_list, (list, tuple)):
            out[masked_peer] = list(room_list)
        else:
            out[masked_peer] = room_list
    return out


async def get_room_pl_users(hs: "HomeServer", room_id: str) -> dict:
    """Return effective power-level user map for username masking.

    Username masking applies ONLY to group rooms (`is_group_room == True`).
    In 1-1 direct-message rooms (`is_group_room == False`), returns
    `DM_NO_MASK_USERS` so neither participant is masked inside a DM (even when
    a customer's power level in a Staff DM is demoted to 0 for pin protection).
    """
    try:
        if not await is_group_room(hs, room_id):
            return DM_NO_MASK_USERS
        storage_controllers = getattr(hs, "get_storage_controllers", None)
        if not storage_controllers:
            return {}
        pl_event = await storage_controllers().state.get_current_state_event(
            room_id, "m.room.power_levels", ""
        )
        if pl_event and pl_event.content:
            return pl_event.content.get("users") or {}
    except Exception:
        pass
    return {}


MEMBER_LIST_RESTRICTED = "io.element.staff.member_list_restricted"


async def get_visible_member_ids(
    hs: "HomeServer",
    room_id: str,
    requester_user: str,
    member_ids: Iterable[str],
    *,
    request: Optional["IRequest"] = None,
) -> Optional[FrozenSet[str]]:
    """Return None so all room members remain visible across Element X & Classic.

    Previously this function stripped `PL < 11` members for `PL == 0` non-staff
    viewers, which caused:
      1. Missing members on Element X iOS & Android (`174/563` shown under `563 People`).
      2. Infinite loading spinner on Element X Android (`RoomMemberListPresenter.kt`
         drops `/members` whenever `joined.size < joinedMembersCount / 2`, e.g.
         `174 < 563 / 2` in 500+ member rooms).

    All `PL < 11` non-staff members in group rooms are already protected by
    natural username masking (`mask_event_dict_for_non_staff` / `mask_user_if_needed`)
    and server-enforced DM/invite blocking against masked MXIDs.
    """
    return None


async def is_room_owner(hs: "HomeServer", room_id: str, user_id: str) -> bool:
    """Check if user_id is the room owner / trưởng nhóm.
    A user is the room owner if:
    1. They are the creator of the room (from m.room.create), OR
    2. They have power level >= 100 in m.room.power_levels.
    """
    if not room_id or not user_id:
        return False
    try:
        storage_controllers = getattr(hs, "get_storage_controllers", None)
        if not storage_controllers:
            return False
        state_handler = storage_controllers().state

        # Check m.room.power_levels:
        pl_event = await state_handler.get_current_state_event(
            room_id, "m.room.power_levels", ""
        )
        if pl_event and pl_event.content:
            users = pl_event.content.get("users") or {}
            user_pl = users.get(user_id)
            if user_pl is not None:
                try:
                    if int(user_pl) >= 100:
                        return True
                except (ValueError, TypeError):
                    pass

        # Check m.room.create:
        create_event = await state_handler.get_current_state_event(
            room_id, "m.room.create", ""
        )
        if create_event:
            creator = (create_event.content or {}).get("creator") or create_event.sender
            if creator == user_id:
                return True
    except Exception as e:
        logger.warning("Error checking is_room_owner for %s in %s: %s", user_id, room_id, e)
    return False


async def is_user_in_room(hs: "HomeServer", room_id: str, user_id: str) -> bool:
    """Check if user_id is currently a joined member in room_id."""
    if not room_id or not user_id:
        return False
    try:
        main_store = hs.get_datastores().main
        members = await main_store.get_users_in_room(room_id)
        return user_id in members
    except Exception:
        return False


async def is_group_room(hs: "HomeServer", room_id: str, user_id: Optional[str] = None) -> bool:
    """Determine whether a room is a group room (nhóm) rather than a direct message (DM).

    A room is a group room if:
    1. It has more than 2 members, OR
    2. It has an explicit m.room.name set, OR
    3. It is NOT marked as a DM via m.direct account data or is_direct flags.
    """
    if not room_id:
        return False
    try:
        main_store = hs.get_datastores().main
        members = await main_store.get_users_in_room(room_id)
        if len(members) > 2:
            return True

        # Check m.room.name
        state_handler = hs.get_storage_controllers().state
        name_ev = await state_handler.get_current_state_event(room_id, "m.room.name", "")
        if name_ev and (name_ev.content or {}).get("name"):
            return True

        # Check m.room.create for is_direct
        create_ev = await state_handler.get_current_state_event(room_id, "m.room.create", "")
        if create_ev and bool((create_ev.content or {}).get("is_direct")):
            return False

        # Fast in-memory check on current m.room.member state events for is_direct
        try:
            from synapse.types.state import StateFilter

            member_state = await state_handler.get_current_state(
                room_id, StateFilter.from_types([("m.room.member", None)])
            )
            for mev in member_state.values():
                if bool((mev.content or {}).get("is_direct")):
                    return False
        except Exception:
            pass

        # Check m.direct account data
        users_to_check = [user_id] if user_id else list(members)
        for uid in users_to_check:
            if not uid:
                continue
            try:
                dm_map = await main_store.get_global_account_data_by_type_for_user(uid, "m.direct")
                if isinstance(dm_map, dict):
                    for room_list in dm_map.values():
                        if isinstance(room_list, list) and room_id in room_list:
                            return False
            except Exception:
                pass

        if room_id in _DIRECT_INVITE_ROOM_CACHE:
            return False

        # Check room_memberships for invite events with is_direct
        try:
            def _check_invites(txn):
                txn.execute(
                    "SELECT ej.json FROM room_memberships rm "
                    "JOIN event_json ej ON ej.event_id = rm.event_id "
                    "WHERE rm.room_id = ? AND rm.membership = 'invite' "
                    "LIMIT 10",
                    (room_id,),
                )
                for r in txn.fetchall():
                    if r and r[0]:
                        try:
                            doc = json.loads(r[0])
                            if bool((doc.get("content") or {}).get("is_direct")):
                                return True
                        except Exception:
                            pass
                return False

            has_direct_invite = await main_store.db_pool.runInteraction(
                "staff_check_is_direct_invite", _check_invites
            )
            if has_direct_invite:
                if len(_DIRECT_INVITE_ROOM_CACHE) > 8192:
                    _DIRECT_INVITE_ROOM_CACHE.clear()
                _DIRECT_INVITE_ROOM_CACHE.add(room_id)
                return False
        except Exception:
            pass

        # Without DM markers or is_direct flags, treat as group room
        return True
    except Exception as e:
        logger.warning("Error in is_group_room for %s: %s", room_id, e)
        return False

