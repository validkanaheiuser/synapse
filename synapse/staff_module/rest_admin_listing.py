#
# STAFF mod -- admin listing + bulk-delete + external-rooms + account create
#
# AGENT N.  Backend surface for the panel.4chats.co + acc.4chats.co
# frontends.  Four endpoints:
#
#   GET  /_synapse/staff/v1/admin/users/list
#   POST /_synapse/staff/v1/admin/users/bulk_delete
#   GET  /_synapse/staff/v1/admin/rooms/external
#   POST /_synapse/staff/v1/admin/account_create
#
# Every endpoint authenticates via `_require_staff_auth` (JWT or legacy
# secret) and emits an audit row via `_audit_record` on success.
#

import asyncio
import json
import logging
import re
import time
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Set, Tuple

from synapse.api.errors import SynapseError
from synapse.http.servlet import (
    parse_boolean,
    parse_integer,
    parse_json_object_from_request,
    parse_string,
)
from synapse.staff_filter import unmask_user_id
from synapse.types import JsonDict, UserID

from .forge import fake_requester
from .rest_base import StaffRestServlet, staff_pattern

if TYPE_CHECKING:
    from synapse.http.server import JsonResource
    from synapse.server import HomeServer
    from .store import StaffStore

logger = logging.getLogger(__name__)


# ------------------------------------------------------------------ helpers


_ALLOWED_SORT = ("creation_ts", "name", "last_seen_ts")
_ALLOWED_ORDER = ("asc", "desc")


def _now_ms() -> int:
    return int(time.time() * 1000)


# ============================================================ 1) users list


class StaffAdminUsersListServlet(StaffRestServlet):
    """GET /admin/users/list -- paginated server-side filtered user list.

    See module docstring at the top of this file for the wire format.
    """

    PATTERNS = staff_pattern("/admin/users/list")

    async def on_GET(self, request) -> Tuple[int, JsonDict]:
        outcome = await self._require_staff_auth(request)

        from_ts = parse_integer(request, "from_ts", required=False)
        to_ts = parse_integer(request, "to_ts", required=False)
        search = parse_string(request, "search", required=False)
        sort = parse_string(
            request, "sort", default="creation_ts",
            allowed_values=_ALLOWED_SORT,
        )
        order = parse_string(
            request, "order", default="desc",
            allowed_values=_ALLOWED_ORDER,
        )
        limit = parse_integer(request, "limit", default=100)
        offset = parse_integer(request, "offset", default=0)
        include_deactivated = parse_boolean(
            request, "include_deactivated", default=False,
        )

        if limit < 1:
            limit = 1
        if limit > 500:
            limit = 500
        if offset < 0:
            offset = 0

        # `users.creation_ts` is stored in SECONDS (see schema 72 full.sql
        # and synapse/storage/databases/main/__init__.py:320 where the
        # column is multiplied by 1000 to surface as ms).  Our public API
        # speaks ms, so convert.
        from_ts_s: Optional[int] = None
        to_ts_s: Optional[int] = None
        if from_ts is not None:
            from_ts_s = int(from_ts // 1000)
        if to_ts is not None:
            to_ts_s = int(to_ts // 1000)

        sql_order = "ASC" if order == "asc" else "DESC"
        order_col_map = {
            "creation_ts": "u.creation_ts",
            "name": "u.name",
            "last_seen_ts": "last_seen_ts",
        }
        sql_order_col = order_col_map[sort]

        clauses: List[str] = []
        args: List[Any] = []
        if not include_deactivated:
            clauses.append("u.deactivated = 0")
        if from_ts_s is not None:
            clauses.append("u.creation_ts >= ?")
            args.append(from_ts_s)
        if to_ts_s is not None:
            clauses.append("u.creation_ts <= ?")
            args.append(to_ts_s)
        if search:
            # Case-insensitive substring on localpart, displayname, full_name, or phone_number.
            # `u.name` is full MXID; lowercase both sides.
            term = "%" + search.lower() + "%"
            clauses.append(
                "(LOWER(u.name) LIKE ? OR LOWER(p.displayname) LIKE ? "
                "OR LOWER(sup.full_name) LIKE ? OR sup.phone_number LIKE ?)"
            )
            args.extend([term, term, term, term])

        where_clause = ""
        if clauses:
            where_clause = "WHERE " + " AND ".join(clauses)

        # Verified join shape from synapse/storage/databases/main/__init__.py
        # `get_users_paginate_txn` (lines 300-313).  `profiles.full_user_id`
        # equals `users.name`; last_seen comes from MAX(last_seen) over
        # devices and user_ips with COALESCE.
        sql_base = (
            "FROM users AS u "
            "LEFT JOIN profiles AS p ON u.name = p.full_user_id "
            "LEFT JOIN staff_user_profiles AS sup ON u.name = sup.user_id "
            "LEFT JOIN ("
            "  SELECT user_id, MAX(last_seen) AS last_seen_ts "
            "  FROM devices GROUP BY user_id"
            ") lsd ON u.name = lsd.user_id "
            "LEFT JOIN ("
            "  SELECT user_id, MAX(last_seen) AS last_seen_ts "
            "  FROM user_ips GROUP BY user_id"
            ") lsi ON u.name = lsi.user_id "
            f"{where_clause}"
        )

        sql_count = "SELECT COUNT(*) " + sql_base
        sql_list = (
            "SELECT u.name, p.displayname, u.creation_ts, u.deactivated, "
            "u.admin, COALESCE(lsd.last_seen_ts, lsi.last_seen_ts) "
            "AS last_seen_ts, sup.full_name, sup.phone_number "
            + sql_base
            + f" ORDER BY {sql_order_col} {sql_order}, u.name ASC "
              "LIMIT ? OFFSET ?"
        )

        list_args = list(args) + [limit, offset]

        def _txn(txn) -> Tuple[int, List[Dict[str, Any]]]:
            txn.execute(sql_count, tuple(args))
            row = txn.fetchone()
            total = int(row[0]) if row and row[0] is not None else 0

            txn.execute(sql_list, tuple(list_args))
            rows = []
            for r in txn.fetchall():
                creation_ts_s = r[2]
                rows.append({
                    "user_id": r[0],
                    "display_name": r[1],
                    "full_name": r[6],
                    "phone_number": r[7],
                    "creation_ts": (
                        int(creation_ts_s) * 1000
                        if creation_ts_s is not None else None
                    ),
                    "deactivated": bool(r[3]),
                    "is_admin": bool(r[4]),
                    "last_seen_ts": int(r[5]) if r[5] is not None else None,
                })
            return total, rows

        total, rows = await self.store._db_pool.runInteraction(
            "staff_admin_users_list", _txn,
        )

        # Enrich with the in-memory `is_staff` flag.  Never trust a
        # client-supplied is_staff filter -- this is always recomputed
        # server-side from the allow-list.
        for r in rows:
            r["is_staff"] = self.store.is_staff_user(r["user_id"])

        body = {
            "users": rows,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

        await self._audit_record(
            request=request, outcome=outcome, status=200,
            body=None, target=None,
        )
        return 200, body


# ====================================================== 2) bulk delete users


class StaffAdminBulkDeleteServlet(StaffRestServlet):
    """POST /admin/users/bulk_delete -- concurrent deactivation with a
    semaphore-bounded fan-out.
    """

    PATTERNS = staff_pattern("/admin/users/bulk_delete")

    async def on_POST(self, request) -> Tuple[int, JsonDict]:
        outcome = await self._require_staff_auth(request)
        body = parse_json_object_from_request(request)

        user_ids = body.get("user_ids")
        if not isinstance(user_ids, list) or not user_ids:
            raise SynapseError(
                400, "user_ids must be a non-empty list of MXIDs",
            )
        if not all(isinstance(u, str) for u in user_ids):
            raise SynapseError(400, "user_ids entries must be strings")

        # Validate every MXID up front; reject the whole request on any
        # bad input (per the spec).
        invalid = [u for u in user_ids if not UserID.is_valid(u)]
        if invalid:
            raise SynapseError(
                400, f"invalid MXID(s): {invalid[:5]}",
            )

        parallelism_raw = body.get("parallelism", 8)
        if not isinstance(parallelism_raw, int) or isinstance(
            parallelism_raw, bool,
        ):
            raise SynapseError(400, "parallelism must be an integer")
        if parallelism_raw < 1 or parallelism_raw > 32:
            raise SynapseError(400, "parallelism must be in 1..32")
        parallelism = int(parallelism_raw)

        erase = bool(body.get("erase", True))

        deactivate_handler = self.hs.get_deactivate_account_handler()
        semaphore = asyncio.Semaphore(parallelism)
        # Dedupe so a duplicate MXID in the request doesn't race itself.
        # Preserve first-occurrence order for the response.
        seen: set[str] = set()
        ordered: List[str] = []
        for u in user_ids:
            if u not in seen:
                seen.add(u)
                ordered.append(u)

        results_by_user: Dict[str, Dict[str, Any]] = {}

        async def _one(mxid: str) -> None:
            async with semaphore:
                # === AGENT N === self-guard, mirrors rest_users.py:211.
                if self.store.is_staff_user(mxid):
                    results_by_user[mxid] = {
                        "user_id": mxid,
                        "status": "skipped_staff",
                        "reason": "user is in staff allowlist",
                    }
                    return
                # === END AGENT N ===
                try:
                    requester = fake_requester(self.hs, mxid)
                    await deactivate_handler.deactivate_account(
                        mxid,
                        erase_data=erase,
                        requester=requester,
                        by_admin=True,
                    )
                    del_prof_fn = getattr(self.store, "user_profile_delete", None)
                    if callable(del_prof_fn):
                        await del_prof_fn(mxid)
                    results_by_user[mxid] = {
                        "user_id": mxid,
                        "status": "deleted",
                    }
                except Exception as e:
                    logger.warning(
                        "STAFF: bulk_delete %s failed: %r", mxid, e,
                    )
                    results_by_user[mxid] = {
                        "user_id": mxid,
                        "status": "error",
                        "reason": str(e),
                    }

        started = _now_ms()
        await asyncio.gather(*(_one(u) for u in ordered))
        duration_ms = _now_ms() - started

        results = [results_by_user[u] for u in ordered]
        deleted = sum(1 for r in results if r["status"] == "deleted")
        skipped = sum(1 for r in results if r["status"] == "skipped_staff")
        errored = sum(1 for r in results if r["status"] == "error")

        body_resp: JsonDict = {
            "results": results,
            "total": len(results),
            "deleted": deleted,
            "skipped": skipped,
            "errored": errored,
            "duration_ms": duration_ms,
        }

        await self._audit_record(
            request=request, outcome=outcome, status=200,
            body={"user_ids_count": len(ordered), "erase": erase},
            target=None,
        )
        return 200, body_resp


# ===================================================== 3) external rooms


class StaffAdminExternalRoomsServlet(StaffRestServlet):
    """GET /admin/rooms/external -- rooms containing ZERO staff members.

    SQL strategy:
      * Set B = rooms with at least one current join (any user).
      * Set A = rooms with at least one current join from a staff user.
      * External = B - A.
    Then for each external room, pull name + create_ts + member list +
    message_count.  Pagination is applied at the SQL level on the
    external-room id list (LIMIT/OFFSET on the inner query).

    is_direct heuristic:
      * Read m.room.create's content.is_direct (verified column shapes
        in events / event_json at full_schemas/72/full.sql.postgres).
      * Fall back to member_count == 2 when the flag is absent.
      * Note: Element marks DMs in `m.direct` account_data on the inviter,
        not on the room itself, so this is an APPROXIMATION.
    """

    PATTERNS = staff_pattern("/admin/rooms/external")

    async def on_GET(self, request) -> Tuple[int, JsonDict]:
        outcome = await self._require_staff_auth(request)

        limit = parse_integer(request, "limit", default=50)
        offset = parse_integer(request, "offset", default=0)
        search = parse_string(request, "search", required=False)

        if limit < 1:
            limit = 1
        if limit > 200:
            limit = 200
        if offset < 0:
            offset = 0

        # If for any reason the in-memory allow-list is empty, return an
        # empty page rather than enumerating every room on the server.
        staff_ids = list(self.store._staff_user_ids)
        if not staff_ids:
            await self._audit_record(
                request=request, outcome=outcome, status=200,
                body=None, target=None,
            )
            return 200, {
                "rooms": [],
                "total": 0,
                "limit": limit,
                "offset": offset,
            }

        rows, total = await self.store.staff_list_external_rooms(
            staff_ids=staff_ids, limit=limit, offset=offset, search=search,
        )

        await self._audit_record(
            request=request, outcome=outcome, status=200,
            body=None, target=None,
        )
        return 200, {
            "rooms": rows,
            "total": total,
            "limit": limit,
            "offset": offset,
        }


# ====================================================== 4) account create


class StaffAdminAccountCreateServlet(StaffRestServlet):
    """POST /admin/account_create -- like /create_user but echoes back the
    plaintext password so acc.4chats.co can show it on screen.
    """

    PATTERNS = staff_pattern("/admin/account_create")

    async def on_POST(self, request) -> Tuple[int, JsonDict]:
        outcome = await self._require_staff_auth(request)
        body = parse_json_object_from_request(request)

        username = body.get("username")
        password = body.get("password")
        if not isinstance(username, str) or not username:
            raise SynapseError(400, "username is required")
        if not isinstance(password, str) or not password:
            raise SynapseError(400, "password is required")
        if "@" in username or ":" in username:
            raise SynapseError(
                400,
                "username must be a localpart only (no '@' / ':' / domain)",
            )

        auth_handler = self.hs.get_auth_handler()
        registration_handler = self.hs.get_registration_handler()

        password_hash = await auth_handler.hash(password)
        try:
            user_id = await registration_handler.register_user(
                localpart=username,
                password_hash=password_hash,
                admin=False,
                by_admin=True,
                default_display_name=None,
            )
        except SynapseError:
            raise
        except Exception as e:
            raise SynapseError(500, f"register_user failed: {e!r}")

        device_id: Optional[str] = None
        access_token: Optional[str] = None
        try:
            device_id, access_token, _, _ = (
                await registration_handler.register_device(
                    user_id=user_id,
                    device_id=None,
                    initial_display_name="staff-provisioned",
                )
            )
        except Exception as e:
            logger.warning(
                "STAFF: account_create %s ok but device/token mint failed: %r",
                user_id, e,
            )

        # Audit with target=user_id; do NOT include `password` in the
        # audit body even though body_hash is one-way (collision-free
        # equality across users would leak shared passwords -- same
        # rationale as rest_auth.StaffLoginServlet:120-126).
        await self._audit_record(
            request=request, outcome=outcome, status=200,
            body={"username": username},
            target=user_id,
        )

        return 200, {
            "user_id": user_id,
            "username": username,
            "password": password,
            "device_id": device_id,
            "access_token": access_token,
        }


# =========================================== 5) single-user account details


class StaffAdminUserGetServlet(StaffRestServlet):
    """GET /admin/user/{mxid} -- account-level details for a single user.

    Path is singular (``/admin/user/...``) deliberately so it cannot collide
    with the plural ``/admin/users/list`` collection endpoint -- ``list`` is
    a valid localpart and would silently match a ``(?P<mxid>[^/]+)`` regex
    if we re-used the plural prefix.

    Used by the panel's external-rooms view: clicking a member opens a
    modal that calls this endpoint for the canonical account-level
    display_name / creation_ts / last_seen / status flags.  The room-level
    member row only carries the per-room display_name + joined_ts which is
    not the same thing.
    """

    PATTERNS = staff_pattern("/admin/user/(?P<mxid>[^/]+)")

    async def on_GET(self, request, mxid: str) -> Tuple[int, JsonDict]:
        outcome = await self._require_staff_auth(request)

        # The MXID arrives URL-encoded (``@user%3Ahost`` style); the regex
        # group hands us the still-encoded form.  Decode before validating.
        from urllib.parse import unquote
        try:
            mxid = unquote(mxid)
        except Exception:
            raise SynapseError(400, "invalid MXID encoding")

        if not UserID.is_valid(mxid):
            raise SynapseError(400, "invalid MXID")

        # Same join shape as `/admin/users/list`'s _txn (verified against
        # synapse/storage/databases/main/__init__.py:300-313).  Single-row
        # variant: WHERE u.name = ?  rather than a paginated WHERE.
        sql = (
            "SELECT u.name, u.creation_ts, u.deactivated, u.admin, "
            "       p.displayname, p.avatar_url, "
            "       COALESCE(lsd.last_seen_ts, lsi.last_seen_ts) AS last_seen_ts "
            "FROM users AS u "
            "LEFT JOIN profiles AS p ON u.name = p.full_user_id "
            "LEFT JOIN ("
            "  SELECT user_id, MAX(last_seen) AS last_seen_ts "
            "  FROM devices GROUP BY user_id"
            ") lsd ON u.name = lsd.user_id "
            "LEFT JOIN ("
            "  SELECT user_id, MAX(last_seen) AS last_seen_ts "
            "  FROM user_ips GROUP BY user_id"
            ") lsi ON u.name = lsi.user_id "
            "WHERE u.name = ?"
        )

        def _txn(txn) -> Optional[Dict[str, Any]]:
            txn.execute(sql, (mxid,))
            r = txn.fetchone()
            if not r:
                return None
            # users.creation_ts is in SECONDS (schema 72); surface as ms.
            creation_ts_s = r[1]
            return {
                "user_id": r[0],
                "creation_ts": (
                    int(creation_ts_s) * 1000
                    if creation_ts_s is not None else None
                ),
                "deactivated": bool(r[2]),
                "is_admin": bool(r[3]),
                "display_name": r[4],
                "avatar_url": r[5],
                "last_seen_ts": int(r[6]) if r[6] is not None else None,
            }

        row = await self.store._db_pool.runInteraction(
            "staff_admin_user_get", _txn,
        )
        if row is None:
            raise SynapseError(404, "user not found")

        # In-memory staff allow-list lookup -- never trust a client flag.
        row["is_staff"] = self.store.is_staff_user(row["user_id"])

        await self._audit_record(
            request=request, outcome=outcome, status=200,
            body=None, target=row["user_id"],
        )
        return 200, row


# ==================================== 6) unified user search & full inspection


_INTERNAL_IP_PREFIXES = (
    "127.",
    "10.",
    "192.168.",
    "172.16.",
    "172.17.",
    "172.18.",
    "172.19.",
    "172.20.",
    "172.21.",
    "172.22.",
    "172.23.",
    "172.24.",
    "172.25.",
    "172.26.",
    "172.27.",
    "172.28.",
    "172.29.",
    "172.30.",
    "172.31.",
)


def _is_internal_ip(ip_val: Optional[str]) -> bool:
    if not ip_val:
        return True
    s = ip_val.strip().lower()
    if not s or s in ("::1", "localhost"):
        return True
    return s.startswith(_INTERNAL_IP_PREFIXES)


def _is_diagnostic_ua(ua_val: Optional[str]) -> bool:
    if not ua_val:
        return False
    s = ua_val.strip().lower()
    return s.startswith(("curl/", "python-urllib/", "python-requests/", "wget/"))


def _extract_localpart(mxid: str) -> str:
    if not mxid:
        return ""
    s = mxid[1:] if mxid.startswith("@") else mxid
    return s.split(":", 1)[0]


def _normalize_lookup_query(
    raw_query: str, hostname: str
) -> Tuple[str, str, Optional[str], str, str]:
    """Normalize a single-box query string into:
    `(raw_trimmed, localpart_lower, unmasked_localpart_or_none, normalized_phone, digits_only)`."""
    trimmed = raw_query.strip()
    no_at = trimmed[1:] if trimmed.startswith("@") else trimmed
    lp_q = no_at.split(":", 1)[0].strip().lower()

    unmasked_lp: Optional[str] = None
    if lp_q and hostname:
        try:
            cand = unmask_user_id(f"@{lp_q}:{hostname}")
            if isinstance(cand, str) and cand.startswith("@") and ":" in cand:
                ulp = cand[1:].split(":", 1)[0].strip().lower()
                if ulp and ulp != lp_q:
                    unmasked_lp = ulp
        except Exception:
            pass

    compact_phone = re.sub(r"[\s.\-()]+", "", trimmed)
    if compact_phone.startswith("+84") and compact_phone[3:].isdigit():
        norm_phone = "0" + compact_phone[3:]
    elif (
        compact_phone.startswith("84")
        and len(compact_phone) == 11
        and compact_phone.isdigit()
    ):
        norm_phone = "0" + compact_phone[2:]
    else:
        norm_phone = compact_phone

    digits_only = re.sub(r"\D+", "", norm_phone)
    return trimmed, lp_q, unmasked_lp, norm_phone, digits_only


def _summarize_user_agent_device(user_agent: Optional[str]) -> Optional[str]:
    """Extract a concise hardware/OS summary from Matrix mobile/desktop/web User-Agents."""
    ua = (user_agent or "").strip()
    if not ua or _is_diagnostic_ua(ua):
        return None

    # 1. Element X mobile: "Element X/26.12.3 (OPPO CPH2641; Android 14; ...)"
    #    or "Element X/26.12.3 (iPhone 15 Pro Max; iOS 26.2.0; Scale/3.00)"
    m_elx = re.search(r"Element\s*X/[^\s(]+\s*\(([^)]+)\)", ua, re.IGNORECASE)
    if m_elx:
        parts = [p.strip() for p in m_elx.group(1).split(";") if p.strip()]
        if len(parts) >= 2:
            return f"{parts[0]} · {parts[1]}"
        if parts:
            return parts[0]

    # 2. Element Classic Android: "Element/1.6.22 (Linux; U; Android 13; SM-S918B Build/...)"
    m_cl_adr = re.search(
        r"\((?:Linux;\s*(?:U;\s*)?)?(Android\s+[^;)]+);\s*([^;)]+?)(?:\s+Build/[^;)]*)?[;)]",
        ua,
        re.IGNORECASE,
    )
    if m_cl_adr:
        os_ver = m_cl_adr.group(1).strip()
        model = m_cl_adr.group(2).strip()
        return f"{model} · {os_ver}"

    # 3. Element Classic iOS: "Element/1.11.18 (iPhone; iOS 17.4; Scale/3.00)"
    m_cl_ios = re.search(
        r"\((iPhone|iPad|iPod)[^;)]*;\s*(iOS\s+[\d._]+)",
        ua,
        re.IGNORECASE,
    )
    if m_cl_ios:
        return f"{m_cl_ios.group(1).strip()} · {m_cl_ios.group(2).strip().replace('_', '.')}"

    # 4. Desktop / Browser UAs
    os_part: Optional[str] = None
    ua_l = ua.lower()
    if "windows nt 10.0" in ua_l:
        os_part = "Windows 10/11"
    elif "windows nt" in ua_l:
        os_part = "Windows"
    elif "mac os x" in ua_l or "macintosh" in ua_l:
        os_part = "macOS"
    elif "iphone" in ua_l:
        os_part = "iPhone (iOS)"
    elif "ipad" in ua_l:
        os_part = "iPad (iPadOS)"
    elif "android" in ua_l:
        m_a = re.search(r"Android\s+[\d.]+", ua, re.IGNORECASE)
        os_part = m_a.group(0) if m_a else "Android"
    elif "linux" in ua_l:
        os_part = "Linux"

    app_part: Optional[str] = None
    if "element-desktop-hihi/" in ua_l:
        m_v = re.search(r"element-desktop-hihi/([\d.]+)", ua, re.IGNORECASE)
        app_part = f"Element Staff {m_v.group(1)}" if m_v else "Element Staff Desktop"
    elif "electron/" in ua_l:
        app_part = "Element Desktop"
    elif "edg/" in ua_l:
        m_e = re.search(r"Edg/(\d+)", ua)
        app_part = f"Edge {m_e.group(1)}" if m_e else "Edge"
    elif "chrome/" in ua_l and "chromium" not in ua_l:
        m_c = re.search(r"Chrome/(\d+)", ua)
        app_part = f"Chrome {m_c.group(1)}" if m_c else "Chrome"
    elif "firefox/" in ua_l:
        m_f = re.search(r"Firefox/(\d+)", ua)
        app_part = f"Firefox {m_f.group(1)}" if m_f else "Firefox"
    elif "safari/" in ua_l and "version/" in ua_l:
        m_s = re.search(r"Version/([\d.]+)", ua)
        app_part = f"Safari {m_s.group(1)}" if m_s else "Safari"

    if os_part and app_part:
        return f"{os_part} · {app_part}"
    return os_part or app_part or (ua[:72] + ("…" if len(ua) > 72 else ""))


class StaffAdminUserLookupServlet(StaffRestServlet):
    """GET /admin/users/lookup -- unified single-field search by phone number
    or username/MXID, returning matching accounts and full inspection details
    (registration date, last activity, last active device, device list, and
    joined/invited rooms explicitly classified into DM vs Group).
    """

    PATTERNS = staff_pattern("/admin/users/lookup")

    def _inspect_user_txn(self, txn: Any, mxid: str) -> Optional[Dict[str, Any]]:
        txn.execute(
            "SELECT u.name, u.creation_ts, u.deactivated, u.admin, "
            "       p.displayname, p.avatar_url "
            "FROM users AS u "
            "LEFT JOIN profiles AS p ON p.full_user_id = u.name "
            "WHERE u.name = ?",
            (mxid,),
        )
        urow = txn.fetchone()
        if not urow:
            return None

        user_id = str(urow[0])
        creation_ts = int(urow[1]) * 1000 if urow[1] is not None else None
        deactivated = bool(urow[2])
        is_admin = bool(urow[3])
        display_name = urow[4]
        avatar_url = urow[5]

        full_name: Optional[str] = None
        phone_number: Optional[str] = None
        try:
            txn.execute(
                "SELECT full_name, phone_number FROM staff_user_profiles WHERE user_id = ?",
                (user_id,),
            )
            prow = txn.fetchone()
            if prow:
                full_name = prow[0]
                phone_number = prow[1]
        except Exception:
            pass

        classic_ts, elx_ts, desk_new_ts = 0, 0, 0
        try:
            txn.execute(
                "SELECT classic_last_ts, elementx_last_ts, desktop_new_last_ts "
                "FROM staff_user_client_modes WHERE user_id = ?",
                (user_id,),
            )
            mrow = txn.fetchone()
            if mrow:
                classic_ts = int(mrow[0] or 0)
                elx_ts = int(mrow[1] or 0)
                desk_new_ts = int(mrow[2] or 0)
        except Exception:
            pass

        # --- Devices + user_ips + OAuth2 device flags ---
        dev_rows: List[Tuple[str, Optional[str], int, Optional[str], Optional[str], bool]] = []
        try:
            txn.execute(
                "SELECT device_id, display_name, last_seen, ip, user_agent, hidden "
                "FROM devices WHERE user_id = ?",
                (user_id,),
            )
            for r in txn.fetchall():
                dev_rows.append(
                    (
                        str(r[0] or ""),
                        r[1],
                        int(r[2] or 0),
                        r[3],
                        r[4],
                        bool(r[5]),
                    )
                )
        except Exception:
            txn.execute(
                "SELECT device_id, display_name FROM devices WHERE user_id = ?",
                (user_id,),
            )
            for r in txn.fetchall():
                dev_rows.append((str(r[0] or ""), r[1], 0, None, None, False))

        oauth_devs: Set[str] = set()
        try:
            txn.execute(
                "SELECT DISTINCT device_id FROM staff_oauth2_refresh_tokens WHERE user_id = ?",
                (user_id,),
            )
            oauth_devs = {str(r[0]) for r in txn.fetchall() if r and r[0]}
        except Exception:
            pass

        ip_rows: List[Tuple[str, str, str, int]] = []
        try:
            txn.execute(
                "SELECT device_id, ip, user_agent, last_seen "
                "FROM user_ips WHERE user_id = ? "
                "ORDER BY last_seen DESC LIMIT 300",
                (user_id,),
            )
            for r in txn.fetchall():
                ip_rows.append(
                    (
                        str(r[0] or ""),
                        str(r[1] or ""),
                        str(r[2] or ""),
                        int(r[3] or 0),
                    )
                )
        except Exception:
            pass

        # Group user_ips per device_id, prioritizing real client UAs & public IPs
        best_ip_by_dev: Dict[str, Dict[str, Any]] = {}
        for d_id, ip_val, ua_val, ls_val in ip_rows:
            if not d_id:
                continue
            is_diag = _is_diagnostic_ua(ua_val)
            entry = best_ip_by_dev.get(d_id)
            if entry is None:
                entry = {
                    "max_real_ts": 0 if is_diag else ls_val,
                    "max_any_ts": ls_val,
                    "public_ip": None,
                    "fallback_ip": ip_val or None,
                    "real_ua": None if is_diag else (ua_val or None),
                    "fallback_ua": ua_val or None,
                }
                if ip_val and not _is_internal_ip(ip_val) and not is_diag:
                    entry["public_ip"] = ip_val
                best_ip_by_dev[d_id] = entry
            else:
                if ls_val > entry["max_any_ts"]:
                    entry["max_any_ts"] = ls_val
                if not is_diag and ls_val > entry["max_real_ts"]:
                    entry["max_real_ts"] = ls_val
                if entry["public_ip"] is None and ip_val and not _is_internal_ip(ip_val) and not is_diag:
                    entry["public_ip"] = ip_val
                if entry["fallback_ip"] is None and ip_val:
                    entry["fallback_ip"] = ip_val
                if entry["real_ua"] is None and ua_val and not is_diag:
                    entry["real_ua"] = ua_val
                if entry["fallback_ua"] is None and ua_val:
                    entry["fallback_ua"] = ua_val

        active_devices: List[Dict[str, Any]] = []
        placeholder_devices: List[Dict[str, Any]] = []
        active_dev_ids: Set[str] = set()

        for dev_id, raw_dn, dev_ls, dev_ip, dev_ua, is_hidden in dev_rows:
            if not dev_id or is_hidden:
                continue
            dn_str = str(raw_dn).strip() if raw_dn is not None else ""
            if dn_str.lower().endswith("signing key"):
                continue

            active_dev_ids.add(dev_id)
            ip_meta = best_ip_by_dev.get(dev_id)
            is_oauth = dev_id in oauth_devs

            dev_ua_clean = None if _is_diagnostic_ua(dev_ua) else (dev_ua or None)
            eff_ua = (ip_meta["real_ua"] if ip_meta else None) or dev_ua_clean or (
                ip_meta["fallback_ua"] if ip_meta else None
            )
            eff_ip = (
                (ip_meta["public_ip"] if ip_meta else None)
                or (dev_ip if dev_ip and not _is_internal_ip(dev_ip) else None)
                or (ip_meta["fallback_ip"] if ip_meta else None)
                or dev_ip
            )
            ip_real_ts = ip_meta["max_real_ts"] if ip_meta else 0
            dev_real_ts = 0 if _is_diagnostic_ua(dev_ua) and ip_real_ts > 0 else dev_ls
            eff_ts = max(dev_real_ts, ip_real_ts)
            if eff_ts == 0 and ip_meta:
                eff_ts = ip_meta["max_any_ts"]

            if (
                dn_str.lower() == "staff-provisioned"
                and eff_ts <= 0
                and not eff_ua
                and not is_oauth
            ):
                placeholder_devices.append(
                    {
                        "device_id": dev_id,
                        "display_name": dn_str,
                        "client_family": "unknown",
                        "client_label": "Khởi tạo sẵn (chưa đăng nhập)",
                        "os_device_summary": None,
                        "ip": None,
                        "user_agent": None,
                        "last_seen_ts": None,
                        "is_oauth2": False,
                        "is_active_session": True,
                        "is_last_active": False,
                    }
                )
                continue

            fam, label = self.store._classify_device_client_family(
                dn_str or None, eff_ua, is_oauth, last_seen=eff_ts
            )
            active_devices.append(
                {
                    "device_id": dev_id,
                    "display_name": dn_str or None,
                    "client_family": fam or "unknown",
                    "client_label": label or (dn_str or "Thiết bị Matrix"),
                    "os_device_summary": _summarize_user_agent_device(eff_ua),
                    "ip": eff_ip,
                    "user_agent": eff_ua,
                    "last_seen_ts": eff_ts if eff_ts > 0 else None,
                    "is_oauth2": is_oauth,
                    "is_active_session": True,
                    "is_last_active": False,
                }
            )

        active_devices.sort(
            key=lambda d: (-(d["last_seen_ts"] or 0), d["device_id"])
        )

        # Determine last_active_device (check active devices + historical logged-out user_ips)
        last_active_device: Optional[Dict[str, Any]] = None
        best_dev_ts = 0
        if active_devices:
            top_active = active_devices[0]
            if (top_active["last_seen_ts"] or 0) > 0 or len(active_devices) == 1:
                last_active_device = dict(top_active)
                best_dev_ts = int(top_active["last_seen_ts"] or 0)

        for hist_dev_id, ip_meta in best_ip_by_dev.items():
            if hist_dev_id in active_dev_ids:
                continue
            h_ts = int(ip_meta["max_real_ts"] or ip_meta["max_any_ts"] or 0)
            if h_ts > best_dev_ts:
                h_ua = ip_meta["real_ua"] or ip_meta["fallback_ua"]
                h_ip = ip_meta["public_ip"] or ip_meta["fallback_ip"]
                fam, label = self.store._classify_device_client_family(
                    None, h_ua, hist_dev_id in oauth_devs, last_seen=h_ts
                )
                best_dev_ts = h_ts
                last_active_device = {
                    "device_id": hist_dev_id,
                    "display_name": None,
                    "client_family": fam or "unknown",
                    "client_label": label or "Thiết bị đã đăng xuất",
                    "os_device_summary": _summarize_user_agent_device(h_ua),
                    "ip": h_ip,
                    "user_agent": h_ua,
                    "last_seen_ts": h_ts,
                    "is_oauth2": hist_dev_id in oauth_devs,
                    "is_active_session": False,
                }

        if last_active_device and last_active_device.get("is_active_session"):
            win_id = last_active_device["device_id"]
            for d in active_devices:
                if d["device_id"] == win_id:
                    d["is_last_active"] = True
                    break

        display_devices = active_devices if active_devices else placeholder_devices

        max_ip_real_ts = max(
            (int(m["max_real_ts"] or 0) for m in best_ip_by_dev.values()),
            default=0,
        )
        max_mode_ts = max(classic_ts, elx_ts, desk_new_ts, 0)
        overall_last_seen = max(best_dev_ts, max_ip_real_ts, max_mode_ts)

        # --- Rooms list & authoritative DM vs Group classification ---
        room_rows: List[Tuple[Any, ...]] = []
        try:
            txn.execute(
                "SELECT cse.room_id, rm.membership, "
                "       rss.name, rss.canonical_alias, rss.topic, rss.join_rules, "
                "       COALESCE(rsc.joined_members, 0), COALESCE(rsc.invited_members, 0), "
                "       (SELECT e.origin_server_ts FROM events AS e "
                "        WHERE e.room_id = cse.room_id "
                "        ORDER BY e.stream_ordering DESC LIMIT 1) AS last_ev_ts "
                "FROM current_state_events AS cse "
                "JOIN room_memberships AS rm ON rm.event_id = cse.event_id "
                "LEFT JOIN room_stats_state AS rss ON rss.room_id = cse.room_id "
                "LEFT JOIN room_stats_current AS rsc ON rsc.room_id = cse.room_id "
                "WHERE cse.type = 'm.room.member' "
                "  AND cse.state_key = ? "
                "  AND rm.membership IN ('join', 'invite') "
                "  AND NOT EXISTS ("
                "      SELECT 1 FROM current_state_events AS cst "
                "      WHERE cst.room_id = cse.room_id "
                "        AND cst.type = 'm.room.tombstone' "
                "        AND cst.state_key = ''"
                "  )",
                (user_id,),
            )
            room_rows = list(txn.fetchall())
        except Exception:
            logger.warning(
                "STAFF: room query fallback in lookup for %s",
                user_id,
                exc_info=True,
            )

        user_direct_rooms: Set[str] = set()
        direct_peer_hint: Dict[str, str] = {}
        try:
            txn.execute(
                "SELECT content FROM account_data "
                "WHERE user_id = ? AND account_data_type = 'm.direct'",
                (user_id,),
            )
            ad_row = txn.fetchone()
            if ad_row and ad_row[0]:
                dm_map = json.loads(ad_row[0])
                if isinstance(dm_map, dict):
                    for peer_uid, rlist in dm_map.items():
                        if isinstance(rlist, list):
                            for rid in rlist:
                                if isinstance(rid, str):
                                    user_direct_rooms.add(rid)
                                    if isinstance(peer_uid, str) and rid not in direct_peer_hint:
                                        direct_peer_hint[rid] = peer_uid
        except Exception:
            pass

        small_unnamed_rids: List[str] = []
        for r in room_rows:
            rid = str(r[0])
            rname = str(r[2] or "").strip()
            j_cnt = int(r[6] or 0)
            i_cnt = int(r[7] or 0)
            if not rname and j_cnt <= 2 and (j_cnt + i_cnt) <= 2:
                small_unnamed_rids.append(rid)

        peers_by_room: Dict[str, Dict[str, Any]] = {}
        member_direct_rooms: Set[str] = set()
        create_direct_rooms: Set[str] = set()
        pinned_dm_rooms: Set[str] = set()
        custom_dm_name_by_room: Dict[str, str] = {}
        peer_direct_rooms: Set[str] = set()

        for start_idx in range(0, len(small_unnamed_rids), 200):
            chunk_rids = small_unnamed_rids[start_idx : start_idx + 200]
            ph = ",".join("?" for _ in chunk_rids)

            try:
                txn.execute(
                    f"SELECT cse.room_id, cse.state_key, rm.membership, "
                    f"       p.displayname, ej.json "
                    f"FROM current_state_events AS cse "
                    f"JOIN room_memberships AS rm ON rm.event_id = cse.event_id "
                    f"LEFT JOIN profiles AS p ON p.full_user_id = cse.state_key "
                    f"LEFT JOIN event_json AS ej ON ej.event_id = cse.event_id "
                    f"WHERE cse.room_id IN ({ph}) "
                    f"  AND cse.type = 'm.room.member'",
                    tuple(chunk_rids),
                )
                for m_rid, m_uid, m_ship, m_dn, m_json in txn.fetchall():
                    m_rid_s = str(m_rid)
                    m_uid_s = str(m_uid or "")
                    if m_json:
                        try:
                            doc = json.loads(m_json)
                            if bool((doc.get("content") or {}).get("is_direct")):
                                member_direct_rooms.add(m_rid_s)
                        except Exception:
                            pass
                    if m_uid_s and m_uid_s != user_id:
                        prev_p = peers_by_room.get(m_rid_s)
                        # Prefer joined/invited peer over left peer
                        if prev_p is None or (
                            prev_p["membership"] not in ("join", "invite")
                            and m_ship in ("join", "invite")
                        ):
                            peers_by_room[m_rid_s] = {
                                "user_id": m_uid_s,
                                "username": _extract_localpart(m_uid_s),
                                "display_name": m_dn,
                                "full_name": None,
                                "phone_number": None,
                                "is_staff": self.store.is_staff_user(m_uid_s),
                                "membership": str(m_ship or ""),
                            }
            except Exception:
                pass

            try:
                txn.execute(
                    f"SELECT cse.room_id, ej.json "
                    f"FROM current_state_events AS cse "
                    f"JOIN event_json AS ej ON ej.event_id = cse.event_id "
                    f"WHERE cse.room_id IN ({ph}) "
                    f"  AND cse.type = 'm.room.create' AND cse.state_key = ''",
                    tuple(chunk_rids),
                )
                for c_rid, c_json in txn.fetchall():
                    if c_json:
                        try:
                            doc = json.loads(c_json)
                            if bool((doc.get("content") or {}).get("is_direct")):
                                create_direct_rooms.add(str(c_rid))
                        except Exception:
                            pass
            except Exception:
                pass

            try:
                txn.execute(
                    f"SELECT room_id FROM staff_dm_pinned_links WHERE room_id IN ({ph})",
                    tuple(chunk_rids),
                )
                for pr in txn.fetchall():
                    if pr and pr[0]:
                        pinned_dm_rooms.add(str(pr[0]))
            except Exception:
                pass

            try:
                txn.execute(
                    f"SELECT room_id, custom_name FROM staff_dm_names "
                    f"WHERE room_id IN ({ph}) ORDER BY updated_ts DESC",
                    tuple(chunk_rids),
                )
                for nr in txn.fetchall():
                    if nr and nr[0] and nr[1] and str(nr[0]) not in custom_dm_name_by_room:
                        custom_dm_name_by_room[str(nr[0])] = str(nr[1])
            except Exception:
                pass

        # Enrich DM peers with staff_user_profiles + check peers' m.direct
        for rid, hinted_peer in direct_peer_hint.items():
            if rid in small_unnamed_rids and rid not in peers_by_room and hinted_peer != user_id:
                peers_by_room[rid] = {
                    "user_id": hinted_peer,
                    "username": _extract_localpart(hinted_peer),
                    "display_name": None,
                    "full_name": None,
                    "phone_number": None,
                    "is_staff": self.store.is_staff_user(hinted_peer),
                    "membership": "invite",
                }

        peer_uids = sorted({p["user_id"] for p in peers_by_room.values() if p.get("user_id")})
        peer_profile_map: Dict[str, Tuple[Optional[str], Optional[str], Optional[str]]] = {}
        for start_idx in range(0, len(peer_uids), 200):
            p_chunk = peer_uids[start_idx : start_idx + 200]
            ph = ",".join("?" for _ in p_chunk)
            try:
                txn.execute(
                    f"SELECT u.name, p.displayname, sup.full_name, sup.phone_number "
                    f"FROM users AS u "
                    f"LEFT JOIN profiles AS p ON p.full_user_id = u.name "
                    f"LEFT JOIN staff_user_profiles AS sup ON sup.user_id = u.name "
                    f"WHERE u.name IN ({ph})",
                    tuple(p_chunk),
                )
                for pu, pdn, pfn, pph in txn.fetchall():
                    peer_profile_map[str(pu)] = (pdn, pfn, pph)
            except Exception:
                pass

            try:
                txn.execute(
                    f"SELECT content FROM account_data "
                    f"WHERE account_data_type = 'm.direct' AND user_id IN ({ph})",
                    tuple(p_chunk),
                )
                for (ad_content,) in txn.fetchall():
                    if ad_content:
                        try:
                            dm_map = json.loads(ad_content)
                            if isinstance(dm_map, dict):
                                for rlist in dm_map.values():
                                    if isinstance(rlist, list):
                                        for rid in rlist:
                                            if isinstance(rid, str):
                                                peer_direct_rooms.add(rid)
                        except Exception:
                            pass
            except Exception:
                pass

        for p_info in peers_by_room.values():
            prof = peer_profile_map.get(p_info["user_id"])
            if prof:
                if not p_info["display_name"] and prof[0]:
                    p_info["display_name"] = prof[0]
                p_info["full_name"] = prof[1]
                p_info["phone_number"] = prof[2]

        rooms_out: List[Dict[str, Any]] = []
        dm_count = 0
        group_count = 0

        for r in room_rows:
            rid = str(r[0])
            mship = str(r[1] or "join")
            raw_name = str(r[2]).strip() if r[2] is not None and str(r[2]).strip() else None
            c_alias = str(r[3]).strip() if r[3] is not None and str(r[3]).strip() else None
            topic = str(r[4]).strip() if r[4] is not None and str(r[4]).strip() else None
            join_rules = str(r[5] or "")
            j_cnt = int(r[6] or 0)
            i_cnt = int(r[7] or 0)
            last_ev_ts = int(r[8]) if r[8] is not None else None

            is_dm = False
            if raw_name is None and j_cnt <= 2 and (j_cnt + i_cnt) <= 2:
                if (
                    rid in user_direct_rooms
                    or rid in peer_direct_rooms
                    or rid in member_direct_rooms
                    or rid in create_direct_rooms
                    or rid in pinned_dm_rooms
                    or rid in custom_dm_name_by_room
                ):
                    is_dm = True

            peer_obj = peers_by_room.get(rid) if is_dm else None
            custom_dm_name = custom_dm_name_by_room.get(rid) if is_dm else None

            if is_dm:
                dm_count += 1
                room_type = "dm"
                room_type_label = "Phòng DM"
                if peer_obj:
                    p_label = (
                        peer_obj.get("full_name")
                        or peer_obj.get("display_name")
                        or peer_obj["username"]
                    )
                    display_title = f"{p_label} ({peer_obj['user_id']})"
                else:
                    display_title = custom_dm_name or "Phòng DM 1-1"
            else:
                group_count += 1
                room_type = "group"
                room_type_label = "Nhóm"
                display_title = raw_name or c_alias or "Nhóm chưa đặt tên"

            rooms_out.append(
                {
                    "room_id": rid,
                    "room_type": room_type,
                    "room_type_label": room_type_label,
                    "name": display_title,
                    "raw_room_name": raw_name,
                    "canonical_alias": c_alias,
                    "topic": topic,
                    "join_rules": join_rules or None,
                    "membership": mship,
                    "joined_members": j_cnt,
                    "invited_members": i_cnt,
                    "last_activity_ts": last_ev_ts,
                    "staff_custom_name": custom_dm_name,
                    "dm_peer": peer_obj,
                }
            )

        rooms_out.sort(
            key=lambda rm: (-(rm["last_activity_ts"] or 0), rm["room_id"])
        )

        return {
            "user_id": user_id,
            "username": _extract_localpart(user_id),
            "display_name": display_name,
            "avatar_url": avatar_url,
            "full_name": full_name,
            "phone_number": phone_number,
            "creation_ts": creation_ts,
            "deactivated": deactivated,
            "is_admin": is_admin,
            "is_staff": self.store.is_staff_user(user_id),
            "last_seen_ts": overall_last_seen if overall_last_seen > 0 else None,
            "last_active_device": last_active_device,
            "devices": display_devices,
            "rooms_summary": {
                "total": len(rooms_out),
                "dm_count": dm_count,
                "group_count": group_count,
            },
            "rooms": rooms_out,
        }

    async def on_GET(self, request) -> Tuple[int, JsonDict]:
        outcome = await self._require_staff_auth(request)

        q = parse_string(request, "q", required=False)
        mxid = parse_string(request, "mxid", required=False)
        limit = parse_integer(request, "limit", default=30)
        if limit < 1:
            limit = 1
        if limit > 100:
            limit = 100

        q_clean = (q or "").strip()
        mxid_clean = (mxid or "").strip()
        if not q_clean and not mxid_clean:
            raise SynapseError(400, "Vui lòng nhập SĐT hoặc username cần tìm.")

        if mxid_clean and not UserID.is_valid(mxid_clean):
            raise SynapseError(400, "MXID không hợp lệ.")

        hostname = str(getattr(self.hs, "hostname", "") or "")

        def _lookup_txn(txn: Any) -> Tuple[List[Dict[str, Any]], Optional[Dict[str, Any]]]:
            matches: List[Dict[str, Any]] = []
            if q_clean:
                (
                    trimmed_q,
                    lp_q,
                    unmasked_lp,
                    norm_phone,
                    digits_only,
                ) = _normalize_lookup_query(q_clean, hostname)

                or_clauses: List[str] = []
                sql_args: List[Any] = []

                if lp_q:
                    or_clauses.append("LOWER(u.name) LIKE ?")
                    sql_args.append(f"%{lp_q}%")
                if unmasked_lp:
                    or_clauses.append("LOWER(u.name) = ?")
                    sql_args.append(f"@{unmasked_lp}:{hostname.lower()}")

                has_profiles_table = True
                try:
                    txn.execute("SELECT 1 FROM staff_user_profiles LIMIT 1")
                    txn.fetchall()
                except Exception:
                    has_profiles_table = False

                if has_profiles_table:
                    if norm_phone:
                        or_clauses.append("sup.phone_number LIKE ?")
                        sql_args.append(f"%{norm_phone}%")
                    if (
                        digits_only
                        and len(digits_only) >= 3
                        and digits_only != norm_phone
                    ):
                        or_clauses.append("sup.phone_number LIKE ?")
                        sql_args.append(f"%{digits_only}%")

                if or_clauses:
                    where_sql = " OR ".join(or_clauses)
                    if has_profiles_table:
                        sql_search = (
                            "SELECT u.name, u.creation_ts, u.deactivated, u.admin, "
                            "       p.displayname, sup.full_name, sup.phone_number, "
                            "       COALESCE(lsd.last_seen_ts, lsi.last_seen_ts) AS last_seen_ts "
                            "FROM users AS u "
                            "LEFT JOIN profiles AS p ON p.full_user_id = u.name "
                            "LEFT JOIN staff_user_profiles AS sup ON sup.user_id = u.name "
                            "LEFT JOIN ("
                            "  SELECT user_id, MAX(last_seen) AS last_seen_ts "
                            "  FROM devices WHERE NOT COALESCE(hidden, FALSE) GROUP BY user_id"
                            ") lsd ON lsd.user_id = u.name "
                            "LEFT JOIN ("
                            "  SELECT user_id, MAX(last_seen) AS last_seen_ts "
                            "  FROM user_ips GROUP BY user_id"
                            ") lsi ON lsi.user_id = u.name "
                            f"WHERE ({where_sql}) "
                            "LIMIT 150"
                        )
                    else:
                        sql_search = (
                            "SELECT u.name, u.creation_ts, u.deactivated, u.admin, "
                            "       p.displayname, NULL AS full_name, NULL AS phone_number, "
                            "       COALESCE(lsd.last_seen_ts, lsi.last_seen_ts) AS last_seen_ts "
                            "FROM users AS u "
                            "LEFT JOIN profiles AS p ON p.full_user_id = u.name "
                            "LEFT JOIN ("
                            "  SELECT user_id, MAX(last_seen) AS last_seen_ts "
                            "  FROM devices GROUP BY user_id"
                            ") lsd ON lsd.user_id = u.name "
                            "LEFT JOIN ("
                            "  SELECT user_id, MAX(last_seen) AS last_seen_ts "
                            "  FROM user_ips GROUP BY user_id"
                            ") lsi ON lsi.user_id = u.name "
                            f"WHERE ({where_sql}) "
                            "LIMIT 150"
                        )

                    txn.execute(sql_search, tuple(sql_args))
                    scored: List[Tuple[Tuple[Any, ...], Dict[str, Any]]] = []
                    trimmed_l = trimmed_q.lower()
                    for sr in txn.fetchall():
                        uid = str(sr[0])
                        ulp = _extract_localpart(uid).lower()
                        c_ts = int(sr[1]) * 1000 if sr[1] is not None else None
                        deact = bool(sr[2])
                        adm = bool(sr[3])
                        dn = sr[4]
                        fn = sr[5]
                        ph_val = str(sr[6]) if sr[6] is not None else None
                        ls_ts = int(sr[7]) if sr[7] is not None else None

                        if (
                            uid.lower() == trimmed_l
                            or (lp_q and ulp == lp_q)
                            or (ph_val and norm_phone and ph_val == norm_phone)
                            or (ph_val and digits_only and len(digits_only) >= 9 and ph_val == digits_only)
                        ):
                            rank = 0
                        elif unmasked_lp and ulp == unmasked_lp:
                            rank = 1
                        elif (
                            (lp_q and ulp.startswith(lp_q))
                            or (ph_val and norm_phone and ph_val.startswith(norm_phone))
                            or (ph_val and digits_only and len(digits_only) >= 3 and ph_val.startswith(digits_only))
                        ):
                            rank = 2
                        else:
                            rank = 3

                        item = {
                            "user_id": uid,
                            "username": _extract_localpart(uid),
                            "display_name": dn,
                            "full_name": fn,
                            "phone_number": ph_val,
                            "creation_ts": c_ts,
                            "deactivated": deact,
                            "is_admin": adm,
                            "is_staff": self.store.is_staff_user(uid),
                            "last_seen_ts": ls_ts,
                            "exact_match": rank in (0, 1),
                        }
                        sort_key = (
                            rank,
                            1 if deact else 0,
                            -(ls_ts or 0),
                            -(c_ts or 0),
                            uid,
                        )
                        scored.append((sort_key, item))

                    scored.sort(key=lambda pair: pair[0])
                    matches = [pair[1] for pair in scored[:limit]]

            target_mxid: Optional[str] = None
            if mxid_clean:
                target_mxid = mxid_clean
            elif matches:
                target_mxid = matches[0]["user_id"]

            selected_detail: Optional[Dict[str, Any]] = None
            if target_mxid:
                selected_detail = self._inspect_user_txn(txn, target_mxid)
                if selected_detail is not None and not q_clean:
                    matches = [
                        {
                            "user_id": selected_detail["user_id"],
                            "username": selected_detail["username"],
                            "display_name": selected_detail["display_name"],
                            "full_name": selected_detail["full_name"],
                            "phone_number": selected_detail["phone_number"],
                            "creation_ts": selected_detail["creation_ts"],
                            "deactivated": selected_detail["deactivated"],
                            "is_admin": selected_detail["is_admin"],
                            "is_staff": selected_detail["is_staff"],
                            "last_seen_ts": selected_detail["last_seen_ts"],
                            "exact_match": True,
                        }
                    ]

            return matches, selected_detail

        matches, selected_user = await self.store._db_pool.runInteraction(
            "staff_admin_user_lookup", _lookup_txn
        )

        if mxid_clean and not q_clean and selected_user is None:
            raise SynapseError(404, "Không tìm thấy tài khoản.")

        await self._audit_record(
            request=request,
            outcome=outcome,
            status=200,
            body={"q": q_clean or None},
            target=selected_user["user_id"] if selected_user else None,
        )
        return 200, {
            "query": q_clean,
            "total_matches": len(matches),
            "matches": matches,
            "selected_user": selected_user,
        }


# ------------------------------------------------------------- registration


def register_servlets(
    hs: "HomeServer", store: "StaffStore", resource: "JsonResource",
) -> None:
    StaffAdminUsersListServlet(hs, store).register(resource)
    StaffAdminBulkDeleteServlet(hs, store).register(resource)
    StaffAdminExternalRoomsServlet(hs, store).register(resource)
    StaffAdminAccountCreateServlet(hs, store).register(resource)
    StaffAdminUserLookupServlet(hs, store).register(resource)
    StaffAdminUserGetServlet(hs, store).register(resource)
