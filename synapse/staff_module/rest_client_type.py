#
# STAFF mod — Peer Client Type & Recommended Call Protocol Endpoint
#
# Endpoints:
#   GET /api/user-client-type?room_id=!room:domain
#   GET /api/user-client-type?user_id=@user:domain
#   GET /_synapse/staff/v1/user-client-type?...
#
# Resolves the most recently active client family (`element_x`,
# `element_desktop_new`, `element_classic`, or `unknown`) and recommended call
# transport (`element_call`, `legacy_call`, `unknown`, or `disabled` for group
# rooms) with a short 3-second process-local TTL cache so repeated UI hovers or
# clicks never hammer PostgreSQL.
#

import logging
import re
import time
from typing import TYPE_CHECKING, Any, Dict, Optional, Tuple

from synapse.api.errors import Codes, SynapseError
from synapse.http.servlet import parse_string
from synapse.staff_filter import (
    is_group_room,
    is_staff_client_http_request,
    is_user_in_room,
    unmask_user_id,
)
from synapse.types import JsonDict, UserID

from .rest_base import STAFF_API_PREFIX, StaffRestServlet

if TYPE_CHECKING:
    from synapse.http.server import JsonResource
    from synapse.server import HomeServer
    from .store import StaffStore

logger = logging.getLogger(__name__)

_CACHE_TTL_SEC = 3.0
_CACHE_MAX_SIZE = 4096
_CLIENT_INFO_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}


def _set_cors_headers(request: Any) -> None:
    request.setHeader(b"Access-Control-Allow-Origin", b"*")
    request.setHeader(b"Access-Control-Allow-Methods", b"GET, OPTIONS")
    request.setHeader(
        b"Access-Control-Allow-Headers",
        b"X-Requested-With, Content-Type, Authorization, Date, X-STAFF-Client",
    )
    request.setHeader(b"Access-Control-Max-Age", b"3600")


class StaffUserClientTypeServlet(StaffRestServlet):
    """Fast lookup of a DM peer's latest Matrix client family and call capability."""

    PATTERNS = (
        re.compile(r"^/api/user-client-type/?$"),
        re.compile("^" + re.escape(STAFF_API_PREFIX) + r"/user-client-type/?$"),
        re.compile(r"^/_synapse/staff/user-client-type/?$"),
    )

    def register(self, http_server: "JsonResource") -> None:
        super().register(http_server)
        http_server.register_paths(
            "OPTIONS", self.PATTERNS, self.on_OPTIONS, self.__class__.__name__
        )

    def on_OPTIONS(self, request: Any) -> Tuple[int, JsonDict]:
        _set_cors_headers(request)
        return 204, {}

    async def _resolve_cached_user_info(self, user_id: str) -> Dict[str, Any]:
        now_mono = time.monotonic()
        cached = _CLIENT_INFO_CACHE.get(user_id)
        if cached is not None and cached[0] > now_mono:
            return dict(cached[1])

        info = await self.store.resolve_user_last_client_info(user_id)
        if len(_CLIENT_INFO_CACHE) >= _CACHE_MAX_SIZE:
            _CLIENT_INFO_CACHE.clear()
        _CLIENT_INFO_CACHE[user_id] = (now_mono + _CACHE_TTL_SEC, dict(info))
        return info

    async def _find_dm_peer(
        self, room_id: str, caller_uid: str
    ) -> Optional[str]:
        main_store = self.hs.get_datastores().main
        try:
            joined = list(await main_store.get_users_in_room(room_id))
        except Exception:
            joined = []

        others = [u for u in sorted(joined) if u != caller_uid]
        if others:
            return others[0]

        # Fallback: check invited members if peer has not yet accepted DM invite
        try:
            def _find_invited_txn(txn: Any) -> Optional[str]:
                txn.execute(
                    "SELECT user_id FROM current_state_events cse "
                    "JOIN room_memberships rm ON rm.event_id = cse.event_id "
                    "WHERE cse.room_id = ? AND cse.type = 'm.room.member' "
                    "AND rm.membership IN ('join', 'invite') AND rm.user_id != ? "
                    "LIMIT 1",
                    (room_id, caller_uid),
                )
                row = txn.fetchone()
                return str(row[0]) if row and row[0] else None

            return await main_store.db_pool.runInteraction(
                "staff_find_dm_invited_peer", _find_invited_txn
            )
        except Exception:
            return None

    async def on_GET(self, request: Any) -> Tuple[int, JsonDict]:
        _set_cors_headers(request)

        # Strictly restricted to the STAFF desktop client (`X-STAFF-Client: 1`)
        if not is_staff_client_http_request(request, self.hs):
            raise SynapseError(
                403, "Staff client required", Codes.FORBIDDEN
            )

        requester = await self.hs.get_auth().get_user_by_req(
            request, allow_guest=False
        )
        caller_uid = requester.user.to_string()
        is_allowlisted_staff = bool(
            self.store.is_staff_user(caller_uid)
            or await self.store.is_staff_user_fresh(caller_uid)
        )

        room_id = parse_string(request, "room_id")
        raw_user_id = parse_string(request, "user_id")

        if not room_id and not raw_user_id:
            raise SynapseError(
                400,
                "Either room_id or user_id query parameter is required",
                Codes.MISSING_PARAM,
            )

        if room_id:
            if not room_id.startswith("!"):
                raise SynapseError(
                    400, "room_id must be a valid Matrix room ID", Codes.INVALID_PARAM
                )
            if not is_allowlisted_staff and not await is_user_in_room(
                self.hs, room_id, caller_uid
            ):
                raise SynapseError(
                    403, "Caller is not a joined member of this room", Codes.FORBIDDEN
                )

            if await is_group_room(self.hs, room_id):
                return 200, {
                    "ok": True,
                    "room_id": room_id,
                    "room_type": "group",
                    "calls_allowed": False,
                    "recommended_call": "disabled",
                }

            target_uid: Optional[str] = None
            if raw_user_id:
                cand = unmask_user_id(raw_user_id.strip())
                if not UserID.is_valid(cand):
                    raise SynapseError(
                        400, "Invalid user_id parameter", Codes.INVALID_PARAM
                    )
                if not is_allowlisted_staff and not await is_user_in_room(
                    self.hs, room_id, cand
                ):
                    raise SynapseError(
                        403,
                        "Target user is not a joined member of this DM",
                        Codes.FORBIDDEN,
                    )
                target_uid = cand
            else:
                target_uid = await self._find_dm_peer(room_id, caller_uid)

            if not target_uid:
                return 200, {
                    "ok": True,
                    "room_id": room_id,
                    "room_type": "dm",
                    "calls_allowed": True,
                    "peer_user_id": None,
                    "last_client_family": "unknown",
                    "client_label": "Chưa xác định",
                    "recommended_call": "unknown",
                    "last_seen_ts": 0,
                    "device_id": None,
                    "active_device_families": [],
                    "has_active_pusher": False,
                }

            info = await self._resolve_cached_user_info(target_uid)
            out: JsonDict = {
                "ok": True,
                "room_id": room_id,
                "room_type": "dm",
                "calls_allowed": True,
                "peer_user_id": target_uid,
            }
            out.update(info)
            return 200, out

        # Direct lookup by user_id
        assert raw_user_id is not None
        target_uid = unmask_user_id(raw_user_id.strip())
        if not UserID.is_valid(target_uid):
            raise SynapseError(400, "Invalid user_id parameter", Codes.INVALID_PARAM)

        if not is_allowlisted_staff and target_uid != caller_uid:
            main_store = self.hs.get_datastores().main
            caller_rooms = set(await main_store.get_rooms_for_user(caller_uid))
            target_rooms = set(await main_store.get_rooms_for_user(target_uid))
            shared_rooms = sorted(caller_rooms & target_rooms)
            has_shared_dm = False
            for s_rid in shared_rooms:
                if not await is_group_room(self.hs, s_rid):
                    has_shared_dm = True
                    break
            if not has_shared_dm:
                raise SynapseError(
                    403,
                    "Not authorized to query client type for this user",
                    Codes.FORBIDDEN,
                )

        info = await self._resolve_cached_user_info(target_uid)
        out = {
            "ok": True,
            "room_id": None,
            "room_type": None,
            "calls_allowed": True,
            "peer_user_id": target_uid,
        }
        out.update(info)
        return 200, out


def register_servlets(
    hs: "HomeServer", store: "StaffStore", http_server: "JsonResource"
) -> None:
    StaffUserClientTypeServlet(hs, store).register(http_server)
