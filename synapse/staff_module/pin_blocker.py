#
# STAFF mod — Pin / Unpin restriction for customer clients.
#
# Enforces two rules so customers on Element X (and Element Classic) cannot
# pin new messages or unpin the staff's pinned link message, while still
# allowing regular (non-allowlisted) accounts operating via the STAFF client
# (`X-STAFF-Client: 1`) to pin/unpin messages in rooms where Matrix power
# levels authorize them:
#
#   1. `check_event_allowed`:
#      - allows `m.room.pinned_events` from allowlisted staff users;
#      - allows `m.room.pinned_events` from non-staff accounts using the
#        STAFF client (`X-STAFF-Client: 1`), except removing a tracked
#        auto-injected staff DM link (`staff_dm_pinned_links`);
#      - rejects `m.room.pinned_events` from non-staff customer clients
#        (403 Forbidden).
#   2. `on_create_room`:
#      - strips any `m.room.pinned_events` from `initial_state` if the room
#        creator is non-staff and not using the STAFF client;
#      - if a non-staff user creates a DM (`is_direct: true`) inviting a
#        staff user and requests room version 12 (MSC4289 creator infinite
#        power), downgrades `room_version` to `"10"` so `widget_inject.py`
#        can set the customer's power level to 0 (`< 50` required for
#        `m.room.pinned_events`), hiding the Pin/Unpin UI action in Element X.
#

from collections.abc import Mapping
import logging
from typing import TYPE_CHECKING, Any

from synapse.staff_filter import is_current_context_staff_client

if TYPE_CHECKING:
    from synapse.events import EventBase
    from synapse.server import HomeServer
    from .store import StaffStore

logger = logging.getLogger(__name__)

PINNED_EVENTS_TYPE = "m.room.pinned_events"


def _extract_requester_mxid(requester: Any) -> str:
    user = getattr(requester, "user", None)
    if user is not None and hasattr(user, "to_string"):
        return user.to_string()
    if isinstance(requester, str):
        return requester
    return str(user or "")


class PinBlocker:
    """Third-party event rule restricting `m.room.pinned_events` to staff
    users and STAFF client (`X-STAFF-Client: 1`) sessions."""

    def __init__(self, hs: "HomeServer", store: "StaffStore") -> None:
        self._hs = hs
        self._store = store

    async def _is_staff(self, user_id: str) -> bool:
        if not user_id:
            return False
        fresh_fn = getattr(self._store, "is_staff_user_fresh", None)
        if callable(fresh_fn):
            return bool(await fresh_fn(user_id))
        return bool(self._store.is_staff_user(user_id))

    def _is_staff_client_context(self) -> bool:
        return is_current_context_staff_client(self._hs)

    async def on_create_room(
        self,
        requester: Any,
        config: dict,
        is_requester_admin: bool = False,
    ) -> None:
        requester_mxid = _extract_requester_mxid(requester)
        is_staff = await self._is_staff(requester_mxid)
        if is_staff:
            return

        # 1. Customer clients cannot pre-seed m.room.pinned_events in initial_state.
        # Regular users operating via the STAFF client (`X-STAFF-Client: 1`) may.
        if not self._is_staff_client_context():
            raw_initial_state = config.get("initial_state")
            if isinstance(raw_initial_state, list):
                stripped = [
                    s
                    for s in raw_initial_state
                    if not (
                        isinstance(s, dict) and s.get("type") == PINNED_EVENTS_TYPE
                    )
                ]
                if len(stripped) != len(raw_initial_state):
                    logger.info(
                        "STAFF: stripped %s from room creation initial_state for non-staff %s",
                        PINNED_EVENTS_TYPE,
                        requester_mxid,
                    )
                    config["initial_state"] = stripped

        # 2. If a non-staff user creates a direct message inviting a staff user,
        # avoid Room v12+ (MSC4289 immutable creator power) so the customer can
        # be placed at power_level=0 and Element X hides Pin/Unpin buttons.
        if bool(config.get("is_direct")):
            invites = config.get("invite") or []
            has_staff_invite = False
            if isinstance(invites, list):
                for u in invites:
                    if isinstance(u, str) and await self._is_staff(u):
                        has_staff_invite = True
                        break
            if has_staff_invite:
                requested_ver = str(config.get("room_version") or "")
                if requested_ver == "12":
                    logger.info(
                        "STAFF: overriding room_version 12 -> 10 for staff DM created by %s",
                        requester_mxid,
                    )
                    config["room_version"] = "10"

    async def check_event_allowed(
        self,
        event: "EventBase",
        state: Any = None,
    ) -> tuple[bool, dict | None]:
        if event.type != PINNED_EVENTS_TYPE:
            return True, None

        if await self._is_staff(event.sender):
            return True, None

        if self._is_staff_client_context():
            room_id = getattr(event, "room_id", None)
            dm_pin_fn = getattr(self._store, "dm_pinned_link_get", None)
            tracked = (
                await dm_pin_fn(room_id)
                if callable(dm_pin_fn) and isinstance(room_id, str) and room_id
                else None
            )
            if tracked is not None:
                tracked_event_id = tracked.get("event_id")
                ev_content = getattr(event, "content", None)
                raw_pinned = (
                    ev_content.get("pinned")
                    if isinstance(ev_content, Mapping)
                    else None
                )
                if (
                    isinstance(tracked_event_id, str)
                    and tracked_event_id
                    and (
                        not isinstance(raw_pinned, (list, tuple))
                        or tracked_event_id not in raw_pinned
                    )
                ):
                    logger.info(
                        "STAFF: rejected %s in staff DM %s from non-staff %s (attempted to unpin tracked link %s)",
                        event.type,
                        room_id,
                        event.sender,
                        tracked_event_id,
                    )
                    return False, None
            return True, None

        logger.info(
            "STAFF: rejected %s state event in room %s from non-staff %s",
            event.type,
            getattr(event, "room_id", None),
            event.sender,
        )
        return False, None
