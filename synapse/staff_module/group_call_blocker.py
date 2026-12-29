#
# STAFF mod — Group Room Call Blocker (Existing & Future Group Rooms)
#
# Disables voice & video calls across all group rooms (`is_group_room == True`)
# while keeping 1-1 direct-message calls (`is_group_room == False`) 100% active:
#
#   1. UI Gate (`m.room.power_levels` = 150):
#      Sets MatrixRTC / call state power levels (`org.matrix.msc3401.call`,
#      `org.matrix.msc3401.call.member`, `org.matrix.msc4143.rtc.member`,
#      `m.call`, `m.call.member`) to 150 in every group room so Element X
#      (Android & iOS) and Element Web / Desktop hide or disable Call buttons
#      for all room members, including room admins (`PL = 100`).
#   2. Hard Server Enforcement (`check_event_allowed` -> 403 Forbidden):
#      Rejects MatrixRTC state/ring events, Legacy VoIP `m.call.*` signaling
#      (except `m.call.hangup` / empty `{}` cleanup), and Jitsi/call widgets
#      (`im.vector.modular.widgets` / `m.widget` of call type) in group rooms
#      on every worker, while preserving custom web/link widgets (`m.custom`).
#   3. Future Group Creation & Room->Group Transitions:
#      `on_create_room` locks newly created group rooms at creation time;
#      `on_new_event` (on the background-tasks worker) automatically locks any
#      room that transitions into a group room (e.g. >2 members or room named).
#   4. Silent Backfill Endpoint (`POST /_synapse/staff/v1/group-calls/lock`):
#      Walks all existing rooms on the homeserver in throttled batches and
#      locks every group room silently (zero timeline notices thanks to
#      `HIDDEN_STATE_TYPES`).
#

from collections.abc import Mapping
import logging
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Set, Tuple

from synapse.http.servlet import parse_json_object_from_request
from synapse.staff_filter import is_group_room
from synapse.types import JsonDict

from .forge import send_event_as
from .rest_base import StaffRestServlet, staff_pattern

if TYPE_CHECKING:
    from synapse.events import EventBase
    from synapse.http.server import JsonResource
    from synapse.server import HomeServer
    from .store import StaffStore

logger = logging.getLogger(__name__)

GROUP_CALL_LOCK_LEVEL = 150

GROUP_CALL_LOCKED_POWER_EVENTS: Tuple[str, ...] = (
    "org.matrix.msc3401.call",
    "org.matrix.msc3401.call.member",
    "org.matrix.msc4143.rtc.member",
    "m.call",
    "m.call.member",
)

BLOCKED_GROUP_CALL_STATE_TYPES = frozenset(GROUP_CALL_LOCKED_POWER_EVENTS)

BLOCKED_GROUP_CALL_TIMELINE_TYPES = frozenset(
    {
        "org.matrix.msc4075.rtc.notification",
        "m.rtc.notification",
        "m.call.invite",
        "m.call.candidates",
        "m.call.answer",
        "m.call.select_answer",
        "m.call.negotiate",
        "m.call.reject",
    }
)

WIDGET_STATE_TYPES = frozenset({"im.vector.modular.widgets", "m.widget"})

CALL_WIDGET_TYPES = frozenset(
    {
        "jitsi",
        "m.jitsi",
        "m.call",
        "io.element.call",
        "org.matrix.msc3401.call",
        "element_call",
    }
)

ROOM_BATCH = 50
BATCH_SLEEP_S = 0.05


def is_call_widget_content(content: Any) -> bool:
    """Return True if a widget state payload represents a voice/video call
    widget (Jitsi / Element Call) rather than an empty removal `{}` or a
    staff custom link widget (`m.custom`)."""
    if not isinstance(content, Mapping) or not bool(content):
        return False
    wtype = str(content.get("type") or "").strip().lower()
    if not wtype:
        return False
    if wtype in CALL_WIDGET_TYPES or "jitsi" in wtype:
        return True
    return False


def is_new_room_config_group(config: Mapping[str, Any]) -> bool:
    """Determine at `/createRoom` time whether `config` creates a group room
    (`True`) or a 1-1 direct message (`False`)."""
    preset = str(config.get("preset") or "").strip().lower()
    visibility = str(config.get("visibility") or "").strip().lower()
    if preset == "public_chat" or visibility == "public":
        return True

    if str(config.get("name") or "").strip():
        return True
    if str(config.get("room_alias_name") or "").strip():
        return True

    raw_initial_state = config.get("initial_state")
    if isinstance(raw_initial_state, list):
        for item in raw_initial_state:
            if isinstance(item, Mapping) and item.get("type") == "m.room.name":
                c = item.get("content")
                if isinstance(c, Mapping) and str(c.get("name") or "").strip():
                    return True

    invites = [
        u
        for u in (config.get("invite") or [])
        if isinstance(u, str) and u.strip()
    ]
    if len(invites) > 1:
        return True

    if bool(config.get("is_direct")):
        return False

    return True


class GroupCallBlocker:
    """Blocks and hides voice/video calls in all group rooms while preserving
    1-1 direct-message calls."""

    def __init__(self, hs: "HomeServer", store: "StaffStore") -> None:
        self._hs = hs
        self._store = store
        self._locking_rooms: Set[str] = set()

    async def on_create_room(
        self,
        requester: Any,
        config: dict,
        is_requester_admin: bool = False,
    ) -> None:
        if not is_new_room_config_group(config):
            # Stamp `is_direct: True` directly into `m.room.create` (`depth=1`)
            # so every worker immediately sees this room is a 1-1 DM before
            # `depth=7` invite events or `m.direct` account data arrive.
            raw_cc = config.get("creation_content")
            new_cc = dict(raw_cc) if isinstance(raw_cc, Mapping) else {}
            new_cc["is_direct"] = True
            config["creation_content"] = new_cc
            return

        # 1. Strip any call state / call widget from initial_state, and enforce
        #    call lock = 150 if client supplied an explicit m.room.power_levels event.
        raw_initial_state = config.get("initial_state")
        if isinstance(raw_initial_state, list):
            cleaned_state: List[Any] = []
            for item in raw_initial_state:
                if not isinstance(item, dict):
                    cleaned_state.append(item)
                    continue
                itype = item.get("type")
                icontent = item.get("content")
                if itype in BLOCKED_GROUP_CALL_STATE_TYPES and bool(icontent):
                    continue
                if itype in WIDGET_STATE_TYPES and is_call_widget_content(icontent):
                    continue
                if itype == "m.room.power_levels" and isinstance(icontent, dict):
                    new_ic = dict(icontent)
                    evs = dict(new_ic.get("events") or {})
                    for k in GROUP_CALL_LOCKED_POWER_EVENTS:
                        evs[k] = max(int(evs.get(k, 0)), GROUP_CALL_LOCK_LEVEL)
                    new_ic["events"] = evs
                    new_item = dict(item)
                    new_item["content"] = new_ic
                    cleaned_state.append(new_item)
                    continue
                cleaned_state.append(item)
            config["initial_state"] = cleaned_state

        # 2. If client supplied power_level_content_override with an explicit
        #    "events" map (e.g. Element Web / Desktop sets call.member: 0 on
        #    group creation), override the 5 call keys to 150 without wiping
        #    Synapse's default event keys when "events" was omitted.
        pl_override = config.get("power_level_content_override")
        if isinstance(pl_override, dict) and isinstance(
            pl_override.get("events"), Mapping
        ):
            new_pl_ovr = dict(pl_override)
            new_evs = dict(pl_override["events"])
            for k in GROUP_CALL_LOCKED_POWER_EVENTS:
                new_evs[k] = max(int(new_evs.get(k, 0)), GROUP_CALL_LOCK_LEVEL)
            new_pl_ovr["events"] = new_evs
            config["power_level_content_override"] = new_pl_ovr

    def _is_potentially_restricted_event(self, event: "EventBase") -> bool:
        ev_type = event.type
        if ev_type in BLOCKED_GROUP_CALL_TIMELINE_TYPES:
            return True
        if ev_type in BLOCKED_GROUP_CALL_STATE_TYPES:
            return bool(event.content)
        if ev_type in WIDGET_STATE_TYPES:
            return is_call_widget_content(event.content)
        if ev_type == "m.room.power_levels":
            content = event.content
            if not isinstance(content, Mapping):
                return False
            evs = content.get("events")
            if not isinstance(evs, Mapping):
                return True
            for k in GROUP_CALL_LOCKED_POWER_EVENTS:
                try:
                    if int(evs.get(k, 0)) < GROUP_CALL_LOCK_LEVEL:
                        return True
                except (TypeError, ValueError):
                    return True
            return False
        return False

    async def check_event_allowed(
        self,
        event: "EventBase",
        state: Any = None,
    ) -> tuple[bool, dict | None]:
        # Fast O(1) exit for normal chat/media/member events (0 DB lookups)
        if not self._is_potentially_restricted_event(event):
            return True, None

        room_id = getattr(event, "room_id", None)
        if not room_id or not await is_group_room(self._hs, room_id):
            return True, None

        ev_type = event.type
        if (
            ev_type in BLOCKED_GROUP_CALL_TIMELINE_TYPES
            or ev_type in BLOCKED_GROUP_CALL_STATE_TYPES
            or ev_type in WIDGET_STATE_TYPES
        ):
            logger.info(
                "STAFF: rejected group call event %s in group room %s from %s",
                ev_type,
                room_id,
                getattr(event, "sender", None),
            )
            return False, None

        if ev_type == "m.room.power_levels":
            # Prevent lowering an already-locked group room's call power levels below 150.
            cur_pl = None
            if isinstance(state, Mapping):
                cur_pl = state.get(("m.room.power_levels", ""))
            if cur_pl is None:
                try:
                    cur_pl = await self._hs.get_storage_controllers().state.get_current_state_event(
                        room_id, "m.room.power_levels", ""
                    )
                except Exception:
                    cur_pl = None
            if cur_pl is not None and isinstance(cur_pl.content, Mapping):
                cur_evs = cur_pl.content.get("events")
                if isinstance(cur_evs, Mapping):
                    was_locked = all(
                        int(cur_evs.get(k, 0)) >= GROUP_CALL_LOCK_LEVEL
                        for k in GROUP_CALL_LOCKED_POWER_EVENTS
                    )
                    if was_locked:
                        logger.info(
                            "STAFF: rejected attempt to unlock group call power_levels in %s by %s",
                            room_id,
                            getattr(event, "sender", None),
                        )
                        return False, None

        return True, None

    async def on_new_event(
        self, event: "EventBase", state: Any = None
    ) -> None:
        ev_type = event.type
        if ev_type == "m.room.member":
            if (event.content or {}).get("membership") not in (
                "join",
                "invite",
            ):
                return
        elif ev_type == "m.room.name":
            if not str((event.content or {}).get("name") or "").strip():
                return
        elif ev_type == "m.room.power_levels":
            evs = (event.content or {}).get("events")
            if isinstance(evs, Mapping) and all(
                int(evs.get(k, 0)) >= GROUP_CALL_LOCK_LEVEL
                for k in GROUP_CALL_LOCKED_POWER_EVENTS
            ):
                return
        else:
            return

        room_id = getattr(event, "room_id", None)
        if not room_id or room_id in self._locking_rooms:
            return
        if not await is_group_room(self._hs, room_id):
            await self.unlock_dm_call_power_levels(room_id)
            return
        await self.enforce_group_call_power_levels(room_id)

    async def unlock_dm_call_power_levels(self, room_id: str) -> str:
        """Restore all 5 call power-level keys back to `0` on a 1-1 DM room if
        it was ever mis-locked (`>= 101`) while still in single-member creation
        flight, and re-apply staff DM pin power levels when applicable."""
        if room_id in self._locking_rooms:
            return "noop"
        self._locking_rooms.add(room_id)
        try:
            if await is_group_room(self._hs, room_id):
                return "is_group"

            state_ctrl = self._hs.get_storage_controllers().state
            main_store = self._hs.get_datastores().main

            # Skip Element X temporary tombstone staging rooms (`events_default: 101`)
            try:
                ts_ev = await state_ctrl.get_current_state_event(
                    room_id, "m.room.tombstone", ""
                )
            except Exception:
                ts_ev = None
            if ts_ev is not None:
                return "staging_tombstone"

            pl_ev = await state_ctrl.get_current_state_event(
                room_id, "m.room.power_levels", ""
            )
            if pl_ev is None or not isinstance(pl_ev.content, Mapping):
                return "noop"

            old_content = dict(pl_ev.content)
            old_events = {
                str(k): int(lvl)
                for k, lvl in (old_content.get("events") or {}).items()
            }
            has_locked_call = any(
                int(old_events.get(k, 0)) > 0
                for k in GROUP_CALL_LOCKED_POWER_EVENTS
            )
            if not has_locked_call:
                return "noop"

            # If a staff member is in this 2-person DM, let widget_injector
            # enforce both customer PL=0 pin protection AND call keys=0 in one step.
            injector = getattr(self._hs, "_staff_widget_injector", None)
            try:
                joined_members = set(await main_store.get_users_in_room(room_id))
            except Exception:
                joined_members = set()
            if not joined_members:
                return "skipped_no_admin"

            if injector is not None and len(joined_members) == 2:
                staff_in_dm = [
                    u for u in sorted(joined_members) if self._store.is_staff_user(u)
                ]
                if len(staff_in_dm) == 1:
                    ok = await injector.enforce_dm_pin_power_levels(
                        room_id, staff_in_dm[0]
                    )
                    if ok:
                        return "unlocked"

            create_ev = await state_ctrl.get_current_state_event(
                room_id, "m.room.create", ""
            )
            old_users = {
                str(u): int(lvl)
                for u, lvl in (old_content.get("users") or {}).items()
            }
            users_default = int(old_content.get("users_default", 0))

            admin_sender: Optional[str] = None
            if create_ev is not None:
                room_ver_id = str(
                    (create_ev.content or {}).get("room_version", "1")
                )
                try:
                    from synapse.api.room_versions import KNOWN_ROOM_VERSIONS

                    rv = KNOWN_ROOM_VERSIONS.get(room_ver_id)
                except Exception:
                    rv = None
                if rv and getattr(rv, "msc4289_creator_power_enabled", False):
                    if create_ev.sender in joined_members:
                        admin_sender = create_ev.sender

            if admin_sender is None:
                best_pl = -1
                for uid in sorted(joined_members):
                    upl = int(old_users.get(uid, users_default))
                    if upl >= 100 and upl > best_pl:
                        best_pl = upl
                        admin_sender = uid

            if admin_sender is None:
                return "skipped_no_admin"

            new_events = dict(old_events)
            for k in GROUP_CALL_LOCKED_POWER_EVENTS:
                new_events[k] = 0
            new_content = dict(old_content)
            new_content["events"] = new_events
            await send_event_as(
                self._hs,
                sender=admin_sender,
                room_id=room_id,
                event_type="m.room.power_levels",
                content=new_content,
                state_key="",
            )
            return "unlocked"
        except Exception:
            logger.exception(
                "STAFF: failed unlocking DM call power_levels in %s", room_id
            )
            return "error"
        finally:
            self._locking_rooms.discard(room_id)

    async def enforce_group_call_power_levels(
        self, room_id: str
    ) -> Tuple[str, int]:
        """Ensure `room_id` (when it is a group room) has all 5 call power
        level keys >= 150 and clears any active call widgets / MatrixRTC states.
        Returns `(status, cleaned_state_count)` where `status` is one of
        `'not_group'`, `'noop'`, `'locked'`, `'skipped_no_admin'`, `'error'`."""
        if room_id in self._locking_rooms:
            return "noop", 0
        self._locking_rooms.add(room_id)
        try:
            if not await is_group_room(self._hs, room_id):
                return "not_group", 0

            state_ctrl = self._hs.get_storage_controllers().state
            main_store = self._hs.get_datastores().main

            try:
                joined_members = set(await main_store.get_users_in_room(room_id))
            except Exception:
                joined_members = set()
            if not joined_members:
                return "skipped_no_admin", 0

            # Guard against in-flight `/createRoom` replication race (`depth=2..6`,
            # when only the room creator has joined and `depth=7` `is_direct`
            # invite has not yet replicated to the background worker): do not
            # lock an unnamed, non-public 1-member room until a room name is set
            # or a 2nd membership (`invite`/`join`) exists.
            if len(joined_members) == 1:
                try:
                    from synapse.types.state import StateFilter

                    name_ev = await state_ctrl.get_current_state_event(
                        room_id, "m.room.name", ""
                    )
                    jr_ev = await state_ctrl.get_current_state_event(
                        room_id, "m.room.join_rules", ""
                    )
                    has_name = bool(
                        name_ev
                        and str((name_ev.content or {}).get("name") or "").strip()
                    )
                    is_pub = (
                        jr_ev is not None
                        and str((jr_ev.content or {}).get("join_rule") or "")
                        == "public"
                    )
                    if not has_name and not is_pub:
                        mem_states = await state_ctrl.get_current_state(
                            room_id,
                            StateFilter.from_types([("m.room.member", None)]),
                        )
                        all_member_ids = set(joined_members) | {
                            sk
                            for (et, sk) in mem_states.keys()
                            if et == "m.room.member" and sk
                        }
                        if len(all_member_ids) <= 1:
                            return "noop", 0
                except Exception:
                    pass

            pl_ev = await state_ctrl.get_current_state_event(
                room_id, "m.room.power_levels", ""
            )
            create_ev = await state_ctrl.get_current_state_event(
                room_id, "m.room.create", ""
            )

            old_content: Dict[str, Any] = (
                dict(pl_ev.content)
                if (pl_ev is not None and isinstance(pl_ev.content, Mapping))
                else {}
            )
            old_users: Dict[str, int] = {
                str(u): int(lvl)
                for u, lvl in (old_content.get("users") or {}).items()
            }
            users_default = int(old_content.get("users_default", 0))

            # Pick a joined admin (PL >= 100 or MSC4289 creator) to forge state updates cleanly
            admin_sender: Optional[str] = None
            if create_ev is not None:
                room_ver_id = str(
                    (create_ev.content or {}).get("room_version", "1")
                )
                try:
                    from synapse.api.room_versions import KNOWN_ROOM_VERSIONS

                    rv = KNOWN_ROOM_VERSIONS.get(room_ver_id)
                except Exception:
                    rv = None
                if rv and getattr(rv, "msc4289_creator_power_enabled", False):
                    if create_ev.sender in joined_members:
                        admin_sender = create_ev.sender

            if admin_sender is None:
                best_pl = -1
                for uid in sorted(joined_members):
                    upl = int(old_users.get(uid, users_default))
                    if upl >= 100 and upl > best_pl:
                        best_pl = upl
                        admin_sender = uid

            if admin_sender is None:
                return "skipped_no_admin", 0

            # Clean up any active call member states or Jitsi call widgets first
            cleaned = 0
            try:
                from synapse.types.state import StateFilter

                filter_types = [
                    (t, None) for t in BLOCKED_GROUP_CALL_STATE_TYPES
                ] + [(t, None) for t in WIDGET_STATE_TYPES]
                cur_call_states = await state_ctrl.get_current_state(
                    room_id, StateFilter.from_types(filter_types)
                )
                for (stype, skey), sev in cur_call_states.items():
                    if stype in BLOCKED_GROUP_CALL_STATE_TYPES and bool(
                        sev.content
                    ):
                        await send_event_as(
                            self._hs,
                            sender=admin_sender,
                            room_id=room_id,
                            event_type=stype,
                            content={},
                            state_key=skey,
                        )
                        cleaned += 1
                    elif stype in WIDGET_STATE_TYPES and is_call_widget_content(
                        sev.content
                    ):
                        await send_event_as(
                            self._hs,
                            sender=admin_sender,
                            room_id=room_id,
                            event_type=stype,
                            content={},
                            state_key=skey,
                        )
                        cleaned += 1
            except Exception:
                logger.warning(
                    "STAFF: non-fatal error cleaning active group call state in %s",
                    room_id,
                    exc_info=True,
                )

            old_events: Dict[str, int] = {
                str(k): int(lvl)
                for k, lvl in (old_content.get("events") or {}).items()
            }
            new_events = dict(old_events)
            changed = False
            for k in GROUP_CALL_LOCKED_POWER_EVENTS:
                cur_val = int(new_events.get(k, 0))
                if cur_val < GROUP_CALL_LOCK_LEVEL:
                    new_events[k] = GROUP_CALL_LOCK_LEVEL
                    changed = True

            if not changed:
                return "noop", cleaned

            new_content = dict(old_content)
            new_content["events"] = new_events
            await send_event_as(
                self._hs,
                sender=admin_sender,
                room_id=room_id,
                event_type="m.room.power_levels",
                content=new_content,
                state_key="",
            )
            return "locked", cleaned
        except Exception:
            logger.exception(
                "STAFF: failed locking group call power_levels in %s", room_id
            )
            return "error", 0
        finally:
            self._locking_rooms.discard(room_id)

    async def lock_all_existing_group_rooms(self) -> Dict[str, int]:
        """Walk every active room on the server in throttled batches and lock
        group call permissions silently."""
        main_store = self._hs.get_datastores().main
        clock = self._hs.get_clock()

        def _list_active_rooms_txn(txn: Any) -> List[str]:
            txn.execute(
                "SELECT room_id FROM room_stats_current "
                "WHERE joined_members >= 1 ORDER BY room_id"
            )
            return [str(r[0]) for r in txn.fetchall() if r and r[0]]

        room_ids = await main_store.db_pool.runInteraction(
            "staff_list_rooms_for_group_call_lock", _list_active_rooms_txn
        )

        stats = {
            "rooms_scanned": 0,
            "groups_found": 0,
            "locked": 0,
            "dms_unlocked": 0,
            "noop": 0,
            "skipped_no_admin": 0,
            "states_cleaned": 0,
            "errors": 0,
        }
        since_sleep = 0
        for rid in room_ids:
            stats["rooms_scanned"] += 1
            status, cleaned = await self.enforce_group_call_power_levels(rid)
            stats["states_cleaned"] += cleaned
            if status == "not_group":
                dm_st = await self.unlock_dm_call_power_levels(rid)
                if dm_st == "unlocked":
                    stats["dms_unlocked"] += 1
                elif dm_st == "error":
                    stats["errors"] += 1
            else:
                stats["groups_found"] += 1
                if status in stats:
                    stats[status] += 1
            since_sleep += 1
            if since_sleep >= ROOM_BATCH:
                since_sleep = 0
                await clock.sleep(BATCH_SLEEP_S)

        logger.info("STAFF: group call lock backfill complete: %r", stats)
        return stats


class StaffGroupCallLockServlet(StaffRestServlet):
    """Admin endpoint `POST /_synapse/staff/v1/group-calls/lock` to backfill
    group call restrictions across all existing group rooms."""

    PATTERNS = staff_pattern("/group-calls/lock")

    async def on_POST(self, request: Any) -> Tuple[int, JsonDict]:
        outcome = await self._require_staff_auth(request)
        body = (
            parse_json_object_from_request(request, allow_empty_body=True) or {}
        )
        blocker = getattr(self.hs, "_staff_group_call_blocker", None)
        if blocker is None:
            blocker = GroupCallBlocker(self.hs, self.store)
            setattr(self.hs, "_staff_group_call_blocker", blocker)

        stats = await blocker.lock_all_existing_group_rooms()
        await self._audit_record(
            request=request,
            outcome=outcome,
            status=200,
            body=body,
            target="group-calls/lock",
        )
        return 200, {"ok": True, "result": stats}


def register_servlets(
    hs: "HomeServer", store: "StaffStore", http_server: "JsonResource"
) -> None:
    StaffGroupCallLockServlet(hs, store).register(http_server)
