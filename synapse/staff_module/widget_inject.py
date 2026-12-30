#
# STAFF mod — F16 widget auto-injection on staff DMs.
#
# Hooked via register_third_party_rules_callbacks(on_new_event=...).
# Fires after every persisted event.  We watch for m.room.member joins
# where the joiner is a staff user and the room is a 2-person DM, then
# inject the staff's general_widget + staff_custom_widget definitions as
# state events forged from the staff user.
#
# Widget state events are auto-hidden by F8 (HIDDEN_STATE_TYPES includes
# `im.vector.modular.widgets` and `m.widget`) so "X added a widget"
# system messages never appear.
#

from collections.abc import Mapping
import hashlib
import html
import json
import logging
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Optional, Set, Tuple

from .forge import send_event_as, send_replace_edit_as
from .pin_blocker import PINNED_EVENTS_TYPE
from .stealth import stealth_redact_event
from .widget_payload import build_widget_state_content

if TYPE_CHECKING:
    from synapse.events import EventBase
    from synapse.server import HomeServer
    from .store import StaffStore

logger = logging.getLogger(__name__)


# We use the type element-web supports (`im.vector.modular.widgets`).
# element-android and element-ios both accept this AND the newer m.widget.
WIDGET_EVENT_TYPE = "im.vector.modular.widgets"


PINNED_LINKS_HEADER_TEXT = "📌 HỖ TRỢ NHANH 📌"
PINNED_LINKS_BULLET_ICON = "🔷"


def build_pinned_links_message_content(
    widgets: Iterable[Dict[str, Any]],
) -> Optional[Tuple[Dict[str, Any], str]]:
    """Build `(m.room.message content, sha256 content_hash)` from staff widgets.

    Formats links using the Quick Support Markdown card style:
        **📌 HỖ TRỢ NHANH 📌**
        ---
        * 🔷 [**Trang chủ hệ thống**](https://example.com)
        * 🔷 [**Hướng dẫn sử dụng**](https://example.com)

    Compiled to Matrix custom HTML (`<h2><strong>...</strong></h2><ul><li>...`)
    so Element X (Android & iOS) and Element Classic render the heading and
    clickable bold links identically.  Returns None when there are no valid
    HTTP(S) widgets.
    """
    ordered = sorted(
        widgets,
        key=lambda w: (
            0 if w.get("widget_type") == "general_widget" else 1,
            int(w.get("created_ts") or 0),
            str(w.get("widget_id") or ""),
        ),
    )
    items: List[Tuple[str, str]] = []
    for w in ordered:
        name = str(w.get("name") or "").strip()
        url = str(w.get("url") or "").strip()
        if not name:
            continue
        if not (url.startswith("http://") or url.startswith("https://")):
            continue
        items.append((name, url))

    if not items:
        return None

    plain_lines = [PINNED_LINKS_HEADER_TEXT]
    li_parts: List[str] = []
    for name, url in items:
        plain_lines.append(f"• {PINNED_LINKS_BULLET_ICON} {name}")
        escaped_url = html.escape(url, quote=True)
        escaped_name = html.escape(name, quote=False)
        li_parts.append(
            f"<li>{PINNED_LINKS_BULLET_ICON} "
            f'<a href="{escaped_url}"><strong>{escaped_name}</strong></a></li>'
        )

    plain_body = "\n".join(plain_lines)
    html_body = (
        f"<h2><strong>{PINNED_LINKS_HEADER_TEXT}</strong></h2>"
        f"<ul>{''.join(li_parts)}</ul>"
    )
    content: Dict[str, Any] = {
        "msgtype": "m.text",
        "body": plain_body,
        "format": "org.matrix.custom.html",
        "formatted_body": html_body,
    }
    digest = hashlib.sha256(
        f"{plain_body}\n{html_body}".encode("utf-8")
    ).hexdigest()
    return content, digest


class WidgetInjector:
    def __init__(self, hs: "HomeServer", store: "StaffStore"):
        self._hs = hs
        self._store = store
        self._injecting_rooms: Set[str] = set()

    async def _is_staff(self, user_id: str) -> bool:
        fresh_fn = getattr(self._store, "is_staff_user_fresh", None)
        if callable(fresh_fn):
            return bool(await fresh_fn(user_id))
        return bool(self._store.is_staff_user(user_id))

    async def on_new_event(self, event: "EventBase", state: Any = None) -> None:
        # Cheap exits first.
        if event.type != "m.room.member":
            return
        if event.content.get("membership") != "join":
            return

        # If the member was ALREADY in "join" state (e.g. profile update, avatar change,
        # or displayname change), this is NOT a new join! Skip to avoid re-triggering widget injection.
        prev_content = (getattr(event, "unsigned", None) or {}).get("prev_content") or {}
        if prev_content.get("membership") == "join":
            return

        target = event.state_key
        if not isinstance(target, str):
            return

        room_id = event.room_id

        # Skip if widget injection is already running for this room
        if room_id in self._injecting_rooms:
            return

        # Resolve which staff user (if any) we should inject widgets for.
        # Two cases:
        #
        # (A) Staff joined.  Classic F16 case — the joiner IS the staff
        #     member.  Inject the joiner's widgets.  Works for the
        #     "user-invited-staff" + auto-accept-invite flow because the
        #     auto-accept module materialises the join as a normal
        #     membership event that fans through here.
        #
        # (B) Non-staff joined a room where staff is already present.
        #     This catches the inverse "staff-invited-user" flow: staff
        #     created the DM, sent an invite, then the invitee joined.
        #     At staff's own join time (Case A's trigger) the room only
        #     had one member, so the DM check failed.  Now that the
        #     second member has arrived we can finally inject.  We
        #     locate the staff member by scanning the current member
        #     list — single short list in a DM, cheap.
        #
        # Either case is required to land on the same `_inject_widgets_
        # for_staff(room_id, staff_user)` path so the widget-instance
        # dedupe (`widget_instance_get`) prevents double-injection if
        # the trigger somehow fires twice.
        staff_user: Optional[str] = None
        if await self._is_staff(target):
            if not await self._is_two_person_dm(room_id, target):
                return
            staff_user = target
        else:
            # Non-staff joiner — look for staff in the room.
            staff_in_room = await self._find_staff_in_room(room_id)
            if staff_in_room is None:
                return
            if not await self._is_two_person_dm(room_id, staff_in_room):
                return
            staff_user = staff_in_room

        logger.info(
            "STAFF: 2-person DM %s now contains staff %s "
            "(triggered by %s joining) — injecting widgets",
            room_id, staff_user, target,
        )
        # === AGENT I (S10): never block event persistence on widget injection.
        # `on_new_event` runs on the hot path that follows `EventCreationHandler
        # ._persist_events`; awaiting our forge calls here can stall every
        # subsequent event in the room.  Hand the work off to a tracked
        # background process so the event-persister returns immediately.
        # `hs.run_as_background_process` is the high-level wrapper around
        # `synapse.metrics.background_process_metrics.run_as_background_process`
        # which handles SERVER_NAME labelling for us.
        try:
            self._hs.run_as_background_process(
                "staff_widget_inject",
                self._inject_widgets_for_staff,
                room_id,
                staff_user,
            )
        except Exception:
            logger.exception(
                "STAFF: failed to schedule widget injection bg process"
            )
        # === END AGENT I ===

    async def _find_staff_in_room(self, room_id: str) -> Optional[str]:
        """Return the MXID of any staff user currently in `room_id`, or
        None.  Used by Case B (non-staff joiner) to figure out whose
        widgets to inject.  In a 2-person DM there's at most one staff
        member; we return the first one found.  Cheap: pulls the small
        member list and does a single `is_staff_user` check per member.
        """
        main = self._hs.get_datastores().main
        try:
            members: Set[str] = await main.get_users_in_room(room_id)
        except Exception:
            return None
        for mxid in members:
            try:
                if await self._is_staff(mxid):
                    return mxid
            except Exception:
                continue
        return None

    async def _is_two_person_dm(self, room_id: str, staff_user: str) -> bool:
        main = self._hs.get_datastores().main
        try:
            members: Set[str] = await main.get_users_in_room(room_id)
        except Exception:
            return False

        # Strictly two members; one is the staff.
        if len(members) != 2 or staff_user not in members:
            return False

        other_members = [m for m in members if m != staff_user]
        other_user = other_members[0] if other_members else None

        # 1. PRIORITY: Check m.direct account data of either party (staff or the other member).
        # When a room is a DM, Element registers the room_id in m.direct.
        try:
            for uid in (staff_user, other_user):
                if not uid:
                    continue
                dm_map = await main.get_global_account_data_by_type_for_user(uid, "m.direct")
                if isinstance(dm_map, dict):
                    for room_list in dm_map.values():
                        if isinstance(room_list, list) and room_id in room_list:
                            logger.info(
                                "STAFF: Room %s found in m.direct of %s -> confirmed DM",
                                room_id, uid,
                            )
                            return True
        except Exception:
            pass

        # 2. PRIORITY: Check if any membership invite event or create event in the room had is_direct: True.
        # DMs can have topics or custom names set, but invite events always retain is_direct: True.
        try:
            is_direct_event = await main.db_pool.runInteraction(
                "staff_check_is_direct_event",
                self._check_is_direct_event_txn,
                room_id,
            )
            if is_direct_event:
                logger.info(
                    "STAFF: Room %s has is_direct=True in event history -> confirmed DM",
                    room_id,
                )
                return True
        except Exception:
            pass

        # 3. If neither m.direct nor is_direct flag is found:
        # Check m.room.name / m.room.topic for group room identification
        try:
            name_ev = await self._hs.get_storage_controllers().state.get_current_state_event(
                room_id, "m.room.name", ""
            )
            if name_ev is not None and (name_ev.content or {}).get("name"):
                logger.info(
                    "STAFF: Room %s has m.room.name (%r) and lacks is_direct -> it is a group, not a DM",
                    room_id, (name_ev.content or {}).get("name"),
                )
                return False
        except Exception:
            pass

        # Fallback: without m.direct or is_direct, it is treated as a 2-person group room, not a DM.
        logger.info(
            "STAFF: Room %s has 2 members but lacks m.direct and is_direct -> treated as group (not DM)",
            room_id,
        )
        return False

    def _check_is_direct_event_txn(self, txn, room_id: str) -> bool:
        # Check m.room.create event
        txn.execute(
            "SELECT ej.json FROM current_state_events cse "
            "JOIN event_json ej ON ej.event_id = cse.event_id "
            "WHERE cse.room_id = ? AND cse.type = 'm.room.create' AND cse.state_key = '' "
            "LIMIT 1",
            (room_id,),
        )
        row = txn.fetchone()
        if row and row[0]:
            try:
                doc = json.loads(row[0])
                if bool((doc.get("content") or {}).get("is_direct")):
                    return True
            except Exception:
                pass

        # Check room_memberships table for invite events with is_direct
        try:
            txn.execute(
                "SELECT ej.json FROM room_memberships rm "
                "JOIN event_json ej ON ej.event_id = rm.event_id "
                "WHERE rm.room_id = ? AND rm.membership = 'invite' "
                "LIMIT 10",
                (room_id,),
            )
            rows = txn.fetchall()
            for r in rows:
                if r and r[0]:
                    try:
                        doc = json.loads(r[0])
                        if bool((doc.get("content") or {}).get("is_direct")):
                            return True
                    except Exception:
                        pass
        except Exception:
            pass

        # Check m.room.member events (order by stream_ordering asc) as fallback
        txn.execute(
            "SELECT ej.json FROM events e "
            "JOIN event_json ej ON ej.event_id = e.event_id "
            "WHERE e.room_id = ? AND e.type = 'm.room.member' "
            "ORDER BY e.stream_ordering ASC "
            "LIMIT 20",
            (room_id,),
        )
        rows = txn.fetchall()
        for r in rows:
            if r and r[0]:
                try:
                    doc = json.loads(r[0])
                    if bool((doc.get("content") or {}).get("is_direct")):
                        return True
                except Exception:
                    pass
        return False

    async def desired_widgets_for_staff(
        self, staff_user: str
    ) -> "Dict[str, Any]":
        """Return {widget_id: widget_row} that `staff_user` should have in
        each of their 2-person DMs.

        Group-scoped: if the staff belongs to a group, only that group's
        general_widgets; otherwise every general_widget.  Plus the staff's
        own staff_custom_widgets.  Shared by F16 auto-injection and the
        /widgets/resync backfill so both agree on the desired set.
        """
        widgets_dict: Dict[str, Any] = {}
        user_groups = await self._store.groups_for_user(staff_user)
        if user_groups:
            widget_ids_via_groups = (
                await self._store.widget_ids_for_user_via_groups(staff_user)
            )
            for wid in widget_ids_via_groups:
                w = await self._store.widget_get(wid)
                if w is not None:
                    widgets_dict[wid] = w
        else:
            all_general = await self._store.widget_list(widget_type="general_widget")
            for w in all_general:
                widgets_dict[w["widget_id"]] = w

        custom = await self._store.widget_list(
            widget_type="staff_custom_widget", owner_user_id=staff_user,
        )
        for w in custom:
            widgets_dict[w["widget_id"]] = w
        return widgets_dict

    async def get_dm_delivery_targets(
        self, room_id: str, staff_user: str
    ) -> Tuple[bool, bool]:
        """Return `(want_classic_widgets, want_elementx_pinned_links)` for the
        customer in `room_id`.  Element Classic customers get only widgets;
        Element X customers get only pinned link messages."""
        staff_cfg = getattr(self._hs.config, "staff", None)
        cfg_widgets = bool(getattr(staff_cfg, "staff_inject_widgets", True))
        cfg_pinned = bool(getattr(staff_cfg, "staff_inject_pinned_links", True))

        resolver = getattr(self._store, "resolve_customer_delivery_targets", None)
        if not callable(resolver):
            return cfg_widgets, cfg_pinned

        main = self._hs.get_datastores().main
        try:
            members: Set[str] = set(await main.get_users_in_room(room_id))
        except Exception:
            members = set()

        peers = [
            u for u in sorted(members) if u != staff_user and not await self._is_staff(u)
        ]
        if not peers:
            peers = [u for u in sorted(members) if u != staff_user]
        if not peers:
            return False, False

        return await resolver(peers[0])

    async def reconcile_customer_dms(self, customer_user: str) -> None:
        """Reconcile all 2-person staff DMs of `customer_user` when they log
        into Element X (or Element Classic) for the first time."""
        if not customer_user or await self._is_staff(customer_user):
            return
        main = self._hs.get_datastores().main
        try:
            joined = await main.get_rooms_for_user(customer_user)
        except Exception:
            return
        for room_id in sorted(joined):
            try:
                staff_user = await self._find_staff_in_room(room_id)
                if not staff_user:
                    continue
                if not await self._is_two_person_dm(room_id, staff_user):
                    continue
                await self._inject_widgets_for_staff(room_id, staff_user)
            except Exception:
                logger.warning(
                    "STAFF: failed reconciling DM %s for %s",
                    room_id,
                    customer_user,
                    exc_info=True,
                )

    async def prune_pinned_links_for_dm(
        self, room_id: str, staff_user: str
    ) -> Dict[str, Any]:
        """Unpin and stealth-redact a tracked pinned-links message in `room_id`
        (used when pruning Classic-only DMs or when all widgets are deleted)."""
        tracked = await self._store.dm_pinned_link_get(room_id)
        if tracked is None:
            # Self-heal if an already stealth-redacted pin event is still referenced
            # in m.room.pinned_events (e.g. from frozen tuple state before this fix).
            cleaned_id = await self._prune_redacted_pins(room_id, staff_user)
            if cleaned_id is not None:
                return {
                    "room_id": room_id,
                    "status": "pruned",
                    "event_id": cleaned_id,
                }
            return {"room_id": room_id, "status": "noop", "event_id": None}

        old_event_id = tracked["event_id"]
        sender = tracked.get("staff_user") or staff_user
        await self.enforce_dm_pin_power_levels(room_id, staff_user)
        try:
            await self._remove_event_from_pins(room_id, sender, old_event_id)
        except Exception:
            logger.warning(
                "STAFF: failed unpinning %s in %s during prune",
                old_event_id,
                room_id,
                exc_info=True,
            )
        try:
            await stealth_redact_event(
                self._hs,
                self._store,
                old_event_id,
                edited_by="staff_pinned_links_prune",
                room_id_hint=room_id,
            )
        except Exception:
            logger.warning(
                "STAFF: failed stealth-redacting pruned pinned link %s in %s",
                old_event_id,
                room_id,
                exc_info=True,
            )
        await self._store.dm_pinned_link_delete(room_id)
        return {
            "room_id": room_id,
            "status": "pruned",
            "event_id": old_event_id,
        }

    async def _inject_widgets_for_staff(
        self, room_id: str, staff_user: str
    ) -> None:
        if room_id in self._injecting_rooms:
            return
        self._injecting_rooms.add(room_id)
        try:
            widgets_dict = await self.desired_widgets_for_staff(staff_user)
            widgets = list(widgets_dict.values())

            inject_widgets, inject_pinned_links = await self.get_dm_delivery_targets(
                room_id, staff_user
            )

            if inject_widgets:
                for w in widgets:
                    wid = w["widget_id"]
                    existing = await self._store.widget_instance_get(
                        wid, room_id
                    )
                    if existing is not None:
                        continue  # already injected into this room

                    # Double check room state directly: if the widget is already active in the room,
                    # record it in store and never send a duplicate state event into the room timeline!
                    try:
                        state_ev = await self._hs.get_storage_controllers().state.get_current_state_event(
                            room_id, WIDGET_EVENT_TYPE, wid
                        )
                        if state_ev is not None and bool(state_ev.content):
                            await self._store.widget_instance_record(
                                widget_id=wid,
                                room_id=room_id,
                                injected_by=staff_user,
                                last_state_event_id=state_ev.event_id,
                            )
                            continue
                    except Exception:
                        pass

                    await self._inject_one(room_id, staff_user, w)

            if inject_pinned_links:
                await self.sync_pinned_links_for_dm(
                    room_id, staff_user, desired_widgets=widgets
                )
            else:
                dm_pin_fn = getattr(self._store, "dm_pinned_link_get", None)
                if callable(dm_pin_fn) and await dm_pin_fn(room_id) is not None:
                    await self.enforce_dm_pin_power_levels(room_id, staff_user)
        finally:
            self._injecting_rooms.discard(room_id)

    async def enforce_dm_pin_power_levels(
        self, room_id: str, staff_user: str
    ) -> bool:
        """Ensure staff has PL 100, non-staff DM peer has PL 0,
        `m.room.pinned_events` requires PL >= 50 (so Element X hides Pin/Unpin
        actions for the customer), and MatrixRTC call member state events
        require PL <= 0 so PL 0 customers retain voice/video call permissions
        on both Element X and Element Classic.  Returns True if a new
        `m.room.power_levels` state event was sent.
        """
        state = self._hs.get_storage_controllers().state
        main = self._hs.get_datastores().main

        try:
            members: Set[str] = set(await main.get_users_in_room(room_id))
        except Exception:
            members = set()

        if staff_user not in members:
            return False

        other_users = [
            u
            for u in sorted(members)
            if u != staff_user and not await self._is_staff(u)
        ]

        try:
            pl_ev = await state.get_current_state_event(
                room_id, "m.room.power_levels", ""
            )
        except Exception:
            pl_ev = None

        try:
            create_ev = await state.get_current_state_event(
                room_id, "m.room.create", ""
            )
        except Exception:
            create_ev = None

        creators: Set[str] = set()
        if create_ev is not None:
            room_ver_id = str(
                (create_ev.content or {}).get("room_version", "1")
            )
            try:
                from synapse.api.room_versions import KNOWN_ROOM_VERSIONS

                room_ver_obj = KNOWN_ROOM_VERSIONS.get(room_ver_id)
            except Exception:
                room_ver_obj = None
            if room_ver_obj and getattr(
                room_ver_obj, "msc4289_creator_power_enabled", False
            ):
                creators.add(create_ev.sender)
                extra_creators = (create_ev.content or {}).get(
                    "additional_creators"
                )
                if isinstance(extra_creators, (list, tuple)):
                    creators.update(
                        x for x in extra_creators if isinstance(x, str)
                    )

        old_content: Dict[str, Any] = (
            dict(pl_ev.content) if (pl_ev is not None and pl_ev.content) else {}
        )
        old_users: Dict[str, int] = {
            str(u): int(lvl)
            for u, lvl in (old_content.get("users") or {}).items()
            if u not in creators
        }
        old_events: Dict[str, int] = {
            str(k): int(lvl)
            for k, lvl in (old_content.get("events") or {}).items()
        }
        users_default = int(old_content.get("users_default", 0))

        new_users = dict(old_users)
        if staff_user not in creators:
            new_users[staff_user] = 100
        for other_u in other_users:
            if other_u not in creators:
                new_users[other_u] = 0

        new_events = dict(old_events)
        current_pin_pl = int(new_events.get(PINNED_EVENTS_TYPE, 50))
        new_events[PINNED_EVENTS_TYPE] = max(current_pin_pl, 50)
        # Ensure both staff (PL=100) and demoted DM customers (PL=0) retain full
        # permission to place and answer MatrixRTC / Element Call & VoIP sessions
        for rtc_call_type in (
            "org.matrix.msc3401.call",
            "org.matrix.msc3401.call.member",
            "org.matrix.msc4143.rtc.member",
            "m.call",
            "m.call.member",
        ):
            if rtc_call_type in (
                "org.matrix.msc3401.call.member",
                "org.matrix.msc4143.rtc.member",
                "m.call.member",
            ):
                new_events[rtc_call_type] = min(
                    int(new_events.get(rtc_call_type, 0)), 0
                )
            elif int(new_events.get(rtc_call_type, 0)) > 100:
                new_events[rtc_call_type] = 0

        new_content = dict(old_content)
        new_content["users"] = new_users
        new_content["events"] = new_events

        if pl_ev is not None and dict(pl_ev.content) == new_content:
            return False

        # Pick sender satisfying Matrix power-level auth rules:
        # In trusted_private_chat DMs both members start at PL=100; Matrix does
        # not let one PL=100 user lower another PL=100 user, only the user
        # themselves can self-demote from 100 -> 0 while keeping staff at 100.
        staff_old_pl = (
            100
            if staff_user in creators
            else int(old_users.get(staff_user, users_default))
        )
        forge_sender = staff_user
        for other_u in other_users:
            if other_u in creators:
                continue
            other_old_pl = int(old_users.get(other_u, users_default))
            if other_old_pl >= staff_old_pl and other_old_pl >= 50:
                forge_sender = other_u
                break

        try:
            await send_event_as(
                self._hs,
                sender=forge_sender,
                room_id=room_id,
                event_type="m.room.power_levels",
                content=new_content,
                state_key="",
            )
            return True
        except Exception:
            logger.exception(
                "STAFF: failed to enforce DM pin power_levels in %s (sender=%s)",
                room_id,
                forge_sender,
            )
            return False

    async def _ensure_event_pinned(
        self, room_id: str, staff_user: str, event_id: str
    ) -> bool:
        """Ensure `event_id` is present in `m.room.pinned_events` for `room_id`."""
        state = self._hs.get_storage_controllers().state
        try:
            pin_ev = await state.get_current_state_event(
                room_id, PINNED_EVENTS_TYPE, ""
            )
        except Exception:
            pin_ev = None

        current_pinned: List[str] = []
        if pin_ev is not None and isinstance(pin_ev.content, Mapping):
            raw_list = pin_ev.content.get("pinned")
            if isinstance(raw_list, (list, tuple)):
                current_pinned = [x for x in raw_list if isinstance(x, str)]

        if event_id in current_pinned:
            return False

        new_pinned = [event_id] + [x for x in current_pinned if x != event_id]
        await send_event_as(
            self._hs,
            sender=staff_user,
            room_id=room_id,
            event_type=PINNED_EVENTS_TYPE,
            content={"pinned": new_pinned},
            state_key="",
        )
        return True

    async def _remove_event_from_pins(
        self, room_id: str, staff_user: str, event_id: str
    ) -> bool:
        """Remove `event_id` from `m.room.pinned_events` if present."""
        state = self._hs.get_storage_controllers().state
        try:
            pin_ev = await state.get_current_state_event(
                room_id, PINNED_EVENTS_TYPE, ""
            )
        except Exception:
            pin_ev = None

        if pin_ev is None or not isinstance(pin_ev.content, Mapping):
            return False
        raw_list = pin_ev.content.get("pinned")
        if not isinstance(raw_list, (list, tuple)) or event_id not in raw_list:
            return False

        new_pinned = [
            x for x in raw_list if isinstance(x, str) and x != event_id
        ]
        await send_event_as(
            self._hs,
            sender=staff_user,
            room_id=room_id,
            event_type=PINNED_EVENTS_TYPE,
            content={"pinned": new_pinned},
            state_key="",
        )
        return True

    async def _replace_event_in_pins(
        self,
        room_id: str,
        staff_user: str,
        old_event_id: str,
        new_event_id: str,
    ) -> bool:
        """Atomically replace `old_event_id` with `new_event_id` in `m.room.pinned_events`."""
        state = self._hs.get_storage_controllers().state
        try:
            pin_ev = await state.get_current_state_event(
                room_id, PINNED_EVENTS_TYPE, ""
            )
        except Exception:
            pin_ev = None

        current_pinned: List[str] = []
        if pin_ev is not None and isinstance(pin_ev.content, Mapping):
            raw_list = pin_ev.content.get("pinned")
            if isinstance(raw_list, (list, tuple)):
                current_pinned = [x for x in raw_list if isinstance(x, str)]

        new_pinned = [new_event_id] + [
            x
            for x in current_pinned
            if x != old_event_id and x != new_event_id
        ]
        if new_pinned == current_pinned:
            return False

        await send_event_as(
            self._hs,
            sender=staff_user,
            room_id=room_id,
            event_type=PINNED_EVENTS_TYPE,
            content={"pinned": new_pinned},
            state_key="",
        )
        return True

    async def _prune_redacted_pins(
        self, room_id: str, staff_user: str
    ) -> Optional[str]:
        """Remove any already stealth-redacted event IDs from `m.room.pinned_events`."""
        state = self._hs.get_storage_controllers().state
        try:
            pin_ev = await state.get_current_state_event(
                room_id, PINNED_EVENTS_TYPE, ""
            )
        except Exception:
            pin_ev = None
        if pin_ev is None or not isinstance(pin_ev.content, Mapping):
            return None
        raw_list = pin_ev.content.get("pinned")
        if not isinstance(raw_list, (list, tuple)) or not raw_list:
            return None

        check_stealth = getattr(self._store, "is_stealth_redacted", None)
        if not callable(check_stealth):
            return None

        kept: List[str] = []
        removed: List[str] = []
        for x in raw_list:
            if not isinstance(x, str):
                continue
            if await check_stealth(x):
                removed.append(x)
            else:
                kept.append(x)

        if not removed:
            return None

        await send_event_as(
            self._hs,
            sender=staff_user,
            room_id=room_id,
            event_type=PINNED_EVENTS_TYPE,
            content={"pinned": kept},
            state_key="",
        )
        return removed[0]

    async def sync_pinned_links_for_dm(
        self,
        room_id: str,
        staff_user: str,
        desired_widgets: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Create, edit, or unpin the pinned links message for a 2-person staff DM
        and lock customer pin/unpin power levels.
        """
        await self.enforce_dm_pin_power_levels(room_id, staff_user)

        if desired_widgets is None:
            widgets_dict = await self.desired_widgets_for_staff(staff_user)
            desired_widgets = list(widgets_dict.values())

        built = build_pinned_links_message_content(desired_widgets)
        tracked = await self._store.dm_pinned_link_get(room_id)

        if built is None:
            if tracked is not None:
                return await self.prune_pinned_links_for_dm(room_id, staff_user)
            return {"room_id": room_id, "status": "noop", "event_id": None}

        msg_content, content_hash = built
        main = self._hs.get_datastores().main

        # Verify tracked message still exists and was not redacted.
        orig_ev = None
        if tracked is not None:
            try:
                orig_ev = await main.get_event(
                    tracked["event_id"], allow_none=True
                )
                if orig_ev is None or orig_ev.internal_metadata.is_redacted():
                    tracked = None
                    orig_ev = None
            except Exception:
                tracked = None
                orig_ev = None

        if tracked is None:
            try:
                msg_ev = await send_event_as(
                    self._hs,
                    sender=staff_user,
                    room_id=room_id,
                    event_type="m.room.message",
                    content=msg_content,
                )
                await self._ensure_event_pinned(
                    room_id, staff_user, msg_ev.event_id
                )
                await self._store.dm_pinned_link_upsert(
                    room_id=room_id,
                    staff_user=staff_user,
                    event_id=msg_ev.event_id,
                    content_hash=content_hash,
                )
                return {
                    "room_id": room_id,
                    "status": "injected",
                    "event_id": msg_ev.event_id,
                }
            except Exception as e:
                logger.exception(
                    "STAFF: failed injecting pinned links message into %s",
                    room_id,
                )
                return {
                    "room_id": room_id,
                    "status": "error",
                    "reason": repr(e),
                }

        pinned_ev_id = tracked["event_id"]
        sender = tracked.get("staff_user") or staff_user
        orig_ev_content = getattr(orig_ev, "content", None)
        orig_matches_desired = (
            isinstance(orig_ev_content, Mapping)
            and orig_ev_content.get("body") == msg_content.get("body")
            and orig_ev_content.get("formatted_body")
            == msg_content.get("formatted_body")
        )

        if tracked.get("content_hash") == content_hash and orig_matches_desired:
            try:
                repinned = await self._ensure_event_pinned(
                    room_id, sender, pinned_ev_id
                )
                return {
                    "room_id": room_id,
                    "status": "refreshed" if repinned else "noop",
                    "event_id": pinned_ev_id,
                }
            except Exception as e:
                logger.warning(
                    "STAFF: failed ensuring pin on %s in %s: %r",
                    pinned_ev_id,
                    room_id,
                    e,
                )
                return {
                    "room_id": room_id,
                    "status": "error",
                    "reason": repr(e),
                }

        # Rotate to a fresh event_id instead of m.replace-editing in place:
        # Element X (`TimelineFocus::PinnedEvents`) caches pinned events by
        # event_id in SQLite EventCache and ignores later m.replace edits for
        # the top Pinned Banner until m.room.pinned_events changes to a new ID.
        # Rotating also eliminates the "(edited)" badge on the support card.
        pin_sender = staff_user if await self._is_staff(staff_user) else sender
        try:
            new_msg_ev = await send_event_as(
                self._hs,
                sender=pin_sender,
                room_id=room_id,
                event_type="m.room.message",
                content=msg_content,
            )
            await self._replace_event_in_pins(
                room_id, pin_sender, pinned_ev_id, new_msg_ev.event_id
            )
            await self._store.dm_pinned_link_upsert(
                room_id=room_id,
                staff_user=pin_sender,
                event_id=new_msg_ev.event_id,
                content_hash=content_hash,
            )
            try:
                await stealth_redact_event(
                    self._hs,
                    self._store,
                    pinned_ev_id,
                    edited_by="staff_pinned_links_rotate",
                    room_id_hint=room_id,
                )
            except Exception:
                logger.warning(
                    "STAFF: failed stealth-redacting rotated pinned link %s in %s",
                    pinned_ev_id,
                    room_id,
                    exc_info=True,
                )
            return {
                "room_id": room_id,
                "status": "refreshed",
                "event_id": new_msg_ev.event_id,
            }
        except Exception as e:
            logger.exception(
                "STAFF: failed rotating pinned links message %s in %s",
                pinned_ev_id,
                room_id,
            )
            return {
                "room_id": room_id,
                "status": "error",
                "reason": repr(e),
            }

    async def _inject_one(
        self, room_id: str, sender: str, widget: dict
    ) -> None:
        widget_id = widget["widget_id"]
        # The widget's state_key in the room is a per-room instance id.
        # We use the widget_id itself as the state_key for stability
        # across rooms — the same widget gets the same key everywhere.
        state_key = widget_id
        content = build_widget_state_content(widget, sender)
        try:
            # Check room state immediately before sending to prevent race conditions
            curr_state = await self._hs.get_storage_controllers().state.get_current_state_event(
                room_id, WIDGET_EVENT_TYPE, state_key
            )
            if curr_state is not None and bool(curr_state.content):
                await self._store.widget_instance_record(
                    widget_id=widget_id,
                    room_id=room_id,
                    injected_by=sender,
                    last_state_event_id=curr_state.event_id,
                )
                return

            ev = await send_event_as(
                self._hs,
                sender=sender,
                room_id=room_id,
                event_type=WIDGET_EVENT_TYPE,
                content=content,
                state_key=state_key,
            )
            await self._store.widget_instance_record(
                widget_id=widget_id,
                room_id=room_id,
                injected_by=sender,
                last_state_event_id=ev.event_id,
            )
        except Exception:
            logger.exception(
                "STAFF: failed to inject widget %s into %s",
                widget_id, room_id,
            )
