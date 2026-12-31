"""Unit tests for Element X STAFF-MOD upgrades:
1. Sliding Sync timeline filtering, state relocation, num_live adjustment, and hero/event masking.
2. DM pinned link message formatting, lifecycle (inject, edit-on-change, noop, prune), and power-level enforcement.
3. PinBlocker third-party rules (check_event_allowed & on_create_room).
"""

from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock

from synapse.staff_filter import (
    HIDDEN_STATE_TYPES,
    filter_and_relocate_timeline_for_non_staff,
    get_mask_suffix,
    mask_ephemeral_events_for_non_staff,
    mask_event_dict_for_non_staff,
    mask_sliding_sync_heroes_for_non_staff,
    mask_user_id,
)
from synapse.staff_module.pin_blocker import PINNED_EVENTS_TYPE, PinBlocker
from synapse.staff_module.widget_inject import (
    WidgetInjector,
    build_pinned_links_message_content,
)


def _fake_event(
    event_id: str,
    ev_type: str,
    sender: str,
    content: dict | None = None,
    state_key: str | None = None,
    redacts: str | None = None,
    is_redacted: bool = False,
    redacted_by: str | None = None,
    room_id: str = "!dm:test",
):
    return SimpleNamespace(
        event_id=event_id,
        room_id=room_id,
        type=ev_type,
        sender=sender,
        content=content or {},
        state_key=state_key,
        redacts=redacts,
        is_state=lambda: state_key is not None,
        internal_metadata=SimpleNamespace(
            is_redacted=lambda: is_redacted,
            redacted_by=redacted_by,
        ),
    )


class SlidingSyncStaffFilterTestCase(IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.staff = "@staff:test"
        self.viewer = "@viewer:test"
        self.peer = "@peer:test"
        self.mod = "@mod:test"
        self.stealth_orig_ids = {"$stealth_msg"}
        self.stealth_redact_ids = {"$stealth_red"}

        self.staff_store = SimpleNamespace(
            is_staff_user={self.staff}.__contains__,
            is_stealth_redaction=lambda redacts, ev_id, sender: (
                ev_id in self.stealth_redact_ids or redacts in self.stealth_orig_ids
            ),
            is_stealth_redacted=AsyncMock(
                side_effect=lambda *ids: any(
                    i in self.stealth_orig_ids or i in self.stealth_redact_ids
                    for i in ids
                    if i
                )
            ),
            is_redacted_by_staff=AsyncMock(return_value=False),
        )
        self.hs = SimpleNamespace(
            config=SimpleNamespace(
                staff=SimpleNamespace(
                    staff_enabled=True,
                    staff_hidden_state_types=list(HIDDEN_STATE_TYPES),
                )
            ),
            _staff_store=self.staff_store,
        )

    async def test_pinned_events_is_in_hidden_state_types(self) -> None:
        self.assertIn("m.room.pinned_events", HIDDEN_STATE_TYPES)

    async def test_relations_servlet_omits_null_pagination_tokens_when_empty(
        self,
    ) -> None:
        from synapse.rest.client import relations as rel_mod
        from synapse.rest.client.relations import RelationPaginationServlet

        parent_ev = _fake_event(
            "$pin_msg", "m.room.message", self.staff, {"msgtype": "m.text", "body": "hi"}
        )
        replace_child = {
            "event_id": "$edit_child",
            "type": "m.room.message",
            "sender": self.staff,
            "content": {
                "msgtype": "m.text",
                "body": " * edited",
                "m.new_content": {"msgtype": "m.text", "body": "edited"},
                "m.relates_to": {"rel_type": "m.replace", "event_id": "$pin_msg"},
            },
        }
        requester = SimpleNamespace(
            user=SimpleNamespace(to_string=lambda: self.viewer)
        )
        hs = SimpleNamespace(
            config=self.hs.config,
            _staff_store=self.staff_store,
            get_auth=lambda: SimpleNamespace(
                get_user_by_req=AsyncMock(return_value=requester),
                check_user_in_room_or_world_readable=AsyncMock(return_value=None),
            ),
            get_datastores=lambda: SimpleNamespace(main=SimpleNamespace()),
            get_relations_handler=lambda: SimpleNamespace(
                get_relations=AsyncMock(
                    return_value={
                        "chunk": [replace_child],
                        "recursion_depth": 3,
                        "next_batch": "tok_next",
                        "prev_batch": "tok_prev",
                    }
                )
            ),
            get_event_handler=lambda: SimpleNamespace(
                get_event=AsyncMock(return_value=parent_ev)
            ),
        )
        servlet = RelationPaginationServlet(hs)

        orig_pagin = rel_mod.PaginationConfig.from_request
        orig_is_staff = rel_mod.is_staff_request
        orig_pl = rel_mod.get_room_pl_users
        rel_mod.PaginationConfig.from_request = AsyncMock(
            return_value=SimpleNamespace()
        )
        rel_mod.is_staff_request = AsyncMock(return_value=False)
        rel_mod.get_room_pl_users = AsyncMock(return_value={})
        try:
            fake_req = SimpleNamespace(
                args={b"limit": [b"256"], b"recurse": [b"true"]},
                path=b"/_matrix/client/v1/rooms/!dm:test/relations/$pin_msg",
                getHeader=lambda *_: None,
            )
            # 1. Direct m.replace relation query omits next_batch & prev_batch
            code1, body1 = await servlet.on_GET(
                fake_req, "!dm:test", "$pin_msg", relation_type="m.replace"
            )
            self.assertEqual(code1, 200)
            self.assertEqual(body1, {"chunk": []})
            self.assertNotIn("next_batch", body1)
            self.assertNotIn("prev_batch", body1)

            # 2. General relations query (used by Element X PinnedEventsLoader)
            #    omits next_batch & prev_batch when m.replace filtering empties chunk
            code2, body2 = await servlet.on_GET(fake_req, "!dm:test", "$pin_msg")
            self.assertEqual(code2, 200)
            self.assertEqual(body2, {"chunk": [], "recursion_depth": 3})
            self.assertNotIn("next_batch", body2)
            self.assertNotIn("prev_batch", body2)
        finally:
            rel_mod.PaginationConfig.from_request = orig_pagin
            rel_mod.is_staff_request = orig_is_staff
            rel_mod.get_room_pl_users = orig_pl

    def test_sliding_sync_incremental_refresh_triggers_on_pinned_events(self) -> None:
        from pathlib import Path

        ss_src = (
            Path(__file__).resolve().parents[1]
            / "synapse"
            / "handlers"
            / "sliding_sync"
            / "__init__.py"
        ).read_text(encoding="utf-8")
        self.assertIn("fe.event.type == EventTypes.Pinned", ss_src)

    async def test_relocate_hidden_state_drop_stealth_and_adjust_num_live(self) -> None:
        old_member = _fake_event(
            "$m_old",
            "m.room.member",
            self.peer,
            {"membership": "join", "displayname": "Old"},
            state_key=self.peer,
        )
        normal_msg = _fake_event(
            "$msg1", "m.room.message", self.peer, {"msgtype": "m.text", "body": "hi"}
        )
        stealth_msg = _fake_event(
            "$stealth_msg",
            "m.room.message",
            self.peer,
            {},
            is_redacted=True,
            redacted_by="$stealth_red",
        )
        stealth_empty_edit = _fake_event(
            "$empty_edit",
            "m.room.message",
            self.peer,
            {
                "msgtype": "m.text",
                "body": "",
                "m.relates_to": {"rel_type": "m.replace", "event_id": "$stealth_msg"},
            },
        )
        stealth_redaction = _fake_event(
            "$stealth_red",
            "m.room.redaction",
            self.peer,
            {"redacts": "$stealth_msg"},
            redacts="$stealth_msg",
        )
        user_redaction = _fake_event(
            "$user_red",
            "m.room.redaction",
            self.peer,
            {"redacts": "$other"},
            redacts="$other",
        )
        new_member = _fake_event(
            "$m_new",
            "m.room.member",
            self.peer,
            {"membership": "join", "displayname": "New"},
            state_key=self.peer,
        )
        pin_state = _fake_event(
            "$pin1",
            "m.room.pinned_events",
            self.staff,
            {"pinned": ["$msg1"]},
            state_key="",
        )

        # Last 4 events are "live" (num_live=4): stealth_redaction, user_redaction, new_member, pin_state
        # Only `user_redaction` stays in timeline -> kept_num_live MUST become 1!
        timeline = [
            SimpleNamespace(event=normal_msg),
            SimpleNamespace(event=stealth_msg),
            SimpleNamespace(event=stealth_empty_edit),
            SimpleNamespace(event=stealth_redaction),
            SimpleNamespace(event=user_redaction),
            SimpleNamespace(event=new_member),
            SimpleNamespace(event=pin_state),
        ]
        initial_state = [old_member]

        kept, merged_state, kept_num_live = (
            await filter_and_relocate_timeline_for_non_staff(
                self.hs,
                store=SimpleNamespace(),
                timeline_events=timeline,
                state_events=initial_state,
                num_live=4,
            )
        )

        self.assertEqual([fe.event.event_id for fe in kept], ["$msg1", "$user_red"])
        self.assertEqual(kept_num_live, 1)
        state_by_key = {(e.type, e.state_key): e for e in merged_state}
        # Later member event in timeline overwrites older required_state entry
        self.assertEqual(state_by_key[("m.room.member", self.peer)].event_id, "$m_new")
        self.assertEqual(state_by_key[("m.room.pinned_events", "")].event_id, "$pin1")

    def test_sliding_sync_heroes_and_ephemerals_masking(self) -> None:
        pl_users = {self.mod: 11, self.peer: 0}
        heroes = [
            {"user_id": self.peer, "displayname": "peer"},
            {"user_id": self.staff, "displayname": "staff"},
            {"user_id": self.mod, "displayname": "mod"},
            {"user_id": self.viewer, "displayname": "viewer"},
        ]
        mask_sliding_sync_heroes_for_non_staff(
            heroes, self.viewer, False, self.staff_store, pl_users
        )
        sfx = get_mask_suffix("peer")
        self.assertEqual(heroes[0]["user_id"], f"@peer{sfx}:test")
        self.assertEqual(heroes[0]["displayname"], f"peer{sfx}")
        self.assertEqual(heroes[1]["user_id"], self.staff)
        self.assertEqual(heroes[2]["user_id"], self.mod)
        self.assertEqual(heroes[3]["user_id"], self.viewer)

        typing_ev = {"type": "m.typing", "content": {"user_ids": [self.peer, self.staff]}}
        receipt_ev = {
            "type": "m.receipt",
            "content": {
                "$ev1": {"m.read": {self.peer: {"ts": 1}, self.mod: {"ts": 2}}}
            },
        }
        mask_ephemeral_events_for_non_staff(
            [typing_ev, receipt_ev], self.viewer, False, self.staff_store, pl_users
        )
        self.assertEqual(
            typing_ev["content"]["user_ids"], [mask_user_id(self.peer), self.staff]
        )
        self.assertIn(mask_user_id(self.peer), receipt_ev["content"]["$ev1"]["m.read"])
        self.assertIn(self.mod, receipt_ev["content"]["$ev1"]["m.read"])


class PinBlockerAndPinnedLinksTestCase(IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.staff = "@staff:test"
        self.customer = "@customer:test"
        self.staff_ids = {self.staff}
        self.pinned_rows: dict[str, dict] = {}
        self.sent_events: list[dict] = []
        self.replaced_events: list[dict] = []
        self.current_state: dict[tuple[str, str], SimpleNamespace] = {}

        async def dm_pinned_link_get(room_id: str):
            return self.pinned_rows.get(room_id)

        async def dm_pinned_link_upsert(
            room_id: str, staff_user: str, event_id: str, content_hash: str
        ):
            self.pinned_rows[room_id] = {
                "room_id": room_id,
                "staff_user": staff_user,
                "event_id": event_id,
                "content_hash": content_hash,
                "updated_ts": 1000,
            }

        async def dm_pinned_link_delete(room_id: str):
            return 1 if self.pinned_rows.pop(room_id, None) else 0

        self.store = SimpleNamespace(
            is_staff_user=self.staff_ids.__contains__,
            dm_pinned_link_get=dm_pinned_link_get,
            dm_pinned_link_upsert=dm_pinned_link_upsert,
            dm_pinned_link_delete=dm_pinned_link_delete,
        )

        async def get_current_state_event(room_id: str, ev_type: str, state_key: str):
            return self.current_state.get((ev_type, state_key))

        self.events_db: dict[str, SimpleNamespace] = {}

        async def get_event(event_id: str, allow_none: bool = False):
            return self.events_db.get(event_id)

        self.hs = SimpleNamespace(
            hostname="test",
            config=SimpleNamespace(
                staff=SimpleNamespace(
                    staff_enabled=True,
                    staff_inject_widgets=True,
                    staff_inject_pinned_links=True,
                )
            ),
            get_storage_controllers=lambda: SimpleNamespace(
                state=SimpleNamespace(get_current_state_event=get_current_state_event)
            ),
            get_datastores=lambda: SimpleNamespace(
                main=SimpleNamespace(
                    get_users_in_room=AsyncMock(
                        return_value={self.staff, self.customer}
                    ),
                    get_event=get_event,
                )
            ),
        )

    def test_build_pinned_links_message_html_escaping_and_ordering(self) -> None:
        widgets = [
            {
                "widget_id": "w2",
                "widget_type": "staff_custom_widget",
                "name": "CSKH & Hỗ trợ",
                "url": "https://example.com/help?a=1&b=2",
                "created_ts": 10,
            },
            {
                "widget_id": "w1",
                "widget_type": "general_widget",
                "name": "Trang chủ",
                "url": "https://example.com",
                "created_ts": 20,
            },
            {
                "widget_id": "bad",
                "widget_type": "general_widget",
                "name": "XSS",
                "url": "javascript:alert(1)",
                "created_ts": 1,
            },
        ]
        built = build_pinned_links_message_content(widgets)
        assert built is not None
        content, digest = built
        self.assertEqual(
            content["body"],
            "📌 HỖ TRỢ NHANH 📌\n"
            "• 🔷 Trang chủ\n"
            "• 🔷 CSKH & Hỗ trợ",
        )
        self.assertEqual(
            content["formatted_body"],
            "<h2><strong>📌 HỖ TRỢ NHANH 📌</strong></h2>"
            "<ul>"
            '<li>🔷 <a href="https://example.com"><strong>Trang chủ</strong></a></li>'
            '<li>🔷 <a href="https://example.com/help?a=1&amp;b=2"><strong>CSKH &amp; Hỗ trợ</strong></a></li>'
            "</ul>",
        )
        self.assertEqual(len(digest), 64)

    async def test_pin_blocker_allows_staff_and_rejects_customer(self) -> None:
        blocker = PinBlocker(self.hs, self.store)

        ev_customer = _fake_event(
            "$p1", PINNED_EVENTS_TYPE, self.customer, {"pinned": []}, state_key=""
        )
        allowed, _ = await blocker.check_event_allowed(ev_customer)
        self.assertFalse(allowed)

        ev_staff = _fake_event(
            "$p2", PINNED_EVENTS_TYPE, self.staff, {"pinned": ["$m1"]}, state_key=""
        )
        allowed, _ = await blocker.check_event_allowed(ev_staff)
        self.assertTrue(allowed)

        # Other event types from customer are untouched
        ev_msg = _fake_event(
            "$m1", "m.room.message", self.customer, {"body": "hello"}
        )
        allowed, _ = await blocker.check_event_allowed(ev_msg)
        self.assertTrue(allowed)

    async def test_pin_blocker_on_create_room_downgrades_v12_staff_dm_and_strips_pins(
        self,
    ) -> None:
        blocker = PinBlocker(self.hs, self.store)
        requester = SimpleNamespace(
            user=SimpleNamespace(to_string=lambda: self.customer)
        )
        cfg = {
            "is_direct": True,
            "invite": [self.staff],
            "room_version": "12",
            "initial_state": [
                {"type": PINNED_EVENTS_TYPE, "state_key": "", "content": {"pinned": ["$x"]}},
                {"type": "m.room.topic", "state_key": "", "content": {"topic": "hi"}},
            ],
        }
        await blocker.on_create_room(requester, cfg)
        self.assertEqual(cfg["room_version"], "10")
        self.assertEqual(len(cfg["initial_state"]), 1)
        self.assertEqual(cfg["initial_state"][0]["type"], "m.room.topic")

    async def test_pin_blocker_allows_regular_user_on_staff_client_and_protects_tracked_dm_link(
        self,
    ) -> None:
        from synapse.logging.context import ContextRequest, LoggingContext
        from synapse.staff_filter import mark_current_context_staff_client

        blocker = PinBlocker(self.hs, self.store)

        ctx_req = ContextRequest(
            request_id="PUT-1",
            ip_address="127.0.0.1",
            site_tag="8008",
            requester=self.customer,
            authenticated_entity=self.customer,
            method="PUT",
            url="/_matrix/client/v3/rooms/!grp:test/state/m.room.pinned_events/",
            protocol="HTTP/1.1",
            user_agent="element-desktop-hihi/1.12.6",
            is_staff_client=False,
        )
        fake_http_req = SimpleNamespace(
            getHeader=lambda h: (
                b"1"
                if (h in (b"X-STAFF-Client", b"x-staff-client", "X-STAFF-Client", "x-staff-client"))
                else None
            )
        )

        with LoggingContext(name="PUT-1", server_name="test", request=ctx_req):
            # Before header marking (customer client): blocked
            ev_group_pin = _fake_event(
                "$p_grp",
                PINNED_EVENTS_TYPE,
                self.customer,
                {"pinned": ["$msg_a"]},
                state_key="",
                room_id="!grp:test",
            )
            allowed, _ = await blocker.check_event_allowed(ev_group_pin)
            self.assertFalse(allowed)

            # Regular user on STAFF client (X-STAFF-Client: 1): allowed in groups & normal DMs
            self.assertTrue(mark_current_context_staff_client(fake_http_req, self.hs))
            allowed, _ = await blocker.check_event_allowed(ev_group_pin)
            self.assertTrue(allowed)

            # Unpinning own pin in group room / normal DM: allowed
            ev_group_unpin = _fake_event(
                "$p_grp2",
                PINNED_EVENTS_TYPE,
                self.customer,
                {"pinned": []},
                state_key="",
                room_id="!grp:test",
            )
            allowed, _ = await blocker.check_event_allowed(ev_group_unpin)
            self.assertTrue(allowed)

            # Room creation from STAFF client preserves initial_state pinned events
            requester = SimpleNamespace(
                user=SimpleNamespace(to_string=lambda: self.customer)
            )
            cfg = {
                "is_direct": False,
                "initial_state": [
                    {
                        "type": PINNED_EVENTS_TYPE,
                        "state_key": "",
                        "content": {"pinned": ["$x"]},
                    }
                ],
            }
            await blocker.on_create_room(requester, cfg)
            self.assertEqual(len(cfg["initial_state"]), 1)

            # In a staff DM with a tracked auto-pinned link, non-staff on STAFF client
            # may pin additional events while keeping the tracked link, but cannot unpin it.
            await self.store.dm_pinned_link_upsert(
                "!dm:test", self.staff, "$staff_link_ev", "hash123"
            )
            ev_dm_add_pin = _fake_event(
                "$p_dm_ok",
                PINNED_EVENTS_TYPE,
                self.customer,
                {"pinned": ["$staff_link_ev", "$extra_msg"]},
                state_key="",
                room_id="!dm:test",
            )
            allowed, _ = await blocker.check_event_allowed(ev_dm_add_pin)
            self.assertTrue(allowed)

            ev_dm_strip_link = _fake_event(
                "$p_dm_bad",
                PINNED_EVENTS_TYPE,
                self.customer,
                {"pinned": ["$extra_msg"]},
                state_key="",
                room_id="!dm:test",
            )
            allowed, _ = await blocker.check_event_allowed(ev_dm_strip_link)
            self.assertFalse(allowed)

            # Allowlisted staff can still modify/unpin in staff DM
            ev_staff_unpin = _fake_event(
                "$p_dm_staff",
                PINNED_EVENTS_TYPE,
                self.staff,
                {"pinned": []},
                state_key="",
                room_id="!dm:test",
            )
            allowed, _ = await blocker.check_event_allowed(ev_staff_unpin)
            self.assertTrue(allowed)

    async def test_sync_pinned_links_inject_noop_edit_and_demote_customer_pl(
        self,
    ) -> None:
        from synapse.staff_module import widget_inject

        # Trusted private chat DM starts with both users at PL=100
        self.current_state[("m.room.create", "")] = _fake_event(
            "$create",
            "m.room.create",
            self.customer,
            {"creator": self.customer, "room_version": "10"},
            state_key="",
        )
        self.current_state[("m.room.power_levels", "")] = _fake_event(
            "$pl0",
            "m.room.power_levels",
            self.customer,
            {
                "users": {self.customer: 100, self.staff: 100},
                "users_default": 0,
                "events": {},
                "events_default": 0,
            },
            state_key="",
        )

        counter = 0

        async def fake_send_event_as(
            hs, sender, room_id, event_type, content, state_key=None, ratelimit=False
        ):
            nonlocal counter
            counter += 1
            ev_id = f"$forged_{counter}"
            ev = _fake_event(ev_id, event_type, sender, content, state_key=state_key)
            self.sent_events.append(
                {
                    "event_id": ev_id,
                    "sender": sender,
                    "type": event_type,
                    "state_key": state_key,
                    "content": content,
                }
            )
            if state_key is not None:
                self.current_state[(event_type, state_key)] = ev
            else:
                self.events_db[ev_id] = ev
            return ev

        async def fake_send_replace_edit_as(
            hs, sender, room_id, original_event_id, new_content, ratelimit=False
        ):
            nonlocal counter
            counter += 1
            ev_id = f"$edit_{counter}"
            self.replaced_events.append(
                {
                    "event_id": ev_id,
                    "sender": sender,
                    "original_event_id": original_event_id,
                    "new_content": new_content,
                }
            )
            return _fake_event(ev_id, "m.room.message", sender, new_content)

        stealth_redacted_ids: list[str] = []

        async def fake_stealth_redact_event(
            hs, store, event_id, edited_by, room_id_hint=None
        ):
            stealth_redacted_ids.append(event_id)
            ev_obj = self.events_db.get(event_id)
            if ev_obj is not None:
                ev_obj.internal_metadata.is_redacted = lambda: True
            return {"event_id": event_id, "status": "ok"}

        orig_send = widget_inject.send_event_as
        orig_replace = widget_inject.send_replace_edit_as
        orig_stealth = widget_inject.stealth_redact_event
        widget_inject.send_event_as = fake_send_event_as
        widget_inject.send_replace_edit_as = fake_send_replace_edit_as
        widget_inject.stealth_redact_event = fake_stealth_redact_event
        try:
            inj = WidgetInjector(self.hs, self.store)
            w1 = [
                {
                    "widget_id": "w1",
                    "widget_type": "general_widget",
                    "name": "Link 1",
                    "url": "https://one.example",
                    "created_ts": 1,
                },
                {
                    "widget_id": "w2",
                    "widget_type": "general_widget",
                    "name": "Link 2",
                    "url": "https://two.example",
                    "created_ts": 2,
                },
            ]

            # 1. First sync: demotes customer PL 100 -> 0 (sent as customer to satisfy
            #    Matrix equal-PL self-demotion rule), sends link message, pins it.
            res1 = await inj.sync_pinned_links_for_dm(
                "!dm:test", self.staff, desired_widgets=w1
            )
            self.assertEqual(res1["status"], "injected")
            pl_ev = self.current_state[("m.room.power_levels", "")]
            self.assertEqual(pl_ev.sender, self.customer)
            self.assertEqual(pl_ev.content["users"][self.staff], 100)
            self.assertEqual(pl_ev.content["users"][self.customer], 0)
            self.assertEqual(pl_ev.content["events"][PINNED_EVENTS_TYPE], 50)
            self.assertEqual(
                pl_ev.content["events"]["org.matrix.msc3401.call.member"], 0
            )
            self.assertEqual(
                pl_ev.content["events"]["org.matrix.msc4143.rtc.member"], 0
            )
            self.assertEqual(pl_ev.content["events"]["m.call.member"], 0)

            pin_ev = self.current_state[(PINNED_EVENTS_TYPE, "")]
            self.assertEqual(pin_ev.content["pinned"], [res1["event_id"]])

            # 2. Second sync with identical widgets: pure noop (no new events forged)
            before_count = len(self.sent_events) + len(self.replaced_events)
            res2 = await inj.sync_pinned_links_for_dm(
                "!dm:test", self.staff, desired_widgets=w1
            )
            self.assertEqual(res2["status"], "noop")
            self.assertEqual(
                len(self.sent_events) + len(self.replaced_events), before_count
            )

            # 3. Third sync with updated links: rotates to a fresh event_id,
            #    atomically swaps m.room.pinned_events (forcing Element X Pinned
            #    Banner refresh with no "(edited)" badge), and stealth-redacts old ID.
            w_updated = w1 + [
                {
                    "widget_id": "w3",
                    "widget_type": "staff_custom_widget",
                    "name": "Link 3",
                    "url": "https://three.example",
                    "created_ts": 3,
                }
            ]
            res3 = await inj.sync_pinned_links_for_dm(
                "!dm:test", self.staff, desired_widgets=w_updated
            )
            self.assertEqual(res3["status"], "refreshed")
            self.assertNotEqual(res3["event_id"], res1["event_id"])
            self.assertEqual(len(self.replaced_events), 0)
            self.assertIn(res1["event_id"], stealth_redacted_ids)
            self.assertEqual(
                self.current_state[(PINNED_EVENTS_TYPE, "")].content["pinned"],
                [res3["event_id"]],
            )
            new_ev_obj = self.events_db[res3["event_id"]]
            self.assertEqual(
                new_ev_obj.content["body"],
                "📌 HỖ TRỢ NHANH 📌\n"
                "• 🔷 Link 1\n"
                "• 🔷 Link 2\n"
                "• 🔷 Link 3",
            )
            self.assertEqual(
                new_ev_obj.content["formatted_body"],
                "<h2><strong>📌 HỖ TRỢ NHANH 📌</strong></h2>"
                "<ul>"
                '<li>🔷 <a href="https://one.example"><strong>Link 1</strong></a></li>'
                '<li>🔷 <a href="https://two.example"><strong>Link 2</strong></a></li>'
                '<li>🔷 <a href="https://three.example"><strong>Link 3</strong></a></li>'
                "</ul>",
            )

            # 3b. Legacy m.replace-edited event migration: if DB hash matches
            #     desired hash, but original EventBase content still holds old
            #     pre-edit text ("Link 1 | Link 2 | Link 3"), sync rotates it
            #     to a clean unedited event_id once and then becomes noop.
            self.events_db[res3["event_id"]].content["body"] = "Link 1 | Link 2 | Link 3"
            res3b = await inj.sync_pinned_links_for_dm(
                "!dm:test", self.staff, desired_widgets=w_updated
            )
            self.assertEqual(res3b["status"], "refreshed")
            self.assertNotEqual(res3b["event_id"], res3["event_id"])
            self.assertIn(res3["event_id"], stealth_redacted_ids)
            self.assertEqual(
                self.current_state[(PINNED_EVENTS_TYPE, "")].content["pinned"],
                [res3b["event_id"]],
            )

            res3c = await inj.sync_pinned_links_for_dm(
                "!dm:test", self.staff, desired_widgets=w_updated
            )
            self.assertEqual(res3c["status"], "noop")

            # 4. Fourth sync when all widgets removed: unpins cleanly
            res4 = await inj.sync_pinned_links_for_dm(
                "!dm:test", self.staff, desired_widgets=[]
            )
            self.assertEqual(res4["status"], "pruned")
            self.assertEqual(
                self.current_state[(PINNED_EVENTS_TYPE, "")].content["pinned"], []
            )
        finally:
            widget_inject.send_event_as = orig_send
            widget_inject.send_replace_edit_as = orig_replace
            widget_inject.stealth_redact_event = orig_stealth


class ElementXOAuthBridgeTestCase(IsolatedAsyncioTestCase):
    def test_pkce_redirect_and_device_scope_helpers(self) -> None:
        from synapse.staff_module.rest_oauth_bridge import (
            append_oauth_query_params,
            build_elementx_oauth_metadata,
            extract_device_id_from_scope,
            is_valid_redirect_uri,
            pkce_s256_challenge,
        )

        # RFC 7636 Appendix B test vector
        verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        self.assertEqual(
            pkce_s256_challenge(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        )

        # Android single-slash custom scheme MUST NOT be mangled to triple-slash
        # Both official stock Element X Android (`io.element.android:/`) and `.x` variants MUST pass
        self.assertTrue(is_valid_redirect_uri("io.element.android:/"))
        self.assertTrue(is_valid_redirect_uri("io.element.android.debug:/"))
        self.assertTrue(is_valid_redirect_uri("io.element.android.nightly:/"))
        self.assertTrue(is_valid_redirect_uri("io.element.android.x:/"))
        self.assertTrue(
            is_valid_redirect_uri(
                "https://element.io/oauth/ios/io.element.elementx"
            )
        )
        self.assertFalse(is_valid_redirect_uri("io.element.evil:/"))
        self.assertFalse(is_valid_redirect_uri("io.element.android://evil"))
        self.assertFalse(is_valid_redirect_uri("javascript:alert(1)"))
        self.assertFalse(
            is_valid_redirect_uri("https://element.io/cb#fragment")
        )

        self.assertEqual(
            append_oauth_query_params(
                "io.element.android:/", {"code": "c1", "state": "s1"}
            ),
            "io.element.android:/?code=c1&state=s1",
        )
        self.assertEqual(
            append_oauth_query_params(
                "io.element.android.x:/", {"code": "c1", "state": "s1"}
            ),
            "io.element.android.x:/?code=c1&state=s1",
        )
        self.assertEqual(
            append_oauth_query_params(
                "https://element.io/oauth/ios/io.element.elementx",
                {"code": "c2", "state": "s2"},
            ),
            "https://element.io/oauth/ios/io.element.elementx?code=c2&state=s2",
        )

        # MSC2967 unstable & stable device scopes
        self.assertEqual(
            extract_device_id_from_scope(
                "urn:matrix:org.matrix.msc2967.client:api:* urn:matrix:org.matrix.msc2967.client:device:DEV12345"
            ),
            "DEV12345",
        )
        self.assertEqual(
            extract_device_id_from_scope(
                "urn:matrix:client:api:* urn:matrix:client:device:STABLE99"
            ),
            "STABLE99",
        )

        hs = SimpleNamespace(
            config=SimpleNamespace(
                server=SimpleNamespace(public_baseurl="https://xchat247.com/")
            )
        )
        meta = build_elementx_oauth_metadata(hs)
        self.assertEqual(meta["issuer"], "https://xchat247.com/oauth2")
        self.assertEqual(
            meta["authorization_endpoint"], "https://xchat247.com/oauth2/authorize"
        )
        self.assertIn("create", meta["prompt_values_supported"])
        self.assertIn("S256", meta["code_challenge_methods_supported"])

        # External Google Bucket authorization_endpoint override
        hs_ext = SimpleNamespace(
            config=SimpleNamespace(
                server=SimpleNamespace(public_baseurl="https://xchat247.com/"),
                staff=SimpleNamespace(
                    staff_elementx_oauth_authorize_url="https://storage.googleapis.com/my-bucket/auth.html",
                    staff_elementx_oauth_account_url="https://storage.googleapis.com/my-bucket/auth.html?view=account",
                ),
            )
        )
        meta_ext = build_elementx_oauth_metadata(hs_ext)
        self.assertEqual(meta_ext["issuer"], "https://xchat247.com/oauth2")
        self.assertEqual(
            meta_ext["authorization_endpoint"],
            "https://storage.googleapis.com/my-bucket/auth.html",
        )
        self.assertEqual(
            meta_ext["account_management_uri"],
            "https://storage.googleapis.com/my-bucket/auth.html?view=account",
        )

    def test_oauth_authorize_ui_isolates_login_vs_register_and_renders_vi_errors(
        self,
    ) -> None:
        from synapse.staff_module.rest_oauth_bridge import _render_authorize_page

        login_html = _render_authorize_page(
            server_name="xchat247.com",
            mode="login",
            reg_enabled=True,
            captcha_enabled=True,
            recaptcha_site_key="site_key_123",
            oauth_params={"client_id": "elx_1"},
        )
        self.assertIn("Đăng nhập", login_html)
        self.assertNotIn("xchat247.com", login_html)
        self.assertNotIn("input-prefix", login_html)
        self.assertNotIn("input-suffix", login_html)
        self.assertNotIn("Tạo tài khoản", login_html)
        self.assertNotIn("switchMode", login_html)
        self.assertNotIn('name="password_confirm"', login_html)
        self.assertNotIn('name="full_name"', login_html)
        self.assertNotIn('name="phone"', login_html)
        self.assertIn("btn-spinner", login_html)
        self.assertIn("top-loader", login_html)

        reg_html = _render_authorize_page(
            server_name="xchat247.com",
            mode="register",
            reg_enabled=True,
            captcha_enabled=True,
            recaptcha_site_key="site_key_123",
            oauth_params={"client_id": "elx_1", "prompt": "create"},
            error_msg="Mật khẩu nhập lại không khớp.",
        )
        self.assertIn("Tạo tài khoản", reg_html)
        self.assertNotIn("xchat247.com", reg_html)
        self.assertNotIn("input-prefix", reg_html)
        self.assertNotIn("input-suffix", reg_html)
        self.assertNotIn("switchMode", reg_html)
        self.assertNotIn("tab-login", reg_html)
        self.assertNotIn(">Đăng nhập<", reg_html)
        self.assertIn("password_confirm", reg_html)
        self.assertIn('name="full_name"', reg_html)
        self.assertIn('name="phone"', reg_html)
        self.assertIn("Mật khẩu nhập lại không khớp.", reg_html)
        self.assertIn("captcha-loader", reg_html)

    def test_oauth_security_guard_lockout_and_hmac_challenge_token(self) -> None:
        from synapse.staff_module.rest_oauth_bridge import (
            _OAuthSecurityGuard,
            build_elementx_oauth_metadata,
            is_valid_redirect_uri,
            mint_account_web_session,
            mint_native_launch_ticket,
            mint_oauth_challenge_token,
            parse_and_verify_account_web_session,
            verify_native_launch_ticket,
            verify_oauth_challenge_token,
        )

        # Arbitrary third-party HTTPS, prefix-match, path-traversal, @ authority, and rogue schemes MUST be rejected
        for bad_uri in (
            "https://evil-phishing.example/oauth/cb",
            "http://localhost.evil.com/cb",
            "http://127.0.0.1.nip.io/cb",
            "https://element.io/oauth/../../evil",
            "https://element.io/oauth/%2e%2e/evil",
            "https://element.io/oauth/@evil.com",
            "https://element.io/oauth/ios/io.element.elementx?extra=1",
            "io.element.evil:/",
        ):
            self.assertFalse(is_valid_redirect_uri(bad_uri), f"Should reject {bad_uri}")

        guard = _OAuthSecurityGuard()
        # Single-open popup burn: 1st load succeeds, 2nd load (copy-paste URL to browser) fails!
        self.assertTrue(guard.claim_single_open_view("elx_1:chal_1", now=50.0))
        self.assertFalse(guard.claim_single_open_view("elx_1:chal_1", now=50.5))

        # Rate limiter enforces sliding-window cap per key
        for _ in range(3):
            self.assertTrue(guard.check_rate("test_ip", limit=3, window_sec=60.0, now=100.0))
        self.assertFalse(guard.check_rate("test_ip", limit=3, window_sec=60.0, now=101.0))
        self.assertTrue(guard.check_rate("test_ip", limit=3, window_sec=60.0, now=161.0))

        # Brute-force lockout triggers after 5 failed attempts on (ip, user)
        for i in range(4):
            guard.record_auth_failure("1.2.3.4", "victim", now=200.0 + i)
            self.assertEqual(guard.is_locked_out("1.2.3.4", "victim", now=205.0), 0)
        guard.record_auth_failure("1.2.3.4", "victim", now=205.0)
        self.assertGreater(guard.is_locked_out("1.2.3.4", "victim", now=206.0), 100)
        # Other IPs are not locked out by single-IP attack
        self.assertEqual(guard.is_locked_out("5.6.7.8", "victim", now=206.0), 0)

        hs = SimpleNamespace(
            hostname="xchat247.com",
            get_clock=lambda: SimpleNamespace(time_msec=lambda: 50_000),
            config=SimpleNamespace(
                server=SimpleNamespace(public_baseurl="https://xchat247.com/"),
                key=SimpleNamespace(form_secret="unit_test_secret_key_123456"),
                staff=SimpleNamespace(
                    staff_elementx_oauth_authorize_url="https://storage.googleapis.com/serving-webs/auth.html",
                    staff_elementx_oauth_account_url="https://storage.googleapis.com/serving-webs/auth.html?view=account",
                ),
            ),
        )

        # Native launch ticket works across iCloud Private Relay IP transition while rejecting tampered/expired tickets
        lt = mint_native_launch_ticket(hs, ip="2401:d800:7b08::1", now_ms=50_000)
        self.assertTrue(verify_native_launch_ticket(hs, lt, ip="2a09:bac2:d35a::3", now_ms=60_000))
        self.assertFalse(verify_native_launch_ticket(hs, lt + "0", ip="2a09:bac2:d35a::3", now_ms=60_000))
        self.assertFalse(verify_native_launch_ticket(hs, lt, ip="2a09:bac2:d35a::3", now_ms=50_000 + 20 * 60 * 1000))

        # Browser auth_metadata request does NOT mint elx_k / elx_app, whereas native Element X SDK DOES
        browser_hdrs = {
            b"user-agent": b"Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X)",
            b"sec-fetch-mode": b"navigate",
            b"cf-connecting-ip": b"203.0.113.45",
        }
        browser_req = SimpleNamespace(
            getHeader=lambda k: browser_hdrs.get(k.lower()),
            getClientIP=lambda: "203.0.113.45",
        )
        meta_browser = build_elementx_oauth_metadata(hs, request=browser_req)
        self.assertNotIn("elx_k=", meta_browser["authorization_endpoint"])
        self.assertNotIn("elx_app=", meta_browser["account_management_uri"])

        native_hdrs = {
            b"user-agent": b"Element X/26.12.3 (iPhone; iOS 18.2; MatrixRustSDK)",
            b"cf-connecting-ip": b"203.0.113.45",
        }
        native_req = SimpleNamespace(
            getHeader=lambda k: native_hdrs.get(k.lower()),
            getClientIP=lambda: "203.0.113.45",
        )
        meta_native = build_elementx_oauth_metadata(hs, request=native_req)
        self.assertIn("elx_k=", meta_native["authorization_endpoint"])
        self.assertIn("elx_app=", meta_native["account_management_uri"])

        # Account web session roundtrip
        acct_sess = mint_account_web_session(
            hs, user_id="@yukox:xchat247.com", device_id="DEV99", now_ms=50_000
        )
        self.assertEqual(
            parse_and_verify_account_web_session(hs, acct_sess, now_ms=60_000),
            ("@yukox:xchat247.com", "DEV99"),
        )

        tok = mint_oauth_challenge_token(
            hs,
            client_id="elx_abc",
            redirect_uri="io.element.android.x:/",
            code_challenge="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            mode="register",
            now_ms=10_000,
        )
        # Too fast (< 1.2s) for registration -> rejected (does NOT burn JTI yet)
        self.assertIsNotNone(
            verify_oauth_challenge_token(
                hs,
                tok,
                client_id="elx_abc",
                redirect_uri="io.element.android.x:/",
                code_challenge="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                mode="register",
                now_ms=10_500,
                require_human_delay=True,
                guard=guard,
            )
        )
        # Valid after >= 1.2s -> accepted (None) and burns JTI
        self.assertIsNone(
            verify_oauth_challenge_token(
                hs,
                tok,
                client_id="elx_abc",
                redirect_uri="io.element.android.x:/",
                code_challenge="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                mode="register",
                now_ms=12_000,
                require_human_delay=True,
                guard=guard,
            )
        )
        # Replaying the exact same challenge_token a second time -> rejected!
        self.assertIsNotNone(
            verify_oauth_challenge_token(
                hs,
                tok,
                client_id="elx_abc",
                redirect_uri="io.element.android.x:/",
                code_challenge="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                mode="register",
                now_ms=13_000,
                require_human_delay=True,
                guard=guard,
            )
        )
        # Mode tampering (register token submitted on login) -> rejected
        tok2 = mint_oauth_challenge_token(
            hs,
            client_id="elx_abc",
            redirect_uri="io.element.android.x:/",
            code_challenge="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            mode="register",
            now_ms=10_000,
        )
        self.assertIsNotNone(
            verify_oauth_challenge_token(
                hs,
                tok2,
                client_id="elx_abc",
                redirect_uri="io.element.android.x:/",
                code_challenge="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                mode="login",
                now_ms=12_000,
                guard=guard,
            )
        )

    async def test_oauth_token_pkce_exchange_single_use_and_refresh_rotation(
        self,
    ) -> None:
        from synapse.staff_module.rest_oauth_bridge import (
            OAuthTokenServlet,
            _sha256_hex,
            pkce_s256_challenge,
        )

        codes: dict[str, dict] = {}
        refreshes: dict[str, dict] = {}

        async def oauth2_code_consume(code_hash: str):
            return codes.pop(code_hash, None)

        async def oauth2_refresh_insert(
            refresh_hash, client_id, user_id, device_id, access_token, scope
        ):
            refreshes[refresh_hash] = {
                "client_id": client_id,
                "user_id": user_id,
                "device_id": device_id,
                "access_token": access_token,
                "scope": scope,
            }

        async def oauth2_refresh_consume(refresh_hash: str):
            return refreshes.pop(refresh_hash, None)

        store = SimpleNamespace(
            oauth2_code_consume=oauth2_code_consume,
            oauth2_refresh_insert=oauth2_refresh_insert,
            oauth2_refresh_consume=oauth2_refresh_consume,
        )
        hs = SimpleNamespace(
            get_datastores=lambda: SimpleNamespace(
                main=SimpleNamespace(
                    get_user_by_access_token=AsyncMock(
                        return_value=SimpleNamespace(
                            user_id="@u:test", device_id="DEV1"
                        )
                    )
                )
            )
        )

        verifier = "verifier_secret_string_for_element_x_pkce_test_12345"
        raw_code = "auth_code_123"
        codes[_sha256_hex(raw_code)] = {
            "client_id": "elx_client1",
            "redirect_uri": "io.element.android.x:/",
            "scope": "urn:matrix:org.matrix.msc2967.client:api:* urn:matrix:org.matrix.msc2967.client:device:DEV1",
            "code_challenge": pkce_s256_challenge(verifier),
            "code_challenge_method": "S256",
            "user_id": "@u:test",
            "device_id": "DEV1",
            "access_token": "syt_real_synapse_token",
            "expires_ts": 9999999999999,
        }

        servlet = OAuthTokenServlet(hs, store)

        def make_req(args_dict: dict[str, str]):
            return SimpleNamespace(
                args={
                    k.encode(): [v.encode()] for k, v in args_dict.items()
                },
                setHeader=lambda *a: None,
                getHeader=lambda *a: None,
            )

        # 1. Valid PKCE exchange succeeds
        status, tok_res = await servlet.on_POST(
            make_req(
                {
                    "grant_type": "authorization_code",
                    "client_id": "elx_client1",
                    "code": raw_code,
                    "redirect_uri": "io.element.android.x:/",
                    "code_verifier": verifier,
                }
            )
        )
        self.assertEqual(status, 200)
        self.assertEqual(tok_res["access_token"], "syt_real_synapse_token")
        self.assertTrue(tok_res["refresh_token"].startswith("elxrt_"))

        # 2. Replaying the same authorization code fails (400 invalid_grant)
        status_replay, err_replay = await servlet.on_POST(
            make_req(
                {
                    "grant_type": "authorization_code",
                    "client_id": "elx_client1",
                    "code": raw_code,
                    "redirect_uri": "io.element.android.x:/",
                    "code_verifier": verifier,
                }
            )
        )
        self.assertEqual(status_replay, 400)
        self.assertEqual(err_replay["error"], "invalid_grant")

        # 3. Refresh token rotation returns same Synapse access_token + new refresh_token
        old_rt = tok_res["refresh_token"]
        status_rt, rt_res = await servlet.on_POST(
            make_req(
                {
                    "grant_type": "refresh_token",
                    "client_id": "elx_client1",
                    "refresh_token": old_rt,
                }
            )
        )
        self.assertEqual(status_rt, 200)
        self.assertEqual(rt_res["access_token"], "syt_real_synapse_token")
        self.assertNotEqual(rt_res["refresh_token"], old_rt)


class ClientSpecificDeliveryTestCase(IsolatedAsyncioTestCase):
    async def test_resolve_customer_delivery_targets_classic_vs_elementx(self):
        from synapse.staff_module.store import StaffStore

        hs = SimpleNamespace(
            config=SimpleNamespace(
                staff=SimpleNamespace(
                    staff_inject_widgets=True,
                    staff_inject_pinned_links=True,
                ),
                worker=SimpleNamespace(run_background_tasks=False),
            ),
            get_datastores=lambda: SimpleNamespace(
                main=SimpleNamespace(db_pool=SimpleNamespace())
            ),
        )
        store = StaffStore(hs)

        # 1. Classic-only customer -> widgets ONLY, no pinned message
        store.get_user_client_timestamps = AsyncMock(return_value=(1_000_000, 0))
        self.assertEqual(
            await store.resolve_customer_delivery_targets("@classic:test"),
            (True, False),
        )

        # 2. Element X-only customer -> pinned message ONLY, no Classic widgets
        store.get_user_client_timestamps = AsyncMock(return_value=(0, 2_000_000))
        self.assertEqual(
            await store.resolve_customer_delivery_targets("@elx:test"),
            (False, True),
        )

        # 3. Customer migrated from Classic to Element X (>1h since Classic sync) -> pinned message ONLY
        store.get_user_client_timestamps = AsyncMock(
            return_value=(1_000_000, 1_000_000 + 7_200_000)
        )
        self.assertEqual(
            await store.resolve_customer_delivery_targets("@migrated:test"),
            (False, True),
        )

        # 4. Customer actively running both apps within 1h window -> both enabled
        store.get_user_client_timestamps = AsyncMock(
            return_value=(5_000_000, 5_000_000 + 60_000)
        )
        self.assertEqual(
            await store.resolve_customer_delivery_targets("@dual:test"),
            (True, True),
        )

    async def test_injector_separates_classic_widgets_and_elementx_pins(self):
        hs = SimpleNamespace(
            config=SimpleNamespace(
                staff=SimpleNamespace(
                    staff_inject_widgets=True,
                    staff_inject_pinned_links=True,
                )
            ),
            get_datastores=lambda: SimpleNamespace(
                main=SimpleNamespace(
                    get_users_in_room=AsyncMock(
                        return_value={"@staff:test", "@cust:test"}
                    )
                )
            ),
        )
        store = SimpleNamespace(
            is_staff_user=lambda uid: uid == "@staff:test",
            resolve_customer_delivery_targets=AsyncMock(return_value=(False, True)),
            widget_instance_get=AsyncMock(return_value=None),
        )
        inj = WidgetInjector(hs, store)
        inj.desired_widgets_for_staff = AsyncMock(
            return_value={
                "w1": {
                    "widget_id": "w1",
                    "widget_type": "general_widget",
                    "name": "Link 1",
                    "url": "https://example.com/1",
                    "created_ts": 1,
                }
            }
        )
        inj._inject_one = AsyncMock()
        inj.sync_pinned_links_for_dm = AsyncMock(
            return_value={"room_id": "!dm:test", "status": "injected", "event_id": "$p1"}
        )

        # Element X customer: _inject_one MUST NOT run; sync_pinned_links_for_dm MUST run
        await inj._inject_widgets_for_staff("!dm:test", "@staff:test")
        inj._inject_one.assert_not_called()
        inj.sync_pinned_links_for_dm.assert_awaited_once()

        # Classic customer: _inject_one MUST run; sync_pinned_links_for_dm MUST NOT run
        inj._inject_one.reset_mock()
        inj.sync_pinned_links_for_dm.reset_mock()
        store.resolve_customer_delivery_targets = AsyncMock(return_value=(True, False))
        await inj._inject_widgets_for_staff("!dm2:test", "@staff:test")
        inj._inject_one.assert_awaited_once()
        inj.sync_pinned_links_for_dm.assert_not_called()

    async def test_record_user_client_mode_reconciles_on_switchback_without_spam(self):
        import sqlite3
        from synapse.staff_module.store import StaffStore

        mem_conn = sqlite3.connect(":memory:")

        class _SqlitePool:
            async def runInteraction(self, _desc, fn):
                cur = mem_conn.cursor()
                res = fn(cur)
                mem_conn.commit()
                return res

        reconcile_calls: list[str] = []
        fake_inj = SimpleNamespace(
            reconcile_customer_dms=lambda uid: reconcile_calls.append(uid)
        )
        hs = SimpleNamespace(
            config=SimpleNamespace(
                staff=SimpleNamespace(
                    staff_inject_widgets=True,
                    staff_inject_pinned_links=True,
                ),
                worker=SimpleNamespace(run_background_tasks=False),
            ),
            get_datastores=lambda: SimpleNamespace(
                main=SimpleNamespace(db_pool=_SqlitePool())
            ),
            _staff_widget_injector=fake_inj,
            run_as_background_process=lambda _name, fn, *args: fn(*args),
        )
        store = StaffStore(hs)
        store.is_staff_user_fresh = AsyncMock(return_value=False)

        try:
            # 1. First Classic login -> reconciles (1)
            await store.record_user_client_mode_now("@cust:test", "classic", now_ms=1_000)
            self.assertEqual(len(reconcile_calls), 1)

            # 2. Repeated Classic sync -> no duplicate reconcile
            await store.record_user_client_mode_now("@cust:test", "classic", now_ms=610_000)
            self.assertEqual(len(reconcile_calls), 1)

            # 3. First Element X login -> reconciles (2)
            await store.record_user_client_mode_now("@cust:test", "elementx", now_ms=700_000)
            self.assertEqual(len(reconcile_calls), 2)

            # 4. Simultaneous Classic & Element X usage within 1h dual-active window -> NO extra reconcile
            await store.record_user_client_mode_now("@cust:test", "classic", now_ms=1_400_000)
            await store.record_user_client_mode_now("@cust:test", "elementx", now_ms=2_000_000)
            self.assertEqual(len(reconcile_calls), 2)

            # 5. Customer stays exclusively on Element X > 1h (classic=1.4M, elx=6.0M -> diff=4.6M > 3.6M),
            #    then logs back into Classic at 6.1M -> MUST reconcile so DMs created on Element X get Classic widgets (3)!
            await store.record_user_client_mode_now("@cust:test", "elementx", now_ms=6_000_000)
            self.assertEqual(len(reconcile_calls), 2)
            await store.record_user_client_mode_now("@cust:test", "classic", now_ms=6_100_000)
            self.assertEqual(len(reconcile_calls), 3)

            # 6. Customer stays exclusively on Classic > 1h (elx=6.0M, classic=10.5M -> diff=4.5M > 3.6M),
            #    then switches back to Element X at 10.6M -> MUST reconcile so DMs created on Classic get Element X pins (4)!
            await store.record_user_client_mode_now("@cust:test", "classic", now_ms=10_500_000)
            self.assertEqual(len(reconcile_calls), 3)
            await store.record_user_client_mode_now("@cust:test", "elementx", now_ms=10_600_000)
            self.assertEqual(len(reconcile_calls), 4)
        finally:
            mem_conn.close()


class CallSignalingAndElementXRoomCreationTestCase(IsolatedAsyncioTestCase):
    def test_call_signaling_events_preserve_real_mxids_for_matrixrtc(self) -> None:
        from synapse.staff_filter import mask_event_dict_for_non_staff, mask_user_id

        staff_store = SimpleNamespace(is_staff_user=lambda _u: False)
        pl_users = {"@alice:test": 0, "@bob:test": 0}

        call_member_ev = {
            "type": "org.matrix.msc3401.call.member",
            "sender": "@alice:test",
            "state_key": "_@alice:test_DEV1_m.call",
            "content": {
                "application": "m.call",
                "device_id": "DEV1",
                "membershipID": "@alice:test:DEV1",
            },
        }
        rtc_notify_ev = {
            "type": "org.matrix.msc4075.rtc.notification",
            "sender": "@alice:test",
            "content": {"notification_type": "ring"},
        }
        voip_invite_ev = {
            "type": "m.call.invite",
            "sender": "@alice:test",
            "content": {"call_id": "c1"},
        }
        chat_msg_ev = {
            "type": "m.room.message",
            "sender": "@alice:test",
            "content": {"msgtype": "m.text", "body": "hi"},
        }

        mask_event_dict_for_non_staff(
            call_member_ev, "@bob:test", False, staff_store, pl_users
        )
        mask_event_dict_for_non_staff(
            rtc_notify_ev, "@bob:test", False, staff_store, pl_users
        )
        mask_event_dict_for_non_staff(
            voip_invite_ev, "@bob:test", False, staff_store, pl_users
        )
        mask_event_dict_for_non_staff(
            chat_msg_ev, "@bob:test", False, staff_store, pl_users
        )

        # Hidden MatrixRTC membership state MUST keep real sender matching state_key & LiveKit JWT
        self.assertEqual(call_member_ev["sender"], "@alice:test")
        # Timeline call notifications & regular chat messages MUST be masked so UI never leaks real MXIDs
        self.assertEqual(rtc_notify_ev["sender"], mask_user_id("@alice:test"))
        self.assertEqual(voip_invite_ev["sender"], mask_user_id("@alice:test"))
        self.assertEqual(chat_msg_ev["sender"], mask_user_id("@alice:test"))

    async def test_dm_never_masks_while_group_masks_below_pl_11(self) -> None:
        from synapse.staff_filter import (
            DM_NO_MASK_USERS,
            get_room_pl_users,
            should_mask_user,
        )

        staff_store = SimpleNamespace(
            is_staff_user=lambda u: u == "@staff:test"
        )

        room_members = {
            "!dm:test": {"@alice:test", "@bob:test"},
            "!group:test": {"@alice:test", "@bob:test", "@mod:test", "@charlie:test"},
        }
        state_events = {
            # Even if @bob:test was demoted to PL=0 inside a DM, DMs NEVER mask!
            ("!dm:test", "m.room.power_levels", ""): SimpleNamespace(
                content={"users": {"@alice:test": 100, "@bob:test": 0}}
            ),
            ("!dm:test", "m.room.name", ""): None,
            ("!dm:test", "m.room.create", ""): SimpleNamespace(content={}),
            ("!group:test", "m.room.power_levels", ""): SimpleNamespace(
                content={"users": {"@mod:test": 50, "@bob:test": 0}}
            ),
        }
        member_states = {
            "!dm:test": {
                ("m.room.member", "@bob:test"): SimpleNamespace(
                    content={"membership": "join", "is_direct": True}
                )
            },
            "!group:test": {},
        }

        hs = SimpleNamespace(
            get_datastores=lambda: SimpleNamespace(
                main=SimpleNamespace(
                    get_users_in_room=AsyncMock(
                        side_effect=lambda rid: room_members[rid]
                    ),
                    get_global_account_data_by_type_for_user=AsyncMock(
                        return_value={"@bob:test": ["!dm:test"]}
                    ),
                )
            ),
            get_storage_controllers=lambda: SimpleNamespace(
                state=SimpleNamespace(
                    get_current_state_event=AsyncMock(
                        side_effect=lambda rid, t, k: state_events.get((rid, t, k))
                    ),
                    get_current_state=AsyncMock(
                        side_effect=lambda rid, _f=None: member_states.get(rid, {})
                    ),
                )
            ),
        )

        # 1-1 DM -> returns DM_NO_MASK_USERS so neither participant is masked (even at PL=0)!
        dm_pl = await get_room_pl_users(hs, "!dm:test")
        self.assertEqual(dm_pl, DM_NO_MASK_USERS)
        self.assertFalse(
            should_mask_user("@bob:test", "@alice:test", False, staff_store, dm_pl)
        )

        # 4-person group room -> effective pl_users preserves PL=50 moderator unmasked, PL=0 masked
        grp_pl = await get_room_pl_users(hs, "!group:test")
        self.assertEqual(grp_pl, {"@mod:test": 50, "@bob:test": 0})
        self.assertFalse(
            should_mask_user("@mod:test", "@alice:test", False, staff_store, grp_pl)
        )
        self.assertTrue(
            should_mask_user("@bob:test", "@alice:test", False, staff_store, grp_pl)
        )

    async def test_elementx_encrypted_create_room_redirects_via_tombstone_staging(self) -> None:
        from synapse.rest.client.account_data import AccountDataServlet
        from synapse.rest.client.room import RoomCreateRestServlet
        from synapse.staff_filter import mask_user_id

        created_configs: list[dict] = []
        sent_events: list[dict] = []
        saved_account_data: dict[tuple[str, str], dict] = {}
        tombstones: dict[str, str] = {}
        room_joined_users: dict[str, set[str]] = {}

        async def fake_create_room(requester, config, ratelimit=True):
            created_configs.append(config)
            rid = f"!room{len(created_configs)}:test"
            members = {requester.user.to_string()}
            for inv in config.get("invite") or []:
                members.add(inv)
            room_joined_users[rid] = members
            return rid, None, len(created_configs)

        async def fake_send_event(requester, event_dict, ratelimit=True):
            sent_events.append(event_dict)
            if event_dict["type"] == "m.room.tombstone":
                tombstones[event_dict["room_id"]] = event_dict["content"][
                    "replacement_room"
                ]
            return SimpleNamespace(event_id="$ts1")

        async def fake_add_account_data(user_id, ad_type, content):
            saved_account_data[(user_id, ad_type)] = content

        async def fake_get_account_data(user_id, ad_type):
            return saved_account_data.get((user_id, ad_type))

        async def fake_get_current_state(room_id, ev_type, state_key):
            if ev_type == "m.room.tombstone" and room_id in tombstones:
                return SimpleNamespace(
                    content={"replacement_room": tombstones[room_id]}
                )
            return None

        hs = SimpleNamespace(
            _staff_store=SimpleNamespace(
                is_oauth2_device=AsyncMock(return_value=True),
                is_staff_user=lambda u: u == "@creator:test",
                is_staff_user_fresh=AsyncMock(
                    side_effect=lambda u: u == "@creator:test"
                ),
            ),
            is_mine_id=lambda _u: True,
            config=SimpleNamespace(
                experimental=SimpleNamespace(msc3391_enabled=False),
                staff=SimpleNamespace(
                    staff_enabled=True,
                    staff_header_name="X-STAFF-Client",
                    staff_header_value="1",
                ),
            ),
            get_room_creation_handler=lambda: SimpleNamespace(
                create_room=fake_create_room
            ),
            get_event_creation_handler=lambda: SimpleNamespace(
                create_and_send_nonmember_event=fake_send_event
            ),
            get_room_member_handler=lambda: SimpleNamespace(),
            get_account_data_handler=lambda: SimpleNamespace(
                add_account_data_for_user=fake_add_account_data
            ),
            get_datastores=lambda: SimpleNamespace(
                main=SimpleNamespace(
                    get_global_account_data_by_type_for_user=fake_get_account_data,
                    get_users_in_room=AsyncMock(
                        side_effect=lambda rid: room_joined_users.get(rid, set())
                    ),
                    get_profileinfo=AsyncMock(
                        return_value=SimpleNamespace(
                            display_name="peer",
                            avatar_url="mxc://test/chick",
                        )
                    ),
                )
            ),
            get_storage_controllers=lambda: SimpleNamespace(
                state=SimpleNamespace(
                    get_current_state_event=fake_get_current_state
                )
            ),
            get_auth=lambda: SimpleNamespace(
                get_user_by_req=AsyncMock(
                    return_value=SimpleNamespace(
                        user=SimpleNamespace(to_string=lambda: "@creator:test")
                    )
                )
            ),
            get_push_rules_handler=lambda: SimpleNamespace(),
            get_clock=lambda: SimpleNamespace(
                looping_call=lambda *a, **k: None
            ),
        )

        servlet = RoomCreateRestServlet(hs)
        requester = SimpleNamespace(
            user=SimpleNamespace(to_string=lambda: "@creator:test"),
            device_id="ELXDEV1",
        )

        # 0. Regular non-staff user MUST BE BLOCKED (403 FORBIDDEN) from creating a DM / inviting a masked MXID!
        from synapse.api.errors import SynapseError

        masked_peer = mask_user_id("@peer:test")
        elx_headers = {b"user-agent": b"Element X/26.12.3 (iPhone; iOS 18.2; MatrixRustSDK)"}
        elx_body = (
            f'{{"is_direct":true,"invite":["{masked_peer}"],'
            f'"initial_state":[{{"type":"m.room.encryption","state_key":"","content":{{"algorithm":"m.megolm.v1.aes-sha2"}}}}]}}'
        ).encode()
        elx_req = SimpleNamespace(
            content=SimpleNamespace(read=lambda: elx_body),
            getHeader=lambda k: elx_headers.get(
                k.lower() if isinstance(k, bytes) else k.encode().lower()
            ),
        )
        regular_requester = SimpleNamespace(
            user=SimpleNamespace(to_string=lambda: "@regular_customer:test"),
            device_id="CUSTDEV1",
        )
        with self.assertRaises(SynapseError) as ctx:
            await servlet._do(elx_req, regular_requester)
        self.assertEqual(ctx.exception.code, 403)
        self.assertEqual(len(created_configs), 0)

        # Regular non-staff user CAN still create a DM with an unmasked account (e.g. staff @creator:test)
        unmasked_staff_body = (
            b'{"is_direct":true,"invite":["@creator:test"],'
            b'"initial_state":[{"type":"m.room.encryption","state_key":"","content":{"algorithm":"m.megolm.v1.aes-sha2"}}]}'
        )
        unmasked_req = SimpleNamespace(
            content=SimpleNamespace(read=lambda: unmasked_staff_body),
            getHeader=lambda k: elx_headers.get(
                k.lower() if isinstance(k, bytes) else k.encode().lower()
            ),
        )
        code_cust_staff, _ = await servlet._do(unmasked_req, regular_requester)
        self.assertEqual(code_cust_staff, 200)
        created_configs.clear()
        tombstones.clear()
        saved_account_data.clear()
        room_joined_users.clear()

        # 1. Staff user on Element X device requesting encrypted DM with masked peer -> creates clean !room1 + tombstoned !room2
        code, resp = await servlet._do(elx_req, requester)
        self.assertEqual(code, 200)
        self.assertEqual(resp["room_id"], "!room2:test")
        self.assertEqual(len(created_configs), 2)
        # Clean room (!room1:test) has NO m.room.encryption and invites unmasked @peer:test
        self.assertEqual(created_configs[0]["invite"], ["@peer:test"])
        self.assertEqual(created_configs[0]["initial_state"], [])
        # Staging room (!room2:test) for DM uses real peer name (never 'Empty Room', no DM masking) + peer avatar!
        self.assertNotIn("invite", created_configs[1])
        self.assertEqual(created_configs[1]["name"], "peer")
        self.assertEqual(
            created_configs[1]["initial_state"],
            [{"type": "m.room.avatar", "state_key": "", "content": {"url": "mxc://test/chick"}}],
        )
        self.assertEqual(tombstones["!room2:test"], "!room1:test")
        self.assertEqual(
            saved_account_data[("@creator:test", "m.direct")]["@peer:test"],
            ["!room1:test"],
        )

        # Repeated Element X createRoom for the same peer MUST reuse !room1:test instead of creating duplicate clean DM!
        code_dup, resp_dup = await servlet._do(elx_req, requester)
        self.assertEqual(code_dup, 200)
        self.assertEqual(resp_dup["room_id"], "!room3:test")
        self.assertEqual(len(created_configs), 3)  # Only a new staging room !room3, NO duplicate clean room!
        self.assertEqual(tombstones["!room3:test"], "!room1:test")

        # Follow-up PUT & GET m.direct on AccountDataServlet:
        # - PUT normalizes masked peer + staging room -> {"@peer:test": ["!room1:test"]} in DB
        # - GET returns unmasked {"@peer:test": ["!room1:test"]} because DMs are never masked!
        ad_servlet = AccountDataServlet(hs)
        normalized = await ad_servlet._normalize_m_direct_body(
            {masked_peer: ["!room2:test"]}
        )
        self.assertEqual(normalized, {"@peer:test": ["!room1:test"]})
        _, get_non_staff = await ad_servlet.on_GET(elx_req, "@creator:test", "m.direct")
        self.assertEqual(get_non_staff, {"@peer:test": ["!room1:test"]})

        # 2. Classic / Web browser requesting createRoom -> creates single room directly without staging
        created_configs.clear()
        web_headers = {b"user-agent": b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"}
        web_req = SimpleNamespace(
            content=SimpleNamespace(read=lambda: elx_body),
            getHeader=lambda k: web_headers.get(
                k.lower() if isinstance(k, bytes) else k.encode().lower()
            ),
        )
        code2, resp2 = await servlet._do(web_req, requester)
        self.assertEqual(code2, 200)
        self.assertEqual(resp2["room_id"], "!room1:test")
        self.assertEqual(len(created_configs), 1)

    async def test_staff_media_replacement_sync_and_media_aliasing(self) -> None:
        from synapse.staff_filter import (
            _MEDIA_REPLACE_CACHE,
            filter_and_relocate_timeline_for_non_staff,
            is_media_replace_content,
            record_media_replacement_for_edit,
            resolve_replaced_local_media_id,
        )

        # 1. Distinguish media m.replace edits from text edits and stealth empty-edits
        img_replace = {
            "msgtype": "m.image",
            "body": "image.png",
            "url": "mxc://xchat247.com/NEWMEDIA1",
            "m.new_content": {
                "msgtype": "m.image",
                "body": "image.png",
                "url": "mxc://xchat247.com/NEWMEDIA1",
                "info": {"mimetype": "image/jpeg", "w": 590, "h": 847, "size": 50370},
            },
            "m.relates_to": {"rel_type": "m.replace", "event_id": "$orig1"},
        }
        txt_replace = {
            "msgtype": "m.text",
            "body": "* hello",
            "m.new_content": {"msgtype": "m.text", "body": "hello"},
            "m.relates_to": {"rel_type": "m.replace", "event_id": "$orig_txt"},
        }
        stealth_empty = {
            "msgtype": "m.text",
            "body": "",
            "m.new_content": {"msgtype": "m.text", "body": ""},
            "m.relates_to": {"rel_type": "m.replace", "event_id": "$orig1"},
        }
        self.assertTrue(is_media_replace_content(img_replace))
        self.assertFalse(is_media_replace_content(txt_replace))
        self.assertFalse(is_media_replace_content(stealth_empty))

        # Must ALSO work on frozen Mapping objects (like Synapse's immutabledict, which is NOT a dict!)
        from collections.abc import Mapping as _AbcMapping

        class _FrozenMap(_AbcMapping):
            def __init__(self, d):
                self._d = {
                    k: _FrozenMap(v) if isinstance(v, dict) else v
                    for k, v in d.items()
                }

            def __getitem__(self, k):
                return self._d[k]

            def __iter__(self):
                return iter(self._d)

            def __len__(self):
                return len(self._d)

        frozen_img_replace = _FrozenMap(img_replace)
        self.assertNotIsInstance(frozen_img_replace, dict)
        self.assertTrue(is_media_replace_content(frozen_img_replace))

        # 2. Sliding Sync MUST preserve live staff media m.replace events (and count them in num_live)
        # so matrix-rust-sdk's Deduplicator appends the new m.replace event into RoomEventCache
        # and applies Message::apply_edit to both timeline bubbles and fullscreen zoom.
        from synapse.staff_filter import is_elementx_client_request

        hs_filter = SimpleNamespace(
            config=SimpleNamespace(
                staff=SimpleNamespace(
                    staff_enabled=True,
                    staff_hidden_state_types=list(HIDDEN_STATE_TYPES),
                )
            ),
            _staff_store=SimpleNamespace(
                is_stealth_redaction=lambda *a, **k: False,
                is_stealth_redacted=AsyncMock(return_value=False),
                is_redacted_by_staff=AsyncMock(return_value=False),
                is_staff_edit_async=AsyncMock(return_value=True),
                is_oauth2_device=AsyncMock(return_value=True),
            ),
        )
        orig_fe = SimpleNamespace(
            event=_fake_event(
                "$orig1",
                "m.room.message",
                "@staff:xchat247.com",
                {"msgtype": "m.image", "body": "image.png", "url": "mxc://xchat247.com/OLDMEDIA1"},
            )
        )
        repl_fe = SimpleNamespace(
            event=_fake_event(
                "$repl1",
                "m.room.message",
                "@staff:xchat247.com",
                img_replace,
            )
        )
        kept_events, _, kept_live = await filter_and_relocate_timeline_for_non_staff(
            hs_filter,
            store=SimpleNamespace(),
            timeline_events=[orig_fe, repl_fe],
            state_events=[],
            num_live=1,
        )
        self.assertEqual([fe.event.event_id for fe in kept_events], ["$orig1", "$repl1"])
        self.assertEqual(kept_live, 1)

        # Element X vs Element Classic client detection for /messages & /context media m.replace retention
        elx_ios_req = SimpleNamespace(
            getHeader=lambda k: b"Element X/26.12.3 (iPhone 15 Pro Max; iOS 27.0.0; Scale/1.00)"
            if k.lower() in (b"user-agent", "user-agent")
            else None
        )
        elx_adr_req = SimpleNamespace(
            getHeader=lambda k: b"Element X/26.12.3 (Xiaomi M2101K6G; Android 16; Sdk 997dd25af)"
            if k.lower() in (b"user-agent", "user-agent")
            else None
        )
        classic_req = SimpleNamespace(
            getHeader=lambda k: b"Element Classic/1.11.42 (iPhone16,2; iOS 27.0; Scale/3.00)"
            if k.lower() in (b"user-agent", "user-agent")
            else None
        )
        web_req = SimpleNamespace(
            getHeader=lambda k: b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
            if k.lower() in (b"user-agent", "user-agent")
            else None
        )
        req_user = SimpleNamespace(
            user=SimpleNamespace(to_string=lambda: "@u:xchat247.com"),
            device_id="DEV1",
        )
        self.assertTrue(await is_elementx_client_request(elx_ios_req, hs_filter, req_user))
        self.assertTrue(await is_elementx_client_request(elx_adr_req, hs_filter, req_user))
        self.assertFalse(await is_elementx_client_request(classic_req, hs_filter, req_user))
        self.assertFalse(await is_elementx_client_request(web_req, hs_filter, req_user))

        # 3. Media replacement DB recording + transitive A -> B -> C & thumbnail resolution
        import sqlite3

        mem_conn = sqlite3.connect(":memory:")

        class _SqliteFakePool:
            async def runInteraction(self, _desc, fn):
                cur = mem_conn.cursor()
                res = fn(cur)
                mem_conn.commit()
                return res

            def simple_upsert_txn(self, txn, table, keyvalues, values):
                cols = list(keyvalues.keys()) + list(values.keys())
                vals = [keyvalues[k] for k in keyvalues] + [values[k] for k in values]
                placeholders = ",".join("?" for _ in cols)
                updates = ",".join(f"{k}=excluded.{k}" for k in values)
                pk = ",".join(keyvalues.keys())
                txn.execute(
                    f"INSERT INTO {table} ({','.join(cols)}) VALUES ({placeholders}) "
                    f"ON CONFLICT ({pk}) DO UPDATE SET {updates}",
                    vals,
                )

        fake_pool = _SqliteFakePool()
        hs_media = SimpleNamespace(
            hostname="xchat247.com",
            get_datastores=lambda: SimpleNamespace(
                main=SimpleNamespace(db_pool=fake_pool)
            ),
        )
        orig_event_1 = SimpleNamespace(
            event_id="$orig_img",
            room_id="!room1:xchat247.com",
            content={
                "msgtype": "m.image",
                "url": "mxc://xchat247.com/OLDMAIN",
                "info": {"thumbnail_url": "mxc://xchat247.com/OLDTHUMB"},
            },
        )
        await record_media_replacement_for_edit(
            hs_media,
            orig_event_1,
            {"msgtype": "m.image", "url": "mxc://xchat247.com/NEWMEDIA_B"},
        )
        self.assertEqual(
            await resolve_replaced_local_media_id(fake_pool, "OLDMAIN"),
            ("NEWMEDIA_B", True),
        )
        self.assertEqual(
            await resolve_replaced_local_media_id(fake_pool, "OLDTHUMB"),
            ("NEWMEDIA_B", True),
        )
        self.assertEqual(
            await resolve_replaced_local_media_id(fake_pool, "UNTOUCHED"),
            ("UNTOUCHED", False),
        )

        # Second replacement on the same event ($orig_img -> NEWMEDIA_C) updates OLDMAIN, OLDTHUMB, and NEWMEDIA_B!
        await record_media_replacement_for_edit(
            hs_media,
            orig_event_1,
            {"msgtype": "m.image", "url": "mxc://xchat247.com/NEWMEDIA_C"},
        )
        _MEDIA_REPLACE_CACHE.clear()
        self.assertEqual(
            await resolve_replaced_local_media_id(fake_pool, "OLDMAIN"),
            ("NEWMEDIA_C", True),
        )
        self.assertEqual(
            await resolve_replaced_local_media_id(fake_pool, "OLDTHUMB"),
            ("NEWMEDIA_C", True),
        )
        self.assertEqual(
            await resolve_replaced_local_media_id(fake_pool, "NEWMEDIA_B"),
            ("NEWMEDIA_C", True),
        )
        mem_conn.close()


class UserClientTypeAndGroupCallBlockerTestCase(IsolatedAsyncioTestCase):
    async def test_resolve_user_last_client_info_and_user_client_type_endpoint(
        self,
    ) -> None:
        import sqlite3
        from synapse.api.errors import SynapseError
        from synapse.staff_module import rest_client_type
        from synapse.staff_module.rest_client_type import (
            StaffUserClientTypeServlet,
            _CLIENT_INFO_CACHE,
        )
        from synapse.staff_module.store import StaffStore

        _CLIENT_INFO_CACHE.clear()
        mem_conn = sqlite3.connect(":memory:")
        cur0 = mem_conn.cursor()
        cur0.executescript(
            """
            CREATE TABLE devices (
                user_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                display_name TEXT
            );
            CREATE TABLE user_ips (
                user_id TEXT NOT NULL,
                device_id TEXT,
                user_agent TEXT,
                last_seen BIGINT
            );
            CREATE TABLE staff_oauth2_refresh_tokens (
                refresh_hash TEXT PRIMARY KEY,
                client_id TEXT,
                user_id TEXT,
                device_id TEXT,
                access_token TEXT,
                scope TEXT,
                created_ts BIGINT
            );
            CREATE TABLE pushers (
                user_name TEXT NOT NULL,
                app_id TEXT,
                app_display_name TEXT,
                failing_since BIGINT
            );
            CREATE TABLE staff_user_client_modes (
                user_id TEXT PRIMARY KEY,
                classic_last_ts BIGINT NOT NULL DEFAULT 0,
                elementx_last_ts BIGINT NOT NULL DEFAULT 0,
                desktop_new_last_ts BIGINT NOT NULL DEFAULT 0
            );
            """
        )
        mem_conn.commit()

        class _SqlitePool:
            async def runInteraction(self, _desc, fn):
                c = mem_conn.cursor()
                try:
                    res = fn(c)
                    mem_conn.commit()
                    return res
                except Exception:
                    mem_conn.rollback()
                    raise

        bg_tasks = []
        room_members = {
            "!dm_elx:test": ["@staff:test", "@amzadr:test"],
            "!dm_cls:test": ["@staff:test", "@cls_user:test"],
            "!grp1:test": ["@staff:test", "@amzadr:test", "@cls_user:test"],
        }
        hs = SimpleNamespace(
            config=SimpleNamespace(
                staff=SimpleNamespace(
                    staff_enabled=True,
                    staff_inject_widgets=True,
                    staff_inject_pinned_links=True,
                ),
                worker=SimpleNamespace(run_background_tasks=False),
            ),
            get_datastores=lambda: SimpleNamespace(
                main=SimpleNamespace(
                    db_pool=_SqlitePool(),
                    get_users_in_room=AsyncMock(
                        side_effect=lambda rid: room_members.get(rid, [])
                    ),
                    get_rooms_for_user=AsyncMock(
                        side_effect=lambda uid: [
                            r for r, ms in room_members.items() if uid in ms
                        ]
                    ),
                )
            ),
            get_clock=lambda: SimpleNamespace(time_msec=lambda: 1000),
            get_auth=lambda: SimpleNamespace(
                get_user_by_req=AsyncMock(
                    return_value=SimpleNamespace(
                        user=SimpleNamespace(to_string=lambda: "@staff:test")
                    )
                )
            ),
            run_as_background_process=lambda _n, fn, *a: bg_tasks.append(
                (fn, a)
            ),
        )
        store = StaffStore(hs)
        store.is_staff_user = lambda uid: uid == "@staff:test"
        store.is_staff_user_fresh = AsyncMock(
            side_effect=lambda uid: uid == "@staff:test"
        )

        try:
            # 1. Dual-device user @amzadr:test (Classic on SM-A266B with Classic pusher,
            #    Element X on SM-F956B WITHOUT Element X pusher)
            c = mem_conn.cursor()
            c.execute(
                "INSERT INTO devices VALUES (?, ?, ?), (?, ?, ?)",
                (
                    "@amzadr:test",
                    "DEV_CLS",
                    "SM-A266B",
                    "@amzadr:test",
                    "DEV_ELX",
                    "SM-F956B",
                ),
            )
            c.execute(
                "INSERT INTO user_ips VALUES (?, ?, ?, ?), (?, ?, ?, ?)",
                (
                    "@amzadr:test",
                    "DEV_CLS",
                    "Element Classic/1.6.68 (Android 16; MatrixAndroidSdk2 1.6.68)",
                    1_000_000,
                    "@amzadr:test",
                    "DEV_ELX",
                    "Element X/26.12.3 (samsung SM-F956B; Android 17; Sdk)",
                    2_000_000,
                ),
            )
            c.execute(
                "INSERT INTO staff_oauth2_refresh_tokens VALUES ('h1', 'c1', '@amzadr:test', 'DEV_ELX', 'tok', 's', 2000000)"
            )
            # Only an Element Classic pusher exists -> has_active_pusher MUST be False when Element X wins!
            c.execute(
                "INSERT INTO pushers VALUES ('@amzadr:test', 'im.vector.app.android', 'Element Classic', NULL)"
            )
            # Pure Classic user @cls_user:test
            c.execute(
                "INSERT INTO devices VALUES ('@cls_user:test', 'D_IOS_CLS', 'iPhone')"
            )
            c.execute(
                "INSERT INTO user_ips VALUES ('@cls_user:test', 'D_IOS_CLS', 'Element Classic/1.11.42 (iPhone16,2; iOS 26.2)', 1_500_000)"
            )
            c.execute(
                "INSERT INTO pushers VALUES ('@cls_user:test', 'im.vector.app.ios.prod', 'Element Classic', NULL)"
            )
            # Staff user on Element hihi desktop
            c.execute(
                "INSERT INTO devices VALUES ('@staff:test', 'D_PC', 'Windows PC')"
            )
            c.execute(
                "INSERT INTO user_ips VALUES ('@staff:test', 'D_PC', 'Mozilla/5.0 element-desktop-hihi/1.12.6 Electron/39.2.6', 3_000_000)"
            )
            mem_conn.commit()

            info_amzadr = await store.resolve_user_last_client_info(
                "@amzadr:test"
            )
            self.assertEqual(info_amzadr["last_client_family"], "element_x")
            self.assertEqual(info_amzadr["client_label"], "Element X (Android)")
            self.assertEqual(info_amzadr["recommended_call"], "element_call")
            self.assertFalse(info_amzadr["has_active_pusher"])

            # Once @amzadr enables notifications on Element X -> has_active_pusher flips True
            c.execute(
                "INSERT INTO pushers VALUES ('@amzadr:test', 'im.vector.app.android', 'Element X', NULL)"
            )
            mem_conn.commit()
            info_amzadr2 = await store.resolve_user_last_client_info(
                "@amzadr:test"
            )
            self.assertTrue(info_amzadr2["has_active_pusher"])

            # If @amzadr switches back to their Classic phone (sync updates classic_last_ts=5_000_000),
            # resolve_user_last_client_info immediately flips to element_classic -> legacy_call!
            await store.record_user_client_mode_now(
                "@amzadr:test", "classic", now_ms=5_000_000
            )
            info_amzadr_cls = await store.resolve_user_last_client_info(
                "@amzadr:test"
            )
            self.assertEqual(
                info_amzadr_cls["last_client_family"], "element_classic"
            )
            self.assertEqual(
                info_amzadr_cls["recommended_call"], "legacy_call"
            )

            # Staff on Element hihi PC -> element_desktop_new -> element_call
            await store.record_user_client_mode_now(
                "@staff:test", "desktop_new", now_ms=6_000_000
            )
            info_staff = await store.resolve_user_last_client_info(
                "@staff:test"
            )
            self.assertEqual(
                info_staff["last_client_family"], "element_desktop_new"
            )
            self.assertEqual(info_staff["recommended_call"], "element_call")

            # User who logged out of Element X iOS leaving only cross-signing keys + staff-provisioned
            # MUST still resolve to element_x / Element X (iOS) from modes + historical user_ips!
            c.execute(
                "INSERT INTO devices VALUES ('@amzios:test', 'KEY1', 'master signing key'), ('@amzios:test', 'PROV1', 'staff-provisioned')"
            )
            c.execute(
                "INSERT INTO user_ips VALUES ('@amzios:test', 'OLD_IOS', 'Element X/26.12.3 (iPhone 15 Pro Max; iOS 26.2.0)', 4_000_000)"
            )
            await store.record_user_client_mode_now(
                "@amzios:test", "elementx", now_ms=4_100_000
            )
            info_amzios = await store.resolve_user_last_client_info(
                "@amzios:test"
            )
            self.assertEqual(info_amzios["last_client_family"], "element_x")
            self.assertEqual(info_amzios["client_label"], "Element X (iOS)")
            self.assertEqual(info_amzios["recommended_call"], "element_call")

            # Test touch_user_client_mode throttle (30s steady state, 0ms immediate on switch)
            bg_tasks.clear()
            store.touch_user_client_mode("@u1:test", "classic")
            self.assertEqual(len(bg_tasks), 1)
            store.touch_user_client_mode("@u1:test", "classic")
            self.assertEqual(len(bg_tasks), 1)  # throttled within 30s
            store.touch_user_client_mode("@u1:test", "elementx")
            self.assertEqual(len(bg_tasks), 2)  # immediate 0ms write on app switch!

            # 2. Test StaffUserClientTypeServlet (DM vs Group & auth)
            orig_is_group = rest_client_type.is_group_room
            rest_client_type.is_group_room = AsyncMock(
                side_effect=lambda _hs, rid: rid == "!grp1:test"
            )
            try:
                servlet = StaffUserClientTypeServlet(hs, store)

                def _mk_req(
                    q_args: dict[str, str], *, staff_client: bool = True
                ):
                    return SimpleNamespace(
                        args={
                            k.encode(): [v.encode()] for k, v in q_args.items()
                        },
                        setHeader=lambda *a: None,
                        getHeader=lambda h: (
                            b"1"
                            if (
                                staff_client
                                and h
                                in (
                                    b"X-STAFF-Client",
                                    b"x-staff-client",
                                    "X-STAFF-Client",
                                    "x-staff-client",
                                )
                            )
                            else None
                        ),
                    )

                # Missing X-STAFF-Client header -> strictly rejected 403 even with valid token
                with self.assertRaises(SynapseError) as ctx_no_hdr:
                    await servlet.on_GET(
                        _mk_req({"room_id": "!dm_cls:test"}, staff_client=False)
                    )
                self.assertEqual(ctx_no_hdr.exception.code, 403)

                _CLIENT_INFO_CACHE.clear()
                code_dm, res_dm = await servlet.on_GET(
                    _mk_req({"room_id": "!dm_cls:test"})
                )
                self.assertEqual(code_dm, 200)
                self.assertEqual(res_dm["room_type"], "dm")
                self.assertTrue(res_dm["calls_allowed"])
                self.assertEqual(res_dm["peer_user_id"], "@cls_user:test")
                self.assertEqual(res_dm["recommended_call"], "legacy_call")

                code_grp, res_grp = await servlet.on_GET(
                    _mk_req({"room_id": "!grp1:test"})
                )
                self.assertEqual(code_grp, 200)
                self.assertEqual(res_grp["room_type"], "group")
                self.assertFalse(res_grp["calls_allowed"])
                self.assertEqual(res_grp["recommended_call"], "disabled")

                # Unprivileged outsider spoofing X-STAFF-Client querying a room they are not in -> 403
                hs.get_auth = lambda: SimpleNamespace(
                    get_user_by_req=AsyncMock(
                        return_value=SimpleNamespace(
                            user=SimpleNamespace(
                                to_string=lambda: "@outsider:test"
                            )
                        )
                    )
                )
                with self.assertRaises(SynapseError) as ctx403:
                    await servlet.on_GET(_mk_req({"room_id": "!dm_cls:test"}))
                self.assertEqual(ctx403.exception.code, 403)

                # Non-staff user spoofing X-STAFF-Client who ONLY shares a group room (!grp1:test)
                # with @cls_user:test MUST NOT be allowed to query ?user_id=@cls_user:test -> 403!
                hs.get_auth = lambda: SimpleNamespace(
                    get_user_by_req=AsyncMock(
                        return_value=SimpleNamespace(
                            user=SimpleNamespace(
                                to_string=lambda: "@amzadr:test"
                            )
                        )
                    )
                )
                with self.assertRaises(SynapseError) as ctx_grp_peer:
                    await servlet.on_GET(
                        _mk_req({"user_id": "@cls_user:test"})
                    )
                self.assertEqual(ctx_grp_peer.exception.code, 403)
            finally:
                rest_client_type.is_group_room = orig_is_group
        finally:
            mem_conn.close()

    async def test_group_call_blocker_blocks_all_group_calls_and_allows_1to1_dms(
        self,
    ) -> None:
        from synapse.staff_module import group_call_blocker
        from synapse.staff_module.group_call_blocker import (
            GROUP_CALL_LOCKED_POWER_EVENTS,
            GROUP_CALL_LOCK_LEVEL,
            GroupCallBlocker,
            is_new_room_config_group,
        )

        # 1. Room creation config classification (1-1 DM vs Group)
        self.assertFalse(
            is_new_room_config_group(
                {"is_direct": True, "invite": ["@peer:test"]}
            )
        )
        self.assertTrue(
            is_new_room_config_group(
                {
                    "is_direct": True,
                    "invite": ["@p1:test", "@p2:test"],
                }
            )
        )
        self.assertTrue(
            is_new_room_config_group(
                {"name": "TEST CLASIC", "invite": ["@peer:test"]}
            )
        )
        self.assertTrue(is_new_room_config_group({"preset": "public_chat"}))
        self.assertTrue(is_new_room_config_group({}))

        state_by_room: dict[tuple[str, str, str], Any] = {
            ("!grp:test", "m.room.create", ""): _fake_event(
                "$cr_g",
                "m.room.create",
                "@admin:test",
                {"creator": "@admin:test", "room_version": "10"},
                state_key="",
                room_id="!grp:test",
            ),
            ("!grp:test", "m.room.power_levels", ""): _fake_event(
                "$pl_g0",
                "m.room.power_levels",
                "@admin:test",
                {
                    "users": {"@admin:test": 100, "@member:test": 11},
                    "users_default": 0,
                    "events": {
                        "m.room.name": 50,
                        "org.matrix.msc3401.call.member": 0,
                    },
                    "state_default": 50,
                },
                state_key="",
                room_id="!grp:test",
            ),
            ("!grp:test", "im.vector.modular.widgets", "jitsi_1"): _fake_event(
                "$w_jitsi",
                "im.vector.modular.widgets",
                "@admin:test",
                {"type": "jitsi", "url": "https://jitsi.example/room"},
                state_key="jitsi_1",
                room_id="!grp:test",
            ),
        }

        forged_events: list[dict] = []

        async def _fake_send_event_as(
            _hs, sender, room_id, event_type, content, state_key=None, ratelimit=False
        ):
            ev = _fake_event(
                f"$f_{len(forged_events) + 1}",
                event_type,
                sender,
                content,
                state_key=state_key,
                room_id=room_id,
            )
            forged_events.append(
                {
                    "sender": sender,
                    "room_id": room_id,
                    "type": event_type,
                    "state_key": state_key,
                    "content": content,
                }
            )
            if state_key is not None:
                state_by_room[(room_id, event_type, state_key)] = ev
            return ev

        hs = SimpleNamespace(
            get_datastores=lambda: SimpleNamespace(
                main=SimpleNamespace(
                    get_users_in_room=AsyncMock(
                        side_effect=lambda rid: (
                            {"@admin:test", "@member:test", "@m2:test"}
                            if rid == "!grp:test"
                            else {"@admin:test", "@peer:test"}
                        )
                    )
                )
            ),
            get_storage_controllers=lambda: SimpleNamespace(
                state=SimpleNamespace(
                    get_current_state_event=AsyncMock(
                        side_effect=lambda rid, et, sk: state_by_room.get(
                            (rid, et, sk)
                        )
                    ),
                    get_current_state=AsyncMock(
                        side_effect=lambda rid, _flt=None: {
                            (et, sk): ev
                            for (r, et, sk), ev in state_by_room.items()
                            if r == rid
                        }
                    ),
                )
            ),
        )
        blocker = GroupCallBlocker(hs, SimpleNamespace())

        # 2. on_create_room overrides Element Web's call.member=0 in group creation
        #    to 150 while preserving other event keys, and leaves 1-1 DM untouched
        grp_cfg = {
            "name": "New Group",
            "power_level_content_override": {
                "events": {
                    "m.room.name": 50,
                    "org.matrix.msc3401.call.member": 0,
                }
            },
            "initial_state": [
                {
                    "type": "im.vector.modular.widgets",
                    "state_key": "j1",
                    "content": {"type": "jitsi", "url": "https://jitsi"},
                },
                {
                    "type": "m.room.topic",
                    "state_key": "",
                    "content": {"topic": "Welcome"},
                },
            ],
        }
        await blocker.on_create_room("@admin:test", grp_cfg)
        self.assertEqual(
            grp_cfg["power_level_content_override"]["events"]["m.room.name"],
            50,
        )
        for k in GROUP_CALL_LOCKED_POWER_EVENTS:
            self.assertEqual(
                grp_cfg["power_level_content_override"]["events"][k],
                GROUP_CALL_LOCK_LEVEL,
            )
        self.assertEqual(len(grp_cfg["initial_state"]), 1)
        self.assertEqual(grp_cfg["initial_state"][0]["type"], "m.room.topic")

        dm_cfg = {
            "is_direct": True,
            "invite": ["@peer:test"],
            "power_level_content_override": {
                "events": {"org.matrix.msc3401.call.member": 0}
            },
        }
        await blocker.on_create_room("@admin:test", dm_cfg)
        self.assertEqual(
            dm_cfg["power_level_content_override"]["events"][
                "org.matrix.msc3401.call.member"
            ],
            0,
        )
        self.assertTrue(dm_cfg["creation_content"]["is_direct"])

        # 3. Backfill / enforce_group_call_power_levels + check_event_allowed
        orig_is_grp = group_call_blocker.is_group_room
        orig_send = group_call_blocker.send_event_as
        group_call_blocker.is_group_room = AsyncMock(
            side_effect=lambda _hs, rid: rid == "!grp:test"
        )
        group_call_blocker.send_event_as = _fake_send_event_as
        try:
            # DM room is skipped untouched
            st_dm, _ = await blocker.enforce_group_call_power_levels("!dm:test")
            self.assertEqual(st_dm, "not_group")

            # Existing group room cleans stuck Jitsi widget and raises 5 call keys to 150
            st_grp, cleaned = await blocker.enforce_group_call_power_levels(
                "!grp:test"
            )
            self.assertEqual(st_grp, "locked")
            self.assertEqual(cleaned, 1)
            locked_pl = state_by_room[
                ("!grp:test", "m.room.power_levels", "")
            ].content
            for k in GROUP_CALL_LOCKED_POWER_EVENTS:
                self.assertEqual(
                    locked_pl["events"][k], GROUP_CALL_LOCK_LEVEL
                )
            # Second pass is an idempotent noop
            st_grp2, cleaned2 = await blocker.enforce_group_call_power_levels(
                "!grp:test"
            )
            self.assertEqual(st_grp2, "noop")
            self.assertEqual(cleaned2, 0)

            # In group room: MatrixRTC, ring notification, Legacy VoIP invite, and Jitsi widget are ALL rejected (even from PL=100 admin)
            for bad_ev in (
                _fake_event(
                    "$c1",
                    "org.matrix.msc3401.call.member",
                    "@admin:test",
                    {"application": "m.call"},
                    state_key="_@admin:test_DEV_m.call",
                    room_id="!grp:test",
                ),
                _fake_event(
                    "$c2",
                    "org.matrix.msc4075.rtc.notification",
                    "@admin:test",
                    {"notification_type": "ring"},
                    room_id="!grp:test",
                ),
                _fake_event(
                    "$c3",
                    "m.call.invite",
                    "@admin:test",
                    {"call_id": "123"},
                    room_id="!grp:test",
                ),
                _fake_event(
                    "$c4",
                    "im.vector.modular.widgets",
                    "@admin:test",
                    {"type": "jitsi", "url": "https://jitsi"},
                    state_key="w1",
                    room_id="!grp:test",
                ),
            ):
                ok, _ = await blocker.check_event_allowed(bad_ev)
                self.assertFalse(ok)

            # In group room: custom link widgets (m.custom), empty call state cleanup, and normal messages ARE allowed
            for good_grp_ev in (
                _fake_event(
                    "$g1",
                    "im.vector.modular.widgets",
                    "@admin:test",
                    {"type": "m.custom", "url": "https://link1.example"},
                    state_key="w_custom",
                    room_id="!grp:test",
                ),
                _fake_event(
                    "$g2",
                    "org.matrix.msc3401.call.member",
                    "@admin:test",
                    {},
                    state_key="_@admin:test_DEV_m.call",
                    room_id="!grp:test",
                ),
                _fake_event(
                    "$g3",
                    "m.room.message",
                    "@member:test",
                    {"msgtype": "m.text", "body": "hello group"},
                    room_id="!grp:test",
                ),
            ):
                ok, _ = await blocker.check_event_allowed(good_grp_ev)
                self.assertTrue(ok)

            # In 1-1 DM: both MatrixRTC and Legacy VoIP calls ARE allowed 100%
            for dm_call_ev in (
                _fake_event(
                    "$d1",
                    "org.matrix.msc3401.call.member",
                    "@peer:test",
                    {"application": "m.call"},
                    state_key="_@peer:test_DEV_m.call",
                    room_id="!dm:test",
                ),
                _fake_event(
                    "$d2",
                    "m.call.invite",
                    "@peer:test",
                    {"call_id": "dm123"},
                    room_id="!dm:test",
                ),
            ):
                ok, _ = await blocker.check_event_allowed(dm_call_ev)
                self.assertTrue(ok)

            # Attempt to unlock group call PL back below 150 -> rejected!
            unlock_attempt = _fake_event(
                "$pl_unlock",
                "m.room.power_levels",
                "@admin:test",
                {
                    "users": {"@admin:test": 100, "@member:test": 50},
                    "events": {"org.matrix.msc3401.call.member": 0},
                },
                state_key="",
                room_id="!grp:test",
            )
            ok_unlock, _ = await blocker.check_event_allowed(unlock_attempt)
            self.assertFalse(ok_unlock)

            # Mis-locked 1-1 DM room (`!dm:test`) with 150 call keys is unlocked back to 0!
            state_by_room[("!dm:test", "m.room.power_levels", "")] = _fake_event(
                "$dm_pl_bad",
                "m.room.power_levels",
                "@admin:test",
                {
                    "users": {"@admin:test": 100, "@peer:test": 100},
                    "events": {k: 150 for k in GROUP_CALL_LOCKED_POWER_EVENTS},
                },
                state_key="",
                room_id="!dm:test",
            )
            dm_unlock_res = await blocker.unlock_dm_call_power_levels("!dm:test")
            self.assertEqual(dm_unlock_res, "unlocked")
            healed_dm_pl = state_by_room[
                ("!dm:test", "m.room.power_levels", "")
            ].content
            for k in GROUP_CALL_LOCKED_POWER_EVENTS:
                self.assertEqual(healed_dm_pl["events"][k], 0)
        finally:
            group_call_blocker.is_group_room = orig_is_grp
            group_call_blocker.send_event_as = orig_send


class NaturalMaskingAndVietnameseSsoProfileTestCase(IsolatedAsyncioTestCase):
    def tearDown(self) -> None:
        from synapse.staff_filter import clear_mask_caches_for_test

        clear_mask_caches_for_test()

    def test_natural_digit_and_word_masking_collision_safety_and_keep_fullname(
        self,
    ) -> None:
        import unicodedata
        from synapse.staff_filter import (
            _MEANINGFUL_MASK_WORDS,
            _UNMASK_LOCALPART_MAP,
            _get_legacy_mask_suffix,
            clear_mask_caches_for_test,
            get_mask_suffix,
            mask_event_dict_for_non_staff,
            mask_user_id,
            register_known_real_localparts,
            unmask_user_id,
        )

        clear_mask_caches_for_test()

        # 1. Trailing digits -> appends 3 digits and statelessly unmasks across workers
        for num_u in (
            "@test001:xchat247.com",
            "@hoang1996:xchat247.com",
            "@0912345678:xchat247.com",
            "@user_8_:xchat247.com",
        ):
            lp = num_u[1:].split(":", 1)[0]
            sfx = get_mask_suffix(lp)
            self.assertEqual(len(sfx), 3, f"{lp} -> {sfx}")
            self.assertTrue(sfx.isdigit(), f"{lp} -> {sfx}")
            masked = mask_user_id(num_u)
            _UNMASK_LOCALPART_MAP.clear()  # Simulate different worker with cold RAM map
            self.assertEqual(unmask_user_id(masked), num_u)

        # 2. Trailing letters -> appends 3-4 letter meaningful word and statelessly unmasks
        for word_u in (
            "@nguyenkhang:xchat247.com",
            "@yukoxtest:xchat247.com",
            "@vietquang:xchat247.com",
            "@lelan_:xchat247.com",
        ):
            lp = word_u[1:].split(":", 1)[0]
            sfx = get_mask_suffix(lp)
            self.assertIn(len(sfx), (3, 4), f"{lp} -> {sfx}")
            self.assertIn(sfx, _MEANINGFUL_MASK_WORDS)
            masked = mask_user_id(word_u)
            _UNMASK_LOCALPART_MAP.clear()  # Simulate different worker with cold RAM map
            self.assertEqual(unmask_user_id(masked), word_u)

        # 3. Collision protection: if default masked output happens to match an existing
        #    real registered user, mask automatically picks next non-colliding suffix AND
        #    unmask_user_id NEVER corrupts the real registered user!
        clear_mask_caches_for_test()
        first_sfx = get_mask_suffix("hung")
        colliding_real_lp = f"hung{first_sfx}"
        register_known_real_localparts(["hung", colliding_real_lp, "yukobulon"])

        new_sfx = get_mask_suffix("hung")
        self.assertNotEqual(new_sfx, first_sfx)
        self.assertNotEqual(f"hung{new_sfx}", colliding_real_lp)
        # Real user @hung<first_sfx> stays 100% untouched by unmask_user_id!
        self.assertEqual(
            unmask_user_id(f"@{colliding_real_lp}:xchat247.com"),
            f"@{colliding_real_lp}:xchat247.com",
        )
        # Masked @hung<new_sfx> unmasks cleanly back to @hung
        _UNMASK_LOCALPART_MAP.clear()
        self.assertEqual(
            unmask_user_id(f"@hung{new_sfx}:xchat247.com"),
            "@hung:xchat247.com",
        )

        # 3b. Cross-worker newly-registered-user unmask: even on a worker whose
        #     _KNOWN_REAL_LOCALPARTS was primed at boot BEFORE @minhkhang / @khach2026
        #     registered on synapse-main, unmask_user_id immediately decodes their masks!
        masked_new_word = mask_user_id("@minhkhang:xchat247.com")
        masked_new_digit = mask_user_id("@khach2026:xchat247.com")
        _UNMASK_LOCALPART_MAP.clear()  # Cold worker B that hasn't refreshed _KNOWN_REAL_LOCALPARTS yet
        self.assertEqual(
            unmask_user_id(masked_new_word), "@minhkhang:xchat247.com"
        )
        self.assertEqual(
            unmask_user_id(masked_new_digit), "@khach2026:xchat247.com"
        )

        # 4. Backward compatibility for pre-upgrade 4-char masked MXIDs cached on mobile
        legacy_masked = (
            f"@yukobulon{_get_legacy_mask_suffix('yukobulon')}:xchat247.com"
        )
        self.assertEqual(
            unmask_user_id(legacy_masked), "@yukobulon:xchat247.com"
        )

        # 5. Full name displayname ("Nguyễn Văn Nam") is NOT hidden in group rooms (only @username is masked)
        member_ev = {
            "type": "m.room.member",
            "sender": "@hung:xchat247.com",
            "state_key": "@hung:xchat247.com",
            "content": {
                "membership": "join",
                "displayname": unicodedata.normalize("NFC", "Nguyễn Văn Nam"),
            },
        }
        mask_event_dict_for_non_staff(
            member_ev,
            "@viewer:xchat247.com",
            False,
            SimpleNamespace(is_staff_user=lambda _u: False),
            {"@hung:xchat247.com": 0},
        )
        self.assertEqual(member_ev["content"]["displayname"], "Nguyễn Văn Nam")
        self.assertEqual(
            member_ev["sender"], mask_user_id("@hung:xchat247.com")
        )

    async def test_vietnamese_fullname_phone_validation_and_unique_phone_store(
        self,
    ) -> None:
        import sqlite3
        import unicodedata
        from synapse.staff_module.rest_oauth_bridge import (
            validate_vietnamese_full_name,
            validate_vietnamese_phone,
        )
        from synapse.staff_module.store import StaffStore

        # 1. Full name validation (>= 2 words, NFC + NFD Vietnamese diacritics, no digits/symbols)
        for valid_raw, expected_norm in (
            ("  Nguyễn   Bảo   Khang ", "Nguyễn Bảo Khang"),
            (
                unicodedata.normalize("NFD", "Đặng Thị Thuỳ Trang"),
                "Đặng Thị Thuỳ Trang",
            ),
            ("Lê An", "Lê An"),
            ("H'Hen Niê", "H'Hen Niê"),
        ):
            norm, err = validate_vietnamese_full_name(valid_raw)
            self.assertIsNone(err, f"Unexpected error for {valid_raw!r}: {err}")
            self.assertEqual(norm, expected_norm)

        for invalid_name in (
            "",
            "   ",
            "Khang",
            "NguyễnBảoKhang",
            "Nguyễn Khang 123",
            "Nguyễn @Khang",
            "A B",
        ):
            norm, err = validate_vietnamese_full_name(invalid_name)
            self.assertIsNone(norm, f"Should reject {invalid_name!r}")
            self.assertIsNotNone(err)

        # 2. Vietnamese mobile phone validation & normalization
        for valid_ph, expected_ph in (
            ("0912345678", "0912345678"),
            ("0912 345 678", "0912345678"),
            ("+84 912-345-678", "0912345678"),
            ("84356789012", "0356789012"),
            ("0559123456", "0559123456"),
            ("0798123456", "0798123456"),
            ("0868123456", "0868123456"),
        ):
            norm_p, err_p = validate_vietnamese_phone(valid_ph)
            self.assertIsNone(
                err_p, f"Unexpected error for {valid_ph!r}: {err_p}"
            )
            self.assertEqual(norm_p, expected_ph)

        for bad_ph in (
            "",
            "091234567",       # 9 digits
            "09123456789",     # 11 digits
            "01681234567",     # old 11-digit prefix
            "02438223344",     # landline 02x
            "0951234567",      # retired 095 prefix
            "0412345678",      # non-mobile 04x
            "0000000000",
            "+14155552671",    # non-VN country code
        ):
            norm_p, err_p = validate_vietnamese_phone(bad_ph)
            self.assertIsNone(norm_p, f"Should reject phone {bad_ph!r}")
            self.assertIsNotNone(err_p)

        # 3. Unique phone number enforcement + automatic release when old owner is deactivated
        mem_conn = sqlite3.connect(":memory:")
        mem_conn.executescript(
            """
            CREATE TABLE users (
                name TEXT PRIMARY KEY,
                deactivated INTEGER NOT NULL DEFAULT 0
            );
            INSERT INTO users VALUES ('@u1:test', 0), ('@u2:test', 0);
            """
        )
        mem_conn.commit()

        class _SqlitePool:
            async def runInteraction(self, _desc, fn):
                c = mem_conn.cursor()
                try:
                    res = fn(c)
                    mem_conn.commit()
                    return res
                except Exception:
                    mem_conn.rollback()
                    raise

        hs = SimpleNamespace(
            config=SimpleNamespace(
                worker=SimpleNamespace(run_background_tasks=False)
            ),
            get_datastores=lambda: SimpleNamespace(
                main=SimpleNamespace(db_pool=_SqlitePool())
            ),
        )
        store = StaffStore(hs)
        try:
            self.assertFalse(await store.is_phone_number_taken("0912345678"))
            self.assertTrue(
                await store.user_profile_register_atomic(
                    "@u1:test", "Nguyễn Văn Một", "0912345678"
                )
            )
            self.assertTrue(await store.is_phone_number_taken("0912345678"))

            # Duplicate phone number for a different active account -> rejected!
            self.assertFalse(
                await store.user_profile_register_atomic(
                    "@u2:test", "Trần Thị Hai", "0912345678"
                )
            )

            # Once @u1:test is deactivated by admin, phone 0912345678 is released for @u2:test!
            mem_conn.execute(
                "UPDATE users SET deactivated = 1 WHERE name = '@u1:test'"
            )
            mem_conn.commit()
            self.assertFalse(await store.is_phone_number_taken("0912345678"))
            self.assertTrue(
                await store.user_profile_register_atomic(
                    "@u2:test", "Trần Thị Hai", "0912345678"
                )
            )
        finally:
            mem_conn.close()

    async def test_563_member_group_room_returns_all_members_masked_and_passes_android_half_guard(
        self,
    ) -> None:
        from types import MappingProxyType
        from synapse.staff_filter import (
            get_visible_member_ids,
            mask_event_dict_for_non_staff,
            unmask_user_id,
        )

        owner = "@amazontechnologycompany:xchat247.com"
        pl11_users = [f"@staffmod{i:03d}:xchat247.com" for i in range(173)]
        viewer = "@nguyenmanhthang:xchat247.com"
        regular_users = [viewer] + [
            f"@customer{i:03d}:xchat247.com" if i % 2 == 0 else f"@khachhang{i}amz:xchat247.com"
            for i in range(1, 389)
        ]
        all_joined = [owner] + pl11_users + regular_users
        self.assertEqual(len(all_joined), 563)

        pl_map = {owner: 100, **{u: 11 for u in pl11_users}}
        hs_stub = SimpleNamespace(
            config=SimpleNamespace(staff=SimpleNamespace(staff_enabled=True)),
            _staff_store=SimpleNamespace(is_staff_user=lambda _u: False),
        )

        visible = await get_visible_member_ids(
            hs_stub, "!gRARUaoukzcpNbHIwb:xchat247.com", viewer, all_joined
        )
        self.assertIsNone(visible)

        immutable_prev = MappingProxyType(
            {"membership": "join", "displayname": "khachhang1amz"}
        )
        chunk = []
        for uid in all_joined:
            ev = {
                "type": "m.room.member",
                "sender": uid,
                "state_key": uid,
                "content": {
                    "membership": "join",
                    "displayname": "Nguyễn Bảo Khang" if uid.endswith("1amz:xchat247.com") else "Khách Hàng",
                },
                "unsigned": {},
            }
            if uid == "@khachhang1amz:xchat247.com":
                ev["unsigned"]["prev_content"] = immutable_prev
                ev["prev_content"] = immutable_prev
            chunk.append(ev)

        for ev in chunk:
            mask_event_dict_for_non_staff(
                ev, viewer, False, hs_stub._staff_store, pl_map
            )

        # Element X Android RoomMemberListPresenter.kt:100 guard:
        # joined.size < roomInfo.joinedMembersCount / 2 MUST be False!
        self.assertEqual(len(chunk), 563)
        self.assertFalse(len(chunk) < 563 // 2)

        returned_state_keys = [ev["state_key"] for ev in chunk]
        # Owner (PL=100), all 173 PL=11 members, and viewer (self) remain unmasked
        self.assertIn(owner, returned_state_keys)
        self.assertIn(viewer, returned_state_keys)
        for u in pl11_users:
            self.assertIn(u, returned_state_keys)

        # All other 388 PL=0 regular members are masked and round-trip cleanly
        for u in regular_users:
            if u == viewer:
                continue
            self.assertNotIn(u, returned_state_keys)
        self.assertEqual({unmask_user_id(sk) for sk in returned_state_keys}, set(all_joined))

        # Real full name displayname is preserved, while prev_content raw localpart is masked without mutating immutable_prev
        kh1_ev = next(
            ev for ev in chunk if unmask_user_id(ev["state_key"]) == "@khachhang1amz:xchat247.com"
        )
        self.assertEqual(kh1_ev["content"]["displayname"], "Nguyễn Bảo Khang")
        self.assertNotEqual(kh1_ev["unsigned"]["prev_content"]["displayname"], "khachhang1amz")
        self.assertEqual(immutable_prev["displayname"], "khachhang1amz")

    async def test_element_web_forced_sso_isolates_browsers_and_preserves_classic_staff_elementx(
        self,
    ) -> None:
        from synapse.staff_filter import should_force_web_sso_request
        from synapse.staff_module.rest_oauth_bridge import (
            StaffWebSsoRedirectServlet,
            append_login_token_to_redirect_url,
            is_trusted_web_sso_redirect_url,
            mint_oauth_challenge_token,
            validate_web_sso_redirect_url,
        )

        hs_cfg = SimpleNamespace(
            hostname="xchat247.com",
            get_clock=lambda: SimpleNamespace(time_msec=lambda: 100_000),
            config=SimpleNamespace(
                server=SimpleNamespace(public_baseurl="https://xchat247.com/"),
                key=SimpleNamespace(form_secret="web_sso_unit_secret_987654321"),
                registration=SimpleNamespace(enable_registration=True),
                captcha=SimpleNamespace(
                    enable_registration_captcha=False,
                    recaptcha_public_key="",
                    recaptcha_private_key="",
                ),
                worker=SimpleNamespace(worker_app="synapse.app.generic_worker"),
                staff=SimpleNamespace(
                    staff_enabled=True,
                    staff_force_web_sso=True,
                    staff_header_name="X-STAFF-Client",
                    staff_header_value="1",
                    staff_console_origins=["https://svchat3.domainchung.com"],
                    staff_web_sso_trusted_origins=[],
                ),
            ),
        )

        def _req(headers: dict[str, str]):
            low = {k.lower().encode("latin1"): v.encode("latin1") for k, v in headers.items()}

            def _get_hdr(name):
                key = name.lower() if isinstance(name, bytes) else str(name).lower().encode("latin1")
                return low.get(key)

            return SimpleNamespace(getHeader=_get_hdr, getClientIP=lambda: "203.0.113.10")

        # 1. Regular Element Web (PC & Mobile browsers) and stock unpatched Element Desktop -> FORCED SSO (True)
        self.assertTrue(
            should_force_web_sso_request(
                _req(
                    {
                        "Origin": "https://app.element.io",
                        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/142.0.0.0 Safari/537.36",
                    }
                ),
                hs_cfg,
            )
        )
        self.assertTrue(
            should_force_web_sso_request(
                _req(
                    {
                        "Origin": "https://app.element.io",
                        "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) Mobile/15E148 Safari/604.1",
                    }
                ),
                hs_cfg,
            )
        )
        self.assertTrue(
            should_force_web_sso_request(
                _req(
                    {
                        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) element-desktop Chrome/136.0.0.0 Electron/36.2.0 Safari/537.36",
                    }
                ),
                hs_cfg,
            )
        )

        # 2. Staff PC (`X-STAFF-Client: 1`), Console (`svchat3.domainchung.com`), Element Classic Mobile, Element X Mobile, CLI -> EXEMPT (False)
        self.assertFalse(
            should_force_web_sso_request(
                _req(
                    {
                        "X-STAFF-Client": "1",
                        "Origin": "vector://vector",
                        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) element-desktop-hihi/1.12.6 Electron/39.2.6",
                    }
                ),
                hs_cfg,
            )
        )
        self.assertFalse(
            should_force_web_sso_request(
                _req(
                    {
                        "Origin": "https://svchat3.domainchung.com",
                        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/142.0.0.0 Safari/537.36",
                    }
                ),
                hs_cfg,
            )
        )
        self.assertFalse(
            should_force_web_sso_request(
                _req(
                    {
                        "User-Agent": "Element Classic/1.6.68 (samsung SM-S947B; Android 17; MatrixAndroidSdk2 1.6.68)",
                    }
                ),
                hs_cfg,
            )
        )
        self.assertFalse(
            should_force_web_sso_request(
                _req(
                    {
                        "User-Agent": "Element Classic/1.11.42 (iPhone 14 Pro Max; iOS 26.5; Scale/1.00)",
                    }
                ),
                hs_cfg,
            )
        )
        self.assertFalse(
            should_force_web_sso_request(
                _req(
                    {
                        "User-Agent": "Element X/26.12.3 (iPhone 15 Pro Max; iOS 26.2.0; Scale/1.00)",
                    }
                ),
                hs_cfg,
            )
        )
        self.assertFalse(
            should_force_web_sso_request(_req({"User-Agent": "curl/7.81.0"}), hs_cfg)
        )

        # 2b. AuthMetadataServlet & AuthIssuerServlet MUST return 404 M_UNRECOGNIZED
        #     (NOT M_NOT_FOUND, which triggers Element Web AutoDiscoveryUtils "Your Element is misconfigured")
        from synapse.api.errors import Codes, SynapseError
        from synapse.rest.client.auth_metadata import (
            AuthIssuerServlet,
            AuthMetadataServlet,
        )

        hs_meta = SimpleNamespace(
            hostname="xchat247.com",
            get_auth=lambda: None,
            get_clock=lambda: SimpleNamespace(time_msec=lambda: 100_000),
            config=SimpleNamespace(
                mas=SimpleNamespace(enabled=False),
                experimental=SimpleNamespace(
                    msc3861=SimpleNamespace(enabled=False)
                ),
                server=SimpleNamespace(public_baseurl="https://xchat247.com/"),
                key=SimpleNamespace(form_secret="web_sso_unit_secret_987654321"),
                staff=SimpleNamespace(
                    staff_enabled=True,
                    staff_elementx_oauth_bridge=True,
                    staff_elementx_oauth_authorize_url="https://storage.googleapis.com/serving-webs/auth.html",
                    staff_elementx_oauth_account_url="https://storage.googleapis.com/serving-webs/auth.html?view=account",
                ),
            ),
        )
        web_probe = _req(
            {
                "Origin": "https://app.element.io",
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/159.0.0.0 Safari/537.36",
            }
        )
        web_probe.setHeader = lambda *a: None
        for srv in (AuthMetadataServlet(hs_meta), AuthIssuerServlet(hs_meta)):
            with self.assertRaises(SynapseError) as cm:
                await srv.on_GET(web_probe)
            self.assertEqual(cm.exception.code, 404)
            self.assertEqual(cm.exception.errcode, Codes.UNRECOGNIZED)

        elx_probe = _req(
            {
                "User-Agent": "Element X/26.12.3 (iPhone 15 Pro Max; iOS 26.2.0; Scale/1.00)",
            }
        )
        elx_probe.setHeader = lambda *a: None
        st_elx, body_elx = await AuthMetadataServlet(hs_meta).on_GET(elx_probe)
        self.assertEqual(st_elx, 200)
        self.assertIn("elx_k=", body_elx["authorization_endpoint"])

        # 3. Redirect URL validation & query insertion BEFORE #fragment
        self.assertEqual(
            validate_web_sso_redirect_url("https://app.element.io/#/room/!abc:xchat247.com"),
            "https://app.element.io/#/room/!abc:xchat247.com",
        )
        self.assertEqual(
            validate_web_sso_redirect_url("http://127.0.0.1:49215/"),
            "http://127.0.0.1:49215/",
        )
        for bad_redir in (
            "",
            "javascript:alert(1)",
            "http://evil.example.com/cb",
            "https://user@app.element.io/",
            "https://app.element.io/\\evil",
        ):
            self.assertIsNone(validate_web_sso_redirect_url(bad_redir))

        self.assertTrue(is_trusted_web_sso_redirect_url("https://app.element.io/#/", hs_cfg))
        self.assertTrue(is_trusted_web_sso_redirect_url("http://localhost:8080/#/", hs_cfg))
        self.assertFalse(
            is_trusted_web_sso_redirect_url("https://unknown-thirdparty.example/#/", hs_cfg)
        )
        self.assertEqual(
            append_login_token_to_redirect_url(
                "https://app.element.io/#/room/!abc:xchat247.com", "syt_tok_123"
            ),
            "https://app.element.io/?loginToken=syt_tok_123#/room/!abc:xchat247.com",
        )

        # 4. End-to-end StaffWebSsoRedirectServlet GET + POST registration & login
        taken_phones = {"0988111222"}
        registered_users: list[tuple[str, str]] = []
        profiles_saved: dict[str, tuple[str, str]] = {}

        async def _reg_user(localpart, password_hash=None, default_display_name=None):
            uid = f"@{localpart}:xchat247.com"
            registered_users.append((uid, default_display_name))
            return uid

        async def _prof_atomic(user_id, full_name, phone_number):
            if phone_number in taken_phones:
                return False
            taken_phones.add(phone_number)
            profiles_saved[user_id] = (full_name, phone_number)
            return True

        hs_cfg._staff_store = SimpleNamespace(
            is_phone_number_taken=AsyncMock(side_effect=lambda ph: ph in taken_phones),
            user_profile_register_atomic=AsyncMock(side_effect=_prof_atomic),
        )
        hs_cfg.get_registration_ratelimiter = lambda: SimpleNamespace(
            ratelimit=AsyncMock(return_value=None)
        )
        hs_cfg.get_auth_handler = lambda: SimpleNamespace(
            hash=AsyncMock(return_value="hashed_pw"),
            validate_login=AsyncMock(return_value=("@existing:xchat247.com", None)),
            create_login_token_for_user_id=AsyncMock(return_value="syt_login_tok_999"),
        )
        hs_cfg.get_registration_handler = lambda: SimpleNamespace(
            check_username=AsyncMock(return_value=True),
            register_user=AsyncMock(side_effect=_reg_user),
        )
        hs_cfg.get_datastores = lambda: SimpleNamespace(
            main=SimpleNamespace(
                get_user_deactivated_status=AsyncMock(return_value=False),
                get_user_locked_status=AsyncMock(return_value=False),
            )
        )

        import synapse.staff_module.rest_oauth_bridge as bridge_mod

        captured_html: list[tuple[int, str]] = []
        captured_redirects: list[tuple[int, bytes]] = []
        orig_html = bridge_mod.respond_with_html
        orig_redir = bridge_mod.respond_with_redirect
        bridge_mod.respond_with_html = lambda _r, code, html_body: captured_html.append(
            (code, html_body)
        )
        bridge_mod.respond_with_redirect = (
            lambda _r, url_b, statusCode=302: captured_redirects.append(
                (statusCode, url_b)
            )
        )
        try:
            servlet = StaffWebSsoRedirectServlet(hs_cfg)

            def _form_req(args_map: dict[str, str]):
                return SimpleNamespace(
                    args={k.encode("utf-8"): [v.encode("utf-8")] for k, v in args_map.items()},
                    setHeader=lambda *a: None,
                    getHeader=lambda *a: None,
                    getClientIP=lambda: "198.51.100.77",
                )

            # GET register mode via MSC3824 action param
            await servlet.on_GET(
                _form_req(
                    {
                        "redirectUrl": "https://app.element.io/#/",
                        "org.matrix.msc3824.action": "register",
                    }
                )
            )
            self.assertEqual(len(captured_html), 1)
            self.assertIn('action="/_matrix/client/v3/login/sso/redirect"', captured_html[0][1])
            self.assertIn('name="full_name"', captured_html[0][1])
            self.assertIn('name="phone"', captured_html[0][1])

            # POST register with duplicate phone -> rejected cleanly with Vietnamese error
            chal_dup = mint_oauth_challenge_token(
                hs_cfg,
                client_id="web_sso",
                redirect_uri="https://app.element.io/#/",
                code_challenge="web_sso",
                mode="register",
                now_ms=95_000,
            )
            captured_html.clear()
            await servlet.on_POST(
                _form_req(
                    {
                        "redirectUrl": "https://app.element.io/#/",
                        "action": "register",
                        "form_mode": "register",
                        "challenge_token": chal_dup,
                        "full_name": "Trần Minh Quân",
                        "phone": "0988111222",
                        "username": "minhquanweb",
                        "password": "Password123!",
                        "password_confirm": "Password123!",
                    }
                )
            )
            self.assertEqual(len(captured_redirects), 0)
            self.assertEqual(len(captured_html), 1)
            self.assertIn("Số điện thoại đã được sử dụng.", captured_html[0][1])

            # POST register with unique phone -> creates account + profile + 303 redirect with loginToken
            chal_ok = mint_oauth_challenge_token(
                hs_cfg,
                client_id="web_sso",
                redirect_uri="https://app.element.io/#/",
                code_challenge="web_sso",
                mode="register",
                now_ms=95_000,
            )
            await servlet.on_POST(
                _form_req(
                    {
                        "redirectUrl": "https://app.element.io/#/",
                        "action": "register",
                        "form_mode": "register",
                        "challenge_token": chal_ok,
                        "full_name": "Trần Minh Quân",
                        "phone": "0912999888",
                        "username": "minhquanweb",
                        "password": "Password123!",
                        "password_confirm": "Password123!",
                    }
                )
            )
            self.assertEqual(
                registered_users, [("@minhquanweb:xchat247.com", "Trần Minh Quân")]
            )
            self.assertEqual(
                profiles_saved["@minhquanweb:xchat247.com"],
                ("Trần Minh Quân", "0912999888"),
            )
            self.assertEqual(
                captured_redirects[-1],
                (
                    303,
                    b"https://app.element.io/?loginToken=syt_login_tok_999#/",
                ),
            )

            # 5. External Google Bucket mode: /login/sso/redirect issues 302 to auth.html?view=websso&elx_web=...,
            #    and OAuthWebSsoServlet enforces single-open burn + Full Name + Unique Phone -> loginToken JSON!
            from urllib.parse import parse_qs, urlsplit
            from synapse.staff_module.rest_oauth_bridge import OAuthWebSsoServlet

            hs_cfg.config.staff.staff_elementx_oauth_authorize_url = (
                "https://storage.googleapis.com/serving-webs/auth.html"
            )
            captured_redirects.clear()
            await servlet.on_GET(
                _form_req(
                    {
                        "redirectUrl": "https://app.element.io/#/room/!xyz",
                        "org.matrix.msc3824.action": "register",
                    }
                )
            )
            self.assertEqual(len(captured_redirects), 1)
            self.assertEqual(captured_redirects[0][0], 302)
            bucket_url = captured_redirects[0][1].decode("utf-8")
            self.assertTrue(
                bucket_url.startswith(
                    "https://storage.googleapis.com/serving-webs/auth.html?"
                )
            )
            b_qs = {k: v[0] for k, v in parse_qs(urlsplit(bucket_url).query).items()}
            self.assertEqual(b_qs["view"], "websso")
            self.assertEqual(b_qs["action"], "register")
            self.assertEqual(b_qs["redirectUrl"], "https://app.element.io/#/room/!xyz")
            self.assertIn("elx_web", b_qs)

            web_json_srv = OAuthWebSsoServlet(hs_cfg, hs_cfg._staff_store)

            def _bucket_req(args_map: dict[str, str], origin: str = "https://storage.googleapis.com"):
                return SimpleNamespace(
                    args={k.encode("utf-8"): [v.encode("utf-8")] for k, v in args_map.items()},
                    setHeader=lambda *a: None,
                    getHeader=lambda h: (
                        origin.encode("latin1")
                        if (h in (b"Origin", b"origin", "Origin", "origin"))
                        else None
                    ),
                    getClientIP=lambda: "198.51.100.88",
                )

            # 1st boot load succeeds and mints challenge_token
            st_b1, res_b1 = await web_json_srv.on_GET(
                _bucket_req({**b_qs, "format": "json"})
            )
            self.assertEqual(st_b1, 200)
            self.assertTrue(res_b1["ok"])
            self.assertEqual(res_b1["mode"], "register")

            # 2nd boot load (F5 reload / copied link) is burned -> 403 fatal!
            st_b2, res_b2 = await web_json_srv.on_GET(
                _bucket_req({**b_qs, "format": "json"})
            )
            self.assertEqual(st_b2, 403)
            self.assertTrue(res_b2["fatal"])

            # Submit registration > 1.2s later -> returns redirect_uri with loginToken before #fragment
            hs_cfg.get_clock = lambda: SimpleNamespace(time_msec=lambda: 105_000)
            st_post, res_post = await web_json_srv.on_POST(
                _bucket_req(
                    {
                        **b_qs,
                        "format": "json",
                        "form_mode": "register",
                        "challenge_token": res_b1["challenge_token"],
                        "full_name": "Lê Thu Thảo",
                        "phone": "0938777666",
                        "username": "thuthaoweb",
                        "password": "Password123!",
                        "password_confirm": "Password123!",
                    }
                )
            )
            self.assertEqual(st_post, 200)
            self.assertTrue(res_post["ok"])
            self.assertTrue(res_post["trusted_redirect"])
            self.assertEqual(
                res_post["redirect_uri"],
                "https://app.element.io/?loginToken=syt_login_tok_999#/room/!xyz",
            )

            # 6. Dual-domain parallel mode (`xchat247.com` // `matrix.catto.lol`):
            #    Authenticated `X-Worker-Public-Host: matrix.catto.lol` rewrites OAuth2 endpoints
            #    and tags Google Bucket links with `api=catto`, while rejecting unknown spoofed hosts!
            from synapse.staff_module.rest_oauth_bridge import (
                _allowed_cors_origins,
                build_elementx_oauth_metadata,
                is_trusted_web_sso_redirect_url,
                resolve_public_api_tag,
                resolve_public_baseurl,
            )

            self.assertIn("https://matrix.catto.lol", _allowed_cors_origins(hs_cfg))
            self.assertTrue(
                is_trusted_web_sso_redirect_url("https://matrix.catto.lol/#/", hs_cfg)
            )

            catto_elx_req = _req(
                {
                    "User-Agent": "Element X/26.12.3 (iPhone 15 Pro Max; iOS 26.2.0; Scale/1.00)",
                    "X-Worker-Public-Host": "matrix.catto.lol",
                }
            )
            self.assertEqual(
                resolve_public_baseurl(hs_cfg, catto_elx_req),
                "https://matrix.catto.lol",
            )
            self.assertEqual(resolve_public_api_tag(hs_cfg, catto_elx_req), "catto")

            hs_cfg.config.staff.staff_elementx_oauth_account_url = (
                "https://storage.googleapis.com/serving-webs/auth.html?view=account"
            )
            catto_meta = build_elementx_oauth_metadata(hs_cfg, request=catto_elx_req)
            self.assertEqual(catto_meta["issuer"], "https://matrix.catto.lol/oauth2")
            self.assertEqual(
                catto_meta["token_endpoint"], "https://matrix.catto.lol/oauth2/token"
            )
            self.assertEqual(
                catto_meta["registration_endpoint"],
                "https://matrix.catto.lol/oauth2/register",
            )
            self.assertIn("api=catto", catto_meta["authorization_endpoint"])
            self.assertIn("api=catto", catto_meta["account_management_uri"])

            # Direct `xchat247.com` Element X request remains 100% unchanged (no `api=catto`)
            direct_elx_req = _req(
                {
                    "User-Agent": "Element X/26.12.3 (iPhone 15 Pro Max; iOS 26.2.0; Scale/1.00)",
                }
            )
            direct_meta = build_elementx_oauth_metadata(hs_cfg, request=direct_elx_req)
            self.assertEqual(direct_meta["issuer"], "https://xchat247.com/oauth2")
            self.assertNotIn("api=catto", direct_meta["authorization_endpoint"])

            # Unknown host in `X-Worker-Public-Host` is strictly ignored
            evil_host_req = _req(
                {
                    "User-Agent": "Element X/26.12.3 (iPhone 15 Pro Max; iOS 26.2.0; Scale/1.00)",
                    "X-Worker-Public-Host": "evil.attacker.example",
                }
            )
            self.assertEqual(
                resolve_public_baseurl(hs_cfg, evil_host_req),
                "https://xchat247.com",
            )

            # Web SSO redirect via `matrix.catto.lol` tags bucket redirect with `api=catto`
            captured_redirects.clear()
            catto_web_req = SimpleNamespace(
                args={
                    b"redirectUrl": [b"https://app.element.io/#/"],
                    b"org.matrix.msc3824.action": [b"login"],
                },
                setHeader=lambda *a: None,
                getHeader=lambda h: (
                    b"matrix.catto.lol"
                    if (
                        h
                        in (
                            b"X-Worker-Public-Host",
                            b"x-worker-public-host",
                            "X-Worker-Public-Host",
                            "x-worker-public-host",
                        )
                    )
                    else None
                ),
                getClientIP=lambda: "198.51.100.99",
            )
            await servlet.on_GET(catto_web_req)
            self.assertEqual(len(captured_redirects), 1)
            self.assertIn(
                "api=catto", captured_redirects[0][1].decode("utf-8")
            )
        finally:
            bridge_mod.respond_with_html = orig_html
            bridge_mod.respond_with_redirect = orig_redir


class UnifiedUserLookupServletTestCase(IsolatedAsyncioTestCase):
    async def test_unified_lookup_by_phone_and_username_with_devices_and_dm_vs_group_rooms(
        self,
    ) -> None:
        import json
        import sqlite3
        from synapse.staff_module.rest_admin_listing import (
            StaffAdminUserLookupServlet,
            _normalize_lookup_query,
            _summarize_user_agent_device,
        )
        from synapse.staff_module.store import StaffStore

        # 1. Verify phone (+84 / 84 / spaces / dashes) & username normalization + UA summary
        _, lp1, _, ph1, dg1 = _normalize_lookup_query("+84 393-728-068", "xchat247.com")
        self.assertEqual(ph1, "0393728068")
        self.assertEqual(dg1, "0393728068")

        _, lp2, _, _, _ = _normalize_lookup_query("@DaoThiMongTruc:xchat247.com", "xchat247.com")
        self.assertEqual(lp2, "daothimongtruc")

        self.assertEqual(
            _summarize_user_agent_device(
                "Element X/26.12.3 (OPPO CPH2641; Android 14; CPH2641_14.0.1.2401(EX01); Sdk 997dd25af)"
            ),
            "OPPO CPH2641 · Android 14",
        )
        self.assertEqual(
            _summarize_user_agent_device(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) element-desktop-hihi/1.12.6 Electron/39.2.6"
            ),
            "Windows 10/11 · Element Staff 1.12.6",
        )

        # 2. Spin up an in-memory SQLite DB matching Synapse schema tables
        conn = sqlite3.connect(":memory:")
        cur = conn.cursor()
        cur.executescript(
            """
            CREATE TABLE users (
                name TEXT PRIMARY KEY,
                creation_ts BIGINT,
                deactivated INTEGER DEFAULT 0,
                admin INTEGER DEFAULT 0
            );
            CREATE TABLE profiles (
                full_user_id TEXT PRIMARY KEY,
                displayname TEXT,
                avatar_url TEXT
            );
            CREATE TABLE staff_user_profiles (
                user_id TEXT PRIMARY KEY,
                full_name TEXT NOT NULL,
                phone_number TEXT NOT NULL,
                created_ts BIGINT NOT NULL,
                updated_ts BIGINT NOT NULL
            );
            CREATE TABLE staff_user_client_modes (
                user_id TEXT PRIMARY KEY,
                classic_last_ts BIGINT NOT NULL DEFAULT 0,
                elementx_last_ts BIGINT NOT NULL DEFAULT 0,
                desktop_new_last_ts BIGINT NOT NULL DEFAULT 0
            );
            CREATE TABLE devices (
                user_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                display_name TEXT,
                last_seen BIGINT,
                ip TEXT,
                user_agent TEXT,
                hidden BOOLEAN DEFAULT 0
            );
            CREATE TABLE staff_oauth2_refresh_tokens (
                refresh_hash TEXT PRIMARY KEY,
                client_id TEXT,
                user_id TEXT,
                device_id TEXT
            );
            CREATE TABLE user_ips (
                user_id TEXT NOT NULL,
                device_id TEXT,
                ip TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                last_seen BIGINT NOT NULL
            );
            CREATE TABLE current_state_events (
                event_id TEXT PRIMARY KEY,
                room_id TEXT NOT NULL,
                type TEXT NOT NULL,
                state_key TEXT NOT NULL
            );
            CREATE TABLE room_memberships (
                event_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                room_id TEXT NOT NULL,
                membership TEXT NOT NULL
            );
            CREATE TABLE room_stats_state (
                room_id TEXT PRIMARY KEY,
                name TEXT,
                canonical_alias TEXT,
                topic TEXT,
                join_rules TEXT
            );
            CREATE TABLE room_stats_current (
                room_id TEXT PRIMARY KEY,
                joined_members INTEGER NOT NULL,
                invited_members INTEGER NOT NULL
            );
            CREATE TABLE events (
                event_id TEXT PRIMARY KEY,
                room_id TEXT NOT NULL,
                stream_ordering BIGINT NOT NULL,
                origin_server_ts BIGINT NOT NULL
            );
            CREATE TABLE event_json (
                event_id TEXT PRIMARY KEY,
                room_id TEXT NOT NULL,
                json TEXT NOT NULL
            );
            CREATE TABLE account_data (
                user_id TEXT NOT NULL,
                account_data_type TEXT NOT NULL,
                content TEXT NOT NULL
            );
            CREATE TABLE staff_dm_pinned_links (
                room_id TEXT PRIMARY KEY,
                staff_user TEXT NOT NULL,
                event_id TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                updated_ts BIGINT NOT NULL
            );
            CREATE TABLE staff_dm_names (
                user_id TEXT NOT NULL,
                room_id TEXT NOT NULL,
                original_name TEXT,
                custom_name TEXT NOT NULL,
                updated_ts BIGINT NOT NULL
            );
            """
        )

        cust = "@daothimongtruc:xchat247.com"
        staff = "@baokhang6677:xchat247.com"
        cur.execute("INSERT INTO users VALUES (?, ?, 0, 0)", (cust, 1798688858))
        cur.execute("INSERT INTO users VALUES (?, ?, 0, 0)", (staff, 1798000000))
        cur.execute("INSERT INTO profiles VALUES (?, ?, NULL)", (cust, "Đào Thị mộng trúc"))
        cur.execute("INSERT INTO profiles VALUES (?, ?, NULL)", (staff, "Nguyễn Bảo Khang"))
        cur.execute(
            "INSERT INTO staff_user_profiles VALUES (?, ?, ?, 1798688858000, 1798688858000)",
            (cust, "Đào Thị mộng trúc", "0393728068"),
        )
        # Hidden cross-signing key (must be excluded) + real Element X Android device
        cur.execute(
            "INSERT INTO devices VALUES (?, 'SIGNKEY1', 'master signing key', NULL, NULL, NULL, 1)",
            (cust,),
        )
        cur.execute(
            "INSERT INTO devices VALUES (?, 'm6HGWQ5QSN', 'Element X', 1798699555356, '127.0.0.1', 'Element X/26.12.3 (OPPO CPH2641; Android 14)', 0)",
            (cust,),
        )
        cur.execute(
            "INSERT INTO staff_oauth2_refresh_tokens VALUES ('rh1', 'elx', ?, 'm6HGWQ5QSN')",
            (cust,),
        )
        # Diagnostic curl row on 127.0.0.1 vs real public IPv6 row -> public IPv6 must win
        cur.execute(
            "INSERT INTO user_ips VALUES (?, 'm6HGWQ5QSN', '127.0.0.1', 'curl/7.81.0', 1798699999000)",
            (cust,),
        )
        cur.execute(
            "INSERT INTO user_ips VALUES (?, 'm6HGWQ5QSN', '2001:ee0:52a9::77b7', 'Element X/26.12.3 (OPPO CPH2641; Android 14)', 1798699555356)",
            (cust,),
        )

        # Rooms:
        # 1) !dm1:xchat247.com -> 2-person DM with staff (has staff_dm_names + m.direct)
        # 2) !grp1:xchat247.com -> 588-member Group ("AMAZON SELLER CENTRAL")
        # 3) !tomb1:xchat247.com -> tombstoned Element X buffer room (must be hidden!)
        dm_rid = "!dm1:xchat247.com"
        grp_rid = "!grp1:xchat247.com"
        tomb_rid = "!tomb1:xchat247.com"

        cur.execute("INSERT INTO current_state_events VALUES ('$m_dm_c', ?, 'm.room.member', ?)", (dm_rid, cust))
        cur.execute("INSERT INTO room_memberships VALUES ('$m_dm_c', ?, ?, 'join')", (cust, dm_rid))
        cur.execute("INSERT INTO current_state_events VALUES ('$m_dm_s', ?, 'm.room.member', ?)", (dm_rid, staff))
        cur.execute("INSERT INTO room_memberships VALUES ('$m_dm_s', ?, ?, 'join')", (staff, dm_rid))
        cur.execute("INSERT INTO room_stats_state VALUES (?, '', NULL, NULL, 'invite')", (dm_rid,))
        cur.execute("INSERT INTO room_stats_current VALUES (?, 2, 0)", (dm_rid,))
        cur.execute("INSERT INTO events VALUES ('$ev_dm_last', ?, 100, 1798692150000)", (dm_rid,))
        cur.execute("INSERT INTO staff_dm_names VALUES (?, ?, NULL, '31/12_ Đào Thị mộng trúc', 1798690000000)", (staff, dm_rid))
        cur.execute(
            "INSERT INTO account_data VALUES (?, 'm.direct', ?)",
            (cust, json.dumps({staff: [dm_rid]})),
        )

        cur.execute("INSERT INTO current_state_events VALUES ('$m_grp_c', ?, 'm.room.member', ?)", (grp_rid, cust))
        cur.execute("INSERT INTO room_memberships VALUES ('$m_grp_c', ?, ?, 'join')", (cust, grp_rid))
        cur.execute("INSERT INTO room_stats_state VALUES (?, 'AMAZON SELLER CENTRAL', NULL, NULL, 'invite')", (grp_rid,))
        cur.execute("INSERT INTO room_stats_current VALUES (?, 588, 1)", (grp_rid,))
        cur.execute("INSERT INTO events VALUES ('$ev_grp_last', ?, 200, 1798695000000)", (grp_rid,))

        cur.execute("INSERT INTO current_state_events VALUES ('$m_tomb_c', ?, 'm.room.member', ?)", (tomb_rid, cust))
        cur.execute("INSERT INTO room_memberships VALUES ('$m_tomb_c', ?, ?, 'join')", (cust, tomb_rid))
        cur.execute("INSERT INTO current_state_events VALUES ('$ev_tomb', ?, 'm.room.tombstone', '')", (tomb_rid,))
        cur.execute("INSERT INTO room_stats_current VALUES (?, 1, 0)", (tomb_rid,))
        conn.commit()

        async def run_interaction(_desc, fn, *a, **kw):
            c = conn.cursor()
            return fn(c, *a, **kw)

        fake_store = SimpleNamespace(
            _db_pool=SimpleNamespace(runInteraction=run_interaction),
            is_staff_user=lambda uid: uid == staff,
            _classify_device_client_family=StaffStore._classify_device_client_family,
        )
        fake_hs = SimpleNamespace(
            hostname="xchat247.com",
            get_clock=lambda: SimpleNamespace(time_msec=lambda: 1798700000000),
        )
        servlet = StaffAdminUserLookupServlet(fake_hs, fake_store)
        servlet._require_staff_auth = AsyncMock(return_value=SimpleNamespace(actor="secret"))
        servlet._audit_record = AsyncMock(return_value=None)

        # Search by +84 phone format in the single `q` parameter
        req_phone = SimpleNamespace(args={b"q": [b"+84 393 728 068"]})
        code, body = await servlet.on_GET(req_phone)
        self.assertEqual(code, 200)
        self.assertEqual(body["total_matches"], 1)
        u = body["selected_user"]
        self.assertEqual(u["user_id"], cust)
        self.assertEqual(u["phone_number"], "0393728068")
        self.assertEqual(u["creation_ts"], 1798688858000)

        # Only 1 real device (signing key excluded), real IPv6 chosen over diagnostic curl 127.0.0.1
        self.assertEqual(len(u["devices"]), 1)
        self.assertEqual(u["devices"][0]["device_id"], "m6HGWQ5QSN")
        self.assertEqual(u["devices"][0]["ip"], "2001:ee0:52a9::77b7")
        self.assertEqual(u["devices"][0]["client_label"], "Element X (Android)")
        self.assertEqual(u["last_active_device"]["device_id"], "m6HGWQ5QSN")

        # Rooms: tombstoned buffer room excluded; 1 Group + 1 DM accurately classified
        self.assertEqual(u["rooms_summary"], {"total": 2, "dm_count": 1, "group_count": 1})
        by_rid = {r["room_id"]: r for r in u["rooms"]}
        self.assertNotIn(tomb_rid, by_rid)
        self.assertEqual(by_rid[grp_rid]["room_type"], "group")
        self.assertEqual(by_rid[grp_rid]["name"], "AMAZON SELLER CENTRAL")
        self.assertEqual(by_rid[dm_rid]["room_type"], "dm")
        self.assertEqual(by_rid[dm_rid]["dm_peer"]["user_id"], staff)
        self.assertTrue(by_rid[dm_rid]["dm_peer"]["is_staff"])
        self.assertEqual(by_rid[dm_rid]["staff_custom_name"], "31/12_ Đào Thị mộng trúc")

        # Search by partial username in the exact same `q` parameter
        req_uname = SimpleNamespace(args={b"q": [b"mongtruc"]})
        code2, body2 = await servlet.on_GET(req_uname)
        self.assertEqual(code2, 200)
        self.assertEqual(body2["selected_user"]["user_id"], cust)
        conn.close()







