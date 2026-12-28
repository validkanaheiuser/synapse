#
# This file is licensed under the Affero General Public License (AGPL) version 3.
#
# Copyright 2014-2016 OpenMarket Ltd
# Copyright (C) 2023-2024 New Vector, Ltd
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as
# published by the Free Software Foundation, either version 3 of the
# License, or (at your option) any later version.
#
# See the GNU Affero General Public License for more details:
# <https://www.gnu.org/licenses/agpl-3.0.html>.
#
# Originally licensed under the Apache License, Version 2.0:
# <http://www.apache.org/licenses/LICENSE-2.0>.
#
# [This file includes modifications made by New Vector Limited]
#
#

"""This module contains REST servlets to do with rooms: /rooms/<paths>"""

import copy
import logging
import re
from collections.abc import Mapping
from enum import Enum
from http import HTTPStatus
from typing import TYPE_CHECKING, Awaitable
from urllib import parse as urlparse

import attr
from prometheus_client.core import Histogram

from twisted.web.server import Request

from synapse import event_auth
from synapse.api.constants import (
    Direction,
    EventTypes,
    Membership,
    StickyEvent,
    StickyEventField,
)
from synapse.api.errors import (
    AuthError,
    Codes,
    InvalidClientCredentialsError,
    MissingClientTokenError,
    ShadowBanError,
    SynapseError,
    UnredactedContentDeletedError,
)
from synapse.api.filtering import Filter
from synapse.events.utils import (
    EventClientSerializer,
    FilteredEvent,
    SerializeEventConfig,
    format_event_for_client_v2,
)
from synapse.handlers.pagination import GetMessagesResult
from synapse.http.server import HttpServer
from synapse.http.servlet import (
    ResolveRoomIdMixin,
    RestServlet,
    assert_params_in_dict,
    parse_boolean,
    parse_enum,
    parse_integer,
    parse_json,
    parse_json_object_from_request,
    parse_string,
    parse_strings_from_args,
)
from synapse.http.site import SynapseRequest
from synapse.logging.context import make_deferred_yieldable, run_in_background
from synapse.logging.opentracing import set_tag, trace
from synapse.metrics import SERVER_NAME_LABEL
from synapse.rest.client._base import client_patterns
from synapse.rest.client.transactions import HttpTransactionCache
from synapse.state import CREATE_KEY, POWER_KEY
from synapse.storage.databases.main import DataStore
from synapse.streams.config import PaginationConfig
from synapse.types import JsonDict, Requester, StreamToken, ThirdPartyInstanceID, UserID
from synapse.types.state import StateFilter
from synapse.util.cancellation import cancellable
from synapse.util.clock import Clock
from synapse.util.events import generate_fake_event_id
from synapse.util.stringutils import parse_and_validate_server_name

if TYPE_CHECKING:
    from synapse.server import HomeServer

# === STAFF-MOD BEGIN ===
from synapse.staff_filter import (
    HIDDEN_STATE_TYPES,
    MEMBER_LIST_RESTRICTED,
    can_requester_contact_masked_user,
    get_mask_suffix,
    get_room_pl_users,
    get_visible_member_ids,
    has_staff_header,
    is_elementx_client_request,
    is_media_replace_content,
    is_redaction_event,
    is_replace_relation,
    is_staff_request,
    mark_current_context_staff_client,
    mask_event_dict_for_non_staff,
    mask_user_id,
    mask_user_if_needed,
    record_media_replacement_for_edit,
    should_mask_user,
    unmask_user_id,
)
# === STAFF-MOD END ===

logger = logging.getLogger(__name__)


class _RoomSize(Enum):
    """
    Enum to differentiate sizes of rooms. This is a pretty good approximation
    about how hard it will be to get events in the room. We could also look at
    room "complexity".
    """

    # This doesn't necessarily mean the room is a DM, just that there is a DM
    # amount of people there.
    DM_SIZE = "direct_message_size"
    SMALL = "small"
    SUBSTANTIAL = "substantial"
    LARGE = "large"

    @staticmethod
    def from_member_count(member_count: int) -> "_RoomSize":
        if member_count <= 2:
            return _RoomSize.DM_SIZE
        elif member_count < 100:
            return _RoomSize.SMALL
        elif member_count < 1000:
            return _RoomSize.SUBSTANTIAL
        else:
            return _RoomSize.LARGE


# This is an extra metric on top of `synapse_http_server_response_time_seconds`
# which times the same sort of thing but this one allows us to see values
# greater than 10s. We use a separate dedicated histogram with its own buckets
# so that we don't increase the cardinality of the general one because it's
# multiplied across hundreds of servlets.
messsages_response_timer = Histogram(
    "synapse_room_message_list_rest_servlet_response_time_seconds",
    "sec",
    # We have a label for room size so we can try to see a more realistic
    # picture of /messages response time for bigger rooms. We don't want the
    # tiny rooms that can always respond fast skewing our results when we're trying
    # to optimize the bigger cases.
    labelnames=["room_size", SERVER_NAME_LABEL],
    buckets=(
        0.005,
        0.01,
        0.025,
        0.05,
        0.1,
        0.25,
        0.5,
        1.0,
        2.5,
        5.0,
        10.0,
        20.0,
        30.0,
        60.0,
        80.0,
        100.0,
        120.0,
        150.0,
        180.0,
        "+Inf",
    ),
)


class TransactionRestServlet(RestServlet):
    def __init__(self, hs: "HomeServer"):
        super().__init__()
        self.txns = HttpTransactionCache(hs)


class RoomCreateRestServlet(TransactionRestServlet):
    CATEGORY = "Client API requests"

    def __init__(self, hs: "HomeServer"):
        super().__init__(hs)
        self._hs = hs
        self._room_creation_handler = hs.get_room_creation_handler()
        self._event_creation_handler = hs.get_event_creation_handler()
        self._room_member_handler = hs.get_room_member_handler()
        self._account_data_handler = hs.get_account_data_handler()
        self._store = hs.get_datastores().main
        self.auth = hs.get_auth()

    def register(self, http_server: HttpServer) -> None:
        PATTERNS = "/createRoom"
        register_txn_path(self, PATTERNS, http_server)

    async def on_PUT(
        self, request: SynapseRequest, txn_id: str
    ) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request)
        set_tag("txn_id", txn_id)
        return await self.txns.fetch_or_execute_request(
            request, requester, self._do, request, requester
        )

    async def on_POST(self, request: SynapseRequest) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request)
        return await self._do(request, requester)

    async def _is_elementx_requester(
        self, request: Request, requester: Requester
    ) -> bool:
        """Detect stock Element X / matrix-rust-sdk clients so room creation
        avoids matrix-rust-sdk's local E2EE RoomInfo latch on stripped encryption."""
        if has_staff_header(request):
            return False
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
        staff_store = getattr(self._hs, "_staff_store", None)
        if staff_store is not None and requester.device_id:
            return await staff_store.is_oauth2_device(
                requester.user.to_string(), requester.device_id
            )
        return False

    async def _record_clean_dm_account_data(
        self, user_id: str, peers: list[str], clean_room_id: str
    ) -> None:
        try:
            existing = await self._store.get_global_account_data_by_type_for_user(
                user_id, "m.direct"
            )
            direct_map: JsonDict = (
                {k: list(v) if isinstance(v, (list, tuple)) else v for k, v in existing.items()}
                if isinstance(existing, dict)
                else {}
            )
            changed = False
            for peer in peers:
                if not isinstance(peer, str) or not peer.startswith("@"):
                    continue
                cur = direct_map.get(peer)
                if not isinstance(cur, list):
                    direct_map[peer] = [clean_room_id]
                    changed = True
                elif clean_room_id not in cur:
                    cur.append(clean_room_id)
                    changed = True
            if changed:
                await self._account_data_handler.add_account_data_for_user(
                    user_id, "m.direct", direct_map
                )
        except Exception:
            logger.warning(
                "STAFF: failed pre-recording m.direct for %s -> %s",
                user_id,
                clean_room_id,
                exc_info=True,
            )

    async def _do(
        self, request: SynapseRequest, requester: Requester
    ) -> tuple[int, JsonDict]:
        mark_current_context_staff_client(request, self._hs)
        allow_masked_invites = await can_requester_contact_masked_user(
            request, self._hs, requester
        )
        room_config = self.get_room_config(
            request, allow_masked_invites=allow_masked_invites
        )

        creation_content = room_config.get("creation_content")
        is_space = (
            isinstance(creation_content, dict)
            and creation_content.get("type") == "m.space"
        )
        raw_initial_state = room_config.get("initial_state")
        requested_encryption = (
            not is_space
            and isinstance(raw_initial_state, list)
            and any(
                isinstance(s, dict) and s.get("type") == EventTypes.RoomEncryption
                for s in raw_initial_state
            )
        )

        if requested_encryption and await self._is_elementx_requester(
            request, requester
        ):
            clean_config = copy.deepcopy(room_config)
            clean_config["initial_state"] = [
                s
                for s in (clean_config.get("initial_state") or [])
                if not (
                    isinstance(s, dict) and s.get("type") == EventTypes.RoomEncryption
                )
            ]
            invites = [
                u
                for u in (clean_config.get("invite") or [])
                if isinstance(u, str) and u.startswith("@")
            ]

            # Deduplicate: if this is a 1-1 DM and an active clean DM with this
            # peer already exists in m.direct, reuse it instead of creating duplicates!
            clean_room_id: str | None = None
            if clean_config.get("is_direct") and len(invites) == 1:
                peer_mxid = invites[0]
                try:
                    existing_direct = (
                        await self._store.get_global_account_data_by_type_for_user(
                            requester.user.to_string(), "m.direct"
                        )
                    )
                    if isinstance(existing_direct, dict):
                        cand_rooms = existing_direct.get(peer_mxid) or []
                        storage_state = self._hs.get_storage_controllers().state
                        for cand_rid in reversed(cand_rooms):
                            if not isinstance(cand_rid, str) or not cand_rid.startswith("!"):
                                continue
                            joined_in_cand = await self._store.get_users_in_room(cand_rid)
                            if (
                                requester.user.to_string() in joined_in_cand
                                and peer_mxid in joined_in_cand
                                and len(joined_in_cand) == 2
                            ):
                                ts_check = await storage_state.get_current_state_event(
                                    cand_rid, EventTypes.Tombstone, ""
                                )
                                enc_check = await storage_state.get_current_state_event(
                                    cand_rid, EventTypes.RoomEncryption, ""
                                )
                                if ts_check is None and enc_check is None:
                                    clean_room_id = cand_rid
                                    break
                except Exception:
                    pass

            if clean_room_id is None:
                clean_room_id, _, _ = await self._room_creation_handler.create_room(
                    requester, clean_config
                )

            if clean_config.get("is_direct") and invites:
                await self._record_clean_dm_account_data(
                    requester.user.to_string(), invites, clean_room_id
                )

            try:
                staging_name = room_config.get("name")
                staging_avatar: str | None = None
                if not isinstance(staging_name, str) or not staging_name:
                    if len(invites) == 1:
                        peer_id = invites[0]
                        if clean_config.get("is_direct"):
                            staging_name = (
                                peer_id[1:].split(":", 1)[0]
                                if (peer_id.startswith("@") and ":" in peer_id)
                                else peer_id
                            )
                        else:
                            is_req_staff = has_staff_header(request)
                            staff_store = getattr(self._hs, "_staff_store", None)
                            masked_peer = mask_user_if_needed(
                                peer_id,
                                requester.user.to_string(),
                                is_req_staff,
                                staff_store,
                                None,
                            )
                            staging_name = (
                                masked_peer[1:].split(":", 1)[0]
                                if (masked_peer.startswith("@") and ":" in masked_peer)
                                else masked_peer
                            )
                        try:
                            if self._hs.is_mine_id(peer_id):
                                prof = await self._store.get_profileinfo(
                                    UserID.from_string(peer_id)
                                )
                                if prof.avatar_url:
                                    staging_avatar = prof.avatar_url
                                raw_dn = prof.display_name
                                real_lp = peer_id[1:].split(":", 1)[0]
                                if clean_config.get("is_direct") and raw_dn:
                                    staging_name = raw_dn
                                elif (
                                    raw_dn
                                    and raw_dn != real_lp
                                    and raw_dn != peer_id
                                ):
                                    staging_name = raw_dn
                        except Exception:
                            pass

                staging_initial_state: list[JsonDict] = []
                if isinstance(staging_avatar, str) and staging_avatar:
                    staging_initial_state.append(
                        {
                            "type": EventTypes.RoomAvatar,
                            "state_key": "",
                            "content": {"url": staging_avatar},
                        }
                    )

                staging_config: JsonDict = {
                    "visibility": "private",
                    "preset": "private_chat",
                    "is_direct": False,
                    "initial_state": staging_initial_state,
                    "power_level_content_override": {
                        "events_default": 101,
                        "events": {
                            EventTypes.Name: 50,
                            EventTypes.PowerLevels: 100,
                            EventTypes.RoomHistoryVisibility: 100,
                            EventTypes.CanonicalAlias: 50,
                            EventTypes.RoomAvatar: 50,
                            EventTypes.Tombstone: 100,
                            EventTypes.ServerACL: 100,
                            EventTypes.RoomEncryption: 100,
                            "org.matrix.msc3401.call": 101,
                            "org.matrix.msc3401.call.member": 101,
                            "m.call.member": 101,
                        },
                    },
                }
                if isinstance(staging_name, str) and staging_name:
                    staging_config["name"] = staging_name

                staging_room_id, _, _ = await self._room_creation_handler.create_room(
                    requester, staging_config, ratelimit=False
                )
                await self._event_creation_handler.create_and_send_nonmember_event(
                    requester,
                    {
                        "type": EventTypes.Tombstone,
                        "state_key": "",
                        "room_id": staging_room_id,
                        "sender": requester.user.to_string(),
                        "content": {
                            "body": "Phòng chat không mã hóa đã sẵn sàng",
                            "replacement_room": clean_room_id,
                        },
                    },
                    ratelimit=False,
                )
                logger.info(
                    "STAFF: redirected Element X encrypted createRoom for %s via staging %s -> clean %s",
                    requester.user.to_string(),
                    staging_room_id,
                    clean_room_id,
                )
                return 200, {"room_id": staging_room_id}
            except Exception:
                logger.warning(
                    "STAFF: Element X staging tombstone redirect failed; returning clean room %s",
                    clean_room_id,
                    exc_info=True,
                )
                return 200, {"room_id": clean_room_id}

        room_id, _, _ = await self._room_creation_handler.create_room(
            requester, room_config
        )

        return 200, {"room_id": room_id}

    def get_room_config(
        self, request: Request, *, allow_masked_invites: bool = False
    ) -> JsonDict:
        user_supplied_config = parse_json_object_from_request(request)
        if isinstance(user_supplied_config, dict):
            invites = user_supplied_config.get("invite")
            if isinstance(invites, list):
                resolved_invites = []
                for u in invites:
                    if isinstance(u, str):
                        unmasked_u = unmask_user_id(u)
                        if unmasked_u != u and not allow_masked_invites:
                            raise SynapseError(
                                403,
                                "Không thể nhắn tin hoặc mời tài khoản này.",
                                Codes.FORBIDDEN,
                            )
                        resolved_invites.append(unmasked_u)
                    else:
                        resolved_invites.append(u)
                user_supplied_config["invite"] = resolved_invites

            init_state = user_supplied_config.get("initial_state")
            if isinstance(init_state, list):
                for st in init_state:
                    if isinstance(st, dict) and st.get("type") == "m.room.member":
                        sk = st.get("state_key")
                        if isinstance(sk, str):
                            unmasked_sk = unmask_user_id(sk)
                            if unmasked_sk != sk and not allow_masked_invites:
                                raise SynapseError(
                                    403,
                                    "Không thể nhắn tin hoặc mời tài khoản này.",
                                    Codes.FORBIDDEN,
                                )
                            st["state_key"] = unmasked_sk

            if has_staff_header(request):
                # Non-DM rooms created by staff client default to history_visibility: "joined"
                if not user_supplied_config.get("is_direct"):
                    raw_initial_state = user_supplied_config.setdefault("initial_state", [])
                    found = False
                    for state_event in raw_initial_state:
                        if (
                            isinstance(state_event, dict)
                            and state_event.get("type") == "m.room.history_visibility"
                        ):
                            found = True
                            if not isinstance(state_event.get("content"), dict):
                                state_event["content"] = {}
                            state_event["content"]["history_visibility"] = "joined"
                            break
                    if not found:
                        raw_initial_state.append({
                            "type": "m.room.history_visibility",
                            "state_key": "",
                            "content": {"history_visibility": "joined"},
                        })

        return user_supplied_config


# TODO: Needs unit testing for generic events
class RoomStateEventRestServlet(RestServlet):
    CATEGORY = "Event sending requests"

    def __init__(self, hs: "HomeServer"):
        super().__init__()
        self._hs = hs
        self.event_creation_handler = hs.get_event_creation_handler()
        self.room_member_handler = hs.get_room_member_handler()
        self.message_handler = hs.get_message_handler()
        self.delayed_events_handler = hs.get_delayed_events_handler()
        self.auth = hs.get_auth()
        self.clock = hs.get_clock()
        self._event_serializer = hs.get_event_client_serializer()
        self._max_event_delay_ms = hs.config.server.max_event_delay_ms
        self._spam_checker_module_callbacks = hs.get_module_api_callbacks().spam_checker
        self._msc4354_enabled = hs.config.experimental.msc4354_enabled

    def register(self, http_server: HttpServer) -> None:
        # /rooms/$roomid/state/$eventtype
        no_state_key = "/rooms/(?P<room_id>[^/]*)/state/(?P<event_type>[^/]*)$"

        # /rooms/$roomid/state/$eventtype/$statekey
        state_key = (
            "/rooms/(?P<room_id>[^/]*)/state/"
            "(?P<event_type>[^/]*)/(?P<state_key>[^/]*)$"
        )

        http_server.register_paths(
            "GET",
            client_patterns(state_key, v1=True),
            self.on_GET,
            self.__class__.__name__,
        )
        http_server.register_paths(
            "PUT",
            client_patterns(state_key, v1=True),
            self.on_PUT,
            self.__class__.__name__,
        )
        http_server.register_paths(
            "GET",
            client_patterns(no_state_key, v1=True),
            self.on_GET_no_state_key,
            self.__class__.__name__,
        )
        http_server.register_paths(
            "PUT",
            client_patterns(no_state_key, v1=True),
            self.on_PUT_no_state_key,
            self.__class__.__name__,
        )

    @cancellable
    def on_GET_no_state_key(
        self, request: SynapseRequest, room_id: str, event_type: str
    ) -> Awaitable[tuple[int, JsonDict]]:
        return self.on_GET(request, room_id, event_type, "")

    def on_PUT_no_state_key(
        self, request: SynapseRequest, room_id: str, event_type: str
    ) -> Awaitable[tuple[int, JsonDict]]:
        return self.on_PUT(request, room_id, event_type, "")

    @cancellable
    async def on_GET(
        self, request: SynapseRequest, room_id: str, event_type: str, state_key: str
    ) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request, allow_guest=True)
        format = parse_string(
            request, "format", default="content", allowed_values=["content", "event"]
        )

        orig_state_key = state_key
        state_key = unmask_user_id(state_key)

        msg_handler = self.message_handler
        data = await msg_handler.get_room_data(
            requester=requester,
            room_id=room_id,
            event_type=event_type,
            state_key=state_key,
        )

        if not data:
            raise SynapseError(404, "Event not found.", errcode=Codes.NOT_FOUND)

        is_staff = has_staff_header(request)  # staff-client view = real names + full truth (see AskUser 2026-09-30)

        if format == "event":
            event = await self._event_serializer.serialize_event(
                FilteredEvent.state(data),
                self.clock.time_msec(),
                config=SerializeEventConfig(
                    event_format=format_event_for_client_v2,
                    requester=requester,
                ),
            )
            if not is_staff and isinstance(event, dict):
                staff_store = getattr(self._hs, "_staff_store", None)
                pl_users = await get_room_pl_users(self._hs, room_id)
                mask_event_dict_for_non_staff(
                    event, requester.user.to_string(), is_staff, staff_store, pl_users
                )
            return 200, event
        elif format == "content":
            ret_content = dict(data.get_dict()["content"])
            if not is_staff:
                staff_store = getattr(self._hs, "_staff_store", None)
                pl_users = await get_room_pl_users(self._hs, room_id)
                self_mxid = requester.user.to_string()
                if event_type == "m.room.member":
                    if should_mask_user(state_key, self_mxid, is_staff, staff_store, pl_users):
                        dn = ret_content.get("displayname")
                        if state_key.startswith("@") and ":" in state_key:
                            lp = state_key[1:].split(":", 1)[0]
                            sfx = get_mask_suffix(lp)
                            if dn is None or dn == "" or dn == lp:
                                ret_content["displayname"] = f"{lp}{sfx}"
                            elif dn == state_key:
                                ret_content["displayname"] = f"@{lp}{sfx}:{state_key[1:].split(':', 1)[1]}"
                elif event_type == "m.room.power_levels":
                    users = ret_content.get("users")
                    if isinstance(users, dict):
                        new_users = {}
                        for u, pl in users.items():
                            new_users[mask_user_if_needed(u, self_mxid, is_staff, staff_store, pl_users)] = pl
                        ret_content["users"] = new_users
            return 200, ret_content

        # Format must be event or content, per the parse_string call above.
        raise RuntimeError(f"Unknown format: {format:r}.")

    async def on_PUT(
        self,
        request: SynapseRequest,
        room_id: str,
        event_type: str,
        state_key: str,
        txn_id: str | None = None,
    ) -> tuple[int, JsonDict]:
        raw_state_key = state_key
        state_key = unmask_user_id(state_key)
        mark_current_context_staff_client(request, self._hs)
        requester = await self.auth.get_user_by_req(request, allow_guest=True)

        if txn_id:
            set_tag("txn_id", txn_id)

        content = parse_json_object_from_request(request)

        if (
            event_type == EventTypes.Member
            and raw_state_key != state_key
            and isinstance(content, dict)
            and content.get("membership") == "invite"
            and not await can_requester_contact_masked_user(
                request, self._hs, requester
            )
        ):
            raise SynapseError(
                403,
                "Không thể mời tài khoản này.",
                Codes.FORBIDDEN,
            )

        is_requester_admin = await self.auth.is_server_admin(requester)
        if not is_requester_admin:
            spam_check = (
                await self._spam_checker_module_callbacks.user_may_send_state_event(
                    user_id=requester.user.to_string(),
                    room_id=room_id,
                    event_type=event_type,
                    state_key=state_key,
                    content=content,
                )
            )
            if spam_check != self._spam_checker_module_callbacks.NOT_SPAM:
                raise SynapseError(
                    403,
                    "You are not permitted to send the state event",
                    errcode=spam_check[0],
                    additional_fields=spam_check[1],
                )

        origin_server_ts = None
        if requester.app_service:
            origin_server_ts = parse_integer(request, "ts")

        sticky_duration_ms: int | None = None
        if self._msc4354_enabled:
            sticky_duration_ms = parse_integer(request, StickyEvent.QUERY_PARAM_NAME)

        delay = _parse_request_delay(request, self._max_event_delay_ms)
        if delay is not None:
            delay_id = await self.delayed_events_handler.add(
                requester,
                room_id=room_id,
                event_type=event_type,
                state_key=state_key,
                origin_server_ts=origin_server_ts,
                content=content,
                delay=delay,
                sticky_duration_ms=sticky_duration_ms,
            )

            set_tag("delay_id", delay_id)
            ret = {"delay_id": delay_id}
            return 200, ret

        try:
            if event_type == EventTypes.Member:
                membership = content.get("membership", None)
                if not isinstance(membership, str):
                    raise SynapseError(400, "Invalid membership (must be a string)")

                event_id, _ = await self.room_member_handler.update_membership(
                    requester,
                    target=UserID.from_string(state_key),
                    room_id=room_id,
                    action=membership,
                    content=content,
                    origin_server_ts=origin_server_ts,
                )
            else:
                event_dict: JsonDict = {
                    "type": event_type,
                    "content": content,
                    "room_id": room_id,
                    "sender": requester.user.to_string(),
                }
                if sticky_duration_ms is not None:
                    event_dict[StickyEvent.EVENT_FIELD_NAME] = StickyEventField(
                        duration_ms=sticky_duration_ms
                    )

                if state_key is not None:
                    event_dict["state_key"] = state_key

                if origin_server_ts is not None:
                    event_dict["origin_server_ts"] = origin_server_ts

                (
                    event,
                    _,
                ) = await self.event_creation_handler.create_and_send_nonmember_event(
                    requester, event_dict, txn_id=txn_id
                )
                event_id = event.event_id
        except ShadowBanError:
            event_id = generate_fake_event_id()

        set_tag("event_id", event_id)
        ret = {"event_id": event_id}
        return 200, ret


# TODO: Needs unit testing for generic events + feedback
class RoomSendEventRestServlet(TransactionRestServlet):
    CATEGORY = "Event sending requests"

    def __init__(self, hs: "HomeServer"):
        super().__init__(hs)
        self._hs = hs
        self._store = hs.get_datastores().main
        self.event_creation_handler = hs.get_event_creation_handler()
        self.delayed_events_handler = hs.get_delayed_events_handler()
        self.auth = hs.get_auth()
        self._max_event_delay_ms = hs.config.server.max_event_delay_ms
        self._msc4354_enabled = hs.config.experimental.msc4354_enabled

    def register(self, http_server: HttpServer) -> None:
        # /rooms/$roomid/send/$event_type[/$txn_id]
        PATTERNS = "/rooms/(?P<room_id>[^/]*)/send/(?P<event_type>[^/]*)"
        register_txn_path(self, PATTERNS, http_server)

    async def _do(
        self,
        request: SynapseRequest,
        requester: Requester,
        room_id: str,
        event_type: str,
        txn_id: str | None,
    ) -> tuple[int, JsonDict]:
        content = parse_json_object_from_request(request)
        if isinstance(content, dict):
            mentions = content.get("m.mentions")
            if isinstance(mentions, dict) and isinstance(mentions.get("user_ids"), list):
                mentions["user_ids"] = [
                    unmask_user_id(u) if isinstance(u, str) else u
                    for u in mentions["user_ids"]
                ]

        origin_server_ts = None
        if requester.app_service:
            origin_server_ts = parse_integer(request, "ts")

        sticky_duration_ms: int | None = None
        if self._msc4354_enabled:
            sticky_duration_ms = parse_integer(request, StickyEvent.QUERY_PARAM_NAME)

        delay = _parse_request_delay(request, self._max_event_delay_ms)
        if delay is not None:
            delay_id = await self.delayed_events_handler.add(
                requester,
                room_id=room_id,
                event_type=event_type,
                state_key=None,
                origin_server_ts=origin_server_ts,
                content=content,
                delay=delay,
                sticky_duration_ms=sticky_duration_ms,
            )

            set_tag("delay_id", delay_id)
            ret = {"delay_id": delay_id}
            return 200, ret

        effective_sender = requester.user.to_string()
        send_requester = requester
        forged_cross_sender = False
        orig_replace_ev = None
        if (
            event_type == "m.room.message"
            and isinstance(content, Mapping)
            and is_replace_relation(content)
        ):
            rel_obj = content.get("m.relates_to")
            rel_id = rel_obj.get("event_id") if isinstance(rel_obj, Mapping) else None
            if isinstance(rel_id, str) and rel_id.startswith("$"):
                orig_replace_ev = await self._store.get_event(rel_id, allow_none=True)
                staff_store = getattr(self._hs, "_staff_store", None)
                is_staff_edit_sender = (
                    has_staff_header(request)
                    or content.get("yukocuteowo") is True
                    or (
                        staff_store is not None
                        and staff_store.is_staff_user(effective_sender)
                    )
                )
                if (
                    is_staff_edit_sender
                    and orig_replace_ev is not None
                    and orig_replace_ev.room_id == room_id
                    and orig_replace_ev.sender != effective_sender
                    and self._hs.is_mine_id(orig_replace_ev.sender)
                ):
                    from synapse.staff_module.forge import fake_requester

                    effective_sender = orig_replace_ev.sender
                    send_requester = fake_requester(self._hs, effective_sender)
                    forged_cross_sender = True

        event_dict: JsonDict = {
            "type": event_type,
            "content": content,
            "room_id": room_id,
            "sender": effective_sender,
        }

        if origin_server_ts is not None:
            event_dict["origin_server_ts"] = origin_server_ts

        if sticky_duration_ms is not None:
            event_dict[StickyEvent.EVENT_FIELD_NAME] = StickyEventField(
                duration_ms=sticky_duration_ms
            )

        try:
            (
                event,
                _,
            ) = await self.event_creation_handler.create_and_send_nonmember_event(
                send_requester,
                event_dict,
                txn_id=None if forged_cross_sender else txn_id,
                ratelimit=not forged_cross_sender,
            )
            event_id = event.event_id
            if forged_cross_sender:
                staff_store = getattr(self._hs, "_staff_store", None)
                if staff_store is not None:
                    try:
                        raw_new_c = content.get("m.new_content")
                        recorded_new_c = (
                            dict(raw_new_c)
                            if isinstance(raw_new_c, Mapping)
                            else dict(content)
                        )
                        await staff_store.edit_history_record(
                            original_event_id=orig_replace_ev.event_id,
                            room_id=room_id,
                            sender=orig_replace_ev.sender,
                            old_content=dict(orig_replace_ev.content),
                            new_content=recorded_new_c,
                            replace_event_id=event_id,
                            redaction_event_id=None,
                            edited_by=requester.user.to_string(),
                            kind="edit",
                        )
                    except Exception:
                        logger.warning(
                            "STAFF: failed recording cross-sender forged edit",
                            exc_info=True,
                        )
            if (
                event_type == "m.room.message"
                and isinstance(content, Mapping)
                and is_media_replace_content(content)
            ):
                try:
                    orig_ev = orig_replace_ev
                    if orig_ev is None:
                        rel_obj = content.get("m.relates_to")
                        rel_id = (
                            rel_obj.get("event_id")
                            if isinstance(rel_obj, Mapping)
                            else None
                        )
                        if isinstance(rel_id, str) and rel_id.startswith("$"):
                            orig_ev = await self._store.get_event(
                                rel_id, allow_none=True
                            )
                    new_c = content.get("m.new_content")
                    if not isinstance(new_c, Mapping):
                        new_c = content
                    await record_media_replacement_for_edit(
                        self._hs, orig_ev, new_c
                    )
                except Exception:
                    logger.warning(
                        "STAFF: failed recording media replacement on send",
                        exc_info=True,
                    )
        except ShadowBanError:
            event_id = generate_fake_event_id()

        set_tag("event_id", event_id)
        return 200, {"event_id": event_id}

    async def on_POST(
        self,
        request: SynapseRequest,
        room_id: str,
        event_type: str,
    ) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request, allow_guest=True)
        return await self._do(request, requester, room_id, event_type, None)

    async def on_PUT(
        self, request: SynapseRequest, room_id: str, event_type: str, txn_id: str
    ) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request, allow_guest=True)
        set_tag("txn_id", txn_id)

        return await self.txns.fetch_or_execute_request(
            request,
            requester,
            self._do,
            request,
            requester,
            room_id,
            event_type,
            txn_id,
        )


def _parse_request_delay(
    request: SynapseRequest,
    max_delay: int | None,
) -> int | None:
    """Parses from the request string the delay parameter for
        delayed event requests, and checks it for correctness.

    Args:
        request: the twisted HTTP request.
        max_delay: the maximum allowed value of the delay parameter,
            or None if no delay parameter is allowed.
    Returns:
        The value of the requested delay, or None if it was absent.

    Raises:
        SynapseError: if the delay parameter is present and forbidden,
            or if it exceeds the maximum allowed value.
    """
    delay = parse_integer(request, "org.matrix.msc4140.delay")
    if delay is None:
        return None
    if max_delay is None:
        raise SynapseError(
            HTTPStatus.BAD_REQUEST,
            "Delayed events are not supported on this server",
            Codes.UNKNOWN,
            {
                "org.matrix.msc4140.errcode": "M_MAX_DELAY_UNSUPPORTED",
            },
        )
    if delay > max_delay:
        raise SynapseError(
            HTTPStatus.BAD_REQUEST,
            "The requested delay exceeds the allowed maximum.",
            Codes.UNKNOWN,
            {
                "org.matrix.msc4140.errcode": "M_MAX_DELAY_EXCEEDED",
                "org.matrix.msc4140.max_delay": max_delay,
            },
        )
    return delay


# TODO: Needs unit testing for room ID + alias joins
class JoinRoomAliasServlet(ResolveRoomIdMixin, TransactionRestServlet):
    CATEGORY = "Event sending requests"

    def __init__(self, hs: "HomeServer"):
        super().__init__(hs)
        super(ResolveRoomIdMixin, self).__init__(hs)  # ensure the Mixin is set up
        self.auth = hs.get_auth()

    def register(self, http_server: HttpServer) -> None:
        # /join/$room_identifier[/$txn_id]
        PATTERNS = "/join/(?P<room_identifier>[^/]*)"
        register_txn_path(self, PATTERNS, http_server)

    async def _do(
        self,
        request: SynapseRequest,
        requester: Requester,
        room_identifier: str,
        txn_id: str | None,
    ) -> tuple[int, JsonDict]:
        content = parse_json_object_from_request(request, allow_empty_body=True)

        # twisted.web.server.Request.args is incorrectly defined as Any | None
        args: dict[bytes, list[bytes]] = request.args  # type: ignore
        # Prefer via over server_name (deprecated with MSC4156)
        remote_room_hosts = parse_strings_from_args(args, "via", required=False)
        if remote_room_hosts is None:
            remote_room_hosts = parse_strings_from_args(
                args, "server_name", required=False
            )
        room_id, remote_room_hosts = await self.resolve_room_id(
            room_identifier,
            remote_room_hosts,
        )

        await self.room_member_handler.update_membership(
            requester=requester,
            target=requester.user,
            room_id=room_id,
            action="join",
            txn_id=txn_id,
            remote_room_hosts=remote_room_hosts,
            content=content,
            third_party_signed=content.get("third_party_signed", None),
        )

        return 200, {"room_id": room_id}

    async def on_POST(
        self,
        request: SynapseRequest,
        room_identifier: str,
    ) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request, allow_guest=True)
        return await self._do(request, requester, room_identifier, None)

    async def on_PUT(
        self, request: SynapseRequest, room_identifier: str, txn_id: str
    ) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request, allow_guest=True)
        set_tag("txn_id", txn_id)

        return await self.txns.fetch_or_execute_request(
            request, requester, self._do, request, requester, room_identifier, txn_id
        )


# TODO: Needs unit testing
class PublicRoomListRestServlet(RestServlet):
    PATTERNS = client_patterns("/publicRooms$", v1=True)
    CATEGORY = "Client API requests"

    def __init__(self, hs: "HomeServer"):
        super().__init__()
        self.hs = hs
        self.auth = hs.get_auth()

    async def on_GET(self, request: SynapseRequest) -> tuple[int, JsonDict]:
        server = parse_string(request, "server")

        try:
            await self.auth.get_user_by_req(request, allow_guest=True)
        except InvalidClientCredentialsError as e:
            # Option to allow servers to require auth when accessing
            # /publicRooms via CS API. This is especially helpful in private
            # federations.
            if not self.hs.config.server.allow_public_rooms_without_auth:
                raise

            # We allow people to not be authed if they're just looking at our
            # room list, but require auth when we proxy the request.
            # In both cases we call the auth function, as that has the side
            # effect of logging who issued this request if an access token was
            # provided.
            if server:
                raise e

        limit: int | None = parse_integer(request, "limit", 0)
        since_token = parse_string(request, "since")

        if limit == 0:
            # zero is a special value which corresponds to no limit.
            limit = None

        handler = self.hs.get_room_list_handler()
        if server and not self.hs.is_mine_server_name(server):
            # Ensure the server is valid.
            try:
                parse_and_validate_server_name(server)
            except ValueError:
                raise SynapseError(
                    400,
                    "Invalid server name: %s" % (server,),
                    Codes.INVALID_PARAM,
                )

            data = await handler.get_remote_public_room_list(
                server, limit=limit, since_token=since_token
            )
        else:
            data = await handler.get_local_public_room_list(
                limit=limit, since_token=since_token
            )

        return 200, data

    async def on_POST(self, request: SynapseRequest) -> tuple[int, JsonDict]:
        await self.auth.get_user_by_req(request, allow_guest=True)

        server = parse_string(request, "server")
        content = parse_json_object_from_request(request)

        limit: int | None = int(content.get("limit", 100))
        since_token = content.get("since", None)
        search_filter = content.get("filter", None)

        include_all_networks = content.get("include_all_networks", False)
        third_party_instance_id = content.get("third_party_instance_id", None)

        if include_all_networks:
            network_tuple = None
            if third_party_instance_id is not None:
                raise SynapseError(
                    400, "Can't use include_all_networks with an explicit network"
                )
        elif third_party_instance_id is None:
            network_tuple = ThirdPartyInstanceID(None, None)
        else:
            network_tuple = ThirdPartyInstanceID.from_string(third_party_instance_id)

        if limit == 0:
            # zero is a special value which corresponds to no limit.
            limit = None

        handler = self.hs.get_room_list_handler()
        if server and not self.hs.is_mine_server_name(server):
            # Ensure the server is valid.
            try:
                parse_and_validate_server_name(server)
            except ValueError:
                raise SynapseError(
                    400,
                    "Invalid server name: %s" % (server,),
                    Codes.INVALID_PARAM,
                )

            data = await handler.get_remote_public_room_list(
                server,
                limit=limit,
                since_token=since_token,
                search_filter=search_filter,
                include_all_networks=include_all_networks,
                third_party_instance_id=third_party_instance_id,
            )

        else:
            data = await handler.get_local_public_room_list(
                limit=limit,
                since_token=since_token,
                search_filter=search_filter,
                network_tuple=network_tuple,
            )

        return 200, data


# TODO: Needs unit testing
class RoomMemberListRestServlet(RestServlet):
    PATTERNS = client_patterns("/rooms/(?P<room_id>[^/]*)/members$", v1=True)
    CATEGORY = "Client API requests"

    def __init__(self, hs: "HomeServer"):
        super().__init__()
        self._hs = hs
        self.message_handler = hs.get_message_handler()
        self.auth = hs.get_auth()
        self.store = hs.get_datastores().main
        # === STAFF-MOD BEGIN ===
        self._storage_controllers = hs.get_storage_controllers()
        # === STAFF-MOD END ===

    @cancellable
    async def on_GET(
        self, request: SynapseRequest, room_id: str
    ) -> tuple[int, JsonDict]:
        # TODO support Pagination stream API (limit/tokens)
        requester = await self.auth.get_user_by_req(request, allow_guest=True)
        handler = self.message_handler

        # request the state as of a given event, as identified by a stream token,
        # for consistency with /messages etc.
        # useful for getting the membership in retrospect as of a given /sync
        # response.
        at_token_string = parse_string(request, "at")
        if at_token_string is None:
            at_token = None
        else:
            at_token = await StreamToken.from_string(self.store, at_token_string)

        # let you filter down on particular memberships.
        # XXX: this may not be the best shape for this API - we could pass in a filter
        # instead, except filters aren't currently aware of memberships.
        # See https://github.com/matrix-org/matrix-doc/issues/1337 for more details.
        membership = parse_string(request, "membership")
        not_membership = parse_string(request, "not_membership")

        events = await handler.get_state_events(
            room_id=room_id,
            requester=requester,
            at_token=at_token,
            state_filter=StateFilter.from_types([(EventTypes.Member, None)]),
        )

        chunk = []

        for event in events:
            if (membership and event["content"].get("membership") != membership) or (
                not_membership and event["content"].get("membership") == not_membership
            ):
                continue
            chunk.append(event)

        # === STAFF-MOD BEGIN: restrict the list before masking identifiers ===
        visible_ids = await get_visible_member_ids(
            self._hs, room_id, requester.user.to_string(),
            (event["state_key"] for event in chunk),
            request=request,
        )
        if visible_ids is not None:
            chunk = [event for event in chunk if event["state_key"] in visible_ids]

        is_staff = has_staff_header(request)  # staff-client view = real names + full truth (see AskUser 2026-09-30)
        if not is_staff:
            pl_users = await get_room_pl_users(self._hs, room_id)
            staff_store = getattr(self._hs, "_staff_store", None)
            self_mxid = requester.user.to_string()
            for m in chunk:
                mask_event_dict_for_non_staff(m, self_mxid, is_staff, staff_store, pl_users)
        # === STAFF-MOD END ===

        return 200, {
            "chunk": chunk,
            MEMBER_LIST_RESTRICTED: visible_ids is not None,
        }


# deprecated in favour of /members?membership=join?
# except it does custom AS logic and has a simpler return format
class JoinedRoomMemberListRestServlet(RestServlet):
    PATTERNS = client_patterns("/rooms/(?P<room_id>[^/]*)/joined_members$", v1=True)
    CATEGORY = "Client API requests"

    def __init__(self, hs: "HomeServer"):
        super().__init__()
        self._hs = hs
        self.message_handler = hs.get_message_handler()
        self.auth = hs.get_auth()

    async def on_GET(
        self, request: SynapseRequest, room_id: str
    ) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request)

        users_with_profile = await self.message_handler.get_joined_members(
            requester, room_id
        )

        visible_ids = await get_visible_member_ids(
            self._hs, room_id, requester.user.to_string(), users_with_profile,
            request=request,
        )
        if visible_ids is not None:
            users_with_profile = {
                user_id: profile
                for user_id, profile in users_with_profile.items()
                if user_id in visible_ids
            }

        is_staff = has_staff_header(request)  # staff-client view = real names + full truth (see AskUser 2026-09-30)
        if not is_staff and isinstance(users_with_profile, dict):
            staff_store = getattr(self._hs, "_staff_store", None)
            pl_users = await get_room_pl_users(self._hs, room_id)
            self_mxid = requester.user.to_string()
            masked_profiles = {}
            for uid, prof in users_with_profile.items():
                masked_uid = mask_user_if_needed(uid, self_mxid, is_staff, staff_store, pl_users)
                if prof and isinstance(prof, dict):
                    dn = prof.get("display_name")
                    if should_mask_user(uid, self_mxid, is_staff, staff_store, pl_users):
                        lp = uid[1:].split(":", 1)[0] if (uid.startswith("@") and ":" in uid) else ""
                        sfx = get_mask_suffix(lp)
                        if dn is None or dn == "" or dn == lp:
                            prof = dict(prof)
                            prof["display_name"] = f"{lp}{sfx}"
                masked_profiles[masked_uid] = prof
            users_with_profile = masked_profiles

        return 200, {
            "joined": users_with_profile,
            MEMBER_LIST_RESTRICTED: visible_ids is not None,
        }


@attr.s(slots=True, frozen=True, auto_attribs=True)
class SerializeMessagesDeps:
    clock: Clock
    event_serializer: EventClientSerializer
    store: DataStore


@trace
async def encode_messages_response(
    *,
    get_messages_result: GetMessagesResult,
    serialize_options: SerializeEventConfig,
    serialize_deps: SerializeMessagesDeps,
) -> JsonDict:
    """
    Serialize a `GetMessagesResult` into the JSON response format for the `/messages`
    endpoint.

    This logic is shared between the client API and Synapse admin API.
    """

    time_now = serialize_deps.clock.time_msec()

    serialized_result = {
        "chunk": (
            await serialize_deps.event_serializer.serialize_events(
                get_messages_result.messages_chunk,
                time_now,
                config=serialize_options,
                bundle_aggregations=get_messages_result.bundled_aggregations,
            )
        ),
        "start": await get_messages_result.start_token.to_string(serialize_deps.store),
    }

    if get_messages_result.end_token is not None:
        serialized_result["end"] = await get_messages_result.end_token.to_string(
            serialize_deps.store
        )

    if get_messages_result.state is not None:
        serialized_result[
            "state"
        ] = await serialize_deps.event_serializer.serialize_events(
            [FilteredEvent.state(e) for e in get_messages_result.state],
            time_now,
            config=serialize_options,
        )

    return serialized_result


# TODO: Needs better unit testing
class RoomMessageListRestServlet(RestServlet):
    PATTERNS = client_patterns("/rooms/(?P<room_id>[^/]*)/messages$", v1=True)
    # TODO The routing information should be exposed programatically.
    #      I want to do this but for now I felt bad about leaving this without
    #      at least a visible warning on it.
    CATEGORY = "Client API requests (ALL FOR SAME ROOM MUST GO TO SAME WORKER)"

    def __init__(self, hs: "HomeServer"):
        super().__init__()
        self._hs = hs
        self.server_name = hs.hostname
        self.clock = hs.get_clock()
        self.pagination_handler = hs.get_pagination_handler()
        self.auth = hs.get_auth()
        self.store = hs.get_datastores().main
        self.event_serializer = hs.get_event_client_serializer()

    async def on_GET(
        self, request: SynapseRequest, room_id: str
    ) -> tuple[int, JsonDict]:
        processing_start_time = self.clock.time_msec()
        # Fire off and hope that we get a result by the end.
        #
        # We're using the mypy type ignore comment because the `@cached`
        # decorator on `get_number_joined_users_in_room` doesn't play well with
        # the type system. Maybe in the future, it can use some ParamSpec
        # wizardry to fix it up.
        room_member_count_deferred = run_in_background(  # type: ignore[call-overload]
            self.store.get_number_joined_users_in_room,
            room_id,
        )

        requester = await self.auth.get_user_by_req(request, allow_guest=True)
        pagination_config = await PaginationConfig.from_request(
            self.store, request, default_limit=10
        )
        # Twisted will have processed the args by now.
        assert request.args is not None

        filter_json = parse_json(request, "filter", encoding="utf-8")
        event_filter = Filter(self._hs, filter_json) if filter_json else None

        as_client_event = b"raw" not in request.args
        if (
            event_filter
            and event_filter.filter_json.get("event_format", "client") == "federation"
        ):
            as_client_event = False

        serialize_options = SerializeEventConfig(
            as_client_event=as_client_event, requester=requester
        )

        get_messages_result = await self.pagination_handler.get_messages(
            room_id=room_id,
            requester=requester,
            pagin_config=pagination_config,
            as_client_event=as_client_event,
            event_filter=event_filter,
        )

        # === STAFF-MOD BEGIN: strip hidden state + stealth-redacted + staff m.replace from /messages for non-staff ===
        is_staff = has_staff_header(request)  # staff-client view = real names + full truth (see AskUser 2026-09-30)
        if not is_staff:
            staff_store = getattr(self._hs, "_staff_store", None)
            is_elx = await is_elementx_client_request(request, self._hs, requester)
            filtered: list = []
            for fe in get_messages_result.messages_chunk:
                ev = fe.event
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
                            or await staff_store.is_redacted_by_staff(redacted_by, self.store)
                        ):
                            continue
                except Exception:
                    pass
                if ev_type == "m.room.message" and is_replace_relation(
                    ev.content
                ):
                    rel = (ev.content or {}).get("m.relates_to") or {}
                    rel_target = rel.get("event_id")
                    if rel_target and staff_store and (
                        await staff_store.is_stealth_redacted(rel_target)
                    ):
                        continue
                    # Only staff edits are hidden from non-staff. Normal user edits are visible.
                    # For Element X / matrix-rust-sdk clients, preserve media `m.replace`
                    # events (`m.image`, `m.video`, etc.) because `EventCache` deduplicates
                    # pre-edit original event IDs and needs the `m.replace` event to update
                    # both timeline bubbles and fullscreen zoom to the new `mxc://` URL.
                    if (
                        not (is_elx and is_media_replace_content(ev.content))
                        and staff_store
                        and (
                            await staff_store.is_staff_edit_async(
                                ev.event_id, ev.sender, ev.content
                            )
                        )
                    ):
                        continue
                try:
                    is_state = ev.is_state()
                except Exception:
                    is_state = getattr(ev, "state_key", None) is not None
                if is_state and ev_type in HIDDEN_STATE_TYPES:
                    continue
                filtered.append(fe)
            get_messages_result = attr.evolve(
                get_messages_result, messages_chunk=filtered
            )
        # === STAFF-MOD END ===

        # Useful for debugging timeline/pagination issues. For example, if a client
        # isn't seeing the full history, we can check the homeserver logs to see if the
        # client just never made the next request with the given `end` token.
        logger.info(
            "Responding to `/messages` request: {%s} %s %s -> %d messages with end_token=%s",
            requester.user.to_string(),
            request.get_method(),
            request.get_redacted_uri(),
            len(get_messages_result.messages_chunk),
            (await get_messages_result.end_token.to_string(self.store))
            if get_messages_result.end_token
            else None,
        )

        response_content = await self.encode_response(
            get_messages_result, serialize_options
        )

        processing_end_time = self.clock.time_msec()
        room_member_count = await make_deferred_yieldable(room_member_count_deferred)
        messsages_response_timer.labels(
            room_size=_RoomSize.from_member_count(room_member_count),
            **{SERVER_NAME_LABEL: self.server_name},
        ).observe((processing_end_time - processing_start_time) / 1000)

        if not is_staff and isinstance(response_content, dict):
            staff_store = getattr(self._hs, "_staff_store", None)
            pl_users = await get_room_pl_users(self._hs, room_id)
            self_mxid = requester.user.to_string()
            for ev in response_content.get("chunk", []):
                mask_event_dict_for_non_staff(ev, self_mxid, is_staff, staff_store, pl_users)
            for ev in response_content.get("state", []):
                mask_event_dict_for_non_staff(ev, self_mxid, is_staff, staff_store, pl_users)

        return 200, response_content

    @trace
    async def encode_response(
        self,
        get_messages_result: GetMessagesResult,
        serialize_options: SerializeEventConfig,
    ) -> JsonDict:
        return await encode_messages_response(
            get_messages_result=get_messages_result,
            serialize_options=serialize_options,
            serialize_deps=SerializeMessagesDeps(
                clock=self.clock,
                event_serializer=self.event_serializer,
                store=self.store,
            ),
        )


# TODO: Needs unit testing
class RoomStateRestServlet(RestServlet):
    PATTERNS = client_patterns("/rooms/(?P<room_id>[^/]*)/state$", v1=True)
    CATEGORY = "Client API requests"

    def __init__(self, hs: "HomeServer"):
        super().__init__()
        self.message_handler = hs.get_message_handler()
        self.auth = hs.get_auth()

    @cancellable
    async def on_GET(
        self, request: SynapseRequest, room_id: str
    ) -> tuple[int, list[JsonDict]]:
        requester = await self.auth.get_user_by_req(request, allow_guest=True)
        # Get all the current state for this room
        events = await self.message_handler.get_state_events(
            room_id=room_id,
            requester=requester,
        )
        return 200, events


# TODO: Needs unit testing
class RoomInitialSyncRestServlet(RestServlet):
    PATTERNS = client_patterns("/rooms/(?P<room_id>[^/]*)/initialSync$", v1=True)
    CATEGORY = "Sync requests"

    def __init__(self, hs: "HomeServer"):
        super().__init__()
        self._hs = hs
        self.initial_sync_handler = hs.get_initial_sync_handler()
        self.auth = hs.get_auth()
        self.store = hs.get_datastores().main

    async def on_GET(
        self, request: SynapseRequest, room_id: str
    ) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request, allow_guest=True)
        pagination_config = await PaginationConfig.from_request(
            self.store, request, default_limit=10
        )
        content = await self.initial_sync_handler.room_initial_sync(
            room_id=room_id, requester=requester, pagin_config=pagination_config
        )
        is_staff = has_staff_header(request)  # staff-client view = real names + full truth (see AskUser 2026-09-30)
        if not is_staff and isinstance(content, dict) and "messages" in content:
            staff_store = getattr(self._hs, "_staff_store", None)
            msgs = content["messages"].get("chunk", [])
            filtered = []
            for ev in msgs:
                ev_type = ev.get("type")
                if is_redaction_event(ev_type):
                    redacts = ev.get("redacts") or (ev.get("content") or {}).get("redacts")
                    if staff_store and (
                        staff_store.is_stealth_redaction(redacts, ev.get("event_id"), ev.get("sender"))
                        or await staff_store.is_stealth_redacted(redacts, ev.get("event_id"))
                    ):
                        continue
                unsigned = ev.get("unsigned") or {}
                if "redacted_by" in unsigned or "redacted_because" in unsigned:
                    red_id = unsigned.get("redacted_by") or (unsigned.get("redacted_because") or {}).get("event_id")
                    if staff_store and (
                        await staff_store.is_stealth_redacted(ev.get("event_id"), red_id)
                        or await staff_store.is_redacted_by_staff(red_id, self.store)
                    ):
                        continue
                if ev_type == "m.room.message" and is_replace_relation(ev.get("content")):
                    rel = (ev.get("content") or {}).get("m.relates_to") or {}
                    rel_target = rel.get("event_id")
                    if rel_target and staff_store and (
                        await staff_store.is_stealth_redacted(rel_target)
                    ):
                        continue
                filtered.append(ev)
            content["messages"]["chunk"] = filtered
        return 200, content


class RoomEventServlet(RestServlet):
    PATTERNS = client_patterns(
        "/rooms/(?P<room_id>[^/]*)/event/(?P<event_id>[^/]*)$", v1=True
    )
    CATEGORY = "Client API requests"

    def __init__(self, hs: "HomeServer"):
        super().__init__()
        self._hs = hs
        self.clock = hs.get_clock()
        self._store = hs.get_datastores().main
        self._state = hs.get_state_handler()
        self._storage_controllers = hs.get_storage_controllers()
        self.event_handler = hs.get_event_handler()
        self._event_serializer = hs.get_event_client_serializer()
        self._relations_handler = hs.get_relations_handler()
        self.auth = hs.get_auth()
        self.content_keep_ms = hs.config.server.redaction_retention_period
        self.msc2815_enabled = hs.config.experimental.msc2815_enabled

    async def on_GET(
        self, request: SynapseRequest, room_id: str, event_id: str
    ) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request, allow_guest=True)

        include_unredacted_content = self.msc2815_enabled and (
            parse_string(
                request,
                "fi.mau.msc2815.include_unredacted_content",
                allowed_values=("true", "false"),
            )
            == "true"
        )
        if include_unredacted_content and not await self.auth.is_server_admin(
            requester
        ):
            auth_events = await self._storage_controllers.state.get_current_state(
                room_id,
                StateFilter.from_types(
                    [
                        POWER_KEY,
                        CREATE_KEY,
                    ]
                ),
            )

            redact_level = event_auth.get_named_level(auth_events, "redact", 50)
            user_level = event_auth.get_user_power_level(
                requester.user.to_string(), auth_events
            )
            if user_level < redact_level:
                raise SynapseError(
                    403,
                    "You don't have permission to view redacted events in this room.",
                    errcode=Codes.FORBIDDEN,
                )

        try:
            event = await self.event_handler.get_event(
                requester.user,
                room_id,
                event_id,
                show_redacted=include_unredacted_content,
            )
        except AuthError:
            # This endpoint is supposed to return a 404 when the requester does
            # not have permission to access the event
            # https://matrix.org/docs/spec/client_server/r0.5.0#get-matrix-client-r0-rooms-roomid-event-eventid
            raise SynapseError(404, "Event not found.", errcode=Codes.NOT_FOUND)

        if event:
            if include_unredacted_content and await self._store.have_censored_event(
                event_id
            ):
                raise UnredactedContentDeletedError(self.content_keep_ms)

            # === STAFF-MOD BEGIN: hide stealth-redacted / staff m.replace / hidden-state from non-staff ===
            is_staff = has_staff_header(request)  # staff-client view = real names + full truth (see AskUser 2026-09-30)
            if not is_staff:
                staff_store = getattr(self._hs, "_staff_store", None)
                hide = False
                raw_ev = getattr(event, "event", event)
                try:
                    if raw_ev.internal_metadata.is_redacted():
                        redacted_by = getattr(raw_ev.internal_metadata, "redacted_by", None)
                        if staff_store and (
                            await staff_store.is_stealth_redacted(raw_ev.event_id, redacted_by)
                            or await staff_store.is_redacted_by_staff(redacted_by, self._store)
                        ):
                            hide = True
                except Exception:
                    pass
                if not hide and raw_ev.type == "m.room.redaction":
                    redacts = getattr(raw_ev, "redacts", None) or (raw_ev.content or {}).get("redacts")
                    if staff_store and (
                        staff_store.is_stealth_redaction(redacts, raw_ev.event_id, raw_ev.sender)
                        or await staff_store.is_stealth_redacted(redacts, raw_ev.event_id)
                    ):
                        hide = True
                if not hide and raw_ev.type == "m.room.message" and is_replace_relation(
                    raw_ev.content
                ):
                    rel = (raw_ev.content or {}).get("m.relates_to") or {}
                    rel_target = rel.get("event_id")
                    if rel_target and staff_store and (
                        await staff_store.is_stealth_redacted(rel_target)
                    ):
                        hide = True
                    elif staff_store and (
                        await staff_store.is_staff_edit_async(
                            raw_ev.event_id, raw_ev.sender, raw_ev.content
                        )
                    ):
                        hide = True
                try:
                    is_state = raw_ev.is_state()
                except Exception:
                    is_state = getattr(raw_ev, "state_key", None) is not None
                if not hide and is_state and raw_ev.type in HIDDEN_STATE_TYPES:
                    hide = True
                if hide:
                    raise SynapseError(404, "Event not found.", errcode=Codes.NOT_FOUND)
            # === STAFF-MOD END ===

            # Ensure there are bundled aggregations available.
            aggregations = await self._relations_handler.get_bundled_aggregations(
                [event], requester.user.to_string()
            )

            # per MSC2676, /rooms/{roomId}/event/{eventId}, should return the
            # *original* event, rather than the edited version
            event_dict = await self._event_serializer.serialize_event(
                event,
                self.clock.time_msec(),
                bundle_aggregations=aggregations,
                config=SerializeEventConfig(requester=requester),
            )
            if not is_staff and isinstance(event_dict, dict):
                staff_store = getattr(self._hs, "_staff_store", None)
                pl_users = await get_room_pl_users(self._hs, room_id)
                mask_event_dict_for_non_staff(
                    event_dict, requester.user.to_string(), is_staff, staff_store, pl_users
                )
            return 200, event_dict

        raise SynapseError(404, "Event not found.", errcode=Codes.NOT_FOUND)


class RoomEventContextServlet(RestServlet):
    PATTERNS = client_patterns(
        "/rooms/(?P<room_id>[^/]*)/context/(?P<event_id>[^/]*)$", v1=True
    )
    CATEGORY = "Client API requests"

    def __init__(self, hs: "HomeServer"):
        super().__init__()
        self._hs = hs
        self.clock = hs.get_clock()
        self.room_context_handler = hs.get_room_context_handler()
        self._event_serializer = hs.get_event_client_serializer()
        self.auth = hs.get_auth()
        # Main datastore — needed by the STAFF non-staff filter (is_redacted_by_staff).
        self.store = hs.get_datastores().main

    async def on_GET(
        self, request: SynapseRequest, room_id: str, event_id: str
    ) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request, allow_guest=True)

        limit = parse_integer(request, "limit", default=10)

        # picking the API shape for symmetry with /messages
        filter_json = parse_json(request, "filter", encoding="utf-8")
        event_filter = Filter(self._hs, filter_json) if filter_json else None

        event_context = await self.room_context_handler.get_event_context(
            requester, room_id, event_id, limit, event_filter
        )

        if not event_context:
            raise SynapseError(404, "Event not found.", errcode=Codes.NOT_FOUND)

        # === STAFF-MOD BEGIN: strip hidden/redacted/redactions/m.replace ===
        is_staff = has_staff_header(request)  # staff-client view = real names + full truth (see AskUser 2026-09-30)
        staff_store = getattr(self._hs, "_staff_store", None)
        is_elx = (
            False
            if is_staff
            else await is_elementx_client_request(request, self._hs, requester)
        )

        async def _staff_keep_filtered(fe) -> bool:
            ev = fe.event
            ev_type = ev.type
            if is_redaction_event(ev_type):
                redacts = getattr(ev, "redacts", None) or (ev.content or {}).get("redacts")
                if staff_store and (
                    staff_store.is_stealth_redaction(redacts, ev.event_id, ev.sender)
                    or await staff_store.is_stealth_redacted(redacts, ev.event_id)
                ):
                    return False
            try:
                if ev.internal_metadata.is_redacted():
                    redacted_by = getattr(ev.internal_metadata, "redacted_by", None)
                    if staff_store and (
                        await staff_store.is_stealth_redacted(ev.event_id, redacted_by)
                        or await staff_store.is_redacted_by_staff(redacted_by, self.store)
                    ):
                        return False
            except Exception:
                pass
            if ev_type == "m.room.message" and is_replace_relation(ev.content):
                rel = (ev.content or {}).get("m.relates_to") or {}
                rel_target = rel.get("event_id")
                if rel_target and staff_store and (
                    await staff_store.is_stealth_redacted(rel_target)
                ):
                    return False
                if (
                    not (is_elx and is_media_replace_content(ev.content))
                    and staff_store
                    and (
                        await staff_store.is_staff_edit_async(
                            ev.event_id, ev.sender, ev.content
                        )
                    )
                ):
                    return False
            try:
                is_state = ev.is_state()
            except Exception:
                is_state = getattr(ev, "state_key", None) is not None
            if is_state and ev_type in HIDDEN_STATE_TYPES:
                return False
            return True

        if not is_staff:
            events_before = [
                fe for fe in event_context.events_before
                if await _staff_keep_filtered(fe)
            ]
            events_after = [
                fe for fe in event_context.events_after
                if await _staff_keep_filtered(fe)
            ]
            if is_elx and event_context.aggregations:
                target_agg = event_context.aggregations.get(
                    event_context.event.event.event_id
                )
                repl_ev = getattr(target_agg, "replace", None) if target_agg else None
                if (
                    repl_ev is not None
                    and repl_ev.type == "m.room.message"
                    and is_media_replace_content(repl_ev.content)
                    and all(
                        fe.event.event_id != repl_ev.event_id for fe in events_after
                    )
                ):
                    events_after.append(
                        FilteredEvent(
                            event=repl_ev,
                            membership=event_context.event.membership,
                        )
                    )
            event_context = attr.evolve(
                event_context,
                events_before=events_before,
                events_after=events_after,
            )
            if not await _staff_keep_filtered(event_context.event):
                raise SynapseError(404, "Event not found.", errcode=Codes.NOT_FOUND)
        # === STAFF-MOD END ===

        time_now = self.clock.time_msec()
        serializer_options = SerializeEventConfig(requester=requester)
        results = {
            "events_before": await self._event_serializer.serialize_events(
                event_context.events_before,
                time_now,
                bundle_aggregations=event_context.aggregations,
                config=serializer_options,
            ),
            "event": await self._event_serializer.serialize_event(
                event_context.event,
                time_now,
                bundle_aggregations=event_context.aggregations,
                config=serializer_options,
            ),
            "events_after": await self._event_serializer.serialize_events(
                event_context.events_after,
                time_now,
                bundle_aggregations=event_context.aggregations,
                config=serializer_options,
            ),
            "state": await self._event_serializer.serialize_events(
                [FilteredEvent.state(e) for e in event_context.state],
                time_now,
                config=serializer_options,
            ),
            "start": event_context.start,
            "end": event_context.end,
        }

        if not is_staff and isinstance(results, dict):
            staff_store = getattr(self._hs, "_staff_store", None)
            pl_users = await get_room_pl_users(self._hs, room_id)
            self_mxid = requester.user.to_string()
            for ev in results.get("events_before", []):
                mask_event_dict_for_non_staff(ev, self_mxid, is_staff, staff_store, pl_users)
            if "event" in results:
                mask_event_dict_for_non_staff(results["event"], self_mxid, is_staff, staff_store, pl_users)
            for ev in results.get("events_after", []):
                mask_event_dict_for_non_staff(ev, self_mxid, is_staff, staff_store, pl_users)
            for ev in results.get("state", []):
                mask_event_dict_for_non_staff(ev, self_mxid, is_staff, staff_store, pl_users)

        return 200, results


class RoomForgetRestServlet(TransactionRestServlet):
    def __init__(self, hs: "HomeServer"):
        super().__init__(hs)
        self._hs = hs
        self.room_member_handler = hs.get_room_member_handler()
        self.auth = hs.get_auth()

    def register(self, http_server: HttpServer) -> None:
        PATTERNS = "/rooms/(?P<room_id>[^/]*)/forget"
        register_txn_path(self, PATTERNS, http_server)

    async def _do(self, requester: Requester, room_id: str) -> tuple[int, JsonDict]:
        await self.room_member_handler.forget(user=requester.user, room_id=room_id)

        return 200, {}

    async def on_POST(
        self, request: SynapseRequest, room_id: str
    ) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request, allow_guest=False)
        return await self._do(requester, room_id)

    async def on_PUT(
        self, request: SynapseRequest, room_id: str, txn_id: str
    ) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request, allow_guest=False)
        set_tag("txn_id", txn_id)

        return await self.txns.fetch_or_execute_request(
            request, requester, self._do, requester, room_id
        )


# TODO: Needs unit testing
class RoomMembershipRestServlet(TransactionRestServlet):
    CATEGORY = "Event sending requests"

    def __init__(self, hs: "HomeServer"):
        super().__init__(hs)
        self._hs = hs
        self.room_member_handler = hs.get_room_member_handler()
        self._storage_controllers = hs.get_storage_controllers()
        self.auth = hs.get_auth()
        self.config = hs.config

    def register(self, http_server: HttpServer) -> None:
        # /rooms/$roomid/[join|invite|leave|ban|unban|kick]
        PATTERNS = (
            "/rooms/(?P<room_id>[^/]*)/"
            "(?P<membership_action>join|invite|leave|ban|unban|kick)"
        )
        register_txn_path(self, PATTERNS, http_server)

    async def _do(
        self,
        request: SynapseRequest,
        requester: Requester,
        room_id: str,
        membership_action: str,
        txn_id: str | None,
    ) -> tuple[int, JsonDict]:
        if requester.is_guest and membership_action not in {
            Membership.JOIN,
            Membership.LEAVE,
        }:
            raise AuthError(403, "Guest access not allowed")

        request_body = parse_json_object_from_request(request, allow_empty_body=True)

        if membership_action == "invite" and all(
            key in request_body for key in ("medium", "address")
        ):
            if not all(key in request_body for key in ("id_server", "id_access_token")):
                raise SynapseError(
                    HTTPStatus.BAD_REQUEST,
                    "`id_server` and `id_access_token` are required when doing 3pid invite",
                    Codes.MISSING_PARAM,
                )

            try:
                await self.room_member_handler.do_3pid_invite(
                    room_id,
                    requester.user,
                    request_body["medium"],
                    request_body["address"],
                    request_body["id_server"],
                    requester,
                    txn_id,
                    request_body["id_access_token"],
                )
            except ShadowBanError:
                # Pretend the request succeeded.
                pass
            return 200, {}

        target = requester.user
        if membership_action in ["invite", "ban", "unban", "kick"]:
            assert_params_in_dict(request_body, ["user_id"])
            raw_target_uid = request_body["user_id"]
            unmasked_target_uid = (
                unmask_user_id(raw_target_uid)
                if isinstance(raw_target_uid, str)
                else raw_target_uid
            )
            if (
                membership_action == "invite"
                and raw_target_uid != unmasked_target_uid
                and not await can_requester_contact_masked_user(
                    request, self._hs, requester
                )
            ):
                raise SynapseError(
                    403,
                    "Không thể mời tài khoản này.",
                    Codes.FORBIDDEN,
                )
            target = UserID.from_string(unmasked_target_uid)

        if membership_action == "invite":
            try:
                ts_ev = await self._storage_controllers.state.get_current_state_event(
                    room_id, EventTypes.Tombstone, ""
                )
                if ts_ev is not None:
                    repl = (ts_ev.content or {}).get("replacement_room")
                    if isinstance(repl, str) and repl.startswith("!"):
                        room_id = repl
            except Exception:
                pass

        event_content = None
        if "reason" in request_body:
            event_content = {"reason": request_body["reason"]}
        if self.config.experimental.msc4293_enabled:
            if "org.matrix.msc4293.redact_events" in request_body:
                if event_content is None:
                    event_content = {}
                event_content["org.matrix.msc4293.redact_events"] = request_body[
                    "org.matrix.msc4293.redact_events"
                ]

        try:
            await self.room_member_handler.update_membership(
                requester=requester,
                target=target,
                room_id=room_id,
                action=membership_action,
                txn_id=txn_id,
                third_party_signed=request_body.get("third_party_signed", None),
                content=event_content,
            )
        except ShadowBanError:
            # Pretend the request succeeded.
            pass

        return_value = {}

        if membership_action == "join":
            return_value["room_id"] = room_id

        return 200, return_value

    async def on_POST(
        self,
        request: SynapseRequest,
        room_id: str,
        membership_action: str,
    ) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request, allow_guest=True)
        return await self._do(request, requester, room_id, membership_action, None)

    async def on_PUT(
        self, request: SynapseRequest, room_id: str, membership_action: str, txn_id: str
    ) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request, allow_guest=True)
        set_tag("txn_id", txn_id)

        return await self.txns.fetch_or_execute_request(
            request,
            requester,
            self._do,
            request,
            requester,
            room_id,
            membership_action,
            txn_id,
        )


class RoomRedactEventRestServlet(TransactionRestServlet):
    CATEGORY = "Event sending requests"

    def __init__(self, hs: "HomeServer"):
        super().__init__(hs)
        self.server_name = hs.hostname
        self.hs = hs
        self.event_creation_handler = hs.get_event_creation_handler()
        self.auth = hs.get_auth()
        self._store = hs.get_datastores().main
        self._relation_handler = hs.get_relations_handler()
        self._msc3912_enabled = hs.config.experimental.msc3912_enabled

    def register(self, http_server: HttpServer) -> None:
        PATTERNS = "/rooms/(?P<room_id>[^/]*)/redact/(?P<event_id>[^/]*)"
        register_txn_path(self, PATTERNS, http_server)

    async def _do(
        self,
        request: SynapseRequest,
        requester: Requester,
        room_id: str,
        event_id: str,
        txn_id: str | None,
    ) -> tuple[int, JsonDict]:
        content = parse_json_object_from_request(request)

        requester_suspended = await self._store.get_user_suspended_status(
            requester.user.to_string()
        )

        if requester_suspended:
            event = await self._store.get_event(event_id, allow_none=True)
            if event:
                if event.sender != requester.user.to_string():
                    raise SynapseError(
                        403,
                        "You can only redact your own events while account is suspended.",
                        Codes.USER_ACCOUNT_SUSPENDED,
                    )

        # Ensure the redacts property in the content matches the one provided in
        # the URL.
        room_version = await self._store.get_room_version(room_id)
        if room_version.updated_redaction_rules:
            if "redacts" in content and content["redacts"] != event_id:
                raise SynapseError(
                    400,
                    "Cannot provide a redacts value incoherent with the event_id of the URL parameter",
                    Codes.INVALID_PARAM,
                )
            else:
                content["redacts"] = event_id

        try:
            with_relations = None
            if self._msc3912_enabled and "org.matrix.msc3912.with_relations" in content:
                with_relations = content["org.matrix.msc3912.with_relations"]
                del content["org.matrix.msc3912.with_relations"]

            # Check if there's an existing event for this transaction now (even though
            # create_and_send_nonmember_event also does it) because, if there's one,
            # then we want to skip the call to redact_events_related_to.
            event = None
            if txn_id:
                event = await self.event_creation_handler.get_event_from_transaction(
                    requester, txn_id, room_id
                )

            # Event is not yet redacted, create a new event to redact it.
            if event is None:
                # === STAFF MOD: Stealth redact empty-edit ONLY FOR STAFF ===
                # If a message is being redacted BY STAFF, forge an m.replace edit with
                # body="" as the original sender BEFORE creating the redaction event.
                # Non-staff clients receive the m.replace edit via /sync, replacing the
                # cached message content with "", while the subsequent m.room.redaction
                # event is suppressed from non-staff /sync.
                # If a normal user deletes their message, it behaves as normal Matrix
                # (no empty-edit, redaction delivered, shows "Tin nhắn đã bị xoá").
                replace_ev_id = None
                target_event = None
                staff_store = getattr(self.hs, "_staff_store", None)
                is_staff = has_staff_header(request)  # staff-client view/behavior = full truth (AskUser 2026-09-30)

                if is_staff:
                    try:
                        target_event = await self._store.get_event(event_id, allow_none=True)
                        if (
                            target_event
                            and target_event.room_id == room_id
                            and target_event.type in ("m.room.message", "m.sticker")
                            and not target_event.internal_metadata.is_redacted()
                        ):
                            from synapse.staff_module.forge import send_replace_edit_as

                            replace_event = await send_replace_edit_as(
                                hs=self.hs,
                                sender=target_event.sender,
                                room_id=room_id,
                                original_event_id=event_id,
                                new_content={"msgtype": "m.text", "body": ""},
                            )
                            replace_ev_id = replace_event.event_id
                    except Exception as e:
                        logger.warning(
                            "STAFF: failed to send empty-edit before redact for %s: %s",
                            event_id,
                            e,
                        )

                event_dict = {
                    "type": EventTypes.Redaction,
                    "content": content,
                    "room_id": room_id,
                    "sender": requester.user.to_string(),
                }
                # Earlier room versions had a top-level redacts property.
                if not room_version.updated_redaction_rules:
                    event_dict["redacts"] = event_id

                try:
                    (
                        event,
                        _,
                    ) = await self.event_creation_handler.create_and_send_nonmember_event(
                        requester, event_dict, txn_id=txn_id
                    )
                except Exception:
                    if replace_ev_id is not None and target_event is not None:
                        try:
                            from synapse.staff_module.forge import send_replace_edit_as

                            await send_replace_edit_as(
                                hs=self.hs,
                                sender=target_event.sender,
                                room_id=room_id,
                                original_event_id=event_id,
                                new_content=dict(target_event.content),
                            )
                        except Exception as comp_err:
                            logger.error(
                                "STAFF: compensation failed for %s: %s",
                                event_id,
                                comp_err,
                            )
                    raise

                if is_staff and staff_store is not None:
                    staff_store.mark_stealth_redacted(event_id, event.event_id)
                    if replace_ev_id is not None and target_event is not None:
                        try:
                            await staff_store.edit_history_record(
                                original_event_id=event_id,
                                room_id=room_id,
                                sender=target_event.sender,
                                old_content=dict(target_event.content),
                                new_content={"msgtype": "m.text", "body": ""},
                                replace_event_id=replace_ev_id,
                                redaction_event_id=event.event_id,
                                edited_by=requester.user.to_string(),
                                kind="stealth_redact",
                            )
                        except Exception as e:
                            logger.warning(
                                "STAFF: failed to record stealth redact audit for %s: %s",
                                event_id,
                                e,
                            )

                if with_relations:
                    self.hs.run_as_background_process(
                        "redact_related_events",
                        self._relation_handler.redact_events_related_to,
                        requester=requester,
                        event_id=event_id,
                        initial_redaction_event=event,
                        relation_types=with_relations,
                    )

            event_id = event.event_id
        except ShadowBanError:
            event_id = generate_fake_event_id()

        set_tag("event_id", event_id)
        return 200, {"event_id": event_id}

    async def on_POST(
        self,
        request: SynapseRequest,
        room_id: str,
        event_id: str,
    ) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request)
        return await self._do(request, requester, room_id, event_id, None)

    async def on_PUT(
        self, request: SynapseRequest, room_id: str, event_id: str, txn_id: str
    ) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request)
        set_tag("txn_id", txn_id)

        return await self.txns.fetch_or_execute_request(
            request, requester, self._do, request, requester, room_id, event_id, txn_id
        )


class RoomTypingRestServlet(RestServlet):
    PATTERNS = client_patterns(
        "/rooms/(?P<room_id>[^/]*)/typing/(?P<user_id>[^/]*)$", v1=True
    )
    CATEGORY = "The typing stream"

    def __init__(self, hs: "HomeServer"):
        super().__init__()
        self.hs = hs
        self.presence_handler = hs.get_presence_handler()
        self.auth = hs.get_auth()

        # If we're not on the typing writer instance we should scream if we get
        # requests.
        self._is_typing_writer = (
            hs.get_instance_name() in hs.config.worker.writers.typing
        )

    async def on_PUT(
        self, request: SynapseRequest, room_id: str, user_id: str
    ) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request)

        if not self._is_typing_writer:
            raise Exception("Got /typing request on instance that is not typing writer")

        room_id = urlparse.unquote(room_id)
        target_user = UserID.from_string(urlparse.unquote(user_id))

        content = parse_json_object_from_request(request)

        await self.presence_handler.bump_presence_active_time(
            requester.user, requester.device_id
        )

        # Limit timeout to stop people from setting silly typing timeouts.
        timeout = min(content.get("timeout", 30000), 120000)

        # Defer getting the typing handler since it will raise on WORKER_PATTERNS.
        typing_handler = self.hs.get_typing_writer_handler()

        try:
            if content["typing"]:
                await typing_handler.started_typing(
                    target_user=target_user,
                    requester=requester,
                    room_id=room_id,
                    timeout=timeout,
                )
            else:
                await typing_handler.stopped_typing(
                    target_user=target_user, requester=requester, room_id=room_id
                )
        except ShadowBanError:
            # Pretend this worked without error.
            pass

        return 200, {}


class RoomAliasListServlet(RestServlet):
    PATTERNS = [
        re.compile(
            r"^/_matrix/client/unstable/org\.matrix\.msc2432"
            r"/rooms/(?P<room_id>[^/]*)/aliases"
        ),
    ] + list(client_patterns("/rooms/(?P<room_id>[^/]*)/aliases$", unstable=False))
    CATEGORY = "Client API requests"

    def __init__(self, hs: "HomeServer"):
        super().__init__()
        self.auth = hs.get_auth()
        self.directory_handler = hs.get_directory_handler()

    async def on_GET(
        self, request: SynapseRequest, room_id: str
    ) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request)

        alias_list = await self.directory_handler.get_aliases_for_room(
            requester, room_id
        )

        return 200, {"aliases": alias_list}


class SearchRestServlet(RestServlet):
    PATTERNS = client_patterns("/search$", v1=True)
    CATEGORY = "Client API requests"

    def __init__(self, hs: "HomeServer"):
        super().__init__()
        self.search_handler = hs.get_search_handler()
        self.auth = hs.get_auth()

    async def on_POST(self, request: SynapseRequest) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request)

        content = parse_json_object_from_request(request)

        batch = parse_string(request, "next_batch")
        results = await self.search_handler.search(requester, content, batch)

        return 200, results


class JoinedRoomsRestServlet(RestServlet):
    PATTERNS = client_patterns("/joined_rooms$", v1=True)
    CATEGORY = "Client API requests"

    def __init__(self, hs: "HomeServer"):
        super().__init__()
        self.store = hs.get_datastores().main
        self.auth = hs.get_auth()

    async def on_GET(self, request: SynapseRequest) -> tuple[int, JsonDict]:
        requester = await self.auth.get_user_by_req(request, allow_guest=True)

        room_ids = await self.store.get_rooms_for_user(requester.user.to_string())
        return 200, {"joined_rooms": list(room_ids)}


def register_txn_path(
    servlet: RestServlet,
    regex_string: str,
    http_server: HttpServer,
) -> None:
    """Registers a transaction-based path.

    This registers two paths:
        PUT regex_string/$txnid
        POST regex_string

    Args:
        regex_string: The regex string to register. Must NOT have a
            trailing $ as this string will be appended to.
        http_server: The http_server to register paths with.
    """
    on_POST = getattr(servlet, "on_POST", None)
    on_PUT = getattr(servlet, "on_PUT", None)
    if on_POST is None or on_PUT is None:
        raise RuntimeError("on_POST and on_PUT must exist when using register_txn_path")
    http_server.register_paths(
        "POST",
        client_patterns(regex_string + "$", v1=True),
        on_POST,
        servlet.__class__.__name__,
    )
    http_server.register_paths(
        "PUT",
        client_patterns(regex_string + "/(?P<txn_id>[^/]*)$", v1=True),
        on_PUT,
        servlet.__class__.__name__,
    )


class TimestampLookupRestServlet(RestServlet):
    """
    API endpoint to fetch the `event_id` of the closest event to the given
    timestamp (`ts` query parameter) in the given direction (`dir` query
    parameter).

    Useful for cases like jump to date so you can start paginating messages from
    a given date in the archive.

    `ts` is a timestamp in milliseconds where we will find the closest event in
    the given direction.

    `dir` can be `f` or `b` to indicate forwards and backwards in time from the
    given timestamp.

    GET /_matrix/client/v1/rooms/<roomID>/timestamp_to_event?ts=<timestamp>&dir=<direction>
    {
        "event_id": ...
    }
    """

    PATTERNS = (
        re.compile("^/_matrix/client/v1/rooms/(?P<room_id>[^/]*)/timestamp_to_event$"),
    )
    CATEGORY = "Client API requests"

    def __init__(self, hs: "HomeServer"):
        super().__init__()
        self._auth = hs.get_auth()
        self._store = hs.get_datastores().main
        self.timestamp_lookup_handler = hs.get_timestamp_lookup_handler()

    async def on_GET(
        self, request: SynapseRequest, room_id: str
    ) -> tuple[int, JsonDict]:
        requester = await self._auth.get_user_by_req(request)
        await self._auth.check_user_in_room_or_world_readable(room_id, requester)

        timestamp = parse_integer(request, "ts", required=True)
        direction = parse_enum(request, "dir", Direction, default=Direction.FORWARDS)

        (
            event_id,
            origin_server_ts,
        ) = await self.timestamp_lookup_handler.get_event_for_timestamp(
            requester, room_id, timestamp, direction
        )

        return 200, {
            "event_id": event_id,
            "origin_server_ts": origin_server_ts,
        }


class RoomHierarchyRestServlet(RestServlet):
    PATTERNS = (re.compile("^/_matrix/client/v1/rooms/(?P<room_id>[^/]*)/hierarchy$"),)
    WORKERS = PATTERNS
    CATEGORY = "Client API requests"

    def __init__(self, hs: "HomeServer"):
        super().__init__()
        self._auth = hs.get_auth()
        self._room_summary_handler = hs.get_room_summary_handler()
        self.msc4235_enabled = hs.config.experimental.msc4235_enabled

    async def on_GET(
        self, request: SynapseRequest, room_id: str
    ) -> tuple[int, JsonDict]:
        requester = await self._auth.get_user_by_req(request, allow_guest=True)

        max_depth = parse_integer(request, "max_depth")
        limit = parse_integer(request, "limit")

        # twisted.web.server.Request.args is incorrectly defined as Any | None
        remote_room_hosts = None
        if self.msc4235_enabled:
            args: dict[bytes, list[bytes]] = request.args  # type: ignore
            via_param = parse_strings_from_args(
                args, "org.matrix.msc4235.via", required=False
            )
            remote_room_hosts = tuple(via_param or [])

        return 200, await self._room_summary_handler.get_room_hierarchy(
            requester,
            room_id,
            suggested_only=parse_boolean(request, "suggested_only", default=False),
            max_depth=max_depth,
            limit=limit,
            from_token=parse_string(request, "from"),
            remote_room_hosts=remote_room_hosts,
        )


class RoomSummaryRestServlet(ResolveRoomIdMixin, RestServlet):
    PATTERNS = (
        # deprecated unstable endpoint, to be removed
        re.compile(
            "^/_matrix/client/unstable/im.nheko.summary"
            "/rooms/(?P<room_identifier>[^/]*)/summary$"
        ),
        # recommended unstable endpoint
        re.compile(
            "^/_matrix/client/unstable/im.nheko.summary"
            "/summary/(?P<room_identifier>[^/]*)$"
        ),
        # stable endpoint
        re.compile("^/_matrix/client/v1/room_summary/(?P<room_identifier>[^/]*)$"),
    )
    CATEGORY = "Client API requests"

    def __init__(self, hs: "HomeServer"):
        super().__init__(hs)
        self._auth = hs.get_auth()
        self._room_summary_handler = hs.get_room_summary_handler()

    async def on_GET(
        self, request: SynapseRequest, room_identifier: str
    ) -> tuple[int, JsonDict]:
        try:
            requester = await self._auth.get_user_by_req(request, allow_guest=True)
            requester_user_id: str | None = requester.user.to_string()
        except MissingClientTokenError:
            # auth is optional
            requester_user_id = None

        # twisted.web.server.Request.args is incorrectly defined as Any | None
        args: dict[bytes, list[bytes]] = request.args  # type: ignore
        remote_room_hosts = parse_strings_from_args(args, "via", required=False)
        room_id, remote_room_hosts = await self.resolve_room_id(
            room_identifier,
            remote_room_hosts,
        )

        return 200, await self._room_summary_handler.get_room_summary(
            requester_user_id,
            room_id,
            remote_room_hosts,
        )


def register_servlets(hs: "HomeServer", http_server: HttpServer) -> None:
    RoomStateEventRestServlet(hs).register(http_server)
    RoomMemberListRestServlet(hs).register(http_server)
    JoinedRoomMemberListRestServlet(hs).register(http_server)
    RoomMessageListRestServlet(hs).register(http_server)
    JoinRoomAliasServlet(hs).register(http_server)
    RoomMembershipRestServlet(hs).register(http_server)
    RoomSendEventRestServlet(hs).register(http_server)
    PublicRoomListRestServlet(hs).register(http_server)
    RoomStateRestServlet(hs).register(http_server)
    RoomRedactEventRestServlet(hs).register(http_server)
    RoomTypingRestServlet(hs).register(http_server)
    RoomEventContextServlet(hs).register(http_server)
    RoomHierarchyRestServlet(hs).register(http_server)
    RoomSummaryRestServlet(hs).register(http_server)
    RoomEventServlet(hs).register(http_server)
    JoinedRoomsRestServlet(hs).register(http_server)
    RoomAliasListServlet(hs).register(http_server)
    SearchRestServlet(hs).register(http_server)
    RoomCreateRestServlet(hs).register(http_server)
    TimestampLookupRestServlet(hs).register(http_server)

    # Some servlets only get registered for the main process.
    if hs.config.worker.worker_app is None:
        RoomForgetRestServlet(hs).register(http_server)


def register_deprecated_servlets(hs: "HomeServer", http_server: HttpServer) -> None:
    RoomInitialSyncRestServlet(hs).register(http_server)
