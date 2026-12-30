"""Member enumeration for ordinary accounts (full masked list) and header-tagged STAFF clients."""

from types import SimpleNamespace

from synapse.api.constants import EventTypes
from synapse.rest import admin
from synapse.rest.client import login, room
from synapse.staff_filter import MEMBER_LIST_RESTRICTED, unmask_user_id

from tests.unittest import HomeserverTestCase


class StaffMemberListTestCase(HomeserverTestCase):
    servlets = [
        admin.register_servlets,
        login.register_servlets,
        room.register_servlets,
    ]

    def prepare(self, reactor, clock, hs):
        self.owner = self.register_user("owner", "pass")
        self.owner_token = self.login("owner", "pass")
        self.room_id = self.helper.create_room_as(
            self.owner, tok=self.owner_token, room_version="10"
        )
        self.users = {}
        self.tokens = {}
        for name in ("viewer", "staff", "ordinary", "power10", "power11"):
            user_id = self.register_user(name, "pass")
            token = self.login(name, "pass")
            self.users[name] = user_id
            self.tokens[name] = token
            self.helper.join(self.room_id, user_id, tok=token)

        self.power_levels = {
            "users": {
                self.owner: 100,
                self.users["power10"]: 10,
                self.users["power11"]: 11,
            },
            "users_default": 0,
        }
        self.set_power_levels()
        hs.config.staff.staff_enabled = True
        self.staff_ids = {self.users["staff"]}
        hs._staff_store = SimpleNamespace(is_staff_user=self.staff_ids.__contains__)

    def set_power_levels(self):
        self.helper.send_state(
            self.room_id,
            EventTypes.PowerLevels,
            self.power_levels,
            tok=self.owner_token,
        )

    def raw_members(self, name="viewer", endpoint="members", header=False, query=""):
        channel = self.make_request(
            "GET",
            f"/_matrix/client/v3/rooms/{self.room_id}/{endpoint}{query}",
            access_token=self.tokens[name],
            custom_headers=[(b"X-STAFF-Client", b"1")] if header else None,
        )
        self.assertEqual(channel.code, 200, channel.json_body)
        body = channel.json_body
        if endpoint == "joined_members":
            ids = set(body["joined"])
        else:
            ids = {event["state_key"] for event in body["chunk"]}
        return ids, body[MEMBER_LIST_RESTRICTED]

    def members(self, name="viewer", endpoint="members", header=False, query=""):
        ids, restricted = self.raw_members(name, endpoint, header, query)
        return {unmask_user_id(user_id) for user_id in ids}, restricted

    def test_zero_power_sees_all_members_with_low_power_peers_masked(self):
        expected_all = {self.owner, *self.users.values()}
        for endpoint in ("members", "joined_members"):
            raw_ids, restricted = self.raw_members(endpoint=endpoint)
            self.assertFalse(restricted)
            self.assertEqual(len(raw_ids), len(expected_all))
            # Owner (PL=100), staff, power11 (PL>=11), and viewer (self) stay unmasked
            self.assertIn(self.owner, raw_ids)
            self.assertIn(self.users["staff"], raw_ids)
            self.assertIn(self.users["power11"], raw_ids)
            self.assertIn(self.users["viewer"], raw_ids)
            # PL<11 non-staff peers are masked on the wire
            self.assertNotIn(self.users["ordinary"], raw_ids)
            self.assertNotIn(self.users["power10"], raw_ids)
            self.assertEqual({unmask_user_id(u) for u in raw_ids}, expected_all)

    def test_staff_client_header_sees_full_unmasked_list_for_zero_power_nonstaff(self):
        expected_all = {self.owner, *self.users.values()}
        for endpoint in ("members", "joined_members"):
            raw_ids, restricted = self.raw_members(endpoint=endpoint, header=True)
            self.assertEqual(raw_ids, expected_all)
            self.assertFalse(restricted)

    def test_staff_client_header_still_requires_room_access(self):
        self.register_user("outsider", "pass")
        token = self.login("outsider", "pass")
        for endpoint in ("members", "joined_members"):
            channel = self.make_request(
                "GET",
                f"/_matrix/client/v3/rooms/{self.room_id}/{endpoint}",
                access_token=token,
                custom_headers=[(b"X-STAFF-Client", b"1")],
            )
            self.assertEqual(channel.code, 403, channel.json_body)

    def test_membership_query_filters_by_membership(self):
        ids, restricted = self.members(query="?membership=invite")
        self.assertFalse(restricted)
        self.assertEqual(ids, set())
        ids, restricted = self.members(query="?membership=join")
        self.assertFalse(restricted)
        self.assertEqual(ids, {self.owner, *self.users.values()})

    def test_disabled_staff_module_preserves_full_list(self):
        self.hs.config.staff.staff_enabled = False
        for endpoint in ("members", "joined_members"):
            ids, restricted = self.members(endpoint=endpoint)
            self.assertFalse(restricted)
            self.assertEqual(ids, {self.owner, *self.users.values()})
