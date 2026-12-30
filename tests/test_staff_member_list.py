"""Focused tests for the room-member visibility policy (Option A: full list + masking)."""

from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock

from synapse.staff_filter import get_visible_member_ids


class MemberListVisibilityTestCase(IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.owner = "@owner:test"
        self.viewer = "@viewer:test"
        self.staff = "@staff:test"
        self.low = "@low:test"
        self.mod = "@moderator:test"
        self.ordinary = "@ordinary:test"
        self.member_ids = [
            self.owner,
            self.viewer,
            self.staff,
            self.low,
            self.mod,
            self.ordinary,
        ]
        self.state = SimpleNamespace(get_current_state=AsyncMock())
        self.hs = SimpleNamespace(
            config=SimpleNamespace(staff=SimpleNamespace(staff_enabled=True)),
            _staff_store=SimpleNamespace(is_staff_user=lambda u: u == self.staff),
            get_storage_controllers=lambda: SimpleNamespace(state=self.state),
        )

    async def visible(self, requester=None, request=None):
        return await get_visible_member_ids(
            self.hs,
            "!room:test",
            requester or self.viewer,
            iter(self.member_ids),
            request=request,
        )

    async def test_zero_power_viewer_receives_unrestricted_member_set(self) -> None:
        zero_power_members = [f"@member{i}:test" for i in range(900)]
        self.member_ids.extend(zero_power_members)
        self.assertIsNone(await self.visible())
        self.state.get_current_state.assert_not_awaited()

    async def test_staff_and_header_viewers_remain_unrestricted(self) -> None:
        self.assertIsNone(await self.visible(self.staff))
        headers = {b"X-STAFF-Client": b"1"}
        request = SimpleNamespace(getHeader=headers.get)
        self.assertIsNone(await self.visible(request=request))
        self.state.get_current_state.assert_not_awaited()
