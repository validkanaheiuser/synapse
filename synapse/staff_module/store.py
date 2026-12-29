#
# STAFF mod — database access layer
#
# A thin wrapper over Synapse's DatabasePool that owns the staff_users,
# staff_settings, staff_scheduled_messages, staff_edit_history,
# staff_widget_*, staff_account_data_pushed tables defined in schema delta
# 95.  Holds an in-memory `set` of staff user_ids for the hot-path
# `is_staff_user` check called from the visibility / sync / member-list
# filters.
#

import json
import logging
import time
import uuid
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Set, Tuple

if TYPE_CHECKING:
    from synapse.server import HomeServer

logger = logging.getLogger(__name__)


def _now_ms() -> int:
    return int(time.time() * 1000)


def _new_id() -> str:
    return uuid.uuid4().hex


class StaffStore:
    """Holds all STAFF-mod DB helpers and the in-memory staff allowlist."""

    def __init__(self, hs: "HomeServer"):
        self._hs = hs
        self._db_pool = hs.get_datastores().main.db_pool
        self._staff_user_ids: Set[str] = set()
        self._non_staff_checked_ts: Dict[str, int] = {}
        self._user_classic_touch_ms: Dict[str, int] = {}
        self._user_elementx_touch_ms: Dict[str, int] = {}
        self._user_desktop_new_touch_ms: Dict[str, int] = {}
        self._user_last_client_kind: Dict[str, str] = {}
        self._stealth_original_event_ids: Set[str] = set()
        self._stealth_redaction_event_ids: Set[str] = set()
        self._staff_edit_event_ids: Set[str] = set()
        # Populated lazily by `prime_staff_cache` during module init.
        # Set once `ensure_schema` has run (or decided not to) in this process.
        self._schema_ensured = False

    # ------------------------------------------------------------------ schema

    def _runs_schema_ddl(self) -> bool:
        """Only the single process that runs Synapse's background tasks
        (main, or the `run_background_tasks_on` worker) issues DDL.  Every
        other worker only reads the staff tables, which the schema deltas
        (95/*.sql) already created.  Defaults to True when there is no
        worker config (single-process / test harnesses)."""
        worker = getattr(getattr(self._hs, "config", None), "worker", None)
        return bool(getattr(worker, "run_background_tasks", True))

    async def ensure_schema(self) -> None:
        """Idempotent upgrade DDL for databases created before the staff
        deltas gained these tables/indexes.

        Runs at most ONCE per process and only on the background-tasks
        process.  Until 2026-10-30 this DDL ran inside every
        `prime_staff_cache()` call, i.e. every `refresh_interval_sec` on
        all workers, dropping and re-creating the staff_widget_group_*
        unique indexes each minute (1.2M DDL statements in a month, 597
        Postgres deadlocks on 2026-10-28)."""
        if self._schema_ensured:
            return
        self._schema_ensured = True
        if not self._runs_schema_ddl():
            return

        def _ensure_dm_names_table(txn):
            txn.execute(
                "CREATE TABLE IF NOT EXISTS staff_dm_names ("
                "    user_id TEXT NOT NULL,"
                "    room_id TEXT NOT NULL,"
                "    original_name TEXT,"
                "    custom_name TEXT NOT NULL,"
                "    updated_ts BIGINT NOT NULL,"
                "    PRIMARY KEY (user_id, room_id)"
                ")"
            )
            try:
                txn.execute(
                    "CREATE INDEX IF NOT EXISTS staff_dm_names_user ON staff_dm_names (user_id)"
                )
            except Exception:
                pass

        try:
            await self._db_pool.runInteraction("staff_ensure_dm_names_table", _ensure_dm_names_table)
        except Exception:
            logger.exception("STAFF: error ensuring staff_dm_names table exists")

        def _ensure_dm_pinned_links_table(txn):
            txn.execute(
                "CREATE TABLE IF NOT EXISTS staff_dm_pinned_links ("
                "    room_id TEXT PRIMARY KEY,"
                "    staff_user TEXT NOT NULL,"
                "    event_id TEXT NOT NULL,"
                "    content_hash TEXT NOT NULL,"
                "    updated_ts BIGINT NOT NULL"
                ")"
            )

        try:
            await self._db_pool.runInteraction(
                "staff_ensure_dm_pinned_links_table", _ensure_dm_pinned_links_table
            )
        except Exception:
            logger.exception("STAFF: error ensuring staff_dm_pinned_links table exists")

        def _ensure_oauth2_bridge_tables(txn):
            txn.execute(
                "CREATE TABLE IF NOT EXISTS staff_oauth2_clients ("
                "    client_id TEXT PRIMARY KEY,"
                "    client_name TEXT,"
                "    redirect_uris_json TEXT NOT NULL,"
                "    metadata_json TEXT NOT NULL,"
                "    created_ts BIGINT NOT NULL"
                ")"
            )
            txn.execute(
                "CREATE TABLE IF NOT EXISTS staff_oauth2_codes ("
                "    code_hash TEXT PRIMARY KEY,"
                "    client_id TEXT NOT NULL,"
                "    redirect_uri TEXT NOT NULL,"
                "    scope TEXT NOT NULL,"
                "    code_challenge TEXT NOT NULL,"
                "    code_challenge_method TEXT NOT NULL,"
                "    user_id TEXT NOT NULL,"
                "    device_id TEXT NOT NULL,"
                "    access_token TEXT NOT NULL,"
                "    expires_ts BIGINT NOT NULL,"
                "    used INTEGER NOT NULL DEFAULT 0"
                ")"
            )
            txn.execute(
                "CREATE TABLE IF NOT EXISTS staff_oauth2_refresh_tokens ("
                "    refresh_hash TEXT PRIMARY KEY,"
                "    client_id TEXT NOT NULL,"
                "    user_id TEXT NOT NULL,"
                "    device_id TEXT NOT NULL,"
                "    access_token TEXT NOT NULL,"
                "    scope TEXT NOT NULL,"
                "    created_ts BIGINT NOT NULL"
                ")"
            )

        try:
            await self._db_pool.runInteraction(
                "staff_ensure_oauth2_bridge_tables", _ensure_oauth2_bridge_tables
            )
        except Exception:
            logger.exception("STAFF: error ensuring staff_oauth2_* tables exist")

        def _ensure_user_client_modes_table(txn):
            txn.execute(
                "CREATE TABLE IF NOT EXISTS staff_user_client_modes ("
                "    user_id TEXT PRIMARY KEY,"
                "    classic_last_ts BIGINT NOT NULL DEFAULT 0,"
                "    elementx_last_ts BIGINT NOT NULL DEFAULT 0,"
                "    desktop_new_last_ts BIGINT NOT NULL DEFAULT 0"
                ")"
            )
            try:
                txn.execute(
                    "ALTER TABLE staff_user_client_modes "
                    "ADD COLUMN IF NOT EXISTS desktop_new_last_ts BIGINT NOT NULL DEFAULT 0"
                )
            except Exception:
                pass
            try:
                txn.execute(
                    "CREATE INDEX IF NOT EXISTS staff_oauth2_refresh_user_device_idx "
                    "ON staff_oauth2_refresh_tokens (user_id, device_id)"
                )
            except Exception:
                pass
            txn.execute(
                "CREATE TABLE IF NOT EXISTS staff_media_replacements ("
                "    old_media_id TEXT PRIMARY KEY,"
                "    new_media_id TEXT NOT NULL,"
                "    room_id TEXT,"
                "    event_id TEXT,"
                "    updated_ts BIGINT NOT NULL"
                ")"
            )

        try:
            await self._db_pool.runInteraction(
                "staff_ensure_user_client_modes_table", _ensure_user_client_modes_table
            )
        except Exception:
            logger.exception("STAFF: error ensuring staff_user_client_modes table exists")

        def _ensure_user_profiles_table(txn):
            txn.execute(
                "CREATE TABLE IF NOT EXISTS staff_user_profiles ("
                "    user_id TEXT PRIMARY KEY,"
                "    full_name TEXT NOT NULL,"
                "    phone_number TEXT NOT NULL,"
                "    created_ts BIGINT NOT NULL,"
                "    updated_ts BIGINT NOT NULL"
                ")"
            )
            txn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS staff_user_profiles_phone_uniq "
                "ON staff_user_profiles (phone_number)"
            )

        try:
            await self._db_pool.runInteraction(
                "staff_ensure_user_profiles_table", _ensure_user_profiles_table
            )
        except Exception:
            logger.exception("STAFF: error ensuring staff_user_profiles table exists")

        def _ensure_widget_instances_table(txn):
            txn.execute(
                "CREATE TABLE IF NOT EXISTS staff_widget_room_instances ("
                "    instance_id TEXT PRIMARY KEY,"
                "    widget_id TEXT NOT NULL,"
                "    room_id TEXT NOT NULL,"
                "    injected_by TEXT NOT NULL,"
                "    last_state_event_id TEXT,"
                "    created_ts BIGINT NOT NULL"
                ")"
            )
            # Remove any existing duplicates so that unique index can be created cleanly
            try:
                txn.execute(
                    "DELETE FROM staff_widget_room_instances "
                    "WHERE instance_id NOT IN ("
                    "    SELECT MIN(instance_id) FROM staff_widget_room_instances "
                    "    GROUP BY widget_id, room_id"
                    ")"
                )
            except Exception:
                pass
            try:
                txn.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS staff_widget_room_instances_uniq "
                    "ON staff_widget_room_instances (widget_id, room_id)"
                )
            except Exception:
                pass

        try:
            await self._db_pool.runInteraction("staff_ensure_widget_instances_table", _ensure_widget_instances_table)
        except Exception:
            logger.exception("STAFF: error ensuring staff_widget_room_instances table and unique index")

        def _ensure_group_single_membership(txn):
            # Clean up duplicate user memberships across groups (keep lowest group_id)
            try:
                txn.execute(
                    "DELETE FROM staff_widget_group_members "
                    "WHERE EXISTS ("
                    "    SELECT 1 FROM staff_widget_group_members m2 "
                    "    WHERE m2.user_id = staff_widget_group_members.user_id "
                    "      AND m2.group_id < staff_widget_group_members.group_id"
                    ")"
                )
            except Exception:
                pass

            # Clean up duplicate widget memberships across groups (keep lowest group_id)
            try:
                txn.execute(
                    "DELETE FROM staff_widget_group_widgets "
                    "WHERE EXISTS ("
                    "    SELECT 1 FROM staff_widget_group_widgets w2 "
                    "    WHERE w2.widget_id = staff_widget_group_widgets.widget_id "
                    "      AND w2.group_id < staff_widget_group_widgets.group_id"
                    ")"
                )
            except Exception:
                pass

            # Replace non-unique indexes with UNIQUE indexes on user_id and widget_id
            try:
                txn.execute("DROP INDEX IF EXISTS staff_widget_group_members_u")
            except Exception:
                pass
            try:
                txn.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS staff_widget_group_members_u "
                    "ON staff_widget_group_members (user_id)"
                )
            except Exception:
                pass

            try:
                txn.execute("DROP INDEX IF EXISTS staff_widget_group_widgets_w")
            except Exception:
                pass
            try:
                txn.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS staff_widget_group_widgets_w "
                    "ON staff_widget_group_widgets (widget_id)"
                )
            except Exception:
                pass

        try:
            await self._db_pool.runInteraction("staff_ensure_group_single_membership", _ensure_group_single_membership)
        except Exception:
            logger.exception("STAFF: error ensuring group single membership constraints")

    # ------------------------------------------------------------------ users

    async def prime_staff_cache(self) -> None:
        """(Re)load the in-memory staff allowlist and edit caches.  Called at
        module init, from the periodic reloader (`refresh_interval_sec`) and
        from replication cache invalidations, so it must stay cheap: the
        schema DDL is delegated to `ensure_schema`, which no-ops after its
        first call."""
        await self.ensure_schema()

        rows = await self._db_pool.simple_select_list(
            table="staff_users",
            keyvalues=None,
            retcols=("user_id",),
            desc="staff_prime_cache",
        )
        # Synapse's simple_select_list returns list[tuple]; index by position.
        self._staff_user_ids = {r[0] for r in rows}
        logger.info("STAFF: primed staff allowlist with %d users", len(self._staff_user_ids))

        try:
            edit_rows = await self._db_pool.simple_select_list(
                table="staff_edit_history",
                keyvalues=None,
                retcols=("original_event_id", "replace_event_id", "redaction_event_id", "kind"),
                desc="staff_prime_edit_cache",
            )
            for r in edit_rows:
                orig_id, repl_id, red_id, kind = r[0], r[1], r[2], r[3]
                if kind == "stealth_redact":
                    if orig_id:
                        self._stealth_original_event_ids.add(orig_id)
                    if red_id:
                        self._stealth_redaction_event_ids.add(red_id)
                elif kind == "edit":
                    if repl_id:
                        self._staff_edit_event_ids.add(repl_id)
            logger.info(
                "STAFF: primed edit cache with %d stealth-redacts, %d staff-edits",
                len(self._stealth_original_event_ids),
                len(self._staff_edit_event_ids),
            )
        except Exception:
            logger.exception("STAFF: error priming edit cache from staff_edit_history")

    def is_staff_user(self, user_id: str) -> bool:
        return user_id in self._staff_user_ids

    async def is_staff_user_fresh(self, user_id: str) -> bool:
        """Check staff allowlist with indexed DB fallback on cache miss so a
        newly added staff member is recognized immediately across all 28
        workers without waiting for the 60s periodic reloader."""
        if not user_id:
            return False
        if user_id in self._staff_user_ids:
            return True
        now_ms = _now_ms()
        checked_at = self._non_staff_checked_ts.get(user_id)
        if checked_at is not None and (now_ms - checked_at) < 3000:
            return False
        try:
            found = await self._db_pool.simple_select_one_onecol(
                table="staff_users",
                keyvalues={"user_id": user_id},
                retcol="user_id",
                allow_none=True,
                desc="staff_is_staff_user_fresh",
            )
            if found is not None:
                self._staff_user_ids.add(user_id)
                self._non_staff_checked_ts.pop(user_id, None)
                return True
            if len(self._non_staff_checked_ts) > 4096:
                self._non_staff_checked_ts.clear()
            self._non_staff_checked_ts[user_id] = now_ms
        except Exception:
            logger.warning(
                "STAFF: error in is_staff_user_fresh for %s",
                user_id,
                exc_info=True,
            )
        return False

    def mark_stealth_redacted(
        self, original_event_id: str, redaction_event_id: Optional[str] = None
    ) -> None:
        if original_event_id:
            self._stealth_original_event_ids.add(original_event_id)
        if redaction_event_id:
            self._stealth_redaction_event_ids.add(redaction_event_id)

    def mark_staff_edit(self, replace_event_id: str) -> None:
        if replace_event_id:
            self._staff_edit_event_ids.add(replace_event_id)

    def is_stealth_event(self, event_id: str) -> bool:
        return event_id in self._stealth_original_event_ids

    def is_stealth_redaction(
        self,
        redacts_event_id: Optional[str] = None,
        redaction_event_id: Optional[str] = None,
        sender: Optional[str] = None,
    ) -> bool:
        if redaction_event_id and redaction_event_id in self._stealth_redaction_event_ids:
            return True
        if redacts_event_id and redacts_event_id in self._stealth_original_event_ids:
            return True
        if sender and self.is_staff_user(sender):
            return True
        return False

    def is_staff_edit(
        self,
        replace_event_id: Optional[str] = None,
        sender: Optional[str] = None,
    ) -> bool:
        if replace_event_id and replace_event_id in self._staff_edit_event_ids:
            return True
        if sender and self.is_staff_user(sender):
            return True
        return False

    async def is_stealth_redacted(
        self,
        original_event_id: Optional[str],
        redaction_event_id: Optional[str] = None,
    ) -> bool:
        if original_event_id and original_event_id in self._stealth_original_event_ids:
            return True
        if redaction_event_id and redaction_event_id in self._stealth_redaction_event_ids:
            return True

        try:
            if original_event_id:
                row = await self._db_pool.simple_select_one(
                    table="staff_edit_history",
                    keyvalues={"original_event_id": original_event_id, "kind": "stealth_redact"},
                    retcols=("edit_id",),
                    allow_none=True,
                    desc="staff_is_stealth_orig",
                )
                if row is not None:
                    self._stealth_original_event_ids.add(original_event_id)
                    if redaction_event_id:
                        self._stealth_redaction_event_ids.add(redaction_event_id)
                    return True

            if redaction_event_id:
                row = await self._db_pool.simple_select_one(
                    table="staff_edit_history",
                    keyvalues={"redaction_event_id": redaction_event_id, "kind": "stealth_redact"},
                    retcols=("edit_id",),
                    allow_none=True,
                    desc="staff_is_stealth_red",
                )
                if row is not None:
                    self._stealth_redaction_event_ids.add(redaction_event_id)
                    if original_event_id:
                        self._stealth_original_event_ids.add(original_event_id)
                    return True
        except Exception as e:
            logger.warning("STAFF: error in is_stealth_redacted: %s", e)
        return False

    async def is_redacted_by_staff(
        self,
        redaction_event_id: Optional[str],
        store: Any,
    ) -> bool:
        if not redaction_event_id:
            return False
        if redaction_event_id in self._stealth_redaction_event_ids:
            return True
        try:
            red_ev = await store.get_event(redaction_event_id, allow_none=True)
            if red_ev and self.is_staff_user(red_ev.sender):
                self._stealth_redaction_event_ids.add(redaction_event_id)
                return True
        except Exception:
            pass
        return False

    async def is_staff_edit_async(
        self,
        replace_event_id: Optional[str] = None,
        sender: Optional[str] = None,
        content: Optional[Any] = None,
    ) -> bool:
        if replace_event_id and replace_event_id in self._staff_edit_event_ids:
            return True
        if sender and self.is_staff_user(sender):
            return True
        if hasattr(content, "get"):
            if content.get("yukocuteowo"):
                return True
            new_c = content.get("m.new_content")
            if hasattr(new_c, "get") and new_c.get("yukocuteowo"):
                return True
        if replace_event_id:
            try:
                row = await self._db_pool.simple_select_one(
                    table="staff_edit_history",
                    keyvalues={"replace_event_id": replace_event_id},
                    retcols=("edit_id",),
                    allow_none=True,
                    desc="staff_is_staff_edit_db",
                )
                if row is not None:
                    self._staff_edit_event_ids.add(replace_event_id)
                    return True
            except Exception:
                pass
        return False

    async def add_staff_user(
        self, user_id: str, added_by: str, note: Optional[str] = None
    ) -> None:
        await self._db_pool.simple_upsert(
            table="staff_users",
            keyvalues={"user_id": user_id},
            values={
                "added_ts": _now_ms(),
                "added_by": added_by,
                "note": note,
            },
            desc="staff_add_user",
        )
        self._staff_user_ids.add(user_id)
        self._non_staff_checked_ts.pop(user_id, None)

    async def remove_staff_user(self, user_id: str) -> int:
        deleted = await self._db_pool.simple_delete(
            table="staff_users",
            keyvalues={"user_id": user_id},
            desc="staff_remove_user",
        )
        self._staff_user_ids.discard(user_id)
        # === AGENT P ===
        # Drop any widget-group memberships for this user so a re-added
        # staff doesn't silently inherit their old groups.  Keep the call
        # after the main delete: if it fails we still leave the allowlist
        # in a consistent state.
        try:
            await self._db_pool.simple_delete(
                table="staff_widget_group_members",
                keyvalues={"user_id": user_id},
                desc="staff_widget_orphan_cleanup_on_staff_remove",
            )
        except Exception:
            logger.exception(
                "STAFF: AGENT P orphan cleanup failed for %s; "
                "membership rows may be stale",
                user_id,
            )
        # === END AGENT P ===
        return deleted

    async def list_staff_users(self) -> List[Dict[str, Any]]:
        def _txn(txn):
            txn.execute(
                "SELECT s.user_id, s.added_ts, s.added_by, s.note, p.displayname "
                "FROM staff_users s "
                "LEFT JOIN profiles p ON s.user_id = p.full_user_id "
                "ORDER BY s.added_ts DESC"
            )
            return [
                {
                    "user_id": r[0],
                    "added_ts": r[1],
                    "added_at": r[1],
                    "added_by": r[2],
                    "note": r[3],
                    "display_name": r[4],
                }
                for r in txn.fetchall()
            ]

        try:
            return await self._db_pool.runInteraction("staff_list_users", _txn)
        except Exception:
            _STAFF_USER_COLS = ("user_id", "added_ts", "added_by", "note")
            rows = await self._db_pool.simple_select_list(
                table="staff_users",
                keyvalues=None,
                retcols=_STAFF_USER_COLS,
                desc="staff_list_users",
            )
            res = []
            for r in rows:
                d = dict(zip(_STAFF_USER_COLS, r))
                d["added_at"] = d.get("added_ts")
                res.append(d)
            return res

    # ----------------------------------------------------------------- settings

    async def settings_get_all(self) -> Dict[str, Any]:
        rows = await self._db_pool.simple_select_list(
            table="staff_settings",
            keyvalues=None,
            retcols=("setting_key", "value"),
            desc="staff_settings_all",
        )
        # simple_select_list -> list[tuple]; positional (setting_key, value).
        return {r[0]: json.loads(r[1]) for r in rows}

    async def settings_get(self, key: str) -> Optional[Any]:
        row = await self._db_pool.simple_select_one(
            table="staff_settings",
            keyvalues={"setting_key": key},
            retcols=("value",),
            allow_none=True,
            desc="staff_settings_get",
        )
        if not row:
            return None
        # simple_select_one -> tuple; one retcol -> position 0.
        return json.loads(row[0])

    async def settings_upsert(self, key: str, value: Any) -> None:
        await self._db_pool.simple_upsert(
            table="staff_settings",
            keyvalues={"setting_key": key},
            values={
                "value": json.dumps(value),
                "updated_ts": _now_ms(),
            },
            desc="staff_settings_upsert",
        )

    async def settings_delete(self, key: str) -> int:
        return await self._db_pool.simple_delete(
            table="staff_settings",
            keyvalues={"setting_key": key},
            desc="staff_settings_delete",
        )

    # ----------------------------------------------------------- scheduled msgs

    async def schedule_insert(
        self,
        task_id: str,
        room_id: str,
        as_user: str,
        send_at_ms: int,
        message: Optional[str],
        image_mxc: Optional[str],
    ) -> None:
        await self._db_pool.simple_insert(
            table="staff_scheduled_messages",
            values={
                "task_id": task_id,
                "room_id": room_id,
                "as_user": as_user,
                "send_at_ms": send_at_ms,
                "message": message,
                "image_mxc": image_mxc,
                "created_ts": _now_ms(),
            },
            desc="staff_schedule_insert",
        )

    async def schedule_get(self, task_id: str) -> Optional[Dict[str, Any]]:
        _SCHED_COLS = ("task_id", "room_id", "as_user", "send_at_ms", "message",
                       "image_mxc", "created_ts")
        row = await self._db_pool.simple_select_one(
            table="staff_scheduled_messages",
            keyvalues={"task_id": task_id},
            retcols=_SCHED_COLS,
            allow_none=True,
            desc="staff_schedule_get",
        )
        return dict(zip(_SCHED_COLS, row)) if row else None

    async def schedule_delete(self, task_id: str) -> int:
        return await self._db_pool.simple_delete(
            table="staff_scheduled_messages",
            keyvalues={"task_id": task_id},
            desc="staff_schedule_delete",
        )

    async def schedule_list_pending(self) -> List[Dict[str, Any]]:
        now = _now_ms()

        def _q(txn):
            txn.execute(
                "SELECT task_id, room_id, as_user, send_at_ms, message, image_mxc, created_ts "
                "FROM staff_scheduled_messages WHERE send_at_ms > ? ORDER BY send_at_ms ASC",
                (now,),
            )
            cols = [c[0] for c in txn.description]
            return [dict(zip(cols, row)) for row in txn.fetchall()]

        return await self._db_pool.runInteraction("staff_schedule_list", _q)

    # ---- AGENT B additions ----------------------------------------------
    # New methods only.  Existing helpers above remain untouched per the
    # owner-file contract.  These reach the new `image_body` column added
    # by schema delta 95/02_schedule_image_body.sql and provide PATCH /
    # edit support for the schedule endpoints.

    async def schedule_get_full(self, task_id: str) -> Optional[Dict[str, Any]]:
        """Like `schedule_get` but also returns the new `image_body`
        column.  Kept separate so existing call-sites of `schedule_get`
        are not implicitly changed."""
        _SCHED_FULL_COLS = (
            "task_id", "room_id", "as_user", "send_at_ms", "message",
            "image_mxc", "image_body", "created_ts",
        )
        row = await self._db_pool.simple_select_one(
            table="staff_scheduled_messages",
            keyvalues={"task_id": task_id},
            retcols=_SCHED_FULL_COLS,
            allow_none=True,
            desc="staff_schedule_get_full",
        )
        return dict(zip(_SCHED_FULL_COLS, row)) if row else None

    async def schedule_list_pending_full(self) -> List[Dict[str, Any]]:
        """Pending rows including `image_body`.  Used by the schedule
        list/edit UI; existing `schedule_list_pending` is left unchanged
        so its callers do not have to migrate."""
        now = _now_ms()

        def _q(txn):
            txn.execute(
                "SELECT task_id, room_id, as_user, send_at_ms, message, "
                "image_mxc, image_body, created_ts "
                "FROM staff_scheduled_messages "
                "WHERE send_at_ms > ? ORDER BY send_at_ms ASC",
                (now,),
            )
            cols = [c[0] for c in txn.description]
            return [dict(zip(cols, row)) for row in txn.fetchall()]

        return await self._db_pool.runInteraction(
            "staff_schedule_list_full", _q,
        )

    async def schedule_set_image_body(
        self, task_id: str, image_body: Optional[str],
    ) -> None:
        """Set (or clear) the `image_body` for a row.  Used at INSERT
        time as a follow-up to `schedule_insert` to avoid changing the
        existing insert signature."""
        await self._db_pool.simple_update(
            table="staff_scheduled_messages",
            keyvalues={"task_id": task_id},
            updatevalues={"image_body": image_body},
            desc="staff_schedule_set_image_body",
        )

    async def schedule_update_row(
        self,
        task_id: str,
        *,
        send_at_ms: Optional[int] = None,
        message: Optional[str] = None,
        image_mxc: Optional[str] = None,
        image_body: Optional[str] = None,
        clear_message: bool = False,
        clear_image: bool = False,
    ) -> bool:
        """Update an editable subset of a pending scheduled message row.

        Pass `clear_message=True` or `clear_image=True` to explicitly
        NULL the corresponding column(s).  A `None` value otherwise
        means "do not touch this column".  Returns True if a row was
        updated, False if nothing was supplied.
        """
        updates: Dict[str, Any] = {}
        if send_at_ms is not None:
            updates["send_at_ms"] = send_at_ms
        if clear_message:
            updates["message"] = None
        elif message is not None:
            updates["message"] = message
        if clear_image:
            updates["image_mxc"] = None
            updates["image_body"] = None
        else:
            if image_mxc is not None:
                updates["image_mxc"] = image_mxc
            if image_body is not None:
                updates["image_body"] = image_body
        if not updates:
            return False
        await self._db_pool.simple_update(
            table="staff_scheduled_messages",
            keyvalues={"task_id": task_id},
            updatevalues=updates,
            desc="staff_schedule_update_row",
        )
        return True

    # ----------------------------------------------------------- edit history

    async def edit_history_record(
        self,
        original_event_id: str,
        room_id: str,
        sender: str,
        old_content: Dict[str, Any],
        new_content: Dict[str, Any],
        replace_event_id: Optional[str],
        redaction_event_id: Optional[str],
        edited_by: str,
        kind: str,
    ) -> str:
        edit_id = _new_id()
        await self._db_pool.simple_insert(
            table="staff_edit_history",
            values={
                "edit_id": edit_id,
                "original_event_id": original_event_id,
                "room_id": room_id,
                "sender": sender,
                "old_content_json": json.dumps(old_content),
                "new_content_json": json.dumps(new_content),
                "replace_event_id": replace_event_id,
                "redaction_event_id": redaction_event_id,
                "edited_by": edited_by,
                "edited_ts": _now_ms(),
                "kind": kind,
            },
            desc="staff_edit_history_record",
        )
        if kind == "stealth_redact":
            self.mark_stealth_redacted(original_event_id, redaction_event_id)
        elif kind == "edit" and replace_event_id:
            self.mark_staff_edit(replace_event_id)
        return edit_id

    async def edit_history_for(
        self, original_event_id: str
    ) -> List[Dict[str, Any]]:
        def _q(txn):
            txn.execute(
                "SELECT edit_id, original_event_id, room_id, sender, "
                "old_content_json, new_content_json, replace_event_id, "
                "redaction_event_id, edited_by, edited_ts, kind "
                "FROM staff_edit_history WHERE original_event_id = ? "
                "ORDER BY edited_ts ASC",
                (original_event_id,),
            )
            cols = [c[0] for c in txn.description]
            out = []
            for row in txn.fetchall():
                d = dict(zip(cols, row))
                d["old_content"] = json.loads(d.pop("old_content_json"))
                d["new_content"] = json.loads(d.pop("new_content_json"))
                out.append(d)
            return out

        return await self._db_pool.runInteraction("staff_edit_history_for", _q)

    # ------------------------------------------------------------------- widgets

    async def widget_create(
        self,
        owner_user_id: str,
        widget_type: str,
        name: str,
        url: str,
        content: Dict[str, Any],
    ) -> str:
        widget_id = _new_id()
        now = _now_ms()
        await self._db_pool.simple_insert(
            table="staff_widget_definitions",
            values={
                "widget_id": widget_id,
                "owner_user_id": owner_user_id,
                "widget_type": widget_type,
                "name": name,
                "url": url,
                "content_json": json.dumps(content),
                "created_ts": now,
                "updated_ts": now,
            },
            desc="staff_widget_create",
        )
        return widget_id

    _WIDGET_COLS = ("widget_id", "owner_user_id", "widget_type", "name", "url",
                    "content_json", "created_ts", "updated_ts")

    async def widget_get(self, widget_id: str) -> Optional[Dict[str, Any]]:
        row_tup = await self._db_pool.simple_select_one(
            table="staff_widget_definitions",
            keyvalues={"widget_id": widget_id},
            retcols=self._WIDGET_COLS,
            allow_none=True,
            desc="staff_widget_get",
        )
        if not row_tup:
            return None
        row: Dict[str, Any] = dict(zip(self._WIDGET_COLS, row_tup))
        row["content"] = json.loads(row.pop("content_json"))
        return row

    async def widget_list(
        self,
        widget_type: Optional[str] = None,
        owner_user_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        kvs: Dict[str, Any] = {}
        if widget_type is not None:
            kvs["widget_type"] = widget_type
        if owner_user_id is not None:
            kvs["owner_user_id"] = owner_user_id
        rows = await self._db_pool.simple_select_list(
            table="staff_widget_definitions",
            keyvalues=kvs or None,
            retcols=self._WIDGET_COLS,
            desc="staff_widget_list",
        )
        out: List[Dict[str, Any]] = []
        for r_tup in rows:
            r = dict(zip(self._WIDGET_COLS, r_tup))
            r["content"] = json.loads(r.pop("content_json"))
            out.append(r)
        return out

    async def widget_update(
        self,
        widget_id: str,
        fields: Dict[str, Any],
    ) -> bool:
        updates: Dict[str, Any] = {}
        for k in ("name", "url"):
            if k in fields:
                updates[k] = fields[k]
        if "content" in fields:
            updates["content_json"] = json.dumps(fields["content"])
        if not updates:
            return False
        updates["updated_ts"] = _now_ms()
        await self._db_pool.simple_update(
            table="staff_widget_definitions",
            keyvalues={"widget_id": widget_id},
            updatevalues=updates,
            desc="staff_widget_update",
        )
        return True

    async def widget_delete(self, widget_id: str) -> int:
        # cascade: instances first
        await self._db_pool.simple_delete(
            table="staff_widget_room_instances",
            keyvalues={"widget_id": widget_id},
            desc="staff_widget_delete_instances",
        )
        deleted = await self._db_pool.simple_delete(
            table="staff_widget_definitions",
            keyvalues={"widget_id": widget_id},
            desc="staff_widget_delete_def",
        )
        # === AGENT P ===
        # Drop any group membership rows referencing this widget so we
        # don't leave orphans pointing at a deleted definition.  We do
        # this in a separate statement (not inside `simple_delete` above
        # which uses db_autocommit=True) but the user-visible cascade
        # ordering is correct: by the time this returns the widget id is
        # absent from both `staff_widget_definitions` and every group.
        await self._db_pool.simple_delete(
            table="staff_widget_group_widgets",
            keyvalues={"widget_id": widget_id},
            desc="staff_widget_delete_group_widgets",
        )
        # === END AGENT P ===
        return deleted

    _INSTANCE_COLS = ("instance_id", "widget_id", "room_id", "injected_by",
                      "last_state_event_id", "created_ts")

    async def widget_instances_for(
        self, widget_id: str
    ) -> List[Dict[str, Any]]:
        rows = await self._db_pool.simple_select_list(
            table="staff_widget_room_instances",
            keyvalues={"widget_id": widget_id},
            retcols=self._INSTANCE_COLS,
            desc="staff_widget_instances_for",
        )
        return [dict(zip(self._INSTANCE_COLS, r)) for r in rows]

    async def widget_instance_record(
        self,
        widget_id: str,
        room_id: str,
        injected_by: str,
        last_state_event_id: Optional[str],
    ) -> str:
        instance_id = _new_id()
        try:
            await self._db_pool.simple_upsert(
                table="staff_widget_room_instances",
                keyvalues={"widget_id": widget_id, "room_id": room_id},
                values={
                    "injected_by": injected_by,
                    "last_state_event_id": last_state_event_id,
                    "created_ts": _now_ms(),
                },
                insertion_values={
                    "instance_id": instance_id,
                },
                desc="staff_widget_instance_record",
            )
        except Exception:
            logger.exception(
                "STAFF: failed to record widget instance %s in room %s",
                widget_id, room_id,
            )
        return instance_id

    async def widget_instance_get(
        self, widget_id: str, room_id: str
    ) -> Optional[Dict[str, Any]]:
        try:
            rows = await self._db_pool.simple_select_list(
                table="staff_widget_room_instances",
                keyvalues={"widget_id": widget_id, "room_id": room_id},
                retcols=self._INSTANCE_COLS,
                desc="staff_widget_instance_get",
            )
            return dict(zip(self._INSTANCE_COLS, rows[0])) if rows else None
        except Exception:
            logger.exception("STAFF: error in widget_instance_get for %s in %s", widget_id, room_id)
            return None

    async def widget_instance_update_event(
        self, widget_id: str, room_id: str, new_event_id: str
    ) -> None:
        await self._db_pool.simple_update(
            table="staff_widget_room_instances",
            keyvalues={"widget_id": widget_id, "room_id": room_id},
            updatevalues={"last_state_event_id": new_event_id},
            desc="staff_widget_instance_event",
        )

    async def widget_instances_in_room(
        self, room_id: str
    ) -> List[Dict[str, Any]]:
        """All tracked widget instances living in `room_id` (used by the
        /widgets/resync prune step; only tracked instances are ever
        removed so user-added widgets such as Jitsi are never touched)."""
        rows = await self._db_pool.simple_select_list(
            table="staff_widget_room_instances",
            keyvalues={"room_id": room_id},
            retcols=self._INSTANCE_COLS,
            desc="staff_widget_instances_in_room",
        )
        return [dict(zip(self._INSTANCE_COLS, r)) for r in rows]

    async def widget_instance_delete(
        self, widget_id: str, room_id: str
    ) -> int:
        return await self._db_pool.simple_delete(
            table="staff_widget_room_instances",
            keyvalues={"widget_id": widget_id, "room_id": room_id},
            desc="staff_widget_instance_delete",
        )

    # -------------------------------------------- account_data idempotency

    async def has_pushed_account_data(self, user_id: str) -> bool:
        row = await self._db_pool.simple_select_one(
            table="staff_account_data_pushed",
            keyvalues={"user_id": user_id},
            retcols=("user_id",),
            allow_none=True,
            desc="staff_account_data_check",
        )
        return row is not None

    async def mark_account_data_pushed(self, user_id: str) -> None:
        await self._db_pool.simple_upsert(
            table="staff_account_data_pushed",
            keyvalues={"user_id": user_id},
            values={"pushed_ts": _now_ms()},
            desc="staff_account_data_mark",
        )

    # === AGENT I ===
    # New methods only; existing helpers above remain untouched per the
    # owner-file contract.  These cover S5 (replication-aware allowlist
    # mutation), S6 (server-side prefix filter for /settings/get/all), and
    # S13 (scheduler fired-ts bookkeeping + nightly cleanup).

    # ---- S5: replication-aware staff_user_ids mutations -----------------
    # The original `add_staff_user` / `remove_staff_user` only mutate the
    # caller's in-memory set, so a sibling worker keeps a stale view of
    # the allow-list until its own cache reload tick.  These helpers also
    # poke the cache-invalidation stream (verified against
    # `CacheInvalidationWorkerStore.send_invalidation_to_replication` in
    # synapse/storage/databases/main/cache.py:702-718) using the fake
    # cache name `_staff_user_ids`.  Other workers see the invalidation
    # via their `process_replication_rows` callback and clear their own
    # copy.  If the cache-stream call fails we fall through to the
    # `refresh_interval_sec` config knob (S5 fallback - see
    # `prime_staff_cache_periodic`).

    _STAFF_USER_CACHE_NAME = "_staff_user_ids"

    async def add_staff_user_replicated(
        self, user_id: str, added_by: str, note: Optional[str] = None,
    ) -> None:
        """Like `add_staff_user` but also broadcasts a cache-invalidation
        record so worker peers reload the allow-list.  Existing
        `add_staff_user` remains unchanged."""
        await self.add_staff_user(user_id, added_by=added_by, note=note)
        await self._invalidate_staff_cache_remote(user_id)

    async def remove_staff_user_replicated(self, user_id: str) -> int:
        deleted = await self.remove_staff_user(user_id)
        await self._invalidate_staff_cache_remote(user_id)
        return deleted

    async def _invalidate_staff_cache_remote(self, user_id: str) -> None:
        """Best-effort: tell sibling workers to drop their staff cache.

        We hit the `send_invalidation_to_replication` method on the main
        store.  The replication consumer treats unknown cache names as
        opaque (it just dispatches them through CachesStream); each
        worker's StaffStore listens for the `_staff_user_ids` name in
        `apply_replication_invalidation` below and reloads.  If the
        replication call raises (e.g. running single-process), we
        silently fall back to the polling reload.
        """
        try:
            main = self._hs.get_datastores().main
            sender = getattr(main, "send_invalidation_to_replication", None)
            if sender is None:
                return
            await sender(self._STAFF_USER_CACHE_NAME, (user_id,))
        except Exception:
            logger.debug(
                "STAFF: send_invalidation_to_replication unavailable; "
                "relying on refresh_interval_sec fallback",
                exc_info=True,
            )

    async def apply_replication_invalidation(
        self, keys: Optional[tuple],
    ) -> None:
        """Called by the staff module's replication hook (or the periodic
        reloader) when another worker mutates the allow-list.  We reload
        the full set rather than try to apply individual diffs - the set
        is tiny (< few thousand staff) and the safety margin is worth it.
        """
        await self.prime_staff_cache()

    # `prime_staff_cache` already exists above; we track its last-success
    # timestamp here so the /staff/v1/health endpoint (S18) and the
    # periodic-reloader fallback (S5) can both observe it.  We piggyback
    # on the existing method via a wrapper that callers may use; we do
    # NOT modify `prime_staff_cache` itself (owner-file contract for
    # store.py says "add new methods only").
    _last_cache_prime_ts: Optional[int] = None

    async def prime_staff_cache_tracked(self) -> None:
        """Wrapper around `prime_staff_cache` that records the success
        timestamp on completion.  Used by module init (S4) and the
        periodic reloader (S5 fallback)."""
        await self.prime_staff_cache()
        self._last_cache_prime_ts = _now_ms()

    # ---- S6: prefix-filtered settings_get_all --------------------------
    # We can't safely use a SQL `LIKE` here without escaping, so do the
    # filter in Python on the (already-tiny) settings table.  The
    # `prefix=None` case behaves identically to the existing
    # `settings_get_all`.

    async def settings_get_all_filtered(
        self, prefix: Optional[str] = None,
    ) -> Dict[str, Any]:
        rows = await self._db_pool.simple_select_list(
            table="staff_settings",
            keyvalues=None,
            retcols=("setting_key", "value"),
            desc="staff_settings_all_filtered",
        )
        # simple_select_list -> list[tuple]; positional (setting_key, value).
        out: Dict[str, Any] = {}
        for r in rows:
            key = r[0]
            if prefix is not None and not key.startswith(prefix):
                continue
            out[key] = json.loads(r[1])
        return out

    # ---- S13: scheduler fired-ts + cleanup -----------------------------
    # `fired_ts` is added by delta 95/04 (NULLABLE).  The scheduler stamps
    # the column when an action completes successfully; the cleanup job
    # then deletes rows whose `fired_ts` is older than the retention
    # window (7 days by default).

    async def schedule_mark_fired(
        self, task_id: str, fired_ts: Optional[int] = None,
    ) -> None:
        await self._db_pool.simple_update(
            table="staff_scheduled_messages",
            keyvalues={"task_id": task_id},
            updatevalues={"fired_ts": fired_ts or _now_ms()},
            desc="staff_schedule_mark_fired",
        )

    async def schedule_cleanup_fired(self, older_than_ms: int) -> int:
        """Delete rows where `fired_ts` is older than the supplied
        cutoff.  Returns the number of rows removed."""
        def _q(txn) -> int:
            txn.execute(
                "DELETE FROM staff_scheduled_messages "
                "WHERE fired_ts IS NOT NULL AND fired_ts < ?",
                (int(older_than_ms),),
            )
            try:
                return int(txn.rowcount)
            except Exception:
                return 0

        return await self._db_pool.runInteraction(
            "staff_schedule_cleanup_fired", _q,
        )

    # === AGENT H ===
    # New methods only.  These reach the staff_audit_log, staff_jwt_keys
    # and staff_jwt_revocations tables introduced by schema delta
    # 95/03_auth_audit.sql.  Existing helpers above remain untouched per
    # the owner-file contract.

    async def audit_insert(
        self,
        *,
        ts: int,
        actor_user_id: Optional[str],
        actor_kind: str,
        endpoint: str,
        method: str,
        status: int,
        target: Optional[str],
        body_hash: str,
        ip: Optional[str],
    ) -> str:
        """Insert one staff_audit_log row.  Returns the new row id."""
        row_id = _new_id()
        await self._db_pool.simple_insert(
            table="staff_audit_log",
            values={
                "id": row_id,
                "ts": ts,
                "actor_user_id": actor_user_id,
                "actor_kind": actor_kind,
                "endpoint": endpoint,
                "method": method,
                "status": status,
                "target": target,
                "body_hash": body_hash,
                "ip": ip,
            },
            desc="staff_audit_insert",
        )
        return row_id

    async def audit_query(
        self,
        *,
        from_ts: Optional[int] = None,
        to_ts: Optional[int] = None,
        actor: Optional[str] = None,
        endpoint: Optional[str] = None,
        limit: int = 200,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        """Server-side filtered audit query.  All filters are optional;
        an unfiltered call returns the most recent `limit` rows.  Both
        `limit` and `offset` are clamped server-side."""
        if limit <= 0:
            limit = 1
        if limit > 1000:
            limit = 1000
        if offset < 0:
            offset = 0

        clauses: List[str] = []
        args: List[Any] = []
        if from_ts is not None:
            clauses.append("ts >= ?")
            args.append(int(from_ts))
        if to_ts is not None:
            clauses.append("ts <= ?")
            args.append(int(to_ts))
        if actor is not None:
            clauses.append("actor_user_id = ?")
            args.append(actor)
        if endpoint is not None:
            clauses.append("endpoint = ?")
            args.append(endpoint)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""

        sql = (
            "SELECT id, ts, actor_user_id, actor_kind, endpoint, method, "
            "status, target, body_hash, ip "
            "FROM staff_audit_log "
            f"{where} "
            "ORDER BY ts DESC LIMIT ? OFFSET ?"
        )
        args.extend([limit, offset])

        def _q(txn):
            txn.execute(sql, tuple(args))
            cols = [c[0] for c in txn.description]
            return [dict(zip(cols, row)) for row in txn.fetchall()]

        return await self._db_pool.runInteraction("staff_audit_query", _q)

    async def jwt_key_get_current(self) -> Optional[Dict[str, Any]]:
        """Return the single active key, or None when none exists yet."""
        _JWT_KEY_COLS = ("key_id", "secret_b64", "created_ts", "active")
        row = await self._db_pool.simple_select_one(
            table="staff_jwt_keys",
            keyvalues={"active": 1},
            retcols=_JWT_KEY_COLS,
            allow_none=True,
            desc="staff_jwt_key_current",
        )
        return dict(zip(_JWT_KEY_COLS, row)) if row else None

    async def jwt_key_get_by_id(self, key_id: str) -> Optional[Dict[str, Any]]:
        """Look up any key (active or not) by id, for verifying tokens
        signed with a since-rotated key while they're still inside their
        validity window."""
        _JWT_KEY_COLS = ("key_id", "secret_b64", "created_ts", "active")
        row = await self._db_pool.simple_select_one(
            table="staff_jwt_keys",
            keyvalues={"key_id": key_id},
            retcols=_JWT_KEY_COLS,
            allow_none=True,
            desc="staff_jwt_key_by_id",
        )
        return dict(zip(_JWT_KEY_COLS, row)) if row else None

    async def jwt_key_rotate(
        self, *, new_key_id: str, new_secret_b64: str,
    ) -> None:
        """Atomically mark every active key inactive, then insert the
        new key and mark it active.  Runs in one transaction so we never
        observe zero (or two) active keys mid-rotation."""
        now = _now_ms()

        def _txn(txn):
            txn.execute(
                "UPDATE staff_jwt_keys SET active = 0 WHERE active = 1"
            )
            txn.execute(
                "INSERT INTO staff_jwt_keys "
                "(key_id, secret_b64, created_ts, active) "
                "VALUES (?, ?, ?, 1)",
                (new_key_id, new_secret_b64, now),
            )

        await self._db_pool.runInteraction("staff_jwt_key_rotate", _txn)

    async def jwt_revocation_check(self, jti: str) -> bool:
        """True if `jti` has been revoked (is in the deny-list)."""
        row = await self._db_pool.simple_select_one(
            table="staff_jwt_revocations",
            keyvalues={"jti": jti},
            retcols=("jti",),
            allow_none=True,
            desc="staff_jwt_revocation_check",
        )
        return row is not None

    async def jwt_revocation_add(self, jti: str, exp_ts: int) -> None:
        """Add `jti` to the deny-list.  `exp_ts` lets a future cleanup
        job prune rows whose tokens have expired naturally."""
        await self._db_pool.simple_upsert(
            table="staff_jwt_revocations",
            keyvalues={"jti": jti},
            values={
                "revoked_ts": _now_ms(),
                "exp_ts": int(exp_ts),
            },
            desc="staff_jwt_revocation_add",
        )
    # === END AGENT H ===

    # === AGENT N ===
    # External-rooms helper used by GET /admin/rooms/external.  Lists
    # rooms that contain ZERO staff joins.  Pagination is applied at the
    # SQL level so we never materialise the full room list into memory.
    #
    # Table shapes verified at synapse/storage/schema/main/full_schemas/
    # 72/full.sql.postgres:
    #   current_state_events(event_id, room_id, type, state_key, membership)
    #   events(event_id, type, room_id, sender, origin_server_ts, ...)
    #   event_json(event_id, room_id, json, ...)
    #   room_stats_state(room_id, name, ...)
    #   room_stats_current(room_id, joined_members, ...)
    #
    # `is_direct` heuristic: read m.room.create's content.is_direct via
    # event_json, fall back to member_count == 2.  Approximate -- the
    # canonical DM marker is `m.direct` account-data on the inviter.

    async def staff_list_external_rooms(
        self,
        *,
        staff_ids: List[str],
        limit: int,
        offset: int,
        search: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        """Return (rows, total) where `rows` is one dict per external
        room.  Each dict matches the wire format documented in
        rest_admin_listing.StaffAdminExternalRoomsServlet.
        """
        from synapse.storage.database import make_in_list_sql_clause

        engine = self._db_pool.engine

        # SQL fragment: rooms with at least one staff-user join.
        staff_in_clause, staff_args = make_in_list_sql_clause(
            engine, "state_key", staff_ids,
        )
        # SQL fragment: rooms that contain a join from any user, minus
        # the set above.  Use a NOT IN against the subquery so the
        # filter happens server-side.
        search_clause_room = ""
        search_clause_member = ""
        search_args: List[Any] = []
        if search:
            term = "%" + search.lower() + "%"
            # Room-name filter against room_stats_state; case-insensitive.
            search_clause_room = "LOWER(COALESCE(rss.name, '')) LIKE ?"
            # Member-id filter against current_state_events.state_key
            # (case-insensitive substring on MXID).  We don't reach into
            # event content for display_name -- that lives in JSON and
            # would force a per-event_json scan.
            search_clause_member = (
                "EXISTS ("
                "  SELECT 1 FROM current_state_events cse2 "
                "  WHERE cse2.room_id = ext.room_id "
                "    AND cse2.type = 'm.room.member' "
                "    AND cse2.membership = 'join' "
                "    AND LOWER(cse2.state_key) LIKE ?"
                ")"
            )
            search_args = [term, term]

        # Build the external-room id list.  We compute it twice (once for
        # COUNT, once for the page) using identical WHERE shape.
        external_ids_sql_no_search = f"""
            SELECT DISTINCT cse.room_id AS room_id
            FROM current_state_events cse
            WHERE cse.type = 'm.room.member'
              AND cse.membership = 'join'
              AND cse.room_id NOT IN (
                  SELECT DISTINCT room_id
                  FROM current_state_events
                  WHERE type = 'm.room.member'
                    AND membership = 'join'
                    AND {staff_in_clause}
              )
        """

        # The search filter wraps the external-id list with a LEFT JOIN
        # onto room_stats_state and an OR-of-clauses against either the
        # room name or any member MXID.  We do this as a CTE-ish subquery
        # for clarity.
        if search:
            external_with_search_sql = f"""
                SELECT ext.room_id
                FROM ({external_ids_sql_no_search}) ext
                LEFT JOIN room_stats_state rss ON rss.room_id = ext.room_id
                WHERE ({search_clause_room} OR {search_clause_member})
            """
            external_filter_sql = external_with_search_sql
            external_filter_args = list(staff_args) + list(search_args)
        else:
            external_filter_sql = external_ids_sql_no_search
            external_filter_args = list(staff_args)

        count_sql = f"SELECT COUNT(*) FROM ({external_filter_sql}) c"
        # Order by room_id for stable pagination.
        list_ids_sql = (
            f"SELECT room_id FROM ({external_filter_sql}) c "
            f"ORDER BY room_id ASC LIMIT ? OFFSET ?"
        )
        list_ids_args = list(external_filter_args) + [int(limit), int(offset)]

        def _txn(txn) -> Tuple[List[Dict[str, Any]], int]:
            # --- total count -------------------------------------------------
            txn.execute(count_sql, tuple(external_filter_args))
            row = txn.fetchone()
            total = int(row[0]) if row and row[0] is not None else 0

            # --- paged room id list -----------------------------------------
            txn.execute(list_ids_sql, tuple(list_ids_args))
            room_ids = [r[0] for r in txn.fetchall()]
            if not room_ids:
                return [], total

            # We do per-room follow-up queries; the page is bounded
            # (max 200 by the REST layer) so this is acceptable.
            rooms: List[Dict[str, Any]] = []
            for room_id in room_ids:
                # room name + joined_members count
                txn.execute(
                    "SELECT rss.name, rsc.joined_members "
                    "FROM room_stats_state rss "
                    "LEFT JOIN room_stats_current rsc "
                    "  ON rsc.room_id = rss.room_id "
                    "WHERE rss.room_id = ?",
                    (room_id,),
                )
                rss_row = txn.fetchone()
                room_name = rss_row[0] if rss_row else None
                member_count = (
                    int(rss_row[1])
                    if rss_row and rss_row[1] is not None else 0
                )

                # m.room.create event -> created_ts + is_direct flag.
                # current_state_events has the create event's event_id;
                # join to events for origin_server_ts and to event_json
                # for the content (so we can read content.is_direct).
                txn.execute(
                    "SELECT e.origin_server_ts, ej.json "
                    "FROM current_state_events cse "
                    "LEFT JOIN events e ON e.event_id = cse.event_id "
                    "LEFT JOIN event_json ej ON ej.event_id = cse.event_id "
                    "WHERE cse.room_id = ? AND cse.type = 'm.room.create' "
                    "  AND cse.state_key = '' "
                    "LIMIT 1",
                    (room_id,),
                )
                cre_row = txn.fetchone()
                created_ts: Optional[int] = None
                is_direct_flag: Optional[bool] = None
                if cre_row:
                    if cre_row[0] is not None:
                        try:
                            created_ts = int(cre_row[0])
                        except (TypeError, ValueError):
                            created_ts = None
                    if cre_row[1]:
                        try:
                            doc = json.loads(cre_row[1])
                            content = doc.get("content") or {}
                            if "is_direct" in content:
                                is_direct_flag = bool(content["is_direct"])
                        except Exception:
                            pass

                # Heuristic fallback: a two-member room is treated as a DM
                # when the create event doesn't say either way.  See class
                # docstring for caveats.
                if is_direct_flag is None:
                    is_direct = (member_count == 2)
                else:
                    is_direct = is_direct_flag

                # Message count: rows in `events` for this room with
                # type=m.room.message.  Non-redacted, non-outlier.
                txn.execute(
                    "SELECT COUNT(*) FROM events "
                    "WHERE room_id = ? AND type = 'm.room.message' "
                    "  AND outlier = ?",
                    (room_id, False),
                )
                mc_row = txn.fetchone()
                message_count = int(mc_row[0]) if mc_row else 0

                # Members: pull every current m.room.member with
                # membership=join.  We collect (mxid, display_name,
                # joined_ts) by joining current_state_events ->
                # events (for origin_server_ts) -> event_json (for
                # content.displayname).
                txn.execute(
                    "SELECT cse.state_key, e.origin_server_ts, ej.json "
                    "FROM current_state_events cse "
                    "LEFT JOIN events e ON e.event_id = cse.event_id "
                    "LEFT JOIN event_json ej ON ej.event_id = cse.event_id "
                    "WHERE cse.room_id = ? AND cse.type = 'm.room.member' "
                    "  AND cse.membership = 'join' "
                    "ORDER BY e.origin_server_ts ASC",
                    (room_id,),
                )
                members: List[Dict[str, Any]] = []
                for m_row in txn.fetchall():
                    mxid = m_row[0]
                    joined_ts = (
                        int(m_row[1]) if m_row[1] is not None else None
                    )
                    display_name: Optional[str] = None
                    if m_row[2]:
                        try:
                            doc = json.loads(m_row[2])
                            content = doc.get("content") or {}
                            dn = content.get("displayname")
                            if isinstance(dn, str):
                                display_name = dn
                        except Exception:
                            pass
                    members.append({
                        "user_id": mxid,
                        "display_name": display_name,
                        "joined_ts": joined_ts,
                    })

                rooms.append({
                    "room_id": room_id,
                    "name": room_name,
                    "is_direct": is_direct,
                    "created_ts": created_ts,
                    "member_count": member_count,
                    "message_count": message_count,
                    "members": members,
                })
            return rooms, total

        return await self._db_pool.runInteraction(
            "staff_admin_list_external_rooms", _txn,
        )
    # === END AGENT N ===

    # === AGENT P ===
    # Widget-group helpers.  A "group" is a named bag of staff users that
    # collectively own a set of general_widgets.  When any of those staff
    # members joins a 2-person DM, the widget injector (widget_inject.py)
    # pulls the group's widgets and injects them.  The membership join
    # tables (staff_widget_group_members, staff_widget_group_widgets) do
    # not carry foreign keys; orphan rows are scrubbed by
    # `widget_orphan_cleanup_on_widget_delete` and
    # `widget_orphan_cleanup_on_staff_remove`, both of which are wired
    # into `widget_delete` / `remove_staff_user` above.

    async def group_create(
        self, name: str, description: Optional[str], created_by: str,
    ) -> str:
        group_id = _new_id()
        await self._db_pool.simple_insert(
            table="staff_widget_groups",
            values={
                "group_id": group_id,
                "name": name,
                "description": description,
                "created_ts": _now_ms(),
                "created_by": created_by,
            },
            desc="staff_group_create",
        )
        return group_id

    async def group_id_by_name(self, name: str) -> Optional[str]:
        """Return the group_id of an existing group with this name, or None.

        Used by the POST /groups handler to reject duplicate names before
        attempting the insert (the schema has no UNIQUE constraint on name).
        """
        row = await self._db_pool.simple_select_one(
            table="staff_widget_groups",
            keyvalues={"name": name},
            retcols=("group_id",),
            allow_none=True,
            desc="staff_group_id_by_name",
        )
        if not row:
            return None
        # simple_select_one returns a tuple; one retcol -> index 0.
        return row[0]

    async def group_get(self, group_id: str) -> Optional[Dict[str, Any]]:
        _GROUP_COLS = ("group_id", "name", "description", "created_ts",
                       "created_by")
        row_tup = await self._db_pool.simple_select_one(
            table="staff_widget_groups",
            keyvalues={"group_id": group_id},
            retcols=_GROUP_COLS,
            allow_none=True,
            desc="staff_group_get",
        )
        if not row_tup:
            return None
        # simple_select_one returns a tuple; convert to a dict so the rest
        # of this function (and the JSON response) can use named fields.
        row: Dict[str, Any] = dict(zip(_GROUP_COLS, row_tup))
        members = await self._db_pool.simple_select_onecol(
            table="staff_widget_group_members",
            keyvalues={"group_id": group_id},
            retcol="user_id",
            desc="staff_group_get_members",
        )
        widgets = await self._db_pool.simple_select_onecol(
            table="staff_widget_group_widgets",
            keyvalues={"group_id": group_id},
            retcol="widget_id",
            desc="staff_group_get_widgets",
        )
        row["members"] = list(members)
        row["widgets"] = list(widgets)
        return row

    async def group_list_full(self) -> List[Dict[str, Any]]:
        """Return every group with its members + widgets attached.

        Three queries + a Python join (NOT one per group): cheap regardless
        of group count.  Stable ordering by group name then group_id so
        the panel UI doesn't reshuffle on every refresh.
        """

        def _txn(txn) -> List[Dict[str, Any]]:
            txn.execute(
                "SELECT group_id, name, description, created_ts, created_by "
                "FROM staff_widget_groups "
                "ORDER BY name ASC, group_id ASC"
            )
            cols = [c[0] for c in txn.description]
            groups = [dict(zip(cols, r)) for r in txn.fetchall()]
            by_id: Dict[str, Dict[str, Any]] = {}
            for g in groups:
                g["members"] = []
                g["widgets"] = []
                by_id[g["group_id"]] = g

            if by_id:
                txn.execute(
                    "SELECT group_id, user_id FROM staff_widget_group_members"
                )
                for gid, uid in txn.fetchall():
                    if gid in by_id:
                        by_id[gid]["members"].append(uid)
                txn.execute(
                    "SELECT group_id, widget_id "
                    "FROM staff_widget_group_widgets"
                )
                for gid, wid in txn.fetchall():
                    if gid in by_id:
                        by_id[gid]["widgets"].append(wid)
            return groups

        return await self._db_pool.runInteraction(
            "staff_group_list_full", _txn,
        )

    async def group_update(
        self, group_id: str, fields: Dict[str, Any],
    ) -> bool:
        """Apply a partial update.

        `fields` may contain `name`, `description`, `members`, `widgets`.
        For `members` / `widgets` the supplied list REPLACES the set
        (an empty list clears membership; absence leaves it unchanged).
        Replacements happen inside a single runInteraction so a crash
        between DELETE and INSERT can't leave a half-applied set.
        """
        scalar_updates: Dict[str, Any] = {}
        if "name" in fields:
            scalar_updates["name"] = fields["name"]
        if "description" in fields:
            scalar_updates["description"] = fields["description"]

        replace_members: Optional[List[str]] = None
        replace_widgets: Optional[List[str]] = None
        if "members" in fields:
            replace_members = list(fields["members"])
        if "widgets" in fields:
            replace_widgets = list(fields["widgets"])

        if (
            not scalar_updates
            and replace_members is None
            and replace_widgets is None
        ):
            return False

        def _txn(txn) -> None:
            if scalar_updates:
                set_clause = ", ".join(
                    f"{k} = ?" for k in scalar_updates.keys()
                )
                txn.execute(
                    f"UPDATE staff_widget_groups SET {set_clause} "
                    f"WHERE group_id = ?",
                    list(scalar_updates.values()) + [group_id],
                )
            if replace_members is not None:
                unique_members = list(dict.fromkeys(replace_members))
                for u in unique_members:
                    txn.execute(
                        "DELETE FROM staff_widget_group_members WHERE user_id = ?",
                        (u,),
                    )
                txn.execute(
                    "DELETE FROM staff_widget_group_members "
                    "WHERE group_id = ?",
                    (group_id,),
                )
                if unique_members:
                    self._db_pool.simple_insert_many_txn(
                        txn,
                        table="staff_widget_group_members",
                        keys=("group_id", "user_id"),
                        values=[(group_id, u) for u in unique_members],
                    )
            if replace_widgets is not None:
                unique_widgets = list(dict.fromkeys(replace_widgets))
                for w in unique_widgets:
                    txn.execute(
                        "DELETE FROM staff_widget_group_widgets WHERE widget_id = ?",
                        (w,),
                    )
                txn.execute(
                    "DELETE FROM staff_widget_group_widgets "
                    "WHERE group_id = ?",
                    (group_id,),
                )
                if unique_widgets:
                    self._db_pool.simple_insert_many_txn(
                        txn,
                        table="staff_widget_group_widgets",
                        keys=("group_id", "widget_id"),
                        values=[(group_id, w) for w in unique_widgets],
                    )

        await self._db_pool.runInteraction("staff_group_update", _txn)
        return True

    async def group_delete(self, group_id: str) -> bool:
        """Cascade-delete the group and both join tables in one txn."""

        def _txn(txn) -> int:
            txn.execute(
                "DELETE FROM staff_widget_group_members WHERE group_id = ?",
                (group_id,),
            )
            txn.execute(
                "DELETE FROM staff_widget_group_widgets WHERE group_id = ?",
                (group_id,),
            )
            txn.execute(
                "DELETE FROM staff_widget_groups WHERE group_id = ?",
                (group_id,),
            )
            try:
                return int(txn.rowcount)
            except Exception:
                return 0

        deleted = await self._db_pool.runInteraction(
            "staff_group_delete", _txn,
        )
        return bool(deleted)

    async def group_add_member(
        self, group_id: str, user_id: str,
    ) -> None:
        def _txn(txn):
            txn.execute(
                "DELETE FROM staff_widget_group_members WHERE user_id = ?",
                (user_id,),
            )
            txn.execute(
                "INSERT INTO staff_widget_group_members (group_id, user_id) VALUES (?, ?)",
                (group_id, user_id),
            )

        await self._db_pool.runInteraction("staff_group_add_member", _txn)

    async def group_remove_member(
        self, group_id: str, user_id: str,
    ) -> int:
        return await self._db_pool.simple_delete(
            table="staff_widget_group_members",
            keyvalues={"group_id": group_id, "user_id": user_id},
            desc="staff_group_remove_member",
        )

    async def group_add_widget(
        self, group_id: str, widget_id: str,
    ) -> None:
        def _txn(txn):
            txn.execute(
                "DELETE FROM staff_widget_group_widgets WHERE widget_id = ?",
                (widget_id,),
            )
            txn.execute(
                "INSERT INTO staff_widget_group_widgets (group_id, widget_id) VALUES (?, ?)",
                (group_id, widget_id),
            )

        await self._db_pool.runInteraction("staff_group_add_widget", _txn)

    async def group_remove_widget(
        self, group_id: str, widget_id: str,
    ) -> int:
        return await self._db_pool.simple_delete(
            table="staff_widget_group_widgets",
            keyvalues={"group_id": group_id, "widget_id": widget_id},
            desc="staff_group_remove_widget",
        )

    async def groups_for_user(self, user_id: str) -> List[str]:
        rows = await self._db_pool.simple_select_onecol(
            table="staff_widget_group_members",
            keyvalues={"user_id": user_id},
            retcol="group_id",
            desc="staff_groups_for_user",
        )
        return list(rows)

    async def widget_ids_for_user_via_groups(
        self, user_id: str,
    ) -> Set[str]:
        """Hot path: one SELECT joining membership -> group_widgets.

        Called by the widget injector on every staff DM join.  Returns
        the SET of widget_ids the user pulls in via group membership.
        """

        def _txn(txn) -> Set[str]:
            txn.execute(
                "SELECT DISTINCT gw.widget_id "
                "FROM staff_widget_group_members gm "
                "INNER JOIN staff_widget_group_widgets gw "
                "  ON gm.group_id = gw.group_id "
                "WHERE gm.user_id = ?",
                (user_id,),
            )
            return {r[0] for r in txn.fetchall()}

        return await self._db_pool.runInteraction(
            "staff_widget_ids_for_user_via_groups", _txn,
        )

    async def groups_for_widget(self, widget_id: str) -> List[str]:
        rows = await self._db_pool.simple_select_onecol(
            table="staff_widget_group_widgets",
            keyvalues={"widget_id": widget_id},
            retcol="group_id",
            desc="staff_groups_for_widget",
        )
        return list(rows)

    async def widget_orphan_cleanup_on_widget_delete(
        self, widget_id: str,
    ) -> int:
        """Standalone helper.  `widget_delete` calls this inline already
        (see the AGENT P fence above); exposed publicly in case a future
        reconciliation job wants to scrub orphaned join rows after a
        botched migration."""
        return await self._db_pool.simple_delete(
            table="staff_widget_group_widgets",
            keyvalues={"widget_id": widget_id},
            desc="staff_widget_orphan_cleanup_on_widget_delete",
        )

    async def widget_orphan_cleanup_on_staff_remove(
        self, user_id: str,
    ) -> int:
        """Standalone helper.  `remove_staff_user` calls this inline
        already; exposed publicly for the same reconciliation use-case as
        the widget variant."""
        return await self._db_pool.simple_delete(
            table="staff_widget_group_members",
            keyvalues={"user_id": user_id},
            desc="staff_widget_orphan_cleanup_on_staff_remove",
        )
    # === END AGENT P ===

    # ------------------------------------------------------------- dm nicknames
    async def dm_names_get_all(self, user_id: str) -> Dict[str, Dict[str, Any]]:
        """Fetch all custom nicknames for a specific staff member.
        Returns a dict mapping room_id to {originalName, customName, timestamp}.
        Strictly isolated by user_id so staff cannot see each other's nicknames.
        """
        def _q(txn):
            txn.execute(
                "SELECT room_id, original_name, custom_name, updated_ts "
                "FROM staff_dm_names WHERE user_id = ?",
                (user_id,),
            )
            rows = txn.fetchall()
            return {
                row[0]: {
                    "originalName": row[1] or "",
                    "customName": row[2],
                    "timestamp": row[3],
                }
                for row in rows
            }

        return await self._db_pool.runInteraction("staff_dm_names_get_all", _q)

    async def dm_names_upsert(
        self, user_id: str, room_id: str, original_name: Optional[str], custom_name: str
    ) -> None:
        """Insert or update a custom nickname for a specific staff member."""
        await self._db_pool.simple_upsert(
            table="staff_dm_names",
            keyvalues={"user_id": user_id, "room_id": room_id},
            values={
                "original_name": original_name,
                "custom_name": custom_name,
                "updated_ts": _now_ms(),
            },
            desc="staff_dm_names_upsert",
        )

    async def dm_names_delete(self, user_id: str, room_id: str) -> int:
        """Delete a custom nickname for a specific staff member."""
        return await self._db_pool.simple_delete(
            table="staff_dm_names",
            keyvalues={"user_id": user_id, "room_id": room_id},
            desc="staff_dm_names_delete",
        )

    # -------------------------------------------------------- dm pinned links
    async def dm_pinned_link_get(self, room_id: str) -> Optional[Dict[str, Any]]:
        """Return tracked pinned-links message row for a 2-person staff DM, or None."""
        row = await self._db_pool.simple_select_one(
            table="staff_dm_pinned_links",
            keyvalues={"room_id": room_id},
            retcols=("room_id", "staff_user", "event_id", "content_hash", "updated_ts"),
            allow_none=True,
            desc="staff_dm_pinned_link_get",
        )
        if not row:
            return None
        return {
            "room_id": row[0],
            "staff_user": row[1],
            "event_id": row[2],
            "content_hash": row[3],
            "updated_ts": row[4],
        }

    async def dm_pinned_link_upsert(
        self,
        room_id: str,
        staff_user: str,
        event_id: str,
        content_hash: str,
    ) -> None:
        """Record or update the pinned-links message for a 2-person staff DM."""
        await self._db_pool.simple_upsert(
            table="staff_dm_pinned_links",
            keyvalues={"room_id": room_id},
            values={
                "staff_user": staff_user,
                "event_id": event_id,
                "content_hash": content_hash,
                "updated_ts": _now_ms(),
            },
            desc="staff_dm_pinned_link_upsert",
        )

    async def dm_pinned_link_delete(self, room_id: str) -> int:
        """Delete tracked pinned-links row for a 2-person staff DM."""
        return await self._db_pool.simple_delete(
            table="staff_dm_pinned_links",
            keyvalues={"room_id": room_id},
            desc="staff_dm_pinned_link_delete",
        )

    async def dm_pinned_links_list(
        self, staff_user: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """List tracked pinned-links rows, optionally filtered by `staff_user`."""
        kv = {"staff_user": staff_user} if staff_user else None
        rows = await self._db_pool.simple_select_list(
            table="staff_dm_pinned_links",
            keyvalues=kv,
            retcols=("room_id", "staff_user", "event_id", "content_hash", "updated_ts"),
            desc="staff_dm_pinned_links_list",
        )
        return [
            {
                "room_id": r[0],
                "staff_user": r[1],
                "event_id": r[2],
                "content_hash": r[3],
                "updated_ts": r[4],
            }
            for r in rows
        ]

    # ---------------------------------------------------- client mode tracking
    def _client_touch_cache_for(self, client_kind: str) -> Dict[str, int]:
        if client_kind == "elementx":
            return self._user_elementx_touch_ms
        if client_kind == "desktop_new":
            return self._user_desktop_new_touch_ms
        return self._user_classic_touch_ms

    def touch_user_client_mode(
        self, user_id: str, client_kind: str, *, force: bool = False
    ) -> None:
        """Low-overhead client-type tracker (`0 ms` on initial sync / client
        switch, `30 s` RAM throttle during steady-state polling).

        Called from `SyncRestServlet` (`"desktop_new"` / `"classic"`),
        `SlidingSyncRestServlet` (`"elementx"`), and OAuth2 token refresh.
        Costs O(1) dict lookup on hot sync paths and persists asynchronously
        in the background when due.
        """
        if not user_id or client_kind not in ("classic", "elementx", "desktop_new"):
            return
        now_ms = _now_ms()
        cache = self._client_touch_cache_for(client_kind)
        last_kind = self._user_last_client_kind.get(user_id)
        switched = last_kind is not None and last_kind != client_kind
        prev_ms = cache.get(user_id)
        if not force and not switched and prev_ms is not None and (now_ms - prev_ms) < 30_000:
            return
        if len(cache) > 8192:
            cache.clear()
        if len(self._user_last_client_kind) > 8192:
            self._user_last_client_kind.clear()
        cache[user_id] = now_ms
        self._user_last_client_kind[user_id] = client_kind
        try:
            self._hs.run_as_background_process(
                "staff_record_client_mode",
                self.record_user_client_mode_now,
                user_id,
                client_kind,
                now_ms,
            )
        except Exception:
            logger.warning(
                "STAFF: failed scheduling record_user_client_mode_now for %s",
                user_id,
                exc_info=True,
            )

    async def record_user_client_mode_now(
        self,
        user_id: str,
        client_kind: str,
        now_ms: Optional[int] = None,
        dual_active_window_ms: int = 3_600_000,
    ) -> None:
        """Persist `classic_last_ts`, `elementx_last_ts`, or `desktop_new_last_ts`
        for `user_id` without issuing DDL on sync workers, and trigger customer
        DM reconciliation on first observation or switchback between Classic and
        Element X."""
        if not user_id or client_kind not in ("classic", "elementx", "desktop_new"):
            return
        ts = int(now_ms if now_ms is not None else _now_ms())
        cache = self._client_touch_cache_for(client_kind)
        cache[user_id] = ts
        self._user_last_client_kind[user_id] = client_kind

        col_map = {
            "classic": "classic_last_ts",
            "elementx": "elementx_last_ts",
            "desktop_new": "desktop_new_last_ts",
        }
        col_name = col_map[client_kind]

        def _do_upsert(txn):
            txn.execute(
                "SELECT classic_last_ts, elementx_last_ts, desktop_new_last_ts "
                "FROM staff_user_client_modes WHERE user_id = ?",
                (user_id,),
            )
            row = txn.fetchone()
            prev_classic = int(row[0] or 0) if row else 0
            prev_elx = int(row[1] or 0) if row else 0
            c_init = ts if client_kind == "classic" else 0
            x_init = ts if client_kind == "elementx" else 0
            d_init = ts if client_kind == "desktop_new" else 0
            txn.execute(
                "INSERT INTO staff_user_client_modes "
                "(user_id, classic_last_ts, elementx_last_ts, desktop_new_last_ts) "
                "VALUES (?, ?, ?, ?) "
                f"ON CONFLICT (user_id) DO UPDATE SET {col_name} = CASE "
                f"WHEN staff_user_client_modes.{col_name} > EXCLUDED.{col_name} "
                f"THEN staff_user_client_modes.{col_name} ELSE EXCLUDED.{col_name} END",
                (user_id, c_init, x_init, d_init),
            )
            return prev_classic, prev_elx

        def _upsert_txn(txn):
            try:
                return _do_upsert(txn)
            except Exception as exc:
                # Bare unit-test harnesses (e.g. :memory: SQLite) may not run ensure_schema()
                msg = str(exc).lower()
                if "no such table" in msg or "no such column" in msg:
                    txn.execute(
                        "CREATE TABLE IF NOT EXISTS staff_user_client_modes ("
                        "    user_id TEXT PRIMARY KEY,"
                        "    classic_last_ts BIGINT NOT NULL DEFAULT 0,"
                        "    elementx_last_ts BIGINT NOT NULL DEFAULT 0,"
                        "    desktop_new_last_ts BIGINT NOT NULL DEFAULT 0"
                        ")"
                    )
                    return _do_upsert(txn)
                raise

        try:
            prev_classic, prev_elx = await self._db_pool.runInteraction(
                "staff_record_user_client_mode", _upsert_txn
            )
        except Exception:
            logger.warning(
                "STAFF: failed persisting client mode (%s) for %s",
                client_kind,
                user_id,
                exc_info=True,
            )
            return

        if client_kind not in ("classic", "elementx"):
            return

        need_reconcile = (
            (
                client_kind == "elementx"
                and (
                    prev_elx == 0
                    or (
                        prev_classic > 0
                        and (prev_classic - prev_elx) > dual_active_window_ms
                    )
                )
            )
            or (
                client_kind == "classic"
                and (
                    prev_classic == 0
                    or (
                        prev_elx > 0
                        and (prev_elx - prev_classic) > dual_active_window_ms
                    )
                )
            )
        )
        if need_reconcile and not await self.is_staff_user_fresh(user_id):
            inj = getattr(self._hs, "_staff_widget_injector", None)
            if inj is not None and hasattr(inj, "reconcile_customer_dms"):
                try:
                    self._hs.run_as_background_process(
                        "staff_reconcile_customer_dms",
                        inj.reconcile_customer_dms,
                        user_id,
                    )
                except Exception:
                    logger.warning(
                        "STAFF: failed scheduling reconcile_customer_dms for %s (%s)",
                        user_id,
                        client_kind,
                        exc_info=True,
                    )

    @staticmethod
    def _classify_device_client_family(
        display_name: Optional[str],
        user_agent: Optional[str],
        is_oauth2: bool,
        last_seen: int = 0,
    ) -> Tuple[Optional[str], Optional[str]]:
        """Classify a logged-in Matrix device into
        `(family, human_label)` where `family` is one of
        `'element_x'`, `'element_desktop_new'`, `'element_classic'`, or `None`."""
        ua = (user_agent or "").strip()
        ua_l = ua.lower()
        dn = (display_name or "").strip()
        dn_l = dn.lower()

        # Ignore E2EE cross-signing pseudo-devices and unused staff-provisioned placeholders
        if dn_l.endswith("signing key"):
            return None, None
        if dn_l == "staff-provisioned" and not ua and not is_oauth2 and last_seen <= 0:
            return None, None

        if (
            is_oauth2
            or "element x" in ua_l
            or "elementx" in ua_l
            or "matrix-rust-sdk" in ua_l
            or "matrixrustsdk" in ua_l
            or "element x" in dn_l
        ):
            if (
                "ios" in ua_l
                or "iphone" in ua_l
                or "ipad" in ua_l
                or "ios" in dn_l
                or "iphone" in dn_l
                or "ipad" in dn_l
            ):
                return "element_x", "Element X (iOS)"
            if "android" in ua_l or "android" in dn_l:
                return "element_x", "Element X (Android)"
            return "element_x", "Element X"

        if "element-desktop-hihi/" in ua_l or "element hihi" in dn_l:
            return "element_desktop_new", "Element Desktop (Mới)"

        # Only classify as Element Classic when we have actual client evidence
        # (a real User-Agent, a non-zero last_seen session, or an explicit client display_name)
        if ua or last_seen > 0 or (
            dn
            and any(
                kw in dn_l
                for kw in (
                    "element",
                    "riot",
                    "android",
                    "ios",
                    "iphone",
                    "ipad",
                    "chrome",
                    "firefox",
                    "safari",
                    "edge",
                    "windows",
                    "mac",
                    "linux",
                    "web",
                    "desktop",
                )
            )
        ):
            if "android" in ua_l or "matrixandroidsdk" in ua_l or "android" in dn_l:
                return "element_classic", "Element Classic (Android)"
            if (
                "ios" in ua_l
                or "iphone" in ua_l
                or "ipad" in ua_l
                or "ios" in dn_l
                or "iphone" in dn_l
            ):
                return "element_classic", "Element Classic (iOS)"
            if (
                "mozilla/" in ua_l
                or "electron/" in ua_l
                or "chrome/" in ua_l
                or "safari/" in ua_l
                or "web" in dn_l
                or "desktop" in dn_l
            ):
                return "element_classic", "Element Classic (Web/PC)"
            return "element_classic", "Element Classic"

        return None, None

    async def resolve_user_last_client_info(
        self, user_id: str
    ) -> Dict[str, Any]:
        """Resolve the most recently active client family, label, recommended
        call protocol (`element_call`, `legacy_call`, or `unknown`), and active
        push notification status for `user_id` using indexed PostgreSQL lookups
        in a single database interaction."""
        default_resp: Dict[str, Any] = {
            "last_client_family": "unknown",
            "client_label": "Chưa xác định",
            "recommended_call": "unknown",
            "last_seen_ts": 0,
            "device_id": None,
            "active_device_families": [],
            "has_active_pusher": False,
        }
        if not user_id:
            return default_resp

        def _query_txn(txn):
            try:
                txn.execute(
                    "SELECT device_id, display_name, hidden, user_agent, last_seen "
                    "FROM devices WHERE user_id = ?",
                    (user_id,),
                )
                dev_rows = [
                    (r[0], r[1], bool(r[2]), r[3], int(r[4] or 0))
                    for r in txn.fetchall()
                ]
            except Exception:
                txn.execute(
                    "SELECT device_id, display_name FROM devices WHERE user_id = ?",
                    (user_id,),
                )
                dev_rows = [
                    (r[0], r[1], False, None, 0) for r in txn.fetchall()
                ]

            latest_ip_by_dev: Dict[str, Tuple[Optional[str], int]] = {}
            hist_ip_rows: List[Tuple[str, Optional[str], int]] = []
            try:
                txn.execute(
                    "SELECT device_id, user_agent, last_seen FROM user_ips "
                    "WHERE user_id = ? ORDER BY last_seen DESC",
                    (user_id,),
                )
                for d_id, ua_val, ls_val in txn.fetchall():
                    ua_s = str(ua_val) if ua_val is not None else None
                    ls_i = int(ls_val or 0)
                    d_s = str(d_id or "")
                    if len(hist_ip_rows) < 16:
                        hist_ip_rows.append((d_s, ua_s, ls_i))
                    if d_s and d_s not in latest_ip_by_dev:
                        latest_ip_by_dev[d_s] = (ua_s, ls_i)
            except Exception:
                pass

            oauth_devs: Set[str] = set()
            try:
                txn.execute(
                    "SELECT DISTINCT device_id FROM staff_oauth2_refresh_tokens "
                    "WHERE user_id = ?",
                    (user_id,),
                )
                oauth_devs = {str(r[0]) for r in txn.fetchall() if r and r[0]}
            except Exception:
                pass

            pusher_rows: List[Tuple[str, str, Any]] = []
            try:
                txn.execute(
                    "SELECT app_id, app_display_name, failing_since "
                    "FROM pushers WHERE user_name = ?",
                    (user_id,),
                )
                pusher_rows = [
                    (str(r[0] or ""), str(r[1] or ""), r[2])
                    for r in txn.fetchall()
                ]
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

            return (
                dev_rows,
                latest_ip_by_dev,
                hist_ip_rows,
                oauth_devs,
                pusher_rows,
                (classic_ts, elx_ts, desk_new_ts),
            )

        try:
            (
                dev_rows,
                latest_ip_by_dev,
                hist_ip_rows,
                oauth_devs,
                pusher_rows,
                (classic_ts, elx_ts, desk_new_ts),
            ) = await self._db_pool.runInteraction(
                "staff_resolve_user_last_client_info", _query_txn
            )
        except Exception:
            logger.warning(
                "STAFF: failed resolving last client info for %s",
                user_id,
                exc_info=True,
            )
            return default_resp

        mode_ts_by_family: Dict[str, int] = {
            "element_classic": classic_ts,
            "element_x": elx_ts,
            "element_desktop_new": desk_new_ts,
        }
        fallback_labels: Dict[str, str] = {
            "element_x": "Element X",
            "element_desktop_new": "Element Desktop (Mới)",
            "element_classic": "Element Classic",
        }

        active_families: Set[str] = set()
        best_dev_by_family: Dict[str, Tuple[int, str, str]] = {}

        for raw_dev_id, raw_dn, is_hidden, dev_ua, dev_ls in dev_rows:
            if is_hidden:
                continue
            dev_id = str(raw_dev_id or "")
            if not dev_id:
                continue
            ip_ua, ip_ls = latest_ip_by_dev.get(dev_id, (None, 0))
            ua = ip_ua or (str(dev_ua) if dev_ua is not None else None)
            last_seen = max(ip_ls, dev_ls)
            is_oauth = dev_id in oauth_devs
            fam, label = self._classify_device_client_family(
                str(raw_dn) if raw_dn is not None else None,
                ua,
                is_oauth,
                last_seen=last_seen,
            )
            if not fam or not label:
                continue
            active_families.add(fam)
            prev_best = best_dev_by_family.get(fam)
            if prev_best is None or last_seen >= prev_best[0]:
                best_dev_by_family[fam] = (last_seen, dev_id, label)

        # Enrich historical labels from user_ips when user logged out of active client devices
        hist_best_by_family: Dict[str, Tuple[int, Optional[str], str]] = {}
        if not active_families:
            for h_dev_id, h_ua, h_ls in hist_ip_rows:
                h_fam, h_lbl = self._classify_device_client_family(
                    None, h_ua, False, last_seen=h_ls
                )
                if h_fam and h_lbl and h_fam not in hist_best_by_family:
                    hist_best_by_family[h_fam] = (
                        h_ls,
                        h_dev_id or None,
                        h_lbl,
                    )

        candidate_families = (
            active_families
            if active_families
            else (
                {f for f, ts_val in mode_ts_by_family.items() if ts_val > 0}
                | set(hist_best_by_family.keys())
            )
        )
        if not candidate_families:
            return default_resp

        winner_family: Optional[str] = None
        winner_ts = -1
        for fam in ("element_x", "element_desktop_new", "element_classic"):
            if fam not in candidate_families:
                continue
            dev_ts = (
                best_dev_by_family[fam][0]
                if fam in best_dev_by_family
                else (
                    hist_best_by_family[fam][0]
                    if fam in hist_best_by_family
                    else 0
                )
            )
            eff_ts = max(dev_ts, mode_ts_by_family.get(fam, 0))
            if eff_ts > winner_ts:
                winner_ts = eff_ts
                winner_family = fam

        if not winner_family:
            return default_resp

        dev_tuple = best_dev_by_family.get(winner_family)
        hist_tuple = hist_best_by_family.get(winner_family)
        winner_device_id = (
            dev_tuple[1]
            if dev_tuple
            else (hist_tuple[1] if hist_tuple else None)
        )
        winner_label = (
            dev_tuple[2]
            if dev_tuple
            else (
                hist_tuple[2]
                if hist_tuple
                else fallback_labels.get(winner_family, "Chưa xác định")
            )
        )

        # Evaluate active pushers matching the winning client family
        has_elx_pusher = False
        has_classic_pusher = False
        for app_id, app_dn, failing_since in pusher_rows:
            if failing_since is not None:
                continue
            aid_l = app_id.lower()
            adn_l = app_dn.lower()
            if (
                "element x" in adn_l
                or "elementx" in adn_l
                or "elementx" in aid_l
                or aid_l.startswith("io.element")
            ):
                has_elx_pusher = True
            else:
                has_classic_pusher = True

        if winner_family == "element_x":
            has_active_pusher = has_elx_pusher
            recommended_call = "element_call"
        elif winner_family == "element_desktop_new":
            has_active_pusher = True
            recommended_call = "element_call"
        else:
            has_active_pusher = has_classic_pusher or has_elx_pusher
            recommended_call = "legacy_call"

        return {
            "last_client_family": winner_family,
            "client_label": winner_label,
            "recommended_call": recommended_call,
            "last_seen_ts": max(winner_ts, 0),
            "device_id": winner_device_id,
            "active_device_families": sorted(active_families),
            "has_active_pusher": has_active_pusher,
        }

    async def get_user_client_timestamps(self, user_id: str) -> Tuple[int, int]:
        """Return `(classic_last_ts, elementx_last_ts)` for `user_id`."""
        if not user_id:
            return 0, 0
        try:
            row = await self._db_pool.simple_select_one(
                table="staff_user_client_modes",
                keyvalues={"user_id": user_id},
                retcols=("classic_last_ts", "elementx_last_ts"),
                allow_none=True,
                desc="staff_get_user_client_modes",
            )
            if row:
                return int(row[0] or 0), int(row[1] or 0)
        except Exception:
            pass
        return 0, 0

    async def resolve_customer_delivery_targets(
        self,
        user_id: str,
        dual_active_window_ms: int = 3_600_000,
    ) -> Tuple[bool, bool]:
        """Decide `(want_classic_widgets, want_elementx_pinned_links)` for a
        customer `user_id` in a 2-person staff DM:
          - Classic-only customer -> `(True, False)` (widgets only, no pinned msg)
          - Element X-only customer -> `(False, True)` (pinned msg only, no widgets)
          - Customer actively syncing BOTH apps within `dual_active_window_ms` -> `(True, True)`
          - Customer migrated from Classic to Element X (Classic idle > window) -> `(False, True)`
          - Pre-sync customer -> inferred from `staff_oauth2_refresh_tokens` vs `access_tokens`.
        """
        staff_cfg = getattr(self._hs.config, "staff", None)
        cfg_widgets = bool(getattr(staff_cfg, "staff_inject_widgets", True))
        cfg_pinned = bool(getattr(staff_cfg, "staff_inject_pinned_links", True))

        if not user_id:
            return False, False

        classic_ts, elementx_ts = await self.get_user_client_timestamps(user_id)

        if elementx_ts > 0 and classic_ts == 0:
            want_widgets, want_pinned = False, True
        elif classic_ts > 0 and elementx_ts == 0:
            want_widgets, want_pinned = True, False
        elif elementx_ts > 0 and classic_ts > 0:
            if elementx_ts >= classic_ts:
                want_pinned = True
                want_widgets = (elementx_ts - classic_ts) <= dual_active_window_ms
            else:
                want_widgets = True
                want_pinned = (classic_ts - elementx_ts) <= dual_active_window_ms
        else:
            # Neither sync endpoint observed yet -> check if user authenticated via Element X OAuth2.
            # Legacy accounts without OAuth2 tokens default to Classic (widgets only, no pinned msg)
            # even when logged out so `widgets/resync` with `prune=true` preserves Classic widgets.
            def _check_oauth_txn(txn):
                try:
                    txn.execute(
                        "SELECT 1 FROM staff_oauth2_refresh_tokens WHERE user_id = ? LIMIT 1",
                        (user_id,),
                    )
                    if txn.fetchone() is not None:
                        return True
                    txn.execute(
                        "SELECT 1 FROM staff_oauth2_codes WHERE user_id = ? LIMIT 1",
                        (user_id,),
                    )
                    return txn.fetchone() is not None
                except Exception:
                    return False

            try:
                has_oauth = await self._db_pool.runInteraction(
                    "staff_resolve_customer_tokens", _check_oauth_txn
                )
            except Exception:
                has_oauth = False

            if has_oauth:
                want_widgets, want_pinned = False, True
            else:
                want_widgets, want_pinned = True, False

        return (want_widgets and cfg_widgets), (want_pinned and cfg_pinned)

    # ---------------------------------------------------- elementx oauth2 bridge
    async def oauth2_client_create(
        self,
        client_id: str,
        client_name: Optional[str],
        redirect_uris: List[str],
        metadata: Dict[str, Any],
    ) -> None:
        now = _now_ms()
        stale_cutoff = now - (24 * 3600 * 1000)

        def _txn(txn):
            # Prune orphan DCR clients older than 24h that have no active auth codes or refresh tokens
            txn.execute(
                "DELETE FROM staff_oauth2_clients "
                "WHERE created_ts < ? "
                "AND NOT EXISTS (SELECT 1 FROM staff_oauth2_refresh_tokens r WHERE r.client_id = staff_oauth2_clients.client_id) "
                "AND NOT EXISTS (SELECT 1 FROM staff_oauth2_codes c WHERE c.client_id = staff_oauth2_clients.client_id)",
                (stale_cutoff,),
            )
            self._db_pool.simple_insert_txn(
                txn,
                table="staff_oauth2_clients",
                values={
                    "client_id": client_id,
                    "client_name": client_name,
                    "redirect_uris_json": json.dumps(redirect_uris),
                    "metadata_json": json.dumps(metadata),
                    "created_ts": now,
                },
            )

        await self._db_pool.runInteraction("staff_oauth2_client_create", _txn)

    async def oauth2_client_get(self, client_id: str) -> Optional[Dict[str, Any]]:
        row = await self._db_pool.simple_select_one(
            table="staff_oauth2_clients",
            keyvalues={"client_id": client_id},
            retcols=(
                "client_id",
                "client_name",
                "redirect_uris_json",
                "metadata_json",
                "created_ts",
            ),
            allow_none=True,
            desc="staff_oauth2_client_get",
        )
        if not row:
            return None
        return {
            "client_id": row[0],
            "client_name": row[1],
            "redirect_uris": json.loads(row[2]),
            "metadata": json.loads(row[3]),
            "created_ts": row[4],
        }

    async def oauth2_code_insert(
        self,
        code_hash: str,
        client_id: str,
        redirect_uri: str,
        scope: str,
        code_challenge: str,
        code_challenge_method: str,
        user_id: str,
        device_id: str,
        access_token: str,
        expires_ts: int,
    ) -> None:
        now = _now_ms()

        def _txn(txn):
            # Opportunistically prune expired authorization codes
            txn.execute(
                "DELETE FROM staff_oauth2_codes WHERE expires_ts < ?",
                (now - 60_000,),
            )
            txn.execute(
                "INSERT INTO staff_oauth2_codes ("
                "  code_hash, client_id, redirect_uri, scope, code_challenge,"
                "  code_challenge_method, user_id, device_id, access_token, expires_ts, used"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)",
                (
                    code_hash,
                    client_id,
                    redirect_uri,
                    scope,
                    code_challenge,
                    code_challenge_method,
                    user_id,
                    device_id,
                    access_token,
                    expires_ts,
                ),
            )

        await self._db_pool.runInteraction("staff_oauth2_code_insert", _txn)

    async def oauth2_code_consume(self, code_hash: str) -> Optional[Dict[str, Any]]:
        """Atomically consume a single-use authorization code if unused and unexpired."""
        now = _now_ms()

        def _txn(txn):
            txn.execute(
                "SELECT client_id, redirect_uri, scope, code_challenge,"
                "       code_challenge_method, user_id, device_id, access_token,"
                "       expires_ts, used "
                "FROM staff_oauth2_codes WHERE code_hash = ?",
                (code_hash,),
            )
            row = txn.fetchone()
            if not row:
                return None
            # Delete immediately so replay is impossible even on error
            txn.execute(
                "DELETE FROM staff_oauth2_codes WHERE code_hash = ?",
                (code_hash,),
            )
            if int(row[9]) != 0 or int(row[8]) < now:
                return None
            return {
                "client_id": row[0],
                "redirect_uri": row[1],
                "scope": row[2],
                "code_challenge": row[3],
                "code_challenge_method": row[4],
                "user_id": row[5],
                "device_id": row[6],
                "access_token": row[7],
                "expires_ts": int(row[8]),
            }

        return await self._db_pool.runInteraction("staff_oauth2_code_consume", _txn)

    async def oauth2_refresh_insert(
        self,
        refresh_hash: str,
        client_id: str,
        user_id: str,
        device_id: str,
        access_token: str,
        scope: str,
    ) -> None:
        await self._db_pool.simple_insert(
            table="staff_oauth2_refresh_tokens",
            values={
                "refresh_hash": refresh_hash,
                "client_id": client_id,
                "user_id": user_id,
                "device_id": device_id,
                "access_token": access_token,
                "scope": scope,
                "created_ts": _now_ms(),
            },
            desc="staff_oauth2_refresh_insert",
        )

    async def oauth2_refresh_consume(
        self, refresh_hash: str
    ) -> Optional[Dict[str, Any]]:
        def _txn(txn):
            txn.execute(
                "SELECT client_id, user_id, device_id, access_token, scope "
                "FROM staff_oauth2_refresh_tokens WHERE refresh_hash = ?",
                (refresh_hash,),
            )
            row = txn.fetchone()
            if not row:
                return None
            txn.execute(
                "DELETE FROM staff_oauth2_refresh_tokens WHERE refresh_hash = ?",
                (refresh_hash,),
            )
            return {
                "client_id": row[0],
                "user_id": row[1],
                "device_id": row[2],
                "access_token": row[3],
                "scope": row[4],
            }

        return await self._db_pool.runInteraction("staff_oauth2_refresh_consume", _txn)

    async def oauth2_refresh_delete_by_access_token(self, access_token: str) -> int:
        return await self._db_pool.simple_delete(
            table="staff_oauth2_refresh_tokens",
            keyvalues={"access_token": access_token},
            desc="staff_oauth2_refresh_delete_by_access_token",
        )

    async def is_oauth2_device(
        self, user_id: str, device_id: Optional[str]
    ) -> bool:
        """Return True if (user_id, device_id) was authenticated via the
        MSC2965 OAuth 2.0 bridge (i.e. an Element X / matrix-rust-sdk session)."""
        if not user_id or not device_id:
            return False

        def _txn(txn):
            txn.execute(
                "SELECT 1 FROM staff_oauth2_refresh_tokens "
                "WHERE user_id = ? AND device_id = ? LIMIT 1",
                (user_id, device_id),
            )
            return txn.fetchone() is not None

        try:
            return bool(
                await self._db_pool.runInteraction(
                    "staff_is_oauth2_device", _txn
                )
            )
        except Exception:
            logger.warning(
                "STAFF: failed checking is_oauth2_device for %s / %s",
                user_id,
                device_id,
                exc_info=True,
            )
            return False

    # ---------------------------------------- user registration profiles & mask priming
    _last_real_user_creation_ts: int = 0

    async def list_all_localparts(self) -> List[str]:
        """Return all registered Matrix user MXIDs/localparts from `users` so
        `staff_filter` can protect real accounts from mask collisions."""
        def _txn(txn):
            txn.execute("SELECT name, COALESCE(creation_ts, 0) FROM users")
            rows = txn.fetchall()
            names: List[str] = []
            max_ts = self._last_real_user_creation_ts
            for r in rows:
                if r and r[0]:
                    names.append(str(r[0]))
                    ts_val = int(r[1] or 0)
                    if ts_val > max_ts:
                        max_ts = ts_val
            self._last_real_user_creation_ts = max_ts
            return names

        try:
            return await self._db_pool.runInteraction(
                "staff_list_all_localparts", _txn
            )
        except Exception:
            logger.warning(
                "STAFF: failed listing users for mask collision registry",
                exc_info=True,
            )
            return []

    async def sync_real_localparts_cache(self) -> int:
        """Incrementally load newly created Matrix users into
        `staff_filter._KNOWN_REAL_LOCALPARTS` across all worker processes using
        the indexed `users.creation_ts` column."""
        from synapse.staff_filter import register_known_real_localparts

        if self._last_real_user_creation_ts <= 0:
            all_users = await self.list_all_localparts()
            register_known_real_localparts(all_users)
            return len(all_users)

        since_ts = max(0, self._last_real_user_creation_ts - 120)

        def _txn(txn) -> List[str]:
            txn.execute(
                "SELECT name, COALESCE(creation_ts, 0) FROM users WHERE creation_ts >= ?",
                (since_ts,),
            )
            rows = txn.fetchall()
            names: List[str] = []
            max_ts = self._last_real_user_creation_ts
            for r in rows:
                if r and r[0]:
                    names.append(str(r[0]))
                    ts_val = int(r[1] or 0)
                    if ts_val > max_ts:
                        max_ts = ts_val
            self._last_real_user_creation_ts = max_ts
            return names

        try:
            recent = await self._db_pool.runInteraction(
                "staff_sync_recent_localparts", _txn
            )
            if recent:
                register_known_real_localparts(recent)
            return len(recent)
        except Exception:
            logger.debug(
                "STAFF: non-fatal error syncing recent localparts",
                exc_info=True,
            )
            return 0

    def _ensure_user_profiles_table_fallback_txn(self, txn: Any) -> None:
        txn.execute(
            "CREATE TABLE IF NOT EXISTS staff_user_profiles ("
            "    user_id TEXT PRIMARY KEY,"
            "    full_name TEXT NOT NULL,"
            "    phone_number TEXT NOT NULL,"
            "    created_ts BIGINT NOT NULL,"
            "    updated_ts BIGINT NOT NULL"
            ")"
        )
        txn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS staff_user_profiles_phone_uniq "
            "ON staff_user_profiles (phone_number)"
        )

    @staticmethod
    def _is_missing_profiles_table_error(exc: BaseException) -> bool:
        msg = str(exc).lower()
        return "no such table" in msg or (
            "does not exist" in msg and "staff_user_profiles" in msg
        )

    async def is_phone_number_taken(
        self, phone_number: str, exclude_user_id: Optional[str] = None
    ) -> bool:
        """Return True if `phone_number` is already registered to an active
        Matrix user.  If the previous holder was deactivated or deleted from
        `users`, automatically releases the stale profile row."""
        if not phone_number:
            return False

        def _query(txn) -> bool:
            txn.execute(
                "SELECT sup.user_id, u.deactivated "
                "FROM staff_user_profiles AS sup "
                "LEFT JOIN users AS u ON u.name = sup.user_id "
                "WHERE sup.phone_number = ? LIMIT 1",
                (phone_number,),
            )
            row = txn.fetchone()
            if not row or not row[0]:
                return False
            owner_uid = str(row[0])
            if exclude_user_id and owner_uid == exclude_user_id:
                return False

            owner_active = row[1] is not None and int(row[1] or 0) == 0
            if not owner_active:
                txn.execute(
                    "DELETE FROM staff_user_profiles WHERE user_id = ?",
                    (owner_uid,),
                )
                return False
            return True

        try:
            return bool(
                await self._db_pool.runInteraction(
                    "staff_is_phone_number_taken", _query
                )
            )
        except Exception as exc:
            if self._is_missing_profiles_table_error(exc):
                await self._db_pool.runInteraction(
                    "staff_ensure_user_profiles_fallback",
                    self._ensure_user_profiles_table_fallback_txn,
                )
                return False
            raise

    async def user_profile_register_atomic(
        self, user_id: str, full_name: str, phone_number: str
    ) -> bool:
        """Persist `(user_id, full_name, phone_number)` in `staff_user_profiles`.
        Returns `True` on success, or `False` if `phone_number` was concurrently
        claimed by another active account.  Handles exceptions outside
        `runInteraction` so PostgreSQL connections roll back cleanly without
        `InFailedSqlTransaction`."""
        now = _now_ms()

        def _insert(txn) -> bool:
            txn.execute(
                "SELECT sup.user_id, u.deactivated "
                "FROM staff_user_profiles AS sup "
                "LEFT JOIN users AS u ON u.name = sup.user_id "
                "WHERE sup.phone_number = ? LIMIT 1",
                (phone_number,),
            )
            existing = txn.fetchone()
            if existing and existing[0] and str(existing[0]) != user_id:
                old_uid = str(existing[0])
                still_active = existing[1] is not None and int(existing[1] or 0) == 0
                if still_active:
                    return False
                txn.execute(
                    "DELETE FROM staff_user_profiles WHERE user_id = ?",
                    (old_uid,),
                )

            txn.execute(
                "INSERT INTO staff_user_profiles "
                "(user_id, full_name, phone_number, created_ts, updated_ts) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT (user_id) DO UPDATE SET "
                "full_name = EXCLUDED.full_name, "
                "phone_number = EXCLUDED.phone_number, "
                "updated_ts = EXCLUDED.updated_ts",
                (user_id, full_name, phone_number, now, now),
            )
            return True

        try:
            return bool(
                await self._db_pool.runInteraction(
                    "staff_user_profile_register_atomic", _insert
                )
            )
        except Exception as exc:
            if self._is_missing_profiles_table_error(exc):
                await self._db_pool.runInteraction(
                    "staff_ensure_user_profiles_fallback",
                    self._ensure_user_profiles_table_fallback_txn,
                )
                try:
                    return bool(
                        await self._db_pool.runInteraction(
                            "staff_user_profile_register_atomic_retry", _insert
                        )
                    )
                except Exception as retry_exc:
                    rmsg = str(retry_exc).lower()
                    if "unique" in rmsg or "duplicate" in rmsg:
                        return False
                    raise
            msg = str(exc).lower()
            if "unique" in msg or "duplicate" in msg:
                return False
            raise

    async def user_profile_get(
        self, user_id: str
    ) -> Optional[Dict[str, Any]]:
        if not user_id:
            return None
        try:
            row = await self._db_pool.simple_select_one(
                table="staff_user_profiles",
                keyvalues={"user_id": user_id},
                retcols=("user_id", "full_name", "phone_number", "created_ts", "updated_ts"),
                allow_none=True,
                desc="staff_user_profile_get",
            )
            if not row:
                return None
            return {
                "user_id": row[0],
                "full_name": row[1],
                "phone_number": row[2],
                "created_ts": int(row[3] or 0),
                "updated_ts": int(row[4] or 0),
            }
        except Exception:
            return None

    async def user_profile_delete(self, user_id: str) -> int:
        if not user_id:
            return 0
        try:
            return await self._db_pool.simple_delete(
                table="staff_user_profiles",
                keyvalues={"user_id": user_id},
                desc="staff_user_profile_delete",
            )
        except Exception:
            return 0

