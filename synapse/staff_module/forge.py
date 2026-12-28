#
# STAFF mod — event forging
#
# Federation is disabled, so every event sender is a local user.  We forge
# a Requester with `authenticated_entity = hs.hostname` (the documented
# "server puppeting the user" pattern from synapse/types/__init__.py:240)
# and pass it to the event creation handler.  Synapse treats this as a
# server-internal action and skips access-token validation, but still
# enforces room-level auth (so e.g. redactions must satisfy the redact PL).
#

import logging
from typing import TYPE_CHECKING, Any, Dict, Optional, Tuple

from synapse.types import UserID, create_requester

if TYPE_CHECKING:
    from synapse.events import EventBase
    from synapse.server import HomeServer

logger = logging.getLogger(__name__)


def fake_requester(hs: "HomeServer", user_id: str):
    return create_requester(
        user_id=UserID.from_string(user_id),
        authenticated_entity=hs.hostname,
    )


async def send_event_as(
    hs: "HomeServer",
    sender: str,
    room_id: str,
    event_type: str,
    content: Dict[str, Any],
    state_key: Optional[str] = None,
    ratelimit: bool = False,
) -> "EventBase":
    """Forge an event whose `sender` is the given local user."""
    requester = fake_requester(hs, sender)
    event_dict: Dict[str, Any] = {
        "type": event_type,
        "room_id": room_id,
        "sender": sender,
        "content": content,
    }
    if state_key is not None:
        event_dict["state_key"] = state_key
    handler = hs.get_event_creation_handler()
    event, _ = await handler.create_and_send_nonmember_event(
        requester,
        event_dict,
        ratelimit=ratelimit,
    )
    # === AGENT I (S16): structured forge audit trail ===
    # We log every successful forge with a deterministic prefix so
    # operators can grep `STAFF forge:` across logs and reconstruct who
    # spoofed which user when.  `real` reflects the requester's
    # `authenticated_entity` (always the homeserver hostname for a
    # server-puppeted forge).
    logger.info(
        "STAFF forge: real=%s as=%s type=%s room=%s event_id=%s",
        hs.hostname, sender, event_type, room_id, event.event_id,
    )
    # === END AGENT I ===
    return event


async def send_redaction_as(
    hs: "HomeServer",
    sender: str,
    room_id: str,
    redacts_event_id: str,
    reason: Optional[str] = None,
    ratelimit: bool = False,
) -> "EventBase":
    requester = fake_requester(hs, sender)
    handler = hs.get_event_creation_handler()
    content: Dict[str, Any] = {}
    if reason is not None:
        content["reason"] = reason
    event_dict = {
        "type": "m.room.redaction",
        "room_id": room_id,
        "sender": sender,
        "redacts": redacts_event_id,
        "content": content,
    }
    event, _ = await handler.create_and_send_nonmember_event(
        requester,
        event_dict,
        ratelimit=ratelimit,
    )
    # === AGENT I (S16): redaction forge audit ===
    logger.info(
        "STAFF forge: real=%s as=%s type=m.room.redaction room=%s "
        "event_id=%s redacts=%s",
        hs.hostname, sender, room_id, event.event_id, redacts_event_id,
    )
    # === END AGENT I ===
    return event


async def send_replace_edit_as(
    hs: "HomeServer",
    sender: str,
    room_id: str,
    original_event_id: str,
    new_content: Dict[str, Any],
    ratelimit: bool = False,
) -> "EventBase":
    """Send a standard Matrix m.replace edit.  Used by F3 (staff edit) and
    F2 (empty-edit for stealth redact).
    """
    # The outer content carries a fallback body for clients that don't process
    # bundled aggregations.  Convention from MSC2676.
    msgtype = new_content.get("msgtype", "m.text")
    normalized_new = dict(new_content)
    if msgtype == "m.image":
        raw_body = normalized_new.get("body")
        if isinstance(raw_body, str) and "." not in raw_body:
            info_dict = normalized_new.get("info")
            mime = (
                info_dict.get("mimetype", "")
                if isinstance(info_dict, dict)
                else ""
            )
            ext = ".png" if "png" in str(mime).lower() else ".jpg"
            normalized_new["body"] = f"{raw_body or 'image'}{ext}"

    fallback_body = normalized_new.get("body", "")
    if fallback_body == "":
        outer_body = ""
    elif fallback_body and msgtype not in ("m.image", "m.video", "m.file", "m.audio"):
        outer_body = f"* {fallback_body}"
    elif fallback_body:
        outer_body = fallback_body
    else:
        outer_body = ""
    content: Dict[str, Any] = {
        "msgtype": msgtype,
        "body": outer_body,
        "m.new_content": normalized_new,
        "m.relates_to": {
            "rel_type": "m.replace",
            "event_id": original_event_id,
        },
    }
    for media_key in ("url", "info", "file", "filename"):
        if media_key in normalized_new:
            content[media_key] = normalized_new[media_key]
    event = await send_event_as(
        hs,
        sender=sender,
        room_id=room_id,
        event_type="m.room.message",
        content=content,
        ratelimit=ratelimit,
    )
    # === AGENT I (S16): replace-edit forge audit (in addition to the
    # generic one logged by `send_event_as`, this line records the parent
    # event_id so an operator can reconstruct the edit lineage).
    logger.info(
        "STAFF forge: real=%s as=%s type=m.replace room=%s event_id=%s "
        "edits=%s",
        hs.hostname, sender, room_id, event.event_id, original_event_id,
    )
    # === END AGENT I ===
    return event
