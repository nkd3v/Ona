"""Log deleted and edited messages and members joining or leaving, remove scam posts,
blocked words, and links or attachments from chosen members, and run a spam-bot trap channel."""

from __future__ import annotations

import asyncio
import io
import json
import logging
import os
import re
import time
from collections.abc import Mapping
from contextlib import closing
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import aiohttp
import discord
from discord import app_commands
from dotenv import load_dotenv

import scam_filter
import word_filter

log = logging.getLogger(__name__)

# Relative paths are resolved from the bot's folder, so it starts the same way
# whatever directory a hosting panel launches it from.
BASE_DIR = Path(__file__).resolve().parent

SCAM_ACTIONS = ("none", "timeout", "kick", "ban")
MODERATION_PERMISSIONS = {
    "none": (),
    "timeout": ("moderate_members",),
    "kick": ("kick_members",),
    "ban": ("ban_members",),
}
MAX_TIMEOUT_MINUTES = 28 * 24 * 60  # Discord's limit
# Longer timeouts are set in blocks a little under Discord's limit, and renewed before
# each block ends. The hourly check renews any block that ends within RENEW_BEFORE.
TIMEOUT_BLOCK = timedelta(minutes=MAX_TIMEOUT_MINUTES) - timedelta(hours=1)
RENEW_BEFORE = timedelta(days=2)
RENEW_CHECK_SECONDS = 3600
MAX_DURATION_MINUTES = 10 * 365 * 1440  # anything longer should be "permanent"
DURATION_UNITS = {
    **dict.fromkeys(("m", "min", "mins", "minute", "minutes"), 1),
    **dict.fromkeys(("h", "hr", "hrs", "hour", "hours"), 60),
    **dict.fromkeys(("d", "day", "days"), 1440),
    **dict.fromkeys(("w", "wk", "wks", "week", "weeks"), 10080),
    **dict.fromkeys(("mo", "month", "months"), 30 * 1440),
    **dict.fromkeys(("y", "yr", "yrs", "year", "years"), 365 * 1440),
}
DURATION_PART = re.compile(r"(\d+)\s*([a-z]+)")
PERMANENT_WORDS = frozenset(("permanent", "permanently", "perm", "forever", "indefinite"))
DURATION_SUGGESTIONS = (
    "1 hour",
    "1 day",
    "1 week",
    "28 days",
    "3 months",
    "1 year",
    "permanent",
)
LOG_CHANNEL_PERMISSIONS = ("view_channel", "send_messages", "embed_links", "attach_files")
# Join and leave announcements: each server picks a channel for each of these.
MEMBER_LOG_EVENTS = ("join", "leave")
MEMBER_LOG_PERMISSIONS = ("view_channel", "send_messages", "embed_links")
MEMBER_LOG_CHOICES = [
    app_commands.Choice(name="Joins", value="join"),
    app_commands.Choice(name="Leaves", value="leave"),
    app_commands.Choice(name="Joins and leaves", value="both"),
]
# Join logs point out accounts younger than this, which are often spam bots.
NEW_ACCOUNT_AGE = timedelta(days=7)
# The trap channel needs these to post its notice and delete what members post there.
TRAP_CHANNEL_PERMISSIONS = (
    "view_channel",
    "send_messages",
    "embed_links",
    "read_message_history",
    "manage_messages",
)
# Server-wide: deleting a caught member's messages in other channels, and timing them out.
TRAP_SERVER_PERMISSIONS = ("manage_messages", "moderate_members")
TRAP_DELETE_CHOICES = {"10 minutes": 10, "1 hour": 60, "6 hours": 360, "1 day": 1440}
# Remember who was just punished, so a burst of messages gets one timeout and one count.
ACTION_MEMORY = timedelta(minutes=5)


def resolve(path: str | Path) -> Path:
    path = Path(path).expanduser()
    return path if path.is_absolute() else BASE_DIR / path


def missing_permissions(permissions: discord.Permissions, names: tuple[str, ...]) -> list[str]:
    return [name for name in names if not getattr(permissions, name)]


@dataclass(frozen=True)
class Settings:
    token: str
    cache_size: int = 10_000
    scam_action: str = "timeout"
    timeout_minutes: int = 24 * 60
    image_match_distance: int = 40
    blocked_domains: tuple[str, ...] = scam_filter.DEFAULT_BLOCKED_DOMAINS
    scam_images_dir: Path = field(default_factory=lambda: BASE_DIR / "scam-images")
    repeat_channels: int = 3
    data_dir: Path = field(default_factory=lambda: BASE_DIR / "data")
    vision_api_key: str = ""
    vision_monthly_limit: int = scam_filter.VISION_FREE_IMAGES
    scam_words: tuple[str, ...] = scam_filter.DEFAULT_SCAM_WORDS

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Settings:
        token = env.get("DISCORD_TOKEN", "").strip()
        if not token or token == "replace_with_your_bot_token":
            raise ValueError(
                "Set DISCORD_TOKEN to your Discord bot token, either in a .env file or in "
                "your host's environment variables."
            )
        try:
            cache_size = int(env.get("MESSAGE_CACHE_SIZE", "10000"))
        except ValueError as exc:
            raise ValueError("MESSAGE_CACHE_SIZE must be an integer.") from exc
        if cache_size <= 0:
            raise ValueError("MESSAGE_CACHE_SIZE must be positive.")

        action = env.get("SCAM_ACTION", "timeout").strip().lower()
        if action not in SCAM_ACTIONS:
            raise ValueError(f"SCAM_ACTION must be one of: {', '.join(SCAM_ACTIONS)}.")
        try:
            timeout_minutes = int(env.get("SCAM_TIMEOUT_MINUTES", "1440"))
            distance = int(env.get("SCAM_IMAGE_MATCH_DISTANCE", "40"))
            repeat_channels = int(env.get("SPAM_REPEAT_CHANNELS", "3"))
            vision_limit = int(
                env.get("GOOGLE_VISION_MONTHLY_LIMIT") or scam_filter.VISION_FREE_IMAGES
            )
        except ValueError as exc:
            raise ValueError(
                "SCAM_TIMEOUT_MINUTES, SCAM_IMAGE_MATCH_DISTANCE, SPAM_REPEAT_CHANNELS and "
                "GOOGLE_VISION_MONTHLY_LIMIT must be integers."
            ) from exc
        if not 1 <= timeout_minutes <= MAX_TIMEOUT_MINUTES:
            raise ValueError(f"SCAM_TIMEOUT_MINUTES must be 1-{MAX_TIMEOUT_MINUTES}.")
        if not 0 <= distance <= 100:
            raise ValueError("SCAM_IMAGE_MATCH_DISTANCE must be 0-100.")
        if repeat_channels == 1 or repeat_channels < 0:
            raise ValueError("SPAM_REPEAT_CHANNELS must be 0 (off) or at least 2.")
        if vision_limit < 0:
            raise ValueError("GOOGLE_VISION_MONTHLY_LIMIT must be 0 (no limit) or more.")
        domains = env.get("BLOCKED_DOMAINS")
        blocked = (
            scam_filter.DEFAULT_BLOCKED_DOMAINS
            if domains is None
            else tuple(d.strip() for d in domains.split(",") if d.strip())
        )
        words = env.get("SCAM_IMAGE_WORDS")
        scam_words = (
            scam_filter.DEFAULT_SCAM_WORDS
            if words is None
            else tuple(w.strip().lower() for w in words.split(",") if w.strip())
        )
        return cls(
            token,
            cache_size,
            scam_action=action,
            timeout_minutes=timeout_minutes,
            image_match_distance=distance,
            blocked_domains=blocked,
            scam_images_dir=resolve(env.get("SCAM_IMAGES_DIR") or "scam-images"),
            repeat_channels=repeat_channels,
            data_dir=resolve(env.get("DATA_DIR") or "data"),
            vision_api_key=env.get("GOOGLE_VISION_API_KEY", "").strip(),
            vision_monthly_limit=vision_limit,
            scam_words=scam_words,
        )


class LogChannelStore:
    """Each server's log channel, chosen with /logchannel set and saved to a JSON file."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.channels: dict[int, int] = {}
        try:
            raw = json.loads(path.read_text("utf-8"))
            self.channels = {int(k): int(v) for k, v in raw.items()}
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            raise ValueError(f"Cannot read saved log channels from {path}: {exc}") from exc

    def set(self, guild_id: int, channel_id: int | None) -> None:
        """Save a server's channel, or forget it when channel_id is None."""
        channels = dict(self.channels)
        if channel_id is None:
            channels.pop(guild_id, None)
        else:
            channels[guild_id] = channel_id
        save_json(self.path, {str(k): v for k, v in channels.items()})
        self.channels = channels


class MemberLogStore:
    """Each server's join and leave log channels, chosen with /memberlog set."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.channels: dict[int, dict[str, int]] = {}
        try:
            raw = json.loads(path.read_text("utf-8"))
            self.channels = {
                int(guild): {
                    event: int(channel)
                    for event, channel in events.items()
                    if event in MEMBER_LOG_EVENTS
                }
                for guild, events in raw.items()
            }
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            raise ValueError(f"Cannot read saved member log channels from {path}: {exc}") from exc

    def set(self, guild_id: int, event: str, channel_id: int | None) -> None:
        """Save the channel for "join" or "leave", or forget it when channel_id is None."""
        channels = {guild: dict(events) for guild, events in self.channels.items()}
        events = channels.setdefault(guild_id, {})
        if channel_id is None:
            events.pop(event, None)
        else:
            events[event] = channel_id
        if not events:
            del channels[guild_id]
        save_json(self.path, {str(k): v for k, v in channels.items()})
        self.channels = channels


class BlockedWordStore:
    """Each server's blocked words, added with /blockword add and saved to a JSON file."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.words: dict[int, list[str]] = {}
        try:
            raw = json.loads(path.read_text("utf-8"))
            self.words = {int(k): [str(w) for w in v] for k, v in raw.items()}
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            raise ValueError(f"Cannot read saved blocked words from {path}: {exc}") from exc
        self.lists = {guild: word_filter.WordList(words) for guild, words in self.words.items()}

    def set(self, guild_id: int, words: list[str]) -> None:
        """Save a server's blocked words; an empty list forgets the server."""
        saved = dict(self.words)
        if words:
            saved[guild_id] = list(words)
        else:
            saved.pop(guild_id, None)
        save_json(self.path, {str(k): v for k, v in saved.items()})
        self.words = saved
        self.lists = dict(self.lists)
        if words:
            self.lists[guild_id] = word_filter.WordList(words)
        else:
            self.lists.pop(guild_id, None)


class MemberBlockStore:
    """Each server's members who may not send something, such as links or attachments."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.users: dict[int, frozenset[int]] = {}
        try:
            raw = json.loads(path.read_text("utf-8"))
            self.users = {int(k): frozenset(int(u) for u in v) for k, v in raw.items()}
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            raise ValueError(f"Cannot read saved member blocks from {path}: {exc}") from exc

    def set(self, guild_id: int, user_id: int, blocked: bool) -> None:
        """Block or unblock one user in a server."""
        saved = dict(self.users)
        users = saved.pop(guild_id, frozenset())
        users = users | {user_id} if blocked else users - {user_id}
        if users:
            saved[guild_id] = users
        save_json(self.path, {str(k): sorted(v) for k, v in saved.items()})
        self.users = saved


@dataclass(frozen=True)
class ServerAccess:
    """Whether the bot works in a server, and who added it there if known."""

    allowed: bool
    why: str
    added_by: int | None = None
    added_by_name: str = ""


class ServerStore:
    """The servers the bot works in. It works only where its creator added or allowed it."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.servers: dict[int, ServerAccess] = {}
        # True until the first check after this rule was introduced. The servers the bot
        # was already in then keep working; the creator can remove them with /servers leave.
        self.first_run = False
        try:
            raw = json.loads(path.read_text("utf-8"))
            self.servers = {int(k): ServerAccess(**v) for k, v in raw.items()}
        except FileNotFoundError:
            self.first_run = True
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            raise ValueError(f"Cannot read saved servers from {path}: {exc}") from exc

    def set(self, guild_id: int, access: ServerAccess | None) -> None:
        """Save a server's access, or forget the server when access is None."""
        servers = dict(self.servers)
        if access is None:
            servers.pop(guild_id, None)
        else:
            servers[guild_id] = access
        self.save(servers)

    def save(self, servers: dict[int, ServerAccess] | None = None) -> None:
        servers = self.servers if servers is None else servers
        save_json(self.path, {str(k): asdict(v) for k, v in servers.items()})
        self.servers = servers
        self.first_run = False

    def allowed(self, guild_id: int | None) -> bool:
        access = self.servers.get(guild_id) if guild_id is not None else None
        return access is not None and access.allowed


def save_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, indent=2), "utf-8")
    os.replace(temp, path)  # atomic, so a crash never leaves a half-written file


@dataclass(frozen=True)
class Trap:
    """A server's trap channel: anyone who posts there is treated as a spam bot."""

    channel_id: int
    timeout_minutes: int | None = 1440  # None: permanent
    delete_minutes: int = 60
    notice_id: int | None = None  # the bot's warning post, which shows the counter
    count: int = 0  # members timed out by the trap so far

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> Trap:
        notice = raw.get("notice_id")
        timeout = raw.get("timeout_minutes", 1440)
        return cls(
            channel_id=int(raw["channel_id"]),
            timeout_minutes=None if timeout is None else int(timeout),
            delete_minutes=int(raw.get("delete_minutes", 60)),
            notice_id=None if notice is None else int(notice),
            count=int(raw.get("count", 0)),
        )


class TrapStore:
    """Each server's trap channel, chosen with /trapchannel set and saved to a JSON file."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.traps: dict[int, Trap] = {}
        try:
            raw = json.loads(path.read_text("utf-8"))
            self.traps = {int(k): Trap.from_dict(v) for k, v in raw.items()}
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError, AttributeError, KeyError) as exc:
            raise ValueError(f"Cannot read saved trap channels from {path}: {exc}") from exc

    def set(self, guild_id: int, trap: Trap | None) -> None:
        """Save a server's trap, or forget it when trap is None."""
        traps = dict(self.traps)
        if trap is None:
            traps.pop(guild_id, None)
        else:
            traps[guild_id] = trap
        save_json(self.path, {str(k): asdict(v) for k, v in traps.items()})
        self.traps = traps


@dataclass(frozen=True)
class LongTimeout:
    """A timeout longer than Discord allows in one go, which the bot keeps renewing."""

    until: datetime | None  # None: permanent
    applied_until: datetime  # when the timeout the bot last set on Discord ends
    reason: str = ""
    left: bool = False  # the member left; renewed if they post again after rejoining

    def to_dict(self) -> dict[str, object]:
        return {
            "until": self.until.isoformat() if self.until else None,
            "applied_until": self.applied_until.isoformat(),
            "reason": self.reason,
            "left": self.left,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> LongTimeout:
        until = raw.get("until")
        return cls(
            until=None if until is None else datetime.fromisoformat(str(until)),
            applied_until=datetime.fromisoformat(str(raw["applied_until"])),
            reason=str(raw.get("reason", "")),
            left=bool(raw.get("left", False)),
        )


class LongTimeoutStore:
    """Timeouts the bot renews, keyed by (server ID, member ID) and saved to a JSON file."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.entries: dict[tuple[int, int], LongTimeout] = {}
        try:
            raw = json.loads(path.read_text("utf-8"))
            for key, value in raw.items():
                guild_id, member_id = key.split(":")
                self.entries[int(guild_id), int(member_id)] = LongTimeout.from_dict(value)
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError, AttributeError, KeyError) as exc:
            raise ValueError(f"Cannot read saved timeouts from {path}: {exc}") from exc

    def set(self, key: tuple[int, int], entry: LongTimeout | None) -> None:
        """Save a member's long timeout, or forget it when entry is None."""
        entries = dict(self.entries)
        if entry is None:
            if key not in entries:
                return
            del entries[key]
        else:
            entries[key] = entry
        save_json(self.path, {f"{g}:{m}": v.to_dict() for (g, m), v in entries.items()})
        self.entries = entries


def shorten(text: str, limit: int) -> str:
    """Stay within Discord's UTF-16 length limits, including emoji."""
    encoded = text.encode("utf-16-le")
    if len(encoded) <= limit * 2:
        return text
    return encoded[: (limit - 1) * 2].decode("utf-16-le", errors="ignore") + "…"


UNKNOWN_ACTOR = "unknown (a delete event does not identify who deleted it)"


def transcript(
    guild_id: int,
    channel_id: int | str,
    message_ids: set[int],
    cached: Mapping[int, discord.Message],
    actor: str = UNKNOWN_ACTOR,
) -> str:
    lines = [
        "Deleted-message log",
        f"Recorded at: {datetime.now(UTC).isoformat()}",
        f"Server ID: {guild_id}",
        f"Channel ID: {channel_id}",
        f"Deletion actor: {actor}",
        "Attachment links are metadata only; deleted files may no longer be available.",
    ]
    for message_id in sorted(message_ids):
        lines.extend(["", "=" * 60, f"Message ID: {message_id}"])
        message = cached.get(message_id)
        if message is None:
            lines.append("Content and author unavailable: message was not in the bot's cache.")
            continue
        lines.extend(
            [
                f"Author: {message.author} (ID: {message.author.id})",
                f"Sent at: {message.created_at.isoformat()}",
                "Content:",
                message.content or "[No text content]",
            ]
        )
        if message.attachments:
            lines.append("Attachments:")
            lines.extend(f"- {item.filename}: {item.url}" for item in message.attachments)
    return "\n".join(lines) + "\n"


def edit_transcript(before: discord.Message | None, after: discord.Message) -> str:
    def version(label: str, message: discord.Message) -> list[str]:
        lines = [f"{label}:", message.content or "[No text content]"]
        if message.attachments:
            lines.append(f"{label} attachments:")
            lines.extend(f"- {item.filename}: {item.url}" for item in message.attachments)
        return lines

    lines = [
        "Edited-message log",
        f"Recorded at: {datetime.now(UTC).isoformat()}",
        f"Server ID: {after.guild.id}",
        f"Channel ID: {after.channel.id}",
        f"Message ID: {after.id}",
        f"Link: {after.jump_url}",
        f"Author: {after.author} (ID: {after.author.id})",
        f"Sent at: {after.created_at.isoformat()}",
        f"Edited at: {after.edited_at.isoformat() if after.edited_at else 'unknown'}",
        "",
    ]
    if before is None:
        lines.append("Before: unavailable, the message was not in the bot's cache.")
    else:
        lines.extend(version("Before", before))
    lines.append("")
    lines.extend(version("After", after))
    return "\n".join(lines) + "\n"


@dataclass(frozen=True)
class PostState:
    """The parts of a forum post that live on the post itself, not in its messages."""

    title: str
    tags: tuple[int, ...]

    @classmethod
    def of(cls, thread: discord.Thread) -> PostState:
        return cls(thread.name, tuple(thread._applied_tags))


def tag_names(forum: discord.ForumChannel | None, tags: tuple[int, ...]) -> str:
    if not tags:
        return "[No tags]"
    names = []
    for tag_id in tags:
        tag = forum.get_tag(tag_id) if forum is not None else None
        names.append(tag.name if tag is not None else f"Unknown tag {tag_id}")
    return ", ".join(names)


# A real edit stamps the message with the edit time. Other updates, such as a link
# preview loading or a pin, repeat the old stamp, so an old stamp means no new edit.
RECENT_EDIT = timedelta(minutes=5)


class ModeratorBot(discord.Client):
    def __init__(self, settings: Settings, *, member_events: bool = True) -> None:
        intents = discord.Intents.none()
        intents.guilds = True
        intents.guild_messages = True
        intents.message_content = True
        # Joins and leaves need Server Members Intent, a privileged intent that main()
        # turns off when the Developer Portal has not enabled it.
        intents.members = member_events
        super().__init__(
            intents=intents,
            max_messages=settings.cache_size,
            allowed_mentions=discord.AllowedMentions.none(),
        )
        self.settings = settings
        self.store = LogChannelStore(settings.data_dir / "log_channels.json")
        self.traps = TrapStore(settings.data_dir / "trap_channels.json")
        self.long_timeouts = LongTimeoutStore(settings.data_dir / "long_timeouts.json")
        self.member_logs = MemberLogStore(settings.data_dir / "member_logs.json")
        self.servers = ServerStore(settings.data_dir / "servers.json")
        self.blocked_words = BlockedWordStore(settings.data_dir / "blocked_words.json")
        self.link_blocks = MemberBlockStore(settings.data_dir / "link_blocks.json")
        self.attachment_blocks = MemberBlockStore(settings.data_dir / "attachment_blocks.json")
        # Each member's last messages per channel, to find words spelled across several.
        self.recent_texts = word_filter.RecentMessages()
        # The bot's creator: the application's owner, or its team's members.
        self.owner_ids: frozenset[int] = frozenset()
        self.bot_public: bool | None = None
        self.renew_task: asyncio.Task[None] | None = None
        self.known_images = dict(scam_filter.KNOWN_SCAM_IMAGES)
        self.known_images.update(scam_filter.load_image_dir(settings.scam_images_dir))
        self.blocked_domains = scam_filter.domain_pattern(settings.blocked_domains)
        self.repeats = scam_filter.RepeatTracker(settings.repeat_channels)
        # Reads text in images to find scam words and blocked links; off without a key.
        self.text_reader = (
            scam_filter.GoogleVisionReader(
                settings.vision_api_key,
                settings.data_dir / "vision_usage.json",
                settings.vision_monthly_limit,
            )
            if settings.vision_api_key
            else None
        )
        # Messages this bot deleted; they get a scam log instead of a deletion log.
        self.removed_ids: set[int] = set()
        # (server ID, member ID) -> when the scam action was applied.
        self.actioned: dict[tuple[int, int], datetime] = {}
        # (server ID, member ID) -> when the trap channel timed them out.
        self.trapped: dict[tuple[int, int], datetime] = {}
        # (server ID, member ID) -> when a lapsed long timeout was set again.
        self.reapplied: dict[tuple[int, int], datetime] = {}
        # Forum post ID -> title and tags. Discord drops archived posts from the cache,
        # so this keeps them to compare with when a post is reopened by an edit.
        self.archived_posts: dict[int, PostState] = {}
        self.tree = CommandTree(self)
        self.tree.add_command(LogChannelCommands(self))
        self.tree.add_command(TrapChannelCommands(self))
        self.tree.add_command(MemberLogCommands(self))
        self.tree.add_command(BlockWordCommands(self))
        self.tree.add_command(LinkBlockCommands(self))
        self.tree.add_command(AttachmentBlockCommands(self))
        self.tree.add_command(timeout_command)
        self.tree.add_command(untimeout_command)
        self.tree.add_command(timeouts_command)
        self.tree.add_command(ServerCommands(self))
        self.tree.add_command(ocr_quota_command)

    async def setup_hook(self) -> None:
        await self.load_owners()
        try:
            await self.tree.sync()
        except discord.HTTPException:
            # Logging keeps working with commands registered by an earlier start.
            log.exception("Could not register slash commands with Discord")
        self.renew_task = asyncio.create_task(self.renew_loop())

    async def close(self) -> None:
        if self.renew_task is not None:
            self.renew_task.cancel()
        if self.text_reader is not None:
            await self.text_reader.close()
        await super().close()

    def log_channel_for(self, guild_id: int | None) -> discord.TextChannel | None:
        """The server's log channel, if one was set and the bot can still see it."""
        if guild_id is None or (channel_id := self.store.channels.get(guild_id)) is None:
            return None
        channel = self.get_channel(channel_id)
        if isinstance(channel, discord.TextChannel) and channel.guild.id == guild_id:
            return channel
        return None

    def member_log_channel_for(self, guild_id: int, event: str) -> discord.TextChannel | None:
        """The server's join or leave log channel, if one was set and the bot can see it."""
        channel_id = self.member_logs.channels.get(guild_id, {}).get(event)
        channel = self.get_channel(channel_id) if channel_id else None
        if isinstance(channel, discord.TextChannel) and channel.guild.id == guild_id:
            return channel
        return None

    def server_permission_problems(self, guild: discord.Guild) -> list[str]:
        """Server-wide permissions the scam filter needs but the bot lacks."""
        if guild.me is None:
            return []
        needed = ("manage_messages", *MODERATION_PERMISSIONS[self.settings.scam_action])
        return missing_permissions(guild.me.guild_permissions, needed)

    def trap_channel_for(self, guild_id: int) -> discord.TextChannel | None:
        """The server's trap channel, if one was set and the bot can still see it."""
        trap = self.traps.traps.get(guild_id)
        channel = self.get_channel(trap.channel_id) if trap else None
        if isinstance(channel, discord.TextChannel) and channel.guild.id == guild_id:
            return channel
        return None

    async def load_owners(self) -> None:
        """Find who created the bot, from its application in the Developer Portal."""
        try:
            app = await self.application_info()
        except discord.HTTPException:
            log.exception("Could not look up the bot's creator; retrying when connected")
            return
        if app.team is not None:
            self.owner_ids = frozenset(member.id for member in app.team.members)
        else:
            self.owner_ids = frozenset((app.owner.id,))
        self.bot_public = app.bot_public

    def is_allowed(self, guild_id: int | None) -> bool:
        """Whether the bot works in this server: its creator added or allowed it there."""
        return self.servers.allowed(guild_id)

    async def find_adder(self, guild: discord.Guild) -> discord.abc.User | None:
        """Who added the bot to the server, if its permissions there let it find out."""
        permissions = guild.me.guild_permissions if guild.me is not None else None
        if permissions is None:
            return None
        if permissions.manage_guild:
            try:
                for integration in await guild.integrations():
                    if (
                        isinstance(integration, discord.BotIntegration)
                        and integration.application.id == self.application_id
                        and integration.user is not None
                    ):
                        return integration.user
            except discord.HTTPException as exc:
                log.warning(
                    "Server %s: could not read integrations (HTTP %s)", guild.id, exc.status
                )
        if permissions.view_audit_log and self.user is not None:
            try:
                async for entry in guild.audit_logs(
                    limit=100, action=discord.AuditLogAction.bot_add
                ):
                    # Newest first, so this is the latest time the bot was added.
                    if entry.target is not None and entry.target.id == self.user.id:
                        return entry.user
            except discord.HTTPException as exc:
                log.warning(
                    "Server %s: could not read the audit log (HTTP %s)", guild.id, exc.status
                )
        return None

    async def check_server(self, guild: discord.Guild, *, first_run: bool = False) -> None:
        """Work in a server only if the creator added or allowed the bot there.

        Leaves a server someone else added it to. When the bot cannot tell who added it,
        it stays but does nothing there until the creator runs /servers allow or leave.
        """
        access = self.servers.servers.get(guild.id)
        if access is not None and access.allowed:
            return
        if not self.owner_ids:
            return  # creator unknown; decide on the next connect
        adder = await self.find_adder(guild)
        adder_id = adder.id if adder is not None else None
        adder_name = str(adder) if adder is not None else ""
        if adder_id in self.owner_ids:
            why = "added by the creator"
        elif guild.owner_id in self.owner_ids:
            why = "the creator owns this server"
        elif first_run:
            why = "was already in it before the creator-only rule"
        else:
            why = ""
        if why:
            self.servers.set(guild.id, ServerAccess(True, why, adder_id, adder_name))
            log.info("Server %s (%s): working here, %s", guild, guild.id, why)
            return
        if adder is not None:
            log.warning(
                "Server %s (%s): added by %s (%s), not the creator; leaving",
                guild,
                guild.id,
                adder,
                adder_id,
            )
            await self.tell_owners(
                f"{adder} (`{adder_id}`) added me to **{guild}** (`{guild.id}`), so I left it. "
                "I only work in servers you add me to."
            )
            await guild.leave()
            return
        log.warning(
            "Server %s (%s): cannot tell who added the bot; waiting for /servers allow",
            guild,
            guild.id,
        )
        if access is None:  # tell the creator only once
            self.servers.set(guild.id, ServerAccess(False, "waiting for the creator"))
            await self.tell_owners(
                f"I joined **{guild}** (`{guild.id}`) but cannot tell who added me, so I do "
                "nothing there yet. Give me **View Audit Log** there so I can check, or "
                "run `/servers allow` or `/servers leave` here."
            )

    async def tell_owners(self, text: str) -> None:
        """Send the creator a direct message."""
        for owner_id in self.owner_ids:
            try:
                user = self.get_user(owner_id) or await self.fetch_user(owner_id)
                await user.send(text, allowed_mentions=discord.AllowedMentions.none())
            except discord.HTTPException as exc:
                log.warning("Could not message the creator %s (HTTP %s)", owner_id, exc.status)

    async def on_guild_join(self, guild: discord.Guild) -> None:
        log.info("Added to server %s (%s)", guild, guild.id)
        await self.check_server(guild)

    async def on_guild_remove(self, guild: discord.Guild) -> None:
        # If the bot is added again, check again who added it.
        log.info("Removed from server %s (%s)", guild, guild.id)
        if guild.id in self.servers.servers:
            self.servers.set(guild.id, None)

    async def check_servers(self) -> None:
        if not self.owner_ids:
            await self.load_owners()
        if not self.owner_ids:
            log.error("Creator unknown, so the bot does nothing in servers not yet allowed.")
            return
        log.info("Creator: %s", ", ".join(str(i) for i in sorted(self.owner_ids)))
        if self.bot_public:
            log.warning(
                "Public Bot is on, so anyone can add the bot; it leaves servers others add "
                "it to. Turn it off in the Developer Portal under Bot to stop that."
            )
        first_run = self.servers.first_run
        for guild in list(self.guilds):
            try:
                await self.check_server(guild, first_run=first_run)
            except discord.HTTPException:
                log.exception("Server %s: could not check who added the bot", guild.id)
        if self.servers.first_run:
            self.servers.save()

    async def on_ready(self) -> None:
        # Problems here are logged, not fatal: admins fix them with /logchannel set.
        log.info("Logged in as %s in %s server(s)", self.user, len(self.guilds))
        await self.check_servers()
        if self.text_reader is None:
            log.info("Text in images is not read; set GOOGLE_VISION_API_KEY to turn it on.")
        active = 0
        for guild in self.guilds:
            channel_id = self.store.channels.get(guild.id)
            if channel_id is None:
                continue
            channel = self.log_channel_for(guild.id)
            if channel is None:
                log.warning(
                    "Server %s (%s): log channel %s is gone; run /logchannel set again.",
                    guild,
                    guild.id,
                    channel_id,
                )
                continue
            active += 1
            log.info("Server %s (%s): logging to #%s (%s)", guild, guild.id, channel, channel.id)
            if guild.me is not None:
                missing = missing_permissions(
                    channel.permissions_for(guild.me), LOG_CHANNEL_PERMISSIONS
                )
                if missing:
                    log.warning("Server %s: log channel lacks %s", guild.id, ", ".join(missing))
            if missing := self.server_permission_problems(guild):
                log.warning(
                    "Server %s: scam removal needs these permissions: %s",
                    guild.id,
                    ", ".join(missing),
                )
        if not active:
            log.info("No log channel set yet. In your server, run /logchannel set.")
        for guild in self.guilds:
            if (trap := self.traps.traps.get(guild.id)) is None:
                continue
            channel = self.trap_channel_for(guild.id)
            if channel is None:
                log.warning(
                    "Server %s (%s): trap channel %s is gone; run /trapchannel set again.",
                    guild,
                    guild.id,
                    trap.channel_id,
                )
                continue
            log.info(
                "Server %s (%s): trap channel is #%s (%s)", guild, guild.id, channel, channel.id
            )
            if guild.me is not None:
                missing = missing_permissions(
                    channel.permissions_for(guild.me), TRAP_CHANNEL_PERMISSIONS
                ) + missing_permissions(guild.me.guild_permissions, TRAP_SERVER_PERMISSIONS)
                if missing:
                    log.warning(
                        "Server %s: trap channel needs these permissions: %s",
                        guild.id,
                        ", ".join(dict.fromkeys(missing)),
                    )
        for guild in self.guilds:
            for event, channel_id in self.member_logs.channels.get(guild.id, {}).items():
                channel = self.member_log_channel_for(guild.id, event)
                if channel is None:
                    log.warning(
                        "Server %s (%s): %s log channel %s is gone; run /memberlog set again.",
                        guild,
                        guild.id,
                        event,
                        channel_id,
                    )
                elif not self.intents.members:
                    log.warning(
                        "Server %s: %s log is set, but Server Members Intent is off.",
                        guild.id,
                        event,
                    )
                else:
                    log.info("Server %s (%s): %s log is #%s", guild, guild.id, event, channel)
        log.info(
            "Scam filter: %s known images, %s blocked domains, action=%s",
            len(self.known_images),
            len(self.settings.blocked_domains),
            self.settings.scam_action,
        )

    async def on_raw_message_delete(self, payload: discord.RawMessageDeleteEvent) -> None:
        if not self.is_allowed(payload.guild_id):
            return
        if payload.message_id in self.removed_ids:
            self.removed_ids.discard(payload.message_id)
            return
        cached = {payload.message_id: payload.cached_message} if payload.cached_message else {}
        await self.log_deletion(payload.guild_id, payload.channel_id, {payload.message_id}, cached)

    async def on_raw_bulk_message_delete(self, payload: discord.RawBulkMessageDeleteEvent) -> None:
        if not self.is_allowed(payload.guild_id):
            return
        # Leave out messages this bot removed itself; they have their own log.
        message_ids = payload.message_ids - self.removed_ids
        self.removed_ids -= payload.message_ids
        cached = {message.id: message for message in payload.cached_messages}
        await self.log_deletion(payload.guild_id, payload.channel_id, message_ids, cached)

    async def log_deletion(
        self,
        guild_id: int | None,
        channel_id: int,
        message_ids: set[int],
        cached: Mapping[int, discord.Message],
    ) -> None:
        # Each server's messages go to its own log. Exclude the log channel to avoid recursion.
        if not message_ids:
            return
        channel = self.log_channel_for(guild_id)
        if channel is None or channel_id == channel.id:
            return

        first_id = next(iter(message_ids))
        embed = discord.Embed(
            title=f"{self.message_kind(channel_id, first_id)} deleted"
            if len(message_ids) == 1
            else f"{len(message_ids)} messages deleted",
            colour=discord.Colour.orange(),
            timestamp=datetime.now(UTC),
        )
        embed.add_field(name="Channel", value=self.channel_text(channel_id), inline=False)
        if len(message_ids) == 1:
            message_id = first_id
            message = cached.get(message_id)
            embed.set_footer(text=f"Message ID: {message_id} • Deletion actor unknown")
            if message is not None:
                embed.description = shorten(message.content or "[No text content]", 3500)
                embed.add_field(
                    name="Author",
                    value=f"{shorten(str(message.author), 200)} (`{message.author.id}`)",
                    inline=False,
                )
                if message.attachments:
                    embed.add_field(name="Attachments", value=str(len(message.attachments)))
            else:
                embed.description = "Content and author unavailable: message was not in my cache."
        else:
            available = len(message_ids.intersection(cached))
            embed.description = (
                f"Content available for {available}/{len(message_ids)} messages. "
                "See the attached transcript for message IDs, authors, text, and attachment links."
            )
            embed.set_footer(text="Deletion actor unknown")

        data = transcript(guild_id, channel_id, message_ids, cached).encode("utf-8")
        filename = f"deleted-{min(message_ids)}.txt"
        try:
            with closing(discord.File(io.BytesIO(data), filename=filename)) as file:
                await channel.send(
                    embed=embed, file=file, allowed_mentions=discord.AllowedMentions.none()
                )
        except discord.HTTPException:
            # Do not print potentially sensitive message contents to application logs.
            log.exception(
                "Could not log %s deletion(s) from channel %s", len(message_ids), channel_id
            )

    async def on_raw_message_edit(self, payload: discord.RawMessageUpdateEvent) -> None:
        await self.log_edit(payload.cached_message, payload.message)
        # Editing something blocked into a message counts like sending it.
        if self.is_text_edit(payload.cached_message, payload.message):
            if await self.check_blocked_words(payload.message, edited=True):
                return
            if not await self.check_blocked_attachment(payload.message, edited=True):
                await self.check_blocked_link(payload.message, edited=True)

    @staticmethod
    def is_text_edit(before: discord.Message | None, after: discord.Message) -> bool:
        """Whether the author changed the text or removed files, not just a preview or pin."""
        if before is not None:
            return before.content != after.content or {a.id for a in before.attachments} != {
                a.id for a in after.attachments
            }
        # Without the old copy, trust only a fresh edit stamp.
        return after.edited_at is not None and datetime.now(UTC) - after.edited_at < RECENT_EDIT

    async def log_edit(self, before: discord.Message | None, after: discord.Message) -> None:
        # Bots, including this one, edit their own posts constantly; skip them.
        if (
            after.guild is None
            or not self.is_allowed(after.guild.id)
            or after.author.bot
            or not self.is_text_edit(before, after)
        ):
            return
        channel = self.log_channel_for(after.guild.id)
        if channel is None or after.channel.id == channel.id:
            return

        author = after.author
        embed = discord.Embed(
            title=f"{self.message_kind(after.channel.id, after.id)} edited",
            description=f"[Jump to message]({after.jump_url})",
            colour=discord.Colour.blue(),
            timestamp=datetime.now(UTC),
        )
        embed.add_field(name="Channel", value=self.channel_text(after.channel.id), inline=False)
        embed.add_field(
            name="Author",
            value=f"<@{author.id}> {shorten(str(author), 200)} (`{author.id}`)",
            inline=False,
        )
        if before is None:
            old_text = "Unavailable: the message was not in my cache."
        else:
            old_text = shorten(before.content or "[No text content]", 1024)
        embed.add_field(name="Before", value=old_text, inline=False)
        embed.add_field(
            name="After", value=shorten(after.content or "[No text content]", 1024), inline=False
        )
        if before is not None:
            kept = {item.id for item in after.attachments}
            removed = [item.filename for item in before.attachments if item.id not in kept]
            if removed:
                embed.add_field(
                    name="Removed attachments",
                    value=shorten(", ".join(removed), 1024),
                    inline=False,
                )
        embed.set_footer(text=f"Message ID: {after.id}")

        data = edit_transcript(before, after).encode("utf-8")
        try:
            filename = f"edited-{after.id}.txt"
            with closing(discord.File(io.BytesIO(data), filename=filename)) as file:
                await channel.send(
                    embed=embed, file=file, allowed_mentions=discord.AllowedMentions.none()
                )
        except discord.HTTPException:
            # Do not print potentially sensitive message contents to application logs.
            log.exception("Could not log edit of message %s", after.id)

    # Forum posts. A post is a thread in a forum channel; its first message has the
    # thread's ID and the rest are comments. Message events cover editing or deleting
    # those messages, but deleting a whole post and changing its title or tags are
    # thread events.

    def forum_post(self, channel_id: int) -> discord.Thread | None:
        """The cached forum post with this ID, if it is one."""
        thread = self.get_channel(channel_id)
        if isinstance(thread, discord.Thread) and isinstance(thread.parent, discord.ForumChannel):
            return thread
        return None

    def message_kind(self, channel_id: int, message_id: int) -> str:
        if self.forum_post(channel_id) is None:
            return "Message"
        return "Forum post" if message_id == channel_id else "Forum comment"

    def channel_text(self, channel_id: int) -> str:
        text = f"<#{channel_id}> (`{channel_id}`)"
        if (post := self.forum_post(channel_id)) is not None:
            text += f" in forum <#{post.parent_id}>"
        return text

    async def on_raw_thread_delete(self, payload: discord.RawThreadDeleteEvent) -> None:
        self.archived_posts.pop(payload.thread_id, None)
        if not self.is_allowed(payload.guild_id):
            return
        forum = self.get_channel(payload.parent_id)
        if not isinstance(forum, discord.ForumChannel):
            return
        channel = self.log_channel_for(payload.guild_id)
        if channel is None:
            return

        post_id, thread = payload.thread_id, payload.thread
        # Deleting a post sends no message deletions, so save whatever is cached.
        cached = {m.id: m for m in self.cached_messages if m.channel.id == post_id}
        starter = cached.get(post_id)
        owner_id = thread.owner_id if thread is not None else starter and starter.author.id
        embed = discord.Embed(
            title="Forum post deleted",
            description=shorten(thread.name, 256)
            if thread is not None
            else "Title unavailable: the post was not in my cache.",
            colour=discord.Colour.orange(),
            timestamp=datetime.now(UTC),
        )
        embed.add_field(name="Forum", value=f"<#{forum.id}> (`{forum.id}`)", inline=False)
        if owner_id is not None:
            embed.add_field(name="Author", value=f"<@{owner_id}> (`{owner_id}`)", inline=False)
        if thread is not None and thread._applied_tags:
            embed.add_field(
                name="Tags", value=shorten(tag_names(forum, PostState.of(thread).tags), 1024)
            )
        embed.add_field(
            name="Opening message",
            value=shorten(starter.content or "[No text content]", 1024)
            if starter is not None
            else "Unavailable: it was not in my cache.",
            inline=False,
        )
        comments = len(cached) - (starter is not None)
        embed.add_field(name="Comments in my cache", value=str(comments))
        embed.set_footer(text=f"Post ID: {post_id} • Deletion actor unknown")

        lines = [
            "Deleted forum post",
            f"Title: {thread.name if thread is not None else 'unavailable'}",
            f"Forum: #{forum.name} (ID: {forum.id})",
            f"Author ID: {owner_id if owner_id is not None else 'unknown'}",
            "Comments that were not in the bot's cache are not listed.",
            "",
        ]
        ids = set(cached) | {post_id}
        data = ("\n".join(lines) + transcript(payload.guild_id, post_id, ids, cached)).encode()
        try:
            with closing(discord.File(io.BytesIO(data), filename=f"post-{post_id}.txt")) as file:
                await channel.send(
                    embed=embed, file=file, allowed_mentions=discord.AllowedMentions.none()
                )
        except discord.HTTPException:
            log.exception("Could not log deletion of forum post %s", post_id)

    async def on_thread_update(self, before: discord.Thread, after: discord.Thread) -> None:
        if not isinstance(after.parent, discord.ForumChannel):
            return
        if after.archived:
            self.archived_posts[after.id] = PostState.of(after)
        await self.log_post_edit(after, PostState.of(before), PostState.of(after))

    async def on_raw_thread_update(self, payload: discord.RawThreadUpdateEvent) -> None:
        # Cached posts go to on_thread_update. An archived post is not cached, so
        # compare with what it was when it was archived.
        if (
            payload.thread is not None
            or (before := self.archived_posts.get(payload.thread_id)) is None
        ):
            return
        guild = self.get_guild(payload.guild_id)
        if guild is None:
            return
        after = discord.Thread(guild=guild, state=self._connection, data=payload.data)
        if not after.archived:
            del self.archived_posts[after.id]
        else:
            self.archived_posts[after.id] = PostState.of(after)
        await self.log_post_edit(after, before, PostState.of(after))

    async def log_post_edit(
        self, post: discord.Thread, before: PostState, after: PostState
    ) -> None:
        """Log a change to a forum post's title or tags."""
        if before == after or not self.is_allowed(post.guild.id):
            return
        channel = self.log_channel_for(post.guild.id)
        if channel is None:
            return
        forum = post.parent if isinstance(post.parent, discord.ForumChannel) else None
        embed = discord.Embed(
            title="Forum post edited",
            description=f"[Jump to post]({post.jump_url})",
            colour=discord.Colour.blue(),
            timestamp=datetime.now(UTC),
        )
        embed.add_field(name="Post", value=self.channel_text(post.id), inline=False)
        embed.add_field(
            name="Author", value=f"<@{post.owner_id}> (`{post.owner_id}`)", inline=False
        )
        if before.title != after.title:
            embed.add_field(name="Title before", value=shorten(before.title, 1024), inline=False)
            embed.add_field(name="Title after", value=shorten(after.title, 1024), inline=False)
        if before.tags != after.tags:
            embed.add_field(
                name="Tags before", value=shorten(tag_names(forum, before.tags), 1024), inline=False
            )
            embed.add_field(
                name="Tags after", value=shorten(tag_names(forum, after.tags), 1024), inline=False
            )
        embed.set_footer(text=f"Post ID: {post.id} • Editor unknown")
        try:
            await channel.send(embed=embed, allowed_mentions=discord.AllowedMentions.none())
        except discord.HTTPException:
            log.exception("Could not log edit of forum post %s", post.id)

    # Scam filter

    @staticmethod
    def is_member_post(message: discord.Message) -> bool:
        """A server post by an ordinary member. Bots and moderators are trusted."""
        author = message.author
        return (
            message.guild is not None
            and not author.bot
            and isinstance(author, discord.Member)
            and not author.guild_permissions.manage_messages
        )

    def should_scan(self, message: discord.Message) -> bool:
        """Scan members' posts in servers with a log channel."""
        if not self.is_member_post(message):
            return False
        channel = self.log_channel_for(message.guild.id)
        return channel is not None and message.channel.id != channel.id

    def trap_for(self, message: discord.Message) -> Trap | None:
        """The server's trap, if this member post is in its trap channel."""
        if not self.is_member_post(message):
            return None
        trap = self.traps.traps.get(message.guild.id)
        return trap if trap is not None and message.channel.id == trap.channel_id else None

    async def on_message(self, message: discord.Message) -> None:
        if message.guild is None or not self.is_allowed(message.guild.id):
            return
        if await self.enforce_long_timeout(message):
            return
        if (trap := self.trap_for(message)) is not None:
            await self.spring_trap(message, trap)
            return
        if await self.check_blocked_words(message):
            return
        # Scams come before the member blocks, so a scam still gets the scam action.
        if self.should_scan(message) and (found := await self.find_scam(message)) is not None:
            reason, copies = found
            await self.remove_scam(message, reason, copies)
            return
        if not await self.check_blocked_attachment(message):
            await self.check_blocked_link(message)

    def is_blocked_member(self, message: discord.Message, blocks: MemberBlockStore) -> bool:
        """Whether the author is on a block list that covers this message's channel.

        Applies to whoever was chosen, moderators and bots included, and works without a
        log channel.
        """
        if message.guild is None or not self.is_allowed(message.guild.id):
            return False
        if message.author.id not in blocks.users.get(message.guild.id, ()):
            return False
        return message.channel.id != self.store.channels.get(message.guild.id)

    async def check_blocked_link(self, message: discord.Message, *, edited: bool = False) -> bool:
        """Delete a message with a link from a user who may not send links.

        True if the message had a blocked link.
        """
        if not self.is_blocked_member(message, self.link_blocks):
            return False
        text, _ = message_parts(message)
        if not scam_filter.contains_link(text):
            return False
        reason = "Links are blocked for this member"
        await self.remove_blocked(message, reason, "link", edited=edited)
        return True

    async def check_blocked_attachment(
        self, message: discord.Message, *, edited: bool = False
    ) -> bool:
        """Delete a message with a file from a user who may not send attachments.

        True if the message had a blocked attachment.
        """
        if not self.is_blocked_member(message, self.attachment_blocks):
            return False
        _, attachments = message_parts(message)
        if not attachments:
            return False
        reason = "Attachments are blocked for this member"
        await self.remove_blocked(message, reason, "attachment", edited=edited)
        return True

    async def remove_blocked(
        self, message: discord.Message, reason: str, kind: str, *, edited: bool
    ) -> None:
        """Delete and log a "link" or "attachment" that a member may not send."""
        if edited:
            reason += ", edited in"
        deleted = await self.delete_messages([message], reason)
        await self.log_removal(
            message,
            [message],
            reason,
            deleted,
            "Deleted only",
            title=f"Blocked {kind} removed",
            actor=f"this bot's {kind} block",
            file_prefix=f"blocked-{kind}",
        )

    async def check_blocked_words(self, message: discord.Message, *, edited: bool = False) -> bool:
        """Delete a member's message with a blocked word, and the earlier messages it was
        spelled across. True if something was found.

        Works without a log channel, since the server chose these words itself.
        """
        if message.guild is None or not self.is_allowed(message.guild.id):
            return False
        words = self.blocked_words.lists.get(message.guild.id)
        if not words or not self.is_member_post(message):
            return False
        if message.channel.id == self.store.channels.get(message.guild.id):
            return False
        text, _ = message_parts(message)
        key = (message.guild.id, message.channel.id, message.author.id)
        if edited:
            recent = [(message, text)]
        else:
            recent = self.recent_texts.add(key, message, text, datetime.now(UTC))
        match = words.find([item[1] for item in recent])
        if match is None:
            return False
        copies = [recent[i][0] for i in match.sources]
        self.recent_texts.forget(key, copies)
        word = discord.utils.escape_markdown(match.word)
        reason = f'Blocked word: "{word}"'
        if len(copies) > 1:
            reason += f", spelled across {len(copies)} messages"
        elif edited:
            reason += ", edited in"
        deleted = await self.delete_messages(copies, reason)
        await self.log_removal(
            message,
            copies,
            reason,
            deleted,
            "Deleted only",
            title="Blocked word removed",
            actor="this bot's blocked word filter",
            file_prefix="blocked-word",
        )
        return True

    async def find_scam(self, message: discord.Message) -> tuple[str, list[discord.Message]] | None:
        """Return why the message is a scam and every copy to delete, or None."""
        text, attachments = message_parts(message)
        if self.blocked_domains and (match := self.blocked_domains.search(text)):
            return f"Blocked link: {match.group(0)}", [message]

        images = await self.read_images(attachments)
        hashes = [image[1] if image else None for image in images]
        for value in hashes:
            if value is None:
                continue
            match = scam_filter.closest_match(
                value, self.known_images, self.settings.image_match_distance
            )
            if match:
                return f"Known scam image: {match[0]} (difference {match[1]})", [message]
        if (reason := await self.find_scam_text(images)) is not None:
            return reason, [message]

        # Only posts with files or links count, so ordinary chat is never matched.
        if attachments or scam_filter.has_link(text):
            files = sorted(
                f"{value:x}" if value is not None else f"{item.filename}:{item.size}"
                for item, value in zip(attachments, hashes, strict=True)
            )
            signature = (" ".join(text.lower().split()), tuple(files))
            copies = self.repeats.add(
                message.author.id, message.channel.id, signature, message, datetime.now(UTC)
            )
            if copies:
                channels = len({copy.channel.id for copy in copies})
                return f"Same post in {channels} channels within 2 minutes", copies
        return None

    async def find_scam_text(self, images: list[tuple[bytes, int] | None]) -> str | None:
        """Why the text in one of the images makes it a scam, or None."""
        if self.text_reader is None:
            return None
        for image in images:
            if image is None:
                continue
            text = await self.text_reader.read(*image)
            if not text:
                continue
            if word := scam_filter.find_word(text, self.settings.scam_words):
                return f'Scam word in image: "{word}"'
            if self.blocked_domains and (match := self.blocked_domains.search(text)):
                return f"Blocked link in image: {match.group(0)}"
        return None

    async def read_images(
        self, attachments: list[discord.Attachment]
    ) -> list[tuple[bytes, int] | None]:
        """Each image's data and fingerprint, or None for other files and unreadable images."""

        async def one(item: discord.Attachment) -> tuple[bytes, int] | None:
            content_type = item.content_type or ""
            suffix_ok = item.filename.lower().endswith(scam_filter.IMAGE_SUFFIXES)
            is_image = content_type.startswith("image/") or suffix_ok
            if not is_image or item.size > scam_filter.MAX_IMAGE_BYTES:
                return None
            try:
                data = await item.read()
            except (discord.HTTPException, aiohttp.ClientError, TimeoutError):
                log.warning("Could not download attachment %s for scanning", item.id)
                return None
            value = await asyncio.to_thread(scam_filter.image_hash, data)
            return None if value is None else (data, value)

        return list(await asyncio.gather(*(one(item) for item in attachments)))

    async def delete_messages(self, messages: list[discord.Message], reason: str) -> int:
        """Delete messages without logging them as ordinary deletions; return how many went.

        Several messages in one channel go in one bulk request.
        """
        if len(self.removed_ids) > 1_000:  # delete events missed while disconnected
            self.removed_ids.clear()
        by_channel: dict[int, list[discord.Message]] = {}
        for message in messages:
            # Skip messages another handler is already deleting.
            if message.id not in self.removed_ids:
                by_channel.setdefault(message.channel.id, []).append(message)
        deleted = 0
        for channel_messages in by_channel.values():
            for start in range(0, len(channel_messages), 100):  # Discord's bulk limit
                batch = channel_messages[start : start + 100]
                ids = {message.id for message in batch}
                self.removed_ids |= ids
                try:
                    if len(batch) == 1:
                        await batch[0].delete()
                    else:
                        await batch[0].channel.delete_messages(batch, reason=shorten(reason, 500))
                    deleted += len(batch)
                except discord.HTTPException as exc:
                    self.removed_ids -= ids
                    if not isinstance(exc, discord.NotFound):
                        log.warning(
                            "Could not delete %s message(s) in channel %s (HTTP %s)",
                            len(batch),
                            batch[0].channel.id,
                            exc.status,
                        )
        return deleted

    async def remove_scam(
        self, message: discord.Message, reason: str, copies: list[discord.Message]
    ) -> None:
        deleted = await self.delete_messages(copies, f"Scam filter: {reason}")
        action = await self.punish(message.author, reason)
        await self.log_removal(message, copies, reason, deleted, action)

    @staticmethod
    def claim(recent: dict[tuple[int, int], datetime], key: tuple[int, int]) -> bool:
        """Record an action on a member; False if they were already actioned just now.

        Call it before awaiting, so messages handled in parallel don't repeat the action.
        """
        now = datetime.now(UTC)
        for old in [k for k, when in recent.items() if now - when >= ACTION_MEMORY]:
            del recent[old]
        if key in recent:
            return False
        recent[key] = now
        return True

    async def punish(self, member: discord.Member, reason: str) -> str:
        action = self.settings.scam_action
        if action == "none":
            return "None (SCAM_ACTION=none)"
        key = (member.guild.id, member.id)
        if not self.claim(self.actioned, key):
            return "Already actioned for an earlier copy"
        audit_reason = shorten(f"Scam filter: {reason}", 500)
        try:
            if action == "timeout":
                minutes = self.settings.timeout_minutes
                await member.timeout(timedelta(minutes=minutes), reason=audit_reason)
                return f"Timed out for {format_minutes(minutes)}"
            if action == "kick":
                await member.kick(reason=audit_reason)
                return "Kicked"
            await member.guild.ban(member, reason=audit_reason, delete_message_seconds=3600)
            return "Banned; their messages from the last hour were deleted"
        except discord.HTTPException as exc:
            self.actioned.pop(key, None)
            log.warning("Could not %s member %s (HTTP %s)", action, member.id, exc.status)
            return (
                f"{action.title()} failed (HTTP {exc.status}). Check the bot's permissions "
                "and that its role is above the member's highest role."
            )

    async def spring_trap(self, message: discord.Message, trap: Trap) -> None:
        """Delete the member's recent messages, time them out and count the catch."""
        member = message.author
        guild_id = message.guild.id
        since = message.created_at - timedelta(minutes=trap.delete_minutes)
        # Discord has no "delete this member's messages" call short of a ban, so use
        # the bot's message cache, which holds recent messages from every channel.
        recent = {
            cached.id: cached
            for cached in self.cached_messages
            if cached.guild is not None
            and cached.guild.id == guild_id
            and cached.author.id == member.id
            and cached.created_at >= since
        }
        recent[message.id] = message
        messages = sorted(recent.values(), key=lambda item: item.id)
        reason = f"Trap channel: posted in #{message.channel}"
        deleted = await self.delete_messages(messages, reason)

        caught = False
        if not self.claim(self.trapped, (guild_id, member.id)):
            action = "Already timed out for an earlier message"
        else:
            try:
                await self.apply_timeout(member, trap.timeout_minutes, reason)
                action = timeout_text(trap.timeout_minutes).capitalize()
                caught = True
            except discord.HTTPException as exc:
                self.trapped.pop((guild_id, member.id), None)
                log.warning("Could not time out member %s (HTTP %s)", member.id, exc.status)
                action = (
                    f"Timeout failed (HTTP {exc.status}). Check the bot's permissions "
                    "and that its role is above the member's highest role."
                )

        await self.log_removal(
            message,
            messages,
            f"Posted in the trap channel <#{message.channel.id}>",
            deleted,
            action,
            title="Trap channel triggered",
            actor="this bot's trap channel",
            file_prefix="trap",
        )
        if caught:
            await self.count_catch(guild_id)

    async def count_catch(self, guild_id: int) -> None:
        """Add one to the trap's counter and show it on the notice."""
        trap = self.traps.traps.get(guild_id)
        if trap is None:
            return
        trap = replace(trap, count=trap.count + 1)
        try:
            self.traps.set(guild_id, trap)
        except OSError:
            log.exception("Could not save the trap counter for server %s", guild_id)
        channel = self.trap_channel_for(guild_id)
        if channel is None or trap.notice_id is None:
            return
        view = trap_notice(trap)
        try:
            # Clearing the embed also turns a notice from an older version into the new layout.
            await channel.get_partial_message(trap.notice_id).edit(
                content=None, embed=None, view=view
            )
        except discord.HTTPException as exc:
            log.warning(
                "Could not update the trap notice in server %s (HTTP %s)", guild_id, exc.status
            )
        finally:
            view.stop()

    # Timeouts of any length

    def save_long_timeout(self, key: tuple[int, int], entry: LongTimeout | None) -> None:
        try:
            self.long_timeouts.set(key, entry)
        except OSError:
            log.exception("Could not save the long timeout of member %s", key[1])

    async def apply_timeout(self, member: discord.Member, minutes: int | None, reason: str) -> None:
        """Time a member out for any length, or permanently (minutes=None).

        Past Discord's 28-day limit the bot saves the timeout and keeps renewing it.
        Raises discord.HTTPException if Discord refuses.
        """
        key = (member.guild.id, member.id)
        reason = shorten(reason, 500)
        if minutes is not None and minutes <= MAX_TIMEOUT_MINUTES:
            await member.timeout(timedelta(minutes=minutes), reason=reason)
            self.save_long_timeout(key, None)  # a new, shorter timeout replaces a long one
            return
        now = datetime.now(UTC)
        block = now + TIMEOUT_BLOCK
        await member.timeout(block, reason=reason)
        until = None if minutes is None else now + timedelta(minutes=minutes)
        self.save_long_timeout(key, LongTimeout(until, block, reason))

    async def renew_loop(self) -> None:
        await self.wait_until_ready()
        while not self.is_closed():
            try:
                await self.renew_timeouts()
            except Exception:
                log.exception("Could not renew long timeouts")
            await asyncio.sleep(RENEW_CHECK_SECONDS)

    async def renew_timeouts(self) -> None:
        """Renew each long timeout whose current block ends soon."""
        now = datetime.now(UTC)
        for key, entry in list(self.long_timeouts.entries.items()):
            if entry.left or entry.applied_until - now > RENEW_BEFORE:
                continue
            if not self.is_allowed(key[0]):
                continue
            guild = self.get_guild(key[0])
            if guild is None:
                continue  # not connected to that server right now; try again later
            try:
                member = await guild.fetch_member(key[1])
            except discord.NotFound:
                # Renewed when they rejoin, or, without Server Members Intent, when
                # they post again.
                self.save_long_timeout(key, replace(entry, left=True))
                continue
            except discord.HTTPException as exc:
                log.warning("Could not look up member %s (HTTP %s)", key[1], exc.status)
                continue
            await self.renew_timeout(member, entry)

    async def renew_timeout(self, member: discord.Member, entry: LongTimeout) -> bool:
        """Set the next block of a long timeout. False if it ended or a moderator changed it."""
        key = (member.guild.id, member.id)
        now = datetime.now(UTC)
        if entry.until is not None and entry.until <= now:
            self.save_long_timeout(key, None)
            return False
        current = member.timed_out_until if member.is_timed_out() else None
        if not timeout_is_ours(current, entry, now):
            # Forget it before awaiting, so a second message does not repeat this.
            self.save_long_timeout(key, None)
            log.info("Member %s: long timeout was removed or changed by someone else", member.id)
            embed = discord.Embed(
                title="Long timeout stopped",
                description=(
                    f"<@{member.id}>'s timeout was removed or changed by someone else, "
                    "so the bot no longer renews it."
                ),
                colour=discord.Colour.orange(),
                timestamp=now,
            )
            await self.post_log(member.guild.id, embed)
            return False
        end = now + TIMEOUT_BLOCK
        final = entry.until is not None and entry.until <= end
        if final:
            end = entry.until
        reason = shorten(f"Renewing a long timeout: {entry.reason or 'no reason given'}", 500)
        try:
            await member.timeout(end, reason=reason)
        except discord.HTTPException as exc:
            log.warning("Could not renew the timeout of member %s (HTTP %s)", member.id, exc.status)
            return False
        self.save_long_timeout(
            key, None if final else replace(entry, applied_until=end, left=False)
        )
        return True

    async def enforce_long_timeout(self, message: discord.Message) -> bool:
        """Time out again a member whose long timeout lapsed, such as after rejoining.

        Returns True when the message was from such a member and was deleted.
        """
        author = message.author
        if message.guild is None or not isinstance(author, discord.Member):
            return False
        key = (message.guild.id, author.id)
        entry = self.long_timeouts.entries.get(key)
        if entry is None:
            return False
        if self.claim(self.reapplied, key):
            if not await self.renew_timeout(author, entry):
                self.reapplied.pop(key, None)
                return False
        await self.delete_messages([message], "Posted while under a long timeout")
        return True

    # Members joining and leaving

    async def on_member_join(self, member: discord.Member) -> None:
        if not self.is_allowed(member.guild.id):
            return
        key = (member.guild.id, member.id)
        if (entry := self.long_timeouts.entries.get(key)) is not None and self.claim(
            self.reapplied, key
        ):
            # Someone under a long timeout rejoined: renew it before they can post.
            if not await self.renew_timeout(member, entry):
                self.reapplied.pop(key, None)
        channel = self.member_log_channel_for(member.guild.id, "join")
        if channel is None:
            return
        now = datetime.now(UTC)
        embed = discord.Embed(
            title="Bot added" if member.bot else "Member joined",
            description=f"<@{member.id}> {shorten(str(member), 200)} (`{member.id}`)",
            colour=discord.Colour.green(),
            timestamp=now,
        )
        embed.set_thumbnail(url=member.display_avatar.url)
        created = discord.utils.format_dt(member.created_at, "R")
        if now - member.created_at < NEW_ACCOUNT_AGE:
            created = f"**New account**, created {created}"
        embed.add_field(name="Account created", value=created)
        if member.guild.member_count:
            embed.add_field(name="Members", value=f"{member.guild.member_count:,}")
        await self.send_member_log(channel, embed)

    async def on_raw_member_remove(self, payload: discord.RawMemberRemoveEvent) -> None:
        if not self.is_allowed(payload.guild_id):
            return
        channel = self.member_log_channel_for(payload.guild_id, "leave")
        if channel is None:
            return
        user = payload.user
        embed = discord.Embed(
            title="Bot removed" if user.bot else "Member left",
            description=f"<@{user.id}> {shorten(str(user), 200)} (`{user.id}`)",
            colour=discord.Colour.orange(),
            timestamp=datetime.now(UTC),
        )
        embed.set_thumbnail(url=user.display_avatar.url)
        # Join date and roles are known only if the member was in the bot's cache.
        if isinstance(user, discord.Member):
            if user.joined_at is not None:
                embed.add_field(name="Joined", value=discord.utils.format_dt(user.joined_at, "R"))
            roles = [role.mention for role in reversed(user.roles) if not role.is_default()]
            if roles:
                embed.add_field(name="Roles", value=shorten(" ".join(roles), 1000), inline=False)
        guild = self.get_guild(payload.guild_id)
        if guild is not None and guild.member_count:
            embed.add_field(name="Members", value=f"{guild.member_count:,}")
        await self.send_member_log(channel, embed)

    async def send_member_log(self, channel: discord.TextChannel, embed: discord.Embed) -> None:
        try:
            await channel.send(embed=embed, allowed_mentions=discord.AllowedMentions.none())
        except discord.HTTPException:
            log.exception("Could not post a member log in channel %s", channel.id)

    async def post_log(self, guild_id: int, embed: discord.Embed) -> None:
        channel = self.log_channel_for(guild_id)
        if channel is None:
            return
        try:
            await channel.send(embed=embed, allowed_mentions=discord.AllowedMentions.none())
        except discord.HTTPException:
            log.exception("Could not post to the log channel of server %s", guild_id)

    async def log_removal(
        self,
        message: discord.Message,
        copies: list[discord.Message],
        reason: str,
        deleted: int,
        action: str,
        *,
        title: str = "Scam post removed",
        actor: str = "this bot's scam filter",
        file_prefix: str = "scam",
    ) -> None:
        channel = self.log_channel_for(message.guild.id)
        if channel is None:
            return
        author = message.author
        channel_ids = sorted({copy.channel.id for copy in copies})
        embed = discord.Embed(
            title=title,
            description=shorten(reason, 1000),
            colour=discord.Colour.red(),
            timestamp=datetime.now(UTC),
        )
        embed.add_field(
            name="Author",
            value=f"<@{author.id}> {shorten(str(author), 200)} (`{author.id}`)",
            inline=False,
        )
        embed.add_field(
            name="Channels",
            value=shorten(" ".join(f"<#{cid}>" for cid in channel_ids), 1000),
            inline=False,
        )
        embed.add_field(name="Deleted", value=f"{deleted}/{len(copies)} messages")
        embed.add_field(name="Action", value=shorten(action, 1000))

        ids = {copy.id for copy in copies}
        data = transcript(
            channel.guild.id,
            ", ".join(map(str, channel_ids)),
            ids,
            {copy.id: copy for copy in copies},
            actor=f"{actor} ({reason})",
        ).encode("utf-8")
        try:
            filename = f"{file_prefix}-{min(ids)}.txt"
            with closing(discord.File(io.BytesIO(data), filename=filename)) as file:
                await channel.send(
                    embed=embed, file=file, allowed_mentions=discord.AllowedMentions.none()
                )
        except discord.HTTPException:
            log.exception("Could not log removal of message %s", message.id)


async def duration_choices(
    interaction: discord.Interaction, current: str
) -> list[app_commands.Choice[str]]:
    """Suggestions while typing a duration, starting with what was typed if it is valid."""
    typed = current.strip()
    choices = []
    if typed:
        try:
            minutes = parse_duration(typed)
        except ValueError:
            pass
        else:
            label = "permanent" if minutes is None else format_minutes(minutes)
            choices.append(
                app_commands.Choice(name=shorten(f"{typed} ({label})", 100), value=typed)
            )
    choices += [
        app_commands.Choice(name=s, value=s)
        for s in DURATION_SUGGESTIONS
        if typed.lower() in s and s != typed
    ]
    return choices[:25]


def timeout_problem(interaction: discord.Interaction, member: discord.Member) -> str | None:
    """Why the person running /timeout or /untimeout cannot do it to this member, if so."""
    guild = interaction.guild
    me = guild.me if guild else None
    if guild is None or me is None:
        return "Invite the bot to this server first."
    if not me.guild_permissions.moderate_members:
        return "I need the Timeout Members permission first."
    if member.id == interaction.user.id:
        return "You cannot do this to yourself."
    if member.id == guild.owner_id:
        return "The server owner cannot be timed out."
    if member.guild_permissions.administrator:
        return "Discord does not allow timing out administrators."
    actor = interaction.user
    if actor.id != guild.owner_id and (
        not isinstance(actor, discord.Member) or actor.top_role <= member.top_role
    ):
        return f"Your highest role must be above {member.mention}'s."
    if me.top_role <= member.top_role:
        return f"My highest role must be above {member.mention}'s."
    return None


@app_commands.command(
    name="timeout", description="Time out a member for any length, or permanently"
)
@app_commands.guild_only()
@app_commands.default_permissions(moderate_members=True)
@app_commands.describe(
    member="Who to time out",
    duration="For example 30m, 2h, 3d, 2w, 6 months or permanent",
    reason="Shown in the audit log and the log channel",
)
@app_commands.autocomplete(duration=duration_choices)
async def timeout_command(
    interaction: discord.Interaction,
    member: discord.Member,
    duration: app_commands.Range[str, 1, 100],
    reason: app_commands.Range[str, 1, 400] | None = None,
) -> None:
    bot: ModeratorBot = interaction.client
    if problem := timeout_problem(interaction, member):
        await reply(interaction, problem)
        return
    try:
        minutes = parse_duration(duration)
    except ValueError as exc:
        await reply(interaction, str(exc))
        return
    await acknowledge(interaction)
    audit = f"By {interaction.user}: {reason or 'no reason given'}"
    try:
        await bot.apply_timeout(member, minutes, audit)
    except discord.HTTPException as exc:
        await reply(interaction, f"Discord refused the timeout (HTTP {exc.status}).")
        return
    text = f"{member.mention} is {timeout_text(minutes)}."
    if minutes is None or minutes > MAX_TIMEOUT_MINUTES:
        text += (
            " Discord allows at most 28 days at a time, so I renew it before each block "
            "ends. Use `/untimeout` to end it early."
        )
    await reply(interaction, text)
    embed = discord.Embed(
        title="Member timed out",
        colour=discord.Colour.orange(),
        timestamp=datetime.now(UTC),
    )
    embed.add_field(
        name="Member", value=f"<@{member.id}> {shorten(str(member), 200)} (`{member.id}`)"
    )
    embed.add_field(name="By", value=f"<@{interaction.user.id}>")
    embed.add_field(
        name="Duration", value="Permanent" if minutes is None else format_minutes(minutes)
    )
    embed.add_field(name="Reason", value=reason or "No reason given", inline=False)
    await bot.post_log(member.guild.id, embed)


@app_commands.command(name="untimeout", description="End a member's timeout, including permanent")
@app_commands.guild_only()
@app_commands.default_permissions(moderate_members=True)
@app_commands.describe(member="Whose timeout to end")
async def untimeout_command(interaction: discord.Interaction, member: discord.Member) -> None:
    bot: ModeratorBot = interaction.client
    if problem := timeout_problem(interaction, member):
        await reply(interaction, problem)
        return
    await acknowledge(interaction)
    key = (member.guild.id, member.id)
    saved = bot.long_timeouts.entries.get(key)
    try:
        await member.timeout(None, reason=shorten(f"Timeout ended by {interaction.user}", 500))
    except discord.HTTPException as exc:
        await reply(interaction, f"Discord refused to end the timeout (HTTP {exc.status}).")
        return
    bot.save_long_timeout(key, None)
    if saved is None and not member.is_timed_out():
        await reply(interaction, f"{member.mention} was not timed out.")
        return
    await reply(interaction, f"{member.mention}'s timeout has ended.")
    embed = discord.Embed(
        title="Timeout ended",
        description=f"<@{member.id}>'s timeout was ended by <@{interaction.user.id}>.",
        colour=discord.Colour.green(),
        timestamp=datetime.now(UTC),
    )
    await bot.post_log(member.guild.id, embed)


def timed_out_members(
    bot: ModeratorBot, guild: discord.Guild, now: datetime
) -> tuple[list[tuple[int, discord.Member | None, datetime | None]], list[int]]:
    """Members timed out now, as (ID, member, end or None for permanent), soonest end first.

    Also the IDs of members who left during a long timeout, which returns if they rejoin.
    """
    found: dict[int, tuple[discord.Member | None, datetime | None]] = {
        m.id: (m, m.timed_out_until)
        for m in guild.members
        if m.timed_out_until is not None and m.timed_out_until > now
    }
    left = []
    for (guild_id, member_id), entry in bot.long_timeouts.entries.items():
        if guild_id != guild.id:
            continue
        if entry.left:
            found.pop(member_id, None)
            left.append(member_id)
            continue
        member = guild.get_member(member_id)
        # A moderator changed or removed it; the hourly check will forget it.
        if member is not None and not timeout_is_ours(member.timed_out_until, entry, now):
            continue
        found[member_id] = (member, entry.until)
    far_future = datetime.max.replace(tzinfo=UTC)
    current = sorted(
        ((member_id, member, end) for member_id, (member, end) in found.items()),
        key=lambda item: (item[2] or far_future, item[0]),
    )
    return current, sorted(left)


def timeout_line(member_id: int, member: discord.Member | None, end: datetime | None) -> str:
    name = f" {discord.utils.escape_markdown(shorten(str(member), 40))}" if member else ""
    if end is None:
        when = "permanent"
    else:
        stamp = int(end.timestamp())
        when = f"until <t:{stamp}:f> (<t:{stamp}:R>)"
    return f"<@{member_id}>{name} (`{member_id}`): {when}"


def fit_lines(lines: list[str], limit: int) -> str:
    """Join as many lines as fit in limit characters, saying how many were left out."""
    text = ""
    for i, line in enumerate(lines):
        more = f"\n…and {len(lines) - i} more"
        if len(text) + len(line) + 1 + len(more) > limit:
            return text + more
        text += ("\n" if text else "") + line
    return text


@app_commands.command(name="timeouts", description="List the members who are timed out")
@app_commands.guild_only()
@app_commands.default_permissions(moderate_members=True)
async def timeouts_command(interaction: discord.Interaction) -> None:
    bot: ModeratorBot = interaction.client
    guild = interaction.guild
    if guild is None:
        await reply(interaction, "Invite the bot to this server first.")
        return
    current, left = timed_out_members(bot, guild, datetime.now(UTC))
    # Without Server Members Intent the bot only knows members it has seen post.
    partial = not (bot.intents.members and guild.chunked)
    note = (
        "\n\nI can only see members who posted since I started, so short timeouts set "
        "elsewhere may be missing. Turn on Server Members Intent for a full list."
        if partial
        else ""
    )
    if not current and not left:
        await reply(interaction, "No one is timed out." + note)
        return
    embed = discord.Embed(
        title=f"Timed-out members ({len(current)})", colour=discord.Colour.orange()
    )
    embed.description = fit_lines([timeout_line(*item) for item in current], 4000) or "None"
    if left:
        embed.add_field(
            name=f"Left during a long timeout ({len(left)})",
            value=fit_lines([f"<@{i}> (`{i}`)" for i in left], 1000)
            + "\nTimed out again if they rejoin.",
            inline=False,
        )
    if partial:
        embed.set_footer(text=note.strip())
    await reply(interaction, "", embed=embed)


class CommandTree(app_commands.CommandTree):
    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        """Server commands work only in servers the creator added or allowed the bot to."""
        bot: ModeratorBot = interaction.client
        if interaction.guild_id is None or bot.is_allowed(interaction.guild_id):
            return True
        if interaction.type is discord.InteractionType.application_command:
            await reply(interaction, "My creator has not allowed me to work in this server.")
        return False


# Creator-only commands, used in a direct message with the bot.
CREATOR_DM = {
    "allowed_contexts": app_commands.AppCommandContext(
        guild=False, dm_channel=True, private_channel=False
    ),
    "allowed_installs": app_commands.AppInstallationType(guild=True, user=False),
}


async def creator_only(interaction: discord.Interaction) -> bool:
    bot: ModeratorBot = interaction.client
    if interaction.user.id in bot.owner_ids:
        return True
    await reply(interaction, "Only my creator can use this command.")
    return False


def server_line(guild: discord.Guild, access: ServerAccess | None) -> str:
    if access is None:
        status = "not checked yet"
    elif access.allowed:
        status = f"working ({access.why})"
    else:
        status = "**doing nothing**, waiting for `/servers allow` or `/servers leave`"
    if access is not None and access.added_by is not None:
        name = f" {shorten(access.added_by_name, 60)}" if access.added_by_name else ""
        added_by = f"<@{access.added_by}>{name} (`{access.added_by}`)"
    else:
        added_by = "unknown (give me View Audit Log there to find out)"
    owner = f"<@{guild.owner_id}>" if guild.owner_id else "unknown"
    joined = (
        discord.utils.format_dt(guild.me.joined_at, "R")
        if guild.me is not None and guild.me.joined_at is not None
        else "unknown"
    )
    members = f"{guild.member_count:,}" if guild.member_count else "?"
    return (
        f"**{shorten(guild.name, 100)}** (`{guild.id}`) · {members} members\n"
        f"Added by {added_by} {joined} · Owner {owner}\n"
        f"Status: {status}"
    )


async def server_choices(
    interaction: discord.Interaction, current: str
) -> list[app_commands.Choice[str]]:
    bot: ModeratorBot = interaction.client
    if interaction.user.id not in bot.owner_ids:
        return []
    text = current.lower()
    return [
        app_commands.Choice(name=shorten(f"{guild.name} ({guild.id})", 100), value=str(guild.id))
        for guild in sorted(bot.guilds, key=lambda g: g.name.lower())
        if text in guild.name.lower() or text in str(guild.id)
    ][:25]


class ServerCommands(app_commands.Group, name="servers", description="The servers I am in"):
    def __init__(self, bot: ModeratorBot) -> None:
        super().__init__(**CREATOR_DM)
        self.bot = bot

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        return await creator_only(interaction)

    def server(self, value: str) -> discord.Guild | None:
        return self.bot.get_guild(int(value)) if value.strip().isdigit() else None

    @app_commands.command(name="list", description="List my servers and who added me to each")
    async def list_servers(self, interaction: discord.Interaction) -> None:
        await acknowledge(interaction)
        bot = self.bot
        blocks = []
        for guild in sorted(bot.guilds, key=lambda g: g.name.lower()):
            access = bot.servers.servers.get(guild.id)
            if access is not None and access.added_by is None:
                # Try again: the bot may have been given the permission since.
                try:
                    adder = await bot.find_adder(guild)
                except discord.HTTPException:
                    adder = None
                if adder is not None:
                    access = replace(access, added_by=adder.id, added_by_name=str(adder))
                    bot.servers.set(guild.id, access)
            blocks.append(server_line(guild, access))
        if bot.bot_public:
            public = (
                "Public Bot is **on**: anyone can add me, and I leave servers that others "
                "add me to. Turn it off in the Developer Portal under **Bot**."
            )
        else:
            public = "Public Bot is off: only you can add me."
        header = f"I am in {len(blocks)} server(s). {public}"
        if not blocks:
            await reply(interaction, header)
            return
        body = fit_lines(blocks, 1990 - len(header)).replace("\n**", "\n\n**")
        await reply(interaction, f"{header}\n\n{body}")

    @app_commands.command(name="allow", description="Let me work in a server")
    @app_commands.describe(server="The server, by name or ID")
    @app_commands.autocomplete(server=server_choices)
    async def allow(self, interaction: discord.Interaction, server: str) -> None:
        guild = self.server(server)
        if guild is None:
            await reply(interaction, "I am not in that server. Pick one from the list.")
            return
        old = self.bot.servers.servers.get(guild.id)
        if old is not None and old.allowed:
            await reply(interaction, f"I already work in **{guild}**.")
            return
        self.bot.servers.set(
            guild.id,
            ServerAccess(
                True,
                "allowed by the creator",
                old.added_by if old else None,
                old.added_by_name if old else "",
            ),
        )
        log.info("Server %s (%s): allowed by the creator", guild, guild.id)
        await reply(interaction, f"I now work in **{guild}** (`{guild.id}`).")

    @app_commands.command(name="leave", description="Make me leave a server")
    @app_commands.describe(server="The server, by name or ID")
    @app_commands.autocomplete(server=server_choices)
    async def leave(self, interaction: discord.Interaction, server: str) -> None:
        guild = self.server(server)
        if guild is None:
            await reply(interaction, "I am not in that server. Pick one from the list.")
            return
        await acknowledge(interaction)
        try:
            await guild.leave()
        except discord.HTTPException as exc:
            await reply(
                interaction, f"Discord did not let me leave **{guild}** (HTTP {exc.status})."
            )
            return
        self.bot.servers.set(guild.id, None)
        log.info("Server %s (%s): left at the creator's request", guild, guild.id)
        await reply(interaction, f"I left **{guild}** (`{guild.id}`).")


def ocr_quota_text(reader: scam_filter.GoogleVisionReader | None) -> str:
    if reader is None:
        return "Reading text in images is off, because `GOOGLE_VISION_API_KEY` is not set."
    usage = reader.usage
    now = datetime.now(UTC)
    used = usage.used(now)
    month = now.astimezone(scam_filter.BILLING_ZONE).strftime("%B %Y")
    resets = discord.utils.format_dt(usage.resets_at(now), "R")
    if usage.limit:
        left = max(usage.limit - used, 0)
        lines = [
            f"**Google Vision, {month}:** {used:,} of {usage.limit:,} images read, "
            f"**{left:,} left**.",
        ]
        if not left:
            lines.append("The limit is reached, so images are not read until the count resets.")
    else:
        lines = [f"**Google Vision, {month}:** {used:,} images read (no monthly limit set)."]
    lines.append(f"The count resets {resets} (Pacific time, like Google's billing month).")
    if (pause := reader.paused_until - time.monotonic()) > 0:
        until = discord.utils.format_dt(now + timedelta(seconds=pause), "R")
        lines.append(f"Paused after failed requests; reading starts again {until}.")
    lines.append(
        "This counts the images I sent. Google's own count is higher if the key is used "
        "elsewhere too. A repost of an image I already read is free."
    )
    return "\n".join(lines)


@app_commands.command(name="ocrquota", description="How many images I can still read this month")
async def ocr_quota_command(interaction: discord.Interaction) -> None:
    if not await creator_only(interaction):
        return
    bot: ModeratorBot = interaction.client
    await reply(interaction, ocr_quota_text(bot.text_reader))


ocr_quota_command.allowed_contexts = CREATOR_DM["allowed_contexts"]
ocr_quota_command.allowed_installs = CREATOR_DM["allowed_installs"]


class LogChannelCommands(
    app_commands.Group,
    name="logchannel",
    description="Choose where this server's moderation logs go",
    guild_only=True,
    # Hidden from members without Manage Server. Admins can change this in
    # Server Settings > Integrations.
    default_permissions=discord.Permissions(manage_guild=True),
):
    def __init__(self, bot: ModeratorBot) -> None:
        super().__init__()
        self.bot = bot

    @app_commands.command(name="set", description="Post deletion, edit and scam logs in a channel")
    @app_commands.describe(channel="A private channel that only moderators can read")
    async def set_channel(
        self, interaction: discord.Interaction, channel: discord.TextChannel
    ) -> None:
        guild = interaction.guild
        if guild is None or guild.me is None:
            await reply(interaction, "Invite the bot to this server first.")
            return
        missing = missing_permissions(channel.permissions_for(guild.me), LOG_CHANNEL_PERMISSIONS)
        if missing:
            await reply(
                interaction,
                f"I need these permissions in {channel.mention} first: {', '.join(missing)}.",
            )
            return
        embed = discord.Embed(
            title="Moderation log channel",
            description=(
                "Deleted and edited messages and removed scam posts from this server will be "
                "logged here. "
                "Keep this channel private to moderators."
            ),
            colour=discord.Colour.green(),
            timestamp=datetime.now(UTC),
        )
        embed.set_footer(text=f"Set by {shorten(str(interaction.user), 100)}")
        await acknowledge(interaction)
        try:
            await channel.send(embed=embed, allowed_mentions=discord.AllowedMentions.none())
        except discord.HTTPException as exc:
            await reply(interaction, f"I could not post in {channel.mention} (HTTP {exc.status}).")
            return
        try:
            self.bot.store.set(guild.id, channel.id)
        except OSError:
            log.exception("Could not save the log channel for server %s", guild.id)
            await reply(interaction, "I could not save this setting. Check the bot's console.")
            return
        log.info("Server %s (%s): log channel set to %s", guild, guild.id, channel.id)
        text = f"Logs will go to {channel.mention}, and the scam filter is on."
        if problems := self.bot.server_permission_problems(guild):
            text += (
                "\nTo delete scam posts and apply the scam action I also need these server "
                f"permissions: {', '.join(problems)}."
            )
        await reply(interaction, text)

    @app_commands.command(name="show", description="Show the current log channel")
    async def show(self, interaction: discord.Interaction) -> None:
        guild_id = interaction.guild_id
        channel_id = self.bot.store.channels.get(guild_id) if guild_id else None
        if channel_id is None:
            text = "No log channel is set. Use `/logchannel set` to choose one."
        elif self.bot.log_channel_for(guild_id) is None:
            text = f"The log channel (`{channel_id}`) is gone or hidden from me. Set a new one."
        else:
            text = f"Logs go to <#{channel_id}>."
        await reply(interaction, text)

    @app_commands.command(name="off", description="Stop logging and scam removal here")
    async def off(self, interaction: discord.Interaction) -> None:
        guild_id = interaction.guild_id
        if guild_id is None or guild_id not in self.bot.store.channels:
            await reply(interaction, "No log channel is set, so logging is already off.")
            return
        try:
            self.bot.store.set(guild_id, None)
        except OSError:
            log.exception("Could not save the log channel for server %s", guild_id)
            await reply(interaction, "I could not save this setting. Check the bot's console.")
            return
        await reply(
            interaction,
            "Logging and the scam filter are off in this server. "
            "Use `/logchannel set` to turn them back on.",
        )


class TrapChannelCommands(
    app_commands.Group,
    name="trapchannel",
    description="Catch spam bots with a channel nobody should post in",
    guild_only=True,
    default_permissions=discord.Permissions(manage_guild=True),
):
    def __init__(self, bot: ModeratorBot) -> None:
        super().__init__()
        self.bot = bot

    @app_commands.command(
        name="set", description="Time out anyone who posts in a channel and delete their messages"
    )
    @app_commands.rename(timeout_for="timeout")
    @app_commands.describe(
        channel="A channel members can see and post in, but are told not to",
        timeout_for="For example 30m, 2h, 3d, 6 months or permanent (default: 1 day)",
        delete_messages="How far back to delete their messages in every channel (default: 1 hour)",
    )
    @app_commands.autocomplete(timeout_for=duration_choices)
    @app_commands.choices(
        delete_messages=[
            app_commands.Choice(name=k, value=v) for k, v in TRAP_DELETE_CHOICES.items()
        ],
    )
    async def set_channel(
        self,
        interaction: discord.Interaction,
        channel: discord.TextChannel,
        timeout_for: app_commands.Range[str, 1, 100] | None = None,
        delete_messages: app_commands.Choice[int] | None = None,
    ) -> None:
        guild = interaction.guild
        if guild is None or guild.me is None:
            await reply(interaction, "Invite the bot to this server first.")
            return
        try:
            timeout_minutes = parse_duration(timeout_for) if timeout_for else 1440
        except ValueError as exc:
            await reply(interaction, str(exc))
            return
        if channel.id == self.bot.store.channels.get(guild.id):
            await reply(interaction, "The log channel cannot also be the trap channel.")
            return
        missing = missing_permissions(channel.permissions_for(guild.me), TRAP_CHANNEL_PERMISSIONS)
        if missing:
            await reply(
                interaction,
                f"I need these permissions in {channel.mention} first: {', '.join(missing)}.",
            )
            return
        old = self.bot.traps.traps.get(guild.id)
        trap = Trap(
            channel.id,
            timeout_minutes=timeout_minutes,
            delete_minutes=delete_messages.value if delete_messages else 60,
            count=old.count if old else 0,
        )
        view = trap_notice(trap)
        await acknowledge(interaction)
        try:
            notice = await channel.send(view=view, allowed_mentions=discord.AllowedMentions.none())
        except discord.HTTPException as exc:
            await reply(interaction, f"I could not post in {channel.mention} (HTTP {exc.status}).")
            return
        finally:
            view.stop()
        trap = replace(trap, notice_id=notice.id)
        try:
            self.bot.traps.set(guild.id, trap)
        except OSError:
            log.exception("Could not save the trap channel for server %s", guild.id)
            await self.bot.delete_messages([notice], "Trap channel setup failed")
            await reply(interaction, "I could not save this setting. Check the bot's console.")
            return
        log.info("Server %s (%s): trap channel set to %s", guild, guild.id, channel.id)
        await reply(interaction, self.describe(guild, trap))
        if old is not None and old.notice_id is not None:
            await delete_notice(self.bot, old)

    def describe(self, guild: discord.Guild, trap: Trap) -> str:
        text = (
            f"Trap channel: <#{trap.channel_id}>. Anyone without Manage Messages who posts there "
            f"is {timeout_text(trap.timeout_minutes)}, and their messages from "
            f"the last {format_minutes(trap.delete_minutes)} are deleted in every channel. "
            f"Caught so far: {trap.count:,}."
        )
        if guild.me is not None and (
            problems := missing_permissions(guild.me.guild_permissions, TRAP_SERVER_PERMISSIONS)
        ):
            text += f"\nI also need these server permissions: {', '.join(problems)}."
        if self.bot.log_channel_for(guild.id) is None:
            text += "\nSet a log channel with `/logchannel set` to get a report of each catch."
        return text

    @app_commands.command(name="show", description="Show the current trap channel")
    async def show(self, interaction: discord.Interaction) -> None:
        guild = interaction.guild
        trap = self.bot.traps.traps.get(guild.id) if guild else None
        if trap is None:
            text = "No trap channel is set. Use `/trapchannel set` to choose one."
        elif self.bot.trap_channel_for(guild.id) is None:
            text = (
                f"The trap channel (`{trap.channel_id}`) is gone or hidden from me. Set a new one."
            )
        else:
            text = self.describe(guild, trap)
        await reply(interaction, text)

    @app_commands.command(name="off", description="Stop the trap channel")
    async def off(self, interaction: discord.Interaction) -> None:
        guild_id = interaction.guild_id
        trap = self.bot.traps.traps.get(guild_id) if guild_id else None
        if trap is None:
            await reply(interaction, "No trap channel is set, so the trap is already off.")
            return
        try:
            self.bot.traps.set(guild_id, None)
        except OSError:
            log.exception("Could not save the trap channel for server %s", guild_id)
            await reply(interaction, "I could not save this setting. Check the bot's console.")
            return
        await reply(
            interaction,
            f"The trap in <#{trap.channel_id}> is off and its notice is removed. "
            "Use `/trapchannel set` to turn it back on.",
        )
        await delete_notice(self.bot, trap)


async def blocked_word_choices(
    interaction: discord.Interaction, current: str
) -> list[app_commands.Choice[str]]:
    bot: ModeratorBot = interaction.client
    words = bot.blocked_words.words.get(interaction.guild_id, [])
    current = current.casefold()
    return [
        app_commands.Choice(name=shorten(word, 100), value=word)
        for word in words
        if current in word.casefold()
    ][:25]


class BlockWordCommands(
    app_commands.Group,
    name="blockword",
    description="Delete messages that contain words you choose",
    guild_only=True,
    default_permissions=discord.Permissions(manage_guild=True),
):
    def __init__(self, bot: ModeratorBot) -> None:
        super().__init__()
        self.bot = bot

    def save(self, interaction: discord.Interaction, words: list[str]) -> bool:
        try:
            self.bot.blocked_words.set(interaction.guild_id, words)
        except OSError:
            log.exception("Could not save blocked words for server %s", interaction.guild_id)
            return False
        return True

    @app_commands.command(name="add", description="Delete messages that contain a word or phrase")
    @app_commands.describe(
        words='One or more, separated by commas. Add "*" to also match inside longer words: scam*'
    )
    async def add(
        self, interaction: discord.Interaction, words: app_commands.Range[str, 1, 1000]
    ) -> None:
        guild = interaction.guild
        if guild is None:
            await reply(interaction, "Invite the bot to this server first.")
            return
        current = list(self.bot.blocked_words.words.get(guild.id, []))
        keys = {}
        for word in current:
            if (compiled := word_filter.compile_word(word)) is not None:
                keys[compiled.key] = word
        added, already, problems = [], [], []
        for word in (" ".join(w.split()) for w in words.split(",")):
            if not word:
                continue
            if problem := word_filter.problem(word):
                problems.append(problem)
                continue
            key = word_filter.compile_word(word).key
            if key in keys:
                already.append(keys[key])
                continue
            keys[key] = word
            added.append(word)
        if len(current) + len(added) > word_filter.MAX_WORDS:
            await reply(
                interaction,
                f"A server can block at most {word_filter.MAX_WORDS} words, and "
                f"{len(current)} are blocked now. Remove some first.",
            )
            return
        if added and not self.save(interaction, current + added):
            await reply(interaction, "I could not save this setting. Check the bot's console.")
            return
        if added:
            log.info("Server %s (%s): blocked %s word(s)", guild, guild.id, len(added))
        lines = []
        if added:
            lines.append(f"Blocked: {word_list(added)}.")
            lines.append(
                "Messages with these are deleted, including disguised forms such as "
                "`s c a m`, `$c4m`, `scaaam` or one letter per message. Members with "
                "Manage Messages are not checked."
            )
        if already:
            lines.append(f"Already blocked: {word_list(already)}.")
        lines += problems
        if added:
            me = guild.me
            if me is not None and not me.guild_permissions.manage_messages:
                lines.append("I also need the Manage Messages permission to delete them.")
            if self.bot.log_channel_for(guild.id) is None:
                lines.append("Set a log channel with `/logchannel set` to see what is removed.")
        await reply(interaction, shorten("\n".join(lines) or "Give a word to block.", 2000))

    @app_commands.command(name="remove", description="Stop blocking a word or phrase")
    @app_commands.describe(word="A blocked word, as /blockword list shows it")
    @app_commands.autocomplete(word=blocked_word_choices)
    async def remove(
        self, interaction: discord.Interaction, word: app_commands.Range[str, 1, 1000]
    ) -> None:
        current = list(self.bot.blocked_words.words.get(interaction.guild_id, []))
        compiled = word_filter.compile_word(word)
        key = compiled.key if compiled else None
        kept = [
            w
            for w in current
            if w != word
            and (key is None or getattr(word_filter.compile_word(w), "key", None) != key)
        ]
        if len(kept) == len(current):
            text = f"{word_list([word])} is not blocked. See `/blockword list`."
            await reply(interaction, shorten(text, 2000))
            return
        if not self.save(interaction, kept):
            await reply(interaction, "I could not save this setting. Check the bot's console.")
            return
        removed = [w for w in current if w not in kept]
        await reply(interaction, shorten(f"No longer blocked: {word_list(removed)}.", 2000))

    @app_commands.command(name="list", description="List this server's blocked words")
    async def list_words(self, interaction: discord.Interaction) -> None:
        words = self.bot.blocked_words.words.get(interaction.guild_id, [])
        if not words:
            await reply(interaction, "No words are blocked. Use `/blockword add` to add some.")
            return
        header = f"Blocked words ({len(words)}):"
        lines = [f"- {word_list([word])}" for word in sorted(words, key=str.casefold)]
        await reply(interaction, header + "\n" + fit_lines(lines, 1990 - len(header)))


def word_list(words: list[str]) -> str:
    """Words in code style, so markdown and mentions in them show as typed."""
    return ", ".join(f"`{word.replace('`', 'ˋ')}`" for word in words)


class MemberBlockCommands(app_commands.Group):
    """The work shared by command groups that block something from chosen members."""

    # What is blocked, and what to add about it when a block is set.
    things: str
    covers: str

    def __init__(self, bot: ModeratorBot) -> None:
        super().__init__()
        self.bot = bot

    @property
    def blocks(self) -> MemberBlockStore:
        raise NotImplementedError

    def save(self, guild_id: int, user_id: int, blocked: bool) -> bool:
        try:
            self.blocks.set(guild_id, user_id, blocked)
        except OSError:
            log.exception("Could not save %s blocks for server %s", self.things, guild_id)
            return False
        return True

    async def block(self, interaction: discord.Interaction, member: discord.User) -> None:
        guild = interaction.guild
        if guild is None:
            await reply(interaction, "Invite the bot to this server first.")
            return
        if self.bot.user is not None and member.id == self.bot.user.id:
            await reply(interaction, f"I cannot block my own {self.things}.")
            return
        if member.id in self.blocks.users.get(guild.id, ()):
            await reply(
                interaction, f"{self.things.title()} from {member.mention} are already blocked."
            )
            return
        if not self.save(guild.id, member.id, True):
            await reply(interaction, "I could not save this setting. Check the bot's console.")
            return
        log.info("Server %s (%s): blocked %s from %s", guild, guild.id, self.things, member.id)
        lines = [f"{member.mention} can no longer send {self.things}. {self.covers}"]
        if guild.me is not None and not guild.me.guild_permissions.manage_messages:
            lines.append("I also need the Manage Messages permission to delete them.")
        if self.bot.log_channel_for(guild.id) is None:
            lines.append("Set a log channel with `/logchannel set` to see what is removed.")
        await reply(interaction, "\n".join(lines))

    async def unblock(self, interaction: discord.Interaction, member: discord.User) -> None:
        guild_id = interaction.guild_id or 0
        if member.id not in self.blocks.users.get(guild_id, ()):
            await reply(
                interaction, f"{self.things.title()} from {member.mention} are not blocked."
            )
            return
        if not self.save(guild_id, member.id, False):
            await reply(interaction, "I could not save this setting. Check the bot's console.")
            return
        log.info("Server %s: unblocked %s from %s", guild_id, self.things, member.id)
        await reply(interaction, f"{member.mention} can send {self.things} again.")

    async def show_blocked(self, interaction: discord.Interaction) -> None:
        users = self.blocks.users.get(interaction.guild_id or 0, ())
        if not users:
            await reply(interaction, f"No one's {self.things} are blocked. Use `/{self.name} add`.")
            return
        header = f"{self.things.title()} are blocked for ({len(users)}):"
        lines = [f"- <@{user_id}> (`{user_id}`)" for user_id in sorted(users)]
        await reply(interaction, header + "\n" + fit_lines(lines, 1990 - len(header)))


class LinkBlockCommands(
    MemberBlockCommands,
    name="linkblock",
    description="Stop chosen members from sending links",
    guild_only=True,
    default_permissions=discord.Permissions(manage_guild=True),
):
    things = "links"
    covers = "Their messages with links are deleted, including GIF links and links edited in later."

    @property
    def blocks(self) -> MemberBlockStore:
        return self.bot.link_blocks

    @app_commands.command(name="add", description="Delete every message with a link from a member")
    @app_commands.describe(member="Who may no longer send links")
    async def add(self, interaction: discord.Interaction, member: discord.User) -> None:
        await self.block(interaction, member)

    @app_commands.command(name="remove", description="Let a member send links again")
    @app_commands.describe(member="Who may send links again")
    async def remove(self, interaction: discord.Interaction, member: discord.User) -> None:
        await self.unblock(interaction, member)

    @app_commands.command(name="list", description="List the members who may not send links")
    async def list_members(self, interaction: discord.Interaction) -> None:
        await self.show_blocked(interaction)


class AttachmentBlockCommands(
    MemberBlockCommands,
    name="attachmentblock",
    description="Stop chosen members from sending attachments",
    guild_only=True,
    default_permissions=discord.Permissions(manage_guild=True),
):
    things = "attachments"
    covers = (
        "Their messages with uploaded files are deleted, including images, voice messages "
        "and forwarded files."
    )

    @property
    def blocks(self) -> MemberBlockStore:
        return self.bot.attachment_blocks

    @app_commands.command(name="add", description="Delete every message with a file from a member")
    @app_commands.describe(member="Who may no longer send attachments")
    async def add(self, interaction: discord.Interaction, member: discord.User) -> None:
        await self.block(interaction, member)

    @app_commands.command(name="remove", description="Let a member send attachments again")
    @app_commands.describe(member="Who may send attachments again")
    async def remove(self, interaction: discord.Interaction, member: discord.User) -> None:
        await self.unblock(interaction, member)

    @app_commands.command(name="list", description="List the members who may not send attachments")
    async def list_members(self, interaction: discord.Interaction) -> None:
        await self.show_blocked(interaction)


class MemberLogCommands(
    app_commands.Group,
    name="memberlog",
    description="Announce members joining and leaving this server",
    guild_only=True,
    default_permissions=discord.Permissions(manage_guild=True),
):
    def __init__(self, bot: ModeratorBot) -> None:
        super().__init__()
        self.bot = bot

    @app_commands.command(name="set", description="Choose where joins or leaves are announced")
    @app_commands.describe(event="Which to announce in this channel", channel="Where to post them")
    @app_commands.choices(event=MEMBER_LOG_CHOICES)
    async def set_channel(
        self,
        interaction: discord.Interaction,
        event: app_commands.Choice[str],
        channel: discord.TextChannel,
    ) -> None:
        guild = interaction.guild
        if guild is None or guild.me is None:
            await reply(interaction, "Invite the bot to this server first.")
            return
        missing = missing_permissions(channel.permissions_for(guild.me), MEMBER_LOG_PERMISSIONS)
        if missing:
            await reply(
                interaction,
                f"I need these permissions in {channel.mention} first: {', '.join(missing)}.",
            )
            return
        events = MEMBER_LOG_EVENTS if event.value == "both" else (event.value,)
        what = event.name.lower()
        embed = discord.Embed(
            title="Member log channel",
            description=f"{event.name} in this server will be posted here.",
            colour=discord.Colour.green(),
            timestamp=datetime.now(UTC),
        )
        embed.set_footer(text=f"Set by {shorten(str(interaction.user), 100)}")
        await acknowledge(interaction)
        try:
            await channel.send(embed=embed, allowed_mentions=discord.AllowedMentions.none())
        except discord.HTTPException as exc:
            await reply(interaction, f"I could not post in {channel.mention} (HTTP {exc.status}).")
            return
        try:
            for name in events:
                self.bot.member_logs.set(guild.id, name, channel.id)
        except OSError:
            log.exception("Could not save the member log channel for server %s", guild.id)
            await reply(interaction, "I could not save this setting. Check the bot's console.")
            return
        log.info("Server %s (%s): %s log set to %s", guild, guild.id, what, channel.id)
        text = f"{event.name} will be posted in {channel.mention}."
        if not self.bot.intents.members:
            text += (
                "\nI cannot see members join or leave yet. Turn on **Server Members Intent** "
                "in the Discord Developer Portal (Bot > Privileged Gateway Intents), then "
                "restart the bot."
            )
        await reply(interaction, text)

    @app_commands.command(name="show", description="Show where joins and leaves are posted")
    async def show(self, interaction: discord.Interaction) -> None:
        guild_id = interaction.guild_id or 0
        saved = self.bot.member_logs.channels.get(guild_id, {})
        lines = []
        for event, label in (("join", "Joins"), ("leave", "Leaves")):
            if (channel_id := saved.get(event)) is None:
                lines.append(f"{label}: off")
            elif self.bot.member_log_channel_for(guild_id, event) is None:
                lines.append(f"{label}: channel `{channel_id}` is gone or hidden from me")
            else:
                lines.append(f"{label}: <#{channel_id}>")
        if not saved:
            lines.append("Use `/memberlog set` to choose a channel.")
        elif not self.bot.intents.members:
            lines.append("Server Members Intent is off, so nothing is posted.")
        await reply(interaction, "\n".join(lines))

    @app_commands.command(name="off", description="Stop announcing joins or leaves")
    @app_commands.describe(event="Which to stop (default: both)")
    @app_commands.choices(event=MEMBER_LOG_CHOICES)
    async def off(
        self, interaction: discord.Interaction, event: app_commands.Choice[str] | None = None
    ) -> None:
        guild_id = interaction.guild_id or 0
        value = event.value if event else "both"
        events = MEMBER_LOG_EVENTS if value == "both" else (value,)
        saved = self.bot.member_logs.channels.get(guild_id, {})
        label = event.name if event else "Joins and leaves"
        if not any(name in saved for name in events):
            await reply(interaction, f"{label} are already not posted.")
            return
        try:
            for name in events:
                self.bot.member_logs.set(guild_id, name, None)
        except OSError:
            log.exception("Could not save the member log channel for server %s", guild_id)
            await reply(interaction, "I could not save this setting. Check the bot's console.")
            return
        await reply(interaction, f"{label} are no longer posted.")


def trap_notice(trap: Trap) -> discord.ui.LayoutView:
    """The warning posted in the trap channel, with the catch counter inside the same box.

    The whole box is sent again on every edit, so it needs the full trap settings.
    Call stop() on it after sending, so the bot does not keep it in memory.
    """
    heading = discord.ui.TextDisplay("## DO NOT SEND MESSAGES IN THIS CHANNEL")
    body = discord.ui.TextDisplay(
        "This channel is used to catch spam bots. Anyone who sends a message here is "
        f"**{timeout_text(trap.timeout_minutes)}**, and their messages "
        f"from the last {format_minutes(trap.delete_minutes)} are deleted."
    )
    counter = discord.ui.Button(
        label=f"Timeouts: {trap.count:,}", style=discord.ButtonStyle.secondary, disabled=True
    )
    view = discord.ui.LayoutView(timeout=None)
    # An invisible divider leaves a gap between the text and the counter.
    gap = discord.ui.Separator(visible=False, spacing=discord.SeparatorSpacing.large)
    view.add_item(discord.ui.Container(heading, body, gap, discord.ui.ActionRow(counter)))
    return view


async def delete_notice(bot: ModeratorBot, trap: Trap) -> None:
    """Remove an old trap notice, if it is still there."""
    channel = bot.get_channel(trap.channel_id)
    if trap.notice_id is None or not isinstance(channel, discord.TextChannel):
        return
    await bot.delete_messages(
        [channel.get_partial_message(trap.notice_id)], "Trap channel moved or turned off"
    )


async def acknowledge(interaction: discord.Interaction) -> None:
    """Show "thinking..." before slow work.

    Discord drops a command that gets no answer within 3 seconds. After this, reply() can
    answer up to 15 minutes later.
    """
    if not interaction.response.is_done():
        await interaction.response.defer(ephemeral=True, thinking=True)


async def reply(
    interaction: discord.Interaction, text: str, *, embed: discord.Embed | None = None
) -> None:
    """Answer only the person who ran the command."""
    kwargs: dict[str, object] = {
        "ephemeral": True,
        "allowed_mentions": discord.AllowedMentions.none(),
    }
    if embed is not None:
        kwargs["embed"] = embed
    if interaction.response.is_done():
        await interaction.followup.send(text, **kwargs)
    else:
        await interaction.response.send_message(text, **kwargs)


def message_parts(message: discord.Message) -> tuple[str, list[discord.Attachment]]:
    """Text and attachments of a message, including any forwarded message inside it."""
    texts = [message.content]
    attachments = list(message.attachments)
    for snapshot in getattr(message, "message_snapshots", None) or ():
        texts.append(snapshot.content)
        attachments.extend(snapshot.attachments)
    return "\n".join(text for text in texts if text), attachments


def format_minutes(minutes: int) -> str:
    days, rest = divmod(minutes, 1440)
    hours, mins = divmod(rest, 60)
    parts = [
        f"{n} {unit}" + ("s" if n != 1 else "")
        for n, unit in ((days, "day"), (hours, "hour"), (mins, "minute"))
        if n
    ]
    return " ".join(parts) or "0 minutes"


def timeout_text(minutes: int | None) -> str:
    if minutes is None:
        return "timed out permanently"
    return f"timed out for {format_minutes(minutes)}"


def parse_duration(text: str) -> int | None:
    """Minutes in a duration such as "90m", "2d 12h" or "6 months"; None means permanent."""
    cleaned = " ".join(text.lower().replace(",", " ").split()).replace(" and ", " ")
    if cleaned in PERMANENT_WORDS:
        return None
    parts = DURATION_PART.findall(cleaned)
    if not parts or DURATION_PART.sub("", cleaned).strip():
        raise ValueError(
            f"`{shorten(text, 50)}` is not a duration. Try 30m, 2h, 3d, 2w, 6 months or permanent."
        )
    try:
        minutes = sum(int(n) * DURATION_UNITS[unit] for n, unit in parts)
    except KeyError as exc:
        raise ValueError(
            f"Unknown unit `{exc.args[0]}`. Use m, h, d, w, months or years."
        ) from None
    if minutes < 1:
        raise ValueError("The duration must be at least 1 minute.")
    if minutes > MAX_DURATION_MINUTES:
        raise ValueError("That is over 10 years. Use permanent instead.")
    return minutes


def timeout_is_ours(current: datetime | None, entry: LongTimeout, now: datetime) -> bool:
    """Whether a member's timeout is still the block the bot set, or ran out unattended.

    No timeout before the block was due to end, or a different end, means someone else
    removed or changed it.
    """
    slack = timedelta(minutes=1)
    if current is None:
        return entry.applied_until <= now + slack
    return abs(current - entry.applied_until) <= slack


def main() -> None:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    load_dotenv(BASE_DIR / ".env")
    if os.environ.get("DISCORD_LOG_CHANNEL_ID"):
        log.warning("DISCORD_LOG_CHANNEL_ID is no longer used. Run /logchannel set in your server.")
    try:
        settings = Settings.from_env(os.environ)
        try:
            ModeratorBot(settings).run(settings.token, log_handler=None)
        except discord.PrivilegedIntentsRequired:
            # Keep the rest of the bot working when only Server Members Intent is off.
            # If Message Content Intent is off too, this second start fails as well.
            log.warning(
                "Server Members Intent is off in the Discord Developer Portal, so join and "
                "leave logs are off. Starting without them."
            )
            ModeratorBot(settings, member_events=False).run(settings.token, log_handler=None)
    except (ValueError, discord.LoginFailure, discord.PrivilegedIntentsRequired) as exc:
        raise SystemExit(f"Bot startup failed: {exc}") from exc


if __name__ == "__main__":
    main()
