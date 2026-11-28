import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, PropertyMock, patch

import discord

import bot as bot_module
import scam_filter
from bot import (
    TIMEOUT_BLOCK,
    BlockedWordStore,
    LogChannelStore,
    LongTimeout,
    LongTimeoutStore,
    MemberBlockStore,
    MemberLogStore,
    ModeratorBot,
    ServerAccess,
    ServerStore,
    Settings,
    Trap,
    TrapStore,
    format_minutes,
    parse_duration,
    shorten,
    transcript,
)
from tests.test_scam_filter import encode, sample_image


def text_channel(send, channel_id=999, guild_id=1):
    channel = MagicMock(spec=discord.TextChannel)
    channel.id = channel_id
    channel.guild = SimpleNamespace(id=guild_id)
    channel.mention = f"<#{channel_id}>"
    channel.send = send
    return channel


def notice_parts(view):
    """The trap notice's text and its counter button, which sit inside one box."""
    items = list(view.walk_children())
    text = "\n".join(i.content for i in items if isinstance(i, discord.ui.TextDisplay))
    button = next(i for i in items if isinstance(i, discord.ui.Button))
    return text, button


CREATOR = 7


def make_bot(test, send, **settings):
    """A bot whose server 1 logs to channel 999, with settings saved in a temp folder."""
    folder = tempfile.TemporaryDirectory()
    test.addCleanup(folder.cleanup)
    bot = ModeratorBot(Settings("unused", data_dir=Path(folder.name), **settings))
    channel = text_channel(send)
    bot.get_channel = MagicMock(side_effect=lambda cid: channel if cid == channel.id else None)
    bot.store.channels = {1: 999}
    # The creator is user 7 and allowed servers 1 and 2.
    bot.owner_ids = frozenset({CREATOR})
    for guild_id in (1, 2):
        bot.servers.set(guild_id, ServerAccess(True, "added by the creator", CREATOR))
    return bot, channel


def message(message_id=10, content="A deleted message"):
    return SimpleNamespace(
        id=message_id,
        author=SimpleNamespace(id=42),
        content=content,
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        attachments=[SimpleNamespace(filename="image.png", url="https://example.com/image.png")],
    )


class SettingsTests(unittest.TestCase):
    def test_valid_config_and_defaults(self):
        settings = Settings.from_env({"DISCORD_TOKEN": "secret"})
        self.assertEqual(settings.cache_size, 10_000)
        self.assertEqual(settings.data_dir, bot_module.BASE_DIR / "data")
        self.assertFalse(hasattr(settings, "log_channel_id"))

    def test_rejects_missing_placeholder_and_invalid_config(self):
        for env in (
            {},
            {"DISCORD_TOKEN": "replace_with_your_bot_token"},
            {"DISCORD_TOKEN": "secret", "MESSAGE_CACHE_SIZE": "abc"},
            {"DISCORD_TOKEN": "secret", "MESSAGE_CACHE_SIZE": "-1"},
            {"DISCORD_TOKEN": "secret", "GOOGLE_VISION_MONTHLY_LIMIT": "-1"},
            {"DISCORD_TOKEN": "secret", "GOOGLE_VISION_MONTHLY_LIMIT": "lots"},
        ):
            with self.subTest(env=env), self.assertRaises(ValueError):
                Settings.from_env(env)

    def test_scam_settings_defaults_and_overrides(self):
        base = {"DISCORD_TOKEN": "secret"}
        settings = Settings.from_env(base)
        self.assertEqual(settings.scam_action, "timeout")
        self.assertEqual(settings.timeout_minutes, 1440)
        self.assertEqual(settings.blocked_domains, ("wispwin.com", "fapwin.com"))
        self.assertEqual(settings.scam_images_dir, bot_module.BASE_DIR / "scam-images")
        self.assertEqual(settings.vision_api_key, "")
        self.assertEqual(settings.vision_monthly_limit, 1000)
        self.assertEqual(settings.scam_words, ("mrbeast", "casino"))
        settings = Settings.from_env(
            base
            | {
                "SCAM_ACTION": "BAN",
                "SCAM_TIMEOUT_MINUTES": "60",
                "BLOCKED_DOMAINS": "a.com, b.net,",
                "SCAM_IMAGES_DIR": "/tmp/x",
                "SPAM_REPEAT_CHANNELS": "0",
                "GOOGLE_VISION_API_KEY": " abc ",
                "GOOGLE_VISION_MONTHLY_LIMIT": "0",
                "SCAM_IMAGE_WORDS": "Airdrop, ,Giveaway",
            }
        )
        self.assertEqual(settings.vision_api_key, "abc")
        self.assertEqual(settings.vision_monthly_limit, 0)
        self.assertEqual(settings.scam_words, ("airdrop", "giveaway"))
        self.assertEqual(settings.scam_action, "ban")
        self.assertEqual(settings.blocked_domains, ("a.com", "b.net"))
        self.assertEqual(settings.repeat_channels, 0)
        self.assertEqual(settings.scam_images_dir, Path("/tmp/x"))
        self.assertEqual(Settings.from_env(base | {"BLOCKED_DOMAINS": ""}).blocked_domains, ())

    def test_rejects_invalid_scam_settings(self):
        base = {"DISCORD_TOKEN": "secret"}
        for extra in (
            {"SCAM_ACTION": "explode"},
            {"SCAM_TIMEOUT_MINUTES": "0"},
            {"SCAM_TIMEOUT_MINUTES": "40321"},
            {"SCAM_IMAGE_MATCH_DISTANCE": "x"},
            {"SCAM_IMAGE_MATCH_DISTANCE": "101"},
            {"SPAM_REPEAT_CHANNELS": "1"},
        ):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                Settings.from_env(base | extra)

    def test_format_minutes(self):
        self.assertEqual(format_minutes(1440), "1 day")
        self.assertEqual(format_minutes(2880), "2 days")
        self.assertEqual(format_minutes(120), "2 hours")
        self.assertEqual(format_minutes(1), "1 minute")
        self.assertEqual(format_minutes(2160), "1 day 12 hours")
        self.assertEqual(format_minutes(90), "1 hour 30 minutes")

    def test_parse_duration(self):
        self.assertEqual(parse_duration("30m"), 30)
        self.assertEqual(parse_duration("2d 12h"), 3600)
        self.assertEqual(parse_duration("1d12h"), 2160)
        self.assertEqual(parse_duration("1 Week"), 10080)
        self.assertEqual(parse_duration("1 day and 2 hours"), 1560)
        self.assertEqual(parse_duration("6 months"), 6 * 30 * 1440)
        self.assertEqual(parse_duration("2y"), 2 * 365 * 1440)
        for word in ("permanent", " Forever ", "perm"):
            self.assertIsNone(parse_duration(word))
        for bad in ("", "soon", "30", "5 fortnights", "0m", "11 years", "1d x"):
            with self.assertRaises(ValueError, msg=bad):
                parse_duration(bad)

    def test_unicode_preview_respects_discord_limit(self):
        result = shorten("😀" * 4000, 3500)
        self.assertLessEqual(len(result.encode("utf-16-le")) // 2, 3500)
        self.assertTrue(result.endswith("…"))
        self.assertEqual(shorten("short text", 100), "short text")

    def test_transcript_preserves_full_text_and_missing_messages(self):
        content = "😀" * 4000 + "\n@everyone"
        result = transcript(1, 2, {10, 11}, {10: message(content=content)})
        self.assertIn(content, result)
        self.assertIn("Message ID: 11", result)
        self.assertIn("not in the bot's cache", result)
        self.assertIn("image.png: https://example.com/image.png", result)
        self.assertIn("ID: 42", result)


class BotTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.sent = []

        async def send(**kwargs):
            self.sent.append(
                {
                    "embed": kwargs["embed"],
                    "text": kwargs["file"].fp.read().decode("utf-8"),
                    "mentions": kwargs["allowed_mentions"].to_dict(),
                }
            )

        self.bot, self.channel = make_bot(self, send)

    async def asyncTearDown(self):
        await self.bot.close()

    async def test_cached_single_delete_has_full_transcript_and_no_pings(self):
        content = "@everyone " + "😀" * 4000
        payload = SimpleNamespace(
            guild_id=1, channel_id=2, message_id=10, cached_message=message(content=content)
        )
        await self.bot.on_raw_message_delete(payload)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.sent[0]["embed"].title, "Message deleted")
        self.assertIn(content, self.sent[0]["text"])
        self.assertEqual(self.sent[0]["mentions"]["parse"], [])
        self.assertFalse(self.sent[0]["mentions"].get("replied_user", False))
        self.assertLessEqual(len(self.sent[0]["embed"]), 6000)

    async def test_uncached_single_delete_still_logs_ids(self):
        payload = SimpleNamespace(guild_id=1, channel_id=2, message_id=10, cached_message=None)
        await self.bot.on_raw_message_delete(payload)
        self.assertIn("unavailable", self.sent[0]["embed"].description)
        self.assertIn("Message ID: 10", self.sent[0]["text"])

    async def test_bulk_delete_logs_cached_and_uncached_in_one_send(self):
        payload = SimpleNamespace(
            guild_id=1, channel_id=2, message_ids={10, 11}, cached_messages=[message()]
        )
        await self.bot.on_raw_bulk_message_delete(payload)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.sent[0]["embed"].title, "2 messages deleted")
        self.assertIn("1/2", self.sent[0]["embed"].description)
        self.assertIn("A deleted message", self.sent[0]["text"])
        self.assertIn("Message ID: 11", self.sent[0]["text"])

    async def test_ignores_dms_other_servers_log_channel_and_empty_events(self):
        for guild_id, channel_id, ids in (
            (None, 2, {10}),
            (3, 2, {10}),
            (1, 999, {10}),
            (1, 2, set()),
        ):
            await self.bot.log_deletion(guild_id, channel_id, ids, {})
        self.bot.store.channels = {}  # no log channel set
        await self.bot.log_deletion(1, 2, {10}, {})
        self.bot.store.channels = {1: 12345}  # channel was deleted
        await self.bot.log_deletion(1, 2, {10}, {})
        self.assertEqual(self.sent, [])

    async def test_send_failure_is_reported_without_crashing_handler(self):
        response = SimpleNamespace(status=403, reason="Forbidden")
        self.channel.send = AsyncMock(side_effect=discord.Forbidden(response, "Denied"))
        with self.assertLogs("bot", level="ERROR") as captured:
            await self.bot.log_deletion(1, 2, {10}, {10: message(content="private content")})
        self.assertIn("Could not log", captured.output[0])
        self.assertNotIn("private content", captured.output[0])

    async def test_startup_warns_about_problems_without_stopping(self):
        guild = SimpleNamespace(
            id=1,
            me=SimpleNamespace(
                guild_permissions=SimpleNamespace(manage_messages=True, moderate_members=False)
            ),
        )
        gone = SimpleNamespace(id=2, me=None)
        self.channel.permissions_for.return_value = SimpleNamespace(
            view_channel=True, send_messages=True, embed_links=True, attach_files=False
        )
        self.bot.store.channels = {1: 999, 2: 555}
        self.bot.close = AsyncMock()
        with (
            patch.object(type(self.bot), "guilds", new_callable=PropertyMock) as guilds,
            self.assertLogs("bot", level="WARNING") as captured,
        ):
            guilds.return_value = [guild, gone]
            await self.bot.on_ready()
        self.bot.close.assert_not_awaited()
        output = "\n".join(captured.output)
        self.assertIn("attach_files", output)
        self.assertIn("moderate_members", output)
        self.assertIn("555 is gone", output)


class LogChannelStoreTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "data" / "log_channels.json"

    def test_saves_and_reloads_per_server_channels(self):
        store = LogChannelStore(self.path)
        self.assertEqual(store.channels, {})
        store.set(1, 100)
        store.set(2, 200)
        store.set(1, 101)
        self.assertEqual(LogChannelStore(self.path).channels, {1: 101, 2: 200})
        store.set(2, None)
        self.assertEqual(LogChannelStore(self.path).channels, {1: 101})

    def test_unreadable_file_is_reported(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text("not json")
        with self.assertRaises(ValueError):
            LogChannelStore(self.path)


def interaction(guild_id=1):
    guild = SimpleNamespace(
        id=guild_id,
        me=SimpleNamespace(
            guild_permissions=SimpleNamespace(manage_messages=True, moderate_members=True)
        ),
    )
    response = SimpleNamespace(deferred=False, send_message=AsyncMock())
    response.is_done = lambda: response.deferred or response.send_message.await_count > 0

    async def defer(**kwargs):
        response.deferred = True

    response.defer = AsyncMock(side_effect=defer)
    return SimpleNamespace(
        guild=guild,
        guild_id=guild_id,
        user="admin",
        response=response,
        followup=SimpleNamespace(send=AsyncMock()),
    )


def answer_text(test, action):
    """The one private answer a command sent, directly or after "thinking..."."""
    sent = action.response.send_message
    if action.response.deferred:
        test.assertTrue(action.response.defer.await_args.kwargs["ephemeral"])
        sent.assert_not_awaited()
        sent = action.followup.send
    sent.assert_awaited_once()
    test.assertTrue(sent.await_args.kwargs["ephemeral"])
    return sent.await_args.args[0]


ALL_LOG_PERMISSIONS = SimpleNamespace(
    view_channel=True, send_messages=True, embed_links=True, attach_files=True
)


class LogChannelCommandTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.bot, self.channel = make_bot(self, AsyncMock())
        self.bot.store.channels = {}
        self.commands = self.bot.tree.get_command("logchannel")

    async def asyncTearDown(self):
        await self.bot.close()

    def answer(self, action):
        return answer_text(self, action)

    async def run_command(self, name, action, *args):
        await self.commands.get_command(name).callback(self.commands, action, *args)

    def test_only_server_managers_see_the_command(self):
        data = self.commands.to_dict(self.bot.tree)
        self.assertEqual(int(data["default_member_permissions"]), 32)  # Manage Server
        self.assertFalse(data["dm_permission"])

    async def test_set_saves_channel_and_posts_confirmation(self):
        self.channel.permissions_for.return_value = ALL_LOG_PERMISSIONS
        action = interaction()
        self.channel.send.side_effect = lambda **kwargs: self.assertTrue(action.response.deferred)
        await self.run_command("set", action, self.channel)
        self.channel.send.assert_awaited_once()
        self.assertIn("<#999>", self.answer(action))
        self.assertEqual(LogChannelStore(self.bot.store.path).channels, {1: 999})
        self.assertIs(self.bot.log_channel_for(1), self.channel)

    async def test_set_refuses_channel_without_permissions(self):
        self.channel.permissions_for.return_value = SimpleNamespace(
            view_channel=True, send_messages=False, embed_links=True, attach_files=True
        )
        action = interaction()
        await self.run_command("set", action, self.channel)
        self.assertIn("send_messages", self.answer(action))
        self.channel.send.assert_not_awaited()
        self.assertEqual(self.bot.store.channels, {})

    async def test_set_reports_failed_test_post(self):
        self.channel.permissions_for.return_value = ALL_LOG_PERMISSIONS
        response = SimpleNamespace(status=403, reason="Forbidden")
        self.channel.send = AsyncMock(side_effect=discord.Forbidden(response, "Denied"))
        action = interaction()
        await self.run_command("set", action, self.channel)
        self.assertIn("HTTP 403", self.answer(action))
        self.assertEqual(self.bot.store.channels, {})

    async def test_show_and_off(self):
        action = interaction()
        await self.run_command("show", action)
        self.assertIn("No log channel", self.answer(action))

        self.bot.store.set(1, 999)
        action = interaction()
        await self.run_command("show", action)
        self.assertIn("<#999>", self.answer(action))

        action = interaction()
        await self.run_command("off", action)
        self.assertIn("off", self.answer(action))
        self.assertEqual(LogChannelStore(self.bot.store.path).channels, {})


def member(member_id=42, moderator=False, bot=False):
    author = MagicMock(spec=discord.Member)
    author.id = member_id
    author.bot = bot
    author.guild_permissions = SimpleNamespace(manage_messages=moderator)
    author.timeout = AsyncMock()
    author.kick = AsyncMock()
    author.guild = SimpleNamespace(id=1, ban=AsyncMock())
    author.__str__.return_value = "spammer"
    return author


def attachment(data: bytes, filename="DSC_1009.png", attachment_id=5):
    return SimpleNamespace(
        id=attachment_id,
        filename=filename,
        content_type="image/png",
        size=len(data),
        url=f"https://cdn.example/{filename}",
        read=AsyncMock(return_value=data),
    )


def post(author, message_id=10, channel_id=2, content="", attachments=(), guild_id=1):
    return SimpleNamespace(
        id=message_id,
        guild=SimpleNamespace(id=guild_id),
        channel=SimpleNamespace(id=channel_id),
        author=author,
        content=content,
        attachments=list(attachments),
        message_snapshots=[],
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        delete=AsyncMock(),
    )


class ScamFilterBotTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.sent = []

        async def send(**kwargs):
            self.sent.append(
                {"embed": kwargs["embed"], "text": kwargs["file"].fp.read().decode("utf-8")}
            )

        self.bot, _ = make_bot(self, send, scam_images_dir=Path("/nonexistent"))
        self.scam_png = encode(sample_image(1))
        self.bot.known_images[scam_filter.image_hash(self.scam_png)] = "test scam"

    async def asyncTearDown(self):
        await self.bot.close()

    async def test_built_in_hashes_are_loaded(self):
        for value in scam_filter.KNOWN_SCAM_IMAGES:
            self.assertIn(value, self.bot.known_images)

    async def test_known_scam_image_is_deleted_timed_out_and_logged_once(self):
        author = member()
        jpeg = encode(sample_image(1), "JPEG", quality=50)  # re-uploaded copy
        message = post(author, attachments=[attachment(jpeg)])
        await self.bot.on_message(message)

        message.delete.assert_awaited_once()
        author.timeout.assert_awaited_once()
        self.assertEqual(author.timeout.await_args.args[0], timedelta(days=1))
        self.assertEqual(len(self.sent), 1)
        embed = self.sent[0]["embed"]
        self.assertEqual(embed.title, "Scam post removed")
        self.assertIn("test scam", embed.description)
        self.assertIn("Timed out for 1 day", str(embed.fields))
        self.assertIn("scam filter", self.sent[0]["text"])

        # The bot's own deletion is not logged a second time.
        payload = SimpleNamespace(guild_id=1, channel_id=2, message_id=10, cached_message=message)
        await self.bot.on_raw_message_delete(payload)
        self.assertEqual(len(self.sent), 1)

    async def test_second_copy_is_deleted_without_a_second_timeout(self):
        author = member()
        for message_id in (10, 11):
            await self.bot.on_message(
                post(author, message_id, attachments=[attachment(self.scam_png)])
            )
        author.timeout.assert_awaited_once()
        self.assertIn("Already actioned", str(self.sent[1]["embed"].fields))

    async def test_blocked_link_and_forwarded_message_are_removed(self):
        author = member()
        message = post(author, content="free $2500 at WWW.wispwin.com/promo")
        await self.bot.on_message(message)
        message.delete.assert_awaited_once()
        self.assertIn("Blocked link", self.sent[0]["embed"].description)

        forwarded = post(member(43), message_id=20)
        forwarded.message_snapshots = [
            SimpleNamespace(content="", attachments=[attachment(self.scam_png)])
        ]
        await self.bot.on_message(forwarded)
        forwarded.delete.assert_awaited_once()

    async def test_same_post_in_three_channels_removes_every_copy(self):
        author = member()
        unknown = encode(sample_image(7))
        copies = [
            post(author, 10 + i, channel_id=2 + i, attachments=[attachment(unknown)])
            for i in range(3)
        ]
        await self.bot.on_message(copies[0])
        await self.bot.on_message(copies[1])
        self.assertEqual(self.sent, [])
        await self.bot.on_message(copies[2])
        for copy in copies:
            copy.delete.assert_awaited_once()
        self.assertIn("3 channels", self.sent[0]["embed"].description)
        self.assertIn("3/3", str(self.sent[0]["embed"].fields))

    async def test_plain_chat_repeated_across_channels_is_left_alone(self):
        author = member()
        for i in range(4):
            message = post(author, 10 + i, channel_id=2 + i, content="good morning everyone")
            await self.bot.on_message(message)
            message.delete.assert_not_awaited()
        self.assertEqual(self.sent, [])

    async def test_moderators_bots_other_servers_and_log_channel_are_skipped(self):
        scam = [attachment(self.scam_png)]
        messages = [
            post(member(moderator=True), attachments=scam),
            post(member(bot=True), attachments=scam),
            post(member(), attachments=scam, guild_id=3),
            post(member(), attachments=scam, channel_id=999),
        ]
        for message in messages:
            await self.bot.on_message(message)
            message.delete.assert_not_awaited()
        self.assertEqual(self.sent, [])

    async def test_non_images_and_unreadable_downloads_are_not_flagged(self):
        response = SimpleNamespace(status=404, reason="Not Found")
        broken = attachment(self.scam_png)
        broken.read = AsyncMock(side_effect=discord.NotFound(response, "gone"))
        text_file = attachment(b"hello", filename="notes.txt")
        text_file.content_type = "text/plain"
        message = post(member(), attachments=[broken, text_file])
        with self.assertLogs("bot", level="WARNING"):
            await self.bot.on_message(message)
        message.delete.assert_not_awaited()
        text_file.read.assert_not_awaited()

    async def test_built_in_images_from_both_scam_sites_are_known(self):
        names = set(scam_filter.KNOWN_SCAM_IMAGES.values())
        self.assertIn("fapwin bonus page", names)
        self.assertIn("wispwin bonus page", names)

    def read_text_as(self, text):
        self.bot.text_reader = SimpleNamespace(read=AsyncMock(return_value=text), close=AsyncMock())
        return self.bot.text_reader.read

    async def test_scam_word_in_image_text_is_removed(self):
        read = self.read_text_as("MrBeast @MrBeast\nmy own cryptocurrency CASINO")
        unknown = encode(sample_image(7))
        message = post(member(), attachments=[attachment(unknown)])
        await self.bot.on_message(message)
        message.delete.assert_awaited_once()
        self.assertIn('Scam word in image: "mrbeast"', self.sent[0]["embed"].description)
        data, fingerprint = read.await_args.args
        self.assertEqual((data, fingerprint), (unknown, scam_filter.image_hash(unknown)))

    async def test_blocked_link_in_image_text_is_removed(self):
        self.read_text_as("Fapwin | Profile  fapwin.com/profile/bonuses")
        message = post(member(), attachments=[attachment(encode(sample_image(7)))])
        await self.bot.on_message(message)
        message.delete.assert_awaited_once()
        self.assertIn("Blocked link in image: fapwin.com", self.sent[0]["embed"].description)

    async def test_ordinary_image_text_and_known_images_skip_or_pass(self):
        read = self.read_text_as("good morning, here is my cat")
        message = post(member(), attachments=[attachment(encode(sample_image(7)))])
        await self.bot.on_message(message)
        message.delete.assert_not_awaited()
        read.reset_mock()
        await self.bot.on_message(post(member(), attachments=[attachment(self.scam_png)]))
        read.assert_not_awaited()  # matched by fingerprint first

    async def test_failed_timeout_is_reported_in_log(self):
        author = member()
        response = SimpleNamespace(status=403, reason="Forbidden")
        author.timeout = AsyncMock(side_effect=discord.Forbidden(response, "hierarchy"))
        with self.assertLogs("bot", level="WARNING"):
            await self.bot.on_message(post(author, attachments=[attachment(self.scam_png)]))
        self.assertIn("Timeout failed (HTTP 403)", str(self.sent[0]["embed"].fields))
        self.assertNotIn((1, author.id), self.bot.actioned)  # a later copy may retry

    async def test_other_actions(self):
        for action in ("none", "kick", "ban"):
            with self.subTest(action=action):
                self.bot.settings = Settings("unused", scam_action=action)
                self.bot.actioned.clear()
                author = member()
                await self.bot.on_message(post(author, attachments=[attachment(self.scam_png)]))
                author.timeout.assert_not_awaited()
                self.assertEqual(author.kick.await_count, action == "kick")
                self.assertEqual(author.guild.ban.await_count, action == "ban")


class TrapStoreTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "data" / "trap_channels.json"

    def test_saves_and_reloads_per_server_traps(self):
        store = TrapStore(self.path)
        self.assertEqual(store.traps, {})
        store.set(1, Trap(50, timeout_minutes=60, delete_minutes=10, notice_id=7, count=3))
        store.set(2, Trap(60))
        self.assertEqual(
            TrapStore(self.path).traps,
            {1: Trap(50, 60, 10, 7, 3), 2: Trap(60, 1440, 60, None, 0)},
        )
        store.set(2, None)
        self.assertEqual(set(TrapStore(self.path).traps), {1})

    def test_unreadable_file_is_reported(self):
        self.path.parent.mkdir(parents=True)
        for content in ("not json", '{"1": {"timeout_minutes": 5}}'):
            self.path.write_text(content)
            with self.subTest(content=content), self.assertRaises(ValueError):
                TrapStore(self.path)


TRAP_CHANNEL = 50


def trap_post(author, message_id, channel, minutes_ago=0, guild_id=1):
    message = post(author, message_id, guild_id=guild_id)
    message.channel = channel
    message.created_at = datetime(2026, 1, 1, 12, tzinfo=UTC) - timedelta(minutes=minutes_ago)
    return message


def message_channel(channel_id):
    return SimpleNamespace(id=channel_id, delete_messages=AsyncMock())


class TrapChannelBotTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.sent = []

        async def send(**kwargs):
            self.sent.append(
                {"embed": kwargs["embed"], "text": kwargs["file"].fp.read().decode("utf-8")}
            )

        self.bot, self.log_channel = make_bot(self, send, scam_images_dir=Path("/nonexistent"))
        self.trap_channel = text_channel(AsyncMock(), channel_id=TRAP_CHANNEL)
        self.notice = SimpleNamespace(edit=AsyncMock())
        self.trap_channel.get_partial_message.return_value = self.notice
        channels = {999: self.log_channel, TRAP_CHANNEL: self.trap_channel}
        self.bot.get_channel = MagicMock(side_effect=channels.get)
        self.bot.traps.set(1, Trap(TRAP_CHANNEL, notice_id=77))
        self.cache = []
        patcher = patch.object(
            ModeratorBot, "cached_messages", new_callable=PropertyMock, return_value=self.cache
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        # Messages seen in the trap channel and two other channels.
        self.trap = message_channel(TRAP_CHANNEL)
        self.general = message_channel(2)
        self.memes = message_channel(3)

    async def asyncTearDown(self):
        await self.bot.close()

    async def test_post_in_trap_deletes_recent_messages_times_out_and_counts(self):
        spammer, bystander = member(42), member(43)
        recent = [
            trap_post(spammer, 1, self.general, minutes_ago=5),
            trap_post(spammer, 2, self.general, minutes_ago=50),
            trap_post(spammer, 3, self.memes, minutes_ago=1),
        ]
        old = trap_post(spammer, 4, self.general, minutes_ago=61)
        other_server = trap_post(spammer, 5, self.general, minutes_ago=1, guild_id=3)
        someone_else = trap_post(bystander, 6, self.general, minutes_ago=1)
        bait = trap_post(spammer, 9, self.trap)
        self.cache.extend([*recent, old, other_server, someone_else, bait])

        await self.bot.on_message(bait)

        self.general.delete_messages.assert_awaited_once()
        bulk = self.general.delete_messages.await_args.args[0]
        self.assertEqual([m.id for m in bulk], [1, 2])
        recent[2].delete.assert_awaited_once()
        bait.delete.assert_awaited_once()
        for kept in (old, other_server, someone_else):
            kept.delete.assert_not_awaited()
        spammer.timeout.assert_awaited_once()
        self.assertEqual(spammer.timeout.await_args.args[0], timedelta(days=1))

        self.assertEqual(len(self.sent), 1)
        embed = self.sent[0]["embed"]
        self.assertEqual(embed.title, "Trap channel triggered")
        self.assertIn(f"<#{TRAP_CHANNEL}>", embed.description)
        self.assertIn("4/4", str(embed.fields))
        self.assertIn("Timed out for 1 day", str(embed.fields))
        self.assertIn("trap channel", self.sent[0]["text"])

        self.assertEqual(TrapStore(self.bot.traps.path).traps[1].count, 1)
        self.trap_channel.get_partial_message.assert_called_once_with(77)
        edit = self.notice.edit.await_args.kwargs
        self.assertIsNone(edit["embed"])  # turns an old embed notice into the new layout
        self.assertTrue(edit["view"].has_components_v2())
        self.assertIsInstance(edit["view"].children[0], discord.ui.Container)
        text, button = notice_parts(edit["view"])
        self.assertIn("DO NOT SEND", text)
        self.assertEqual(button.label, "Timeouts: 1")
        self.assertTrue(button.disabled)

        # Discord's delete events for these are not logged as ordinary deletions.
        await self.bot.on_raw_bulk_message_delete(
            SimpleNamespace(guild_id=1, channel_id=2, message_ids={1, 2}, cached_messages=bulk)
        )
        await self.bot.on_raw_message_delete(
            SimpleNamespace(guild_id=1, channel_id=TRAP_CHANNEL, message_id=9, cached_message=bait)
        )
        self.assertEqual(len(self.sent), 1)

    async def test_second_message_is_deleted_without_second_timeout_or_count(self):
        spammer = member()
        for message_id in (9, 10):
            await self.bot.on_message(trap_post(spammer, message_id, self.trap))
        spammer.timeout.assert_awaited_once()
        self.assertEqual(self.bot.traps.traps[1].count, 1)
        self.assertIn("Already timed out", str(self.sent[1]["embed"].fields))

    async def test_works_without_a_log_channel_and_skips_scam_filter(self):
        self.bot.store.channels = {}
        spammer = member()
        bait = trap_post(spammer, 9, self.trap)
        await self.bot.on_message(bait)
        bait.delete.assert_awaited_once()
        spammer.timeout.assert_awaited_once()
        self.assertEqual(self.sent, [])
        self.assertEqual(self.bot.traps.traps[1].count, 1)

    async def test_moderators_bots_and_other_channels_are_ignored(self):
        messages = [
            trap_post(member(moderator=True), 9, self.trap),
            trap_post(member(bot=True), 10, self.trap),
            trap_post(member(), 11, self.general),
        ]
        for message in messages:
            await self.bot.on_message(message)
            message.delete.assert_not_awaited()
            message.author.timeout.assert_not_awaited()
        self.assertEqual(self.bot.traps.traps[1].count, 0)

    async def test_failed_timeout_is_reported_and_not_counted(self):
        spammer = member()
        response = SimpleNamespace(status=403, reason="Forbidden")
        spammer.timeout = AsyncMock(side_effect=discord.Forbidden(response, "hierarchy"))
        with self.assertLogs("bot", level="WARNING"):
            await self.bot.on_message(trap_post(spammer, 9, self.trap))
        self.assertIn("Timeout failed (HTTP 403)", str(self.sent[0]["embed"].fields))
        self.assertEqual(self.bot.traps.traps[1].count, 0)
        self.notice.edit.assert_not_awaited()
        self.assertNotIn((1, spammer.id), self.bot.trapped)  # a later message may retry


class TrapChannelCommandTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.bot, self.log_channel = make_bot(self, AsyncMock())
        self.channel = text_channel(
            AsyncMock(return_value=SimpleNamespace(id=500)), channel_id=TRAP_CHANNEL
        )
        self.channel.permissions_for.return_value = SimpleNamespace(
            view_channel=True,
            send_messages=True,
            embed_links=True,
            read_message_history=True,
            manage_messages=True,
        )
        self.old_notice = SimpleNamespace(id=400, channel=self.channel, delete=AsyncMock())
        self.channel.get_partial_message.return_value = self.old_notice
        channels = {999: self.log_channel, TRAP_CHANNEL: self.channel}
        self.bot.get_channel = MagicMock(side_effect=channels.get)
        self.commands = self.bot.tree.get_command("trapchannel")

    async def asyncTearDown(self):
        await self.bot.close()

    def answer(self, action):
        return answer_text(self, action)

    async def run_command(self, name, action, *args):
        await self.commands.get_command(name).callback(self.commands, action, *args)

    def test_command_options(self):
        data = self.commands.to_dict(self.bot.tree)
        self.assertEqual(int(data["default_member_permissions"]), 32)  # Manage Server
        options = {o["name"]: o for o in data["options"][0]["options"]}
        self.assertEqual(list(options), ["channel", "timeout", "delete_messages"])
        self.assertTrue(options["timeout"]["autocomplete"])  # free text with suggestions

    async def test_set_posts_notice_saves_and_replaces_old_notice(self):
        self.bot.traps.set(1, Trap(TRAP_CHANNEL, notice_id=400, count=5))
        action = interaction()
        await self.run_command("set", action, self.channel, "1 week", None)
        self.assertTrue(action.response.deferred)  # answered before posting the notice

        kwargs = self.channel.send.await_args.kwargs
        self.assertNotIn("embed", kwargs)
        text, button = notice_parts(kwargs["view"])
        self.assertIn("DO NOT SEND", text)
        self.assertIn("7 days", text)
        self.assertEqual(button.label, "Timeouts: 5")
        box = kwargs["view"].children[0]
        gap = box.children[-2]  # between the text and the counter
        self.assertIsInstance(gap, discord.ui.Separator)
        self.assertFalse(gap.visible)
        self.assertEqual(
            TrapStore(self.bot.traps.path).traps[1],
            Trap(TRAP_CHANNEL, timeout_minutes=10080, delete_minutes=60, notice_id=500, count=5),
        )
        self.assertIn("timed out for 7 days", self.answer(action))
        self.old_notice.delete.assert_awaited_once()

    async def test_set_refuses_log_channel_and_missing_permissions(self):
        action = interaction()
        await self.run_command("set", action, self.log_channel, None, None)
        self.assertIn("log channel", self.answer(action))

        self.channel.permissions_for.return_value.manage_messages = False
        action = interaction()
        await self.run_command("set", action, self.channel, None, None)
        self.assertIn("manage_messages", self.answer(action))
        self.channel.send.assert_not_awaited()
        self.assertEqual(self.bot.traps.traps, {})

    async def test_show_and_off(self):
        action = interaction()
        await self.run_command("show", action)
        self.assertIn("No trap channel", self.answer(action))

        self.bot.traps.set(1, Trap(TRAP_CHANNEL, notice_id=400, count=2))
        action = interaction()
        await self.run_command("show", action)
        self.assertIn("Caught so far: 2", self.answer(action))

        action = interaction()
        await self.run_command("off", action)
        self.assertIn("off", self.answer(action))
        self.assertEqual(TrapStore(self.bot.traps.path).traps, {})
        self.old_notice.delete.assert_awaited_once()

    async def test_set_accepts_permanent_and_rejects_bad_duration(self):
        action = interaction()
        await self.run_command("set", action, self.channel, "soon", None)
        self.assertIn("not a duration", self.answer(action))
        self.channel.send.assert_not_awaited()

        action = interaction()
        await self.run_command("set", action, self.channel, "permanent", None)
        text, _ = notice_parts(self.channel.send.await_args.kwargs["view"])
        self.assertIn("timed out permanently", text)
        self.assertIsNone(TrapStore(self.bot.traps.path).traps[1].timeout_minutes)
        self.assertIn("timed out permanently", self.answer(action))


def timed_member(member_id=42, until=None, guild=None):
    """A member whose current timeout ends at `until` (None: not timed out)."""
    target = member(member_id)
    target.guild = guild or SimpleNamespace(id=1, owner_id=1)
    target.timed_out_until = until
    target.is_timed_out = MagicMock(return_value=until is not None)
    target.mention = f"<@{member_id}>"
    target.guild_permissions = SimpleNamespace(manage_messages=False, administrator=False)
    target.top_role = 1
    return target


class LongTimeoutTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.logged = []

        async def send(**kwargs):
            self.logged.append(kwargs["embed"])

        self.bot, _ = make_bot(self, send, scam_images_dir=Path("/nonexistent"))
        self.guild = SimpleNamespace(id=1, owner_id=1, fetch_member=AsyncMock())
        self.bot.get_guild = MagicMock(return_value=self.guild)
        self.now = datetime.now(UTC)

    async def asyncTearDown(self):
        await self.bot.close()

    def saved(self):
        return LongTimeoutStore(self.bot.long_timeouts.path).entries

    async def test_short_timeout_is_set_directly(self):
        target = timed_member()
        self.bot.long_timeouts.set((1, 42), LongTimeout(None, self.now + timedelta(days=9)))
        await self.bot.apply_timeout(target, 40320, "test")
        self.assertEqual(target.timeout.await_args.args[0], timedelta(days=28))
        self.assertEqual(self.saved(), {})  # the new, shorter timeout replaced the long one

    async def test_permanent_and_long_timeouts_are_saved_for_renewal(self):
        target = timed_member()
        await self.bot.apply_timeout(target, None, "spam")
        block_end = target.timeout.await_args.args[0]
        self.assertAlmostEqual(block_end, self.now + TIMEOUT_BLOCK, delta=timedelta(seconds=5))
        self.assertEqual(self.saved()[1, 42], LongTimeout(None, block_end, "spam"))

        await self.bot.apply_timeout(target, 90 * 1440, "spam")
        until = self.saved()[1, 42].until
        self.assertAlmostEqual(until, self.now + timedelta(days=90), delta=timedelta(seconds=5))

    async def test_renews_a_block_that_ends_soon(self):
        ends = self.now + timedelta(days=1)
        target = timed_member(until=ends)
        self.guild.fetch_member.return_value = target
        self.bot.long_timeouts.set((1, 42), LongTimeout(None, ends, "spam"))
        # Far from its end, a block is left alone.
        self.bot.long_timeouts.set((1, 43), LongTimeout(None, self.now + timedelta(days=20)))

        await self.bot.renew_timeouts()

        self.guild.fetch_member.assert_awaited_once_with(42)
        new_end = target.timeout.await_args.args[0]
        self.assertAlmostEqual(new_end, self.now + TIMEOUT_BLOCK, delta=timedelta(seconds=5))
        self.assertEqual(self.saved()[1, 42].applied_until, new_end)
        self.assertIn("spam", target.timeout.await_args.kwargs["reason"])

    async def test_last_block_ends_at_the_chosen_time(self):
        ends = self.now + timedelta(days=1)
        until = self.now + timedelta(days=10)
        target = timed_member(until=ends)
        self.guild.fetch_member.return_value = target
        self.bot.long_timeouts.set((1, 42), LongTimeout(until, ends))
        await self.bot.renew_timeouts()
        self.assertEqual(target.timeout.await_args.args[0], until)
        self.assertEqual(self.saved(), {})  # Discord handles the rest

    async def test_stops_when_a_moderator_removed_or_changed_the_timeout(self):
        ends = self.now + timedelta(days=1)
        for current in (None, self.now + timedelta(hours=3)):
            target = timed_member(until=current)
            self.guild.fetch_member.return_value = target
            self.bot.long_timeouts.set((1, 42), LongTimeout(None, ends))
            await self.bot.renew_timeouts()
            target.timeout.assert_not_awaited()
            self.assertEqual(self.saved(), {})
        self.assertEqual(self.logged[-1].title, "Long timeout stopped")

    async def test_renews_after_the_bot_was_offline(self):
        target = timed_member(until=None)  # the block ran out while the bot was down
        self.guild.fetch_member.return_value = target
        self.bot.long_timeouts.set((1, 42), LongTimeout(None, self.now - timedelta(days=1)))
        await self.bot.renew_timeouts()
        target.timeout.assert_awaited_once()
        self.assertIn((1, 42), self.saved())

    async def test_member_who_left_is_timed_out_again_when_they_post(self):
        response = SimpleNamespace(status=404, reason="Not Found")
        self.guild.fetch_member.side_effect = discord.NotFound(response, "Unknown Member")
        self.bot.long_timeouts.set((1, 42), LongTimeout(None, self.now - timedelta(hours=1)))
        await self.bot.renew_timeouts()
        self.assertTrue(self.saved()[1, 42].left)

        await self.bot.renew_timeouts()  # not looked up again
        self.guild.fetch_member.assert_awaited_once()

        # They rejoin after the block ended and post.
        target = timed_member(until=None)
        first, second = post(target, 1), post(target, 2)
        await self.bot.on_message(first)
        await self.bot.on_message(second)
        target.timeout.assert_awaited_once()
        first.delete.assert_awaited_once()
        second.delete.assert_awaited_once()
        self.assertFalse(self.saved()[1, 42].left)

    async def test_post_after_a_moderator_removed_it_is_left_alone(self):
        self.bot.long_timeouts.set((1, 42), LongTimeout(None, self.now + timedelta(days=5)))
        target = timed_member(until=None)
        message = post(target, 1)
        await self.bot.on_message(message)
        target.timeout.assert_not_awaited()
        message.delete.assert_not_awaited()
        self.assertEqual(self.saved(), {})

    async def test_permanent_trap_timeout(self):
        self.bot.traps.set(1, Trap(TRAP_CHANNEL, timeout_minutes=None))
        target = timed_member()
        with patch.object(ModeratorBot, "cached_messages", new_callable=PropertyMock) as cache:
            cache.return_value = []
            await self.bot.on_message(trap_post(target, 9, message_channel(TRAP_CHANNEL)))
        self.assertIsInstance(target.timeout.await_args.args[0], datetime)
        self.assertIsNone(self.saved()[1, 42].until)
        self.assertEqual(self.bot.traps.traps[1].count, 1)


def mod_interaction(user_id=7, top_role=5, owner_id=1):
    action = interaction()
    action.guild.owner_id = owner_id
    action.guild.me.top_role = 10
    action.user = MagicMock(spec=discord.Member)
    action.user.id = user_id
    action.user.top_role = top_role
    action.user.__str__.return_value = "mod"
    return action


class TimeoutCommandTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.logged = []

        async def send(**kwargs):
            self.logged.append(kwargs["embed"])

        self.bot, _ = make_bot(self, send)

    async def asyncTearDown(self):
        await self.bot.close()

    async def call(self, name, action, *args):
        action.client = self.bot
        await self.bot.tree.get_command(name).callback(action, *args)
        return answer_text(self, action)

    def test_only_moderators_see_the_commands(self):
        for name in ("timeout", "untimeout", "timeouts"):
            data = self.bot.tree.get_command(name).to_dict(self.bot.tree)
            self.assertEqual(int(data["default_member_permissions"]), 1 << 40)

    async def test_suggestions(self):
        choices = await bot_module.duration_choices(None, "3d")
        self.assertEqual(choices[0].name, "3d (3 days)")
        choices = await bot_module.duration_choices(None, "perm")
        self.assertEqual([c.value for c in choices], ["perm", "permanent"])

    async def test_permanent_timeout_and_untimeout(self):
        target = timed_member(guild=SimpleNamespace(id=1, owner_id=1))
        answer = await self.call("timeout", mod_interaction(), target, "permanent", "spam")
        self.assertIn("timed out permanently", answer)
        self.assertIn("/untimeout", answer)
        self.assertIsNone(self.bot.long_timeouts.entries[1, 42].until)
        self.assertIn("By mod: spam", target.timeout.await_args.kwargs["reason"])
        self.assertEqual(self.logged[-1].title, "Member timed out")
        self.assertIn("Permanent", str(self.logged[-1].fields))

        answer = await self.call("untimeout", mod_interaction(), target)
        self.assertIn("timeout has ended", answer)
        self.assertIsNone(target.timeout.await_args.args[0])
        self.assertEqual(self.bot.long_timeouts.entries, {})
        self.assertEqual(self.logged[-1].title, "Timeout ended")

    async def test_short_timeout(self):
        target = timed_member()
        answer = await self.call("timeout", mod_interaction(), target, "2h 30m", None)
        self.assertIn("timed out for 2 hours 30 minutes", answer)
        self.assertNotIn("renew", answer)
        self.assertEqual(target.timeout.await_args.args[0], timedelta(minutes=150))

    def listing(self, members, chunked=True):
        action = mod_interaction()
        action.client = self.bot
        action.guild.id = 1
        action.guild.members = members
        action.guild.chunked = chunked
        action.guild.get_member = lambda i: next((m for m in members if m.id == i), None)
        return action

    async def list_timeouts(self, action):
        await self.bot.tree.get_command("timeouts").callback(action)
        answer_text(self, action)
        return action.response.send_message.await_args.kwargs.get("embed")

    async def test_lists_timed_out_members(self):
        now = datetime.now(UTC)
        soon = timed_member(42, until=now + timedelta(hours=2))
        later = timed_member(43, until=now + timedelta(days=3))
        ended = timed_member(44, until=now - timedelta(minutes=1))
        free = timed_member(45)
        # A permanent timeout the bot renews, whose current block ends in 20 days.
        forever = timed_member(46, until=now + timedelta(days=20))
        self.bot.long_timeouts.set((1, 46), LongTimeout(None, forever.timed_out_until))
        # One a moderator removed, and one for someone who left.
        self.bot.long_timeouts.set((1, 45), LongTimeout(None, now + timedelta(days=9)))
        self.bot.long_timeouts.set((1, 47), LongTimeout(None, now, left=True))
        self.bot.long_timeouts.set((2, 48), LongTimeout(None, now + timedelta(days=9)))
        action = self.listing([later, soon, ended, free, forever])

        embed = await self.list_timeouts(action)

        self.assertEqual(embed.title, "Timed-out members (3)")
        lines = embed.description.splitlines()
        self.assertEqual([line.split(">")[0] for line in lines], ["<@42", "<@43", "<@46"])
        self.assertIn(f"<t:{int(soon.timed_out_until.timestamp())}:R>", lines[0])
        self.assertTrue(lines[2].endswith("permanent"))
        self.assertIn("<@47>", embed.fields[0].value)
        self.assertIsNone(embed.footer.text)

    async def test_no_timeouts_and_partial_member_list(self):
        action = self.listing([timed_member(42)])
        self.assertEqual(await self.list_timeouts(action), None)
        self.assertEqual(answer_text(self, action), "No one is timed out.")

        action = self.listing([timed_member(42, until=datetime.now(UTC) + timedelta(hours=1))])
        action.guild.chunked = False
        embed = await self.list_timeouts(action)
        self.assertIn("Server Members Intent", embed.footer.text)

    def test_long_lists_are_cut_short(self):
        text = bot_module.fit_lines([f"line {i}" for i in range(100)], 60)
        self.assertLessEqual(len(text), 60)
        self.assertTrue(text.endswith("more"))

    async def test_refusals(self):
        target = timed_member()
        cases = [
            (mod_interaction(), "soon", "not a duration"),
            (mod_interaction(top_role=1), "1d", "Your highest role"),
            (mod_interaction(user_id=42), "1d", "yourself"),
        ]
        for action, duration, expected in cases:
            self.assertIn(expected, await self.call("timeout", action, target, duration, None))
        # The owner outranks everyone, but the bot's role must still be higher.
        target.top_role = 20
        action = mod_interaction(user_id=1, top_role=0)
        self.assertIn("My highest role", await self.call("timeout", action, target, "1d", None))
        target.guild_permissions.administrator = True
        answer = await self.call("timeout", mod_interaction(), target, "1d", None)
        self.assertIn("administrators", answer)
        target.timeout.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()


def edited(content, message_id=10, channel_id=2, attachments=(), edited_at=None, author_bot=False):
    """A server message as Discord sends it after an edit."""
    if edited_at is None:
        edited_at = datetime.now(UTC)
    return SimpleNamespace(
        id=message_id,
        guild=SimpleNamespace(id=1),
        channel=SimpleNamespace(id=channel_id),
        author=SimpleNamespace(id=42, bot=author_bot),
        content=content,
        attachments=list(attachments),
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        edited_at=edited_at,
        jump_url=f"https://discord.com/channels/1/{channel_id}/{message_id}",
    )


def file(attachment_id, filename):
    return SimpleNamespace(
        id=attachment_id, filename=filename, url=f"https://example.com/{filename}"
    )


class EditLogTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.sent = []

        async def send(**kwargs):
            self.sent.append(
                {
                    "embed": kwargs["embed"],
                    "text": kwargs["file"].fp.read().decode("utf-8"),
                    "filename": kwargs["file"].filename,
                    "mentions": kwargs["allowed_mentions"].to_dict(),
                }
            )

        self.bot, self.channel = make_bot(self, send)

    async def asyncTearDown(self):
        await self.bot.close()

    def fields(self, index=0):
        return {field.name: field.value for field in self.sent[index]["embed"].fields}

    async def edit(self, before, after):
        await self.bot.on_raw_message_edit(SimpleNamespace(cached_message=before, message=after))

    async def test_cached_edit_shows_before_and_after_without_pings(self):
        await self.edit(edited("hello @everyone", edited_at=None), edited("goodbye"))
        self.assertEqual(len(self.sent), 1)
        embed = self.sent[0]["embed"]
        self.assertEqual(embed.title, "Message edited")
        self.assertIn("https://discord.com/channels/1/2/10", embed.description)
        fields = self.fields()
        self.assertEqual(fields["Before"], "hello @everyone")
        self.assertEqual(fields["After"], "goodbye")
        self.assertIn("`42`", fields["Author"])
        self.assertEqual(self.sent[0]["mentions"]["parse"], [])
        self.assertEqual(self.sent[0]["filename"], "edited-10.txt")
        self.assertIn("Before:\nhello @everyone", self.sent[0]["text"])
        self.assertIn("After:\ngoodbye", self.sent[0]["text"])

    async def test_long_edit_fits_embed_and_transcript_keeps_full_text(self):
        long = "😀" * 4000
        await self.edit(edited(long), edited(long + "!"))
        self.assertLessEqual(len(self.sent[0]["embed"]), 6000)
        self.assertIn(long + "!", self.sent[0]["text"])

    async def test_removed_attachment_is_listed(self):
        before = edited("look", attachments=[file(1, "a.png"), file(2, "b.png")])
        await self.edit(before, edited("look", attachments=[file(1, "a.png")]))
        self.assertEqual(self.fields()["Removed attachments"], "b.png")
        self.assertIn("b.png: https://example.com/b.png", self.sent[0]["text"])

    async def test_uncached_fresh_edit_is_logged_without_old_text(self):
        await self.edit(None, edited("new text"))
        self.assertIn("not in my cache", self.fields()["Before"])
        self.assertIn("not in the bot's cache", self.sent[0]["text"])

    async def test_updates_that_are_not_edits_are_ignored(self):
        # A link preview loading on a cached message: same text and files.
        await self.edit(edited("https://example.com"), edited("https://example.com"))
        # Uncached and never edited, or edited long ago (e.g. a pin).
        await self.edit(None, SimpleNamespace(**{**vars(edited("x")), "edited_at": None}))
        await self.edit(None, edited("x", edited_at=datetime.now(UTC) - timedelta(hours=1)))
        self.assertEqual(self.sent, [])

    async def test_bots_dms_log_channel_and_unset_servers_are_ignored(self):
        await self.edit(edited("a"), edited("b", author_bot=True))
        await self.edit(edited("a", channel_id=999), edited("b", channel_id=999))
        await self.edit(edited("a"), SimpleNamespace(**{**vars(edited("b")), "guild": None}))
        self.bot.store.channels = {}
        await self.edit(edited("a"), edited("b"))
        self.assertEqual(self.sent, [])

    async def test_send_failure_is_reported_without_message_text(self):
        response = SimpleNamespace(status=403, reason="Forbidden")
        self.channel.send = AsyncMock(side_effect=discord.Forbidden(response, "Denied"))
        with self.assertLogs("bot", level="ERROR") as captured:
            await self.edit(edited("secret before"), edited("secret after"))
        self.assertIn("Could not log edit", captured.output[0])
        self.assertNotIn("secret", captured.output[0])


JOIN_CHANNEL, LEAVE_CHANNEL = 700, 701


def joined_member(member_id=42, account_age=timedelta(days=400), is_bot=False, roles=()):
    target = MagicMock(spec=discord.Member)
    target.id = member_id
    target.bot = is_bot
    target.guild = SimpleNamespace(id=1, member_count=120)
    target.created_at = datetime.now(UTC) - account_age
    target.joined_at = datetime.now(UTC) - timedelta(days=3)
    target.display_avatar = SimpleNamespace(url="https://cdn.example/avatar.png")
    default = SimpleNamespace(mention="@everyone", is_default=lambda: True)
    target.roles = [default, *roles]
    target.__str__.return_value = "newbie"
    return target


def role(role_id):
    return SimpleNamespace(mention=f"<@&{role_id}>", is_default=lambda: False)


class MemberLogStoreTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "data" / "member_logs.json"

    def test_saves_and_reloads_join_and_leave_channels(self):
        store = MemberLogStore(self.path)
        store.set(1, "join", 100)
        store.set(1, "leave", 101)
        store.set(2, "leave", 200)
        self.assertEqual(
            MemberLogStore(self.path).channels, {1: {"join": 100, "leave": 101}, 2: {"leave": 200}}
        )
        store.set(1, "join", None)
        store.set(2, "leave", None)
        self.assertEqual(MemberLogStore(self.path).channels, {1: {"leave": 101}})

    def test_unreadable_file_is_reported(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text("[1, 2]")
        with self.assertRaises(ValueError):
            MemberLogStore(self.path)


class MemberLogTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.bot, _ = make_bot(self, AsyncMock(), scam_images_dir=Path("/nonexistent"))
        self.join = text_channel(AsyncMock(), channel_id=JOIN_CHANNEL)
        self.leave = text_channel(AsyncMock(), channel_id=LEAVE_CHANNEL)
        channels = {JOIN_CHANNEL: self.join, LEAVE_CHANNEL: self.leave}
        self.bot.get_channel = MagicMock(side_effect=channels.get)
        self.bot.get_guild = MagicMock(return_value=SimpleNamespace(id=1, member_count=119))
        self.bot.member_logs.set(1, "join", JOIN_CHANNEL)
        self.bot.member_logs.set(1, "leave", LEAVE_CHANNEL)

    async def asyncTearDown(self):
        await self.bot.close()

    def fields(self, embed):
        return {f.name: f.value for f in embed.fields}

    def test_bot_asks_for_the_members_intent(self):
        self.assertTrue(self.bot.intents.members)
        bot = ModeratorBot(
            Settings("unused", data_dir=self.bot.settings.data_dir), member_events=False
        )
        self.assertFalse(bot.intents.members)

    async def test_join_is_posted_in_the_join_channel_without_pings(self):
        await self.bot.on_member_join(joined_member())
        self.leave.send.assert_not_awaited()
        kwargs = self.join.send.await_args.kwargs
        self.assertEqual(kwargs["allowed_mentions"].to_dict(), {"parse": []})
        embed = kwargs["embed"]
        self.assertEqual(embed.title, "Member joined")
        self.assertIn("<@42> newbie (`42`)", embed.description)
        self.assertEqual(embed.thumbnail.url, "https://cdn.example/avatar.png")
        fields = self.fields(embed)
        self.assertNotIn("New account", fields["Account created"])
        self.assertEqual(fields["Members"], "120")

    async def test_new_accounts_and_bots_are_pointed_out(self):
        await self.bot.on_member_join(joined_member(account_age=timedelta(hours=2)))
        embed = self.join.send.await_args.kwargs["embed"]
        self.assertIn("New account", self.fields(embed)["Account created"])
        await self.bot.on_member_join(joined_member(is_bot=True))
        self.assertEqual(self.join.send.await_args.kwargs["embed"].title, "Bot added")

    async def test_leave_shows_join_date_and_roles_when_known(self):
        target = joined_member(roles=[role(5), role(6)])
        await self.bot.on_raw_member_remove(SimpleNamespace(guild_id=1, user=target))
        self.join.send.assert_not_awaited()
        embed = self.leave.send.await_args.kwargs["embed"]
        self.assertEqual(embed.title, "Member left")
        fields = self.fields(embed)
        self.assertIn("<t:", fields["Joined"])
        self.assertEqual(fields["Roles"], "<@&6> <@&5>")  # highest first
        self.assertEqual(fields["Members"], "119")

    async def test_leave_of_uncached_user_is_still_posted(self):
        user = MagicMock(spec=discord.User)
        user.id, user.bot = 7, False
        user.display_avatar = SimpleNamespace(url="https://cdn.example/u.png")
        user.__str__.return_value = "someone"
        await self.bot.on_raw_member_remove(SimpleNamespace(guild_id=1, user=user))
        embed = self.leave.send.await_args.kwargs["embed"]
        self.assertIn("<@7> someone", embed.description)
        self.assertEqual(set(self.fields(embed)), {"Members"})

    async def test_unset_events_and_other_servers_post_nothing(self):
        self.bot.member_logs.set(1, "leave", None)
        await self.bot.on_raw_member_remove(SimpleNamespace(guild_id=1, user=joined_member()))
        other = joined_member()
        other.guild = SimpleNamespace(id=2, member_count=5)
        await self.bot.on_member_join(other)
        self.join.send.assert_not_awaited()
        self.leave.send.assert_not_awaited()

    async def test_send_failure_is_reported_without_crashing(self):
        response = SimpleNamespace(status=403, reason="Forbidden")
        self.join.send.side_effect = discord.Forbidden(response, "Denied")
        with self.assertLogs("bot", level="ERROR") as captured:
            await self.bot.on_member_join(joined_member())
        self.assertIn("member log", captured.output[0])

    async def test_rejoining_member_gets_their_long_timeout_back(self):
        now = datetime.now(UTC)
        self.bot.long_timeouts.set(
            (1, 42), LongTimeout(None, now - timedelta(hours=1), "spam", left=True)
        )
        target = timed_member(until=None)
        target.created_at = now - timedelta(days=400)
        target.display_avatar = SimpleNamespace(url="https://cdn.example/avatar.png")
        target.guild = SimpleNamespace(id=1, owner_id=1, member_count=3)
        await self.bot.on_member_join(target)
        target.timeout.assert_awaited_once()
        entry = LongTimeoutStore(self.bot.long_timeouts.path).entries[1, 42]
        self.assertFalse(entry.left)
        self.join.send.assert_awaited_once()


class MemberLogCommandTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.bot, _ = make_bot(self, AsyncMock())
        self.channel = text_channel(AsyncMock(), channel_id=JOIN_CHANNEL)
        self.channel.permissions_for.return_value = SimpleNamespace(
            view_channel=True, send_messages=True, embed_links=True
        )
        self.bot.get_channel = MagicMock(
            side_effect=lambda cid: self.channel if cid == JOIN_CHANNEL else None
        )
        self.commands = self.bot.tree.get_command("memberlog")

    async def asyncTearDown(self):
        await self.bot.close()

    def answer(self, action):
        return answer_text(self, action)

    def saved(self):
        return MemberLogStore(self.bot.member_logs.path).channels

    async def run_command(self, name, action, *args):
        await self.commands.get_command(name).callback(self.commands, action, *args)

    def choice(self, value):
        return next(c for c in bot_module.MEMBER_LOG_CHOICES if c.value == value)

    def test_command_options(self):
        data = self.commands.to_dict(self.bot.tree)
        self.assertEqual(int(data["default_member_permissions"]), 32)  # Manage Server
        self.assertFalse(data["dm_permission"])
        subcommands = {c["name"]: c for c in data["options"]}
        self.assertEqual(set(subcommands), {"set", "show", "off"})
        options = subcommands["set"]["options"]
        self.assertEqual([o["name"] for o in options], ["event", "channel"])
        self.assertEqual([c["value"] for c in options[0]["choices"]], ["join", "leave", "both"])
        self.assertFalse(subcommands["off"]["options"][0].get("required", False))

    async def test_set_join_and_leave_separately_or_together(self):
        action = interaction()
        await self.run_command("set", action, self.choice("join"), self.channel)
        self.assertIn("Joins will be posted in <#700>", self.answer(action))
        self.channel.send.assert_awaited_once()
        self.assertEqual(self.saved(), {1: {"join": JOIN_CHANNEL}})

        action = interaction()
        await self.run_command("set", action, self.choice("both"), self.channel)
        self.assertEqual(self.saved(), {1: {"join": JOIN_CHANNEL, "leave": JOIN_CHANNEL}})

    async def test_set_refuses_channel_without_permissions(self):
        self.channel.permissions_for.return_value = SimpleNamespace(
            view_channel=True, send_messages=True, embed_links=False
        )
        action = interaction()
        await self.run_command("set", action, self.choice("join"), self.channel)
        self.assertIn("embed_links", self.answer(action))
        self.channel.send.assert_not_awaited()
        self.assertEqual(self.saved(), {})

    async def test_set_reports_failed_test_post(self):
        response = SimpleNamespace(status=403, reason="Forbidden")
        self.channel.send = AsyncMock(side_effect=discord.Forbidden(response, "Denied"))
        action = interaction()
        await self.run_command("set", action, self.choice("leave"), self.channel)
        self.assertIn("HTTP 403", self.answer(action))
        self.assertEqual(self.saved(), {})

    async def test_set_explains_missing_intent(self):
        self.bot._connection._intents.members = False
        action = interaction()
        await self.run_command("set", action, self.choice("join"), self.channel)
        self.assertIn("Server Members Intent", self.answer(action))
        self.assertEqual(self.saved(), {1: {"join": JOIN_CHANNEL}})  # works after a restart

    async def test_show_and_off(self):
        action = interaction()
        await self.run_command("show", action)
        self.assertIn("/memberlog set", self.answer(action))

        self.bot.member_logs.set(1, "join", JOIN_CHANNEL)
        self.bot.member_logs.set(1, "leave", 555)
        action = interaction()
        await self.run_command("show", action)
        text = self.answer(action)
        self.assertIn("Joins: <#700>", text)
        self.assertIn("`555` is gone", text)

        action = interaction()
        await self.run_command("off", action, self.choice("leave"))
        self.assertIn("Leaves are no longer posted", self.answer(action))
        self.assertEqual(self.saved(), {1: {"join": JOIN_CHANNEL}})

        action = interaction()
        await self.run_command("off", action, None)
        self.assertEqual(self.saved(), {})

        action = interaction()
        await self.run_command("off", action, None)
        self.assertIn("already", self.answer(action))


class StartupTests(unittest.TestCase):
    def test_starts_without_member_logs_when_members_intent_is_off(self):
        intents = []

        def run(client, token, **kwargs):
            intents.append(client.intents.members)
            if client.intents.members:
                raise discord.PrivilegedIntentsRequired(None)

        with (
            tempfile.TemporaryDirectory() as folder,
            patch.dict("os.environ", {"DISCORD_TOKEN": "secret", "DATA_DIR": folder}),
            patch.object(bot_module, "load_dotenv"),
            patch("logging.basicConfig"),
            patch.object(ModeratorBot, "run", run),
            self.assertLogs("bot", level="WARNING") as captured,
        ):
            bot_module.main()
        self.assertEqual(intents, [True, False])
        self.assertIn("Server Members Intent", captured.output[0])

    def test_still_stops_when_message_content_intent_is_off(self):
        def run(client, token, **kwargs):
            raise discord.PrivilegedIntentsRequired(None)

        with (
            tempfile.TemporaryDirectory() as folder,
            patch.dict("os.environ", {"DISCORD_TOKEN": "secret", "DATA_DIR": folder}),
            patch.object(bot_module, "load_dotenv"),
            patch("logging.basicConfig"),
            patch.object(ModeratorBot, "run", run),
            self.assertLogs("bot", level="WARNING"),
            self.assertRaises(SystemExit),
        ):
            bot_module.main()


class Named(SimpleNamespace):
    def __str__(self):
        return self.name


def guild(guild_id=5, *, owner_id=100, manage_guild=False, view_audit_log=False):
    return Named(
        id=guild_id,
        name=f"Server {guild_id}",
        owner_id=owner_id,
        member_count=12,
        me=SimpleNamespace(
            guild_permissions=SimpleNamespace(
                manage_guild=manage_guild, view_audit_log=view_audit_log
            ),
            joined_at=datetime(2026, 1, 1, tzinfo=UTC),
        ),
        integrations=AsyncMock(return_value=[]),
        audit_logs=MagicMock(),
        leave=AsyncMock(),
    )


def user(user_id, name="someone"):
    return Named(id=user_id, name=name)


class ServerStoreTests(unittest.TestCase):
    def test_saves_and_loads_servers(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "servers.json"
            store = ServerStore(path)
            self.assertTrue(store.first_run)
            store.set(5, ServerAccess(True, "added by the creator", 7, "creator"))
            store.set(6, ServerAccess(False, "waiting for the creator"))
            loaded = ServerStore(path)
            self.assertFalse(loaded.first_run)
            self.assertTrue(loaded.allowed(5))
            self.assertFalse(loaded.allowed(6))
            self.assertFalse(loaded.allowed(None))
            self.assertEqual(loaded.servers[5].added_by_name, "creator")
            loaded.set(5, None)
            self.assertEqual(set(ServerStore(path).servers), {6})

    def test_broken_file_stops_startup(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "servers.json"
            path.write_text("[1]", "utf-8")
            with self.assertRaises(ValueError):
                ServerStore(path)


class CreatorOnlyTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.bot, _ = make_bot(self, AsyncMock())
        self.bot.tell_owners = AsyncMock()
        self.bot._connection.application_id = 900
        self.bot._connection.user = SimpleNamespace(id=900)

    async def asyncTearDown(self):
        await self.bot.close()

    def told(self):
        return " ".join(c.args[0] for c in self.bot.tell_owners.await_args_list)

    async def test_works_where_the_creator_added_it(self):
        server = guild(manage_guild=True)
        server.integrations.return_value = [
            MagicMock(
                spec=discord.BotIntegration,
                application=SimpleNamespace(id=900),
                user=user(CREATOR, "creator"),
            )
        ]
        await self.bot.check_server(server)
        self.assertTrue(self.bot.is_allowed(5))
        access = ServerStore(self.bot.servers.path).servers[5]
        self.assertEqual((access.added_by, access.added_by_name), (CREATOR, "creator"))
        server.leave.assert_not_awaited()

    async def test_leaves_a_server_someone_else_added_it_to(self):
        server = guild(view_audit_log=True)
        entries = [
            SimpleNamespace(target=SimpleNamespace(id=1234), user=user(1)),
            SimpleNamespace(target=SimpleNamespace(id=900), user=user(55, "stranger")),
        ]

        async def audit_logs(**kwargs):
            self.assertEqual(kwargs["action"], discord.AuditLogAction.bot_add)
            for entry in entries:
                yield entry

        server.audit_logs = audit_logs
        with self.assertLogs("bot", level="WARNING"):
            await self.bot.check_server(server)
        server.leave.assert_awaited_once()
        self.assertFalse(self.bot.is_allowed(5))
        self.assertNotIn(5, self.bot.servers.servers)
        self.assertIn("stranger (`55`)", self.told())

    async def test_works_in_the_creators_own_server(self):
        await self.bot.check_server(guild(owner_id=CREATOR))
        self.assertTrue(self.bot.is_allowed(5))

    async def test_waits_for_the_creator_when_the_adder_is_unknown(self):
        server = guild()
        with self.assertLogs("bot", level="WARNING"):
            await self.bot.check_server(server)
            await self.bot.check_server(server)  # e.g. after a restart
        server.leave.assert_not_awaited()
        self.assertFalse(self.bot.is_allowed(5))
        self.assertEqual(self.bot.tell_owners.await_count, 1)  # told only once
        self.assertIn("/servers allow", self.told())

        message = post(member(), guild_id=5)
        message.guild.id = 5
        self.bot.enforce_long_timeout = AsyncMock()
        await self.bot.on_message(message)
        self.bot.enforce_long_timeout.assert_not_awaited()

    async def test_servers_it_was_already_in_keep_working(self):
        self.bot.servers = ServerStore(self.bot.servers.path.with_name("new.json"))
        await self.bot.check_server(guild(), first_run=True)
        self.assertTrue(self.bot.is_allowed(5))
        self.bot.tell_owners.assert_not_awaited()

    async def test_check_servers_saves_the_file_even_with_no_servers(self):
        self.bot.servers = ServerStore(self.bot.servers.path.with_name("new.json"))
        with patch.object(type(self.bot), "guilds", new_callable=PropertyMock) as guilds:
            guilds.return_value = []
            with self.assertLogs("bot", level="INFO"):
                await self.bot.check_servers()
        self.assertTrue(self.bot.servers.path.exists())
        self.assertFalse(ServerStore(self.bot.servers.path).first_run)

    async def test_removal_forgets_the_server(self):
        with self.assertLogs("bot", level="INFO"):
            await self.bot.on_guild_remove(SimpleNamespace(id=1))
        self.assertFalse(self.bot.is_allowed(1))

    async def test_server_commands_are_refused_where_not_allowed(self):
        action = interaction(guild_id=5)
        action.type = discord.InteractionType.application_command
        action.client = self.bot
        self.assertFalse(await self.bot.tree.interaction_check(action))
        self.assertIn("not allowed", answer_text(self, action))
        allowed = interaction(guild_id=1)
        allowed.client = self.bot
        self.assertTrue(await self.bot.tree.interaction_check(allowed))


class CreatorCommandTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.bot, _ = make_bot(self, AsyncMock())
        self.servers = self.bot.tree.get_command("servers")
        self.guilds = [guild(1), guild(5)]
        patcher = patch.object(type(self.bot), "guilds", new_callable=PropertyMock)
        patcher.start().return_value = self.guilds
        self.addCleanup(patcher.stop)
        self.bot.get_guild = lambda gid: next((g for g in self.guilds if g.id == gid), None)

    async def asyncTearDown(self):
        await self.bot.close()

    def dm(self, user_id=CREATOR):
        action = interaction()
        action.guild, action.guild_id = None, None
        action.user = SimpleNamespace(id=user_id)
        action.client = self.bot
        return action

    async def run_command(self, name, action, *args):
        await self.servers.get_command(name).callback(self.servers, action, *args)

    def test_commands_are_only_in_direct_messages(self):
        for command in (self.servers, self.bot.tree.get_command("ocrquota")):
            data = command.to_dict(self.bot.tree)
            self.assertEqual(data["contexts"], [1])  # the bot's DMs
            self.assertEqual(data["integration_types"], [0])
        names = {c["name"] for c in self.servers.to_dict(self.bot.tree)["options"]}
        self.assertEqual(names, {"list", "allow", "leave"})

    async def test_only_the_creator_may_use_them(self):
        action = self.dm(user_id=55)
        self.assertFalse(await self.servers.interaction_check(action))
        self.assertIn("Only my creator", answer_text(self, action))
        self.assertTrue(await self.servers.interaction_check(self.dm()))

        action = self.dm(user_id=55)
        await self.bot.tree.get_command("ocrquota").callback(action)
        self.assertIn("Only my creator", answer_text(self, action))
        self.assertEqual(await bot_module.server_choices(self.dm(user_id=55), ""), [])

    async def test_list_shows_who_added_it_and_status(self):
        self.bot.bot_public = True
        self.bot.servers.set(5, ServerAccess(False, "waiting for the creator"))
        action = self.dm()
        await self.run_command("list", action)
        text = answer_text(self, action)
        self.assertIn("2 server(s)", text)
        self.assertIn("Public Bot is **on**", text)
        self.assertIn("**Server 1** (`1`) · 12 members", text)
        self.assertIn(f"Added by <@{CREATOR}>", text)
        self.assertIn("working (added by the creator)", text)
        self.assertIn("unknown (give me View Audit Log", text)
        self.assertIn("**doing nothing**", text)
        self.assertIn("Owner <@100>", text)

    async def test_server_choices_match_name_or_id(self):
        choices = await bot_module.server_choices(self.dm(), "server 5")
        self.assertEqual([c.value for c in choices], ["5"])

    async def test_allow_and_leave(self):
        self.bot.servers.set(5, ServerAccess(False, "waiting for the creator"))
        action = self.dm()
        with self.assertLogs("bot", level="INFO"):
            await self.run_command("allow", action, "5")
        self.assertIn("I now work in", answer_text(self, action))
        self.assertTrue(ServerStore(self.bot.servers.path).allowed(5))

        action = self.dm()
        with self.assertLogs("bot", level="INFO"):
            await self.run_command("leave", action, "5")
        self.guilds[1].leave.assert_awaited_once()
        self.assertIn("I left", answer_text(self, action))
        self.assertNotIn(5, ServerStore(self.bot.servers.path).servers)

        action = self.dm()
        await self.run_command("allow", action, "999")
        self.assertIn("not in that server", answer_text(self, action))

    async def test_ocr_quota(self):
        action = self.dm()
        await self.bot.tree.get_command("ocrquota").callback(action)
        self.assertIn("GOOGLE_VISION_API_KEY", answer_text(self, action))

        reader = scam_filter.GoogleVisionReader("key", None, 1000)
        self.addAsyncCleanup(reader.close)
        for _ in range(4):
            reader.usage.add()
        text = bot_module.ocr_quota_text(reader)
        self.assertIn("4 of 1,000 images read, **996 left**", text)
        self.assertIn("resets <t:", text)
        reader.usage.limit = 4
        self.assertIn("limit is reached", bot_module.ocr_quota_text(reader))
        reader.usage.limit = 0
        self.assertIn("no monthly limit", bot_module.ocr_quota_text(reader))


FORUM, POST = 500, 600


def forum_channel():
    forum = MagicMock(spec=discord.ForumChannel)
    forum.id = FORUM
    forum.name = "help"
    tags = {1: "bug", 2: "solved"}
    forum.get_tag = lambda tag_id: SimpleNamespace(name=tags[tag_id]) if tag_id in tags else None
    return forum


def post_data(name="Crash on start", tags=(1,), archived=False):
    return {
        "id": str(POST),
        "guild_id": "1",
        "parent_id": str(FORUM),
        "owner_id": "42",
        "name": name,
        "type": 11,
        "message_count": 1,
        "member_count": 1,
        "applied_tags": [str(tag) for tag in tags],
        "thread_metadata": {
            "archived": archived,
            "auto_archive_duration": 1440,
            "archive_timestamp": "2026-01-01T00:00:00+00:00",
        },
    }


class ForumLogTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.sent = []

        async def send(**kwargs):
            file = kwargs.get("file")
            self.sent.append(
                {
                    "embed": kwargs["embed"],
                    "text": file.fp.read().decode("utf-8") if file else None,
                    "mentions": kwargs["allowed_mentions"].to_dict(),
                }
            )

        self.bot, self.log = make_bot(self, send)
        self.forum = forum_channel()
        self.guild = SimpleNamespace(
            id=1, get_channel=lambda cid: self.forum if cid == FORUM else None
        )
        self.threads = {}
        channels = {999: self.log, FORUM: self.forum}
        self.bot.get_channel = MagicMock(
            side_effect=lambda cid: self.threads.get(cid) or channels.get(cid)
        )
        self.bot.get_guild = MagicMock(return_value=self.guild)

    async def asyncTearDown(self):
        await self.bot.close()

    def thread(self, **data):
        return discord.Thread(guild=self.guild, state=self.bot._connection, data=post_data(**data))

    def fields(self, index=0):
        return {field.name: field.value for field in self.sent[index]["embed"].fields}

    async def test_post_and_comment_edits_and_deletes_are_named(self):
        self.threads[POST] = self.thread()
        await self.bot.on_raw_message_edit(
            SimpleNamespace(
                cached_message=edited("old", message_id=POST, channel_id=POST),
                message=edited("new", message_id=POST, channel_id=POST),
            )
        )
        await self.bot.on_raw_message_edit(
            SimpleNamespace(
                cached_message=edited("old", message_id=601, channel_id=POST),
                message=edited("new", message_id=601, channel_id=POST),
            )
        )
        for message_id in (POST, 601):
            await self.bot.on_raw_message_delete(
                SimpleNamespace(
                    guild_id=1, channel_id=POST, message_id=message_id, cached_message=None
                )
            )
        titles = [item["embed"].title for item in self.sent]
        self.assertEqual(
            titles,
            [
                "Forum post edited",
                "Forum comment edited",
                "Forum post deleted",
                "Forum comment deleted",
            ],
        )
        self.assertIn(f"in forum <#{FORUM}>", self.fields()["Channel"])

    async def test_deleted_post_logs_title_tags_and_cached_messages(self):
        thread = self.thread()
        starter = SimpleNamespace(**vars(message(POST, "It crashes @everyone")), channel=thread)
        comment = SimpleNamespace(**vars(message(601, "Same here")), channel=thread)
        elsewhere = SimpleNamespace(**vars(message(700, "Other")), channel=SimpleNamespace(id=2))
        payload = SimpleNamespace(
            guild_id=1, parent_id=FORUM, thread_id=POST, thread=thread, thread_type=None
        )
        with patch.object(
            ModeratorBot,
            "cached_messages",
            new_callable=PropertyMock,
            return_value=[starter, comment, elsewhere],
        ):
            await self.bot.on_raw_thread_delete(payload)
        self.assertEqual(len(self.sent), 1)
        embed = self.sent[0]["embed"]
        self.assertEqual(embed.title, "Forum post deleted")
        self.assertEqual(embed.description, "Crash on start")
        fields = self.fields()
        self.assertEqual(fields["Tags"], "bug")
        self.assertEqual(fields["Opening message"], "It crashes @everyone")
        self.assertEqual(fields["Comments in my cache"], "1")
        self.assertIn("`42`", fields["Author"])
        self.assertEqual(self.sent[0]["mentions"]["parse"], [])
        text = self.sent[0]["text"]
        self.assertIn("Title: Crash on start", text)
        self.assertIn("Same here", text)
        self.assertNotIn("Other", text)

    async def test_uncached_post_and_other_threads(self):
        payload = SimpleNamespace(guild_id=1, parent_id=FORUM, thread_id=POST, thread=None)
        with patch.object(
            ModeratorBot, "cached_messages", new_callable=PropertyMock, return_value=[]
        ):
            await self.bot.on_raw_thread_delete(payload)
            # A thread in a text channel, and a post in a server the bot does not work in.
            await self.bot.on_raw_thread_delete(
                SimpleNamespace(guild_id=1, parent_id=2, thread_id=POST, thread=None)
            )
            await self.bot.on_raw_thread_delete(
                SimpleNamespace(guild_id=3, parent_id=FORUM, thread_id=POST, thread=None)
            )
        self.assertEqual(len(self.sent), 1)
        self.assertIn("unavailable", self.sent[0]["embed"].description)
        self.assertIn("not in my cache", self.fields()["Opening message"])

    async def test_title_and_tag_changes_are_logged(self):
        before, after = self.thread(), self.thread(name="Crash on launch", tags=(1, 2))
        await self.bot.on_thread_update(before, after)
        fields = self.fields()
        self.assertEqual(self.sent[0]["embed"].title, "Forum post edited")
        self.assertEqual(fields["Title before"], "Crash on start")
        self.assertEqual(fields["Title after"], "Crash on launch")
        self.assertEqual(fields["Tags before"], "bug")
        self.assertEqual(fields["Tags after"], "bug, solved")
        self.assertIn(f"/1/{POST}", self.sent[0]["embed"].description)

    async def test_other_updates_are_ignored(self):
        # Archiving, locking and the like do not change the title or tags.
        await self.bot.on_thread_update(self.thread(), self.thread(archived=True))
        self.bot.servers.set(1, ServerAccess(False, "not allowed", None))
        await self.bot.on_thread_update(self.thread(), self.thread(name="Other"))
        self.assertEqual(self.sent, [])

    async def test_archived_post_renamed_while_reopened(self):
        # Archiving drops the post from discord.py's cache; the bot remembers it.
        await self.bot.on_thread_update(self.thread(), self.thread(archived=True))
        payload = SimpleNamespace(
            guild_id=1, thread_id=POST, thread=None, data=post_data(name="Fixed")
        )
        await self.bot.on_raw_thread_update(payload)
        self.assertEqual(self.fields()["Title after"], "Fixed")
        self.assertNotIn(POST, self.bot.archived_posts)
        # A post archived before the bot started has nothing to compare with.
        await self.bot.on_raw_thread_update(payload)
        self.assertEqual(len(self.sent), 1)


class BlockedWordStoreTests(unittest.TestCase):
    def test_saves_reloads_and_forgets(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "blocked_words.json"
        store = BlockedWordStore(path)
        self.assertEqual(store.words, {})
        store.set(1, ["scam", "free nitro"])
        store.set(2, ["hack*"])
        loaded = BlockedWordStore(path)
        self.assertEqual(loaded.words, {1: ["scam", "free nitro"], 2: ["hack*"]})
        self.assertEqual(loaded.lists[1].find(["s c a m"]).word, "scam")
        loaded.set(2, [])
        self.assertEqual(BlockedWordStore(path).words, {1: ["scam", "free nitro"]})
        self.assertNotIn(2, loaded.lists)

    def test_unreadable_file_is_reported(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "blocked_words.json"
        path.write_text("[1, 2]", "utf-8")
        with self.assertRaises(ValueError):
            BlockedWordStore(path)


def channel_with_bulk_delete(channel_id=2):
    return SimpleNamespace(id=channel_id, delete_messages=AsyncMock())


class BlockedWordBotTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.sent = []

        async def send(**kwargs):
            self.sent.append(
                {"embed": kwargs["embed"], "text": kwargs["file"].fp.read().decode("utf-8")}
            )

        self.bot, _ = make_bot(self, send, scam_images_dir=Path("/nonexistent"))
        self.bot.blocked_words.set(1, ["scam.com", "free nitro"])

    async def asyncTearDown(self):
        await self.bot.close()

    async def test_message_with_a_blocked_word_is_deleted_and_logged(self):
        author = member()
        message = post(author, content="get FREE N1TRO here")
        await self.bot.on_message(message)
        message.delete.assert_awaited_once()
        author.timeout.assert_not_awaited()  # deleted only
        embed = self.sent[0]["embed"]
        self.assertEqual(embed.title, "Blocked word removed")
        self.assertIn('Blocked word: "free nitro"', embed.description)
        self.assertIn("Deleted only", str(embed.fields))
        self.assertIn("blocked word filter", self.sent[0]["text"])

    async def test_word_spelled_across_messages_deletes_every_piece(self):
        author = member()
        channel = channel_with_bulk_delete()
        hello = post(author, 9, content="hello")
        hello.channel = channel
        await self.bot.on_message(hello)
        pieces = []
        for i, text in enumerate(["s", "c", "A", "M", "dot", "com"]):
            piece = post(author, 10 + i, content=text)
            piece.channel = channel
            pieces.append(piece)
            await self.bot.on_message(piece)
            if i < 5:
                channel.delete_messages.assert_not_awaited()
        channel.delete_messages.assert_awaited_once()
        self.assertEqual(channel.delete_messages.await_args.args[0], pieces)
        self.assertIn("spelled across 6 messages", self.sent[0]["embed"].description)
        self.assertIn("6/6", str(self.sent[0]["embed"].fields))

        # The deleted pieces are not matched again.
        more = post(author, 20, content="ok")
        more.channel = channel
        await self.bot.on_message(more)
        self.assertEqual(len(self.sent), 1)

    async def test_pieces_from_other_members_or_channels_do_not_join(self):
        await self.bot.on_message(post(member(42), 10, content="scam"))
        await self.bot.on_message(post(member(43), 11, content="dot"))
        message = post(member(42), 12, channel_id=3, content="com")
        await self.bot.on_message(message)
        message.delete.assert_not_awaited()
        self.assertEqual(self.sent, [])

    async def test_moderators_bots_log_channel_and_other_servers_are_skipped(self):
        messages = [
            post(member(moderator=True), content="scam.com"),
            post(member(bot=True), content="scam.com"),
            post(member(), content="scam.com", channel_id=999),
            post(member(), content="scam.com", guild_id=3),
        ]
        for message in messages:
            await self.bot.on_message(message)
            message.delete.assert_not_awaited()
        self.assertEqual(self.sent, [])

    async def test_works_without_a_log_channel(self):
        self.bot.store.channels = {}
        message = post(member(), content="scam.com")
        await self.bot.on_message(message)
        message.delete.assert_awaited_once()
        self.assertEqual(self.sent, [])

    async def test_editing_a_word_in_is_caught(self):
        before = post(member(), content="hello")
        after = post(member(), content="hello free nitro")
        payload = SimpleNamespace(cached_message=before, message=after)
        with patch.object(self.bot, "log_edit", AsyncMock()):
            await self.bot.on_raw_message_edit(payload)
        after.delete.assert_awaited_once()
        self.assertIn("edited in", self.sent[0]["embed"].description)


class BlockWordCommandTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.bot, _ = make_bot(self, AsyncMock())
        self.commands = self.bot.tree.get_command("blockword")

    async def asyncTearDown(self):
        await self.bot.close()

    def answer(self, action):
        return answer_text(self, action)

    async def run_command(self, name, *args):
        action = interaction()
        await self.commands.get_command(name).callback(self.commands, action, *args)
        return self.answer(action)

    def test_only_server_managers_see_the_command(self):
        data = self.commands.to_dict(self.bot.tree)
        self.assertEqual(int(data["default_member_permissions"]), 32)  # Manage Server
        names = [option["name"] for option in data["options"]]
        self.assertEqual(sorted(names), ["add", "list", "remove"])

    async def test_add_list_and_remove(self):
        self.assertIn("No words are blocked", await self.run_command("list"))

        text = await self.run_command("add", "scam, Free  Nitro, sc*am, !!!, SCAM")
        self.assertIn("Blocked: `scam`, `Free Nitro`.", text)
        self.assertIn("Already blocked: `scam`", text)
        self.assertIn("start or end", text)
        self.assertIn("letters or digits", text)
        self.assertEqual(
            BlockedWordStore(self.bot.blocked_words.path).words, {1: ["scam", "Free Nitro"]}
        )
        self.assertIsNotNone(self.bot.blocked_words.lists[1].find(["s c a m"]))

        text = await self.run_command("add", "scam")
        self.assertIn("Already blocked", text)
        self.assertNotIn("Blocked:", text)

        text = await self.run_command("list")
        self.assertIn("Blocked words (2):", text)
        self.assertLess(text.index("`Free Nitro`"), text.index("`scam`"))

        action = SimpleNamespace(client=self.bot, guild_id=1)
        choices = await bot_module.blocked_word_choices(action, "nit")
        self.assertEqual([choice.value for choice in choices], ["Free Nitro"])

        self.assertIn(
            "No longer blocked: `Free Nitro`", await self.run_command("remove", "free nitro")
        )
        self.assertIn("is not blocked", await self.run_command("remove", "nope"))
        self.assertEqual(BlockedWordStore(self.bot.blocked_words.path).words, {1: ["scam"]})
        await self.run_command("remove", "scam")
        self.assertEqual(BlockedWordStore(self.bot.blocked_words.path).words, {})

    async def test_add_warns_about_missing_permission_and_log_channel(self):
        self.bot.store.channels = {}
        action = interaction()
        action.guild.me.guild_permissions.manage_messages = False
        await self.commands.get_command("add").callback(self.commands, action, "scam")
        text = self.answer(action)
        self.assertIn("Manage Messages permission", text)
        self.assertIn("/logchannel set", text)

    async def test_limit_and_list_length(self):
        words = [f"word{i}" for i in range(500)]
        self.bot.blocked_words.set(1, words)
        self.assertIn("at most 500", await self.run_command("add", "another"))
        text = await self.run_command("list")
        self.assertLessEqual(len(text), 2000)
        self.assertIn("more", text)


class LinkBlockStoreTests(unittest.TestCase):
    def test_saves_reloads_and_forgets(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "link_blocks.json"
        store = MemberBlockStore(path)
        self.assertEqual(store.users, {})
        store.set(1, 42, True)
        store.set(1, 43, True)
        store.set(2, 42, True)
        self.assertEqual(MemberBlockStore(path).users, {1: {42, 43}, 2: {42}})
        store.set(2, 42, False)
        store.set(1, 43, False)
        self.assertEqual(MemberBlockStore(path).users, {1: {42}})

    def test_unreadable_file_is_reported(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "link_blocks.json"
        path.write_text("[1, 2]", "utf-8")
        with self.assertRaises(ValueError):
            MemberBlockStore(path)


class LinkBlockBotTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.sent = []

        async def send(**kwargs):
            self.sent.append(
                {"embed": kwargs["embed"], "text": kwargs["file"].fp.read().decode("utf-8")}
            )

        self.bot, _ = make_bot(self, send, scam_images_dir=Path("/nonexistent"))
        self.bot.link_blocks.set(1, 42, True)

    async def asyncTearDown(self):
        await self.bot.close()

    async def test_link_from_blocked_member_is_deleted_and_logged(self):
        author = member()
        message = post(author, content="look https://example.com")
        await self.bot.on_message(message)
        message.delete.assert_awaited_once()
        author.timeout.assert_not_awaited()  # deleted only
        self.assertEqual(self.sent[0]["embed"].title, "Blocked link removed")
        self.assertIn("link block", self.sent[0]["text"])

    async def test_applies_to_chosen_moderators_and_bots(self):
        authors = (member(moderator=True), member(bot=True))
        for message_id, author in enumerate(authors, start=10):
            message = post(author, message_id, content="www.example.com")
            await self.bot.on_message(message)
            message.delete.assert_awaited_once()

    async def test_forwarded_link_is_deleted(self):
        message = post(member())
        message.message_snapshots = [SimpleNamespace(content="discord.gg/abc", attachments=[])]
        await self.bot.on_message(message)
        message.delete.assert_awaited_once()

    async def test_other_messages_members_channels_and_servers_are_kept(self):
        messages = [
            post(member(), content="hello, e.g. main.py"),
            post(member(), attachments=[attachment(b"not an image", "notes.txt")]),
            post(member(43), content="https://example.com"),
            post(member(), content="https://example.com", channel_id=999),
            post(member(), content="https://example.com", guild_id=2),
        ]
        for message in messages:
            await self.bot.on_message(message)
            message.delete.assert_not_awaited()
        self.assertEqual(self.sent, [])

    async def test_scam_link_still_gets_the_scam_action(self):
        author = member()
        await self.bot.on_message(post(author, content="https://wispwin.com"))
        author.timeout.assert_awaited_once()
        self.assertEqual([s["embed"].title for s in self.sent], ["Scam post removed"])

    async def test_works_without_a_log_channel(self):
        self.bot.store.channels = {}
        message = post(member(), content="https://example.com")
        await self.bot.on_message(message)
        message.delete.assert_awaited_once()
        self.assertEqual(self.sent, [])

    async def test_editing_a_link_in_is_caught(self):
        before = post(member(), content="hello")
        after = post(member(), content="hello https://example.com")
        payload = SimpleNamespace(cached_message=before, message=after)
        with patch.object(self.bot, "log_edit", AsyncMock()):
            await self.bot.on_raw_message_edit(payload)
        after.delete.assert_awaited_once()
        self.assertIn("edited in", self.sent[0]["embed"].description)


class LinkBlockCommandTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.bot, _ = make_bot(self, AsyncMock())
        self.commands = self.bot.tree.get_command("linkblock")

    async def asyncTearDown(self):
        await self.bot.close()

    async def run_command(self, name, *args):
        action = interaction()
        await self.commands.get_command(name).callback(self.commands, action, *args)
        return answer_text(self, action)

    def test_only_server_managers_see_the_command(self):
        data = self.commands.to_dict(self.bot.tree)
        self.assertEqual(int(data["default_member_permissions"]), 32)  # Manage Server
        names = [option["name"] for option in data["options"]]
        self.assertEqual(sorted(names), ["add", "list", "remove"])

    async def test_add_list_and_remove(self):
        user = SimpleNamespace(id=42, mention="<@42>")
        self.assertIn("No one's links", await self.run_command("list"))
        self.assertIn("can no longer send links", await self.run_command("add", user))
        self.assertIn("already blocked", await self.run_command("add", user))
        self.assertEqual(MemberBlockStore(self.bot.link_blocks.path).users, {1: {42}})
        self.assertIn("<@42> (`42`)", await self.run_command("list"))
        self.assertIn("can send links again", await self.run_command("remove", user))
        self.assertIn("are not blocked", await self.run_command("remove", user))
        self.assertEqual(MemberBlockStore(self.bot.link_blocks.path).users, {})


class AttachmentBlockBotTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.sent = []

        async def send(**kwargs):
            self.sent.append(
                {"embed": kwargs["embed"], "text": kwargs["file"].fp.read().decode("utf-8")}
            )

        self.bot, _ = make_bot(self, send, scam_images_dir=Path("/nonexistent"))
        self.bot.attachment_blocks.set(1, 42, True)

    async def asyncTearDown(self):
        await self.bot.close()

    def file_post(self, author=None, message_id=10, **kwargs):
        files = [attachment(b"notes", "notes.txt")]
        return post(author or member(), message_id, attachments=files, **kwargs)

    async def test_attachment_from_blocked_member_is_deleted_and_logged(self):
        author = member()
        message = self.file_post(author)
        await self.bot.on_message(message)
        message.delete.assert_awaited_once()
        author.timeout.assert_not_awaited()  # deleted only
        self.assertEqual(self.sent[0]["embed"].title, "Blocked attachment removed")
        self.assertIn("attachment block", self.sent[0]["text"])
        self.assertIn("notes.txt", self.sent[0]["text"])

    async def test_applies_to_chosen_moderators_and_bots(self):
        authors = (member(moderator=True), member(bot=True))
        for message_id, author in enumerate(authors, start=10):
            message = self.file_post(author, message_id)
            await self.bot.on_message(message)
            message.delete.assert_awaited_once()

    async def test_forwarded_attachment_is_deleted(self):
        message = post(member())
        files = [attachment(b"notes", "notes.txt")]
        message.message_snapshots = [SimpleNamespace(content="", attachments=files)]
        await self.bot.on_message(message)
        message.delete.assert_awaited_once()

    async def test_other_messages_members_channels_and_servers_are_kept(self):
        messages = [
            post(member(), content="https://example.com/cat.png"),
            self.file_post(member(43)),
            self.file_post(channel_id=999),
            self.file_post(guild_id=2),
        ]
        for message in messages:
            await self.bot.on_message(message)
            message.delete.assert_not_awaited()
        self.assertEqual(self.sent, [])

    async def test_file_with_a_link_is_removed_once_when_both_are_blocked(self):
        self.bot.link_blocks.set(1, 42, True)
        message = self.file_post(content="https://example.com")
        await self.bot.on_message(message)
        message.delete.assert_awaited_once()
        self.assertEqual([s["embed"].title for s in self.sent], ["Blocked attachment removed"])

    async def test_scam_post_still_gets_the_scam_action(self):
        author = member()
        await self.bot.on_message(self.file_post(author, content="https://wispwin.com"))
        author.timeout.assert_awaited_once()
        self.assertEqual([s["embed"].title for s in self.sent], ["Scam post removed"])

    async def test_works_without_a_log_channel(self):
        self.bot.store.channels = {}
        message = self.file_post()
        await self.bot.on_message(message)
        message.delete.assert_awaited_once()
        self.assertEqual(self.sent, [])

    async def test_editing_a_file_in_is_caught(self):
        before = post(member(), content="hello")
        after = self.file_post(content="hello")
        payload = SimpleNamespace(cached_message=before, message=after)
        with patch.object(self.bot, "log_edit", AsyncMock()):
            await self.bot.on_raw_message_edit(payload)
        after.delete.assert_awaited_once()
        self.assertIn("edited in", self.sent[0]["embed"].description)


class AttachmentBlockCommandTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.bot, _ = make_bot(self, AsyncMock())
        self.commands = self.bot.tree.get_command("attachmentblock")

    async def asyncTearDown(self):
        await self.bot.close()

    async def run_command(self, name, *args):
        action = interaction()
        await self.commands.get_command(name).callback(self.commands, action, *args)
        return answer_text(self, action)

    def test_only_server_managers_see_the_command(self):
        data = self.commands.to_dict(self.bot.tree)
        self.assertEqual(int(data["default_member_permissions"]), 32)  # Manage Server
        names = [option["name"] for option in data["options"]]
        self.assertEqual(sorted(names), ["add", "list", "remove"])

    async def test_add_list_and_remove(self):
        user = SimpleNamespace(id=42, mention="<@42>")
        self.assertIn("No one's attachments", await self.run_command("list"))
        self.assertIn("can no longer send attachments", await self.run_command("add", user))
        self.assertIn("already blocked", await self.run_command("add", user))
        path = self.bot.attachment_blocks.path
        self.assertEqual(MemberBlockStore(path).users, {1: {42}})
        self.assertEqual(self.bot.link_blocks.users, {})
        self.assertIn("<@42> (`42`)", await self.run_command("list"))
        self.assertIn("can send attachments again", await self.run_command("remove", user))
        self.assertIn("are not blocked", await self.run_command("remove", user))
        self.assertEqual(MemberBlockStore(path).users, {})
