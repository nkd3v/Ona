# Discord moderator bot

A Python bot for Discord servers that:

- posts deleted-message logs into a moderator channel. It handles single deletions
  and bulk purges, with author IDs, channel IDs, message IDs, timestamps, cached
  message text, and attachment filenames/links. Each event includes a downloadable
  text transcript. Logged mentions do not send notifications.
- posts edited-message logs into the same channel, showing the text before and after
  the edit, any attachments removed, and a link to the message. See
  [Edited messages](#edited-messages).
- logs forum posts and comments that are edited or deleted, including a whole post
  being deleted and a post's title or tags changing. See [Forum posts](#forum-posts).
- automatically deletes scam posts, such as the "MrBeast crypto casino" (wispwin.com,
  fapwin.com) images posted by hacked accounts, and times out the poster. It can also
  read the text in images to catch new versions of the scam. See
  [Scam filter](#scam-filter).
- deletes messages containing words or phrases each server blocks with `/blockword`,
  even when they are disguised, such as `s c a m`, `$c4m` or one letter per message.
  See [Blocked words](#blocked-words).
- stops chosen members from sending links with `/linkblock`. See
  [Blocking links from a member](#blocking-links-from-a-member).
- stops chosen members from sending attachments with `/attachmentblock`. See
  [Blocking attachments from a member](#blocking-attachments-from-a-member).
- runs a trap channel: anyone who posts in a channel marked "do not send messages
  here" is timed out and their recent messages are deleted. Spam bots post
  everywhere, so they fall for it. See [Trap channel](#trap-channel).
- posts a note when someone joins or leaves the server, each in a channel you
  choose. See [Join and leave logs](#join-and-leave-logs).
- adds `/timeout` for any length, from minutes to years or permanent, beyond
  Discord's 28-day limit, and `/timeouts` to list who is timed out. See [Long and permanent timeouts](#long-and-permanent-timeouts).
- works only in servers its creator added it to, and lets the creator list its servers
  and check the image reading quota in a direct message. See
  [Creator only](#creator-only).

## Setup

1. Install [uv](https://docs.astral.sh/uv/getting-started/installation/).
2. Create an application in the [Discord Developer Portal](https://discord.com/developers/applications).
   In **Bot**, obtain a bot token and enable **Message Content Intent** and
   **Server Members Intent** under **Privileged Gateway Intents**. Keep the token
   private. Server Members Intent is only needed for join and leave logs.
   Turn off **Public Bot** so that only you can add the bot to servers. See
   [Creator only](#creator-only).
3. Use **OAuth2 → URL Generator** with the `bot` and `applications.commands` scopes to
   invite it to your server.
   Give it **View Channels**, **Send Messages**, **Embed Links**, **Read Message History**,
   **Manage Messages**, **View Audit Log**, and **Timeout Members** (use **Kick Members** or **Ban Members** instead if you change
   `SCAM_ACTION`). View Audit Log lets the bot see who added it. In a private moderator log channel, also grant **Send Messages**,
   **Embed Links**, and **Attach Files**. Administrator is unnecessary.
   In **Server Settings → Roles**, drag the bot's role above the roles of the members
   it should time out. Discord does not let a bot act on members with equal or
   higher roles.
4. From this directory, run:

   ```sh
   cp .env.example .env
   ```

   Edit `.env` and fill in `DISCORD_TOKEN`, then run:

   ```sh
   uv sync --locked --system-certs
   uv run --system-certs bot.py
   ```

   To run it on a hosting panel instead, see [Hosting](#hosting).
5. In your server, run `/logchannel set` and pick a private moderator channel.
   See [Choosing the log channel](#choosing-the-log-channel).
6. Optionally, run `/trapchannel set` to catch spam bots. See [Trap channel](#trap-channel).
   Run `/memberlog set` to post joins and leaves. See [Join and leave logs](#join-and-leave-logs).
7. Send a message in another channel the bot can view, then delete it. Check the
   moderator log channel for an embed and transcript. Try a bulk purge too, and edit
   a message to see an edit log.

Direct messages and deletions inside the log channel are ignored. Keep the process
running on your computer or a host to receive deletion events. Permission or
delivery failures are reported to the process console.

## Choosing the log channel

Each server picks its own log channel in Discord. There is no channel setting in
`.env`. Only members with **Manage Server** see these commands. Admins can change who
may use them in **Server Settings → Integrations**.

| Command | What it does |
| --- | --- |
| `/logchannel set channel:` | Log this server's deleted and edited messages and scam removals in that channel |
| `/logchannel show` | Show the current log channel |
| `/logchannel off` | Stop logging and the scam filter in this server |

Before saving, `/logchannel set` checks that the bot can view the channel and send
messages, embeds, and files there, then posts a confirmation in it. It also warns if
the bot lacks the server permissions the scam filter needs. The bot logs and
filters only servers that have a log channel. Choices are saved in
`data/log_channels.json` (change the folder with `DATA_DIR`), so they survive
restarts. Keep that folder when you move or redeploy the bot.

New slash commands can take a few minutes to appear in Discord the first time the
bot starts.

## Hosting

### Docker

To run the bot on your own server with Docker, copy the project there, create `.env`
next to `compose.yaml` (see `.env.example`), and run:

```sh
docker compose up -d --build
docker logs -f ona
```

Saved settings go in `data/` next to `compose.yaml`, so they survive rebuilds. The
container restarts by itself after a crash or reboot. To update, copy the new files
over and run `docker compose up -d --build` again.

`sh deploy.sh` does this for the committed code: it copies it to `root@oci1:/opt/ona`
(change with `DEPLOY_HOST` and `DEPLOY_DIR`), rebuilds and waits for the bot to log in.
It leaves the server's `.env` and `data/` alone.

### Hosting panels

The bot also runs on Pterodactyl-style hosting panels, such as Bot-Hosting.net, that
offer a Python server:

1. Choose Python 3.11 or newer.
2. Upload the project files. Leave out `.venv/`, `.env`, and `__pycache__/`.
   The panel installs the packages listed in `requirements.txt` at startup.
3. Set the startup file to `bot.py`. `main.py` also works, for panels that default to it.
4. Add `DISCORD_TOKEN` as an environment variable, marked secret if the panel allows,
   or upload a `.env` file next to `bot.py`. Other settings from `.env.example` are
   optional. To read text in images, also add `GOOGLE_VISION_API_KEY` (see
   [Scam filter](#scam-filter)).
5. Start the server. The console should show `Logged in as ...`. Then run
   `/logchannel set` in Discord.

The bot stops at startup only if `DISCORD_TOKEN` is missing or wrong, or if
**Message Content Intent** is off in the Developer Portal. The console says which.
If only **Server Members Intent** is off, the bot logs a warning and starts without
join and leave logs.

## Scam filter

The bot checks every new message in the server, including forwarded messages, and
deletes it when:

1. **An image matches a known scam image.** The bot fingerprints each uploaded image
   and compares it with the built-in wispwin.com and fapwin.com scam images and
   anything in `scam-images/`. Re-saved, resized, or recompressed copies still match.
   Heavily cropped or mirrored copies do not.
2. **It links to a blocked domain** in `BLOCKED_DOMAINS` (default: `wispwin.com`,
   `fapwin.com`).
3. **The text in an image contains a scam word or a blocked domain** (only with an
   OCR key, see [Reading text in images](#reading-text-in-images)). The default words
   are `mrbeast` and `casino`.
4. **One person posts the same files or link in 3 channels within 2 minutes**, which
   is how hacked accounts usually spam. Every copy is deleted. Plain text without a
   file or link is never counted, so normal chat is left alone.

After deleting, the bot applies `SCAM_ACTION` once per person: a 1-day timeout by
default, or `none`, `kick`, or `ban` (ban also deletes their last hour of messages).
Timeouts can be removed from the member's profile. The moderator log channel gets a
red "Scam post removed" embed showing who posted it, where, why it matched, what was
done, and a transcript. These deletions are not logged a second time as ordinary
deletions.

Members with **Manage Messages** (moderators), bots, and the log channel are never
scanned. To catch a new scam, save its images into `scam-images/` or add its domain
to `BLOCKED_DOMAINS`, then restart the bot. If the filter removes something it
should not, lower `SCAM_IMAGE_MATCH_DISTANCE` or set `SPAM_REPEAT_CHANNELS=0`.

Images up to 10 MB are downloaded for checking. Startup logs a warning if the bot
lacks the permissions for deleting or timing out.

### Reading text in images

The bot sends images to the [Google Cloud Vision API](https://cloud.google.com/vision),
so it uses almost no memory on your host. To turn it on:

1. In the [Google Cloud console](https://console.cloud.google.com/), create a project
   and link a billing account to it. Google requires billing even for the free tier.
2. Enable the [Cloud Vision API](https://console.cloud.google.com/apis/library/vision.googleapis.com)
   for that project.
3. Under **APIs & Services > Credentials**, create an API key and restrict it to the
   Cloud Vision API.
4. Set `GOOGLE_VISION_API_KEY` to that key in `.env` or your host's environment variables.
5. Restart the bot.

With the gcloud CLI, steps 1 to 3 are:

```sh
gcloud projects create my-bot-ocr
gcloud billing projects link my-bot-ocr --billing-account=BILLING_ACCOUNT_ID
gcloud services enable vision.googleapis.com apikeys.googleapis.com --project=my-bot-ocr
gcloud services api-keys create --project=my-bot-ocr --display-name=discord-mod-bot \
    --api-target=service=vision.googleapis.com
```

Without a key, text in images is not read, and the startup log says so.

The bot reads an image only when it is not already a known scam image. It sends a
shrunk JPEG copy (under 1 MB), takes about a second per image, and remembers the last
500 results so reposts of the same image cost nothing.

Google's free tier covers the first 1,000 images a month; after that Google charges
about $1.50 per 1,000. To stay free, the bot stops reading images once it has sent
`GOOGLE_VISION_MONTHLY_LIMIT` images (default `1000`) in the month, logs a warning,
and starts again on the 1st (Pacific time, like Google's billing). The count is saved
in `DATA_DIR/vision_usage.json`, so restarts keep it. Set the limit higher to allow
paid use, or `0` for no limit. If Google fails twice in a row, the bot stops reading
images for 5 minutes and logs a warning. The other checks keep working either way.

`SCAM_IMAGE_WORDS` sets the words, separated by commas. Case, spaces and punctuation
are ignored, so `mrbeast` also matches "Mr. Beast", and a word also matches inside a
longer word, so `casino` matches "casinos". Any image mentioning these words
is removed, including harmless ones such as a casino game screenshot, so remove a word
if your server talks about it. Images posted by moderators are never checked.

Images sent for reading leave your server and go to Google. Google's
[data usage terms](https://cloud.google.com/vision/docs/data-usage) say it keeps them
only briefly while reading them and does not use them for anything else.

The bot's creator can run `/ocrquota` in a direct message with the bot to see how many
images it read this month, how many are left and when the count resets.

## Blocked words

Each server can block its own words and phrases. A member's message that contains one
is deleted and logged in the moderator log channel as "Blocked word removed", with a
transcript. Nothing else happens to the member.

| Command | What it does |
| --- | --- |
| `/blockword add words:` | Block one or more words or phrases, separated by commas, such as `scam, free nitro, scam.com` |
| `/blockword list` | List this server's blocked words. Only you see the answer |
| `/blockword remove word:` | Stop blocking a word. It suggests the blocked words as you type |

A blocked word matches only as a whole word, so `ass` does not match "class" and `scam`
does not match "scams". Put `*` at the start or end to match inside longer words:
`scam*` also matches "scammer", and `*coin` matches "bitcoin". Words in Thai, Chinese,
Japanese and other scripts written without spaces match anywhere in the text.

These disguises are caught too:

- spaces or punctuation inside the word: `s c a m`, `s.c.a.m`, `sc-am`
- one piece per message: `s`, `c`, `A`, `M`, `dot`, `com` or `fox`, `name` sent one
  after another in the same channel within 90 seconds. Every piece is deleted
- repeated letters: `scaaam`
- digits and symbols for letters: `$c4m`, `5cam`
- accents, styled or full-width letters, lookalike Cyrillic or Greek letters and hidden
  characters: `scám`, `𝐬𝐜𝐚𝐦`, `ｓｃａｍ`
- the word "dot" for a dot: `scam dot com` matches `scam.com`
- phrases written without spaces: `freenitro` matches `free nitro`
- editing a blocked word into a message that was already sent

Pieces of 3 characters or fewer, and pieces sent as a message of their own, can be
joined to spell a word. Longer pieces inside a message must be whole words, so "the
rapist" does not match `therapist`.

Like the other setup commands, only members with **Manage Server** see these commands.
Members with **Manage Messages**, bots and the log channel are never checked. Blocked
words work even without a log channel, but you need one to see what was removed. The
bot needs **Manage Messages** to delete messages. A server can block up to 500 words of
up to 100 characters each. They are saved in `data/blocked_words.json`.

## Blocking links from a member

You can stop particular members from sending links, while everyone else still can.
Their messages with a link are deleted and logged in the moderator log channel as
"Blocked link removed", with a transcript. Nothing else happens to the member.

| Command | What it does |
| --- | --- |
| `/linkblock add member:` | Delete every message with a link from this member |
| `/linkblock remove member:` | Let the member send links again |
| `/linkblock list` | List who is blocked. Only you see the answer |

A link is anything starting with `http://` or `https://`, a `www.` address, or a domain
followed by `/`, such as `discord.gg/abc`. A bare name such as `example.com` is not
counted, since Discord does not make it clickable. GIFs picked from Discord's GIF menu
are links, so they are deleted too; uploaded files are not. Forwarded messages and
links edited into an earlier message are checked.

Only members with **Manage Server** see these commands. The block applies to whoever you
choose, including moderators and other bots, in every channel except the log channel. It
works without a log channel, and the bot needs **Manage Messages** to delete messages.
Blocks stay if the member leaves and rejoins. A scam link still gets the usual
[scam action](#scam-filter). Blocks are saved in `data/link_blocks.json`.

## Blocking attachments from a member

You can also stop particular members from uploading files. Their messages with an
attachment are deleted and logged in the moderator log channel as "Blocked attachment
removed", with a transcript. Nothing else happens to the member.

| Command | What it does |
| --- | --- |
| `/attachmentblock add member:` | Delete every message with a file from this member |
| `/attachmentblock remove member:` | Let the member send attachments again |
| `/attachmentblock list` | List who is blocked. Only you see the answer |

Any uploaded file counts, including images, videos and voice messages, and so do files in
forwarded messages. The whole message is deleted, with any text sent along with the file.
Stickers, polls and links are not attachments; use `/linkblock` as well to stop GIFs
and linked images.

The same rules as for [link blocks](#blocking-links-from-a-member) apply: only members
with **Manage Server** see these commands, the block covers every channel except the log
channel, it stays if the member leaves and rejoins, and the bot needs **Manage
Messages**. A scam post still gets the usual [scam action](#scam-filter). Blocks are
saved in `data/attachment_blocks.json`.

## Creator only

The bot works only in servers its creator added it to. The creator is the owner of
the application in the Discord Developer Portal, or the members of its team.

When the bot joins a server, it looks up who added it, in the server's integrations
(with **Manage Server**) or audit log (with **View Audit Log**):

- the creator added it, or the creator owns the server: it works there.
- someone else added it: it sends the creator a direct message and leaves.
- it cannot tell: it stays but does nothing there, and asks the creator in a direct
  message to allow it or make it leave. Server commands answer that the bot is not
  allowed there.

Servers the bot was already in when this rule was added keep working. The decisions
are saved in `DATA_DIR/servers.json`.

To stop strangers adding the bot at all, turn off **Public Bot** in the Developer
Portal under **Bot**. The bot logs a warning at startup while it is on.

The creator can run these commands in a direct message with the bot. They do not
appear in servers, and the bot refuses them from anyone else.

| Command | What it does |
| --- | --- |
| `/servers list` | List the bot's servers: member count, owner, who added the bot and when, and whether it works there |
| `/servers allow server:` | Let the bot work in a server where it could not tell who added it |
| `/servers leave server:` | Make the bot leave a server |
| `/ocrquota` | Show how many images it read this month with Google Vision and how many are left |

To open a direct message, click the bot's name in a server you share with it and
send it a message, then type `/`.

## Trap channel

Spam bots and hacked accounts post in every channel they can. A trap channel is a
channel that every member can see and post in, with a notice telling people not to.
Anyone who posts there anyway is caught:

1. Their message is deleted, along with all their messages from the last hour (or the
   period you choose) in every channel the bot can see.
2. They are timed out for 1 day (or the period you choose, up to permanent).
3. The moderator log channel gets a red "Trap channel triggered" embed with what was
   deleted, the result, and a transcript.

When you set it up, the bot posts a "DO NOT SEND MESSAGES IN THIS CHANNEL" notice in
the channel: one box with the warning and a greyed-out **Timeouts:**
counter inside it that goes up with each catch. Run `/trapchannel set` again to replace a
notice from an older version straight away; otherwise it changes on the next catch.

| Command | What it does |
| --- | --- |
| `/trapchannel set channel: timeout: delete_messages:` | Make that channel a trap and post the notice. `timeout` is any duration, such as `1h`, `1d` (default), `2w`, `6 months` or `permanent` (see [Long and permanent timeouts](#long-and-permanent-timeouts)). `delete_messages` is how far back to delete: 10 minutes, 1 hour (default), 6 hours or 1 day |
| `/trapchannel show` | Show the trap channel, its settings and the count |
| `/trapchannel off` | Stop the trap and remove its notice |

Like `/logchannel`, only members with **Manage Server** see these commands. Running
`/trapchannel set` again changes the settings or moves the trap, replacing the old
notice and keeping the count. The trap works without a log channel, but you only get
reports of each catch if one is set.

Set up the channel so that:

- members can see it and send messages in it (otherwise nobody can be caught),
- the bot has **View Channel**, **Send Messages**, **Embed Links**, **Read Message
  History** and **Manage Messages** there (`/trapchannel set` checks this), and
- the bot's role is above the roles of the members it should time out.

Moderators (members with **Manage Messages**) and bots are never caught, so staff can
post in the channel. A spam burst gets one timeout and one count per person. Settings
are saved in `data/trap_channels.json`.

Discord has no way to delete one person's messages short of banning them, so the bot
deletes the messages it has in its memory (see below). Messages sent before the bot
last started, or older than its cache, are not deleted.

## Join and leave logs

The bot can post a note each time someone joins or leaves the server. Joins and
leaves each have their own channel, which can be the same channel, a public welcome
channel, or the moderator log channel.

| Command | What it does |
| --- | --- |
| `/memberlog set event: channel:` | Post `Joins`, `Leaves`, or `Joins and leaves` in that channel |
| `/memberlog show` | Show the join and leave channels |
| `/memberlog off event:` | Stop posting joins, leaves, or both (the default) |

A join note shows the member, their ID and avatar, when the account was created, and
the new member count. Accounts less than 7 days old are marked **New account**, since
spam bots often use fresh accounts. A leave note shows the member and the new member
count, plus when they joined and their roles if the bot saw them since it last started.
Kicks and bans also show up as leaves. Bots are shown as "Bot added" and "Bot
removed". Mentions in these notes never notify anyone.

Like the other setup commands, only members with **Manage Server** see these. The bot
needs **View Channel**, **Send Messages** and **Embed Links** in each channel
(`/memberlog set` checks this and posts a confirmation there). Choices are saved in
`data/member_logs.json`.

Discord only tells the bot about joins and leaves when **Server Members Intent** is on
in the [Developer Portal](https://discord.com/developers/applications) (**Bot →
Privileged Gateway Intents**). If it is off, `/memberlog set` still saves your choice
and says to turn the intent on, then restart the bot.

## Long and permanent timeouts

Discord's own timeout stops at 28 days. These commands go further:

| Command | What it does |
| --- | --- |
| `/timeout member: duration: reason:` | Time out a member. `duration` is free text with suggestions: `30m`, `2h`, `3d`, `2w`, `1d 12h`, `6 months`, `1 year` (up to 10 years) or `permanent` |
| `/untimeout member:` | End a member's timeout, including a permanent one |
| `/timeouts` | List who is timed out and when each timeout ends, soonest first. Members who left during a long timeout are listed separately, since it returns if they rejoin |

Only members with **Timeout Members** see them, and, as in Discord, you can only time
out members whose highest role is below yours and the bot's. Administrators and the
server owner cannot be timed out. Each use is logged in the log channel.

`/timeouts` lists everyone only with **Server Members Intent** on. Without it the bot
only knows members who posted since it started, plus the long timeouts it renews, and
the list says so.

Timeouts of up to 28 days are set once. For longer or permanent ones the bot sets a
block of just under 28 days, saves it in `data/long_timeouts.json`, and checks every
hour, renewing any block that ends within 2 days. If the bot was offline when a block
ran out, it renews on its next start. The trap channel uses the same system when its
`timeout` is longer than 28 days.

The bot stops renewing when:

- the end date is reached,
- someone runs `/untimeout`, or
- a moderator removes or changes the timeout from Discord's member menu. The log
  channel gets a "Long timeout stopped" note.

A timeout survives leaving and rejoining the server until its current block ends.
If a member rejoins after that, the bot times them out again as they join. With
**Server Members Intent** off it cannot see joins, so it deletes their first post
and times them out again then.
For someone who should never come back, a ban is still the better tool.

## Edited messages

When a member edits a message, the log channel gets a blue "Message edited" embed
with the author, channel, a **Jump to message** link, the text before and after, and
any attachments the edit removed. The attached transcript has the full text of both
versions and attachment links. Long text is cut short in the embed but not in the
transcript.

The old text comes from the bot's message cache (see below). For a message that is
not in the cache, the log shows only the new text. Edits by bots, including this
one, and edits inside the log channel are not logged. Updates that do not change the
text or files, such as a link preview loading or a message being pinned, are ignored.

## Forum posts

Forum posts and their comments get the same edit and deletion logs as other
messages, titled "Forum post edited", "Forum comment deleted" and so on, with the
post and its forum in the **Channel** field.

Deleting a whole post is a separate event. The log channel gets an orange "Forum post
deleted" embed with the title, forum, author, tags and opening message. The attached
transcript has the opening message and every comment in the bot's cache.

Changing a post's title or tags posts a blue "Forum post edited" embed with the
values before and after. Discord does not say who made the change or who deleted a
post. Discord stops sending the bot old posts that were closed (archived) for
inactivity. If such a post is renamed, the change is logged only if the bot saw the
post close since it last started.

## What can be recovered?

Discord deletion events do not include deleted text. The bot uses discord.py's
in-memory cache, configured by `MESSAGE_CACHE_SIZE` (default: 10,000 recent messages
across all visible channels). Older messages, messages sent before startup, and
messages unseen while disconnected may lack content; those deletions still produce
a log with the available IDs. Restarting clears the cache. There is no history
backfill or local message database. Message edits update the cache, so a deletion
log shows the latest version of an edited message.

The transcript records text and attachment metadata, not copies of uploaded files,
rich embeds, stickers, or polls. Attachment URLs may expire or stop working after
deletion. The bot does not identify who deleted a message. Delivery is best effort;
failed sends are reported in the console and are not stored for later replay.

Make the log channel private to your moderation team. Transcripts are posted to
Discord and remain there until removed, even though the bot's own cache is temporary.

See the official [intents guide](https://discordpy.readthedocs.io/en/stable/intents.html)
and [raw deletion event documentation](https://discordpy.readthedocs.io/en/stable/api.html#discord.on_raw_message_delete)
for the Discord API requirements and cache behavior.

## Development

```sh
uv run --system-certs python -m unittest discover -s tests -v
uv run --system-certs ruff check .
uv run --system-certs ruff format --check .
```

Tests simulate Discord events locally. A real token and server are needed for the
live send/delete check described above.
