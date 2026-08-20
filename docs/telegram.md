# Telegram bot setup (channel or group notifications)

Vulnaware sends one Telegram card per eligible finding (plus separate ops/health alerts) via
the Bot API. This doc covers the one-time manual setup: creating the bot, adding it to a
channel or group, and getting the right `chat_id`. Source: https://core.telegram.org/bots

## 1. Create the bot

1. Open a chat with [`@BotFather`](https://t.me/BotFather) on Telegram.
2. Send `/newbot`.
3. Choose a display name, then a username (must end in `bot`, e.g. `vulnaware_notify_bot`).
4. BotFather replies with an HTTP API token (looks like `123456789:AAExampleTokenText`).
   This is `TG_BOT_TOKEN`.

Keep this token secret — anyone with it can send messages as your bot.

## 2. Add the bot to a channel (one-way broadcast)

Use a channel if you want a read-only feed that anyone can subscribe to.

1. Create or open the channel in Telegram.
2. **Channel info → Administrators → Add Admin** → search for your bot's username → add it.
3. Grant it at least **"Post Messages"** permission. Channels require the bot to be an
   admin before it can post — a plain member bot cannot send messages to a channel.
4. Get the `chat_id` — see [section 4](#4-get-the-chat_id) below.
   - **Public channel** (has a `@username`): `TG_CHAT_ID` can just be `@yourchannelname`,
     no lookup needed.
   - **Private channel**: you need the numeric ID (`-100…`).

## 3. Add the bot to a group (two-way group chat)

Use a group if the team already collaborates there and wants notifications inline.

1. Open the group → **Add Member** → search for your bot's username → add it.
2. Unlike channels, the bot does **not** need admin rights just to post messages in a group.
3. By default, bots run in **Privacy Mode**: they only see messages that are commands or
   direct replies to them, not the full chat history. That's fine for one-way notifications;
   you don't need to disable it unless you want the bot to react to arbitrary group messages.
4. Get the `chat_id` — see [section 4](#4-get-the-chat_id) below. Groups and supergroups
   always use a negative number.

## 4. Get the chat_id

Chat IDs for channels, groups and supergroups are **negative** numbers — channels and
supergroups are prefixed `-100` (e.g. `-100.....`), older basic groups are a plain
negative number (e.g. `-98......`). Only a private chat with a user has a positive ID.

The bot can't tell you an ID for a chat it has never seen, so **post a message first**, then
ask the API what it received.

### Channel

1. Post any message in the channel (the bot must already be an admin — step 2).
2. Read it back off `getUpdates`:

```bash
curl -s \
  "https://api.telegram.org/bot<TOKEN>/getUpdates" |
jq '.result[] | select(.channel_post) | .channel_post.chat | {id, title, type}'
```

```json
{
  "id": -10........,
  "title": "SOC Alerts",
  "type": "channel"
}
```

That `id` is your `TG_CHAT_ID`.

### Group / supergroup

Group messages arrive as `message`, not `channel_post`, so the filter differs:

```bash
curl -s \
  "https://api.telegram.org/bot<TOKEN>/getUpdates" |
jq '.result[] | select(.message) | .message.chat | {id, title, type}'
```

Because bots run in Privacy Mode by default (step 3), an ordinary group message may not reach
the bot at all. Send `/start` in the group, or reply directly to one of the bot's messages —
commands and replies are always delivered regardless of privacy mode.

To catch either kind in one pass:

```bash
curl -s \
  "https://api.telegram.org/bot<TOKEN>/getUpdates" |
jq '.result[] | (.channel_post // .message).chat | {id, title, type}'
```

Without `jq` installed, drop the pipe and read `result[].channel_post.chat.id` (or
`result[].message.chat.id`) out of the raw JSON by eye.

Two reasons `getUpdates` comes back as `{"ok":true,"result":[]}`:

- **The update expired.** Telegram keeps undelivered updates for ~24 h. Post a new message and
  retry immediately.
- **A webhook is set.** `getUpdates` and webhooks are mutually exclusive. Check with
  `curl -s "https://api.telegram.org/bot<TOKEN>/getWebhookInfo"`; Vulnaware doesn't use
  webhooks, so if one is set you can clear it with `.../deleteWebhook`.


## 5. Send a test message

Confirm the token and chat ID work together *before* wiring them into Vulnaware — this is the
same API call the worker makes, so if this succeeds, delivery is not the problem.

```bash
curl -X POST \
  "https://api.telegram.org/bot<TOKEN>/sendMessage" \
  -d "chat_id=<CHAT_ID>" --data-urlencode "text=Test message to channel"
```

`--data-urlencode` on the text matters: without it, spaces and `&`/`#`/`+` characters in the
message body break the request.

Success — and the message appears in the chat:

```json
{"ok":true,"result":{"message_id":42,"chat":{"id":-10........,"type":"channel"},"text":"Test message to channel"}}
```

Failures you're likely to hit:

| Response | Cause |
|---|---|
| `401 Unauthorized` | Wrong or revoked token |
| `400 Bad Request: chat not found` | Wrong `chat_id`, or the bot was never added to that chat |
| `403 Forbidden: bot is not a member of the channel chat` | Bot not added to the channel |
| `400 Bad Request: not enough rights to send text messages to the chat` | Bot is in the channel but not an admin with "Post Messages" |


## 6. Configure Vulnaware

Set the secrets and enable the channel via `run_config.py`:

`set_secret` takes only the key — it then prompts for the value. None of these are
passwords, so the value is echoed as you type it and asked for once:

```bash
python run_config.py
#   (config)> set_secret notifications.telegram.bot_token
#     Enter value for notifications.telegram.bot_token: <token from step 1>
#   (config)> set_secret notifications.telegram.chat_id
#     Enter value for notifications.telegram.chat_id: <chat_id from step 2 or 3>
#   (config)> set_secret notifications.telegram.group_chat_id
#     Enter value for notifications.telegram.group_chat_id: <optional second chat_id>
#   (config)> set_secret notifications.telegram.ops_chat_id
#     Enter value for notifications.telegram.ops_chat_id: <optional ops/health chat_id>
#   (config)> set notifications.telegram.enabled true
#   (config)> save
```

These map to `.env` entries `TG_BOT_TOKEN`, `TG_CHAT_ID`, `TG_GROUP_CHAT_ID`,
`TG_OPS_CHAT_ID` and to `notifications.telegram.enabled` in `vulnaware/config.yaml`. Two more
non-secret knobs live in that same `config.yaml` section:

- `notifications.telegram.rate_limit_per_minute` (default `20`) — caps outbound messages to
  stay under Telegram's API rate limits. The cap is per **bot**, not per chat, so sending to
  two destinations consumes two of these per finding.
- `notifications.telegram.hide_assets` (default `false`) — set `true` to redact
  hostname/FQDN from cards, e.g. if you plan to forward screenshots externally.


### Two destinations for the same card

`chat_id` and `group_chat_id` are both vuln-card destinations, and **every card goes to both**
when both are set — typically a channel for broadcast and a group where the team discusses.
Either one alone works; setting both to the same id sends one message, not two. Follow
[section 4](#4-get-the-chat_id) once per destination to collect the two ids.



### `ops_chat_id` is a different message class

`ops_chat_id` is **not** a third copy of the vuln card. It receives worker health/failure alerts
only — feed staleness, job errors — rendered from `health_alert.j2`. It takes exactly one id and
does not fan out. Leave it unset and no Telegram health alerts are sent at all; there is no
fallback to `chat_id`.


## 7. Verify

- On the next scheduler notify tick (hourly by default — `scheduling.notify_interval_hours`),
  the worker sends one card per eligible finding (rendered from
  `notification/templates/telegram/vuln_card.j2`) to `chat_id`, and any health/failure alerts
  to `ops_chat_id`. Restart the worker to trigger a pass immediately instead of waiting.
- If nothing arrives, check `docker compose logs worker` — the dispatcher logs a warning
  and skips sending if `bot_token` or `chat_id` is missing.
- Re-run the [section 5](#5-send-a-test-message) `sendMessage` curl to isolate the failure: if
  it delivers, the token and chat are fine and the problem is in Vulnaware's config or the
  worker; if it doesn't, fix Telegram first.
- Common pitfalls:
  - Bot added to a channel but **not made an admin** — it silently can't post.
  - Using a private channel/group's `@username` instead of its numeric `-100…` ID.
  - `notifications.telegram.enabled` still `false` after setting the secrets.


## Reference

Bot API / BotFather commands: https://core.telegram.org/bots
