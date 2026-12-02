"""Telegram Bot API integration for Luna verification and support."""
import json
import urllib.error
import urllib.request

import config


class TelegramError(Exception):
    pass


def api(method, payload):
    if not config.BOT_TOKEN:
        raise TelegramError("Telegram bot token is not configured")
    url = f"https://api.telegram.org/bot{config.BOT_TOKEN}/{method}"
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            result = json.loads(response.read(1_000_000).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read(1000).decode("utf-8", "replace")
        except Exception:
            pass
        raise TelegramError(f"Telegram API returned HTTP {exc.code}: {detail[:300]}") from exc
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise TelegramError(f"Telegram API connection failed: {exc}") from exc
    if not result.get("ok"):
        raise TelegramError(str(result.get("description", "Telegram API error"))[:300])
    return result.get("result")


def send_message(chat_id, text):
    if not str(chat_id).isdigit():
        raise TelegramError("Telegram chat ID must be numeric")
    return api("sendMessage", {"chat_id": int(chat_id), "text": str(text)[:4000], "disable_web_page_preview": True})


def send_code(chat_id, code, purpose):
    if purpose == "reset":
        title = "Восстановление пароля Luna"
    else:
        title = "Код безопасности Luna"
    text = (
        f"🌙 {title}\n\n"
        f"Ваш код: {code}\n\n"
        f"Код действует {config.BOT_CODE_TTL // 60} минут. Он одноразовый. "
        "Никому не пересылайте его — сотрудники Луны никогда не спрашивают коды.\n\n"
        "Если вы не запрашивали код, просто проигнорируйте это сообщение."
    )
    send_message(chat_id, text)
    return True


def setup_webhook():
    """Register webhook on app startup when a public URL is configured."""
    if not (config.BOT_TOKEN and config.BOT_USERNAME and config.BOT_PUBLIC_URL and config.BOT_WEBHOOK_SECRET):
        missing = [name for name, value in (("BOT_TOKEN", config.BOT_TOKEN), ("BOT_USERNAME", config.BOT_USERNAME), ("PUBLIC_URL", config.BOT_PUBLIC_URL), ("WEBHOOK_SECRET", config.BOT_WEBHOOK_SECRET)) if not value]
        print("[LUNA BOT] Missing settings: " + ", ".join(missing), flush=True)
        return False
    if not all(ch.isalnum() or ch in "_-" for ch in config.BOT_WEBHOOK_SECRET):
        print("[LUNA BOT] WEBHOOK_SECRET must contain only letters, digits, _ and -", flush=True)
        return False
    url = f"{config.BOT_PUBLIC_URL}/telegram/webhook/{config.BOT_WEBHOOK_SECRET}"
    try:
        api("setWebhook", {
            "url": url,
            "secret_token": config.BOT_WEBHOOK_SECRET,
            "allowed_updates": ["message"],
            "drop_pending_updates": False,
        })
        print("[LUNA BOT] Telegram webhook configured", flush=True)
        return True
    except TelegramError as exc:
        print(f"[LUNA BOT] Could not configure webhook: {exc}", flush=True)
        return False


def handle_update(update, assistant, link_handler=None):
    message = update.get("message") or {}
    chat = message.get("chat") or {}
    sender = message.get("from") or {}
    chat_id = chat.get("id")
    text = str(message.get("text") or "").strip()
    if not chat_id or chat.get("type") != "private" or not text:
        return

    command = text.split()[0].split("@")[0].lower()
    parts = text.split(maxsplit=1)
    args = parts[1].strip() if len(parts) > 1 else ""
    if command == "/start":
        if args.startswith("link_"):
            token = args[5:].strip()
            if not token or not link_handler:
                send_message(chat_id, "Не удалось обработать ссылку. Вернитесь на сайт Luna и запросите новую.")
                return
            reply = link_handler(token, sender)
            send_message(chat_id, reply)
            return
        send_message(
            chat_id,
            "🌙 Привет! Я LunaBot.\n\n"
            "Telegram не нужен для обычной регистрации и входа в Luna. Он используется только для восстановления забытого пароля.\n\n"
            "Сначала войдите в Luna, откройте Настройки → Безопасность → Подключить Telegram для восстановления, "
            "затем откройте эту ссылку и нажмите Start.\n\n"
            "Команды:\n/help — помощь."
        )
        return
    if command == "/id":
        send_message(chat_id, "Технический Telegram ID используется Luna только для доставки кода восстановления. Вводить его на сайте не нужно.")
        return
    if command == "/help":
        send_message(chat_id, "Telegram нужен в Luna только если вы забыли пароль. Сначала войдите в аккаунт, затем откройте Настройки → Безопасность → Подключить Telegram для восстановления. Никому не сообщайте коды и пароли.")
        return
    if text.startswith("/"):
        send_message(chat_id, "Не знаю такой команды. Напиши /help, чтобы увидеть доступные команды.")
        return
    answer = assistant.ask_assistant(text)
    send_message(chat_id, answer)
