import csv
import io
import os
import re
import socket
import sqlite3
import ssl
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from urllib.parse import urlparse
import aiohttp
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

BOT_TOKEN = os.getenv("BOT_TOKEN", "PUT_BOT_TOKEN_HERE")
VT_API_KEY = os.getenv("VT_API_KEY", "")
SUPER_ADMINS = {
    int(x) for x in os.getenv("SUPER_ADMINS", "").split(",") if x.strip().isdigit()
}

DB_PATH = "cyber_shield_vexion.db"
RATE_LIMIT_MAX = 8
RATE_LIMIT_WINDOW = 60

USER_REQUESTS: dict[int, deque[float]] = defaultdict(deque)

HEADER = (
    "🛡 *قەڵغانی سایبەری ڤێکسیۆن (CYBER SHIELD VEXION)*\n"
    "داڕشتن: *تیمی هەستیار ڤێکسیۆن*\n"
    "ڕاگەیاندنی کێشە: @Hastyar\\_vexion"
)

SCAM_PATTERNS = [
    (r"(کۆدی چوونەژوورەوە|verification code|otp|2fa)", 35, "داواکردنی کۆدی پشتڕاستکردنەوە"),
    (r"(خەڵات|بردنەوە|free money|airdrop|claim)", 25, "فریودان بە خەڵات یان قازانجی خێرا"),
    (r"(هەژمارەکەت دادەخرێت|suspended|account locked|urgent)", 30, "فشار و ترساندنی بەپەلە"),
    (r"(t\.me/\+|joinchat/|bit\.ly/|tinyurl\.com/)", 25, "بەستەری کورتکراوە یان بانگهێشتی نادیار"),
]

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "ow.ly", "is.gd"}
BRAND_TARGETS = ("telegram", "instagram", "facebook", "google", "gmail", "apple", "microsoft")


def init_db() -> None:
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            chat_id INTEGER,
            kind TEXT,
            target TEXT,
            risk_score INTEGER,
            verdict TEXT,
            created_at TEXT
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            reporter_id INTEGER,
            target TEXT,
            reason TEXT,
            created_at TEXT
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS admins (
            user_id INTEGER PRIMARY KEY,
            role TEXT DEFAULT 'admin'
        )
        """
    )
    for uid in SUPER_ADMINS:
        cur.execute(
            "INSERT OR IGNORE INTO admins (user_id, role) VALUES (?, 'super_admin')",
            (uid,),
        )
    conn.commit()
    conn.close()


def is_super_admin(user_id: int) -> bool:
    if user_id in SUPER_ADMINS:
        return True
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute("SELECT role FROM admins WHERE user_id = ?", (user_id,)).fetchone()
    conn.close()
    return bool(row and row[0] == "super_admin")


def is_admin(user_id: int) -> bool:
    if user_id in SUPER_ADMINS:
        return True
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute("SELECT 1 FROM admins WHERE user_id = ?", (user_id,)).fetchone()
    conn.close()
    return row is not None


def rate_limited(user_id: int) -> bool:
    now = time.monotonic()
    q = USER_REQUESTS[user_id]
    while q and now - q[0] > RATE_LIMIT_WINDOW:
        q.popleft()
    if len(q) >= RATE_LIMIT_MAX:
        return True
    q.append(now)
    return False


def log_scan(user_id: int, chat_id: int, kind: str, target: str, risk: int, verdict: str) -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        INSERT INTO scans (user_id, chat_id, kind, target, risk_score, verdict, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (user_id, chat_id, kind, target, risk, verdict, datetime.now(timezone.utc).isoformat()),
    )
    conn.commit()
    conn.close()


def analyze_password(pw: str) -> tuple[int, str, list[str]]:
    score = 0
    tips = []
    if len(pw) >= 12:
        score += 35
    elif len(pw) >= 8:
        score += 20
    else:
        tips.append("درێژییەکەی بگەیەنە لانی کەم ١٢ پیت.")
    if re.search(r"[a-z]", pw):
        score += 15
    else:
        tips.append("پیتی بچووکی ئینگلیزی زیاد بکە.")
    if re.search(r"[A-Z]", pw):
        score += 15
    else:
        tips.append("پیتی گەورەی ئینگلیزی زیاد بکە.")
    if re.search(r"\d", pw):
        score += 15
    else:
        tips.append("ژمارە زیاد بکە.")
    if re.search(r"[^A-Za-z0-9]", pw):
        score += 20
    else:
        tips.append("هێمای تایبەت وەک @ یان # زیاد بکە.")
    score = min(score, 100)
    level = "بەهێز" if score >= 80 else ("مامناوەند" if score >= 50 else "لاواز")
    return score, level, tips


def check_ssl(host: str) -> bool:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=4) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except Exception:
        return False


async def inspect_redirects(url: str) -> list[str]:
    chain = [url]
    try:
        timeout = aiohttp.ClientTimeout(total=8)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(url, allow_redirects=True) as resp:
                for hist in resp.history:
                    chain.append(str(hist.url))
                final_url = str(resp.url)
                if final_url not in chain:
                    chain.append(final_url)
    except Exception:
        pass
    return chain


async def vt_scan_url(url: str) -> tuple[int, str] | None:
    if not VT_API_KEY:
        return None
    headers = {"x-apikey": VT_API_KEY}
    async with aiohttp.ClientSession() as session:
        async with session.post("https://www.virustotal.com/api/v3/urls", headers=headers, data={"url": url}) as r:
            if r.status != 200:
                return None
            analysis_id = (await r.json()).get("data", {}).get("id")
        if not analysis_id:
            return None
        async with session.get(f"https://www.virustotal.com/api/v3/analyses/{analysis_id}", headers=headers) as r:
            if r.status != 200:
                return None
            stats = (await r.json()).get("data", {}).get("attributes", {}).get("stats", {})
            mal = int(stats.get("malicious", 0))
            sus = int(stats.get("suspicious", 0))
            return mal + sus, f"ڤایرۆس‌تۆتاڵ: مەترسیدار={mal}، گومانلێکراو={sus}"


async def vt_scan_bytes(filename: str, data: bytes) -> str:
    if not VT_API_KEY:
        return "کلیلی VirusTotal دانەنراوە؛ تەنیا پشکنینی ناوی پەڕگە کرا."
    headers = {"x-apikey": VT_API_KEY}
    form = aiohttp.FormData()
    form.add_field("file", data, filename=filename)
    async with aiohttp.ClientSession() as session:
        async with session.post("https://www.virustotal.com/api/v3/files", headers=headers, data=form) as r:
            if r.status != 200:
                return f"نەتوانرا پەڕگە بنێردرێت (کۆدی {r.status})."
            analysis_id = (await r.json()).get("data", {}).get("id")
        async with session.get(f"https://www.virustotal.com/api/v3/analyses/{analysis_id}", headers=headers) as r:
            if r.status != 200:
                return "پشکنین لە ڕیزدا ماوە؛ دوای کەمێکی تر تاقی بکەرەوە."
            stats = (await r.json()).get("data", {}).get("attributes", {}).get("stats", {})
            return (
                f"ئەنجامی ڤایرۆس‌تۆتاڵ بۆ `{filename}`:\n"
                f"• مەترسیدار: *{stats.get('malicious', 0)}*\n"
                f"• گومانلێکراو: *{stats.get('suspicious', 0)}*"
            )


def menu_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton("١. هەژماری کەسی", callback_data="m_acc"),
                InlineKeyboardButton("٢. دژە هاککردن", callback_data="m_anti"),
            ],
            [
                InlineKeyboardButton("٣. پشکنینی بەستەر", callback_data="m_url"),
                InlineKeyboardButton("٤. پارێزەری تێلیگرام", callback_data="m_tg"),
            ],
            [
                InlineKeyboardButton("٥. پاراستنی مۆبایل", callback_data="m_mob"),
                InlineKeyboardButton("٦. شیکاری زیرەک", callback_data="m_ai"),
            ],
            [InlineKeyboardButton("٧. داشبۆردی بەڕێوەبردن", callback_data="m_dash")],
        ]
    )


async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    text = (
        f"{HEADER}\n\n"
        "بەخێربێیت بۆ سیستەمی پاراستن. بەشێک هەڵبژێرە یان ئەم فەرمانانە بەکار بهێنە:\n"
        "• `/checkpass <وشەی نهێنی>` — هەڵسەنگاندنی هێز بەبێ هەڵگرتن\n"
        "• `/scanurl <بەستەر>` — پشکنینی SSL، ڕەوانەکردن و دۆمەین\n"
        "• `/analyze <دەق>` — شیکاری نامە یان ئیمەیڵی گومانلێکراو\n"
        "• `/report <ئامانج> | <هۆکار>` — تۆمارکردنی ڕاپۆرت\n"
        "• ناردنی *پەڕگە (Document)* — پشکنینی فایل\n"
        "• `/dashboard` و `/export_csv` — ئامار و هەناردەکردن (بەڕێوەبەر)"
    )
    await update.message.reply_text(text, parse_mode="Markdown", reply_markup=menu_keyboard())


async def cb_menu(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    q = update.callback_query
    await q.answer()
    sections = {
        "m_acc": "١. *پاراستنی هەژماری کەسی*\n• پشتڕاستکردنەوەی دوو هەنگاوی چالاک بکە.\n• دانیشتنە نەناسراوەکان لە Sessions دابخە.\n• بە `/checkpass` هێزی وشەی نهێنی بپشکنە.",
        "m_anti": "٢. *دژە هاککردن*\n• سنووردانانی هێرشی خێرا چالاکە.\n• هەموو پشکنین و ڕاپۆرتەکان لە بنکەدراوە تۆمار دەکرێن.",
        "m_url": "٣. *پشکنینی بەستەر*\n• پشکنینی HTTPS، بڕوانامەی SSL، دۆمەینی هاوشێوە و ڕەوانەکردن.\n• فەرمان: `/scanurl https://example.com`",
        "m_tg": "٤. *پارێزەری تێلیگرام*\n• لە گرووپدا بۆتەکە بکە بە بەڕێوەبەر بە مافی سڕینەوەی پەیام.\n• بەستەرە گومانلێکراوەکان بە شێوەی خۆکار دەسڕدرێنەوە.",
        "m_mob": "٥. *پاراستنی مۆبایل*\n• مۆڵەتی ئەپەکان بپشکنە.\n• بلوتووس و هۆتسپۆت لە کاتی پێویستدا دابخە.\n• سیستەم و ئەپەکان بەردەوام نوێ بکەرەوە.",
        "m_ai": "٦. *شیکاری زیرەک*\n• دەقی گومانلێکراو بە `/analyze` بنێرە بۆ دۆزینەوەی فێڵ و فریودان.",
    }
    if q.data == "m_dash":
        await send_dashboard(q.message, q.from_user.id, edit=True)
        return
    body = sections.get(q.data, "بەشێکی نەناسراو.")
    await q.edit_message_text(f"{HEADER}\n\n{body}", parse_mode="Markdown", reply_markup=menu_keyboard())


async def cmd_checkpass(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    uid = update.effective_user.id
    if rate_limited(uid):
        await update.message.reply_text("⏳ داواکاری زۆرە؛ کەمێک بوەستە.")
        return
    if not context.args:
        await update.message.reply_text("نموونە: `/checkpass P@ssw0rd2026`", parse_mode="Markdown")
        return
    pw = " ".join(context.args)
    score, level, tips = analyze_password(pw)
    try:
        await update.message.delete()
    except Exception:
        pass
    log_scan(uid, update.effective_chat.id, "password", "[LOCAL_ONLY]", 100 - score, level)
    tip_text = "\n".join(f"• {t}" for t in tips) if tips else "• وشەی نهێنییەکەت گونجاوە."
    await update.effective_chat.send_message(
        f"🔐 ئەنجامی پشکنینی ناوخۆیی:\nئاست: *{level}* (*{score}/100*)\n{tip_text}",
        parse_mode="Markdown",
    )


async def cmd_scanurl(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    uid = update.effective_user.id
    if rate_limited(uid):
        await update.message.reply_text("⏳ داواکاری زۆرە؛ کەمێک بوەستە.")
        return
    if not context.args:
        await update.message.reply_text("نموونە: `/scanurl https://example.com`", parse_mode="Markdown")
        return
    raw = context.args[0].strip()
    url = raw if raw.startswith(("http://", "https://")) else f"https://{raw}"
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        await update.message.reply_text("بەستەرەکە دروست نییە.")
        return

    risk = 0
    notes = []
    if parsed.scheme != "https":
        risk += 35
        notes.append("بێ HTTPS")
    if not check_ssl(host):
        risk += 30
        notes.append("کێشەی SSL")
    else:
        notes.append("SSL دروستە")
    if host in SHORTENERS:
        risk += 25
        notes.append("بەستەری کورتکراوە")
    if host.startswith("xn--"):
        risk += 35
        notes.append("دۆمەینی Punycode/هاوشێوە")
    if any(b in host for b in BRAND_TARGETS) and not any(host.endswith(f".{b}.com") or host == f"{b}.com" for b in BRAND_TARGETS):
        risk += 30
        notes.append("گومانی لاساییکردنەوەی براند")

    chain = await inspect_redirects(url)
    if len(chain) > 2:
        risk += 15
        notes.append(f"ڕەوانەکردنی زۆر ({len(chain) - 1})")

    vt = await vt_scan_url(url)
    if vt:
        hits, label = vt
        notes.append(label)
        if hits > 0:
            risk += 45

    risk = min(risk, 100)
    verdict = "مەترسیدار" if risk >= 60 else ("گومانلێکراو" if risk >= 30 else "پارێزراو")
    log_scan(uid, update.effective_chat.id, "url", url, risk, verdict)

    await update.message.reply_text(
        f"🔎 پشکنینی بەستەر: `{url}`\n"
        f"بڕیار: *{verdict}* (ئاستی مەترسی: *{risk}/100*)\n"
        f"وردەکاری: {' | '.join(notes) if notes else 'هیچ'}",
        parse_mode="Markdown",
    )


async def cmd_analyze(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    text = " ".join(context.args).strip()
    if not text:
        await update.message.reply_text("نموونە: `/analyze کۆدی چوونەژوورەوەم بۆ بنێرە`", parse_mode="Markdown")
        return
    risk = 0
    reasons = []
    for pattern, pts, label in SCAM_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            risk += pts
            reasons.append(label)
    risk = min(risk, 100)
    verdict = "فیشینگ / مەترسیدار" if risk >= 55 else ("گومانلێکراو" if risk >= 25 else "ئاسایی")
    log_scan(update.effective_user.id, update.effective_chat.id, "text", text[:120], risk, verdict)
    reason_line = "، ".join(reasons) if reasons else "نیشانەی دیاری فریودان نەبینرا"
    await update.message.reply_text(
        f"🧠 شیکاری دەق:\nبڕیار: *{verdict}* (*{risk}/100*)\nهۆکار: {reason_line}",
        parse_mode="Markdown",
    )


async def cmd_report(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    payload = " ".join(context.args)
    if "|" not in payload:
        await update.message.reply_text("نموونە: `/report @bot_name | فریودان و فیشینگ`", parse_mode="Markdown")
        return
    target, reason = [x.strip() for x in payload.split("|", 1)]
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT INTO reports (reporter_id, target, reason, created_at) VALUES (?, ?, ?, ?)",
        (update.effective_user.id, target, reason, datetime.now(timezone.utc).isoformat()),
    )
    conn.commit()
    conn.close()
    await update.message.reply_text("✅ ڕاپۆرتەکەت تۆمار کرا و بۆ بەڕێوەبەران نێردرا.")


async def cmd_addadmin(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_super_admin(update.effective_user.id):
        await update.message.reply_text("⛔ ئەم فەرمانە تەنیا بۆ Super Adminـە.")
        return
    if not context.args or not context.args[0].isdigit():
        await update.message.reply_text("نموونە: `/addadmin 123456789`", parse_mode="Markdown")
        return
    target_id = int(context.args[0])
    conn = sqlite3.connect(DB_PATH)
    conn.execute("INSERT OR IGNORE INTO admins (user_id, role) VALUES (?, 'admin')", (target_id,))
    conn.commit()
    conn.close()
    await update.message.reply_text(f"✅ بەکارهێنەری `{target_id}` وەک بەڕێوەبەر زیاد کرا.", parse_mode="Markdown")


async def send_dashboard(msg_obj, user_id: int, edit: bool = False) -> None:
    if not is_admin(user_id):
        txt = "⛔ ئەم داشبۆردە تەنیا بۆ بەڕێوەبەرانە."
        await (msg_obj.edit_text(txt) if edit else msg_obj.reply_text(txt))
        return
    conn = sqlite3.connect(DB_PATH)
    total_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    high_risk = conn.execute("SELECT COUNT(*) FROM scans WHERE risk_score >= 60").fetchone()[0]
    total_reports = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
    conn.close()
    txt = (
        f"{HEADER}\n\n"
        "📊 *داشبۆردی بەڕێوەبردن*\n"
        f"• کۆی پشکنینەکان: *{total_scans}*\n"
        f"• هەڕەشە بەرزەکان: *{high_risk}*\n"
        f"• کۆی ڕاپۆرتەکان: *{total_reports}*"
    )
    if edit:
        await msg_obj.edit_text(txt, parse_mode="Markdown", reply_markup=menu_keyboard())
    else:
        await msg_obj.reply_text(txt, parse_mode="Markdown", reply_markup=menu_keyboard())


async def cmd_dashboard(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await send_dashboard(update.message, update.effective_user.id, edit=False)


async def cmd_export_csv(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_admin(update.effective_user.id):
        await update.message.reply_text("⛔ ئەم فەرمانە تەنیا بۆ بەڕێوەبەرانە.")
        return
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute(
        "SELECT id, user_id, chat_id, kind, target, risk_score, verdict, created_at FROM scans ORDER BY id DESC LIMIT 500"
    ).fetchall()
    conn.close()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "user_id", "chat_id", "kind", "target", "risk_score", "verdict", "created_at"])
    writer.writerows(rows)
    data = io.BytesIO(buf.getvalue().encode("utf-8-sig"))
    data.name = "cyber_shield_scans.csv"
    await update.message.reply_document(document=data, caption="📄 ڕاپۆرتی CSV پشکنینەکان.")


async def on_document(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    doc = update.message.document
    if not doc:
        return
    if doc.file_size and doc.file_size > 20 * 1024 * 1024:
        await update.message.reply_text("⚠️ قەبارەی پەڕگە لە ٢٠ مێگابایت زیاترە.")
        return
    tg_file = await doc.get_file()
    raw = bytes(await tg_file.download_asbytearray())
    summary = await vt_scan_bytes(doc.file_name or "file", raw)
    log_scan(update.effective_user.id, update.effective_chat.id, "file", doc.file_name or "file", 50, "پشکنرا")
    await update.message.reply_text(summary, parse_mode="Markdown")


async def group_guard(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    if not msg or not msg.text or update.effective_chat.type not in ("group", "supergroup"):
        return
    if re.search(r"(https?://|t\.me/|joinchat/)", msg.text, re.IGNORECASE):
        try:
            await msg.delete()
            log_scan(update.effective_user.id, update.effective_chat.id, "group_link", msg.text[:120], 70, "سڕدرایەوە")
            await update.effective_chat.send_message(
                "⚠️ بەستەرێکی گومانلێکراو لەلایەن *CYBER SHIELD VEXION* سڕدرایەوە.",
                parse_mode="Markdown",
            )
        except Exception:
            pass


def main() -> None:
    init_db()
    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("checkpass", cmd_checkpass))
    app.add_handler(CommandHandler("scanurl", cmd_scanurl))
    app.add_handler(CommandHandler("analyze", cmd_analyze))
    app.add_handler(CommandHandler("report", report_cmd if "report_cmd" in globals() else cmd_report))
    app.add_handler(CommandHandler("addadmin", cmd_addadmin))
    app.add_handler(CommandHandler("dashboard", cmd_dashboard))
    app.add_handler(CommandHandler("export_csv", cmd_export_csv))
    app.add_handler(CallbackQueryHandler(cb_menu))
    app.add_handler(MessageHandler(filters.Document.ALL, on_document))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, group_guard))
    app.run_polling()


if __name__ == "__main__":
    main()
