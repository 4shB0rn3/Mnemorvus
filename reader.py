"""
Mnemorvus Telegram Intelligence Module
Indexes messages from monitored channels into SQLite.
Provides literal local search. No model integration.
"""
import asyncio
import json
import logging
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone
import config

logger = logging.getLogger(__name__)

DB_PATH = config.DB_PATH


def _ensure_db():
    """Create the SQLite database and tables if they don't exist."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS telegram_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            channel_username TEXT NOT NULL,
            channel_title TEXT,
            message_id INTEGER NOT NULL,
            message_text TEXT,
            message_date TEXT,
            sender_name TEXT,
            has_media INTEGER DEFAULT 0,
            media_type TEXT,
            links TEXT,
            indexed_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(channel_username, message_id)
        )
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_channel ON telegram_messages(channel_username)
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_date ON telegram_messages(message_date)
    """)
    conn.execute("""
        CREATE VIRTUAL TABLE IF NOT EXISTS telegram_fts USING fts5(
            message_text, channel_username, channel_title,
            content='telegram_messages',
            content_rowid='id'
        )
    """)
    conn.commit()
    conn.close()


def _extract_links(text: str) -> list:
    """Extract URLs from message text."""
    if not text:
        return []
    url_pattern = r'https?://[^\s<>\"\')\]]+|(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?:/[^\s<>\"\')\]]*)?'
    return re.findall(url_pattern, text)


async def index_channels(days_back: int = 7, progress_callback=None) -> dict:
    """
    Index messages from all configured Telegram channels.
    Requires TELEGRAM_API_ID and TELEGRAM_API_HASH in config.
    """
    if not config.TELEGRAM_API_ID or not config.TELEGRAM_API_HASH:
        return {"success": False, "error": "Telegram credentials not configured"}

    try:
        from telethon import TelegramClient
        from telethon.errors import FloodWaitError
    except ImportError:
        return {"success": False, "error": "Telethon not installed. Run: pip install telethon"}

    _ensure_db()

    session_path = os.path.join(os.path.dirname(DB_PATH), config.TELEGRAM_SESSION_NAME)
    client = TelegramClient(session_path, int(config.TELEGRAM_API_ID), config.TELEGRAM_API_HASH)

    stats = {"channels_processed": 0, "messages_indexed": 0, "errors": [], "skipped": 0}
    cutoff_date = datetime.now(timezone.utc) - timedelta(days=days_back)

    try:
        await client.connect()
        if not await client.is_user_authorized():
            return {'success': False, 'error':'Run python reader.py login in a terminal first.'}

        for channel_username in config.TELEGRAM_CHANNELS:
            try:
                if progress_callback:
                    progress_callback(f"Indexing @{channel_username}...")

                entity = await client.get_entity(channel_username)
                channel_title = getattr(entity, 'title', channel_username)

                conn = sqlite3.connect(DB_PATH)
                count = 0

                async for message in client.iter_messages(entity, limit=500):
                    if message.date.replace(tzinfo=timezone.utc) < cutoff_date:
                        break

                    text = message.text or message.message or ""
                    if not text.strip():
                        continue

                    links = json.dumps(_extract_links(text))
                    has_media = 1 if message.media else 0
                    media_type = type(message.media).__name__ if message.media else None
                    sender_name = ""
                    if message.sender:
                        sender_name = getattr(message.sender, 'first_name', '') or \
                                      getattr(message.sender, 'title', '') or ''

                    try:
                        cursor = conn.execute("""
                            INSERT OR IGNORE INTO telegram_messages
                            (channel_username, channel_title, message_id, message_text,
                             message_date, sender_name, has_media, media_type, links)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """, (
                            channel_username, channel_title, message.id, text,
                            message.date.isoformat(), sender_name, has_media,
                            media_type, links,
                        ))
                        if cursor.rowcount == 1:
                            count += 1
                        else:
                            stats["skipped"] += 1
                    except sqlite3.IntegrityError:
                        stats["skipped"] += 1

                conn.commit()
                conn.close()

                stats["channels_processed"] += 1
                stats["messages_indexed"] += count
                logger.info(f"Indexed {count} messages from @{channel_username}")

            except FloodWaitError as e:
                wait_time = e.seconds
                logger.warning(f"FloodWait: waiting {wait_time}s for @{channel_username}")
                if progress_callback:
                    progress_callback(f"Rate limited — waiting {wait_time}s...")
                await asyncio.sleep(wait_time)
                stats["errors"].append(f"@{channel_username}: FloodWait {wait_time}s (retrying next run)")
            except Exception as e:
                stats["errors"].append(f"@{channel_username}: {str(e)[:100]}")
                logger.error(f"Failed to index @{channel_username}: {e}")

    except Exception as e:
        stats["errors"].append(f"Client error: {str(e)[:100]}")
        logger.error(f"Telegram client error: {e}")
    finally:
        await client.disconnect()


    stats["success"] = stats["channels_processed"] > 0
    return stats


def search(query):
    """Local reading only. The analysis and report pipelines cannot access this content."""
    if not os.path.exists(DB_PATH):
        return []
    with sqlite3.connect(DB_PATH) as db:
        db.execute('PRAGMA query_only=ON')
        db.row_factory=sqlite3.Row
        return [dict(x) for x in db.execute("""
        SELECT channel_username AS channel,message_id AS id,message_text AS body,message_date AS date
        FROM telegram_messages WHERE instr(lower(message_text),lower(?))>0 ORDER BY message_date DESC LIMIT 80
        """,(query,))]

if __name__=='__main__':
    import sys
    from telethon.sync import TelegramClient
    if sys.argv[1:]==['login']:
        if not config.TELEGRAM_API_ID or not config.TELEGRAM_API_HASH:
            raise SystemExit('Configure TELEGRAM_API_ID and TELEGRAM_API_HASH first')
        with TelegramClient(str(config.DATA/config.TELEGRAM_SESSION_NAME),
                            int(config.TELEGRAM_API_ID), config.TELEGRAM_API_HASH):
            print('Local reader connected')
