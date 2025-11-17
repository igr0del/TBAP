"""Database helpers for TBAP admin panel."""
from __future__ import annotations

import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Optional

DB_PATH = Path(__file__).resolve().parent.parent / "tbap.db"

SCHEMA_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT NOT NULL UNIQUE,
        full_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('admin','content')),
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS bots (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        slug TEXT,
        description TEXT,
        token TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS bot_assignments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        bot_id INTEGER NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        UNIQUE(bot_id, user_id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        bot_id INTEGER NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
        title TEXT NOT NULL,
        body TEXT,
        is_start INTEGER NOT NULL DEFAULT 0,
        keep_alive INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','scheduled','published')),
        publish_at TEXT,
        published_at TEXT,
        created_by INTEGER REFERENCES users(id),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS media (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
        media_type TEXT NOT NULL CHECK(media_type IN ('image','video','file')),
        file_path TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS buttons (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
        label TEXT NOT NULL,
        text_content TEXT,
        media_type TEXT,
        media_path TEXT,
        back_label TEXT,
        order_index INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
    );
    """
]


def _now() -> str:
    return datetime.utcnow().isoformat(timespec="seconds")


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = get_connection()
    try:
        for statement in SCHEMA_STATEMENTS:
            conn.execute(statement)
        conn.commit()
    finally:
        conn.close()


def execute(query: str, params: Iterable[Any] | None = None, *, fetchone: bool = False, fetchall: bool = False) -> Any:
    conn = get_connection()
    try:
        cur = conn.execute(query, params or [])
        conn.commit()
        if fetchone:
            row = cur.fetchone()
            return dict(row) if row else None
        if fetchall:
            rows = cur.fetchall()
            return [dict(row) for row in rows]
        return None
    finally:
        conn.close()


def ensure_default_admin(*, email: str, password_hash: str, full_name: str = "Super Admin") -> None:
    conn = get_connection()
    try:
        existing = conn.execute("SELECT id FROM users WHERE role='admin' LIMIT 1").fetchone()
        if existing:
            return
        conn.execute(
            "INSERT INTO users (email, full_name, password_hash, role, created_at) VALUES (?,?,?,?,?)",
            (email, full_name, password_hash, 'admin', _now()),
        )
        conn.commit()
    finally:
        conn.close()


def fetch_user_by_email(email: str) -> Optional[dict[str, Any]]:
    return execute("SELECT * FROM users WHERE email=?", [email], fetchone=True)


def fetch_user_by_id(user_id: int) -> Optional[dict[str, Any]]:
    return execute("SELECT * FROM users WHERE id=?", [user_id], fetchone=True)


def create_user(email: str, full_name: str, password_hash: str, role: str) -> int:
    conn = get_connection()
    try:
        cur = conn.execute(
            "INSERT INTO users (email, full_name, password_hash, role, created_at) VALUES (?,?,?,?,?)",
            (email, full_name, password_hash, role, _now()),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def list_content_managers() -> list[dict[str, Any]]:
    return execute("SELECT * FROM users WHERE role='content' ORDER BY full_name", fetchall=True)


def list_bots() -> list[dict[str, Any]]:
    return execute("SELECT * FROM bots ORDER BY name", fetchall=True)


def fetch_bot(bot_id: int) -> Optional[dict[str, Any]]:
    return execute("SELECT * FROM bots WHERE id=?", [bot_id], fetchone=True)


def save_bot(*, bot_id: Optional[int], name: str, slug: Optional[str], description: Optional[str], token: Optional[str]) -> int:
    now = _now()
    conn = get_connection()
    try:
        if bot_id:
            conn.execute(
                "UPDATE bots SET name=?, slug=?, description=?, token=?, updated_at=? WHERE id=?",
                (name, slug, description, token, now, bot_id),
            )
            conn.commit()
            return bot_id
        cur = conn.execute(
            "INSERT INTO bots (name, slug, description, token, created_at, updated_at) VALUES (?,?,?,?,?,?)",
            (name, slug, description, token, now, now),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def replace_bot_assignments(bot_id: int, user_ids: Iterable[int]) -> None:
    conn = get_connection()
    try:
        conn.execute("DELETE FROM bot_assignments WHERE bot_id=?", (bot_id,))
        conn.executemany(
            "INSERT INTO bot_assignments (bot_id, user_id) VALUES (?,?)",
            [(bot_id, uid) for uid in user_ids],
        )
        conn.commit()
    finally:
        conn.close()


def replace_user_assignments(user_id: int, bot_ids: Iterable[int]) -> None:
    conn = get_connection()
    try:
        conn.execute("DELETE FROM bot_assignments WHERE user_id=?", (user_id,))
        conn.executemany(
            "INSERT INTO bot_assignments (bot_id, user_id) VALUES (?,?)",
            [(bid, user_id) for bid in bot_ids],
        )
        conn.commit()
    finally:
        conn.close()


def list_bots_for_user(user: dict[str, Any]) -> list[dict[str, Any]]:
    if user["role"] == "admin":
        return list_bots()
    conn = get_connection()
    try:
        rows = conn.execute(
            """
            SELECT b.* FROM bots b
            INNER JOIN bot_assignments ba ON ba.bot_id = b.id
            WHERE ba.user_id=?
            ORDER BY b.name
            """,
            (user["id"],),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def user_bot_ids(user_id: int) -> set[int]:
    conn = get_connection()
    try:
        rows = conn.execute("SELECT bot_id FROM bot_assignments WHERE user_id=?", (user_id,)).fetchall()
        return {int(row[0]) for row in rows}
    finally:
        conn.close()


def bot_content_manager_ids(bot_id: int) -> set[int]:
    conn = get_connection()
    try:
        rows = conn.execute("SELECT user_id FROM bot_assignments WHERE bot_id=?", (bot_id,)).fetchall()
        return {int(row[0]) for row in rows}
    finally:
        conn.close()


def list_messages(bot_id: int, *, include_start: bool = False) -> list[dict[str, Any]]:
    clause = "" if include_start else "AND is_start=0"
    return execute(
        f"SELECT * FROM messages WHERE bot_id=? {clause} ORDER BY datetime(COALESCE(published_at, publish_at, created_at)) DESC",
        [bot_id],
        fetchall=True,
    )


def fetch_message(message_id: int) -> Optional[dict[str, Any]]:
    return execute("SELECT * FROM messages WHERE id=?", [message_id], fetchone=True)


def upsert_message(message: dict[str, Any]) -> int:
    now = _now()
    conn = get_connection()
    try:
        if message.get("id"):
            conn.execute(
                """
                UPDATE messages SET title=?, body=?, keep_alive=?, status=?, publish_at=?, published_at=?, updated_at=?, is_start=?
                WHERE id=?
                """,
                (
                    message["title"],
                    message.get("body"),
                    1 if message.get("keep_alive") else 0,
                    message["status"],
                    message.get("publish_at"),
                    message.get("published_at"),
                    now,
                    1 if message.get("is_start") else 0,
                    message["id"],
                ),
            )
            conn.commit()
            return int(message["id"])
        cur = conn.execute(
            """
            INSERT INTO messages (bot_id, title, body, keep_alive, status, publish_at, published_at, created_by, created_at, updated_at, is_start)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                message["bot_id"],
                message["title"],
                message.get("body"),
                1 if message.get("keep_alive") else 0,
                message["status"],
                message.get("publish_at"),
                message.get("published_at"),
                message.get("created_by"),
                now,
                now,
                1 if message.get("is_start") else 0,
            ),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def list_media(message_id: int) -> list[dict[str, Any]]:
    return execute("SELECT * FROM media WHERE message_id=? ORDER BY id", [message_id], fetchall=True)


def list_buttons(message_id: int) -> list[dict[str, Any]]:
    return execute("SELECT * FROM buttons WHERE message_id=? ORDER BY order_index, id", [message_id], fetchall=True)


def add_media(message_id: int, media_type: str, file_path: str) -> None:
    execute(
        "INSERT INTO media (message_id, media_type, file_path, created_at) VALUES (?,?,?,?)",
        [message_id, media_type, file_path, _now()],
    )


def delete_media(media_id: int) -> None:
    execute("DELETE FROM media WHERE id=?", [media_id])


def update_media(media_id: int, *, media_type: str, file_path: str | None = None) -> None:
    if file_path:
        execute(
            "UPDATE media SET media_type=?, file_path=? WHERE id=?",
            [media_type, file_path, media_id],
        )
    else:
        execute(
            "UPDATE media SET media_type=? WHERE id=?",
            [media_type, media_id],
        )


def add_button(message_id: int, label: str, text_content: str | None, media_type: str | None, media_path: str | None, back_label: str | None, order_index: int) -> None:
    execute(
        """
        INSERT INTO buttons (message_id, label, text_content, media_type, media_path, back_label, order_index, created_at)
        VALUES (?,?,?,?,?,?,?,?)
        """,
        [message_id, label, text_content, media_type, media_path, back_label, order_index, _now()],
    )


def delete_button(button_id: int) -> None:
    execute("DELETE FROM buttons WHERE id=?", [button_id])


def update_button(
    button_id: int,
    *,
    label: str,
    text_content: str | None,
    media_type: str | None,
    media_path: str | None,
    back_label: str | None,
    order_index: int,
) -> None:
    execute(
        """
        UPDATE buttons SET label=?, text_content=?, media_type=?, media_path=?, back_label=?, order_index=?
        WHERE id=?
        """,
        [label, text_content, media_type, media_path, back_label, order_index, button_id],
    )


def active_start_message(bot_id: int) -> Optional[dict[str, Any]]:
    rows = list_messages(bot_id, include_start=True)
    for row in rows:
        if row["is_start"]:
            return row
    return None


def mark_message_published(message_id: int, published_at: str) -> None:
    execute(
        "UPDATE messages SET status='published', published_at=?, updated_at=? WHERE id=?",
        [published_at, _now(), message_id],
    )

