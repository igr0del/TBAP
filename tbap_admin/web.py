from __future__ import annotations

import cgi
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import secrets
from typing import Callable, Iterable, Optional
from urllib.parse import parse_qs

from . import auth, database, templates
from .auth import SESSION_COOKIE

MEDIA_DIR = Path(__file__).resolve().parent.parent / "media"
STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_MEDIA_FIELDS = 5
MAX_BUTTON_FIELDS = 5
MEDIA_TYPES = {"image", "video", "file"}
BUTTON_MEDIA_TYPES = {"", "image", "video", "file"}
MEDIA_CHOICES = [("image", "Фото"), ("video", "Видео"), ("file", "Файл")]
BUTTON_CHOICES = [("", "Без медиа")] + MEDIA_CHOICES


def ensure_media_dir() -> None:
    MEDIA_DIR.mkdir(exist_ok=True)


@dataclass
class UploadedFile:
    filename: str
    content_type: str
    data: bytes


class Request:
    def __init__(self, environ):
        self.environ = environ
        self.method = environ.get("REQUEST_METHOD", "GET").upper()
        self.path = environ.get("PATH_INFO", "/") or "/"
        self.query = parse_qs(environ.get("QUERY_STRING", ""))
        self._body_parsed = False
        self._form_data: dict[str, list[str]] = {}
        self._files: dict[str, list[UploadedFile]] = {}
        self.cookies = self._parse_cookies(environ.get("HTTP_COOKIE", ""))
        self.user = auth.current_user(self.cookies.get(SESSION_COOKIE))

    @staticmethod
    def _parse_cookies(raw: str) -> dict[str, str]:
        cookies: dict[str, str] = {}
        if not raw:
            return cookies
        parts = raw.split(";")
        for part in parts:
            name, _, value = part.strip().partition("=")
            if name:
                cookies[name] = value
        return cookies

    def _parse_body(self) -> None:
        if self._body_parsed or self.method not in {"POST", "PUT"}:
            self._body_parsed = True
            return
        form = cgi.FieldStorage(fp=self.environ["wsgi.input"], environ=self.environ, keep_blank_values=True)
        if not form.list:
            self._body_parsed = True
            return
        for field in form.list:
            if field.filename:
                data = field.file.read()
                upload = UploadedFile(filename=field.filename, content_type=field.type or "", data=data)
                self._files.setdefault(field.name, []).append(upload)
            else:
                self._form_data.setdefault(field.name, []).append(field.value)
        self._body_parsed = True

    def getlist(self, name: str) -> list[str]:
        self._parse_body()
        return self._form_data.get(name, [])

    def post(self, name: str, default: Optional[str] = None) -> Optional[str]:
        values = self.getlist(name)
        return values[0] if values else default

    def file_items(self, name: str) -> list[UploadedFile]:
        self._parse_body()
        return self._files.get(name, [])

    def query_param(self, name: str, default: Optional[str] = None) -> Optional[str]:
        values = self.query.get(name)
        if not values:
            return default
        return values[0]


class Response:
    def __init__(self, *, status: str = "200 OK", body: bytes | str = b"", headers: Optional[list[tuple[str, str]]] = None):
        self.status = status
        self.body = body if isinstance(body, bytes) else body.encode("utf-8")
        self.headers = headers or []

    def add_header(self, name: str, value: str) -> None:
        self.headers.append((name, value))


def html_response(content: str, *, status: str = "200 OK", cookies: list[str] | None = None) -> Response:
    body = content.encode("utf-8")
    headers = [("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(body)))]
    if cookies:
        for cookie in cookies:
            headers.append(("Set-Cookie", cookie))
    return Response(status=status, body=body, headers=headers)


def redirect(location: str, *, cookies: list[str] | None = None) -> Response:
    headers = [("Location", location)]
    if cookies:
        for cookie in cookies:
            headers.append(("Set-Cookie", cookie))
    return Response(status="302 Found", body=b"", headers=headers)


def json_response(payload: dict, status: str = "200 OK") -> Response:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = [("Content-Type", "application/json"), ("Content-Length", str(len(data)))]
    return Response(status=status, body=data, headers=headers)


def make_cookie(name: str, value: str, *, max_age: Optional[int] = None, path: str = "/", http_only: bool = True) -> str:
    parts = [f"{name}={value}", f"Path={path}"]
    if max_age is not None:
        parts.append(f"Max-Age={max_age}")
    if http_only:
        parts.append("HttpOnly")
    return "; ".join(parts)


RouteHandler = Callable[[Request, dict[str, str]], Response]


class Router:
    def __init__(self):
        self.routes: list[tuple[str | None, re.Pattern[str], RouteHandler]] = []

    def add(self, method: str | None, pattern: str, handler: RouteHandler) -> None:
        compiled = re.compile(pattern)
        self.routes.append((method.upper() if method else None, compiled, handler))

    def resolve(self, request: Request) -> tuple[RouteHandler, dict[str, str]]:
        for method, pattern, handler in self.routes:
            if method and method != request.method:
                continue
            match = pattern.fullmatch(request.path)
            if match:
                return handler, match.groupdict()
        return not_found, {}


def not_found(request: Request, _: dict[str, str]) -> Response:
    content = templates.render(
        "base.html",
        context={
            "title": "404",
            "body_class": "page",
            "user_bar": "",
            "flash": "",
            "content": "<div class='empty'>Страница не найдена</div>",
        },
    )
    return html_response(content, status="404 Not Found")


router = Router()


def require_login(handler: RouteHandler) -> RouteHandler:
    def wrapped(request: Request, params: dict[str, str]) -> Response:
        if not request.user:
            return redirect("/login")
        return handler(request, params)

    return wrapped


def require_admin(handler: RouteHandler) -> RouteHandler:
    def wrapped(request: Request, params: dict[str, str]) -> Response:
        if not request.user or request.user["role"] != "admin":
            return redirect("/dashboard")
        return handler(request, params)

    return wrapped


def render_base(user: Optional[dict], *, title: str, content: str, flash: str = "") -> str:
    if user:
        user_bar = f"<div class='user-bar'><span>{templates.escape(user['full_name'])}</span>" \
                   f"<form method='post' action='/logout'><button type='submit'>Выход</button></form></div>"
    else:
        user_bar = ""
    return templates.render(
        "base.html",
        context={
            "title": templates.escape(title),
            "body_class": "page",
            "user_bar": user_bar,
            "flash": flash,
            "content": content,
        },
    )


def flash_block(message: str, level: str = "info") -> str:
    if not message:
        return ""
    return f"<div class='flash flash-{level}'>{templates.escape(message)}</div>"


def sanitize_filename(name: str) -> str:
    basename = os.path.basename(name)
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", basename)
    return cleaned or "file.bin"


def save_uploaded_file(upload: UploadedFile) -> str:
    ensure_media_dir()
    safe_name = sanitize_filename(upload.filename or "file")
    stamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    rand = secrets.token_hex(4)
    relative_name = f"{stamp}_{rand}_{safe_name}"
    destination = MEDIA_DIR / relative_name
    with open(destination, "wb") as fh:
        fh.write(upload.data)
    return relative_name


def delete_stored_file(relative_path: str | None) -> None:
    if not relative_path:
        return
    target = MEDIA_DIR / relative_path
    if target.exists():
        target.unlink()


def media_url(relative_path: str | None) -> str:
    if not relative_path:
        return ""
    return f"/media/{relative_path}"


def parse_db_datetime(value: str | None) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def format_dt(value: str | None) -> str:
    parsed = parse_db_datetime(value)
    if not parsed:
        return ""
    return parsed.strftime("%d.%m.%Y %H:%M")


def format_for_input(value: str | None) -> str:
    parsed = parse_db_datetime(value)
    if not parsed:
        return ""
    return parsed.strftime("%Y-%m-%dT%H:%M")


def parse_datetime_field(value: str | None) -> Optional[str]:
    if not value:
        return None
    try:
        dt = datetime.strptime(value, "%Y-%m-%dT%H:%M")
    except ValueError:
        return None
    return dt.isoformat(timespec="minutes")


def normalize_message_state(message: dict) -> dict:
    if message["status"] != "scheduled":
        return message
    publish_at = parse_db_datetime(message.get("publish_at"))
    if not publish_at:
        return message
    if publish_at <= datetime.utcnow():
        iso_value = publish_at.isoformat(timespec="seconds")
        database.mark_message_published(message["id"], iso_value)
        message["status"] = "published"
        message["published_at"] = iso_value
    return message


def status_badge(message: dict) -> str:
    status = message.get("status", "draft")
    label = {
        "draft": "Черновик",
        "scheduled": "Запланировано",
        "published": "Опубликовано",
    }.get(status, status)
    return f"<span class='status status-{status}'>{label}</span>"


def bot_access(request: Request, bot_id: int) -> tuple[Optional[dict], Optional[Response]]:
    bot = database.fetch_bot(bot_id)
    if not bot:
        content = render_base(request.user, title="Бот не найден", content="<div class='empty'>Бот не существует.</div>")
        return None, html_response(content, status="404 Not Found")
    if not request.user:
        return None, redirect("/login")
    if request.user["role"] == "admin":
        return bot, None
    allowed_ids = database.user_bot_ids(request.user["id"])
    if bot_id not in allowed_ids:
        return None, redirect("/dashboard")
    return bot, None


def format_errors(errors: list[str]) -> str:
    if not errors:
        return ""
    items = "".join(f"<li>{templates.escape(err)}</li>" for err in errors)
    return f"<div class='form-errors'><ul>{items}</ul></div>"


def select_options(selected: str | None, choices: list[tuple[str, str]]) -> str:
    rendered = []
    for value, label in choices:
        attr = " selected" if value == (selected or "") else ""
        rendered.append(
            f"<option value='{value}'{attr}>{templates.escape(label)}</option>"
        )
    return "".join(rendered)


def render_existing_media_fields(media_items: list[dict]) -> str:
    blocks = []
    for item in media_items:
        options = select_options(item.get("media_type"), MEDIA_CHOICES)
        link = f"<a href='{media_url(item['file_path'])}' target='_blank'>Открыть</a>"
        blocks.append(
            """
            <div class='field-row'>
              <label>Вложение #{id}</label>
              <div class='field-inline'>
                <select name='existing_media_type_{id}'>{options}</select>
                {link}
                <input type='file' name='existing_media_file_{id}' />
                <label><input type='checkbox' name='delete_media_{id}' value='1' /> Удалить</label>
              </div>
            </div>
            """.format(id=item["id"], options=options, link=link)
        )
    return "".join(blocks)


def render_new_media_fields() -> str:
    blocks = []
    for index in range(1, MAX_MEDIA_FIELDS + 1):
        options = select_options(None, MEDIA_CHOICES)
        blocks.append(
            """
            <div class='field-row'>
              <label>Новое вложение #{idx}</label>
              <div class='field-inline'>
                <select name='media_type_{idx}'>{options}</select>
                <input type='file' name='media_file_{idx}' />
              </div>
            </div>
            """.format(idx=index, options=options)
        )
    return "".join(blocks)


def render_existing_buttons(buttons: list[dict]) -> str:
    blocks = []
    for button in buttons:
        options = select_options(button.get("media_type"), BUTTON_CHOICES)
        media_link = (
            f"<a href='{media_url(button['media_path'])}' target='_blank'>Просмотр</a>"
            if button.get("media_path")
            else ""
        )
        blocks.append(
            """
            <div class='button-block'>
              <h4>Кнопка #{id}</h4>
              <div class='field-row'><label>Текст кнопки</label><input type='text' name='existing_button_label_{id}' value='{label}' /></div>
              <div class='field-row'><label>Ответ пользователю</label><textarea name='existing_button_text_{id}'>{text}</textarea></div>
              <div class='field-row'>
                <label>Медиа при нажатии</label>
                <div class='field-inline'>
                  <select name='existing_button_media_type_{id}'>{options}</select>
                  {media_link}
                  <input type='file' name='existing_button_media_{id}' />
                </div>
              </div>
              <div class='field-row'><label>Подпись кнопки назад</label><input type='text' name='existing_button_back_{id}' value='{back}' /></div>
              <div class='field-row'><label>Порядок</label><input type='number' name='existing_button_order_{id}' value='{order}' /></div>
              <label class='inline'><input type='checkbox' name='delete_button_{id}' value='1' /> Удалить кнопку</label>
            </div>
            """.format(
                id=button["id"],
                label=templates.escape(button.get("label", "")),
                text=templates.escape(button.get("text_content", "") or ""),
                options=options,
                media_link=media_link,
                back=templates.escape(button.get("back_label", "") or "Назад"),
                order=button.get("order_index", 0),
            )
        )
    return "".join(blocks)


def render_new_buttons() -> str:
    blocks = []
    for index in range(1, MAX_BUTTON_FIELDS + 1):
        options = select_options("", BUTTON_CHOICES)
        blocks.append(
            """
            <div class='button-block'>
              <h4>Новая кнопка #{idx}</h4>
              <div class='field-row'><label>Текст кнопки</label><input type='text' name='button_label_{idx}' /></div>
              <div class='field-row'><label>Ответ пользователю</label><textarea name='button_text_{idx}'></textarea></div>
              <div class='field-row'>
                <label>Медиа при нажатии</label>
                <div class='field-inline'>
                  <select name='button_media_type_{idx}'>{options}</select>
                  <input type='file' name='button_media_file_{idx}' />
                </div>
              </div>
              <div class='field-row'><label>Подпись кнопки назад</label><input type='text' name='button_back_label_{idx}' value='Назад' /></div>
              <div class='field-row'><label>Порядок</label><input type='number' name='button_order_{idx}' value='{idx}' /></div>
            </div>
            """.format(idx=index, options=options)
        )
    return "".join(blocks)


def message_form_content(
    *,
    bot: dict,
    message: dict,
    attachments: list[dict],
    buttons: list[dict],
    errors: list[str],
    is_start: bool,
) -> str:
    heading = "Стартовое сообщение" if is_start else ("Редактирование" if message.get("id") else "Новое сообщение")
    publish_option = "now"
    if not is_start:
        if message.get("status") == "scheduled":
            publish_option = "schedule"
        elif message.get("status") == "draft":
            publish_option = "draft"
    scheduled_value = format_for_input(message.get("publish_at"))
    errors_html = format_errors(errors)
    existing_media_html = render_existing_media_fields(attachments) if attachments else ""
    existing_buttons_html = render_existing_buttons(buttons) if buttons else ""
    content = f"""
    <section class='panel'>
      <h1>{templates.escape(bot['name'])} · {heading}</h1>
      {errors_html}
      <form method='post' enctype='multipart/form-data'>
        <div class='field-row'><label>Заголовок</label><input type='text' name='title' value='{templates.escape(message.get('title',''))}' required /></div>
        <div class='field-row'><label>Текст сообщения</label><textarea name='body'>{templates.escape(message.get('body','') or '')}</textarea></div>
        <label class='inline'><input type='checkbox' name='keep_alive' {'checked' if message.get('keep_alive') else ''}/> Не удалять после следующего сообщения</label>
    """
    if not is_start:
        publish_now_checked = "checked" if publish_option == "now" else ""
        draft_checked = "checked" if publish_option == "draft" else ""
        schedule_checked = "checked" if publish_option == "schedule" else ""
        content += f"""
        <fieldset class='fieldset'>
          <legend>Публикация</legend>
          <label><input type='radio' name='publish_option' value='now' {publish_now_checked}/> Опубликовать сразу</label>
          <label><input type='radio' name='publish_option' value='draft' {draft_checked}/> Сохранить как черновик</label>
          <label><input type='radio' name='publish_option' value='schedule' {schedule_checked}/> Запланировать</label>
          <div class='field-row'><label>Дата и время</label><input type='datetime-local' name='scheduled_for' value='{scheduled_value}' /></div>
        </fieldset>
        """
    content += "<h3>Медиа</h3>" + existing_media_html + render_new_media_fields()
    content += "<h3>Кнопки</h3>" + existing_buttons_html + render_new_buttons()
    content += "<div class='actions'><button class='btn' type='submit'>Сохранить</button></div></form></section>"
    return content


def process_message_post(
    request: Request,
    *,
    bot: dict,
    message: dict,
    attachments: list[dict],
    buttons: list[dict],
    is_start: bool,
) -> tuple[bool, list[str]]:
    errors: list[str] = []
    title = (request.post("title") or "").strip()
    body = request.post("body") or ""
    keep_alive = bool(request.post("keep_alive"))
    if not title:
        errors.append("Укажите заголовок")
    status = message.get("status", "draft")
    publish_at_value: Optional[str] = message.get("publish_at")
    published_at_value: Optional[str] = message.get("published_at")
    if is_start:
        status = "published"
        publish_at_value = None
        published_at_value = published_at_value or datetime.utcnow().isoformat(timespec="seconds")
    else:
        publish_option = request.post("publish_option") or "draft"
        if publish_option not in {"now", "draft", "schedule"}:
            publish_option = "draft"
        if publish_option == "now":
            status = "published"
            publish_at_value = None
            published_at_value = datetime.utcnow().isoformat(timespec="seconds")
        elif publish_option == "schedule":
            scheduled_for = parse_datetime_field(request.post("scheduled_for"))
            if not scheduled_for:
                errors.append("Укажите дату публикации")
            else:
                status = "scheduled"
                publish_at_value = scheduled_for
                published_at_value = None
        else:
            status = "draft"
            publish_at_value = None
            published_at_value = None

    existing_media_ops = []
    for item in attachments:
        field_prefix = f"existing_media_type_{item['id']}"
        media_type = request.post(field_prefix) or item.get("media_type")
        if media_type not in MEDIA_TYPES:
            errors.append("Выберите тип вложения")
            media_type = item.get("media_type")
        delete_flag = bool(request.post(f"delete_media_{item['id']}"))
        uploads = request.file_items(f"existing_media_file_{item['id']}")
        upload = uploads[0] if uploads else None
        item["media_type"] = media_type
        existing_media_ops.append(
            {
                "id": item["id"],
                "delete": delete_flag,
                "type": media_type,
                "file": upload,
                "path": item.get("file_path"),
            }
        )

    new_media_ops = []
    for index in range(1, MAX_MEDIA_FIELDS + 1):
        media_type = request.post(f"media_type_{index}")
        uploads = request.file_items(f"media_file_{index}")
        upload = uploads[0] if uploads else None
        if not media_type and not upload:
            continue
        if not media_type or media_type not in MEDIA_TYPES:
            errors.append("Укажите тип для нового вложения")
            continue
        if not upload:
            errors.append("Добавьте файл для нового вложения")
            continue
        new_media_ops.append({"type": media_type, "file": upload})

    existing_button_ops = []
    for button in buttons:
        delete_flag = bool(request.post(f"delete_button_{button['id']}"))
        label_value = (request.post(f"existing_button_label_{button['id']}") or "").strip()
        text_value = request.post(f"existing_button_text_{button['id']}") or ""
        media_type = request.post(f"existing_button_media_type_{button['id']}") or ""
        if media_type not in BUTTON_MEDIA_TYPES:
            errors.append("Неверный тип медиа в кнопке")
            media_type = button.get("media_type") or ""
        uploads = request.file_items(f"existing_button_media_{button['id']}")
        upload = uploads[0] if uploads else None
        back_label = (request.post(f"existing_button_back_{button['id']}") or button.get("back_label") or "Назад").strip()
        try:
            order_index = int(request.post(f"existing_button_order_{button['id']}") or button.get("order_index") or 0)
        except ValueError:
            order_index = 0
        if not delete_flag and not label_value:
            errors.append("Укажите текст кнопки")
        button.update(
            {
                "label": label_value,
                "text_content": text_value,
                "media_type": media_type,
                "back_label": back_label,
                "order_index": order_index,
            }
        )
        existing_button_ops.append(
            {
                "id": button["id"],
                "delete": delete_flag,
                "label": label_value,
                "text": text_value,
                "media_type": media_type,
                "file": upload,
                "path": button.get("media_path"),
                "back": back_label,
                "order": order_index,
            }
        )

    new_button_ops = []
    for index in range(1, MAX_BUTTON_FIELDS + 1):
        label_value = (request.post(f"button_label_{index}") or "").strip()
        text_value = request.post(f"button_text_{index}") or ""
        media_type = request.post(f"button_media_type_{index}") or ""
        uploads = request.file_items(f"button_media_file_{index}")
        upload = uploads[0] if uploads else None
        back_label = (request.post(f"button_back_label_{index}") or "Назад").strip()
        try:
            order_index = int(request.post(f"button_order_{index}") or index)
        except ValueError:
            order_index = index
        if not (label_value or text_value or upload):
            continue
        if not label_value:
            errors.append("Для новой кнопки нужен текст")
        if media_type and media_type not in MEDIA_TYPES:
            errors.append("Неверный тип медиа для кнопки")
        if upload and not media_type:
            errors.append("Выберите тип медиа для файла кнопки")
        new_button_ops.append(
            {
                "label": label_value,
                "text": text_value,
                "media_type": media_type,
                "file": upload,
                "back": back_label,
                "order": order_index,
            }
        )

    if errors:
        message.update(
            {
                "title": title,
                "body": body,
                "keep_alive": keep_alive,
                "status": status,
                "publish_at": publish_at_value,
                "published_at": published_at_value,
            }
        )
        return False, errors

    payload = {
        "id": message.get("id"),
        "bot_id": bot["id"],
        "title": title,
        "body": body,
        "keep_alive": keep_alive,
        "status": status,
        "publish_at": publish_at_value,
        "published_at": published_at_value,
        "created_by": request.user["id"],
        "is_start": 1 if is_start else 0,
    }
    message_id = database.upsert_message(payload)
    message["id"] = message_id

    for op in existing_media_ops:
        if op["delete"]:
            database.delete_media(op["id"])
            delete_stored_file(op["path"])
            continue
        new_path = None
        if op["file"]:
            new_path = save_uploaded_file(op["file"])
            delete_stored_file(op["path"])
        database.update_media(op["id"], media_type=op["type"], file_path=new_path)

    for op in new_media_ops:
        new_path = save_uploaded_file(op["file"])
        database.add_media(message_id, op["type"], new_path)

    for op in existing_button_ops:
        if op["delete"]:
            database.delete_button(op["id"])
            delete_stored_file(op["path"])
            continue
        media_path = op["path"]
        if op["file"]:
            media_path = save_uploaded_file(op["file"])
            delete_stored_file(op["path"])
        if not op["media_type"]:
            media_path = None
        database.update_button(
            op["id"],
            label=op["label"] or "Кнопка",
            text_content=op["text"],
            media_type=op["media_type"] or None,
            media_path=media_path,
            back_label=op["back"],
            order_index=op["order"],
        )

    for op in new_button_ops:
        media_path = None
        if op["file"]:
            media_path = save_uploaded_file(op["file"])
        database.add_button(
            message_id,
            label=op["label"] or "Кнопка",
            text_content=op["text"],
            media_type=op["media_type"] or None,
            media_path=media_path,
            back_label=op["back"],
            order_index=op["order"],
        )

    return True, []

def build_message_list(messages: list[dict]) -> str:
    if not messages:
        return "<p class='empty'>Пока нет сообщений.</p>"
    items = []
    for message in messages:
        message = normalize_message_state(message)
        media_count = len(database.list_media(message["id"]))
        button_count = len(database.list_buttons(message["id"]))
        scheduled = format_dt(message.get("publish_at"))
        published = format_dt(message.get("published_at"))
        keep_flag = "Да" if message.get("keep_alive") else "Нет"
        items.append(
            """
            <li class='message-card'>
              <div>
                <div class='message-title'>{title}</div>
                <div class='message-meta'>{status} | Медиа: {media_count} | Кнопки: {button_count}</div>
                <div class='message-meta'>План: {scheduled} | Опубликовано: {published} | В истории: {keep}</div>
              </div>
              <div class='message-actions'>
                <a class='btn btn-link' href='/messages/{mid}/edit'>Редактировать</a>
              </div>
            </li>
            """.format(
                title=templates.escape(message["title"]),
                status=status_badge(message),
                media_count=media_count,
                button_count=button_count,
                scheduled=scheduled or "—",
                published=published or "—",
                keep=keep_flag,
                mid=message["id"],
            )
        )
    return "<ul class='message-list'>" + "".join(items) + "</ul>"


def dashboard_view(request: Request, _: dict[str, str]) -> Response:
    bots = database.list_bots_for_user(request.user)
    cards = []
    for bot in bots:
        cards.append(
            """
            <li class='card'>
              <h3>{name}</h3>
              <p>{description}</p>
              <a class='btn' href='/bots/{bid}'>Управлять</a>
            </li>
            """.format(
                name=templates.escape(bot["name"]),
                description=templates.escape(bot.get("description", "") or ""),
                bid=bot["id"],
            )
        )
    bots_html = "<ul class='card-grid'>" + "".join(cards) + "</ul>" if cards else "<p class='empty'>Ботов пока нет.</p>"
    admin_tools = ""
    if request.user["role"] == "admin":
        admin_tools = (
            "<div class='actions'>"
            "<a class='btn btn-secondary' href='/bots/new'>Добавить бота</a>"
            "<a class='btn btn-secondary' href='/users/new'>Новый пользователь</a>"
            "</div>"
        )
    content = f"<section class='panel'><h1>Доступные боты</h1>{admin_tools}{bots_html}</section>"
    flash = flash_block("Изменения сохранены" if request.query_param("saved") else "")
    return html_response(render_base(request.user, title="Панель", content=content, flash=flash))


def home_view(request: Request, _: dict[str, str]) -> Response:
    if request.user:
        return redirect("/dashboard")
    return redirect("/login")


def login_view(request: Request, _: dict[str, str]) -> Response:
    error = ""
    if request.method == "POST":
        email = (request.post("email") or "").strip().lower()
        password = request.post("password") or ""
        user = database.fetch_user_by_email(email)
        if not user or not auth.verify_password(password, user["password_hash"]):
            error = "Неверный логин или пароль"
        else:
            session_value = auth.encode_session(auth.SessionData(user_id=user["id"]))
            cookie = make_cookie(SESSION_COOKIE, session_value)
            return redirect("/dashboard", cookies=[cookie])
    error_block = flash_block(error, "error") if error else ""
    content = templates.render(
        "login.html",
        context={"error": error_block},
    )
    return html_response(content)


def logout_view(request: Request, _: dict[str, str]) -> Response:
    target = "/login" if not request.user else "/dashboard"
    if request.method != "POST":
        return redirect(target)
    cookie = make_cookie(SESSION_COOKIE, "", max_age=0)
    return redirect("/login", cookies=[cookie])


def bot_detail_view(request: Request, params: dict[str, str]) -> Response:
    bot_id = int(params["bot_id"])
    bot, failure = bot_access(request, bot_id)
    if failure:
        return failure
    all_messages = database.list_messages(bot_id, include_start=True)
    start_message = next((m for m in all_messages if m["is_start"]), None)
    messages = [normalize_message_state(m) for m in all_messages if not m["is_start"]]
    start_block = ""
    if start_message:
        attachments = len(database.list_media(start_message["id"]))
        buttons = len(database.list_buttons(start_message["id"]))
        start_block = (
            "<div class='start-message'>"
            f"<strong>Стартовое сообщение:</strong> {templates.escape(start_message['title'])}"
            f"<div>Медиа: {attachments} | Кнопки: {buttons}</div>"
            "<a class='btn btn-link' href='/bots/{bot_id}/start-message'>Редактировать</a>"
            "</div>"
        ).format(bot_id=bot_id)
    else:
        start_block = (
            "<div class='start-message empty'>"
            "Стартовое сообщение еще не создано."
            "<a class='btn btn-link' href='/bots/{bot_id}/start-message'>Создать</a>"
            "</div>"
        ).format(bot_id=bot_id)
    messages_html = build_message_list(messages)
    actions = (
        "<div class='actions'>"
        f"<a class='btn' href='/bots/{bot_id}/messages/new'>Новое сообщение</a>"
        f"<a class='btn btn-secondary' href='/bots/{bot_id}/feed'>API бота</a>"
        "</div>"
    ).format(bot_id=bot_id)
    content = (
        f"<section class='panel'><h1>{templates.escape(bot['name'])}</h1>"
        f"<p>{templates.escape(bot.get('description', '') or '')}</p>"
        f"{start_block}{actions}{messages_html}</section>"
    )
    flash = flash_block("Изменения сохранены" if request.query_param("saved") else "")
    return html_response(render_base(request.user, title=bot["name"], content=content, flash=flash))


def message_create_view(request: Request, params: dict[str, str]) -> Response:
    bot_id = int(params["bot_id"])
    bot, failure = bot_access(request, bot_id)
    if failure:
        return failure
    message = {"title": "", "body": "", "keep_alive": 0, "status": "draft", "is_start": 0}
    attachments: list[dict] = []
    buttons: list[dict] = []
    errors: list[str] = []
    if request.method == "POST":
        success, errors = process_message_post(
            request,
            bot=bot,
            message=message,
            attachments=attachments,
            buttons=buttons,
            is_start=False,
        )
        if success:
            return redirect(f"/bots/{bot_id}?saved=1")
    content = message_form_content(
        bot=bot,
        message=message,
        attachments=attachments,
        buttons=buttons,
        errors=errors,
        is_start=False,
    )
    return html_response(render_base(request.user, title="Сообщение", content=content))


def message_edit_view(request: Request, params: dict[str, str]) -> Response:
    message_id = int(params["message_id"])
    message = database.fetch_message(message_id)
    if not message:
        return not_found(request, {})
    bot, failure = bot_access(request, message["bot_id"])
    if failure:
        return failure
    attachments = database.list_media(message_id)
    buttons = database.list_buttons(message_id)
    errors: list[str] = []
    if request.method == "POST":
        success, errors = process_message_post(
            request,
            bot=bot,
            message=message,
            attachments=attachments,
            buttons=buttons,
            is_start=bool(message.get("is_start")),
        )
        if success:
            target = f"/bots/{message['bot_id']}?saved=1"
            if message.get("is_start"):
                target = f"/bots/{message['bot_id']}/start-message?saved=1"
            return redirect(target)
    content = message_form_content(
        bot=bot,
        message=message,
        attachments=attachments,
        buttons=buttons,
        errors=errors,
        is_start=bool(message.get("is_start")),
    )
    flash = flash_block("Изменения сохранены" if request.query_param("saved") else "")
    return html_response(render_base(request.user, title="Сообщение", content=content, flash=flash))


def start_message_view(request: Request, params: dict[str, str]) -> Response:
    bot_id = int(params["bot_id"])
    bot, failure = bot_access(request, bot_id)
    if failure:
        return failure
    existing = database.active_start_message(bot_id)
    if not existing:
        existing = {
            "id": None,
            "bot_id": bot_id,
            "title": "Стартовое сообщение",
            "body": "",
            "keep_alive": 1,
            "status": "published",
            "is_start": 1,
        }
    attachments = database.list_media(existing["id"]) if existing.get("id") else []
    buttons = database.list_buttons(existing["id"]) if existing.get("id") else []
    errors: list[str] = []
    if request.method == "POST":
        success, errors = process_message_post(
            request,
            bot=bot,
            message=existing,
            attachments=attachments,
            buttons=buttons,
            is_start=True,
        )
        if success:
            return redirect(f"/bots/{bot_id}/start-message?saved=1")
    flash = flash_block("Изменения сохранены" if request.query_param("saved") else "")
    content = message_form_content(
        bot=bot,
        message=existing,
        attachments=attachments,
        buttons=buttons,
        errors=errors,
        is_start=True,
    )
    return html_response(render_base(request.user, title="Стартовое сообщение", content=content, flash=flash))


def bot_form_view(request: Request, params: dict[str, str]) -> Response:
    bot_id = params.get("bot_id")
    bot = database.fetch_bot(int(bot_id)) if bot_id else None
    if bot_id and not bot:
        return not_found(request, {})
    if not bot:
        bot = {"name": "", "description": "", "slug": "", "token": ""}
    errors: list[str] = []
    if request.method == "POST":
        name = (request.post("name") or "").strip()
        slug = (request.post("slug") or "").strip()
        description = request.post("description") or ""
        token = request.post("token") or ""
        if not name:
            errors.append("Введите название бота")
        if not errors:
            new_id = database.save_bot(
                bot_id=int(bot_id) if bot_id else None,
                name=name,
                slug=slug or None,
                description=description,
                token=token or None,
            )
            manager_ids = []
            for value in request.getlist("managers"):
                try:
                    manager_ids.append(int(value))
                except ValueError:
                    continue
            database.replace_bot_assignments(new_id, manager_ids)
            return redirect(f"/bots/{new_id}?saved=1")
        bot.update({"name": name, "slug": slug, "description": description, "token": token})
    assignments = database.bot_content_manager_ids(bot.get("id")) if bot.get("id") else set()
    managers = database.list_content_managers()
    manager_checkboxes = []
    for manager in managers:
        checked = "checked" if manager["id"] in assignments else ""
        manager_checkboxes.append(
            f"<label><input type='checkbox' name='managers' value='{manager['id']}' {checked}/> {templates.escape(manager['full_name'])}</label>"
        )
    manager_html = "".join(manager_checkboxes) if manager_checkboxes else "<p class='empty'>Нет контент-менеджеров</p>"
    heading = "Новый бот" if not bot_id else "Редактирование бота"
    content = f"""
    <section class='panel'>
      <h1>{heading}</h1>
      {format_errors(errors)}
      <form method='post'>
        <div class='field-row'><label>Название</label><input type='text' name='name' value='{templates.escape(bot.get('name',''))}' required /></div>
        <div class='field-row'><label>Slug</label><input type='text' name='slug' value='{templates.escape(bot.get('slug','') or '')}' /></div>
        <div class='field-row'><label>Token</label><input type='text' name='token' value='{templates.escape(bot.get('token','') or '')}' /></div>
        <div class='field-row'><label>Описание</label><textarea name='description'>{templates.escape(bot.get('description','') or '')}</textarea></div>
        <h3>Контент-менеджеры</h3>
        <div class='checkbox-group'>{manager_html}</div>
        <div class='actions'><button class='btn' type='submit'>Сохранить</button></div>
      </form>
    </section>
    """
    return html_response(render_base(request.user, title=heading, content=content))


def user_form_view(request: Request, _: dict[str, str]) -> Response:
    bots = database.list_bots()
    errors: list[str] = []
    full_name = request.post("full_name") or ""
    email = request.post("email") or ""
    role = request.post("role") or "content"
    if request.method == "POST":
        password = request.post("password") or ""
        if not full_name.strip():
            errors.append("Укажите имя")
        if "@" not in email:
            errors.append("Укажите корректный email")
        if len(password) < 6:
            errors.append("Минимум 6 символов в пароле")
        if database.fetch_user_by_email(email.strip().lower()):
            errors.append("Пользователь уже существует")
        if role not in {"admin", "content"}:
            role = "content"
        if not errors:
            user_id = database.create_user(
                email.strip().lower(),
                full_name.strip(),
                auth.hash_password(password),
                role,
            )
            if role == "content":
                bot_ids = []
                for value in request.getlist("bot_ids"):
                    try:
                        bot_ids.append(int(value))
                    except ValueError:
                        continue
                database.replace_user_assignments(user_id, bot_ids)
            return redirect("/dashboard?saved=1")
    checkboxes = []
    for bot in bots:
        checkboxes.append(
            f"<label><input type='checkbox' name='bot_ids' value='{bot['id']}'/> {templates.escape(bot['name'])}</label>"
        )
    bots_html = "".join(checkboxes) if checkboxes else "<p class='empty'>Создайте бота, чтобы назначить его менеджеру.</p>"
    content = f"""
    <section class='panel'>
      <h1>Новый пользователь</h1>
      {format_errors(errors)}
      <form method='post'>
        <div class='field-row'><label>Имя</label><input type='text' name='full_name' value='{templates.escape(full_name)}' /></div>
        <div class='field-row'><label>Email</label><input type='email' name='email' value='{templates.escape(email)}' /></div>
        <div class='field-row'><label>Пароль</label><input type='password' name='password' /></div>
        <div class='field-row'>
          <label>Роль</label>
          <select name='role'>
            {select_options(role, [('content','Контент-менеджер'),('admin','Админ')])}
          </select>
        </div>
        <h3>Доступные боты</h3>
        <div class='checkbox-group'>{bots_html}</div>
        <div class='actions'><button class='btn' type='submit'>Создать</button></div>
      </form>
    </section>
    """
    return html_response(render_base(request.user, title="Новый пользователь", content=content))


def serialize_message(message: dict) -> dict:
    media_items = database.list_media(message["id"])
    buttons = database.list_buttons(message["id"])
    return {
        "id": message["id"],
        "title": message.get("title"),
        "body": message.get("body"),
        "keep_alive": bool(message.get("keep_alive")),
        "status": message.get("status"),
        "publish_at": message.get("publish_at"),
        "published_at": message.get("published_at"),
        "is_start": bool(message.get("is_start")),
        "media": [
            {"id": item["id"], "type": item["media_type"], "url": media_url(item["file_path"])}
            for item in media_items
        ],
        "buttons": [
            {
                "id": button["id"],
                "label": button.get("label"),
                "text": button.get("text_content"),
                "media_type": button.get("media_type"),
                "media_url": media_url(button.get("media_path")),
                "back_label": button.get("back_label"),
                "order": button.get("order_index"),
            }
            for button in buttons
        ],
    }


def bot_feed_view(request: Request, params: dict[str, str]) -> Response:
    bot_id = int(params["bot_id"])
    bot = database.fetch_bot(bot_id)
    if not bot:
        return json_response({"error": "bot_not_found"}, status="404 Not Found")
    start_message = database.active_start_message(bot_id)
    latest = None
    for message in database.list_messages(bot_id, include_start=False):
        normalize_message_state(message)
        if message["status"] == "published":
            latest = message
            break
    payload = {
        "bot": {"id": bot["id"], "name": bot["name"], "description": bot.get("description")},
        "start_message": serialize_message(start_message) if start_message else None,
        "latest_message": serialize_message(latest) if latest else None,
    }
    return json_response(payload)


def static_view(request: Request, params: dict[str, str]) -> Response:
    rel_path = params.get("path", "")
    target = (STATIC_DIR / rel_path).resolve()
    if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.exists():
        return not_found(request, {})
    data = target.read_bytes()
    content_type = "text/css" if target.suffix == ".css" else "application/octet-stream"
    headers = [("Content-Type", content_type), ("Content-Length", str(len(data)))]
    return Response(status="200 OK", body=data, headers=headers)


def media_view(request: Request, params: dict[str, str]) -> Response:
    rel_path = params.get("path", "")
    target = (MEDIA_DIR / rel_path).resolve()
    if not str(target).startswith(str(MEDIA_DIR.resolve())) or not target.exists():
        return not_found(request, {})
    data = target.read_bytes()
    headers = [("Content-Type", "application/octet-stream"), ("Content-Length", str(len(data)))]
    return Response(status="200 OK", body=data, headers=headers)


router.add(None, r"/static/(?P<path>.+)", static_view)
router.add(None, r"/media/(?P<path>.+)", media_view)
router.add(None, r"/", home_view)
router.add(None, r"/login", login_view)
router.add(None, r"/logout", logout_view)
router.add(None, r"/dashboard", require_login(dashboard_view))
router.add(None, r"/bots/new", require_admin(bot_form_view))
router.add(None, r"/bots/(?P<bot_id>\d+)/edit", require_admin(bot_form_view))
router.add(None, r"/users/new", require_admin(user_form_view))
router.add(None, r"/bots/(?P<bot_id>\d+)", require_login(bot_detail_view))
router.add(None, r"/bots/(?P<bot_id>\d+)/start-message", require_login(start_message_view))
router.add(None, r"/bots/(?P<bot_id>\d+)/messages/new", require_login(message_create_view))
router.add(None, r"/messages/(?P<message_id>\d+)/edit", require_login(message_edit_view))
router.add(None, r"/bots/(?P<bot_id>\d+)/feed", bot_feed_view)


def application(environ, start_response):
    request = Request(environ)
    handler, params = router.resolve(request)
    response = handler(request, params)
    start_response(response.status, response.headers)
    return [response.body]
