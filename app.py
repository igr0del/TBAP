"""Entry point for the TBAP admin panel."""
from __future__ import annotations

from wsgiref.simple_server import make_server

from tbap_admin import auth, database, web

DEFAULT_ADMIN_EMAIL = "admin@tbap.local"
DEFAULT_ADMIN_PASSWORD = "Admin123!"


def main() -> None:
    database.init_db()
    database.ensure_default_admin(
        email=DEFAULT_ADMIN_EMAIL,
        password_hash=auth.hash_password(DEFAULT_ADMIN_PASSWORD),
    )
    port = 8000
    print(f"TBAP admin panel запущена на http://127.0.0.1:{port}")
    with make_server("0.0.0.0", port, web.application) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
