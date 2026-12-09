"""SQL for a test that writes a row of system_settings straight to the database, as app/core/settings_store.py writes it.

A write through the store moves the row's version on by one and sets updated_at. Each process of a running stack
keeps one copy of the general settings (the row 'global') with that stamp and reads the row again only when the stamp
moves, so a write that leaves both alone is never seen there until the process restarts, and neither is the restore
that follows it. Every statement here moves the stamp. test_settings_rows.py pins that the tests write the table only
in ways that do. Imported by the test modules that need it; holds no tests.
"""

# What a write adds to its SET list: the stamp moves as the store's own UPDATE moves it.
MOVE_STAMP = "version = coalesce(version, 0) + 1, updated_at = (now() AT TIME ZONE 'utc')"


def _quoted(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def set_value(expression: str, key: str = "global") -> str:
    """The UPDATE that sets the row ``key``'s value to ``expression``, an SQL expression of type json (it may read
    the current ``value``), and moves its stamp."""
    return f"UPDATE system_settings SET value = {expression}, {MOVE_STAMP} WHERE key = {_quoted(key)}"


def set_json(text: str, key: str = "global") -> str:
    """The UPDATE that sets the row ``key``'s value to the JSON ``text``, and moves its stamp."""
    return set_value(_quoted(text) + "::json", key)


def ensure_row(key: str = "global", value: str = "{}") -> str:
    """The INSERT that makes the row ``key`` with ``value`` (JSON text) when there is none, stamped as the store
    stamps a new row; an existing row is left as it is."""
    return ("INSERT INTO system_settings (key, value, version, updated_at) "
            f"VALUES ({_quoted(key)}, {_quoted(value)}::json, 1, (now() AT TIME ZONE 'utc')) "
            "ON CONFLICT (key) DO NOTHING")
