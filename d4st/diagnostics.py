"""Durable failure diagnostics.

When a run errors or aborts, d4st writes a self-contained ``<output>.diag.json`` that
captures what is needed to diagnose the failure AFTER the fact — no live monitoring (and no
AI watching it in real time) required. The bundle carries the resolved config, the exported
D4ST_* knobs, the session metadata, and the exception with its traceback, plus a plain-language
hint for common failures.

Safety: credentials are redacted (never written in the clear), URL query strings are stripped
(login APIs can carry creds in the query), and no finding bodies / response data (PHI) are
included — only metadata and the error. A diagnostic writer must never mask the original error,
so every entry point here is best-effort and never raises.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import re
import sys
import traceback as _tb

# keys whose presence means "this is a secret" — dropped from env + session meta
_SECRET_HINTS = ("password", "passwd", "pwd", "secret", "token", "rfid", "apikey",
                 "api_key", "authorization", "auth_token", "cookie", "bearer", "credential")

# strip the query string off any URL (login APIs put username/password in the query)
_URL_QUERY = re.compile(r"(https?://[^\s\"'<>]*?)\?[^\s\"'<>]*")
# belt-and-suspenders: redact bare cred-bearing query params anywhere
_BARE_CRED = re.compile(r"(?i)([?&](?:username|user|password|passwd|pwd|pass|token|rfid|apikey|api_key)=)[^&\s\"'<>]*")


def redact(text):
    """Strip credentials / URL query strings out of a string (returns non-strings unchanged)."""
    if not isinstance(text, str):
        return text
    s = _URL_QUERY.sub(r"\1?<redacted-query>", text)
    s = _BARE_CRED.sub(r"\1<redacted>", s)
    return s


def _redact_config(cfg: dict) -> dict:
    import copy
    try:
        c = copy.deepcopy(cfg)
    except Exception:  # noqa: BLE001
        return {}
    auth = c.get("auth")
    if isinstance(auth, dict):
        for block in (auth, auth.get("second") if isinstance(auth.get("second"), dict) else None):
            if not block:
                continue
            for k in ("username", "password"):
                if block.get(k):
                    block[k] = "<redacted>"
    return c


def _env_knobs(prefix: str = "D4ST_") -> dict:
    """The exported D4ST_* knobs (scope/flags/paths) — never a secret-looking one."""
    out = {}
    for k, v in sorted(os.environ.items()):
        if not k.startswith(prefix):
            continue
        if any(h in k.lower() for h in _SECRET_HINTS):
            continue
        out[k] = redact(v)
    return out


def _redact_session_meta(meta):
    if not isinstance(meta, dict):
        return None
    keep = {}
    for k, v in meta.items():
        if any(h in str(k).lower() for h in _SECRET_HINTS):
            continue
        keep[k] = redact(v)
    return keep


# (needle, second-needle-or-None, hint) — first match wins
_HINTS = (
    ("session invalid", "404",
     "The post-login validity probe returned 404. The login itself may have succeeded "
     "(check session_meta.login_status); the validity URL is wrong. Set auth validity_url / "
     "validity_marker in the profile to an authenticated-200 endpoint, or set auth.on_fail: "
     "unauth to scan unauthenticated instead of aborting."),
    ("session invalid", None,
     "The captured/minted session failed its post-login validity check. Inspect session_meta "
     "and the profile's validity settings."),
    ("no valid session", None,
     "No session could be captured and no reusable one existed. Check auth.profile and the "
     "credential env vars named by username_env / password_env."),
    ("timed out", None,
     "A login capture/mint timed out. Raise auth.capture_timeout_ms, and for a cold-start SPA "
     "enable auth.prewarm with a longer warm_seconds."),
    ("connection", "refused",
     "The target refused the connection. Confirm reachability/egress allow-listing from this box."),
    ("403", None,
     "The target returned 403 — often an edge allow-list (the box egress IP is not permitted), "
     "which auth cannot lift."),
)


def hint_for(message) -> str | None:
    m = (message or "").lower()
    for needle, second, hint in _HINTS:
        if needle in m and (second is None or second in m):
            return hint
    return None


def diag_path_for(out_path: str | None) -> str:
    base = os.path.splitext(out_path)[0] if out_path else "d4st"
    return base + ".diag.json"


def write_diag(out_path, *, phase, exc=None, error_message=None, config=None,
               config_path=None, target=None, session_meta=None, argv=None, extra=None):
    """Write ``<out_path>.diag.json`` and return its path (or None if it could not be written).

    Never raises. `phase` is where the failure happened (e.g. 'auth', 'scan'). Pass either `exc`
    (an exception, whose type/message/traceback are captured) or `error_message`.
    """
    try:
        path = diag_path_for(out_path)
        message = error_message if error_message is not None else (str(exc) if exc is not None else "")
        tb = None
        if exc is not None:
            tb = "".join(_tb.format_exception(type(exc), exc, exc.__traceback__))
        try:
            from . import __version__ as ver
        except Exception:  # noqa: BLE001
            ver = "unknown"
        doc = {
            "d4st_version": ver,
            "when": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            "phase": phase,
            "target": redact(target),
            "config_path": config_path,
            "config": _redact_config(config) if isinstance(config, dict) else None,
            "env": _env_knobs(),
            "session_meta": _redact_session_meta(session_meta),
            "error": {
                "type": type(exc).__name__ if exc is not None else None,
                "message": redact(message),
                "traceback": redact(tb),
            },
            "argv": [redact(a) for a in (argv if argv is not None else sys.argv)],
            "hint": hint_for(message),
        }
        if extra:
            doc["extra"] = extra
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2)
        return path
    except Exception:  # noqa: BLE001 - diagnostics must never mask the real error
        return None
