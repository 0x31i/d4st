"""Single-file engagement configuration — the auto-glue that replaces hand-set env vars.

One `engagement.yaml` per client declares the whole run: target, scope, auth (with creds), scan
profile, tuning knobs, an optional second account for the BOLA matrix, egress allow-list, and report
metadata. `d4st run engagement.yaml` then:
  1. captures a fresh session from the declared auth profile+creds (no separate `auth capture` step),
  2. derives + exports every D4ST_* knob the engine reads (scope, full-capture, JS depth, secret
     validation, method-tamper writes, JWT wordlist, verify egress, 2nd-account session), and
  3. runs the engagement.

So an operator configures a target ONCE in readable YAML instead of remembering ~8 environment
variables and a capture incantation. Env vars still work as per-run overrides (they win over config).
"""

from __future__ import annotations

import os
from urllib.parse import urlsplit


class ConfigError(Exception):
    pass


_DEFAULT_TUNING = {
    "full_capture": True,       # -> D4ST_FULL_CAPTURE
    "js_max": 8000,             # -> D4ST_JS_MAX
    "secret_validate": False,   # -> D4ST_SECRET_VALIDATE (live vendor check; egresses to 3rd party)
    "method_tamper_writes": False,   # -> D4ST_METHOD_TAMPER_WRITES (never mutates unless true)
    "jwt_wordlist": None,       # -> D4ST_JWT_WORDLIST (extra HS-secret guesses)
}


def load(path: str) -> dict:
    """Load + validate an engagement YAML, filling defaults. Returns a resolved config dict."""
    import yaml
    if not os.path.exists(path):
        raise ConfigError(f"engagement config not found: {path}")
    with open(path, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    if not isinstance(raw, dict):
        raise ConfigError("engagement config must be a YAML mapping")
    return resolve(raw, cfg_path=path)


def resolve(raw: dict, *, cfg_path: str = "") -> dict:
    target = (raw.get("target") or "").strip()
    if not target:
        raise ConfigError("engagement config requires a 'target' URL")
    host = urlsplit(target).hostname or ""
    if not host:
        raise ConfigError(f"target is not a valid URL: {target!r}")

    slug = _slug(raw.get("client") or host)
    cfg = {
        "client": raw.get("client") or host,
        "target": target,
        "host": host,
        "scope": [s.strip().lower() for s in (raw.get("scope") or [host]) if s and s.strip()],
        "profile": raw.get("profile") or "engagement",
        "depth": int(raw.get("depth") or 3),
        "output": raw.get("output") or f"results/{slug}.json",
        "tuning": {**_DEFAULT_TUNING, **(raw.get("tuning") or {})},
        "egress": raw.get("egress") or {},
        "report": raw.get("report") or {},
        "auth": _resolve_auth(raw.get("auth") or {}, slug),
        "_cfg_path": cfg_path,
    }
    return cfg


def _resolve_auth(a: dict, slug: str) -> dict:
    if not a:
        raise ConfigError("engagement config requires an 'auth' block (profile + creds or a session)")
    out = {
        "profile": a.get("profile"),
        "username": a.get("username") or (os.environ.get(a["username_env"]) if a.get("username_env") else None),
        "password": a.get("password") or (os.environ.get(a["password_env"]) if a.get("password_env") else None),
        "session": a.get("session") or f"sessions/{slug}.json",
        "reuse_if_fresh": bool(a.get("reuse_if_fresh", True)),
        "interactive": bool(a.get("interactive", False)),
        "method": (a.get("method") or "auto"),              # auto | capture | mint
        "capture_timeout_ms": a.get("capture_timeout_ms"),  # login capture/mint timeout (ms); 30000 downstream default
        "prewarm": bool(a.get("prewarm", False)),           # cold-start SPA: GET origin + settle before capture
        "warm_seconds": a.get("warm_seconds"),              # settle seconds when prewarm (60 downstream default)
        "on_fail": str(a.get("on_fail") or "abort").strip().lower(),  # abort | unauth (fall back to an unauth scan)
        "second": None,
    }
    if out["on_fail"] not in ("abort", "unauth"):
        raise ConfigError("auth.on_fail must be 'abort' (default) or 'unauth'")
    sec = a.get("second")
    if sec:
        out["second"] = {
            "profile": sec.get("profile") or a.get("profile"),
            "username": sec.get("username") or (os.environ.get(sec["username_env"]) if sec.get("username_env") else None),
            "password": sec.get("password") or (os.environ.get(sec["password_env"]) if sec.get("password_env") else None),
            "session": sec.get("session") or f"sessions/{slug}-b.json",
        }
    return out


def apply_env(cfg: dict) -> dict:
    """Export the D4ST_* knobs derived from the config. Existing env vars WIN (per-run override).
    Returns a dict of what was set, for logging."""
    t = cfg["tuning"]
    set_map = {
        "D4ST_SCOPE_HOSTS": ",".join(cfg["scope"]),
        "D4ST_FULL_CAPTURE": "1" if t["full_capture"] else "0",
        "D4ST_JS_MAX": str(t["js_max"]),
        "D4ST_SECRET_VALIDATE": "1" if t["secret_validate"] else "",
        "D4ST_METHOD_TAMPER_WRITES": "1" if t["method_tamper_writes"] else "",
        "D4ST_JWT_WORDLIST": t.get("jwt_wordlist") or "",
    }
    # egress allow-list for the verify seatbelt: explicit IPs, or "auto" to detect the box's egress
    verify = cfg["egress"].get("verify_ips")
    if verify == "auto" or verify == ["auto"]:
        ip = _detect_egress_ip()
        if ip:
            set_map["D4ST_VERIFY_EGRESS_IPS"] = ip
    elif verify:
        set_map["D4ST_VERIFY_EGRESS_IPS"] = ",".join(verify) if isinstance(verify, list) else str(verify)

    applied = {}
    for k, v in set_map.items():
        if not v:
            continue
        if os.environ.get(k):          # a real per-run override already set — respect it
            applied[k] = os.environ[k] + " (env override)"
            continue
        os.environ[k] = v
        applied[k] = v
    return applied


def _detect_egress_ip() -> str:
    try:
        import httpx
        return (httpx.get("https://api.ipify.org", timeout=8).text or "").strip()
    except Exception:  # noqa: BLE001
        return ""


def _slug(s: str) -> str:
    import re
    return re.sub(r"[^A-Za-z0-9._-]+", "-", (s or "scan")).strip("-").lower() or "scan"


EXAMPLE = """\
# d4st engagement — one file per client. Run with:  d4st run engagement.yaml
client: "Example Health"                 # report label + default file slugs
target: https://app.example.com          # required
scope:                                    # hosts in scope (default: the target host only)
  - app.example.com
profile: engagement                       # scan policy (engagement | safe-deep | production-safe | ...)
depth: 3
output: results/example.json              # default: results/<client-slug>.json

auth:
  profile: d4st/auth/profiles/example.yaml   # login recipe (see `d4st auth init` to generate one)
  username_env: EXAMPLE_USER               # or: username: alice   (env is safer than plaintext)
  password_env: EXAMPLE_PASS               # or: password: ...
  session: sessions/example.json           # where the captured session is stored
  reuse_if_fresh: true                     # skip re-capture if the stored session is still valid
  method: auto                             # auto | capture (browser login) | mint (replay login API, DOM-free)
  capture_timeout_ms: 30000                # login capture/mint timeout; raise for slow/cold-start logins (e.g. 180000)
  prewarm: false                           # true: GET the origin + settle before a cold-start SPA login
  warm_seconds: 60                         # settle seconds when prewarm is true
  on_fail: abort                           # abort (default) | unauth: if the login fails, scan the
                                           #   target UNAUTHENTICATED instead of aborting. The failure
                                           #   is logged loudly and the report flags the target as
                                           #   "authentication failed - scanned unauthenticated".
  # second account unlocks the two-account horizontal BOLA/IDOR matrix:
  # second:
  #   username_env: EXAMPLE_USER_B
  #   password_env: EXAMPLE_PASS_B

tuning:
  full_capture: true          # Burp-grade full request/response proof on every finding
  js_max: 8000                # max JS bundles to deep-scan (chunk auto-expansion)
  secret_validate: false      # live-check disclosed keys (egresses to the vendor; opt-in)
  method_tamper_writes: false # probe POST/PUT/DELETE for BFLA (MUTATES; opt-in only)
  jwt_wordlist: null          # path to extra HS256 signing-secret guesses

egress:
  verify_ips: auto            # allow-list for the read-only verify seatbelt ("auto" = detect this host's egress)

report:
  client: "Example Health, Inc."
  ref: "External web app assessment"
"""


# --- suites -----------------------------------------------------------------
# A suite file groups several engagement configs under one umbrella (e.g. a whole
# "prod" or "staging" environment) so an operator runs the entire set with one
# command:  d4st run prod.yaml
#
# Each member is run as an ISOLATED subprocess (see cli.run), so members never
# share the D4ST_* environment apply_env mutates. A member is either a path to an
# engagement config or an unauthenticated target.

def is_suite(path: str) -> bool:
    """True if the YAML at path is a suite (declares a 'members' list)."""
    import yaml
    try:
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
    except Exception:  # noqa: BLE001
        return False
    return isinstance(raw, dict) and isinstance(raw.get("members"), list)


def load_suite(path: str) -> dict:
    """Load + validate a suite YAML. Returns {name, concurrency, members[], _dir}.

    members[] is a normalized job list; each job is one of:
      {"kind": "config", "name": str, "path": abs-path}
      {"kind": "unauth", "name": str, "url": str, "profile": str, "output": str|None}
    Member config paths are resolved relative to the suite file's directory.
    """
    import os
    import yaml
    from urllib.parse import urlsplit

    if not os.path.exists(path):
        raise ConfigError(f"suite config not found: {path}")
    with open(path, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    if not isinstance(raw, dict) or not isinstance(raw.get("members"), list):
        raise ConfigError("suite config must be a mapping with a 'members' list")

    base_dir = os.path.dirname(os.path.abspath(path))

    def _abs(p: str) -> str:
        return p if os.path.isabs(p) else os.path.normpath(os.path.join(base_dir, p))

    jobs = []
    for i, m in enumerate(raw["members"], 1):
        if isinstance(m, str):                       # bare path -> engagement config
            m = {"config": m}
        if not isinstance(m, dict):
            raise ConfigError(f"suite member #{i} must be a path string or a mapping")
        if m.get("unauth"):
            url = str(m["unauth"]).strip()
            host = urlsplit(url if "://" in url else "https://" + url).hostname or f"member{i}"
            jobs.append({
                "kind": "unauth",
                "name": str(m.get("name") or host),
                "url": url,
                "profile": str(m.get("profile") or "safe-deep"),
                "output": _abs(m["output"]) if m.get("output") else None,
            })
        elif m.get("config"):
            cfgp = _abs(str(m["config"]))
            if not os.path.exists(cfgp):
                raise ConfigError(f"suite member #{i} config not found: {cfgp}")
            name = str(m.get("name") or os.path.splitext(os.path.basename(cfgp))[0])
            jobs.append({"kind": "config", "name": name, "path": cfgp})
        else:
            raise ConfigError(f"suite member #{i} needs a 'config' path or an 'unauth' URL")

    if not jobs:
        raise ConfigError("suite config has no members")

    conc = raw.get("concurrency")
    conc = 1 if conc is None else int(conc)
    if conc < 1:
        raise ConfigError("suite 'concurrency' must be >= 1")

    return {
        "name": str(raw.get("suite") or raw.get("name") or os.path.basename(path)),
        "concurrency": conc,
        "members": jobs,
        "_dir": base_dir,
    }


SUITE_EXAMPLE = """\
# d4st suite — one umbrella for a whole environment. Run the entire set with:
#   d4st run prod.yaml
# Each member runs as an isolated subprocess (its own D4ST_* env), so members
# never contaminate each other. Member paths are relative to THIS file.
suite: "Example Production"
concurrency: 3                 # how many members to run at once (default 1 = sequential)
members:
  - app-ehr.yaml               # bare path = an engagement config (authenticated app)
  - app-portal.yaml
  - config: app-api.yaml       # explicit form (same thing)
    name: api                  # optional label for logs + the summary table
  - unauth: https://public.example.com   # an unauthenticated target (no config, no login)
    profile: safe-deep
    output: results/public.json
"""
