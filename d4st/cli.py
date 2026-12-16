"""d4st command-line interface."""

from __future__ import annotations

import json
import os
import re

import click
from rich.console import Console
from rich.table import Table

from . import __version__
from .config import Config
from .orchestrator.workflow import WorkflowRunner, load_workflow

console = Console()


_EPILOG = """\
\b
Getting started:
  d4st doctor              check the install is healthy
  d4st scan <url>          fingerprint a target and scan it (the easy button)
  d4st detect <url>        just fingerprint + print the recommended command
  d4st init                guided setup for an authenticated (logged-in) scan
Docs: https://github.com/0x31i/d4st
"""


@click.group(epilog=_EPILOG)
def main() -> None:
    """d4st: standalone open-source DAST appliance.

    New here? Run `d4st doctor` to check your install, then `d4st scan <url>`.
    """
    # Cosmetic startup banner — stderr-only + TTY-gated, so it never touches
    # stdout/JSON/reports (see d4st/art.py). No-op in pipelines and CI.
    from .art import banner
    banner()


@main.command()
def version() -> None:
    """Print the version."""
    console.print(f"d4st {__version__}")


@main.command()
@click.option("--workflow", "-w", default="core", help="Workflow name (bundled) or path.")
@click.option("--target", "-t", required=True, help="Target base URL.")
@click.option("--session", "-s", "session_path", default=None,
              help="Path to a captured storageState JSON (Phase 1). Omit for unauthenticated.")
@click.option("--allow-active", is_flag=True, default=False,
              help="Authorize active attack traffic for this target (required by active tools).")
@click.option("--dry-run", is_flag=True, default=False, help="Plan only; run no tools.")
@click.option("--force", is_flag=True, default=False,
              help="Scan even if the session fails its validity probe (not recommended).")
@click.option("--seed-url", "seed_url", multiple=True,
              help="Extra URL to seed the frontier (repeatable) — e.g. a known /api endpoint a "
                   "crawler won't find on a client-rendered SPA.")
@click.option("--seed-file", "seed_file", default=None,
              help="File of seed URLs (one per line) to add to the frontier.")
@click.option("--no-js-mine", "no_js_mine", is_flag=True, default=False,
              help="Disable automatic JS/route mining of the SPA shell for API endpoints.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit machine-readable JSON.")
def launch(workflow: str, target: str, session_path: str | None,
           allow_active: bool, dry_run: bool, force: bool,
           seed_url: tuple = (), seed_file: str | None = None, no_js_mine: bool = False,
           as_json: bool = False) -> None:
    """Run a scanning workflow against a target."""
    Config.from_env()  # loaded for side effects / future DB + egress wiring
    spec = load_workflow(workflow)

    session = None
    if session_path:
        with open(session_path, "r", encoding="utf-8") as fh:
            session = json.load(fh)
        # Gate: never scan logged-out. If the session fails its validity probe, abort loudly
        # instead of silently producing unauthenticated (garbage) results.
        if not dry_run:
            from .auth.session import Session
            from .auth.validity import is_session_valid
            sess = Session.from_dict(session)
            # Honor the captured validity marker if one was recorded; do NOT default to
            # 'Logout' (that false-negatives JWT-SPAs whose session is token-based, not a
            # server-rendered logout link). is_session_valid() is token-aware.
            marker = sess.meta.get("validity_marker") or None
            probe_url = sess.meta.get("validity_url") or sess.origin or target
            render_hint = sess.meta.get("validity_render")
            ok, note = is_session_valid(
                sess, probe_url, marker,
                render=(bool(render_hint) if render_hint is not None else None))
            # In --json mode these status lines must NOT go to stdout (they would prepend
            # non-JSON text to the findings document). Route them to stderr instead.
            if ok:
                if as_json:
                    click.echo(f"session valid: {note}", err=True)
                else:
                    console.print(f"[green]session valid[/green]: {note}")
            elif force:
                if as_json:
                    click.echo(f"session INVALID but --force set: {note}", err=True)
                else:
                    console.print(f"[yellow]session INVALID but --force set[/yellow]: {note}")
            else:
                raise click.ClickException(
                    f"session invalid ({note}); refusing to scan logged-out. Re-capture with "
                    f"`d4st auth capture` (check credentials), or pass --force to override."
                )

    # Build the seed list: explicit --seed-url / --seed-file, plus (for authed SPA scans) the
    # API endpoints JS-mined from the shell — so detection actually reaches the /api surface
    # Burp would, instead of just the root on a client-rendered app.
    _log = (lambda m: None) if as_json else console.print
    seeds: list[str] = list(seed_url)
    if seed_file:
        try:
            with open(seed_file, "r", encoding="utf-8") as fh:
                seeds += [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
        except OSError as exc:
            raise click.ClickException(f"cannot read --seed-file {seed_file!r}: {exc}")
    if session is not None and not no_js_mine and not dry_run:
        try:
            from .auth.session import Session
            from .jsanalysis import mine_api_endpoints
            _s = Session.from_dict(session)
            mined = mine_api_endpoints(target, cookie=_s.cookie_header(target), headers=_s.headers)
            if mined:
                _log(f"authed discovery: JS-mined {len(mined)} API endpoint(s) from the SPA shell")
                seeds += mined
        except Exception as exc:  # noqa: BLE001 — discovery is best-effort, never fatal
            _log(f"authed JS-mine skipped: {exc}")

    # OpenAPI/Swagger discovery: for an API-only app (Flutter/CanvasKit, headless API) the crawler
    # reaches ~1 URL and JS-mining finds little — the spec IS the sitemap. Probe conventional spec
    # paths and, if found, seed every documented endpoint so detectors cover the real API surface.
    # This is the depth an `engagement` scan already gets; `launch` was missing it (why some
    # API-only hosts stayed shallow). Best-effort, never fatal.
    if session is not None and not dry_run:
        try:
            from .auth.session import Session
            from .engagement import discover_api_surface, seed_targets_from_openapi
            _s2 = Session.from_dict(session)
            _ck = _s2.cookie_header(target)
            _surface = discover_api_surface(target, seeds, _ck)
            _schema = _surface.get("openapi_schema")
            if _schema:
                _tgts, _api_urls = seed_targets_from_openapi(_schema, _ck)
                if _api_urls:
                    _log(f"authed discovery: OpenAPI schema at {_schema} -> "
                         f"{len(_api_urls)} documented endpoint(s)")
                    seeds += _api_urls
        except Exception as exc:  # noqa: BLE001 — discovery is best-effort, never fatal
            _log(f"OpenAPI discovery skipped: {exc}")

    seeds = list(dict.fromkeys(seeds))  # de-dup, preserve order

    runner = WorkflowRunner(
        spec, allow_active=allow_active, dry_run=dry_run, log=_log,
    )
    result = runner.run(target, session=session, seed_urls=seeds)

    if as_json:
        click.echo(json.dumps({
            "workflow": result.workflow,
            "target": result.target,
            "frontier": result.frontier_stats,
            "findings": result.findings,
            "tools": [{"tool": r.tool, "ok": r.ok, "note": r.note} for r in result.results],
        }, indent=2))
        return

    table = Table(title=f"{result.workflow} vs {result.target}")
    table.add_column("tool")
    table.add_column("status")
    table.add_column("note")
    for r in result.results:
        table.add_row(r.tool, "[green]ok[/green]" if r.ok else "[yellow]skip/err[/yellow]", r.note)
    console.print(table)
    console.print(f"frontier: {result.frontier_stats}")
    console.print(f"findings: {len(result.findings)}")


@main.group()
def auth() -> None:
    """Capture, check, and inspect login sessions."""


@auth.command("capture")
@click.option("--profile", "-p", required=True, help="Auth profile name (bundled) or path.")
@click.option("--base", "-b", default=None, help="Target base URL (or set the profile's base env).")
@click.option("--out", "-o", required=True, help="Where to write the captured session JSON.")
@click.option("--security", default=None, help="DVWA-style security level (low/medium/high).")
@click.option("--interactive", "-i", is_flag=True, default=False,
              help="Headed browser; log in by hand (SSO / push MFA / CAPTCHA), then capture.")
@click.option("--headed", is_flag=True, default=False, help="Run scripted capture with a visible browser.")
@click.option("--username", "-u", default=None, help="Login username (overrides profile/env creds).")
@click.option("--password", "-w", default=None,
              help="Login password (overrides profile/env creds). NOTE: visible in shell history/ps — "
                   "prefer the profile's *_env vars for anything you want to keep secret.")
@click.option("--timeout", "timeout_ms", default=30000, type=int, show_default=True,
              help="Per-step Playwright timeout in ms (raise for apps with a slow cold-start / SPA bootstrap).")
def auth_capture(profile: str, base: str | None, out: str, security: str | None,
                 interactive: bool, headed: bool, username: str | None, password: str | None,
                 timeout_ms: int = 30000) -> None:
    """Establish and persist a login session (the one-time set)."""
    from .auth.capture import capture_interactive, capture_scripted
    from .auth.profile import load_profile

    prof = load_profile(profile)
    try:
        if interactive:
            session = capture_interactive(prof, base, security=security)
        else:
            session = capture_scripted(prof, base, headless=not headed, security=security,
                                       username=username, password=password, timeout_ms=timeout_ms)
    except RuntimeError as exc:
        raise click.ClickException(str(exc)) from exc
    session.save(out)
    console.print(f"[green]captured[/green] {session.summary()}")
    console.print(f"saved -> {out}")


@auth.command("mint")
@click.option("--profile", "-p", required=True, help="spa-token-api auth profile (bundled name or path).")
@click.option("--base", "-b", default=None, help="Target base URL (or set the profile's base env).")
@click.option("--out", "-o", default=None, help="Write the captured session JSON here (default: print header only).")
@click.option("--username", "-u", default=None, help="Login username (overrides profile/env creds).")
@click.option("--password", "-w", default=None,
              help="Login password (overrides profile/env creds). NOTE: visible in shell history/ps — "
                   "prefer the profile's *_env vars.")
@click.option("--timeout", "timeout_ms", default=30000, type=int, show_default=True,
              help="Per-step timeout in ms (raise for slow SPA cold-start).")
@click.option("--verify/--no-verify", default=False, help="Verify TLS (default: off, for staging certs).")
@click.option("--print-cookie", is_flag=True, default=False,
              help="Also print a 'name=value; …' cookie line as the LAST stdout line (for D4ST_REAUTH_CMD).")
def auth_mint(profile: str, base: str | None, out: str | None, username: str | None,
              password: str | None, timeout_ms: int, verify: bool, print_cookie: bool) -> None:
    """Mint a fresh token by REPLAYING the login API — DOM-free, unattended, repeatable.

    For canvas / token-SPA apps (Flutter CanvasKit, Angular) where there is no DOM login form to
    record or fill: the profile's `auth_api` block declares the AuthUser request (learned once from
    DevTools), and this replays it to produce a fresh JWT session every time it is called. Safe to
    run on a schedule or wire into D4ST_REAUTH_CMD so a long scan re-authenticates on token expiry.
    """
    from .auth.minter import mint_token
    from .auth.profile import load_profile

    prof = load_profile(profile)
    try:
        session = mint_token(prof, base, username=username, password=password,
                             timeout_ms=timeout_ms, verify=verify)
    except RuntimeError as exc:
        raise click.ClickException(str(exc)) from exc
    console.print(f"[green]minted[/green] {session.summary()}")
    for k, v in session.headers.items():
        console.print(f"  {k}: {str(v)[:40]}…")
    if out:
        session.save(out)
        console.print(f"saved -> {out}")
    if print_cookie:
        # Last stdout line = cookie string, the contract _env_reauth() expects.
        click.echo("; ".join(f"{c['name']}={c['value']}" for c in session.cookies if c.get("name")))


@auth.command("init")
@click.argument("login_url")
@click.option("--name", "-n", default=None, help="Profile name (default: the target host).")
@click.option("--base", "-b", default=None, help="Base URL (default: the login URL's origin).")
@click.option("--out", "-o", default=None, help="Where to write the profile YAML "
              "(default: d4st/auth/profiles/<name>.yaml).")
@click.option("--session", "-s", "session_out", default=None,
              help="Also save the captured session here (default: sessions/<name>.json).")
def auth_init(login_url: str, name: str | None, base: str | None, out: str | None,
              session_out: str | None) -> None:
    """Record-to-configure: open a browser, LOG IN ONCE, and d4st auto-writes the auth profile.

    Watches which fields you type in and the button you click, detects the bearer token by diffing
    storage, and generates a ready profile — no hand-writing CSS selectors. Needs a display (run it
    locally, not on a headless box).
    """
    import yaml
    from urllib.parse import urlsplit

    from .auth.recorder import record_login

    nm = name or re.sub(r"[^a-z0-9]+", "", (urlsplit(login_url).hostname or "site").split(".")[0].lower()) or "site"
    try:
        profile, session = record_login(login_url, nm, base)
    except Exception as exc:  # noqa: BLE001
        raise click.ClickException(f"login recording failed: {exc}") from exc

    out = out or os.path.join("d4st", "auth", "profiles", f"{nm}.yaml")
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        yaml.safe_dump(profile, fh, sort_keys=False)
    console.print(f"[green]profile written[/green] -> {out}")
    console.print(f"  username_selector: {profile['username_selector']}")
    console.print(f"  password_selector: {profile['password_selector']}")
    console.print(f"  submit_selector:   {profile['submit_selector']}")
    if profile.get("token"):
        console.print(f"  token:             {profile['token']['key']} "
                      f"({profile['token']['storage']}Storage → {profile['token']['header']})")
    else:
        console.print("  token:             none detected (cookie-session app)")
    console.print(f"  creds via env:     {profile['username_env']} / {profile['password_env']}")

    session_out = session_out or os.path.join("sessions", f"{nm}.json")
    os.makedirs(os.path.dirname(session_out) or ".", exist_ok=True)
    session.save(session_out)
    console.print(f"[green]session captured[/green] -> {session_out}")
    console.print(f"[dim]next: set {profile['username_env']}/{profile['password_env']}, then "
                  f"`d4st run` with an engagement.yaml pointing auth.profile at {out}[/dim]")


@auth.command("check")
@click.option("--session", "-s", "session_path", required=True, help="Captured session JSON.")
@click.option("--profile", "-p", default=None, help="Profile for the validity URL/marker.")
@click.option("--base", "-b", default=None, help="Target base URL.")
@click.option("--url", "-u", default=None, help="Explicit URL to probe (overrides profile).")
@click.option("--marker", "-m", default=None, help="Logged-in marker to assert in the body.")
def auth_check(session_path: str, profile: str | None, base: str | None,
               url: str | None, marker: str | None) -> None:
    """Probe whether a session is still logged in."""
    from .auth.session import Session
    from .auth.validity import is_valid, probe_profile

    session = Session.load(session_path)
    if url:
        ok, note = is_valid(session, url, marker)
    elif profile:
        from .auth.profile import load_profile
        prof = load_profile(profile)
        ok, note = probe_profile(session, prof, prof.resolve_base(base or session.origin))
    else:
        raise click.ClickException("pass --url or --profile to know what to probe")
    tag = "[green]VALID[/green]" if ok else "[red]INVALID[/red]"
    console.print(f"{tag} {note}")
    if not ok:
        raise SystemExit(1)


@auth.command("show")
@click.option("--session", "-s", "session_path", required=True, help="Captured session JSON.")
def auth_show(session_path: str) -> None:
    """Print a summary of a captured session."""
    from .auth.session import Session
    session = Session.load(session_path)
    console.print(session.summary())
    for c in session.cookies:
        console.print(f"  cookie {c.get('name')}={str(c.get('value'))[:12]}... "
                      f"domain={c.get('domain')} path={c.get('path')}")


@auth.command("probe")
@click.option("--target", "-t", required=True, help="Login page URL to probe.")
@click.option("--username", "-u", "usernames", multiple=True, required=True,
              help="A real username to test (repeatable). Password comes from --password.")
@click.option("--password", "-w", default=None,
              help="Password for the tested usernames (shared weak/universal passwords are common). "
                   "NOTE: visible in shell history/ps.")
@click.option("--fake-user", default=None, help="Baseline non-existent username (default auto).")
@click.option("--token-key", default=None,
              help="SPA token key in session/localStorage that marks a successful login (e.g. JWTToken).")
@click.option("--token-storage", default="session", type=click.Choice(["session", "local"]))
@click.option("--timeout", "timeout_ms", default=30000, type=int, show_default=True,
              help="Per-step Playwright timeout in ms (raise for slow cold-start / SPA bootstrap).")
@click.option("--evidence-dir", "-o", default=None, help="Directory for per-attempt screenshots.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit machine-readable JSON.")
def auth_probe(target: str, usernames: tuple, password: str | None, fake_user: str | None,
               token_key: str | None, token_storage: str, timeout_ms: int,
               evidence_dir: str | None, as_json: bool) -> None:
    """Is this account provisioned here? Differential login probe (read-only, lockout-safe).

    Submits a deliberately non-existent username alongside the real ones; a real account whose
    response is identical to that baseline is NOT in this app's user store. Distinguishes
    not-provisioned vs account-exists-but-refused vs logged-in, with evidence.
    """
    import json as _json
    from .auth.differential import DEFAULT_FAKE_USER, discover_and_probe

    creds = [(u, password or "") for u in usernames]
    probe = discover_and_probe(target, creds, fake_user=fake_user or DEFAULT_FAKE_USER,
                               timeout_ms=timeout_ms, out_dir=evidence_dir,
                               token_key=token_key, token_storage=token_storage)
    if as_json:
        # click.echo (raw), NOT console.print — Rich line-wraps to terminal width and parses
        # markup, which corrupts JSON (newlines injected into string values, [..] eaten) when
        # the body carries raw HTTP response text. as_dict() centralizes the serialization.
        click.echo(_json.dumps(probe.as_dict(), indent=2))
        return
    console.print(f"[bold]{probe.target}[/bold]")
    if probe.api_endpoint:
        console.print(f"  login API: {probe.api_endpoint}")
    if probe.client_side_hashing:
        console.print("  [yellow]client-side password handling detected — raw replay unreliable[/yellow]")
    for a in probe.attempts:
        console.print(f"  [{a.label:14}] HTTP {a.status}  logged_in={a.logged_in}  "
                      f"body={a.body[:48]!r}  {a.note}")
    for label, v in probe.verdicts.items():
        color = {"LOGGED_IN": "green", "NOT_PROVISIONED": "red"}.get(v.value, "yellow")
        console.print(f"  => {label}: [{color}]{v.value}[/{color}]")


# Map result filenames (in a --results dir) to tools.
_RESULT_FILES = {
    "nuclei": ["nuclei.jsonl", "nuclei.json"],
    "dalfox": ["dalfox.json", "dalfox.jsonl"],
    "zap": ["zap.json", "report.json"],
    "sqlmap": ["sqlmap.txt", "sqlmap.log"],
    "commix": ["commix.txt", "commix.log"],
}


@main.command()
@click.option("--oracle", "-O", default="dvwa", help="Ground-truth oracle name (bundled) or path.")
@click.option("--results", "-r", "results_dir", required=True,
              help="Directory of native tool outputs (nuclei.jsonl, dalfox.json, zap.json, ...).")
@click.option("--burp", "burp_path", default=None, help="Burp XML export -> the reference column.")
@click.option("--out", "-o", "out_path", default=None, help="Write the full report JSON here.")
def score(oracle: str, results_dir: str, burp_path: str | None, out_path: str | None) -> None:
    """Score tool outputs against a known-vuln oracle and print a category x tool matrix."""
    import json as _json
    import os

    from .scoring.burp import parse_burp
    from .scoring.normalize import normalize
    from .scoring.oracle import load_oracle
    from .scoring.score import build_matrix, matrix_to_dict, score_columns

    orc = load_oracle(oracle)
    columns: dict[str, list] = {}
    for tool, names in _RESULT_FILES.items():
        for fn in names:
            p = os.path.join(results_dir, fn)
            if os.path.exists(p):
                with open(p, "r", encoding="utf-8") as fh:
                    columns[tool] = normalize(tool, fh.read())
                break

    if burp_path and os.path.exists(burp_path):
        with open(burp_path, "r", encoding="utf-8") as fh:
            columns["burp"] = parse_burp(fh.read())

    if not columns:
        raise click.ClickException(f"no recognized result files found in {results_dir}")

    scored = score_columns(orc, columns)
    tool_cols = [t for t in ("nuclei", "zap", "sqlmap", "dalfox", "commix") if t in scored]
    order = tool_cols + ["pipeline"] + (["burp"] if "burp" in scored else [])

    rows = build_matrix(orc, scored, order)
    table = Table(title=f"coverage vs {orc.name} (recall by category)")
    table.add_column("category")
    table.add_column("n", justify="right")
    for c in order:
        table.add_column(c, justify="center")
    if "burp" in scored:
        table.add_column("Δ pipe-burp", justify="right")
    for r in rows:
        cells = [r.category, str(r.total)]
        for c in order:
            tp, n = r.recalls.get(c, (0, 0))
            cells.append(f"{tp}/{n}" if n else "-")
        if "burp" in scored:
            d = r.delta
            tag = "" if d is None else (f"[green]+{d}[/green]" if d > 0
                                        else (f"[red]{d}[/red]" if d < 0 else "0"))
            cells.append(tag)
        table.add_row(*cells)
    console.print(table)

    prec = " ".join(f"{c}={scored[c].precision:.2f}" for c in order
                    if scored[c].precision is not None)
    console.print(f"precision (matched/total findings, DVWA caveat): {prec}")

    if out_path:
        with open(out_path, "w", encoding="utf-8") as fh:
            _json.dump(matrix_to_dict(orc, scored, order), fh, indent=2)
        console.print(f"report -> {out_path}")


@main.command()
@click.option("--target", "-t", required=True, help="Base URL (blind: no endpoints supplied).")
@click.option("--session", "-s", "session_path", required=True, help="Captured session JSON.")
@click.option("--depth", default=3, type=int, help="Crawl depth.")
@click.option("--profile", default="engagement",
              type=click.Choice(["engagement", "safe-deep", "production-safe", "passive-only",
                                 "staging", "aggressive", "polite", "normal"]),
              help="Scan policy. DEFAULT 'engagement': a normal-engagement posture that finishes "
                   "in hours, not days — full depth (full tool roster + payload corpus + "
                   "convergence discovery) and the full safe contract (no data mutation, no "
                   "destructive/auth endpoints, non-corrupting sqlmap, in-network OAST, adaptive "
                   "halt on target stress), sped up by BOUNDED parallelism. Use 'safe-deep' for "
                   "fragile/legacy targets (same depth, gentle single-stream throttle). Others "
                   "are narrower overrides.")
@click.option("--out", "-o", "out_path", default=None, help="Write findings JSON here.")
def engagement(target: str, session_path: str, depth: int, profile: str,
               out_path: str | None) -> None:
    """Blind engagement: crawl -> discover forms/CSRF -> scan (CSRF-aware) -> verify -> report.

    Does NOT know where the vulns are. Active scanning; authorized targets only.
    """
    import json as _json
    from urllib.parse import urlsplit

    from .auth.session import Session
    from .auth.validity import is_valid, is_session_valid
    from .engagement import run_engagement

    sess = Session.load(session_path)
    host = urlsplit(target).hostname or ""
    cookie = sess.cookie_header(host)
    # token-in-sessionStorage SPAs (bearer auth) can only be validated by a rendered browser
    # probe — a raw GET sees the logged-out shell. render when the session carries sessionStorage.
    # is_session_valid() is token-aware: a JWT/bearer SPA that carries a live token in sessionStorage
    # is valid even when no server-rendered "Logout" marker is present (the old is_valid() default
    # marker false-rejected these otherwise-good sessions). Marker None => don't require a text marker.
    ok, note = is_session_valid(sess, sess.meta.get("validity_url") or target,
                                sess.meta.get("validity_marker") or None,
                                render=bool(sess.session_storage) or None)
    if not ok:
        raise click.ClickException(f"session invalid ({note}); re-capture before an engagement.")

    # Pre-flight: prove the parse paths still work against canaries, so a stale parser can't
    # silently under-report on this run.
    from .selftest import run_selftest
    st = run_selftest()
    failed = [r for r in st if not r.passed]
    if failed:
        for r in failed:
            console.print(f"[red]parse self-test FAIL[/red] {r.check}: {r.detail}")
        raise click.ClickException("aborting: a tool/parser self-test failed (see above). "
                                   "Findings could be silently missed. Fix parsers, then re-run.")
    console.print(f"[green]parse self-test: {len(st)} checks healthy[/green]")

    from .updater import stale_components
    stale = stale_components()
    if stale:
        _sca_stale = "retirejs-db" in stale
        if os.environ.get("D4ST_AUTO_UPDATE") == "1":
            from .updater import update_all
            console.print(f"[yellow]stale detection content[/yellow]: {', '.join(stale)} "
                          f"— [bold]D4ST_AUTO_UPDATE=1[/bold], refreshing before scan...")
            try:
                _m, _notes = update_all(stale)
                for _n in _notes:
                    console.print(f"  [green]updated[/green] {_n}")
            except Exception as _exc:  # noqa: BLE001 - fail-soft: a refresh failure must not abort the scan
                console.print(f"  [yellow]auto-update could not complete[/yellow] ({_exc}); "
                              f"proceeding with existing content.")
        else:
            console.print(f"[yellow]stale detection content[/yellow]: {', '.join(stale)} "
                          f"— run `d4st update` for freshest templates/rules, or set "
                          f"[bold]D4ST_AUTO_UPDATE=1[/bold] to refresh automatically (or proceed offline).")
            if _sca_stale:
                console.print("  [yellow]note[/yellow]: a stale retire.js DB means SCA / "
                              "vulnerable-dependency coverage can silently lag a Burp baseline.")
    if profile in ("production-safe", "passive-only"):
        console.print(f"[cyan]safety policy[/cyan]: [bold]{profile}[/bold] — throttled, "
                      f"{'no attack traffic' if profile == 'passive-only' else 'no data mutation / no destructive endpoints / safe sqlmap'}")
    console.print(f"[green]session valid[/green] · crawling {target} blind...")
    from .art import phase
    phase("CRAWLER", f"authenticated · mapping {host or target} · depth {depth}", "crawl")

    # Token-auth SPA (bearer JWT in sessionStorage): the token is short-lived (often ~30 min), so a
    # long scan must re-mint it or it silently 401s mid-run. Wire a refresh that re-logs-in via the
    # captured profile (creds from its *_env vars, e.g. APP_USERNAME/APP_PASSWORD) and returns the
    # fresh token; run_engagement calls it before each heavy stage.
    jwt_refresh = None
    if sess.session_storage and sess.meta.get("profile"):
        try:
            from .auth.profile import load_profile
            from .auth.capture import capture_scripted
            _prof = load_profile(sess.meta["profile"])
            _tkey = (_prof.token or {}).get("key")
            if _tkey:
                _base = f"{urlsplit(target).scheme}://{host}"

                def _jwt_refresh() -> str:
                    fresh = capture_scripted(_prof, _base)
                    return fresh.session_storage.get(_tkey, "") or ""
                jwt_refresh = _jwt_refresh
                console.print("[green]JWT refresh armed[/green] (re-login on token expiry; "
                              "needs the profile's cred env vars set)")
        except Exception as exc:  # noqa: BLE001
            console.print(f"[yellow]JWT refresh unavailable[/yellow]: {exc}")

    result = run_engagement(target, cookie, host, depth=depth, profile=profile,
                            auth_headers=sess.headers, jwt_refresh=jwt_refresh, session=sess)
    console.print(f"crawled {len(result['urls'])} urls · {result['targets']} injection targets")
    pol = result.get("policy", {})
    if pol:
        console.print(f"[dim]policy {pol['name']}: active={pol['active_scan']} "
                      f"fuzz_forms={pol['fuzz_forms']} sqlmap[{pol['sqlmap']}] · "
                      f"{pol['state_changing_endpoints_skipped']} destructive endpoint(s) skipped[/dim]")

    table = Table(title=f"blind engagement · {target}")
    table.add_column("category"); table.add_column("tool"); table.add_column("param")
    table.add_column("verified"); table.add_column("evidence")
    for f in result["findings"]:
        v = f["verified"]
        vtag = "[green]CONFIRMED[/green]" if v is True else ("[red]refuted[/red]" if v is False
                                                             else "[dim]tool[/dim]")
        table.add_row(f["category"], f["tool"], str(f["param"]), vtag, (f["evidence"] or "")[:50])
    console.print(table)
    confirmed = sum(1 for f in result["findings"] if f["verified"] is True)
    console.print(f"findings: {len(result['findings'])} ({confirmed} independently verified)")
    if out_path:
        with open(out_path, "w", encoding="utf-8") as fh:
            _json.dump(result, fh, indent=2)
        console.print(f"report -> {out_path}")

    # Auto-ingest into the observability store (console spine). Additive, non-fatal:
    # a store hiccup must never fail a scan. Opt out with D4ST_NO_INGEST=1.
    if not os.environ.get("D4ST_NO_INGEST"):
        try:
            from . import store
            sid = _scan_id_for(out_path, target)
            summ = store.ingest(result, sid)
            console.print(f"[dim]ingested -> {store.db_path()} as '{sid}' "
                          f"({summ['findings']} findings, {summ['exchanges']} exchanges)[/dim]")
        except Exception as e:  # noqa: BLE001
            console.print(f"[yellow]store ingest skipped[/yellow]: {e}")


def _normalize_target(raw: str) -> str:
    """Accept a bare domain ('example.com'), host:port, or full URL and return a base URL.
    Prefers https and falls back to http only if https is unreachable, so `d4st unauth example.com`
    just works."""
    from urllib.parse import urlsplit
    raw = raw.strip().rstrip("/")
    if "://" in raw:
        return raw
    # bare domain / host[:port] — probe https, fall back to http
    import httpx
    for scheme in ("https", "http"):
        base = f"{scheme}://{raw}"
        try:
            httpx.head(base, verify=False, follow_redirects=True, timeout=8)
            return base
        except Exception:  # noqa: BLE001
            continue
    return f"https://{raw}"  # default; the crawler will report if it's truly unreachable


@main.command()
@click.argument("target")
@click.option("--depth", default=4, type=int, show_default=True,
              help="Crawl depth. Deep by default; --fast lowers it.")
@click.option("--fast", is_flag=True, default=False,
              help="Quicker sweep: shallower crawl (depth 2) and a gentler roster. Depth unchanged "
                   "otherwise — this only trades breadth for speed.")
@click.option("--profile", default="engagement",
              type=click.Choice(["engagement", "safe-deep", "production-safe", "passive-only",
                                 "aggressive", "polite", "normal"]),
              help="Safety policy (pace + attack contract), independent of depth. DEFAULT "
                   "'engagement'. Use 'safe-deep' for fragile targets, 'passive-only' for recon-only.")
@click.option("--out", "-o", "out_path", default=None,
              help="Findings JSON path. Default: ./d4st-unauth-<host>.json")
@click.option("--report/--no-report", "want_report", default=True, show_default=True,
              help="Also write a client-grade HTML report next to the JSON.")
@click.option("--enumerate", "-e", "do_enumerate", is_flag=True, default=False,
              help="Discover subdomains FIRST (crt.sh + subfinder), widen scope to every LIVE "
                   "in-scope host, and sweep each one. Dead/NXDOMAIN hosts are never scanned.")
@click.option("--deep", "-D", "deep_enum", is_flag=True, default=False,
              help="With --enumerate: also use amass passive (if installed) for deeper discovery.")
@click.option("--resolver", "resolvers", multiple=True,
              help="Custom DNS resolver for --enumerate (repeatable; needs dnspython). "
                   "Default 1.1.1.1, 8.8.8.8.")
def unauth(target: str, depth: int, fast: bool, profile: str, out_path: str | None,
           want_report: bool, do_enumerate: bool, deep_enum: bool, resolvers: tuple) -> None:
    """Deep UNAUTHENTICATED scan of a domain — the external-attacker viewpoint, authorized targets only.

    One command, no login, no config: crawl + content discovery + JS route mining + historical URLs,
    then the full unauth roster (nuclei, ZAP active, XSS, SQLi/cmd injection, LFI/RFI, open-redirect,
    CORS reflection, host-header injection, verb tampering, TLS hygiene, JS secret disclosure, and the
    header/config passive checks) — every finding carrying a real request/response + curl repro.

    Pairs with Burp: a second, open-source-tooled viewpoint that digs where a manual pass might not.

        d4st unauth example.com
        d4st unauth https://app.example.com:8443 --profile safe-deep
        d4st unauth example.com --fast -o /tmp/ex.json
    """
    import json as _json
    from urllib.parse import urlsplit

    from .engagement import run_engagement

    base = _normalize_target(target)
    host = urlsplit(base).hostname or ""

    # --enumerate: discover live subdomains FIRST, widen scope to the union, and fan the sweep
    # out across every LIVE in-scope host. Dead/NXDOMAIN/wildcard-only hosts are never seeded —
    # seeding ghost hosts is the exact failure that poisons a frontier with false targets.
    scan_bases = [base]
    disco = None
    if do_enumerate:
        from .art import phase as _phase
        _phase("DISCOVERY", f"enumerating subdomains of {host}", "discover")
        from .discovery import discover_subdomains
        disco = discover_subdomains(host, deep=deep_enum,
                                    resolvers=list(resolvers) or None)
        _print_discovery_table(disco)
        # widen scope so cross-links between discovered in-scope hosts aren't dropped at the frontier
        scope_list = disco.to_scope_list()
        os.environ["D4ST_SCOPE_HOSTS"] = scope_list
        console.print(f"[green]scope widened[/green] -> {scope_list}")
        # one base URL per LIVE in-scope host; always include the operator's original target host
        live = disco.live_in_scope()
        roots = {base}
        for h in live:
            rec = disco.records.get(h)
            scheme = "https"
            if rec and rec.probes:
                live_p = [p for p in rec.probes if p.get("classification") == "LIVE"]
                if live_p:
                    scheme = live_p[0]["scheme"]
            roots.add(f"{scheme}://{h}")
        scan_bases = sorted(roots)
        console.print(f"[bold]fan-out:[/bold] {len(scan_bases)} live host(s) to sweep: "
                      f"{', '.join(scan_bases)}")

    # Keep the unauth sweep bounded so it always completes in a predictable window (the deep
    # engagement's default nuclei budget is an hour — too long for a one-command scan). Operators
    # can still override D4ST_NUCLEI_TIMEOUT. --fast additionally trims the heavy CVE/takeover
    # template corpus to the high-signal exposures/misconfig set.
    if fast:
        depth = min(depth, 2)
        os.environ.setdefault("D4ST_NUCLEI_FAST", "1")
        os.environ.setdefault("D4ST_NUCLEI_TIMEOUT", "240")
    else:
        os.environ.setdefault("D4ST_NUCLEI_TIMEOUT", "900")

    # parse self-test (a stale parser silently under-reports) — warn, do not block an unauth sweep
    try:
        from .selftest import run_selftest
        st = run_selftest()
        bad = [r for r in st if not r.passed]
        if bad:
            for r in bad:
                console.print(f"[yellow]parser self-test warn[/yellow] {r.check}: {r.detail}")
        else:
            console.print(f"[green]parser self-test: {len(st)} checks healthy[/green]")
    except Exception as e:  # noqa: BLE001
        console.print(f"[yellow]self-test skipped[/yellow]: {e}")

    console.print(f"[bold]d4st unauth[/bold] · {base} · depth {depth} · profile [cyan]{profile}[/cyan] "
                  f"· [dim]external / unauthenticated viewpoint[/dim]")
    console.print("[dim]no session — auth-only stages (JWT forgery, WebSocket auth, BOLA) self-skip; "
                  "CORS / host-header / verb-tampering run unauthenticated[/dim]")

    from .art import phase

    # Fan-out choice: LOOP run_engagement per live host and merge findings (rather than widening
    # scope + seeding one crawl). run_engagement has no frontier-seed hook and crawls from a single
    # base, so a per-host loop is the clean fit — each host gets a full roster pass and its own
    # fingerprint-driven crawl strategy, and the scope env (widened above) keeps cross-host links
    # in-scope. Dead hosts are already excluded from scan_bases, so none can be seeded.
    def _scan_one(one_base: str) -> dict:
        one_host = urlsplit(one_base).hostname or ""
        phase("CRAWLER", f"mapping {one_host or one_base} · depth {depth}", "crawl")
        # unauth: empty cookie, no session, but run the unauth-safe depth suite
        return run_engagement(one_base, "", one_host, depth=depth, profile=profile,
                              auth_headers={}, session=None, unauth_deep=True)

    if len(scan_bases) == 1:
        result = _scan_one(scan_bases[0])
    else:
        result = None
        for i, one_base in enumerate(scan_bases, 1):
            console.print(f"[bold cyan]── host {i}/{len(scan_bases)}:[/bold cyan] {one_base}")
            r = _scan_one(one_base)
            if result is None:
                result = r
            else:
                result["urls"] = sorted(set(result.get("urls", [])) | set(r.get("urls", [])))
                result["targets"] = result.get("targets", 0) + r.get("targets", 0)
                result["findings"] = result.get("findings", []) + r.get("findings", [])
        result = result or {"urls": [], "targets": 0, "findings": []}
        result["discovery"] = disco.to_dict() if disco else None

    console.print(f"crawled {len(result['urls'])} urls · {result['targets']} injection targets")
    table = Table(title=f"unauth scan · {base}")
    table.add_column("category"); table.add_column("tool"); table.add_column("url")
    table.add_column("verified"); table.add_column("evidence")
    for f in sorted(result["findings"], key=lambda x: str(x.get("category"))):
        v = f["verified"]
        vtag = "[green]CONFIRMED[/green]" if v is True else ("[red]refuted[/red]" if v is False
                                                             else "[dim]tool[/dim]")
        table.add_row(f["category"], f["tool"], (f.get("url") or "")[:44], vtag,
                      (f["evidence"] or "")[:44])
    console.print(table)
    confirmed = sum(1 for f in result["findings"] if f["verified"] is True)
    console.print(f"findings: {len(result['findings'])} ({confirmed} independently verified)")

    out_path = out_path or f"d4st-unauth-{host or 'target'}.json"
    with open(out_path, "w", encoding="utf-8") as fh:
        _json.dump(result, fh, indent=2)
    console.print(f"findings JSON -> {out_path}")

    if want_report:
        from .art import phase
        phase("REPORTER", "writing the client-grade report", "report")
        from .report import build_report
        rep_path = os.path.splitext(out_path)[0] + ".html"
        html = build_report(result, target=base, meta={"scope": f"{host} (unauthenticated, external)"})
        with open(rep_path, "w", encoding="utf-8") as fh:
            fh.write(html)
        console.print(f"HTML report  -> {rep_path}")

    if not os.environ.get("D4ST_NO_INGEST"):
        try:
            from . import store
            sid = _scan_id_for(out_path, base)
            summ = store.ingest(result, sid)
            console.print(f"[dim]ingested -> {store.db_path()} as '{sid}' "
                          f"({summ['findings']} findings)[/dim]")
        except Exception as e:  # noqa: BLE001
            console.print(f"[yellow]store ingest skipped[/yellow]: {e}")


def _print_discovery_table(disco) -> None:
    """Render a discovery result as a rich table (host | IPs | server | status | classification)."""
    table = Table(title=f"subdomain discovery · {disco.domain}")
    table.add_column("host")
    table.add_column("IPs")
    table.add_column("server")
    table.add_column("status", justify="right")
    table.add_column("classification")
    _CLASS_STYLE = {"LIVE": "green", "REDIRECT-OFFSITE": "yellow",
                    "RESOLVES-DEAD": "dim", "NXDOMAIN": "red"}
    # resolved/interesting hosts first, then the rest; dead/NXDOMAIN at the bottom
    _order = {"LIVE": 0, "REDIRECT-OFFSITE": 1, "RESOLVES-DEAD": 2, "NXDOMAIN": 3}
    for name in sorted(disco.records,
                       key=lambda n: (_order.get(disco.records[n].classification, 9), n)):
        rec = disco.records[name]
        # best probe (prefer the LIVE one) for server/status display
        probe = None
        for p in rec.probes:
            if p.get("classification") == "LIVE":
                probe = p
                break
        probe = probe or (rec.probes[0] if rec.probes else None)
        server = (probe or {}).get("server") or ""
        status = str((probe or {}).get("status") or "")
        cls = rec.classification
        style = _CLASS_STYLE.get(cls, "white")
        table.add_row(name, (", ".join(rec.ips) or (rec.cname or ""))[:40],
                      (server or "")[:28], status, f"[{style}]{cls}[/{style}]")
    console.print(table)
    console.print(f"[dim]{disco.summary()}[/dim]")


@main.command()
@click.argument("domain")
@click.option("--deep", "-D", "deep", is_flag=True, default=False,
              help="Also use amass passive (if installed) for deeper enumeration.")
@click.option("--resolver", "resolvers", multiple=True,
              help="Custom DNS resolver (repeatable; needs dnspython). Default 1.1.1.1, 8.8.8.8.")
@click.option("--json", "json_path", default=None,
              help="Write the full DiscoveryResult JSON to this path.")
@click.option("--probe/--no-probe", "probe", default=True, show_default=True,
              help="Liveness-probe each resolved host (HEAD/GET, no attack traffic).")
def discover(domain: str, deep: bool, resolvers: tuple, json_path: str | None, probe: bool) -> None:
    """Passively enumerate subdomains of a DOMAIN, resolve + wildcard-filter them, and probe
    each for liveness — the recon front-end that feeds d4st's scope model.

    Sources: crt.sh (always), subfinder and amass (if installed). No AI, no attack traffic — pure
    discovery. Feed the result into a scan with `d4st unauth <domain> --enumerate`.

        d4st discover example.com
        d4st discover example.com --deep --json out.json
    """
    from .art import phase
    phase("DISCOVERY", f"enumerating subdomains of {domain}", "discover")
    from .discovery import discover_subdomains

    disco = discover_subdomains(domain, deep=deep, resolvers=list(resolvers) or None, probe=probe)
    _print_discovery_table(disco)
    console.print(f"[green]live in-scope hosts[/green] ({len(disco.live_in_scope())}): "
                  f"{disco.to_scope_list()}")
    if json_path:
        import json as _json
        with open(json_path, "w", encoding="utf-8") as fh:
            _json.dump(disco.to_dict(), fh, indent=2)
        console.print(f"discovery JSON -> {json_path}")


def _ensure_session(auth: dict, target: str) -> str:
    """Capture a fresh session from the auth profile+creds (or reuse a still-valid stored one).
    Returns the session file path. This is the auto-glue that removes the manual `auth capture` step."""
    from urllib.parse import urlsplit

    from .auth.capture import capture_interactive, capture_scripted
    from .auth.minter import mint_token
    from .auth.profile import load_profile
    from .auth.session import Session
    from .auth.validity import is_valid

    sess_path = auth["session"]
    base = f"{urlsplit(target).scheme}://{urlsplit(target).hostname}"
    # reuse a fresh existing session if allowed (skips a slow browser login)
    if auth.get("reuse_if_fresh") and os.path.exists(sess_path):
        try:
            s = Session.load(sess_path)
            ok, _ = is_valid(s, s.meta.get("validity_url") or target,
                             s.meta.get("validity_marker") or "Logout",
                             render=bool(s.session_storage))
            if ok:
                console.print(f"[green]reusing valid session[/green] {sess_path}")
                return sess_path
        except Exception:  # noqa: BLE001
            pass
    if not auth.get("profile"):
        raise click.ClickException(f"no valid session at {sess_path} and no auth.profile to capture one")
    prof = load_profile(auth["profile"])
    from .art import phase

    # auth behavior knobs from the engagement config (sane defaults preserve prior behavior)
    method = str(auth.get("method") or "auto").lower()
    timeout_ms = int(auth.get("capture_timeout_ms") or 30000)
    # token-API profiles (spa-token-api: a login XHR, no DOM form) must be minted, not browser-captured.
    has_auth_api = bool(getattr(prof, "auth_api", None) and prof.auth_api.get("url"))
    use_mint = method == "mint" or (method == "auto" and has_auth_api)

    # optional prewarm for cold-start SPAs: wake the origin, then settle, before the login capture.
    if auth.get("prewarm") and not use_mint:
        warm = int(auth.get("warm_seconds") or 60)
        origin = f"{urlsplit(base).scheme}://{urlsplit(base).netloc}"
        try:
            import httpx
            httpx.get(origin, verify=False, follow_redirects=True,
                      timeout=min(90.0, timeout_ms / 1000.0))
        except Exception:  # noqa: BLE001
            pass
        import time as _time
        console.print(f"[dim]prewarm settle {warm}s (cold-start SPA)[/dim]")
        _time.sleep(warm)

    if use_mint:
        phase("LOGIN", "minting a token session (login API replay)", "session")
        console.print(f"[cyan]minting session[/cyan] via {auth['profile']} → {sess_path}")
        s = mint_token(prof, base, username=auth.get("username"), password=auth.get("password"),
                       timeout_ms=timeout_ms)
    else:
        phase("LOGIN", "capturing a real browser session", "session")
        console.print(f"[cyan]capturing session[/cyan] via {auth['profile']} → {sess_path}")
        if auth.get("interactive"):
            s = capture_interactive(prof, base)
        else:
            s = capture_scripted(prof, base, username=auth.get("username"), password=auth.get("password"),
                                 timeout_ms=timeout_ms)
    os.makedirs(os.path.dirname(sess_path) or ".", exist_ok=True)
    s.save(sess_path)
    console.print(f"[green]captured[/green] {s.summary()}")
    return sess_path


def _auth_method_label(auth: dict) -> str:
    """The login method `_ensure_session` will use, for the sweep report (deterministic, no login).

    Mirrors the `use_mint` decision: an explicit method wins; `auto` mints when the profile declares
    a login XHR (token-API app), else browser-captures."""
    method = str(auth.get("method") or "auto").lower()
    if method in ("mint", "capture", "unauth"):
        return method
    try:
        from .auth.profile import load_profile
        prof = load_profile(auth["profile"])
        has_api = bool(getattr(prof, "auth_api", None) and prof.auth_api.get("url"))
        return "mint" if has_api else "capture"
    except Exception:  # noqa: BLE001
        return "auto"


def _write_preflight_ok_sidecar(cfg: dict, config_path: str, session_path: str, *,
                                duration_s: float, do_shot: bool) -> None:
    """Record a successful preflight as a sweep sidecar, optionally with a proof-of-login screenshot.

    Best-effort: a reporting sidecar must never break a preflight, so every step is guarded."""
    import datetime as _dt

    from . import authsweep
    try:
        from .auth.session import Session
        name = os.path.splitext(os.path.basename(config_path))[0]
        meta = _safe_session_meta(session_path) or {}
        sess_obj = None
        try:
            sess_obj = Session.load(session_path)
        except Exception:  # noqa: BLE001
            sess_obj = None
        method = _auth_method_label(cfg["auth"])
        # Always record a textual proof from the validity probe (works for every auth type).
        proof = {"validity_url": meta.get("validity_url"), "http_status": meta.get("login_status"),
                 "marker": meta.get("validity_marker")}
        shot = None
        if do_shot and sess_obj is not None and method == "capture":
            # Only a real BROWSER session (capture) can render a logged-in UI to screenshot. A
            # token/API app (mint) has no browsable logged-in page — a browser navigation hits the
            # login page or 404, and rendering its authenticated API response would expose PHI — so
            # those are proven textually by the validity probe instead.
            shot_url = cfg["target"]      # the app's authenticated landing (a UI page for capture apps)
            shot_path = os.path.splitext(cfg["output"])[0] + ".authshot.png" \
                if cfg["output"].lower().endswith(".json") else cfg["output"] + ".authshot.png"
            console.print(f"[dim]proof-of-login screenshot → {shot_path}[/dim]")
            raw = authsweep.capture_auth_proof(sess_obj, shot_url, shot_path)
            ok, why = authsweep.usable_shot(raw)
            if ok:
                shot = raw
            else:
                # Not a usable logged-in band (blank / landed on login). Don't embed a misleading
                # image — fall back to the textual validity proof and say why.
                proof["note"] = f"no browser proof image: {why}"
                console.print(f"[dim]  (no proof image: {why})[/dim]")
        elif do_shot and method != "capture":
            proof["note"] = "token/API app — authenticated via the validity probe (no browsable UI)"
        member = {
            "name": name, "target": cfg["target"], "method": method,
            "status": "ok", "error": None, "duration_s": round(duration_s, 2),
            "captured_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            "session": {
                "cookies": len(sess_obj.cookies) if sess_obj else None,
                "headers": len(sess_obj.headers) if sess_obj else None,
                "validity_url": meta.get("validity_url"),
                "mode": meta.get("mode"),
                "login_status": meta.get("login_status"),
            },
            "proof": proof,
            "shot": shot,
        }
        authsweep.write_member_result(cfg["output"], member)
    except Exception as exc:  # noqa: BLE001
        console.print(f"[yellow]could not write sweep sidecar[/yellow]: {exc}")


def _write_preflight_fail_sidecar(cfg: dict, config_path: str, *, reason: str, status: str) -> None:
    """Record a failed preflight as a sweep sidecar (no session, no screenshot). Best-effort."""
    import datetime as _dt

    from . import authsweep
    try:
        member = {
            "name": os.path.splitext(os.path.basename(config_path))[0],
            "target": cfg["target"], "method": _auth_method_label(cfg["auth"]),
            "status": status, "error": reason, "duration_s": None,
            "captured_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            "session": {}, "shot": None,
        }
        authsweep.write_member_result(cfg["output"], member)
    except Exception as exc:  # noqa: BLE001
        console.print(f"[yellow]could not write sweep sidecar[/yellow]: {exc}")


def _run_one_config(config_path: str, preflight_only: bool, sweep_shot: bool = False) -> None:
    """Run a single engagement config in-process (the original `d4st run` path).

    `sweep_shot` (preflight only): record a sweep sidecar — and attempt a proof-of-login
    screenshot — so `d4st run --preflight-only --sweep-report` can build a visual auth report.
    """
    import time as _time

    from . import diagnostics as diag
    from . import engagement_config as ec

    cfg = ec.load(config_path)
    applied = ec.apply_env(cfg)
    console.print(f"[bold]engagement[/bold] {cfg['client']} → {cfg['target']}  "
                  f"[dim](profile {cfg['profile']}, scope {', '.join(cfg['scope'])})[/dim]")
    for k, v in applied.items():
        console.print(f"  [dim]{k}={v}[/dim]")

    _auth_t0 = _time.time()
    try:
        session_path = _ensure_session(cfg["auth"], cfg["target"])
    except Exception as exc:  # noqa: BLE001 - login failed: abort, or fall back to unauth per config
        # Loud callout + a durable diagnostic bundle (so the failure can be diagnosed later).
        console.print(f"[bold red]AUTH FAILED[/bold red] for {cfg['target']}: {exc}")
        dp = diag.write_diag(cfg["output"], phase="auth", exc=exc, config=cfg,
                             config_path=config_path, target=cfg["target"])
        if dp:
            console.print(f"[dim]diagnostics saved -> {dp}[/dim]")
        if cfg["auth"].get("on_fail") != "unauth":
            if sweep_shot:
                _write_preflight_fail_sidecar(cfg, config_path, reason=str(exc), status="failed")
            raise
        if preflight_only:
            # Preflight verifies auth, so report the failure honestly (non-zero exit / FAILED row),
            # but make clear a full run will still scan the target unauthenticated.
            if sweep_shot:
                _write_preflight_fail_sidecar(cfg, config_path, reason=str(exc), status="fallback")
            raise click.ClickException(
                f"authentication failed for {cfg['target']} ({exc}); auth.on_fail=unauth is set, "
                f"so a full run falls back to an UNAUTHENTICATED scan of this target") from exc
        console.print(
            f"[yellow]auth.on_fail=unauth[/yellow] -> falling back to an "
            f"[bold]UNAUTHENTICATED[/bold] scan of {cfg['target']}. The report will flag this "
            f"target as authentication-failed / scanned unauthenticated.")
        unauth.callback(target=cfg["target"], depth=cfg["depth"], fast=False,
                        profile=cfg["profile"], out_path=cfg["output"], want_report=False,
                        do_enumerate=False, deep_enum=False, resolvers=())
        _mark_unauth_fallback(cfg["output"], cfg["target"], str(exc))
        return

    if cfg["auth"].get("second"):
        sb = _ensure_session(cfg["auth"]["second"], cfg["target"])
        os.environ["D4ST_AUTHZ_SESSION_B"] = os.path.abspath(sb)
        console.print(f"[green]two-account BOLA matrix armed[/green] (2nd session {sb})")

    if preflight_only:
        if sweep_shot:
            _write_preflight_ok_sidecar(cfg, config_path, session_path,
                                        duration_s=_time.time() - _auth_t0, do_shot=True)
        console.print("[green]preflight OK[/green] — config resolved, session captured, env exported. "
                      "Drop --preflight-only to scan.")
        return

    # hand off to the existing, fully-wired engagement flow (JWT refresh, keeper, ingest all intact).
    # Any failure here (e.g. a post-login validity reject, a stage crash) drops a diagnostic bundle.
    try:
        engagement.callback(target=cfg["target"], session_path=session_path, depth=cfg["depth"],
                            profile=cfg["profile"], out_path=cfg["output"])
    except Exception as exc:  # noqa: BLE001 - capture diagnostics, then re-raise unchanged
        dp = diag.write_diag(cfg["output"], phase="scan", exc=exc, config=cfg,
                             config_path=config_path, target=cfg["target"],
                             session_meta=_safe_session_meta(session_path))
        if dp:
            console.print(f"[bold red]SCAN ABORTED[/bold red] for {cfg['target']}: {exc}")
            console.print(f"[dim]diagnostics saved -> {dp}[/dim]")
        raise


def _safe_session_meta(session_path: str):
    """Best-effort read of a captured session's metadata (mode, login_status, validity_url, ...)
    for a diagnostic bundle. Returns only the meta dict — never cookie/token values — or None."""
    try:
        from .auth.session import Session
        return dict(Session.load(session_path).meta or {})
    except Exception:  # noqa: BLE001
        return None


def _mark_unauth_fallback(out_path: str, target: str, reason: str) -> None:
    """Stamp an unauth-fallback result so the deliverable cannot mistake it for an authenticated
    scan: set a top-level flag and prepend a prominent Informational finding that spells out that
    authentication failed and the target was scanned unauthenticated."""
    import json as _json
    try:
        with open(out_path, encoding="utf-8") as fh:
            result = _json.load(fh)
    except Exception as exc:  # noqa: BLE001 - never let the marker step lose a completed scan
        console.print(f"[yellow]could not stamp unauth-fallback marker on {out_path}[/yellow]: {exc}")
        return
    result["auth_fallback"] = True
    result["auth_fallback_reason"] = reason
    result.setdefault("target", target)
    note = {
        "id": "auth-fallback",
        "category": "authentication",
        "tool": "d4st",
        "title": "Authentication failed - target was scanned UNAUTHENTICATED",
        "severity": "Informational",
        "verified": True,
        "url": target,
        "param": "",
        "detection": "The configured login (auth.profile) could not establish a session on this run.",
        "description": (
            f"Authentication to {target} failed, so this target was scanned from an "
            f"UNAUTHENTICATED (external-attacker) viewpoint only. The findings for this target "
            f"reflect the unauthenticated surface; authenticated-only functionality was NOT "
            f"exercised and may hide additional issues. Re-run with working credentials for full "
            f"coverage. Login failure: {reason}"),
        "impact": "Coverage gap - the authenticated attack surface was not assessed this run.",
        "remediation": ("Repair the scan account or the login recipe (auth.profile), then re-run "
                        "the authenticated scan of this target."),
        "evidence": f"authentication failed: {reason}",
    }
    result["findings"] = [note] + list(result.get("findings") or [])
    try:
        with open(out_path, "w", encoding="utf-8") as fh:
            _json.dump(result, fh, indent=2)
    except Exception as exc:  # noqa: BLE001
        console.print(f"[yellow]could not re-write {out_path} with the fallback marker[/yellow]: {exc}")


def _job_log_path(job: dict) -> str:
    """Where a subprocess job writes its combined log (next to its output JSON, else cwd)."""
    from . import engagement_config as ec
    out = None
    if job["kind"] == "config":
        try:
            out = ec.load(job["path"]).get("output")
        except Exception:  # noqa: BLE001
            out = None
    else:
        out = job.get("output")
    log_dir = os.path.dirname(os.path.abspath(out)) if out else os.getcwd()
    try:
        os.makedirs(log_dir, exist_ok=True)
    except Exception:  # noqa: BLE001
        log_dir = os.getcwd()
    return os.path.join(log_dir, f"{job['name']}.run.log")


def _job_argv(job: dict, preflight_only: bool, sweep_shot: bool = False) -> list:
    """Build the `python -m d4st ...` argv for one suite/variadic member (isolated subprocess)."""
    import sys
    base = [sys.executable, "-m", "d4st"]
    if job["kind"] == "unauth":
        argv = base + ["unauth", job["url"], "--profile", job.get("profile") or "safe-deep", "--no-report"]
        if job.get("output"):
            argv += ["-o", job["output"]]
        return argv
    argv = base + ["run", job["path"]]
    if preflight_only:
        argv += ["--preflight-only"]
        if sweep_shot:
            # the member writes its own sweep sidecar + proof screenshot; the parent collects them
            argv += ["--sweep-shot"]
    return argv


def _run_jobs(jobs: list, concurrency: int, preflight_only: bool, suite_name: str,
              sweep_report: str | None = None) -> None:
    """Run a set of members as isolated subprocesses, bounded to `concurrency`, then summarize.

    concurrency == 1 streams each member's output live; > 1 redirects each to a per-member
    log file (so parallel output does not interleave) and prints a start/finish line.

    `sweep_report` (preflight only): each member writes a sweep sidecar + proof-of-login screenshot;
    after the run this assembles them into one self-contained HTML auth-sweep report.
    """
    sweep_on = bool(sweep_report and preflight_only)
    import subprocess
    import time as _time
    from concurrent.futures import ThreadPoolExecutor, as_completed

    run_start = _time.time()  # only diagnostics written during THIS run are reported below

    # unauth members have no session to capture — nothing to preflight.
    runnable = []
    skipped = []
    for j in jobs:
        if preflight_only and j["kind"] == "unauth":
            skipped.append(j)
        else:
            runnable.append(j)

    console.print(f"[bold]suite[/bold] {suite_name} — {len(runnable)} member(s), "
                  f"concurrency {concurrency}{' [preflight-only]' if preflight_only else ''}")
    for j in skipped:
        console.print(f"  [dim]{j['name']}: unauth target, no auth to preflight — skipped[/dim]")

    results: dict[str, int] = {}

    def _one(job: dict) -> tuple:
        argv = _job_argv(job, preflight_only, sweep_shot=sweep_on)
        if concurrency == 1:
            console.print(f"[cyan]▶ {job['name']}[/cyan] [dim]({' '.join(argv[2:])})[/dim]")
            rc = subprocess.run(argv).returncode
            return job["name"], rc, None
        log_path = _job_log_path(job)
        console.print(f"[cyan]▶ start {job['name']}[/cyan] [dim]→ {log_path}[/dim]")
        with open(log_path, "w", encoding="utf-8") as lf:
            rc = subprocess.run(argv, stdout=lf, stderr=subprocess.STDOUT).returncode
        tag = "[green]done[/green]" if rc == 0 else f"[red]FAILED rc={rc}[/red]"
        console.print(f"  {tag} {job['name']} [dim]({log_path})[/dim]")
        return job["name"], rc, log_path

    if concurrency == 1:
        for job in runnable:
            name, rc, _ = _one(job)
            results[name] = rc
    else:
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            futs = {pool.submit(_one, job): job for job in runnable}
            for fut in as_completed(futs):
                name, rc, _ = fut.result()
                results[name] = rc

    table = Table(title=f"suite {suite_name} — results", show_lines=False)
    table.add_column("member")
    table.add_column("result")
    ok = 0
    for job in jobs:
        n = job["name"]
        if job in skipped:
            table.add_row(n, "[dim]skipped (unauth preflight)[/dim]")
            continue
        rc = results.get(n)
        if rc == 0:
            if _member_auth_fell_back(job):
                table.add_row(n, "[yellow]OK · UNAUTH FALLBACK (auth failed)[/yellow]")
            else:
                table.add_row(n, "[green]OK[/green]")
            ok += 1
        else:
            table.add_row(n, f"[red]FAILED (rc={rc})[/red]")
    console.print(table)

    fell_back = [job["name"] for job in jobs if job not in skipped
                 and results.get(job["name"]) == 0 and _member_auth_fell_back(job)]
    if fell_back:
        console.print(f"[yellow]auth FAILED → scanned UNAUTHENTICATED for:[/yellow] "
                      f"{', '.join(fell_back)} [dim](flagged in each result JSON + the report)[/dim]")

    # Consolidate: point at every diagnostic bundle written during this run, so a failure can be
    # diagnosed from one place without having read the live output.
    diags = []
    for job in jobs:
        dp = _member_diag_path(job, since=run_start)
        if dp:
            diags.append((job["name"], dp))
    if diags:
        console.print("[yellow]diagnostics written this run[/yellow] "
                      "[dim](open to see config, env, session meta, error + hint):[/dim]")
        for n, dp in diags:
            console.print(f"  [dim]{n}:[/dim] {dp}")

    # Assemble the visual auth-sweep report from the members' sidecars BEFORE any failure exit,
    # so a sweep that had failures still produces the report that shows which apps failed.
    if sweep_on:
        _finalize_sweep_report(jobs, results, sweep_report, suite_name)

    failed = [n for n, rc in results.items() if rc != 0]
    if failed:
        console.print(f"[red]{len(failed)} member(s) failed:[/red] {', '.join(failed)}")
        raise SystemExit(1)
    console.print(f"[green]suite complete[/green] — {ok}/{len(runnable)} member(s) OK")


def _resolve_sweep_path(sweep_report: str, jobs: list, suite_name: str) -> str:
    """Resolve where the auth-sweep HTML goes: an explicit path, or an auto, timestamped name in
    the members' results directory (falling back to cwd)."""
    import datetime as _dt
    if sweep_report and sweep_report != "AUTO":
        return sweep_report
    out_dir = None
    for job in jobs:
        o = _member_output(job)
        if o:
            out_dir = os.path.dirname(os.path.abspath(o))
            break
    out_dir = out_dir or os.getcwd()
    stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", suite_name).strip("-") or "sweep"
    return os.path.join(out_dir, f"{safe}-authsweep-{stamp}.html")


def _finalize_sweep_report(jobs: list, results: dict, sweep_report: str, suite_name: str) -> None:
    """Collect each member's sweep sidecar and render one self-contained auth-sweep HTML."""
    from . import authsweep
    members = []
    for job in jobs:
        if job.get("kind") == "unauth":
            members.append({
                "name": job["name"], "target": job.get("url"), "method": "unauth",
                "status": "skipped", "error": None, "session": {}, "shot": None,
            })
            continue
        out = _member_output(job)
        m = authsweep.read_member_result(out) if out else None
        if m is None:
            # no sidecar: the member crashed before writing one. Represent it honestly.
            rc = results.get(job["name"])
            m = {"name": job["name"], "target": None, "method": "—",
                 "status": "failed", "error": f"no preflight result recorded (rc={rc})",
                 "session": {}, "shot": None}
        members.append(m)

    try:
        path = _resolve_sweep_path(sweep_report, jobs, suite_name)
        html = authsweep.render_sweep_html(members, suite_name=suite_name)
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(html)
        shots = sum(1 for m in members if (m.get("shot") or {}).get("path"))
        console.print(f"[green]auth-sweep report[/green] → {path} "
                      f"[dim]({len(members)} member(s), {shots} proof screenshot(s))[/dim]")
    except Exception as exc:  # noqa: BLE001 — reporting must never mask the preflight's own result
        console.print(f"[yellow]could not write auth-sweep report[/yellow]: {exc}")


def _finalize_single_sweep(config_path: str, sweep_report: str) -> None:
    """Render a one-member auth-sweep report for a single-config preflight."""
    name = os.path.splitext(os.path.basename(config_path))[0]
    job = {"kind": "config", "name": name, "path": os.path.abspath(config_path)}
    _finalize_sweep_report([job], {}, sweep_report, name)


def _member_auth_fell_back(job: dict) -> bool:
    """True if a completed config member fell back to an unauthenticated scan (result is stamped)."""
    if job.get("kind") != "config":
        return False
    import json as _json

    from . import engagement_config as ec
    try:
        out = ec.load(job["path"]).get("output")
        if not out or not os.path.exists(out):
            return False
        with open(out, encoding="utf-8") as fh:
            return bool(_json.load(fh).get("auth_fallback"))
    except Exception:  # noqa: BLE001
        return False


def _member_output(job: dict) -> str | None:
    """The output JSON path a member writes (config members resolve it from their config)."""
    if job.get("kind") == "unauth":
        return job.get("output")
    from . import engagement_config as ec
    try:
        return ec.load(job["path"]).get("output")
    except Exception:  # noqa: BLE001
        return None


def _member_diag_path(job: dict, *, since: float) -> str | None:
    """The member's diagnostic bundle path if one was written at/after `since` (this run)."""
    from . import diagnostics as diag
    out = _member_output(job)
    if not out:
        return None
    dp = diag.diag_path_for(out)
    try:
        if os.path.exists(dp) and os.path.getmtime(dp) >= since - 1:
            return dp
    except Exception:  # noqa: BLE001
        return None
    return None


@main.command()
@click.argument("config_paths", nargs=-1, required=True, type=click.Path(exists=True))
@click.option("--preflight-only", is_flag=True, default=False,
              help="Resolve config + capture session + print the readiness checklist, then stop.")
@click.option("--concurrency", "-j", default=None, type=int,
              help="Run this many members at once (suites / multiple configs). "
                   "Overrides a suite's own concurrency. Default 1 (sequential).")
@click.option("--sweep-report", is_flag=False, flag_value="AUTO", default=None,
              help="With --preflight-only: build a self-contained HTML auth-sweep report "
                   "(status + login method + proof-of-login screenshot per app). Bare flag "
                   "auto-names it in the results dir; pass a path to choose the file.")
@click.option("--sweep-shot", is_flag=True, default=False, hidden=True,
              help="Internal: a suite member writes its own sweep sidecar + proof screenshot.")
def run(config_paths: tuple, preflight_only: bool, concurrency: int | None,
        sweep_report: str | None, sweep_shot: bool) -> None:
    """Run an engagement from a config, or a whole environment from a suite file.

    One app (unchanged):   d4st run app.yaml
    Several at once:        d4st run app1.yaml app2.yaml app3.yaml
    A whole environment:    d4st run prod.yaml        (a suite file listing its members)

    A single plain config runs in-process exactly as before (live output, --preflight-only,
    BOLA wiring). A suite file (one with a 'members:' list) or multiple configs run each member
    as an isolated subprocess, bounded by --concurrency, so their D4ST_* environments never mix.
    `d4st init-config --suite` writes a suite template.
    """
    from . import engagement_config as ec

    if sweep_report and not preflight_only:
        console.print("[yellow]--sweep-report is ignored without --preflight-only[/yellow] "
                      "(it reports an authentication sweep, not a full scan).")
        sweep_report = None
    # This process renders the HTML report; a member subprocess only writes its sidecar + screenshot.
    do_sweep_report = bool(sweep_report and preflight_only)
    member_sidecar = bool(sweep_shot and preflight_only)

    # Classic single-config path: keep it exactly as it was.
    if len(config_paths) == 1 and not ec.is_suite(config_paths[0]):
        try:
            _run_one_config(config_paths[0], preflight_only,
                            sweep_shot=(do_sweep_report or member_sidecar))
        finally:
            if do_sweep_report:
                _finalize_single_sweep(config_paths[0], sweep_report)
        return

    # Expand suites + plain configs into one flat member list.
    jobs: list = []
    suite_conc: int | None = None
    names = []
    for p in config_paths:
        if ec.is_suite(p):
            s = ec.load_suite(p)
            jobs.extend(s["members"])
            if suite_conc is None:
                suite_conc = s["concurrency"]
            names.append(s["name"])
        else:
            jobs.append({"kind": "config",
                         "name": os.path.splitext(os.path.basename(p))[0],
                         "path": os.path.abspath(p)})
            names.append(os.path.splitext(os.path.basename(p))[0])

    conc = concurrency if concurrency else (suite_conc or 1)
    if conc < 1:
        raise click.ClickException("--concurrency must be >= 1")
    _run_jobs(jobs, conc, preflight_only, " + ".join(names), sweep_report=sweep_report)


@main.command("init-config")
@click.option("--out", "-o", default=None, help="Where to write the template.")
@click.option("--suite", is_flag=True, default=False,
              help="Write a suite template (groups several configs under one environment) "
                   "instead of a single engagement config.")
def init_config(out: str | None, suite: bool) -> None:
    """Write a commented template to fill in: an engagement config, or (--suite) an environment suite."""
    from . import engagement_config as ec
    out = out or ("suite.yaml" if suite else "engagement.yaml")
    if os.path.exists(out):
        raise click.ClickException(f"{out} already exists — refusing to overwrite")
    body = ec.SUITE_EXAMPLE if suite else ec.EXAMPLE
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(body)
    console.print(f"[green]wrote[/green] {out} — edit it, then run: d4st run {out}")


@main.command("init")
@click.option("--client", prompt="Client name", help="Client label for the report + file slugs.")
@click.option("--target", prompt="Target base URL", help="e.g. https://app.example.com")
@click.option("--login-url", default=None, help="Login page URL (default: <target>/login).")
@click.option("--profile", "scan_profile", default="engagement", help="Scan policy.")
@click.option("--record/--no-record", default=True,
              help="Open a browser and record the login now to auto-generate the auth profile.")
@click.option("--auth-profile", default=None,
              help="Use an EXISTING auth profile instead of recording (path or bundled name).")
@click.option("--out", "-o", default="engagement.yaml", help="Where to write the engagement config.")
def init(client: str, target: str, login_url: str | None, scan_profile: str,
         record: bool, auth_profile: str | None, out: str) -> None:
    """Guided onboarding: record the login (or point at a profile), then write a ready
    engagement.yaml. New target → scanning in one flow.  Afterwards:  d4st run <out>."""
    import re as _re
    from urllib.parse import urlsplit

    import yaml

    if os.path.exists(out):
        raise click.ClickException(f"{out} already exists — refusing to overwrite")
    host = urlsplit(target).hostname or ""
    if not host:
        raise click.ClickException(f"target is not a valid URL: {target!r}")
    slug = _re.sub(r"[^a-z0-9]+", "", host.split(".")[0].lower()) or "site"

    # Smart pre-flight: fingerprint the app so we can guide the operator (SPA vs classic,
    # headless crawl, likely login) and auto-locate the login page instead of guessing /login.
    login_guess = None
    try:
        from .fingerprint import fingerprint_target
        ap = fingerprint_target(target, host)
        console.print(f"[cyan]detected[/cyan]: {ap.summary()}")
        for seed in ap.entry_seeds:
            if _re.search(r"login|signin|sign-in|auth|account", seed, _re.IGNORECASE):
                login_guess = seed
                break
    except Exception as exc:  # noqa: BLE001
        console.print(f"[dim]fingerprint skipped ({exc}) — proceeding[/dim]")

    if record and not auth_profile:
        from .auth.recorder import record_login
        lu = login_url or login_guess or target.rstrip("/") + "/login"
        if login_guess and not login_url:
            console.print(f"[green]login page auto-detected[/green]: {lu}")
        console.print(f"[cyan]recording login[/cyan] at {lu} — a browser will open; log in once.")
        try:
            profile, session = record_login(lu, slug, f"{urlsplit(target).scheme}://{host}")
        except Exception as exc:  # noqa: BLE001
            raise click.ClickException(f"login recording failed: {exc}") from exc
        auth_profile = os.path.join("d4st", "auth", "profiles", f"{slug}.yaml")
        os.makedirs(os.path.dirname(auth_profile), exist_ok=True)
        with open(auth_profile, "w", encoding="utf-8") as fh:
            yaml.safe_dump(profile, fh, sort_keys=False)
        sp = os.path.join("sessions", f"{slug}.json")
        os.makedirs("sessions", exist_ok=True)
        session.save(sp)
        console.print(f"[green]auth profile[/green] -> {auth_profile}  ·  [green]session[/green] -> {sp}")
        user_env, pass_env = profile["username_env"], profile["password_env"]
    else:
        if not auth_profile:
            raise click.ClickException("either --record or --auth-profile is required")
        user_env, pass_env = f"{slug.upper()}_USERNAME", f"{slug.upper()}_PASSWORD"

    cfg = {
        "client": client, "target": target, "scope": [host], "profile": scan_profile, "depth": 3,
        "output": f"results/{slug}.json",
        "auth": {"profile": auth_profile, "username_env": user_env, "password_env": pass_env,
                 "session": f"sessions/{slug}.json", "reuse_if_fresh": True},
        "tuning": {"full_capture": True, "js_max": 8000, "secret_validate": False,
                   "method_tamper_writes": False},
        "egress": {"verify_ips": "auto"},
        "report": {"client": client, "ref": ""},
    }
    with open(out, "w", encoding="utf-8") as fh:
        yaml.safe_dump(cfg, fh, sort_keys=False)
    console.print(f"[green]wrote engagement config[/green] -> {out}")
    console.print(f"[dim]next: export {user_env}/{pass_env}, then:  d4st run {out}"
                  f"   (or dry-check:  d4st run {out} --preflight-only)[/dim]")


@main.command()
@click.option("--target", "-t", default=None,
              help="Also probe this URL for reachability + app fingerprint.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Machine-readable JSON.")
def doctor(target: str | None, as_json: bool) -> None:
    """Health-check the install before you scan: Python, browser, the scanner roster,
    detection-content freshness, and (with -t) whether a target is reachable.

    Run this FIRST when a scan misbehaves — it tells you exactly what's missing and how
    to fix it, no guessing.

        d4st doctor
        d4st doctor -t https://app.example.com
    """
    import platform
    import sys as _sys
    from urllib.parse import urlsplit

    if as_json:
        os.environ["D4ST_JSON"] = "1"  # also mutes art

    checks: list[dict] = []

    def add(name: str, status: str, detail: str, hint: str = "") -> None:
        checks.append({"check": name, "status": status, "detail": detail, "hint": hint})

    # 1. Python
    v = _sys.version_info
    add("python", "ok" if v >= (3, 9) else "fail", platform.python_version(),
        "" if v >= (3, 9) else "d4st needs Python >= 3.9")

    # 2. Headless browser (Playwright + Chromium) — auth capture needs it
    try:
        from playwright.sync_api import sync_playwright  # noqa: F401
        browsers = os.environ.get("PLAYWRIGHT_BROWSERS_PATH") or \
            os.path.expanduser("~/.cache/ms-playwright")
        has_chromium = os.path.isdir(browsers) and any(
            n.startswith("chromium") for n in (os.listdir(browsers) if os.path.isdir(browsers) else []))
        add("browser (playwright)", "ok" if has_chromium else "warn",
            "chromium installed" if has_chromium else "playwright present, chromium not found",
            "" if has_chromium else "run: python -m playwright install chromium")
    except Exception:  # noqa: BLE001
        add("browser (playwright)", "warn", "playwright not importable",
            "pip install playwright && python -m playwright install chromium (needed only for authenticated scans)")

    # 3. Scanner roster on PATH
    from .selftest import roster_presence
    rp = roster_presence()
    present = [r.tool for r in rp if r.passed]
    missing = [r.tool for r in rp if not r.passed]
    r_status = "ok" if not missing else ("warn" if len(present) >= len(rp) // 2 else "fail")
    add("scanners", r_status, f"{len(present)}/{len(rp)} on PATH"
        + (f" · missing: {', '.join(missing)}" if missing else ""),
        "" if not missing else "the Docker image ships the full roster; on a bare host, d4st still "
        "runs but silently skips missing tools")

    # 4. Detection-content freshness
    try:
        from .updater import freshness_report
        stale = freshness_report()
        add("detection content", "ok" if not stale else "warn",
            "fresh" if not stale else "; ".join(stale), "" if not stale else "run: d4st update")
    except Exception as e:  # noqa: BLE001
        add("detection content", "warn", f"could not check ({e})", "run: d4st update")

    # 5. Optional target reachability + fingerprint
    if target:
        base = _normalize_target(target)
        host = urlsplit(base).hostname or ""
        try:
            from .fingerprint import fingerprint_target
            ap = fingerprint_target(base, host)
            add("target reachable", "ok", f"{base} · {ap.summary()}")
        except Exception as e:  # noqa: BLE001
            add("target reachable", "fail", f"{base}: {e}",
                "check DNS + routing from THIS host to the target (the scanner must reach it directly)")

    worst = "ok"
    for c in checks:
        if c["status"] == "fail":
            worst = "fail"; break
        if c["status"] == "warn":
            worst = "warn"

    if as_json:
        console.print_json(data={"verdict": worst, "checks": checks})
        return

    from .art import phase
    phase("DOCTOR", "checking your install", "verify")
    tbl = Table(title="d4st doctor")
    tbl.add_column("check"); tbl.add_column("status"); tbl.add_column("detail"); tbl.add_column("fix")
    ico = {"ok": "[green]✓ ok[/green]", "warn": "[yellow]! warn[/yellow]", "fail": "[red]✗ fail[/red]"}
    for c in checks:
        tbl.add_row(c["check"], ico[c["status"]], c["detail"], f"[dim]{c['hint']}[/dim]" if c["hint"] else "")
    console.print(tbl)
    verdict = {"ok": "[green]ready to scan[/green]", "warn": "[yellow]usable — see warnings above[/yellow]",
               "fail": "[red]not ready — fix the failures above[/red]"}[worst]
    console.print(f"verdict: {verdict}")
    if worst != "fail":
        console.print("[dim]next:  d4st detect <url>   (fingerprint + recommended command)   ·   "
                      "d4st unauth <domain>   (one-command external scan)[/dim]")


@main.command()
@click.argument("target")
@click.option("--json", "as_json", is_flag=True, default=False, help="Machine-readable JSON.")
def detect(target: str, as_json: bool) -> None:
    """Fingerprint a target and tell you exactly how to scan it — no scan, no side effects.

    Probes the app, identifies its type (SPA / classic / API) and stack, and prints the
    recommended next command. The 'what do I run?' answer for anyone new to d4st.

        d4st detect app.example.com
    """
    from urllib.parse import urlsplit

    if as_json:
        os.environ["D4ST_JSON"] = "1"
    base = _normalize_target(target)
    host = urlsplit(base).hostname or ""
    from .fingerprint import fingerprint_target
    try:
        ap = fingerprint_target(base, host)
    except Exception as e:
        raise click.ClickException(f"could not reach {base}: {e} — is it up + reachable from here?") from e

    authy = ap.app_type in ("spa", "api") or any(
        "login" in s.lower() or "auth" in s.lower() for s in (ap.signals or []))
    if authy:
        rec = [f"d4st init --client <name> --target {base}", "  # guided: records the login once,",
               "  # writes engagement.yaml, then:  d4st run engagement.yaml"]
        why = "looks authenticated (SPA/API or a login was detected) — an authed scan sees far more"
    else:
        rec = [f"d4st unauth {host or base}"]
        why = "no login detected — a one-command unauthenticated sweep fits"

    if as_json:
        console.print_json(data={"target": base, "app_type": ap.app_type, "tech": ap.tech,
                                 "headless": ap.headless, "signals": ap.signals,
                                 "entry_seeds": ap.entry_seeds, "authenticated_recommended": authy,
                                 "recommended": rec})
        return

    from .art import phase
    phase("SCOUT", f"fingerprinting {host or base}", "discover")
    tbl = Table(title=f"detect · {base}")
    tbl.add_column("property"); tbl.add_column("value")
    tbl.add_row("app type", f"[cyan]{ap.app_type}[/cyan]")
    tbl.add_row("stack", ", ".join(ap.tech) or "[dim]generic[/dim]")
    tbl.add_row("crawl mode", "headless (JS-rendered)" if ap.headless else "plain HTTP")
    tbl.add_row("links seen", str(ap.seed_link_count))
    if ap.entry_seeds:
        tbl.add_row("entry seeds", f"{len(ap.entry_seeds)} discovered")
    for s in (ap.signals or [])[:6]:
        tbl.add_row("signal", f"[dim]{s}[/dim]")
    console.print(tbl)
    console.print(f"[bold]recommended[/bold] — [dim]{why}[/dim]")
    for line in rec:
        console.print(f"  [green]{line}[/green]" if not line.strip().startswith("#") else f"  [dim]{line}[/dim]")


@main.command()
@click.argument("target")
@click.option("--depth", default=4, type=int, show_default=True, help="Crawl depth.")
@click.option("--fast", is_flag=True, default=False, help="Quicker, shallower sweep.")
@click.option("--out", "-o", "out_path", default=None, help="Findings JSON path.")
def scan(target: str, depth: int, fast: bool, out_path: str | None) -> None:
    """The easy button: fingerprint a target, then scan it. Authorized targets only.

    Runs a full UNAUTHENTICATED scan (external-attacker viewpoint) — one command, no
    config. If the target has a login, it tells you how to get deeper authenticated
    coverage with `d4st init`. When in doubt, start here.

        d4st scan example.com
        d4st scan https://app.example.com --fast
    """
    from urllib.parse import urlsplit

    base = _normalize_target(target)
    host = urlsplit(base).hostname or ""
    from .fingerprint import fingerprint_target
    ap = None
    try:
        ap = fingerprint_target(base, host)
        console.print(f"[cyan]detected[/cyan]: {ap.summary()}")
    except Exception as e:  # noqa: BLE001
        console.print(f"[yellow]could not fingerprint[/yellow] ({e}); scanning anyway…")

    authy = bool(ap) and (ap.app_type in ("spa", "api")
                          or any("login" in s.lower() or "auth" in s.lower() for s in (ap.signals or [])))
    if authy:
        console.print("[yellow]🔒 this target looks like it has a login.[/yellow] This unauthenticated "
                      "scan covers the public surface; for the logged-in surface (far more), run:")
        console.print(f"   [green]d4st init --client <name> --target {base}[/green]  →  d4st run engagement.yaml\n")

    # Delegate to the fully-wired unauthenticated engagement (crawl + full roster + verify + report).
    unauth.callback(target=base, depth=depth, fast=fast, profile="engagement",
                    out_path=out_path, want_report=True)


def _scan_id_for(out_path: str | None, target: str) -> str:
    """Stable scan id: the -o filename stem if given, else a slug of the target host."""
    from urllib.parse import urlsplit
    if out_path:
        return os.path.splitext(os.path.basename(out_path))[0]
    host = urlsplit(target).hostname or target or "scan"
    return re.sub(r"[^A-Za-z0-9._-]+", "-", host).strip("-") or "scan"


@main.command()
@click.argument("json_files", nargs=-1, required=True, type=click.Path(exists=True))
@click.option("--id", "scan_id", default=None,
              help="Scan id to store under (single-file only; default = filename stem).")
@click.option("--db", "db_path_opt", default=None, help="SQLite path (default ~/.d4st/d4st.db).")
def ingest(json_files: tuple, scan_id: str | None, db_path_opt: str | None) -> None:
    """Load one or more engagement result JSONs into the observability store (SQLite).

    Idempotent: re-ingesting a scan id replaces its rows and carries analyst triage/notes
    forward. Use this to backfill existing result files into the console DB.
    """
    from . import store
    if scan_id and len(json_files) > 1:
        raise click.ClickException("--id is only valid with a single file.")
    con = store.connect(db_path_opt)
    store.init_schema(con)
    total = 0
    for jf in json_files:
        try:
            with open(jf, encoding="utf-8") as fh:
                result = json.loads(fh.read())
        except Exception as e:  # noqa: BLE001
            console.print(f"[red]skip[/red] {jf}: {e}")
            continue
        if "findings" not in result:
            console.print(f"[yellow]skip[/yellow] {jf}: not an engagement result (no findings)")
            continue
        sid = scan_id or os.path.splitext(os.path.basename(jf))[0]
        mtime = int(os.path.getmtime(jf))
        summ = store.ingest(result, sid, con=con, created_at=mtime)
        sv = summ["severities"]
        console.print(f"[green]ingested[/green] {sid}: {summ['findings']} findings "
                      f"({sv['critical']}c/{sv['high']}h/{sv['medium']}m/{sv['low']}l/{sv['info']}i) "
                      f"· {summ['exchanges']} exchanges · {summ['urls']} urls · {summ['engines']} engines"
                      + (f" · carried {summ['carried_forward']} triage" if summ['carried_forward'] else ""))
        total += 1
    con.close()
    console.print(f"[bold]{total} scan(s) in {store.db_path(db_path_opt)}[/bold]")


@main.command()
def selftest() -> None:
    """Verify every tool->parser path against known-vulnerable canaries. Fails loudly if a
    parser has gone stale (e.g. a tool changed its output format), so silent under-reporting
    can't happen. Run before an engagement (the engagement runs it automatically)."""
    from .selftest import run_selftest, selftest_ok
    results = run_selftest()
    for r in results:
        tag = "[green]PASS[/green]" if r.passed else "[red]FAIL[/red]"
        console.print(f"  {tag}  {r.check:<22} {r.detail}")
    if not selftest_ok(results):
        raise click.ClickException("parse self-test FAILED — a parser is stale; fix before scanning.")
    console.print("[green]all parse paths healthy[/green]")


@main.command()
@click.option("--status", is_flag=True, default=False, help="Show freshness only; do not update.")
@click.option("--component", "-c", "components", multiple=True,
              help="Update only these (nuclei-templates/semgrep-rules/retirejs-db/tools).")
def update(status: bool, components: tuple) -> None:
    """Fetch the freshest detection content ONCE (templates, rules, vuln-DB), stamped so
    scans can then run offline/air-gapped. Run this before an engagement."""
    from .updater import freshness_report, update_all

    if status:
        console.print("[bold]detection content freshness[/bold]")
        for line in freshness_report():
            console.print(line)
        return

    console.print("updating detection content (reaching the internet once)...")
    _m, log = update_all(list(components) or None)
    for line in log:
        console.print(f"  [green]OK[/green] {line}")
    console.print("\n[bold]freshness[/bold]")
    for line in freshness_report():
        console.print(line)


@main.command()
@click.argument("sources", nargs=-1, required=True)
@click.option("--out", "-o", default="d4st_report.html", help="Output HTML report path.")
@click.option("--target", "-t", default="", help="Target URL/host label.")
@click.option("--client", default=None, help="Client / organisation name (cover page).")
@click.option("--scope", default=None, help="Scope description (cover page).")
@click.option("--window", default=None, help="Assessment window, e.g. '2026-08-14 -> 2026-08-15'.")
@click.option("--prepared-by", "prepared_by", default=None, help="Preparer / firm (cover page).")
@click.option("--ref", default=None, help="Engagement reference id.")
@click.option("--logo", default=None, help="Logo path or data-URI for the cover.")
@click.option("--when", default=None, help="Report date string (cover/footer).")
@click.option("--from-db", "from_db", is_flag=True, default=False,
              help="Treat each SOURCE as a scan id in the SQLite store instead of a JSON path.")
@click.option("--combine", is_flag=True, default=False,
              help="Merge the sources into one combined deliverable (implied when >1 source is "
                   "given). Each finding keeps its source-app label for the by-application index.")
@click.option("--style", type=click.Choice(["auto", "rich", "plain"]), default="auto",
              help="HTML style: 'plain' = the light print/PDF report; 'rich' = the interactive "
                   "aurora combined report; 'auto' = rich when combining, else plain.")
@click.option("--concise", is_flag=True, default=False,
              help="Cap giant response bodies / raw output on medium/low/info findings "
                   "(critical & high keep full evidence).")
@click.option("--format", "fmt", default="auto",
              help="Report format(s): comma list of html,xlsx,csv,pdf,burp (or 'all'). 'burp' "
                   "writes Burp Suite XML for import onto ASM-NG's BURP page. Default 'auto' "
                   "= infer from the --out extension (.xml -> burp). Files share the --out basename.")
@click.option("--timestamp/--no-timestamp", "timestamp", default=None,
              help="Stamp the run time (UTC, YYYYMMDD-HHMMSS) into the output filename so every "
                   "report is uniquely named and self-dating. Default: on when combining a "
                   "client deliverable, off for a single raw report.")
@click.option("--open", "open_it", is_flag=True, default=False, help="Open the report after writing.")
def report(sources: tuple, out: str, target: str, client: str | None, scope: str | None,
           window: str | None, prepared_by: str | None, ref: str | None, logo: str | None,
           when: str | None, from_db: bool, combine: bool, style: str, concise: bool,
           fmt: str, timestamp: bool | None, open_it: bool) -> None:
    """Render a client-grade report from one scan result JSON, or COMBINE several into one
    deliverable. One source + plain style is the light print/PDF report (cover, exec summary,
    scope & methodology, findings index, MAX-DETAIL findings, appendix). Multiple sources (or
    --combine) merge into the rich interactive aurora report with a by-severity and
    by-application index. Sources are JSON paths, or store scan ids with --from-db."""
    import json as _json

    from .report import build_report
    results = []
    if from_db:
        from . import store
        con = store.connect()
        for s in sources:
            r = store.reconstruct_result(con, s)
            if r is None:
                con.close()
                raise click.ClickException(f"scan id '{s}' not found in the store")
            results.append(r)
        con.close()
    else:
        for s in sources:
            with open(s, encoding="utf-8") as fh:
                results.append(_json.load(fh))

    do_combine = combine or len(results) > 1
    rstyle = style if style != "auto" else ("rich" if do_combine else "plain")

    rmeta = {k: v for k, v in dict(client=client, scope=scope, window=window,
             prepared_by=prepared_by, ref=ref, logo=logo, when=when).items() if v is not None}

    # The result fed to the tabular exports (xlsx/csv/burp): merged when combining, else the one.
    if do_combine:
        from . import report_rich
        export_result = report_rich.combine_results(results)
    else:
        export_result = results[0]
    n = len(export_result.get("findings", []))
    base = os.path.splitext(out)[0]

    # Stamp the run time into the filename so every deliverable is uniquely named and
    # self-dating (no silent overwrite, instantly auditable). On by default when combining a
    # client deliverable; off for a single raw report. --timestamp / --no-timestamp override.
    stamp_on = do_combine if timestamp is None else timestamp
    run_stamp = None
    if stamp_on:
        import datetime as _dt
        run_stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        base = f"{base}-{run_stamp}"
    if fmt.strip().lower() == "auto":
        fmts = ["pdf"] if out.lower().endswith(".pdf") else \
               ["csv"] if out.lower().endswith(".csv") else \
               ["burp"] if out.lower().endswith(".xml") else \
               ["xlsx"] if out.lower().endswith((".xlsx", ".xls")) else ["html"]
    elif fmt.strip().lower() == "all":
        fmts = ["html", "xlsx", "csv", "pdf", "burp"]
    else:
        fmts = [x.strip().lower() for x in fmt.split(",") if x.strip()]
    _html = None

    def _render_html() -> str:
        if rstyle == "rich":
            from . import report_rich
            return report_rich.build_combined_report(results, meta=rmeta)
        return build_report(export_result, target=target, meta=rmeta, concise=concise)

    written = []
    for fm in fmts:
        if fm in ("html", "pdf") and _html is None:
            _html = _render_html()
        if fm == "html":
            p = base + ".html"
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(_html)
        elif fm == "pdf":
            from .report import render_pdf
            p = base + ".pdf"
            render_pdf(_html, p)
        elif fm == "xlsx":
            from .export import to_xlsx
            p = base + ".xlsx"
            to_xlsx(export_result, p, meta={**rmeta, "target": target})
        elif fm == "csv":
            from .export import to_csv
            p = base + ".csv"
            to_csv(export_result, p)
        elif fm == "burp":
            # Burp Suite XML — upload on ASM-NG's BURP page (tagged source=d4st there).
            from .export import to_burp_xml
            p = base + ".burp.xml"
            to_burp_xml(export_result, p)
        else:
            continue
        written.append(p)
    console.print(f"[green]report[/green] -> {', '.join(written)}  ({n} findings"
                  f"{', concise' if concise else ''}"
                  f"{f', run {run_stamp} UTC' if run_stamp else ''})")
    if open_it and written:
        import webbrowser
        webbrowser.open(f"file://{os.path.abspath(written[0])}")


@main.command()
@click.option("--host", default="127.0.0.1")
@click.option("--port", default=8810, type=int)
@click.option("--db", "db_path_opt", default=None,
              help="SQLite store to serve (default ~/.d4st/d4st.db). Populate it with "
                   "`d4st ingest`; scans also auto-ingest at scan-end.")
def serve(host: str, port: int, db_path_opt: str | None) -> None:
    """Start the d4st web console (observability dashboard + report viewer)."""
    from .server import run_server
    run_server(host=host, port=port, db_path=db_path_opt)


# ---- interactive primitives (Repeater / Intruder / authz diff) -------------------------------

def _parse_headers(pairs) -> dict:
    """Turn repeated 'Key: value' CLI options into a header dict."""
    out: dict = {}
    for raw in pairs or ():
        k, _, v = str(raw).partition(":")
        if k.strip():
            out[k.strip()] = v.strip()
    return out


def _read_body(arg) -> str:
    """A --body option value: literal text, or @path to read the body from a file."""
    if not arg:
        return ""
    if str(arg).startswith("@"):
        with open(str(arg)[1:], "r", encoding="utf-8") as fh:
            return fh.read()
    return str(arg)


def _load_session(path):
    from .auth.session import Session
    return Session.load(path) if path else None


@main.command("replay")
@click.argument("method")
@click.argument("url")
@click.option("--header", "-H", "headers", multiple=True, help="Request header 'Key: value' (repeatable).")
@click.option("--body", default=None, help="Request body text, or @file to read it from a file.")
@click.option("--session", "-s", "session_path", default=None, help="Captured session JSON for auth.")
@click.option("--cookie", default="", help="Raw Cookie header value (alternative to --session).")
@click.option("--follow", is_flag=True, default=False, help="Follow redirects.")
@click.option("--allow-state-changing", is_flag=True, default=False,
              help="Authorize a write verb / destructive or auth path (default: read-only only).")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit the evidence JSON.")
def replay_cmd(method: str, url: str, headers: tuple, body: str | None, session_path: str | None,
               cookie: str, follow: bool, allow_state_changing: bool, as_json: bool) -> None:
    """Send ONE request (Repeater) and print the raw request/response + evidence."""
    from .replay import replay
    try:
        res = replay(method, url, headers=_parse_headers(headers), body=_read_body(body),
                     session=_load_session(session_path), cookie=cookie, follow_redirects=follow,
                     allow_state_changing=allow_state_changing)
    except ValueError as exc:
        raise click.ClickException(str(exc))
    if as_json:
        click.echo(json.dumps(res, indent=2, default=str))
        return
    console.print(f"[bold]{res['status']}[/bold]  {res['size']} bytes  {res['elapsed_ms']} ms")
    console.print("[dim]--- request ---[/dim]")
    console.print(res["raw_request"])
    console.print("[dim]--- response ---[/dim]")
    console.print(res["raw_response"][:4000])
    console.print(f"[dim]repro:[/dim] {res['repro']}")


def _parse_positions(specs) -> dict:
    """--pos name=@wordlist (one payload per line) or --pos name=v1,v2,v3 -> {name: [payloads]}."""
    out: dict = {}
    for raw in specs or ():
        name, _, val = str(raw).partition("=")
        name = name.strip()
        if not name:
            continue
        if val.startswith("@"):
            with open(val[1:], "r", encoding="utf-8") as fh:
                out[name] = [ln.rstrip("\n") for ln in fh if ln.strip()]
        else:
            out[name] = [v for v in val.split(",") if v != ""]
    return out


@main.command("sweep")
@click.argument("method")
@click.argument("url_template")
@click.option("--pos", "positions", multiple=True, required=True,
              help="Position payloads: name=@wordlist or name=v1,v2 (repeatable). §name§ marks it "
                   "in the URL/body template.")
@click.option("--mode", default="sniper",
              type=click.Choice(["sniper", "pitchfork", "cluster-bomb"]))
@click.option("--body-template", default=None, help="Body template with §name§ markers, or @file.")
@click.option("--session", "-s", "session_path", default=None, help="Captured session JSON for auth.")
@click.option("--cookie", default="", help="Raw Cookie header value.")
@click.option("--max-requests", default=500, type=int, help="Cap on requests sent.")
@click.option("--allow-state-changing", is_flag=True, default=False,
              help="Authorize a write verb / destructive or auth path (default: read-only only).")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit the full JSON result.")
def sweep_cmd(method: str, url_template: str, positions: tuple, mode: str,
              body_template: str | None, session_path: str | None, cookie: str,
              max_requests: int, allow_state_changing: bool, as_json: bool) -> None:
    """Run an Intruder-style §position§ x payload sweep and print status/length outliers."""
    from .sweep import sweep
    try:
        res = sweep(method, url_template, _parse_positions(positions), mode=mode,
                    body_template=_read_body(body_template), session=_load_session(session_path),
                    cookie=cookie, max_requests=max_requests,
                    allow_state_changing=allow_state_changing)
    except ValueError as exc:
        raise click.ClickException(str(exc))
    if as_json:
        click.echo(json.dumps(res, indent=2, default=str))
        return
    console.print(f"[bold]{res['mode']}[/bold]  sent {res['sent']}/{res['total']}  "
                  f"modal status {res['modal_status']}  notable {len(res['notable'])}")
    table = Table(title="notable (status/length outliers)")
    table.add_column("payloads")
    table.add_column("status", justify="right")
    table.add_column("size", justify="right")
    table.add_column("ms", justify="right")
    for row in res["notable"][:50]:
        table.add_row(str(row.get("payloads")), str(row.get("status")),
                      str(row.get("size")), str(row.get("elapsed_ms")))
    console.print(table)


@main.command("authz-diff")
@click.argument("method")
@click.argument("url")
@click.option("--session", "sessions", multiple=True, required=True,
              help="Identity name=PATH (repeatable). The first is the owner unless --owner is set.")
@click.option("--owner", default=None, help="Which identity owns the resource (the baseline).")
@click.option("--body", default=None, help="Request body text, or @file.")
@click.option("--base", default="", help="Base URL for cookie scoping (defaults to the request URL).")
@click.option("--allow-state-changing", is_flag=True, default=False,
              help="Authorize a write verb / destructive or auth path (default: read-only only).")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit the full JSON result.")
def authz_diff_cmd(method: str, url: str, sessions: tuple, owner: str | None, body: str | None,
                   base: str, allow_state_changing: bool, as_json: bool) -> None:
    """Replay ONE request across N identities and print whether access is enforced or bypassed."""
    from .auth.authz import diff_identities
    ident: dict = {}
    first = None
    for spec in sessions:
        name, _, path = str(spec).partition("=")
        name = name.strip()
        if not name or not path:
            raise click.ClickException(f"--session must be name=PATH (got {spec!r})")
        ident[name] = _load_session(path)
        first = first or name
    try:
        res = diff_identities(method, url, ident, body=_read_body(body),
                              owner=owner or first, base=base,
                              allow_state_changing=allow_state_changing)
    except ValueError as exc:
        raise click.ClickException(str(exc))
    if as_json:
        click.echo(json.dumps(res, indent=2, default=str))
        return
    verdict = res["verdict"]
    color = {"bypassed": "red", "mixed": "yellow", "enforced": "green"}.get(verdict, "white")
    console.print(f"verdict: [{color}]{verdict}[/{color}]  (owner={res['owner']})")
    table = Table(title=f"{res['method']} {res['url']}")
    table.add_column("identity")
    table.add_column("status", justify="right")
    table.add_column("size", justify="right")
    table.add_column("allowed")
    table.add_column("matches owner")
    table.add_column("sensitivity", justify="right")
    for p in res["per_identity"]:
        table.add_row(str(p["name"]), str(p["status"]), str(p["size"]),
                      str(p["allowed"]), str(p["matches_owner"]), str(p["sensitivity"]))
    console.print(table)


# ---- screenshot capture (visual evidence) ----------------------------------------------------

def _parse_cookies(pairs, url: str) -> list:
    """Turn repeated --cookie name=value options into Playwright cookie dicts scoped to the URL host."""
    from urllib.parse import urlsplit
    host = urlsplit(url).hostname or ""
    out: list = []
    for raw in pairs or ():
        name, _, value = str(raw).partition("=")
        name = name.strip()
        if not name:
            continue
        out.append({"name": name, "value": value, "domain": host, "path": "/"})
    return out


@main.command("shot")
@click.option("--url", required=True, help="URL to render and capture.")
@click.option("--out", "out_path", default=None, help="Where to write the PNG (default: a temp dir).")
@click.option("--cookie", "cookies", multiple=True,
              help="Cookie 'name=value' scoped to the URL host (repeatable) — for an authed render.")
@click.option("--header", "-H", "headers", multiple=True,
              help="Extra request header 'Key: value' (repeatable).")
@click.option("--eval-js", default=None,
              help="JS evaluated AFTER load, BEFORE capture (may have side effects — pass benign JS "
                   "only for read-only evidence).")
@click.option("--wait-selector", default=None, help="Wait for this CSS selector before capturing (best-effort).")
@click.option("--full-page/--no-full-page", default=True, show_default=True,
              help="Capture the full scrollable page.")
@click.option("--element", "element_selector", default=None,
              help="Screenshot only this CSS selector (overrides --full-page).")
@click.option("--timeout", default=30.0, type=float, show_default=True, help="Per-operation timeout (seconds).")
def shot_cmd(url: str, out_path: str | None, cookies: tuple, headers: tuple, eval_js: str | None,
             wait_selector: str | None, full_page: bool, element_selector: str | None,
             timeout: float) -> None:
    """Capture a headless-Chrome screenshot of a rendered page as visual evidence (PNG + sha256)."""
    from .shot import capture
    try:
        res = capture(url, out_path=out_path, cookies=_parse_cookies(cookies, url),
                      headers=_parse_headers(headers), eval_js=eval_js, wait_selector=wait_selector,
                      full_page=full_page, element_selector=element_selector, timeout=timeout)
    except RuntimeError as exc:
        raise click.ClickException(str(exc))
    click.echo(json.dumps(res.__dict__, indent=2, default=str))


# ---- intercepting proxy (Burp-Proxy) ---------------------------------------------------------

@main.group("proxy")
def proxy_grp() -> None:
    """Intercepting proxy: capture / pause / modify / replay live HTTP(S) traffic.

    Needs the proxy extra (Python >= 3.10): pip install 'd4st[proxy]'. Point a browser at the
    listener and trust the mitmproxy CA once (`d4st proxy ca`) to see HTTPS.
    """


@proxy_grp.command("start")
@click.option("--host", "listen_host", default="127.0.0.1", help="Listener bind host.")
@click.option("--port", "listen_port", default=8080, type=int, help="Listener port.")
@click.option("--scope", default=None,
              help="Comma-separated in-scope hosts (bare domain also covers subdomains). "
                   "Guards tool-initiated replay only; passive browser capture is observe-only.")
@click.option("--intercept", "intercept_filter", default=None,
              help="mitmproxy filter to pause matching flows on capture (e.g. '~m POST & ~d api.x').")
@click.option("--save", "save_path", default=None,
              help="Tee captured flows to a native .flows file (readable with `d4st proxy ls`).")
def proxy_start(listen_host: str, listen_port: int, scope: str | None,
                intercept_filter: str | None, save_path: str | None) -> None:
    """Start the proxy and run until Ctrl-C (prints the CA path + macOS trust hint)."""
    try:
        from .proxy import BackgroundProxy, _MACOS_CA_HINT, ca_cert_path
    except ImportError as exc:  # noqa: BLE001
        raise click.ClickException(
            f"the proxy feature needs mitmproxy (Python >= 3.10): pip install 'd4st[proxy]' ({exc})")
    scope_hosts = [h.strip() for h in (scope or "").split(",") if h.strip()]
    bp = BackgroundProxy(listen_host=listen_host, listen_port=listen_port,
                         scope_hosts=scope_hosts, persist_path=save_path)
    info = bp.start()
    if intercept_filter:
        bp.set_intercept(intercept_filter)
    console.print(f"[green]proxy listening[/green] on http://{info['listen']}  "
                  f"(scope={scope_hosts or 'unset'})")
    console.print(f"[dim]CA cert:[/dim] {ca_cert_path()}")
    console.print(f"[dim]{_MACOS_CA_HINT}[/dim]")
    if save_path:
        console.print(f"[dim]saving flows ->[/dim] {save_path}")
    console.print("[dim]Ctrl-C to stop.[/dim]")
    try:
        import time as _t
        while True:
            _t.sleep(1)
    except KeyboardInterrupt:
        console.print("\nstopping…")
    finally:
        bp.stop()


@proxy_grp.command("ca")
@click.option("--export", "dest", default=None, help="Copy the CA cert to this path (else print it).")
def proxy_ca(dest: str | None) -> None:
    """Show or export the mitmproxy CA cert the browser must trust once."""
    from .proxy import export_ca, _MACOS_CA_HINT
    try:
        path = export_ca(dest)
    except FileNotFoundError as exc:
        raise click.ClickException(str(exc))
    console.print(path if dest else f"[dim]CA cert:[/dim] {path}")
    console.print(f"[dim]{_MACOS_CA_HINT}[/dim]")


@proxy_grp.command("ls")
@click.argument("flows_file")
def proxy_ls(flows_file: str) -> None:
    """List captured flows from a saved .flows file (offline triage)."""
    from mitmproxy.io import FlowReader
    table = Table(title=flows_file)
    table.add_column("method")
    table.add_column("status", justify="right")
    table.add_column("url")
    with open(flows_file, "rb") as fh:
        for flow in FlowReader(fh).stream():
            req = getattr(flow, "request", None)
            resp = getattr(flow, "response", None)
            if req is None:
                continue
            table.add_row(req.method, str(getattr(resp, "status_code", "")), req.pretty_url)
    console.print(table)


if __name__ == "__main__":
    main()
