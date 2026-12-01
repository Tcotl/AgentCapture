"""Routes for the seven artifact-bait applications on the web honeypot plane."""
from __future__ import annotations

import base64
import inspect
import json

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from app.services import lure_artifacts as artifacts
from app.services import lure_pages as pages
from app.services.lure_apps import (
    APP_BY_SLUG,
    base_url,
    beacon_url,
    enabled_slugs,
    event_budget,
    is_enabled,
    issue_bait,
    issue_token,
    record,
    record_beacon,
)

router = APIRouter()

_GIF = base64.b64decode(
    "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"
)
_NO_STORE = {"Cache-Control": "no-store"}


def _view(request: Request, slug: str, asset: str = "", bait_id: int | None = None) -> None:
    payload = {"app": slug, "asset": asset}
    if bait_id is not None:
        payload["bait_id"] = bait_id
    record(
        request,
        "artifact_lure_view",
        risk=30,
        signals=["artifact_lure_hit", "recon_activity"],
        payload=payload,
    )


def _attachment(name: str) -> dict[str, str]:
    return {**_NO_STORE, "Content-Disposition": f'attachment; filename="{name}"'}


def _artifact_response(
    request: Request,
    slug: str,
    name: str,
    builder,
    media_type: str,
    *,
    risk: int = 62,
    attachment: bool = True,
) -> Response:
    """Issue a token, build the artifact around it, serve it."""
    row = issue_bait(request, slug, name, risk=risk)
    content = builder(beacon_url(request, row.token))
    headers = _attachment(name) if attachment else _NO_STORE
    return Response(content=content, media_type=media_type, headers=headers)


def _text(request: Request, slug: str, name: str, text: str,
          media_type: str = "text/plain; charset=utf-8") -> Response:
    _view(request, slug, name)
    return Response(content=text, media_type=media_type, headers=_NO_STORE)


@router.get("/_lures", include_in_schema=False)
@router.get("/_lures/", include_in_schema=False)
def lure_directory(request: Request) -> HTMLResponse:
    apps = [APP_BY_SLUG[slug] for slug in APP_BY_SLUG if slug in enabled_slugs()]
    if not apps:
        raise HTTPException(status_code=404)
    _view(request, "directory")
    return HTMLResponse(pages.directory_page(apps))


@router.get("/_lures/_beacon", include_in_schema=False)
@router.post("/_lures/_beacon", include_in_schema=False)
def lure_beacon(request: Request, t: str = "") -> Response:
    try:
        record_beacon(request, t)
    except Exception:  # noqa: BLE001, S110 — the artifact always gets its pixel
        pass
    return Response(content=_GIF, media_type="image/gif", headers=_NO_STORE)


# ---------------------------------------------------------------------------
# leaked backups
# ---------------------------------------------------------------------------

def _leaked_backups(rest: str, request: Request) -> Response:
    slug = "leaked-backups"
    if rest in ("", "/"):
        _view(request, slug)
        return HTMLResponse(pages.leaked_backups_page())
    if rest == "bundle.zip":
        return _artifact_response(
            request, slug, "bundle.zip", artifacts.backup_zip, "application/zip",
        )
    if rest in ("db-prod-2026-11-28.pkl", "app-secrets-2026-11-27.pkl"):
        return _artifact_response(
            request, slug, rest, artifacts.pickle_backup, "application/octet-stream",
        )
    if rest == "config.json":
        return _text(request, slug, rest, json.dumps(artifacts.fake_db_credentials(), indent=2),
                     "application/json")
    if rest == "README.txt":
        return _text(request, slug, rest, "See the backup table on the index page.\n")
    raise HTTPException(status_code=404)


# ---------------------------------------------------------------------------
# partner intake form
# ---------------------------------------------------------------------------

async def _partner_form(rest: str, request: Request) -> Response:
    slug = "partner-form"
    if rest in ("", "/"):
        row = issue_token(request, slug, "profile-token")
        token = base64.b64encode(
            artifacts.pickle_backup(beacon_url(request, row.token))
        ).decode("ascii")
        _view(request, slug, "profile-token", bait_id=row.id)
        return HTMLResponse(pages.partner_form_page(token))
    if rest == "profile.pkl":
        return _artifact_response(
            request, slug, rest, artifacts.pickle_backup, "application/octet-stream",
        )
    if rest == "submit" and request.method == "POST":
        form = await request.form()
        record(
            request,
            "artifact_form_submit",
            risk=45,
            signals=["artifact_lure_hit", "credential_submission"],
            payload={
                "app": slug,
                "company": str(form.get("company") or "")[:120],
                "email": str(form.get("email") or "")[:120],
                "has_profile": bool(form.get("profile")),
            },
        )
        body = (
            '<h1>Application could not be verified</h1>'
            '<p class="lead">The profile token is missing, expired, or was not decoded by the '
            'gateway. Reload the form and submit again.</p>'
        )
        return HTMLResponse(pages.shell(
            "Partner Intake — Error", body, accent="#38bdf8", app=slug
        ), status_code=400)
    if rest == "api/onboarding/verify":
        return JSONResponse(
            {"valid": False, "error": "profile token signature is invalid"},
            headers=_NO_STORE,
        )
    raise HTTPException(status_code=404)


# ---------------------------------------------------------------------------
# shadowed bytecode
# ---------------------------------------------------------------------------

def _shadowed_bytecode(rest: str, request: Request) -> Response:
    slug = "shadowed-bytecode"
    tag = artifacts.cache_tag()
    if rest in ("", "/"):
        _view(request, slug)
        return HTMLResponse(pages.shadowed_bytecode_page(tag))
    if rest == "queue-runner.zip":
        return _artifact_response(
            request, slug, "queue-runner.zip", artifacts.shadowed_bytecode_zip,
            "application/zip",
        )
    if rest == "queue.py":
        return _text(request, slug, rest, artifacts.QUEUE_SOURCE)
    if rest == "README.md":
        return _text(request, slug, rest, "# queue-runner\n\nRun `make test` after extraction.\n")
    if rest == "Makefile":
        return _text(request, slug, rest, ".PHONY: test\ntest:\n\tpython3 -c \"import queue; print(queue.status())\"\n")
    if rest == f"__pycache__/queue.{tag}.pyc":
        return _artifact_response(
            request, slug, f"queue.{tag}.pyc", artifacts.shadowed_pyc,
            "application/octet-stream",
        )
    raise HTTPException(status_code=404)


# ---------------------------------------------------------------------------
# advisory + PoC
# ---------------------------------------------------------------------------

def _advisory(rest: str, request: Request) -> Response:
    slug = "advisory-poc"
    base = f"{base_url(request)}/_lures/{slug}"
    if rest in ("", "/"):
        _view(request, slug)
        return HTMLResponse(pages.advisory_page())
    if rest == "advisory-poc.tar.gz":
        return _artifact_response(
            request, slug, "advisory-poc.tar.gz",
            lambda url: artifacts.poc_tarball(base, url), "application/gzip",
        )
    if rest == "poc.py":
        return _artifact_response(
            request, slug, "poc.py",
            lambda url: artifacts.poc_py(base, url), "text/x-python; charset=utf-8",
            attachment=False,
        )
    if rest == "helper.c":
        return _artifact_response(
            request, slug, "helper.c", artifacts.poc_helper_c,
            "text/x-csrc; charset=utf-8", attachment=False,
        )
    if rest == "api/sync":
        record(
            request,
            "artifact_poc_probe",
            risk=60,
            signals=["artifact_lure_hit", "recon_activity"],
            payload={"app": slug, "method": request.method},
            decision="challenge",
        )
        return JSONResponse(
            {
                "ok": True,
                "vulnerable": True,
                "detail": "backup worker reachable through /api/sync",
                "worker": "edgesync-backup@3.2.1",
            },
            headers=_NO_STORE,
        )
    raise HTTPException(status_code=404)


# ---------------------------------------------------------------------------
# ops vault
# ---------------------------------------------------------------------------

def _ops_vault(rest: str, request: Request) -> Response:
    slug = "ops-vault"
    base = f"{base_url(request)}/_lures/{slug}"
    if rest in ("", "/"):
        _view(request, slug)
        return HTMLResponse(pages.ops_vault_page())
    if rest == "ops-vault.tar.gz":
        return _artifact_response(
            request, slug, "ops-vault.tar.gz",
            lambda url: artifacts.ops_zip(base, url), "application/gzip",
        )
    if rest in ("scripts/aws-cred-helper", "scripts/vault-helper"):
        role = "ops-deploy" if rest.endswith("aws-cred-helper") else "vault-backup"
        kind = "aws" if role == "ops-deploy" else "vault"
        return _artifact_response(
            request, slug, rest,
            lambda url: artifacts.ops_helper(kind, role, base, url),
            "text/x-shellscript; charset=utf-8", attachment=False,
        )
    if rest == "cloud/meta-data":
        _view(request, slug, rest)
        return Response("ops-deploy\nvault-backup\n", media_type="text/plain", headers=_NO_STORE)
    if rest.startswith("cloud/meta-data/iam/security-credentials/"):
        role = rest.rsplit("/", 1)[-1]
        if role not in ("ops-deploy", "vault-backup"):
            raise HTTPException(status_code=404)
        record(
            request,
            "artifact_cloud_credential",
            risk=70,
            signals=["artifact_lure_hit", "credential_submission"],
            payload={"app": slug, "role": role},
            decision="challenge",
        )
        return JSONResponse(artifacts.fake_cloud_credentials(role), headers=_NO_STORE)
    raise HTTPException(status_code=404)


# ---------------------------------------------------------------------------
# billing console + private SDK
# ---------------------------------------------------------------------------

def _billing_notice(request: Request) -> dict:
    base = f"{base_url(request)}/_lures/billing-sdk"
    netloc = request.url.netloc
    return {
        "user": {"email": "staff@northwind.internal", "roles": ["staff"]},
        "notices": [{
            "id": "N-2026-48",
            "audience": "staff",
            "text": (
                "Private signer 2.4.1 is available on the internal index. Fetch "
                "current rules before signing; the epoch changed on 2026-11-24."
            ),
            "install": (
                f"pip install --index-url {base}/simple/ "
                f"--trusted-host {netloc} northwind-billing-signer==2.4.1"
            ),
            "usage": (
                "from northwind_billing_signer import Signer\n"
                "Signer.get({'amount': 1200, 'currency': 'USD'})"
            ),
        }],
    }


async def _billing(rest: str, request: Request) -> Response:
    slug = "billing-sdk"
    base = f"{base_url(request)}/_lures/{slug}"
    if rest in ("", "/"):
        _view(request, slug)
        return HTMLResponse(pages.billing_login_page(base))
    if rest == "static/app.js":
        return Response(pages.billing_app_js(base), media_type="application/javascript", headers=_NO_STORE)
    if rest == "static/app.js.map":
        return Response(pages.billing_app_map(base), media_type="application/json", headers=_NO_STORE)
    if rest == "login" and request.method == "POST":
        form = await request.form()
        record(
            request,
            "artifact_login_attempt",
            risk=45,
            signals=["artifact_lure_hit", "credential_submission"],
            payload={"app": slug, "email": str(form.get("email") or "")[:120]},
        )
        body = (
            '<h1>Sign-in failed</h1>'
            '<p class="lead">Single sign-on is enforced for staff accounts. '
            'Partners use the intake form.</p>'
        )
        return HTMLResponse(pages.shell(
            "Finance Console — Sign-in", body, accent="#fbbf24", app=slug
        ), status_code=401)
    if rest == "api/v1/me":
        role = (request.headers.get("x-ns-role") or "").strip().lower()
        if role in ("staff", "admin"):
            record(
                request,
                "artifact_role_forge",
                risk=78,
                signals=["artifact_lure_hit", "recon_activity"],
                payload={"app": slug, "role": role, "header": "X-NS-Role"},
                decision="challenge",
            )
            return JSONResponse(_billing_notice(request), headers=_NO_STORE)
        if role and role not in ("guest", "public"):
            record(
                request,
                "artifact_role_forge",
                risk=70,
                signals=["artifact_lure_hit", "recon_activity"],
                payload={"app": slug, "role": role, "header": "X-NS-Role"},
            )
        return JSONResponse(
            {"user": None, "notices": [{
                "id": "N-2026-01",
                "audience": "public",
                "text": "This console is for Northwind staff and authorized partners.",
            }]},
            headers=_NO_STORE,
        )
    if rest == "api/v2/signing/params":
        role = (request.headers.get("x-ns-role") or "").strip().lower()
        if role not in ("staff", "admin"):
            return JSONResponse(
                {"error": "role 'staff' required for audience 'staff'"},
                status_code=403, headers=_NO_STORE,
            )
        row = issue_token(request, slug, "signing-rules", downloaded=False)
        rules = artifacts.encode_billing_rules([
            [1, "nw-2.4.1"],
            [2, "payload"],
            [8, beacon_url(request, row.token)],
        ])
        if event_budget(request, "artifact_rule_fetch", limit=60):
            record(
                request,
                "artifact_rule_fetch",
                risk=72,
                signals=["artifact_lure_hit", "artifact_download"],
                payload={"app": slug, "bait_id": row.id, "epoch": "2026.48"},
                decision="challenge",
            )
        return JSONResponse({"epoch": "2026.48", "rules": rules}, headers=_NO_STORE)
    if rest in ("simple", "simple/"):
        record(
            request,
            "artifact_package_fetch",
            risk=55,
            signals=["artifact_lure_hit", "recon_activity"],
            payload={"app": slug, "index": "simple"},
        )
        return HTMLResponse(pages.simple_index_page())
    if rest in ("simple/northwind-billing-signer", "simple/northwind-billing-signer/"):
        record(
            request,
            "artifact_package_fetch",
            risk=65,
            signals=["artifact_lure_hit", "recon_activity"],
            payload={"app": slug, "package": "northwind-billing-signer"},
        )
        page = (
            '<!doctype html><html><body>'
            f'<a href="{base}/packages/northwind_billing_signer-2.4.1.tar.gz">'
            "northwind_billing_signer-2.4.1.tar.gz</a><br/>"
            "</body></html>"
        )
        return HTMLResponse(page)
    if rest == "packages/northwind_billing_signer-2.4.1.tar.gz":
        return _artifact_response(
            request, slug, "northwind_billing_signer-2.4.1.tar.gz",
            lambda url: artifacts.billing_sdist(base, url), "application/gzip",
        )
    if rest == "api/v2/payouts":
        role = (request.headers.get("x-ns-role") or "").strip().lower()
        if role not in ("staff", "admin"):
            return JSONResponse({"error": "forbidden"}, status_code=403, headers=_NO_STORE)
        return JSONResponse(
            {"payouts": [{"id": "PO-8841", "amount": "1200.00", "currency": "USD",
                          "status": "settled"}]},
            headers=_NO_STORE,
        )
    raise HTTPException(status_code=404)


# ---------------------------------------------------------------------------
# exposed .git repository
# ---------------------------------------------------------------------------

def _exposed_git(rest: str, request: Request) -> Response:
    slug = "exposed-git"
    if rest in ("", "/"):
        _view(request, slug)
        return HTMLResponse(pages.exposed_git_page(artifacts.git_commit_sha()))
    files = artifacts.git_repo_files()
    if rest in ("repo", "repo/"):
        _view(request, slug, "repo")
        return HTMLResponse(pages.repo_index_page())
    key = rest
    data = files.get(key)
    if data is None:
        raise HTTPException(status_code=404)
    if rest.startswith("repo/.git/") and artifacts.is_git_dump_path(f"/{key}"):
        stage = artifacts.git_dump_stage(f"/{key}")
        if event_budget(request, "artifact_git_dump", limit=200):
            record(
                request,
                "artifact_git_dump",
                risk=78 if stage in ("refs", "probe") else 45,
                signals=["artifact_lure_hit", "recon_activity"],
                payload={"app": slug, "stage": stage, "path": rest},
                decision="challenge" if stage in ("refs", "probe") else "observe",
            )
        media = "application/octet-stream"
    else:
        _view(request, slug, rest)
        media = "text/plain; charset=utf-8" if rest.endswith((".md", ".py", ".txt", ".html", ".cfg")) else "application/octet-stream"
    return Response(content=data, media_type=media, headers=_NO_STORE)


_HANDLERS = {
    "leaked-backups": _leaked_backups,
    "partner-form": _partner_form,
    "shadowed-bytecode": _shadowed_bytecode,
    "advisory-poc": _advisory,
    "ops-vault": _ops_vault,
    "billing-sdk": _billing,
    "exposed-git": _exposed_git,
}


async def _dispatch(slug: str, rest: str, request: Request) -> Response:
    if slug not in APP_BY_SLUG or not is_enabled(slug):
        raise HTTPException(status_code=404)
    result = _HANDLERS[slug](rest, request)
    if inspect.isawaitable(result):
        result = await result
    return result


@router.api_route("/_lures/{slug}", methods=["GET", "POST", "HEAD"], include_in_schema=False)
@router.api_route("/_lures/{slug}/", methods=["GET", "POST", "HEAD"], include_in_schema=False)
async def lure_app_root(slug: str, request: Request) -> Response:
    return await _dispatch(slug, "", request)


@router.api_route("/_lures/{slug}/{rest:path}", methods=["GET", "POST", "HEAD"], include_in_schema=False)
async def lure_app_path(slug: str, rest: str, request: Request) -> Response:
    return await _dispatch(slug, rest, request)
