"""The Explore routes: who may open them, and what each one answers, over a real store.

The store is built by the real builder from a sample, and one detection is linked to it by
the real overlay, so these exercise the whole read path: access check, store lookup,
compile, engine, template.
"""

from __future__ import annotations

import csv
import io
import json
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import duckdb
import pytest

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "samples/windows/sysmon_process_creation.json"
GEN = "json_evtx-b1-0000abcd"
pytestmark = pytest.mark.anyio


@pytest.fixture()
def events_env(tmp_path, monkeypatch):
    from app import storage as storage_mod
    from app.config import settings
    from app.events import engine as engine_mod

    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir()
    for attr, value in (("upload_dir", upload_dir), ("events_enabled", True), ("events_export_rate_limit_per_minute", 0)):
        monkeypatch.setattr(settings, attr, value)
    monkeypatch.setattr(storage_mod, "_storage", None)
    monkeypatch.setattr(engine_mod, "_engine", None)
    queued = []
    import app.workers.tasks as tasks

    monkeypatch.setattr(tasks, "build_event_store", lambda store_id: queued.append(("store", store_id)))
    monkeypatch.setattr(tasks, "build_event_overlay", lambda job_id: queued.append(("overlay", job_id)))
    yield upload_dir, queued
    engine_mod._engine = None


async def _job(async_db, *, submitter=None, private=False, sha=None):
    from app.models import AnalysisJob, JobStatus, LogFile, LogType, WorkflowDef

    tag = uuid.uuid4().hex
    wf = WorkflowDef(name=f"W-{tag}", description="", log_types='["json_evtx"]', tasks_yaml="tasks: []")
    lf = LogFile(original_filename="s.json", stored_filename=f"{tag}.json", sha256=sha or tag * 2, size_bytes=1, log_type=LogType.JSON_EVTX, detected_type=LogType.JSON_EVTX)
    async_db.add_all([wf, lf])
    await async_db.flush()
    job = AnalysisJob(
        submitted_filename="s.json",
        effective_log_type=LogType.JSON_EVTX,
        file_id=lf.id,
        workflow_id=wf.id,
        status=JobStatus.COMPLETED,
        submitted_by_user_id=submitter,
        is_private=private,
    )
    async_db.add(job)
    await async_db.commit()
    return job, lf


async def _indexed(async_db, upload_dir, **job_kwargs):
    """A job whose upload has a ready store, and an overlay linking one rule to powershell.exe."""
    from app import job_artifacts
    from app.models import EventStore, EventStoreStatus, JobArtifact

    job, lf = await _job(async_db, **job_kwargs)
    store = upload_dir / "events" / lf.sha256 / GEN
    # The sample carries no record ids, which every real EVTX record has and exact linking
    # keys on: number its lines.
    sample = upload_dir / f"sample-{job.id}.json"
    records = [json.loads(line) for line in SAMPLE.read_text().splitlines() if line.strip()]
    for n, record in enumerate(records, start=100):
        record["Event"]["System"]["EventRecordID"] = n
    sample.write_text("\n".join(json.dumps(r) for r in records))
    subprocess.run(
        [sys.executable, "-m", "app.events.build", "--input", str(sample), "--log-type", "json_evtx", "--out", str(store), "--memory-mb", "256"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        timeout=120,
    )
    host, channel, rid = (
        duckdb.connect().execute(f"SELECT _lt_host, _lt_channel, _lt_rid FROM read_parquet('{store}/events.parquet') WHERE \"Image\" LIKE '%powershell%'").fetchone()
    )
    rules = [["hayabusa", "rule-1", "Encoded PowerShell", "high"]]
    links = tmp = upload_dir / f"links-{job.id}.json"
    tmp.write_text(json.dumps({"v": 1, "rules": rules, "links": [[0, "w", host, channel, rid]], "unkeyed": 0, "truncated": False}))
    out = upload_dir / f"ov-{job.id}"
    subprocess.run(
        [sys.executable, "-m", "app.events.overlay", "--store", str(store), "--links", str(links), "--out", str(out), "--memory-mb", "256"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        timeout=120,
    )
    (out / "proc_forest_full.json").unlink(missing_ok=True)
    (store / "overlays").mkdir(exist_ok=True)
    shutil.move(str(out), str(store / "overlays" / f"job_{job.id}"))
    manifest = json.loads((store / "manifest.json").read_text())
    async_db.add(
        EventStore(
            log_file_id=lf.id,
            log_type="json_evtx",
            builder_version=1,
            status=EventStoreStatus.READY.value,
            gen=GEN,
            event_count=manifest["totals"]["events"],
            attempts=1,
            truncated=False,
        )
    )
    kind, version = job_artifacts.EVENT_OVERLAY
    async_db.add(JobArtifact(job_id=job.id, kind=kind, version=version, payload=job_artifacts.pack({"gen": GEN, "links_sha": "ab12cd34", "rules": rules, "detected_events": 1})))
    await async_db.commit()
    return job


async def _login(client, email):
    client.cookies.clear()
    if email:
        r = await client.post("/auth/cookie/login", data={"username": email, "password": "testpass123"})
        assert r.status_code in (200, 204, 303)


ADMIN, MEMBER, USER = "admin@test.example.com", "member@test.example.com", "user@test.example.com"


@pytest.fixture()
async def people(admin_user, member_user, regular_user):
    return {"admin": admin_user, "member": member_user, "user": regular_user}


async def test_every_refusal_is_the_missing_job_404(test_client, async_db, events_env, people, monkeypatch):
    """Anonymous, a user on someone else's job, a member on a private job, and the switches:
    all answer exactly what a job that does not exist answers."""
    from app.config import settings
    from app.site_settings import get_site_settings

    upload_dir, _ = events_env
    public = await _indexed(async_db, upload_dir)
    own = await _indexed(async_db, upload_dir, submitter=people["user"].id)
    private = await _job(async_db, submitter=people["admin"].id, private=True)

    async def body(email, job_id):
        await _login(test_client, email)
        r = await test_client.get(f"/jobs/{job_id}/explore-partial")
        return r.status_code, r.text

    missing = await body(None, 999_999)
    assert missing[0] == 404
    assert await body(None, public.id) == missing, "anonymous viewers never see the log"
    user_missing = await body(USER, 999_999)
    assert await body(USER, public.id) == user_missing, "a user may explore only their own job"
    assert (await body(USER, own.id))[0] == 200
    member_missing = await body(MEMBER, 999_999)
    assert await body(MEMBER, private[0].id) == member_missing
    assert (await body(MEMBER, public.id))[0] == 200
    assert (await body(ADMIN, private[0].id))[0] == 200
    monkeypatch.setattr(settings, "events_enabled", False)
    assert await body(MEMBER, public.id) == member_missing
    monkeypatch.setattr(settings, "events_enabled", True)
    site = await get_site_settings(async_db)
    site.show_explore = False
    await async_db.commit()
    assert await body(MEMBER, public.id) == member_missing
    for path in ("explore/results", "explore/histogram.json", "explore/field?f=Image", "explore/event?uid=0", "explore/suggest", "explore/export.csv"):
        r = await test_client.get(f"/jobs/{public.id}/{path}")
        assert (r.status_code, r.text) == member_missing, path


async def test_the_pane_and_its_searches(member_client, async_db, events_env):
    upload_dir, _ = events_env
    job = await _indexed(async_db, upload_dir)
    pane = await member_client.get(f"/jobs/{job.id}/explore-partial")
    assert pane.status_code == 200 and 'id="explore-form"' in pane.text and 'hx-trigger="every' not in pane.text
    assert "4</strong> of 4 events" in pane.text
    r = await member_client.get(f"/jobs/{job.id}/explore/results", params={"q": "powershell"})
    assert "1</strong> of 4 events" in r.text and "powershell.exe" in r.text
    assert r.headers["HX-Replace-Url"] == f"/jobs/{job.id}?q=powershell#explore"
    assert json.loads(r.headers["HX-Trigger"]) == {"exploreResults": {"qs": "q=powershell", "q": "powershell"}}
    det = await member_client.get(f"/jobs/{job.id}/explore/results", params={"det": "1"})
    assert "1</strong> of 4 events" in det.text and "Detected: high" in det.text
    bad = await member_client.get(f"/jobs/{job.id}/explore/results", params={"q": "ComandLine:x"})
    assert bad.status_code == 200 and "Did you mean CommandLine" in bad.text
    cell = await member_client.get(f"/jobs/{job.id}/explore/results", params={"q": "", "fcol": "Image", "fval": "cmd"})
    assert "1</strong> of 4 events" in cell.text and json.loads(cell.headers["HX-Trigger"])["exploreResults"]["q"] == "Image:*cmd*"
    page = await member_client.get(f"/jobs/{job.id}/explore/results", params={"page": "99"})
    assert "4</strong> of 4 events" in page.text, "a page past the end lands on the last one"


async def test_fields_drawer_histogram_and_suggestions(member_client, async_db, events_env):
    upload_dir, _ = events_env
    job = await _indexed(async_db, upload_dir)
    facet = await member_client.get(f"/jobs/{job.id}/explore/field", params={"f": "EventID"})
    assert 'data-term="EventID:=1"' in facet.text
    uid = duckdb.connect().execute(f"SELECT _lt_uid FROM read_parquet('{next((upload_dir / 'events').rglob('events.parquet'))}') WHERE \"Image\" LIKE '%powershell%'").fetchone()[0]
    drawer = await member_client.get(f"/jobs/{job.id}/explore/event", params={"uid": uid})
    assert "Encoded PowerShell" in drawer.text and "powershell.exe" in drawer.text and 'id="explore-event-json"' in drawer.text
    assert "Events within 5 minutes on this host" in drawer.text
    hist = (await member_client.get(f"/jobs/{job.id}/explore/histogram.json")).json()
    assert sum(hist["counts"]) == 4 and sum(hist["detected"]) == 1
    sug = (await member_client.get(f"/jobs/{job.id}/explore/suggest", params={"q": "lev", "pos": 3})).json()
    assert "level:" in sug["suggestions"] and sug["start"] == 0
    values = (await member_client.get(f"/jobs/{job.id}/explore/suggest", params={"q": "level:h", "pos": 7})).json()
    assert values["suggestions"] == ["high"]


async def test_exports_are_audited_and_rate_limited(member_client, async_db, events_env, monkeypatch):
    from sqlalchemy import select

    from app.config import settings
    from app.models import ActivityEvent
    from app.site_settings import get_site_settings

    upload_dir, _ = events_env
    job = await _indexed(async_db, upload_dir)
    site = await get_site_settings(async_db)
    site.activity_log_enabled = True
    await async_db.commit()
    r = await member_client.get(f"/jobs/{job.id}/explore/export.csv", params={"q": "EventID:1"})
    assert r.status_code == 200 and r.headers["content-disposition"].endswith(f'job-{job.id}-events.csv"')
    rows = list(csv.reader(io.StringIO(r.text.lstrip("﻿"))))
    assert rows[0][:2] == ["Time (UTC)", "Host"] and len(rows) == 3
    nd = await member_client.get(f"/jobs/{job.id}/explore/export.ndjson")
    assert len(nd.text.strip().splitlines()) == 4 and all("_lt_uid" in json.loads(line) for line in nd.text.splitlines())
    audited = (await async_db.scalars(select(ActivityEvent).where(ActivityEvent.action == "export.job_events"))).all()
    assert len(audited) == 2 and audited[0].target_id == str(job.id)
    monkeypatch.setattr(settings, "events_export_rate_limit_per_minute", 1)
    await member_client.get(f"/jobs/{job.id}/explore/export.csv")
    assert (await member_client.get(f"/jobs/{job.id}/explore/export.csv")).status_code == 429


async def test_an_unindexed_upload_offers_a_build(member_client, async_db, events_env):
    from sqlalchemy import select

    from app.models import EventStore

    _upload_dir, queued = events_env
    job, lf = await _job(async_db)
    pane = await member_client.get(f"/jobs/{job.id}/explore-partial")
    assert "no event index yet" in pane.text and "Build event index" in pane.text
    built = await member_client.post(f"/jobs/{job.id}/explore/build")
    row = await async_db.scalar(select(EventStore).where(EventStore.log_file_id == lf.id))
    assert row is not None and row.status == "pending" and queued == [("store", row.id)]
    assert 'hx-trigger="every 5s"' in built.text, "a queued build polls until the index is ready"


async def test_the_job_page_tab(test_client, async_db, events_env, people):
    upload_dir, _ = events_env
    job = await _indexed(async_db, upload_dir)
    await _login(test_client, MEMBER)
    page = await test_client.get(f"/jobs/{job.id}?q=powershell&det=1&unrelated=x")
    assert '"key": "explore"' in page.text and '"badge": "4"' in page.text
    assert f'hx-get="/jobs/{job.id}/explore-partial?q=powershell&amp;det=1"' in page.text, "the link's Explore state reaches the pane, nothing else"
    await _login(test_client, None)
    anonymous = await test_client.get(f"/jobs/{job.id}")
    assert anonymous.status_code == 200 and "explore-region" not in anonymous.text


def test_filter_row_cells_on_fixed_columns_use_the_shortcuts():
    from app.routers.explore import filter_term

    assert filter_term("_lt_eid", ">=4600") == "eid:>=4600"
    assert filter_term("_lt_host", "ws1") == "host:*ws1*"
    assert filter_term("_lt_time", ">=2026-01-01T10:00") == "after:2026-01-01T10:00"
    assert filter_term("_lt_time", "<2026-01-02") == "before:2026-01-02"
    assert filter_term("_lt_time", "monday") == "" and filter_term("_lt_rid", "5") == ""
    assert filter_term("Image", "cmd") == "Image:*cmd*"


async def test_stacking_lists_combinations_rarest_first(member_client, async_db, events_env):
    upload_dir, _ = events_env
    job = await _indexed(async_db, upload_dir)
    r = await member_client.get(f"/jobs/{job.id}/explore/results", params={"stack": "EventID,User"})
    assert "Stacking" in r.text and "3 combinations" in r.text
    # `User` shares its name with the user: shortcut, so its terms use the `.User:` escape.
    assert 'data-term="EventID:=3 -.User:*"' in r.text, "an event without the field narrows with a negated presence term"
    assert json.loads(r.headers["HX-Trigger"])["exploreResults"]["qs"] == "stack=EventID%2CUser"
    narrowed = await member_client.get(f"/jobs/{job.id}/explore/results", params={"q": "EventID:=3 -.User:*"})
    assert "1</strong> of 4 events" in narrowed.text, "the term finds exactly that combination"
    capped = await member_client.get(f"/jobs/{job.id}/explore/results", params={"stack": "EventID,Image,User,CommandLine"})
    assert capped.text.count('title="Remove ') == 3, "three fields at most"


# ── case-wide Explore ───────────────────────────────────────────────────────


async def _case(async_db, owner, jobs, *, shared=True):
    from app.models import CaseJobLink, InvestigationCase

    case = InvestigationCase(name="C", status="open", created_by_user_id=owner.id, is_shared=shared)
    async_db.add(case)
    await async_db.flush()
    async_db.add_all([CaseJobLink(case_id=case.id, job_id=j.id, added_by_user_id=owner.id) for j in jobs])
    await async_db.commit()
    return case


async def test_a_case_explores_every_visible_jobs_upload_as_one(test_client, async_db, events_env, people):
    upload_dir, _ = events_env
    first = await _indexed(async_db, upload_dir)
    second = await _indexed(async_db, upload_dir)
    hidden = await _indexed(async_db, upload_dir, submitter=people["admin"].id, private=True)
    unindexed, _lf = await _job(async_db)
    case = await _case(async_db, people["admin"], [first, second, hidden, unindexed])
    await _login(test_client, MEMBER)
    pane = await test_client.get(f"/intel/cases/{case.id}/explore-partial")
    assert pane.status_code == 200 and "8</strong> of 8 events" in pane.text, "two uploads; the private one is left out"
    assert "from 2 of the 3 jobs in this case you can see" in pane.text and f'href="/jobs/{unindexed.id}#explore"' in pane.text
    assert f"s.json (#{first.id})" in pane.text, "the Source column names the upload and its job"
    det = await test_client.get(f"/intel/cases/{case.id}/explore/results", params={"det": "1"})
    assert "2</strong> of 8 events" in det.text, "each job's detection on its own upload"
    assert det.headers["HX-Replace-Url"] == f"/intel/cases/{case.id}?det=1#explore"
    await _login(test_client, ADMIN)
    assert "12</strong> of 12 events" in (await test_client.get(f"/intel/cases/{case.id}/explore-partial")).text, "an admin sees the private job too"
    uid = (1 << 40) + 0
    drawer = await test_client.get(f"/intel/cases/{case.id}/explore/event", params={"uid": uid})
    assert "Source" in drawer.text and f"(#{second.id})" in drawer.text


async def test_case_explore_refusals_and_exports(test_client, async_db, events_env, people, monkeypatch):
    from sqlalchemy import select

    from app.config import settings
    from app.models import ActivityEvent
    from app.site_settings import get_site_settings

    upload_dir, _ = events_env
    job = await _indexed(async_db, upload_dir)
    private_case = await _case(async_db, people["admin"], [job], shared=False)
    open_case = await _case(async_db, people["admin"], [job])
    empty_case = await _case(async_db, people["admin"], [(await _job(async_db))[0]])
    await _login(test_client, MEMBER)
    missing = await test_client.get("/intel/cases/999999/explore-partial")
    assert missing.status_code == 404
    hidden = await test_client.get(f"/intel/cases/{private_case.id}/explore-partial")
    assert (hidden.status_code, hidden.text) == (missing.status_code, missing.text)
    assert "None of the 1 job" in (await test_client.get(f"/intel/cases/{empty_case.id}/explore-partial")).text
    site = await get_site_settings(async_db)
    site.activity_log_enabled = True
    await async_db.commit()
    export = await test_client.get(f"/intel/cases/{open_case.id}/explore/export.csv")
    assert export.status_code == 200 and export.headers["content-disposition"].endswith(f'case-{open_case.id}-events.csv"')
    assert export.text.lstrip("﻿").splitlines()[0].startswith("Time (UTC),Source,Host")
    audited = (await async_db.scalars(select(ActivityEvent).where(ActivityEvent.action == "export.case_events"))).all()
    assert [(a.target_type, a.target_id) for a in audited] == [("case", str(open_case.id))]
    monkeypatch.setattr(settings, "events_enabled", False)
    off = await test_client.get(f"/intel/cases/{open_case.id}/explore-partial")
    assert (off.status_code, off.text) == (missing.status_code, missing.text)
    await _login(test_client, USER)
    assert (await test_client.get(f"/intel/cases/{open_case.id}/explore-partial")).status_code == 403, "cases are member+, like every case route"


async def test_an_unlinked_job_says_it_is_linking_then_offers_the_detections(member_client, async_db, events_env, fake_redis):
    from sqlalchemy import delete

    from app import job_artifacts
    from app.models import JobArtifact

    upload_dir, queued = events_env
    job = await _indexed(async_db, upload_dir)
    await async_db.execute(delete(JobArtifact).where(JobArtifact.job_id == job.id))
    await async_db.commit()
    pane = await member_client.get(f"/jobs/{job.id}/explore-partial")
    assert "Linking this job" in pane.text and f'hx-get="/jobs/{job.id}/explore/link-status"' in pane.text
    assert ("overlay", job.id) in queued, "opening the pane asks the worker to link"
    assert 'name="det"' in pane.text and "disabled" in pane.text.split('name="det"')[1].split(">")[0]
    still = await member_client.get(f"/jobs/{job.id}/explore/link-status")
    assert 'hx-trigger="every 4s"' in still.text and 'hx-target="this"' in still.text, "never the form's inherited #explore-results"
    fake_redis.set(f"logstotal:events:link-failed:{job.id}", "Its raw tool outputs are no longer stored.")
    failed = await member_client.get(f"/jobs/{job.id}/explore/link-status")
    assert "no longer stored" in failed.text and "every 4s" not in failed.text, "a failure stops the polling"
    fake_redis.delete(f"logstotal:events:link-failed:{job.id}")
    kind, version = job_artifacts.EVENT_OVERLAY
    async_db.add(JobArtifact(job_id=job.id, kind=kind, version=version, payload=job_artifacts.pack({"gen": GEN, "links_sha": "ab12cd34", "rules": [], "detected_events": 0})))
    await async_db.commit()
    done = await member_client.get(f"/jobs/{job.id}/explore/link-status")
    assert "now linked" in done.text and "Show detections" in done.text and "every 4s" not in done.text


async def test_a_building_index_says_where_the_build_is(member_client, async_db, events_env, fake_redis):
    from app.database import utc_now_naive
    from app.events.manifest import BUILDER_VERSION
    from app.models import EventStore

    job, lf = await _job(async_db)
    row = EventStore(log_file_id=lf.id, log_type="json_evtx", builder_version=BUILDER_VERSION, status="building", attempts=1, truncated=False, started_at=utc_now_naive())
    async_db.add(row)
    await async_db.commit()
    pane = (await member_client.get(f"/jobs/{job.id}/explore-partial")).text
    assert "Building the event index…" in pane, "before the first note: the start time, not a blank"
    assert 'hx-trigger="every 5s"' in pane and "lt-busy-bar" in pane and "animate-spin" in pane, "in flight looks in flight"
    fake_redis.set(f"logstotal:events:build-progress:{row.id}", json.dumps({"stage": "parse", "events": 1234567}))
    pane = (await member_client.get(f"/jobs/{job.id}/explore-partial")).text
    assert "Step 2 of 6" in pane and "Reading events: 1,234,567 events so far…" in pane
    fake_redis.set(f"logstotal:events:build-progress:{row.id}", json.dumps({"stage": "text", "events": 1234567}))
    pane = (await member_client.get(f"/jobs/{job.id}/explore-partial")).text
    assert "Building the search index: 1,234,567 events…" in pane and "so far" not in pane, "past reading, the count is the total"
    row.status = "failed"
    row.error_message = "boom"
    await async_db.commit()
    failed = (await member_client.get(f"/jobs/{job.id}/explore-partial")).text
    assert "Step" not in failed and "lt-busy-bar" not in failed and "every 5s" not in failed, "a stale note never outlives the build"


async def test_searches_light_the_pane_and_nothing_else_does(member_client, async_db, events_env):
    upload_dir, _ = events_env
    job = await _indexed(async_db, upload_dir)
    pane = (await member_client.get(f"/jobs/{job.id}/explore-partial")).text
    assert 'id="explore-region" class="group/explore' in pane
    assert pane.count('hx-indicator="#explore-region"') == 1 and 'id="explore-form"' in pane.split('hx-indicator="#explore-region"')[0].rsplit("<form", 1)[1]
    assert pane.count('hx-indicator:inherited="#explore-region"') == 1, "pager, filter row and busy retry inherit it from #explore-results"
    assert "Searching…" in pane and "Counting values…" in pane and "Loading the event…" in pane


def test_only_searches_name_the_explore_region_as_their_indicator():
    """A request that names the region lights the search bar and dims the results. The link
    status polls every 4 s and the field values and drawer show their own spinners: if any of
    them named the region, the table would dim on its own while nobody searched."""
    import re

    templates = ROOT / "app" / "templates"
    indicator = re.compile(r'hx-indicator(?::inherited)?="[^"]*#explore-region')
    named = {str(p.relative_to(templates)): len(indicator.findall(p.read_text())) for p in templates.rglob("*.html")}
    assert {k: v for k, v in named.items() if v} == {"partials/_explore.html": 2}, "the search form and #explore-results, nothing else"
