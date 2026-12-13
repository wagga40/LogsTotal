"""A job's tasks are listed in one fixed order: the workflow's tools as its YAML declares
them, then "Computing analytics", then "File similarity".

That is the rows' id order, because `run_analysis` creates every row up front in exactly
that sequence, but only if the loader asks for it. Without an ORDER BY, PostgreSQL returns
rows in physical order, which every UPDATE changes, so the job page listed the tools in the
order they finished. SQLite reads them through `ix_taskresult_job_id` in rowid order and
cannot show the bug, so this file checks the SQL the loader sends;
`tests/test_postgres_sql_compat.py` reproduces the reordering on a real server.
"""

from __future__ import annotations

import pytest
from sqlalchemy import event

pytestmark = pytest.mark.anyio


async def test_the_job_loader_asks_for_task_results_in_id_order(async_db):
    """`AnalysisJob.task_results` is what the job page, the findings grouping, `findings.json`,
    the admin Tasks table and the case timeline all iterate, so its order_by covers them all."""
    from app.models import AnalysisJob, LogFile, TaskResult, WorkflowDef
    from app.routers.jobs import _load_job_full

    wf = WorkflowDef(name="wf", log_types="[]", tasks_yaml="tasks: []")
    lf = LogFile(original_filename="a.evtx", stored_filename="a.evtx", sha256="a" * 64, size_bytes=1)
    async_db.add_all([wf, lf])
    await async_db.flush()
    job = AnalysisJob(file_id=lf.id, workflow_id=wf.id)
    async_db.add(job)
    await async_db.flush()
    async_db.add(TaskResult(job_id=job.id, tool_name="hayabusa"))
    await async_db.commit()
    job_id = job.id
    async_db.expunge_all()

    statements: list[str] = []

    def _capture(_conn, _cursor, statement, *_args):
        statements.append(statement)

    engine = async_db.bind.sync_engine
    event.listen(engine, "before_cursor_execute", _capture)
    try:
        loaded = await _load_job_full(async_db, job_id)
    finally:
        event.remove(engine, "before_cursor_execute", _capture)

    assert [tr.tool_name for tr in loaded.task_results] == ["hayabusa"]
    task_queries = [s for s in statements if "FROM taskresult" in s]
    assert task_queries, statements
    assert all("ORDER BY taskresult.id" in s for s in task_queries), task_queries
