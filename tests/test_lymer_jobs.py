"""Tests for the Lymer async job manager (no LLM, no network)."""

from __future__ import annotations

import asyncio

from lymer.jobs import (
    DONE,
    ERROR,
    QUEUED,
    RUNNING,
    ThreatModelJob,
    ThreatModelJobManager,
    _job_timeout,
    _max_concurrent,
)
from lymer.schemas import ThreatModelResult


async def _wait_terminal(mgr: ThreatModelJobManager, job_id: str) -> ThreatModelJob:
    for _ in range(200):
        job = mgr.get(job_id)
        if job is not None and job.status in (DONE, ERROR):
            return job
        await asyncio.sleep(0.01)
    raise AssertionError("job did not reach a terminal state")


async def test_job_runs_to_done() -> None:
    mgr = ThreatModelJobManager(max_concurrent=2)
    result = ThreatModelResult(name="x", summary="s")

    async def runner(job: ThreatModelJob) -> ThreatModelResult:
        mgr.set_stage(job, "modeling")
        return result

    job = mgr.submit(runner, label="t")
    assert job.status == QUEUED  # not started until the loop runs the task

    done = await _wait_terminal(mgr, job.job_id)
    assert done.status == DONE
    assert done.stage == DONE
    assert done.result is result
    status = done.to_status()
    assert status["status"] == "done"
    assert status["result"]["name"] == "x"
    assert status["label"] == "t"


async def test_job_error_is_captured() -> None:
    mgr = ThreatModelJobManager()

    async def runner(job: ThreatModelJob) -> ThreatModelResult:
        raise RuntimeError("boom")

    job = mgr.submit(runner)
    done = await _wait_terminal(mgr, job.job_id)
    assert done.status == ERROR
    assert done.error == "boom"
    assert "result" not in done.to_status()  # no result leaked on failure


async def test_unknown_job_id_is_none() -> None:
    assert ThreatModelJobManager().get("nope") is None


async def test_status_hides_result_until_done() -> None:
    mgr = ThreatModelJobManager()
    result = ThreatModelResult(name="x", summary="s")
    started = asyncio.Event()
    release = asyncio.Event()

    async def runner(job: ThreatModelJob) -> ThreatModelResult:
        mgr.set_stage(job, "modeling")
        started.set()
        await release.wait()
        return result

    job = mgr.submit(runner)
    await started.wait()
    running = mgr.get(job.job_id)
    assert running is not None
    assert running.status == RUNNING
    assert running.stage == "modeling"  # mid-flight stage is reported
    assert "result" not in running.to_status()

    release.set()
    done = await _wait_terminal(mgr, job.job_id)
    assert "result" in done.to_status()


async def test_concurrency_cap_actually_blocks() -> None:
    # Verifies the semaphore *enforces* the cap — not just that jobs eventually
    # finish (which passes even with no semaphore). Removing the cap makes this fail.
    mgr = ThreatModelJobManager(max_concurrent=2)
    result = ThreatModelResult(name="x", summary="s")
    release = asyncio.Event()
    peak = 0
    in_flight = 0

    async def runner(job: ThreatModelJob) -> ThreatModelResult:
        nonlocal peak, in_flight
        in_flight += 1
        peak = max(peak, in_flight)
        await release.wait()
        in_flight -= 1
        return result

    jobs = [mgr.submit(runner) for _ in range(5)]
    for _ in range(100):
        await asyncio.sleep(0.01)
        if sum(1 for j in mgr.list() if j.status == RUNNING) == 2:
            break
    assert sum(1 for j in mgr.list() if j.status == RUNNING) == 2  # cap holds
    assert sum(1 for j in mgr.list() if j.status == QUEUED) == 3  # rest wait

    release.set()
    for j in jobs:
        assert (await _wait_terminal(mgr, j.job_id)).status == DONE
    assert peak == 2  # never more than the cap ran at once


def test_max_concurrent_reads_config(monkeypatch) -> None:
    monkeypatch.setenv("PENTHOUND_LYMER_MAX_JOBS", "7")
    assert _max_concurrent() == 7
    monkeypatch.setenv("PENTHOUND_LYMER_MAX_JOBS", "garbage")
    assert _max_concurrent() == 4  # falls back to default
    monkeypatch.setenv("PENTHOUND_LYMER_MAX_JOBS", "0")
    assert _max_concurrent() == 1  # floored to at least 1


def test_job_timeout_reads_config(monkeypatch) -> None:
    monkeypatch.setenv("PENTHOUND_LYMER_JOB_TIMEOUT", "42")
    assert _job_timeout() == 42.0
    monkeypatch.setenv("PENTHOUND_LYMER_JOB_TIMEOUT", "garbage")
    assert _job_timeout() == 600.0  # falls back to default
    monkeypatch.setenv("PENTHOUND_LYMER_JOB_TIMEOUT", "0")
    assert _job_timeout() == 0.0  # disables the bound


async def test_hung_job_times_out(monkeypatch) -> None:
    # A runner that never completes must not leave the job RUNNING forever — it is
    # failed after the timeout so any client reattached to it is released.
    monkeypatch.setenv("PENTHOUND_LYMER_JOB_TIMEOUT", "0.05")
    mgr = ThreatModelJobManager()

    async def hung(job: ThreatModelJob) -> ThreatModelResult:
        mgr.set_stage(job, "modeling")
        await asyncio.sleep(30)  # never returns within the timeout
        return ThreatModelResult(name="x", summary="s")

    job = mgr.submit(hung)
    done = await _wait_terminal(mgr, job.job_id)
    assert done.status == ERROR
    assert "timed out" in (done.error or "")
    assert "result" not in done.to_status()
