"""In-process async job manager for Lymer threat modeling.

Threat modeling is slow (source fetch + a 10-60s LLM call), so running it inside
one HTTP request is fragile — proxies time out, a redeploy loses the work, and
there is no progress feedback. This manager runs the work as a background
``asyncio`` task and hands the caller a job id to poll, mirroring the platform's
existing long-running flow (``penthound.web.services.scan_manager.ScanManager``).

P0 keeps jobs in memory; the *result* is still persisted durably by the API's
existing store write, so a completed model survives even after its job record is
gone. Concurrency is capped (``PENTHOUND_LYMER_MAX_JOBS``, default 4) to bound
LLM cost. See docs/lymer-async-jobs-plan.md for the full design and the P1
durable-jobs follow-up.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from penthound.config import Config


if TYPE_CHECKING:
    from lymer.schemas import ThreatModelResult


logger = logging.getLogger(__name__)

# Job lifecycle: queued -> running -> (done | error).
QUEUED = "queued"
RUNNING = "running"
DONE = "done"
ERROR = "error"

# Cap retained job records so a long-lived process doesn't leak memory. Results
# are persisted durably by the API, so evicting old terminal jobs is safe.
_MAX_RETAINED = 500


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _max_concurrent() -> int:
    raw = Config.get("penthound_lymer_max_jobs") or "4"
    try:
        return max(1, int(raw))
    except ValueError:
        return 4


def _job_timeout() -> float:
    """Seconds before a stuck job is failed instead of lingering as RUNNING forever
    (a hung LLM/source call otherwise pins any client reattached to it). 0 disables."""
    raw = Config.get("penthound_lymer_job_timeout") or "600"
    try:
        return max(0.0, float(raw))
    except ValueError:
        return 600.0


@dataclass
class ThreatModelJob:
    """A single threat-modeling job's state. Mutated only on the event-loop thread."""

    job_id: str
    status: str = QUEUED
    stage: str = ""  # resolving_source | modeling | persisting | done
    label: str = ""  # human summary, e.g. "github_repo: owner/repo"
    result: ThreatModelResult | None = None
    error: str | None = None
    created_at: str = field(default_factory=_now)
    updated_at: str = field(default_factory=_now)

    def to_status(self, *, include_result: bool = True) -> dict[str, Any]:
        """Serialize for the API. The full result is included only when done — and
        only when ``include_result`` is set, so the list endpoint can stay light
        (a done model can be large, and up to 500 are retained)."""
        data: dict[str, Any] = {
            "job_id": self.job_id,
            "status": self.status,
            "stage": self.stage,
            "label": self.label,
            "error": self.error,
            # None until persisted; if it's still None on a DONE job, the store write
            # failed — the result lives only in memory, so the UI must keep offering it.
            "asset_id": self.result.asset_id if self.result is not None else None,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
        if include_result and self.status == DONE and self.result is not None:
            data["result"] = self.result.model_dump()
        return data


# A runner does the actual work for a job and returns the model. It may call
# ``manager.set_stage(job, ...)`` to report progress as it advances.
JobRunner = Callable[["ThreatModelJob"], Awaitable["ThreatModelResult"]]


class ThreatModelJobManager:
    """Schedules threat-model jobs as background tasks on the running event loop."""

    def __init__(self, max_concurrent: int | None = None) -> None:
        self._jobs: dict[str, ThreatModelJob] = {}
        self._tasks: set[asyncio.Task[None]] = set()
        self._max = max_concurrent or _max_concurrent()
        # Bound lazily to the running loop; rebinds if the loop changes (e.g. across
        # tests), so a module-level singleton is safe without a live loop at import.
        self._sem: asyncio.Semaphore | None = None
        self._sem_loop: asyncio.AbstractEventLoop | None = None

    def _semaphore(self) -> asyncio.Semaphore:
        loop = asyncio.get_running_loop()
        if self._sem is None or self._sem_loop is not loop:
            self._sem = asyncio.Semaphore(self._max)
            self._sem_loop = loop
        return self._sem

    def submit(self, runner: JobRunner, *, label: str = "") -> ThreatModelJob:
        """Create a queued job and schedule it. Returns immediately."""
        job = ThreatModelJob(job_id=uuid.uuid4().hex, label=label)
        self._jobs[job.job_id] = job
        self._evict_terminal()
        task = asyncio.create_task(self._run(job, runner))
        # Hold a reference so the task isn't garbage-collected mid-flight.
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return job

    def _evict_terminal(self) -> None:
        """Drop the oldest finished jobs once over the retention cap (dict keeps
        insertion order). In-flight (queued/running) jobs are never evicted."""
        if len(self._jobs) <= _MAX_RETAINED:
            return
        for job_id, job in list(self._jobs.items()):
            if len(self._jobs) <= _MAX_RETAINED:
                break
            if job.status in (DONE, ERROR):
                del self._jobs[job_id]

    async def _run(self, job: ThreatModelJob, runner: JobRunner) -> None:
        async with self._semaphore():
            self._update(job, status=RUNNING)
            timeout = _job_timeout()
            try:
                # Bound the work so a hung LLM/source call can't leave the job RUNNING
                # forever (which would pin any client reattached to it). 0 = no bound.
                if timeout > 0:
                    result = await asyncio.wait_for(runner(job), timeout=timeout)
                else:
                    result = await runner(job)
            except TimeoutError:
                logger.warning("Lymer job %s timed out after %ss", job.job_id, timeout)
                self._update(job, status=ERROR, error=f"timed out after {timeout:g}s")
                return
            except asyncio.CancelledError:
                # Clean shutdown / redeploy: mark the job so it never lingers as
                # RUNNING, then propagate so the task is actually cancelled.
                self._update(job, status=ERROR, error="cancelled")
                raise
            except Exception as e:  # noqa: BLE001 - report as job error, never crash the loop
                logger.warning("Lymer job %s failed: %s", job.job_id, e)
                self._update(job, status=ERROR, error=str(e))
                return
            job.result = result
            self._update(job, status=DONE, stage=DONE)

    def _update(
        self,
        job: ThreatModelJob,
        *,
        status: str | None = None,
        stage: str | None = None,
        error: str | None = None,
    ) -> None:
        if status is not None:
            job.status = status
        if stage is not None:
            job.stage = stage
        if error is not None:
            job.error = error
        job.updated_at = _now()

    def set_stage(self, job: ThreatModelJob, stage: str) -> None:
        """Report progress from within a runner."""
        self._update(job, stage=stage)

    def get(self, job_id: str) -> ThreatModelJob | None:
        return self._jobs.get(job_id)

    def list(self) -> list[ThreatModelJob]:
        return sorted(self._jobs.values(), key=lambda j: j.created_at, reverse=True)


# Process-wide singleton used by the API.
job_manager = ThreatModelJobManager()
