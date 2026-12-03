"""Agent runs in the background, so they survive page changes and can be followed and cancelled.

A Streamlit script stops whenever the user clicks elsewhere, so an agent run started inside it died
with the page. Here each run gets its own thread and a Job record kept in this process; the session
only holds the job's id. The page polls the job (progress lines, elapsed time), and Cancel sets a flag
the model client checks before every call: the run stops at the next step and nothing is saved.
"""

import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from detectforge.llm import ChatClient, LLMResponse

STEP_WORDS = {
    "search_reference_rules": "Looking at similar community rules",
    "inspect_schema": "Checking which log fields exist",
    "validate_rule": "Checking that the revision is valid Sigma",
    "run_tuning_set": "Testing a revision on the practice disguises",
    "submit": "Submitting it to the quality checks",
}


class Cancelled(Exception):
    """Raised inside the run when the user cancels; not an LLMError, so the run is not saved."""


@dataclass
class Job:
    id: str
    kind: str  # "harden" | "write"
    label: str
    technique: str
    max_calls: int
    started: float = field(default_factory=time.time)
    state: str = "running"  # running | done | failed | cancelled
    log: list[str] = field(default_factory=list)
    outcome: Any = None
    error: str | None = None
    calls: int = 0
    cancel: threading.Event = field(default_factory=threading.Event)

    @property
    def elapsed(self) -> str:
        s = int(time.time() - self.started)
        return f"{s // 60}:{s % 60:02d}"


class _Watched:
    """Wraps the model client: notes each step for the progress view and honours Cancel."""

    def __init__(self, client: ChatClient, job: Job) -> None:
        self.client, self.job = client, job
        self.fallback_model = getattr(client, "fallback_model", None)

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> LLMResponse:
        job = self.job
        if job.cancel.is_set():
            raise Cancelled
        job.calls += 1
        job.log.append(f"Asking the model (call {job.calls} of up to {job.max_calls})")
        response = self.client.chat(messages, tools)
        if job.cancel.is_set():
            raise Cancelled
        if response.used_fallback:
            job.log.append("The main model did not answer; the fallback model did")
        for call in response.tool_calls:
            job.log.append(STEP_WORDS.get(call.name, f"Using {call.name}"))
        if not response.tool_calls:
            job.log.append("Thinking about the results")
        return response


_jobs: dict[str, Job] = {}
_lock = threading.Lock()


def start(
    kind: str,
    label: str,
    technique: str,
    max_calls: int,
    client: ChatClient,
    work: Callable[[ChatClient], Any],
) -> str:
    """Run work(client) in a thread; returns the job id to keep in the session."""
    job = Job(id=uuid.uuid4().hex, kind=kind, label=label, technique=technique, max_calls=max_calls)
    job.log.append("Started")
    watched = _Watched(client, job)

    def body() -> None:
        try:
            job.outcome = work(watched)
            job.state = "done"
            job.log.append("Finished: the proposal is saved and waiting in Review")
        except Cancelled:
            job.state = "cancelled"
            job.log.append("Cancelled; nothing was saved")
        except Exception as e:
            job.state, job.error = "failed", str(e)[:300]
            job.log.append(f"Stopped: {job.error}")

    with _lock:
        _jobs[job.id] = job
    threading.Thread(target=body, name=f"agent-{job.id[:8]}", daemon=True).start()
    return job.id


def get(job_id: str | None) -> Job | None:
    with _lock:
        return _jobs.get(job_id) if job_id else None


def cancel(job_id: str) -> None:
    if job := get(job_id):
        job.cancel.set()
        job.log.append("Cancelling at the next step…")
