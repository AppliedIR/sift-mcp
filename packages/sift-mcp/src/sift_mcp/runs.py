"""sift-mcp's long runs: a run_command in a case becomes a job the client
collects with get_sift_run. A call answers within B (DEADLINE - MARGIN); a
caller leaving never stops a run."""

from __future__ import annotations

import asyncio
import itertools
import os
import threading
import time
from dataclasses import dataclass

import sift_common
from sift_common.audit import _case_id_of, is_case

KEEP = 32  # finished replies kept with no call waiting on them
QUEUE_LIMIT = 4  # queued runs; one more does not start
# What a caseless run keeps of its call for its stop and its reply (s): the
# kill's wait and the two pipe joins (the executor's 5 s each), then its records
RESERVE = 15
LIMIT_USED = "the call's time limit was used up before it could run"
PREPARING = "time limit used preparing"  # a reason: its checks and inputs took it


def front_wait() -> float:
    """B: how long a call waits before it answers, read when it is made."""
    return sift_common.DEADLINE - sift_common.MARGIN


def run_end(answer_by: float) -> float:
    """When a caseless run is stopped: RESERVE before its call must answer."""
    return answer_by - RESERVE


POLL_CAP = min(60, front_wait())  # the most one poll waits (s)


async def acquire_within(lock: asyncio.Lock, bound: float) -> bool:
    """Take ``lock`` within ``bound`` seconds: True holds it, False never did.
    A grant that races the bound or a cancel is kept (True) or given back."""
    acq = asyncio.ensure_future(lock.acquire())
    try:
        done, _ = await asyncio.wait({acq}, timeout=bound)
        if not done:
            acq.cancel()
            await asyncio.wait({acq})
        return not acq.cancelled()
    except BaseException:
        acq.cancel()
        acq.add_done_callback(
            lambda a: a.cancelled() or a.exception() or lock.release()
        )
        raise


class Turn:
    """A held call's turn in a thread, settled once against its thread's
    start failing. The executor queues the call before it starts a thread
    for it, so a call whose start raised is still taken later by a worker
    that frees: given up before that, it never runs; taken first, it runs
    on and its end frees the lock."""

    def __init__(self):
        self._lock = threading.Lock()
        self.state = "waiting"  # began then ended; or dropped; or orphaned
        self.result = None  # its call's result, once it has ended
        self.late: asyncio.Future | None = None  # that result, after a drop

    def begin(self) -> bool:
        """In its thread: True, its call runs now; False, it was given up."""
        with self._lock:
            if self.state == "waiting":
                self.state = "began"
            return self.state == "began"

    def end(self, result) -> bool:
        """In its thread, as its call ends: True if the lock is its to free."""
        with self._lock:
            self.result = result
            mine, self.state = self.state == "orphaned", "ended"
            return mine

    def drop(self) -> bool:
        """Its start failed: True if the lock is free to go now (its call
        never began, and now never will, or has ended), False if its call
        runs on and its end frees the lock."""
        with self._lock:
            if self.state == "waiting":
                self.state = "dropped"
            elif self.state == "began":
                self.state = "orphaned"
            elif self.state == "ended" and self.late and not self.late.done():
                self.late.set_result(self.result)
            return self.state != "orphaned"


def hold(lock: asyncio.Lock, call, turn: Turn | None = None) -> asyncio.Future:
    """``call`` started in a thread under the held ``lock``, freed as the
    thread ends, not when a cancelled caller returns: its future. A start
    that fails frees the lock then only if the call can never run, and a
    call taken before it failed ends as it ran (``turn``: see Turn)."""
    turn = turn or Turn()
    loop = asyncio.get_running_loop()
    turn.late = loop.create_future()

    def ended(result):  # a call that ran on after its start failed has ended
        turn.late.set_result(result)
        lock.release()

    def run():
        if not turn.begin():
            return None  # given up as its start failed: it never runs
        result = None
        try:
            result = call()
            return result
        finally:
            if turn.end(result):
                loop.call_soon_threadsafe(ended, result)

    def release(worker):
        if not worker.cancelled():
            worker.exception()  # retrieved here: its caller may be gone
        if (worker.cancelled() or worker.exception()) and not turn.drop():
            return  # its call runs on: its end frees the lock
        lock.release()

    try:
        worker = asyncio.ensure_future(asyncio.to_thread(run))
    except BaseException:
        turn.drop()  # no thread can take it: it never runs
        lock.release()
        raise
    worker.add_done_callback(release)
    return worker


async def run_held(lock: asyncio.Lock, call, turn: Turn | None = None):
    """``call``'s result, run as hold() runs it."""
    return await asyncio.shield(hold(lock, call, turn))


class Start:
    """Whether a caseless run's command has started, settled once against its
    late reply: a run whose reply said it hadn't started never starts.
    ``held_by``: the run holding the lock when its call came, if any."""

    def __init__(self, held_by: str = ""):
        self.held_by = held_by
        self._lock = threading.Lock()
        self._started = self._replied = False

    def begin(self) -> bool:
        """True: its command starts now. False: its late reply went first."""
        with self._lock:
            self._started = not self._replied
            return self._started

    def replied(self) -> bool:
        """At its late reply: whether its command had started by then."""
        with self._lock:
            self._replied = True
            return self._started


@dataclass(eq=False)
class Job:
    run_id: str
    case: str  # the real path it is pinned to
    task: asyncio.Task | None = None
    state: str = "queued"
    reply: dict | None = None
    delivered: bool = False
    waiters: int = 0
    ended: int = 0


class Runs:
    def __init__(self, lock: asyncio.Lock | None = None):
        self.lock = lock or asyncio.Lock()
        self.jobs: dict[str, Job] = {}
        self.holder = ""
        self._order = itertools.count(1)

    async def bounded(self, holder: str, call, until: float | None = None):
        """(True, its result) if the lock came within B, else (False, the
        seconds it waited for it, measured when it stopped waiting, to the
        nearest whole second, halves up). ``until``: the time.monotonic() the
        call answers by, for the lock and the result both. A result not ready
        then is (True, None): the run goes on, holding the lock until it ends."""
        start = time.monotonic()
        bound = front_wait() if until is None else until - start
        if not await acquire_within(self.lock, bound):
            # the monotonic clock never goes back, so the wait is >= 0 and
            # int() of it plus a half rounds halves up (round() makes 0.5 s 0)
            return False, int(time.monotonic() - start + 0.5)
        self.holder = holder
        worker = hold(self.lock, call)
        if until is None:
            return True, await asyncio.shield(worker)
        done, _ = await asyncio.wait({worker}, timeout=until - time.monotonic())
        return True, worker.result() if done else None

    def not_started(self, tool, waited, reason="waited", caseless=False) -> str:
        """Why a call ran nothing. ``reason``: "waited" (for the lock, all of
        its time), PREPARING (its own checks and inputs took its time), or
        another, said with the deadline (queue full)."""
        if reason == PREPARING:
            spent = (
                f"{LIMIT_USED}: its checks and inputs took {waited} s of it, "
                "and any wait for another run the rest"
            )
        else:
            spent = f"it waited {waited} s for {self.holder or 'no other run'}"
        if reason == "waited":
            spent = f"{LIMIT_USED}: {spent}"
        why = "" if reason in ("waited", PREPARING) else f"; {reason}"
        text = (
            f"sift-mcp: {tool} did not start: {spent} (deadline "
            f"{sift_common.DEADLINE} s{why}). Nothing ran. Send it again."
        )
        if reason == "queue full":
            text += f" {QUEUE_LIMIT} runs are waiting already."
        if caseless:
            text += (
                " Long runs can be collected only in an active case. Activate a "
                "case to run longer; long runs are collected with get_sift_run."
            )
        return text

    @staticmethod
    def late(tool, bound, started: bool, audit_id: str | None = None) -> str:
        """A caseless call whose reply wasn't ready by its time limit: what was
        known of its run then, and the id its outcome is recorded under."""
        under = f"; its outcome will be in the audit under {audit_id}"
        under = under if audit_id else ""
        if started:
            known = (
                "Its command had started by then and may still be running. With "
                "no active case its reply can't be collected later"
                f"{under or ', so its result is lost'}. Check what it writes "
                "before sending it again."
            )
        else:
            known = (
                "It hadn't started its command yet when this reply was due, and "
                f"it won't start it now{under}. Nothing ran. Send it again."
            )
        return (
            f"sift-mcp: {tool}'s reply wasn't ready within {bound} s, the longest "
            f"a caseless run can answer in. {known} Activate a case to run "
            "longer; long runs are collected with get_sift_run."
        )

    @staticmethod
    def error(text: str):
        from mcp.types import CallToolResult, TextContent

        return CallToolResult(
            isError=True, content=[TextContent(type="text", text=text)]
        )

    def full(self) -> bool:
        return sum(j.state == "queued" for j in self.jobs.values()) >= QUEUE_LIMIT

    def add(self, run_id: str, case: str) -> Job:
        job = Job(run_id, os.path.realpath(case))
        self.jobs[run_id] = job
        return job

    def start(self, job: Job, body, record) -> None:
        """Queue ``body(job)``; ``record(job, error)`` ends a body that raised."""
        job.task = asyncio.ensure_future(self._run(job, body, record))

    async def _run(self, job: Job, body, record) -> None:
        await self.lock.acquire()
        if not is_case(job.case):  # its end entry where entries go, if any
            self.lock.release()
            error = f"case {_case_id_of(job.case)} is no longer a case; nothing ran"
            self._end(job, self._failed(job, record, error))
            return
        job.state = "running"
        self.holder = job.run_id

        def call():
            try:
                return body(job)
            except Exception as e:
                return self._failed(job, record, f"{type(e).__name__}: {e}")

        turn = Turn()
        try:
            reply = await run_held(self.lock, call, turn)
        except Exception as e:  # its thread's start raised, call() already queued
            if turn.state == "dropped":  # given up before a worker took it
                error = f"it didn't start ({type(e).__name__}: {e})"
                reply = self._failed(job, record, error)
            else:  # a worker took it before its start raised: it ran
                reply = await turn.late
        self._end(job, reply)

    @staticmethod
    def _failed(job: Job, record, error: str) -> dict:
        """A failed job's reply, its end entry written by ``record``: one that
        raises may or may not have left the entry, one that returns False
        didn't, and the reply says so."""
        try:
            saved = record(job, error)
        except Exception:
            error += "; its audit entry may not have been saved"
        else:
            if saved is False:
                error += "; its audit entry was not saved"
        return {"success": False, "error": error}

    @staticmethod
    def outcome(reply: dict) -> str:
        """stopped (by the server), finished (ran to its end) or failed: a
        reply with its command's exit code (in its metadata, where
        build_response puts it) ran, whatever failed after it."""
        if reply.get("stopped"):
            return "stopped"
        code = (reply.get("metadata") or {}).get("exit_code")
        if code is not None or reply.get("exit_code") is not None:
            return "finished"
        return "failed"

    def _end(self, job: Job, reply: dict) -> None:
        job.reply = reply
        job.state = self.outcome(reply)
        job.ended = next(self._order)
        self._evict()

    def _evict(self) -> None:
        """Keep KEEP idle finished jobs: drop delivered ones first, each oldest first."""
        ended = [j for j in self.jobs.values() if j.reply is not None and not j.waiters]
        ended.sort(key=lambda j: (not j.delivered, j.ended))
        for job in ended[: max(0, len(ended) - KEEP)]:
            del self.jobs[job.run_id]

    @staticmethod
    def _running(job: Job) -> dict:
        op = f"extractions/{job.run_id}"
        return {
            "state": job.state,
            "run_id": job.run_id,
            "op_folder": op,
            "message": (
                f"The run_command run is {job.state}. Call get_sift_run(run_id) to "
                f"follow it (each call waits up to {POLL_CAP:g} s), and tell the "
                "examiner its progress, until it is no longer queued or running. Do "
                "not send the command again. A sift-mcp or gateway restart loses a "
                "queued or running run; a finished run's reply is kept until "
                f"{KEEP} newer runs finish, and its audit entry and {op}/ stay in "
                "the case."
            ),
        }

    async def _hold(self, job: Job, seconds: float) -> None:
        if seconds <= 0 or job.task is None or job.task.done():
            return
        job.waiters += 1
        try:
            await asyncio.wait({job.task}, timeout=seconds)
        finally:
            job.waiters -= 1

    def _collect(self, job: Job) -> dict:
        """The job's reply, now delivered, or its state while it has none."""
        if job.reply is None:
            return self._running(job)
        job.delivered = True
        self._evict()
        return job.reply

    async def answer(self, job: Job, received: float):
        """Its reply if the job ends within B of ``received``, else its state."""
        await self._hold(job, front_wait() - (time.monotonic() - received))
        return self._collect(job)

    async def poll(self, run_id: str, case: str, wait: float = POLL_CAP):
        """get_sift_run: an active-case job, held up to ``wait`` s (default and
        cap POLL_CAP)."""
        if not case:
            return self.error(
                f"sift-mcp: no case is active; run {run_id} can be collected "
                "only from its own case"
            )
        job = self.jobs.get(run_id)
        if job is not None and job.case != os.path.realpath(case):
            return self.error(
                f"sift-mcp: run {run_id} is not in the active case; collect it "
                "from its own case"
            )
        if job is None:
            return {
                "success": False,
                "state": "unknown",
                "run_id": run_id,
                "error": (
                    "sift-mcp has no record of this run, so its result is unknown. "
                    "It may have restarted, or it let the run's reply go after "
                    f"{KEEP} newer runs finished, or the id is not one this server "
                    "issued. Tell the examiner; don't run it again. What it wrote "
                    f"may be in extractions/{run_id}/ and the case audit."
                ),
            }
        await self._hold(job, min(wait, POLL_CAP))
        reply = self._collect(job)
        if job.reply is None:
            return reply
        if job.state == "failed":  # all its reply says, its warnings and id too
            return {
                **reply,
                "success": False,
                "state": "failed",
                "run_id": run_id,
                "error": reply.get("error", ""),
            }
        return {**reply, "state": job.state}
