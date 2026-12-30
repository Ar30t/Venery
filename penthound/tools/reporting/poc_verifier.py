"""Automated PoC verification: re-run poc_script_code in the scan sandbox.

Verification is **oracle-gated**. A finding is only ``proven`` when a declared,
machine-checkable ``success_criterion`` fires against the captured PoC evidence —
*not* because the script happened to exit 0. The criterion is declared by the
agent but evaluated here, in harness code (the "explorer proposes, oracle
disposes" separation): the exploiting model never decides its own verdict.

Verdict is tri-state (carried as ``verification_status`` in the evidence):

- ``proven``     — the criterion fired against the captured evidence.
- ``refuted``    — the PoC ran cleanly but the criterion did NOT fire (a strong
                   false-positive signal; the finding is demoted, not dropped).
- ``unverified`` — could not judge: no criterion declared, sandbox unavailable,
                   execution error, or an underspecified/unparsable criterion.

The legacy boolean ``verified`` is kept for backward compatibility and is simply
``verification_status == "proven"`` so every downstream consumer (DefectDojo,
the store, the UI, run-loader) keeps working unchanged.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import logging
import re
import time
from typing import Any
from uuid import uuid4

from penthound.config import Config


logger = logging.getLogger(__name__)

_MAX_OUTPUT_LEN = 8000
_SHELL_PREFIXES = (
    "curl ",
    "wget ",
    "http ",
    "bash ",
    "sh ",
    "echo ",
    "nc ",
    "openssl ",
    "nmap ",
    "sqlmap ",
    "printf ",
    "cat ",
    "python3 -c",
    "python -c",
)
_PYTHON_PREFIXES = ("import ", "from ", "def ", "class ", '"""', "'''")

# Criterion types the harness can evaluate deterministically from captured
# stdout/stderr/exit_code. Anything else is treated as unverifiable.
_CRITERION_TYPES = frozenset(
    {
        "output_contains",
        "output_absent",
        "time_delta",
        "differential",
        "race_divergence",
        "exit_code",
    }
)
# Public alias for the judge gate / reporting layer.
CRITERION_TYPES = _CRITERION_TYPES
_CRITERION_FIELDS = (
    "type",
    "expect",
    "forbid",
    "ignore_case",
    "min_delta_seconds",
    "control_label",
    "attack_label",
    "present_in_attack",
    "absent_in_control",
    "expect_exit_code",
    # race_divergence: labeled success counts + divergence thresholds
    "attack_success_label",
    "control_success_label",
    "min_attack_successes",
    "max_control_successes",
    # best-of-N repeat verification (probabilistic PoCs, esp. races)
    "repeat",
    "min_hits",
    "description",
)

# Integer criterion fields coerced during parse; malformed values are dropped so
# the criterion falls back to its default rather than erroring.
_INT_CRITERION_FIELDS = (
    "expect_exit_code",
    "min_attack_successes",
    "max_control_successes",
    "repeat",
    "min_hits",
)

# Hard cap on best-of-N re-runs so a runaway <repeat> can never outlast the sync
# wrapper's outer ceiling (see verify_poc_script_sync). The repeat loop is also
# time-bounded per verify_poc_script.
_MAX_VERIFY_REPEAT = 10


def _poc_verify_timeout() -> float:
    raw = Config.get("penthound_poc_verify_timeout")
    if raw:
        try:
            return float(raw)
        except (TypeError, ValueError):
            pass
    return 120.0


def detect_poc_kind(poc_script_code: str) -> str:
    """Return ``shell`` or ``python`` based on PoC script shape."""
    stripped = poc_script_code.strip()
    if not stripped:
        return "shell"

    first_line = stripped.split("\n", 1)[0].strip()
    if first_line.startswith("#!"):
        shebang = first_line[2:].lower()
        if "python" in shebang:
            return "python"
        return "shell"

    if any(first_line.startswith(prefix) for prefix in _SHELL_PREFIXES):
        return "shell"

    if any(stripped.startswith(prefix) for prefix in _PYTHON_PREFIXES):
        return "python"

    if re.search(r"^\s*(import |from |def |class |async def |if __name__)", stripped, re.MULTILINE):
        return "python"

    if re.search(r"^\s*(print|assert|raise|return)\b", stripped, re.MULTILINE):
        return "python"

    if "\n" not in stripped and re.fullmatch(r"[A-Za-z_][\w.]*\([^)]*\)", stripped):
        return "python"

    return "shell"


def _truncate_text(text: str | None, *, limit: int = _MAX_OUTPUT_LEN) -> str:
    if not text:
        return ""
    if len(text) <= limit:
        return text
    return text[: limit - 32] + "\n... [output truncated]"


def _shell_command_for_poc(poc_script_code: str) -> str:
    stripped = poc_script_code.strip()
    if "\n" not in stripped and not stripped.startswith("#!"):
        return stripped

    script_id = uuid4().hex[:12]
    path = f"/tmp/penthound_poc_{script_id}.sh"  # nosec B108
    return (
        f"cat > {path} << 'PENTHOUND_POC_EOF'\n{stripped}\nPENTHOUND_POC_EOF\n"
        f"chmod +x {path} && bash {path}"
    )


def _normalize_terminal_result(result: Any) -> dict[str, Any]:
    if isinstance(result, str):
        if result.strip().lower().startswith("error"):
            return {
                "executor": "terminal_execute",
                "stdout": "",
                "stderr": result,
                "exit_code": None,
                "status": "error",
            }
        return {
            "executor": "terminal_execute",
            "stdout": result,
            "stderr": "",
            "exit_code": None,
            "status": "completed",
        }

    if not isinstance(result, dict):
        return {
            "executor": "terminal_execute",
            "stdout": str(result),
            "stderr": "",
            "exit_code": None,
            "status": "completed",
        }

    stderr = ""
    if result.get("error"):
        stderr = str(result["error"])
    status = str(result.get("status") or ("error" if stderr else "completed"))
    return {
        "executor": "terminal_execute",
        "stdout": _truncate_text(str(result.get("content") or "")),
        "stderr": _truncate_text(stderr),
        "exit_code": result.get("exit_code"),
        "status": status,
        "command": result.get("command"),
    }


def _normalize_python_result(result: Any) -> dict[str, Any]:
    if isinstance(result, str):
        if result.strip().lower().startswith("error"):
            return {
                "executor": "python_action",
                "stdout": "",
                "stderr": result,
                "exit_code": 1,
                "status": "error",
            }
        return {
            "executor": "python_action",
            "stdout": result,
            "stderr": "",
            "exit_code": 0,
            "status": "completed",
        }

    if not isinstance(result, dict):
        return {
            "executor": "python_action",
            "stdout": str(result),
            "stderr": "",
            "exit_code": 0,
            "status": "completed",
        }

    stderr = _truncate_text(str(result.get("stderr") or ""))
    stdout = _truncate_text(str(result.get("stdout") or ""))
    has_error = bool(stderr.strip()) or bool(result.get("error"))
    return {
        "executor": "python_action",
        "stdout": stdout,
        "stderr": stderr,
        "exit_code": 1 if has_error else 0,
        "status": "error" if has_error else "completed",
        "session_id": result.get("session_id"),
    }


# --------------------------------------------------------------------------- #
# Success-criterion parsing + harness-side oracle evaluation
# --------------------------------------------------------------------------- #


def parse_success_criterion_xml(xml_str: str | None) -> dict[str, Any] | None:
    """Parse a ``<success_criterion>`` XML block into a normalized dict.

    Returns ``None`` when no parsable ``<type>`` is present (treated as
    "no criterion declared" → unverifiable).
    """
    if not xml_str or not xml_str.strip():
        return None
    criterion: dict[str, Any] = {}
    for field in _CRITERION_FIELDS:
        match = re.search(rf"<{field}>(.*?)</{field}>", xml_str, re.DOTALL)
        if match:
            criterion[field] = match.group(1).strip()
    ctype = str(criterion.get("type", "")).strip().lower()
    if not ctype:
        return None
    criterion["type"] = ctype

    if "ignore_case" in criterion:
        criterion["ignore_case"] = str(criterion["ignore_case"]).strip().lower() in (
            "1",
            "true",
            "yes",
        )
    if "min_delta_seconds" in criterion:
        try:
            criterion["min_delta_seconds"] = float(criterion["min_delta_seconds"])
        except (TypeError, ValueError):
            criterion.pop("min_delta_seconds")
    for int_field in _INT_CRITERION_FIELDS:
        if int_field in criterion:
            try:
                criterion[int_field] = int(criterion[int_field])
            except (TypeError, ValueError):
                criterion.pop(int_field)
    return criterion


def _coerce_criterion(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if isinstance(value, dict):
        return value if str(value.get("type", "")).strip() else None
    if isinstance(value, str):
        return parse_success_criterion_xml(value)
    return None


def coerce_criterion(value: Any) -> dict[str, Any] | None:
    """Public criterion normalizer shared with the judge gate."""
    return _coerce_criterion(value)


def _execution_failed(evidence: dict[str, Any]) -> str | None:
    """Return why an execution is not a clean, completed run, or None if it is.

    A timeout ("running"/"timeout"), error, skipped run, or non-zero exit must
    never prove a *negative* criterion (marker absence / control baseline).
    """
    status = str(evidence.get("status") or "").strip().lower()
    if status and status not in ("completed", "success"):
        return f"status={status}"
    code = evidence.get("exit_code")
    if code is not None and code != 0:
        return f"exit_code={code}"
    return None


def _combined_output(evidence: dict[str, Any]) -> str:
    return f"{evidence.get('stdout') or ''}\n{evidence.get('stderr') or ''}"


def _stdout(evidence: dict[str, Any]) -> str:
    return str(evidence.get("stdout") or "")


def _contains(haystack: str, needle: str, *, ignore_case: bool) -> bool:
    if ignore_case:
        return needle.lower() in haystack.lower()
    return needle in haystack


def _eval_output_contains(criterion: dict[str, Any], attack: dict[str, Any]) -> tuple[str, str]:
    expect = str(criterion.get("expect") or "")
    if not expect:
        return "unverified", "criterion output_contains missing <expect>"
    ignore_case = bool(criterion.get("ignore_case"))
    # A success marker must appear on STDOUT — a marker that surfaces only inside an
    # error trace on stderr is not proof of exploitation (it would be a false positive).
    if not _contains(_stdout(attack), expect, ignore_case=ignore_case):
        return "refuted", f"expected marker not found in PoC stdout: {expect!r}"
    forbid = str(criterion.get("forbid") or "")
    if forbid and _contains(_combined_output(attack), forbid, ignore_case=ignore_case):
        return "refuted", f"forbidden marker present in PoC output: {forbid!r}"
    return "proven", f"marker present: {expect!r}"


def _eval_output_absent(criterion: dict[str, Any], attack: dict[str, Any]) -> tuple[str, str]:
    forbid = str(criterion.get("forbid") or criterion.get("expect") or "")
    if not forbid:
        return "unverified", "criterion output_absent missing <forbid>"
    # A PoC that crashed or never finished produces empty output; absence of the
    # marker there is not proof that the payload was blocked.
    failure = _execution_failed(attack)
    if failure:
        return "refuted", f"PoC did not complete cleanly ({failure}); marker absence is not proof"
    # Negative markers (a payload that should have been blocked/sanitized) are
    # searched across stdout+stderr so a leak anywhere counts.
    if _contains(_combined_output(attack), forbid, ignore_case=bool(criterion.get("ignore_case"))):
        return "refuted", f"forbidden marker present: {forbid!r}"
    return "proven", f"forbidden marker absent: {forbid!r}"


def _eval_exit_code(criterion: dict[str, Any], attack: dict[str, Any]) -> tuple[str, str]:
    expected = criterion.get("expect_exit_code", 0)
    actual = attack.get("exit_code")
    if actual is None:
        return "unverified", "exit_code unknown (executor did not report one)"
    if actual == expected:
        return "proven", f"exit_code == {expected}"
    return "refuted", f"exit_code {actual} != expected {expected}"


def _parse_labeled_float(text: str, label: str) -> float | None:
    match = re.search(rf"{re.escape(label)}\s*([0-9]+(?:\.[0-9]+)?)", text)
    if not match:
        return None
    try:
        return float(match.group(1))
    except (TypeError, ValueError):
        return None


def _eval_time_delta(
    criterion: dict[str, Any], attack: dict[str, Any], control: dict[str, Any] | None
) -> tuple[str, str]:
    control_label = str(criterion.get("control_label") or "control=")
    attack_label = str(criterion.get("attack_label") or "attack=")
    min_delta = float(criterion.get("min_delta_seconds") or 0.0)
    attack_failure = _execution_failed(attack)
    if attack_failure:
        return "refuted", f"attack PoC did not complete cleanly ({attack_failure})"
    if control is not None:
        control_failure = _execution_failed(control)
        if control_failure:
            return "unverified", f"control script did not complete cleanly ({control_failure})"
    attack_out = _stdout(attack)
    # Control timing comes from the dedicated control run when one was provided;
    # otherwise both labels are read from the single PoC's stdout.
    control_src = _stdout(control) if control is not None else attack_out
    control_v = _parse_labeled_float(control_src, control_label)
    attack_v = _parse_labeled_float(attack_out, attack_label)
    if control_v is None or attack_v is None:
        return (
            "unverified",
            f"time_delta needs both {control_label!r} and {attack_label!r} numbers in output",
        )
    delta = attack_v - control_v
    if delta >= min_delta:
        return "proven", f"time delta {delta:.3f}s >= {min_delta:.3f}s"
    return "refuted", f"time delta {delta:.3f}s < required {min_delta:.3f}s"


def _eval_differential(
    criterion: dict[str, Any], attack: dict[str, Any], control: dict[str, Any] | None
) -> tuple[str, str]:
    # Note: control_label/attack_label are time_delta-only fields and do not apply
    # here; differential diverges on present_in_attack / absent_in_control.
    if control is None:
        return "unverified", "differential criterion requires control_script_code"
    present = str(criterion.get("present_in_attack") or "")
    absent = str(criterion.get("absent_in_control") or "")
    if not present and not absent:
        return "unverified", "differential needs <present_in_attack> and/or <absent_in_control>"
    attack_failure = _execution_failed(attack)
    if attack_failure:
        return "refuted", f"attack PoC did not complete cleanly ({attack_failure})"
    control_failure = _execution_failed(control)
    if control_failure:
        return "unverified", f"control script did not complete cleanly ({control_failure})"
    ignore_case = bool(criterion.get("ignore_case"))
    if present and not _contains(_stdout(attack), present, ignore_case=ignore_case):
        return "refuted", f"{present!r} absent from attack stdout"
    if absent and _contains(_combined_output(control), absent, ignore_case=ignore_case):
        return "refuted", f"{absent!r} present in control output (no divergence)"
    return "proven", "attack/control diverge as required"


def _eval_race_divergence(
    criterion: dict[str, Any], attack: dict[str, Any], control: dict[str, Any] | None
) -> tuple[str, str]:
    """Machine-check the authorization-race invariant from labeled success counts.

    A real TOCTOU/auth race means the *concurrent* run over-succeeds where the
    *sequential* baseline does not: ``attack_success >= min_attack_successes``
    (default 2) AND ``control_success <= max_control_successes`` (default 1). This
    is strictly stronger than ``output_contains`` — an unconditional marker cannot
    prove it, because the counts must actually diverge. The attack count is read
    from the attack run's stdout; the control count comes from the dedicated
    control run when one was provided, otherwise from the attack run's own stdout
    (a self-contained PoC that prints both labels).
    """
    attack_label = str(criterion.get("attack_success_label") or "attack_success=")
    control_label = str(criterion.get("control_success_label") or "control_success=")
    raw_min = criterion.get("min_attack_successes")
    min_attack = int(raw_min) if raw_min is not None else 2
    raw_max = criterion.get("max_control_successes")
    # Preserve an explicit 0 (``or 1`` would silently allow a baseline over-success).
    max_control = int(raw_max) if raw_max is not None else 1
    attack_failure = _execution_failed(attack)
    if attack_failure:
        return "refuted", f"attack PoC did not complete cleanly ({attack_failure})"
    if control is not None:
        control_failure = _execution_failed(control)
        if control_failure:
            return "unverified", f"control script did not complete cleanly ({control_failure})"
    attack_out = _stdout(attack)
    control_src = _stdout(control) if control is not None else attack_out
    attack_n = _parse_labeled_float(attack_out, attack_label)
    control_n = _parse_labeled_float(control_src, control_label)
    if attack_n is None or control_n is None:
        return (
            "unverified",
            f"race_divergence needs {attack_label!r} and {control_label!r} counts in output",
        )
    attack_n, control_n = int(attack_n), int(control_n)
    if attack_n < min_attack:
        return (
            "refuted",
            f"attack successes {attack_n} < required {min_attack}: no concurrent over-success",
        )
    if control_n > max_control:
        return (
            "refuted",
            f"control successes {control_n} > allowed {max_control}: baseline already "
            "over-succeeds, so this is not a race",
        )
    return (
        "proven",
        f"race divergence: {attack_n} concurrent successes vs {control_n} sequential "
        f"(>{max_control} where <={max_control} allowed)",
    )


def _evaluate_criterion(
    criterion: dict[str, Any],
    attack: dict[str, Any],
    control: dict[str, Any] | None,
) -> tuple[str, str]:
    """Return ``(verification_status, detail)`` for a completed PoC run."""
    ctype = str(criterion.get("type") or "").strip().lower()
    if ctype not in _CRITERION_TYPES:
        return "unverified", f"unknown criterion type: {ctype!r}"

    if ctype == "output_contains":
        return _eval_output_contains(criterion, attack)
    if ctype == "output_absent":
        return _eval_output_absent(criterion, attack)
    if ctype == "exit_code":
        return _eval_exit_code(criterion, attack)
    # The remaining types compare the attack run against a (possibly inline) control.
    control_aware = {
        "time_delta": _eval_time_delta,
        "race_divergence": _eval_race_divergence,
        "differential": _eval_differential,
    }
    return control_aware[ctype](criterion, attack, control)


def _verdict(
    criterion: dict[str, Any] | None,
    attack: dict[str, Any],
    control: dict[str, Any] | None,
) -> tuple[str, str]:
    if criterion is None:
        return "unverified", "no_success_criterion"
    status = attack.get("status")
    if status in ("skipped", "error"):
        return "unverified", f"poc_execution_{status}"
    if status != "completed":
        # An unfinished/timed-out run ("running", "timeout", missing) carries partial
        # output at best; it must never be treated as proof.
        return "unverified", f"poc_execution_{status or 'unknown'}"
    return _evaluate_criterion(criterion, attack, control)


def evaluate_success_criterion(
    success_criterion: str | dict[str, Any] | None,
    attack_evidence: dict[str, Any],
    control_evidence: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Evaluate a declared ``success_criterion`` against ALREADY-CAPTURED evidence,
    without executing anything — the pure counterpart to :func:`verify_poc_script`.

    Same oracle, two entry points: the live verifier runs the PoC then judges; the eval
    harness re-scores captured benchmark fixtures against the manifest-declared criterion
    (the benchmark *owns* the oracle) by calling this with the finding's stored evidence.
    ``success_criterion`` is an XML string or pre-parsed dict; ``attack_evidence`` /
    ``control_evidence`` are normalized evidence dicts (``stdout`` / ``stderr`` /
    ``exit_code`` / ``status``). Returns ``(verification_status, detail)``.
    """
    criterion = _coerce_criterion(success_criterion)
    return _verdict(criterion, attack_evidence, control_evidence)


def _skipped(reason: str) -> dict[str, Any]:
    return {
        "verified": False,
        "verification_status": "unverified",
        "verification_evidence": {
            "status": "skipped",
            "reason": reason,
            "verification_status": "unverified",
        },
    }


def _sandbox_ready(agent_state: Any | None) -> bool:
    if agent_state is None:
        return False
    return bool(
        getattr(agent_state, "sandbox_id", None)
        and getattr(agent_state, "sandbox_token", None)
        and getattr(agent_state, "sandbox_info", {}).get("tool_server_port")
    )


async def _run_poc_once(
    code: str,
    agent_state: Any,
    timeout: float,
) -> dict[str, Any]:
    """Execute a single PoC script in the sandbox and return normalized evidence."""
    from penthound.tools.executor import execute_tool

    kind = detect_poc_kind(code)
    session_id = f"poc_verify_{uuid4().hex[:8]}"
    evidence: dict[str, Any]
    try:
        if kind == "python":
            result = await execute_tool(
                "python_action",
                agent_state,
                action="new_session",
                session_id=session_id,
                code=code,
                timeout=int(timeout),
            )
            evidence = _normalize_python_result(result)
        else:
            command = _shell_command_for_poc(code)
            result = await execute_tool(
                "terminal_execute",
                agent_state,
                command=command,
                timeout=timeout,
            )
            evidence = _normalize_terminal_result(result)
    except Exception as exc:  # noqa: BLE001
        logger.warning("PoC verification failed", exc_info=True)
        evidence = {
            "executor": "python_action" if kind == "python" else "terminal_execute",
            "stdout": "",
            "stderr": str(exc),
            "exit_code": None,
            "status": "error",
        }
    else:
        evidence["poc_kind"] = kind

    if kind == "python":
        try:
            await execute_tool(
                "python_action",
                agent_state,
                action="close",
                session_id=session_id,
            )
        except Exception:  # noqa: BLE001
            logger.debug("Failed to close PoC python session", exc_info=True)

    return evidence


async def _run_attack_best_of_n(
    code: str,
    agent_state: Any,
    timeout: float,
    criterion: dict[str, Any] | None,
    control_evidence: dict[str, Any] | None,
) -> tuple[dict[str, Any], str, str]:
    """Run the attack PoC, retrying up to ``<repeat>`` times for probabilistic PoCs.

    Returns ``(evidence, verification_status, detail)``. For ``repeat == 1`` this is
    a single run, byte-for-byte the legacy behaviour. For ``repeat > 1`` (the retry
    ownership the race skill delegates to the oracle) the attack is re-run until the
    criterion fires ``<min_hits>`` times → ``proven``, or the attempt / time budget is
    spent. The returned evidence is the *winning* attempt's when proven, else the last
    run's. The control run (if any) is executed once by the caller and reused for every
    attempt, so ``repeat`` only re-fires the attack. The loop is bounded both by the
    attempt cap and a monotonic deadline so it can never outlast the sync ceiling.
    """
    repeat = max(1, min(int((criterion or {}).get("repeat") or 1), _MAX_VERIFY_REPEAT))
    if repeat == 1:
        evidence = await _run_poc_once(code, agent_state, timeout)
        vstatus, detail = _verdict(criterion, evidence, control_evidence)
        return evidence, vstatus, detail

    min_hits = max(1, min(int((criterion or {}).get("min_hits") or 1), repeat))
    deadline = time.monotonic() + timeout
    hits = 0
    attempts = 0
    winning: dict[str, Any] | None = None
    last_evidence: dict[str, Any] = {}
    last_status, last_detail = "unverified", "no attempts run"
    while attempts < repeat:
        last_evidence = await _run_poc_once(code, agent_state, timeout)
        attempts += 1
        last_status, last_detail = _verdict(criterion, last_evidence, control_evidence)
        if last_status == "proven":
            hits += 1
            winning = last_evidence
            if hits >= min_hits:
                break
        if time.monotonic() >= deadline:
            break

    if hits >= min_hits and winning is not None:
        evidence = winning
        vstatus = "proven"
        detail = f"race proven on {hits}/{attempts} attempt(s) (min_hits={min_hits})"
    else:
        evidence = last_evidence
        vstatus, detail = last_status, last_detail

    evidence["attempts_run"] = attempts
    evidence["hits"] = hits
    evidence["min_hits"] = min_hits
    return evidence, vstatus, detail


async def verify_poc_script(
    poc_script_code: str,
    agent_state: Any | None = None,
    success_criterion: str | dict[str, Any] | None = None,
    control_script_code: str | None = None,
) -> dict[str, Any]:
    """Re-run a PoC in the sandbox and return an oracle-gated verification verdict.

    ``success_criterion`` (XML string or pre-parsed dict) declares the
    machine-checkable proof; this function evaluates it against captured
    evidence. ``control_script_code`` enables differential/``race_divergence``
    verification: a benign baseline is run first so the criterion can require
    divergence. A ``<repeat>`` in the criterion re-fires the attack (not the
    control) up to N times for probabilistic PoCs such as races, proving on the
    first attempt whose criterion fires (or ``<min_hits>`` of them).
    """
    code = (poc_script_code or "").strip()
    if not code:
        return _skipped("empty_poc_script_code")

    if not _sandbox_ready(agent_state):
        return _skipped("sandbox_unavailable")

    criterion = _coerce_criterion(success_criterion)
    timeout = _poc_verify_timeout()

    control_evidence: dict[str, Any] | None = None
    control_code = (control_script_code or "").strip()
    if control_code:
        control_evidence = await _run_poc_once(control_code, agent_state, timeout)

    attack_evidence, vstatus, detail = await _run_attack_best_of_n(
        code, agent_state, timeout, criterion, control_evidence
    )
    attack_evidence["verification_status"] = vstatus
    attack_evidence["criterion_type"] = (criterion or {}).get("type", "none")
    if detail:
        attack_evidence["criterion_detail"] = detail
    if control_evidence is not None:
        attack_evidence["control_exit_code"] = control_evidence.get("exit_code")
        attack_evidence["control_stdout"] = _truncate_text(control_evidence.get("stdout"))

    result = {
        "verified": vstatus == "proven",
        "verification_status": vstatus,
        "verification_evidence": attack_evidence,
    }
    from penthound.tools.reporting.proof import build_proof_certificate

    result["proof_certificate"] = build_proof_certificate(
        verification_status=vstatus,
        verification_evidence=attack_evidence,
        poc_script_code=code,
        success_criterion=success_criterion,
        control_script_code=control_code or None,
        poc_kind=str(attack_evidence.get("poc_kind") or "shell"),
    ).model_dump()
    return result


def verify_poc_script_sync(
    poc_script_code: str,
    agent_state: Any | None = None,
    success_criterion: str | dict[str, Any] | None = None,
    control_script_code: str | None = None,
) -> dict[str, Any]:
    """Synchronous wrapper for verify_poc_script.

    Safe to call whether or not an event loop is already running. The reporting
    tool is a *synchronous* tool that the agent executes from inside the scan's
    running event loop, so a bare ``asyncio.run`` here raises "asyncio.run()
    cannot be called from a running event loop" and silently aborts the report.
    When a loop is already running we run the coroutine on a private loop in a
    worker thread instead.
    """

    async def _run() -> dict[str, Any]:
        return await verify_poc_script(
            poc_script_code, agent_state, success_criterion, control_script_code
        )

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        # No running loop in this thread: safe to drive the coroutine directly.
        return asyncio.run(_run())

    # A loop is already running in this thread — offload to a worker thread that
    # has no loop of its own, so asyncio.run() is valid there. Bound the wait so a
    # hung verification can never wedge the scan's reporting tool: the inner calls
    # are already timeout-capped, but we add an outer ceiling (control + attack runs)
    # and a hard upper bound, then shut the pool down without waiting on a stuck
    # thread. A timeout degrades to best-effort "unverified" rather than dropping
    # the finding.
    ceiling = min(900.0, 2 * _poc_verify_timeout() + 60.0)
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:
        return pool.submit(asyncio.run, _run()).result(timeout=ceiling)
    except concurrent.futures.TimeoutError:
        logger.warning("PoC verification exceeded %.0fs ceiling; recording unverified", ceiling)
        return _skipped("verifier_timeout")
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
