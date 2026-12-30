from contextvars import ContextVar


current_agent_id: ContextVar[str] = ContextVar("current_agent_id", default="default")

current_scan_id: ContextVar[str | None] = ContextVar("current_scan_id", default=None)


def get_current_agent_id() -> str:
    return current_agent_id.get()


def set_current_agent_id(agent_id: str) -> None:
    current_agent_id.set(agent_id)


def get_current_scan_id() -> str | None:
    return current_scan_id.get()


def set_current_scan_id(scan_id: str | None) -> None:
    current_scan_id.set(scan_id)
