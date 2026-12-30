"""Tests for per-scan isolation of agent graph, tracer, and runtime registries."""

import threading

import penthound.runtime as runtime_module
from penthound.telemetry import tracer as tracer_module
from penthound.tools.agents_graph import agents_graph_actions
from penthound.tools.context import set_current_scan_id


def test_agent_graphs_are_isolated_per_scan() -> None:
    set_current_scan_id(None)
    graph_a = agents_graph_actions.get_scan_graph("scan-a")
    graph_b = agents_graph_actions.get_scan_graph("scan-b")

    assert graph_a is not graph_b

    graph_a.nodes["root-a"] = {"name": "A", "parent_id": None, "status": "running"}
    graph_b.nodes["root-b"] = {"name": "B", "parent_id": None, "status": "running"}

    assert "root-b" not in graph_a.nodes
    assert "root-a" not in graph_b.nodes

    agents_graph_actions.drop_graph("scan-a")
    agents_graph_actions.drop_graph("scan-b")


def test_drop_graph_leaves_other_scans_intact() -> None:
    set_current_scan_id(None)
    graph_a = agents_graph_actions.get_scan_graph("drop-a")
    graph_b = agents_graph_actions.get_scan_graph("drop-b")
    graph_a.nodes["x"] = {"name": "x", "parent_id": None, "status": "running"}
    graph_b.nodes["y"] = {"name": "y", "parent_id": None, "status": "running"}

    agents_graph_actions.drop_graph("drop-a")

    # A fresh graph for drop-a is empty; drop-b is untouched.
    assert agents_graph_actions.get_scan_graph("drop-a").nodes == {}
    assert agents_graph_actions.get_scan_graph("drop-b").nodes == {"y": graph_b.nodes["y"]}

    agents_graph_actions.drop_graph("drop-a")
    agents_graph_actions.drop_graph("drop-b")


def test_context_var_resolves_correct_graph() -> None:
    set_current_scan_id("ctx-scan")
    try:
        graph = agents_graph_actions.get_scan_graph()
        graph.nodes["only"] = {"name": "only", "parent_id": None, "status": "running"}
        assert agents_graph_actions.get_scan_graph("ctx-scan").nodes == graph.nodes
    finally:
        set_current_scan_id(None)
        agents_graph_actions.drop_graph("ctx-scan")


def test_tracers_isolated_and_resolved_by_context() -> None:
    tracer_a = tracer_module.Tracer("tracer-scan-a")
    tracer_b = tracer_module.Tracer("tracer-scan-b")
    tracer_module.register_tracer("tracer-scan-a", tracer_a)
    tracer_module.register_tracer("tracer-scan-b", tracer_b)
    try:
        assert tracer_module.get_tracer("tracer-scan-a") is tracer_a
        assert tracer_module.get_tracer("tracer-scan-b") is tracer_b

        set_current_scan_id("tracer-scan-a")
        assert tracer_module.get_global_tracer() is tracer_a
        set_current_scan_id("tracer-scan-b")
        assert tracer_module.get_global_tracer() is tracer_b
    finally:
        set_current_scan_id(None)
        tracer_module.unregister_tracer("tracer-scan-a")
        tracer_module.unregister_tracer("tracer-scan-b")


def test_runtimes_isolated_per_scan(monkeypatch) -> None:
    created: list[str] = []

    class FakeRuntime:
        def __init__(self) -> None:
            created.append("created")
            self.cleaned = False

        def cleanup(self) -> None:
            self.cleaned = True

    monkeypatch.setattr(runtime_module, "_create_runtime", FakeRuntime)

    rt_a = runtime_module.get_runtime("rt-a")
    rt_b = runtime_module.get_runtime("rt-b")
    assert rt_a is not rt_b
    # Same scan id returns the cached instance.
    assert runtime_module.get_runtime("rt-a") is rt_a

    runtime_module.cleanup_runtime("rt-a")
    assert rt_a.cleaned is True
    # rt-b survives the cleanup of rt-a.
    assert runtime_module.get_runtime("rt-b") is rt_b

    runtime_module.cleanup_runtime("rt-b")


def test_graph_mutation_under_concurrent_threads_is_safe() -> None:
    set_current_scan_id(None)
    agents_graph_actions.drop_graph("thread-scan")
    graph = agents_graph_actions.get_scan_graph("thread-scan")

    errors: list[Exception] = []

    def writer(start: int) -> None:
        try:
            for i in range(start, start + 200):
                with graph.lock:
                    graph.nodes[f"agent-{i}"] = {
                        "name": f"a{i}",
                        "parent_id": None,
                        "status": "running",
                    }
                    graph.edges.append({"from": "root", "to": f"agent-{i}", "type": "delegation"})
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    def reader() -> None:
        try:
            for _ in range(200):
                # Iterating while writers mutate must not raise under the lock.
                agents_graph_actions.get_descendant_agent_ids("root", scan_id="thread-scan")
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [
        threading.Thread(target=writer, args=(0,)),
        threading.Thread(target=writer, args=(1000,)),
        threading.Thread(target=reader),
        threading.Thread(target=reader),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    assert len(graph.nodes) == 400

    agents_graph_actions.drop_graph("thread-scan")
