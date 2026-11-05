"""
harness/src/nautilus_harness_runtime/parsers/stage_dag_parser.py

Stage DAG Parser for Harness vNext (WP4).
Parses stage graph definitions, performs cycle detection algorithms, and validates command ID mappings against CommandManifest.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Union

import yaml
from nautilus_harness_runtime.parsers.command_manifest_parser import (
    CommandManifest,
)


class StageDAGValidationError(ValueError):
    """Raised when stage_graph.yaml violates DAG structure, contains cycles, or maps unknown command IDs."""
    pass


@dataclass
class StageNode:
    stage_id: str
    command_ids: List[str]
    depends_on: List[str] = field(default_factory=list)


class StageDAG:
    def __init__(self, nodes: Dict[str, StageNode]):
        self.nodes = nodes
        self._validate_dag_structure()

    def _validate_dag_structure(self) -> None:
        # 1. Dependency Existence Check
        for stage_id, node in self.nodes.items():
            for parent in node.depends_on:
                if parent not in self.nodes:
                    raise StageDAGValidationError(f"MISSING_DEPENDENCY: Stage '{stage_id}' depends on unknown stage '{parent}'")

        # 2. Cycle Detection using DFS (color-based: 0=unvisited, 1=visiting, 2=visited)
        visited: Dict[str, int] = {s: 0 for s in self.nodes}

        def dfs(curr: str, path: List[str]) -> None:
            visited[curr] = 1
            path.append(curr)
            for parent in self.nodes[curr].depends_on:
                if visited[parent] == 1:
                    cycle_path = " -> ".join(path + [parent])
                    raise StageDAGValidationError(f"CYCLE_DETECTED: Circular dependency detected in stage DAG: {cycle_path}")
                if visited[parent] == 0:
                    dfs(parent, path)
            path.pop()
            visited[curr] = 2

        for stage_id in self.nodes:
            if visited[stage_id] == 0:
                dfs(stage_id, [])

    def get_execution_order(self) -> List[str]:
        """Return topological sort execution order of stages."""
        in_degree = {s: 0 for s in self.nodes}
        graph = {s: [] for s in self.nodes}

        for stage_id, node in self.nodes.items():
            for parent in node.depends_on:
                graph[parent].append(stage_id)
                in_degree[stage_id] += 1

        queue = [s for s in self.nodes if in_degree[s] == 0]
        order = []

        while queue:
            curr = queue.pop(0)
            order.append(curr)
            for neighbor in graph[curr]:
                in_degree[neighbor] -= 1
                if in_degree[neighbor] == 0:
                    queue.append(neighbor)

        return order


def parse_stage_dag(data: Union[str, Dict[str, Any]], manifest: CommandManifest) -> StageDAG:
    """Parse stage DAG YAML or dictionary, perform cycle detection, and strictly validate command ID mappings against CommandManifest."""
    if manifest is None or not isinstance(manifest, CommandManifest):
        raise StageDAGValidationError("MANIFEST_REQUIRED: A valid CommandManifest instance is required to parse Stage DAG")

    if isinstance(data, str):
        try:
            parsed = yaml.safe_load(data)
        except Exception as e:
            raise StageDAGValidationError(f"YAML_PARSE_ERROR: Failed to parse stage graph YAML: {e}") from e
    elif isinstance(data, dict):
        parsed = data
    else:
        raise StageDAGValidationError("INVALID_INPUT: Stage graph input must be YAML string or dict")

    if not isinstance(parsed, dict) or "stages" not in parsed:
        raise StageDAGValidationError("INVALID_STAGE_GRAPH_SCHEMA: Stage graph must be a dict containing 'stages'")

    raw_stages = parsed["stages"]
    if not isinstance(raw_stages, list) or not raw_stages:
        raise StageDAGValidationError("INVALID_STAGE_GRAPH_SCHEMA: 'stages' must be a non-empty list")

    nodes: Dict[str, StageNode] = {}
    for idx, raw in enumerate(raw_stages):
        if not isinstance(raw, dict):
            raise StageDAGValidationError(f"INVALID_STAGE_ENTRY: Entry at index {idx} must be a dictionary")

        if "stage_id" not in raw or "command_ids" not in raw:
            raise StageDAGValidationError(f"MISSING_STAGE_FIELDS: Stage entry at index {idx} missing 'stage_id' or 'command_ids'")

        stage_id = raw["stage_id"]
        if not isinstance(stage_id, str) or not stage_id.strip():
            raise StageDAGValidationError(f"INVALID_STAGE_ID: stage_id must be a non-empty string, got {type(stage_id).__name__}")

        if stage_id in nodes:
            raise StageDAGValidationError(f"DUPLICATE_STAGE_ID: Stage ID '{stage_id}' defined multiple times")

        cmd_ids = raw["command_ids"]
        if not isinstance(cmd_ids, list) or not cmd_ids or not all(isinstance(c, str) for c in cmd_ids):
            raise StageDAGValidationError(f"INVALID_COMMAND_IDS: Stage '{stage_id}' command_ids must be a non-empty list of strings")

        depends_on = raw.get("depends_on", [])
        if not isinstance(depends_on, list) or not all(isinstance(dep, str) for dep in depends_on):
            raise StageDAGValidationError(f"INVALID_DEPENDS_ON: Stage '{stage_id}' depends_on must be a list of stage ID strings")

        # Validate command IDs against manifest
        for c_id in cmd_ids:
            if not manifest.has_command(c_id):
                raise StageDAGValidationError(f"UNREGISTERED_COMMAND_ID: Stage '{stage_id}' references command ID '{c_id}' not found in command_manifest.yaml")

        nodes[stage_id] = StageNode(stage_id=stage_id, command_ids=cmd_ids, depends_on=depends_on)

    return StageDAG(nodes)
