"""
platform/nautilus_harness_runtime/stage_graph.py
"""

class StageGraph:
    def __init__(self, stages_cfg: dict):
        self.stages_cfg = stages_cfg
        self.adj: dict[str, list[str]] = {}
        self.in_degree: dict[str, int] = {}
        self._build_graph()

    def _build_graph(self):
        for stage in self.stages_cfg:
            self.adj[stage] = []
            self.in_degree[stage] = 0

        for stage, meta in self.stages_cfg.items():
            deps = meta.get("depends_on", [])
            for dep in deps:
                if dep in self.adj:
                    self.adj[dep].append(stage)
                    self.in_degree[stage] += 1

    def get_topological_order(self) -> list[str]:
        in_deg = self.in_degree.copy()
        queue = [node for node, deg in in_deg.items() if deg == 0]
        order = []

        while queue:
            curr = queue.pop(0)
            order.append(curr)
            for neighbor in self.adj.get(curr, []):
                in_deg[neighbor] -= 1
                if in_deg[neighbor] == 0:
                    queue.append(neighbor)

        if len(order) != len(self.stages_cfg):
            # Fallback to predefined ordered stages if cyclic or incomplete graph config
            return list(self.stages_cfg.keys())
        return order

    def get_descendants(self, stage_name: str) -> set[str]:
        descendants = set()
        visited = set()
        queue = [stage_name]

        while queue:
            curr = queue.pop(0)
            if curr in visited:
                continue
            visited.add(curr)
            if curr != stage_name:
                descendants.add(curr)
            for neighbor in self.adj.get(curr, []):
                queue.append(neighbor)

        return descendants
