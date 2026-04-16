"""
AST Visitor Module (Phase 1)
============================
Implements an `ASTVisitor` that traverses every node in the tree
and reports its type.  This is the hook point where Phase 2 will
attach security rules (e.g., detecting `eval()`, hardcoded passwords).
"""

import ast
from typing import List
from dataclasses import dataclass, field


@dataclass
class NodeInfo:
    """Lightweight record of a visited AST node."""
    node_type: str
    line: int
    col: int
    detail: str = ""

    def __repr__(self) -> str:
        loc = f"L{self.line}:C{self.col}"
        base = f"[{loc}] {self.node_type}"
        return f"{base} -- {self.detail}" if self.detail else base


class ASTVisitor(ast.NodeVisitor):
    """
    Walks the full AST and collects information about every node.

    Usage:
        visitor = ASTVisitor()
        visitor.visit(tree)
        visitor.report()          # prints to stdout
        visitor.visited_nodes     # list of NodeInfo objects
    """

    def __init__(self) -> None:
        super().__init__()
        self.visited_nodes: List[NodeInfo] = []
        self._depth: int = 0       # for indented output

    # ── Core traversal ───────────────────────────────────────────────────

    def generic_visit(self, node: ast.AST) -> None:
        """
        Called for every node that does NOT have a dedicated
        `visit_<NodeType>` method.  We log the node and recurse.
        """
        info = self._record(node)
        self.visited_nodes.append(info)

        # Recurse into children
        self._depth += 1
        super().generic_visit(node)
        self._depth -= 1

    # ── Dedicated visitors (optional overrides) ──────────────────────────
    # These show how specific node types can be handled differently.
    # In Phase 2, security rules will be added here.

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        info = self._record(node, detail=f"function '{node.name}'")
        self.visited_nodes.append(info)

        self._depth += 1
        self.generic_visit(node)
        self._depth -= 1

    def visit_Assign(self, node: ast.Assign) -> None:
        targets = ', '.join(
            t.id if isinstance(t, ast.Name) else type(t).__name__
            for t in node.targets
        )
        info = self._record(node, detail=f"target(s): {targets}")
        self.visited_nodes.append(info)

        self._depth += 1
        self.generic_visit(node)
        self._depth -= 1

    def visit_Call(self, node: ast.Call) -> None:
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr

        info = self._record(node, detail=f"calling '{func_name}'" if func_name else "")
        self.visited_nodes.append(info)

        self._depth += 1
        self.generic_visit(node)
        self._depth -= 1

    def visit_Name(self, node: ast.Name) -> None:
        info = self._record(node, detail=f"id='{node.id}'")
        self.visited_nodes.append(info)

    def visit_Constant(self, node: ast.Constant) -> None:
        info = self._record(node, detail=f"value={node.value!r}")
        self.visited_nodes.append(info)

    # ── Reporting ────────────────────────────────────────────────────────

    def report(self) -> None:
        """Print a summary of all visited nodes."""
        print(f"\n{'-' * 60}")
        print(f"  AST Visitor Report  --  {len(self.visited_nodes)} nodes visited")
        print(f"{'-' * 60}\n")
        for info in self.visited_nodes:
            print(f"  {info}")
        print()

    # ── Internal ─────────────────────────────────────────────────────────

    @staticmethod
    def _record(node: ast.AST, detail: str = "") -> NodeInfo:
        return NodeInfo(
            node_type=type(node).__name__,
            line=getattr(node, 'lineno', 0),
            col=getattr(node, 'col_offset', 0),
            detail=detail,
        )


# ── Quick self-test ──────────────────────────────────────────────────────────

if __name__ == '__main__':
    sample = '''\
password = "admin123"
def login(user_input):
    eval(user_input)
'''
    tree = ast.parse(sample)
    visitor = ASTVisitor()
    visitor.visit(tree)
    visitor.report()
