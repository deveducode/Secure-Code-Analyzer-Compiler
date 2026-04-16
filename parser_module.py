"""
Syntax Analyzer & AST Generator (Phase 1)
==========================================
Uses Python's built-in `ast` module to parse source code and
produce a standard Abstract Syntax Tree.

Also provides a pretty-printer so we can inspect the tree
structure in a human-readable form.
"""

import ast
from typing import Optional


class SyntaxAnalyzer:
    """
    Wraps `ast.parse` with error handling and provides utilities
    for inspecting the resulting tree.

    Usage:
        analyzer = SyntaxAnalyzer(source_code)
        tree     = analyzer.parse()
        analyzer.print_tree(tree)
    """

    def __init__(self, source: str, filename: str = "<input>") -> None:
        self.source = source
        self.filename = filename

    # ── Public API ───────────────────────────────────────────────────────

    def parse(self) -> ast.Module:
        """
        Parse `self.source` and return the AST root node.

        Raises `SyntaxError` with a clear message on invalid code.
        """
        try:
            tree = ast.parse(self.source, filename=self.filename)
            return tree
        except SyntaxError as exc:
            raise SyntaxError(
                f"Syntax error in {self.filename}: {exc.msg} "
                f"(line {exc.lineno}, col {exc.offset})"
            ) from exc

    @staticmethod
    def print_tree(node: ast.AST, indent: int = 0) -> None:
        """
        Recursively pretty-print every node in the AST.

        Output looks like:
            Module
              FunctionDef: login
                arguments
                  arg: user_input
                Expr
                  Call
                    Name: eval
        """
        prefix = "  " * indent
        label = _node_label(node)
        print(f"{prefix}{label}")

        for child in ast.iter_child_nodes(node):
            SyntaxAnalyzer.print_tree(child, indent + 1)

    @staticmethod
    def dump(node: ast.AST) -> str:
        """Return the built-in `ast.dump` representation (useful for debugging)."""
        return ast.dump(node, indent=2)


# ── Helpers ──────────────────────────────────────────────────────────────────

def _node_label(node: ast.AST) -> str:
    """
    Build a concise label for an AST node, including the most
    useful attribute when available (name, id, value …).
    """
    name = type(node).__name__

    # Attach the most informative attribute, if present
    detail: Optional[str] = None

    if isinstance(node, ast.FunctionDef):
        detail = node.name
    elif isinstance(node, ast.ClassDef):
        detail = node.name
    elif isinstance(node, ast.Name):
        detail = node.id
    elif isinstance(node, ast.arg):
        detail = node.arg
    elif isinstance(node, ast.Constant):
        detail = repr(node.value)
    elif isinstance(node, ast.Attribute):
        detail = node.attr
    elif isinstance(node, ast.Import):
        detail = ', '.join(alias.name for alias in node.names)
    elif isinstance(node, ast.ImportFrom):
        detail = node.module

    return f"{name}: {detail}" if detail else name


# ── Quick self-test ──────────────────────────────────────────────────────────

if __name__ == '__main__':
    sample = '''\
password = "admin123"
def login(user_input):
    eval(user_input)
'''
    analyzer = SyntaxAnalyzer(sample, filename="sample.py")
    tree = analyzer.parse()

    print("=== AST Pretty-Print ===\n")
    analyzer.print_tree(tree)

    print("\n=== ast.dump ===\n")
    print(analyzer.dump(tree))
