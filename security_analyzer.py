"""
Security Analyzer Module (Phase 2)
===================================
Extends the AST Visitor with security rules to detect common
Python vulnerabilities and insecure coding patterns.

Severity Levels:
    HIGH   - Direct code execution / injection risks
    MEDIUM - Insecure patterns that may lead to exploitation
    LOW    - Best-practice violations and code smells
"""

import ast
import re
from dataclasses import dataclass, field
from typing import List, Optional
from enum import Enum


class Severity(Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@dataclass
class Vulnerability:
    """Represents a single detected security issue."""
    vuln_type: str
    severity: Severity
    line: int
    column: int
    code_snippet: str
    description: str
    recommendation: str

    def to_dict(self) -> dict:
        return {
            "type": self.vuln_type,
            "severity": self.severity.value,
            "line": self.line,
            "column": self.column,
            "code_snippet": self.code_snippet,
            "description": self.description,
            "recommendation": self.recommendation,
        }


@dataclass
class AnalysisResult:
    """Container for the complete analysis output."""
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    ast_tree: Optional[ast.AST] = None
    source_lines: List[str] = field(default_factory=list)
    syntax_error: Optional[str] = None

    @property
    def total(self) -> int:
        return len(self.vulnerabilities)

    @property
    def high_count(self) -> int:
        return sum(1 for v in self.vulnerabilities if v.severity == Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for v in self.vulnerabilities if v.severity == Severity.MEDIUM)

    @property
    def low_count(self) -> int:
        return sum(1 for v in self.vulnerabilities if v.severity == Severity.LOW)

    def to_dict(self) -> dict:
        return {
            "summary": {
                "total": self.total,
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
            },
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
            "syntax_error": self.syntax_error,
        }


# -- Hardcoded secret patterns ------------------------------------------------

_SECRET_PATTERNS = [
    re.compile(r'password', re.IGNORECASE),
    re.compile(r'secret', re.IGNORECASE),
    re.compile(r'api_key', re.IGNORECASE),
    re.compile(r'apikey', re.IGNORECASE),
    re.compile(r'token', re.IGNORECASE),
    re.compile(r'private_key', re.IGNORECASE),
    re.compile(r'auth', re.IGNORECASE),
    re.compile(r'credential', re.IGNORECASE),
]

# Dangerous built-in function calls
_DANGEROUS_CALLS = {
    'eval': {
        'severity': Severity.HIGH,
        'type': 'Dangerous Function: eval()',
        'desc': 'eval() executes arbitrary Python expressions from strings, '
                'allowing attackers to run malicious code.',
        'rec':  'Use ast.literal_eval() for safe parsing of data structures, '
                'or implement a whitelist-based input validator.',
    },
    'exec': {
        'severity': Severity.HIGH,
        'type': 'Dangerous Function: exec()',
        'desc': 'exec() executes arbitrary Python statements from strings, '
                'enabling full remote code execution.',
        'rec':  'Avoid exec() entirely. Refactor to use explicit function '
                'dispatch, importlib, or a sandboxed environment.',
    },
    'compile': {
        'severity': Severity.MEDIUM,
        'type': 'Potentially Dangerous: compile()',
        'desc': 'compile() creates code objects from strings that can be '
                'executed, posing injection risks.',
        'rec':  'Only use compile() with trusted, validated input. '
                'Consider static code generation instead.',
    },
    'input': {
        'severity': Severity.LOW,
        'type': 'Unvalidated Input: input()',
        'desc': 'User input via input() is not validated or sanitized '
                'by default.',
        'rec':  'Always validate and sanitize user input before use. '
                'Apply type checking and length limits.',
    },
    '__import__': {
        'severity': Severity.HIGH,
        'type': 'Dynamic Import: __import__()',
        'desc': '__import__() allows dynamic module loading from user input, '
                'which can be used to import malicious modules.',
        'rec':  'Use explicit import statements. If dynamic imports are '
                'necessary, use importlib with a strict whitelist.',
    },
}

# Dangerous module-level calls  (module.function)
_DANGEROUS_ATTR_CALLS = {
    ('os', 'system'): {
        'severity': Severity.HIGH,
        'type': 'OS Command Injection: os.system()',
        'desc': 'os.system() passes strings directly to the system shell, '
                'enabling command injection attacks.',
        'rec':  'Use subprocess.run() with a list of arguments and '
                'shell=False. Validate all user-supplied input.',
    },
    ('os', 'popen'): {
        'severity': Severity.HIGH,
        'type': 'OS Command Injection: os.popen()',
        'desc': 'os.popen() opens a pipe to a shell command, '
                'enabling command injection.',
        'rec':  'Use subprocess.run() with shell=False and '
                'explicit argument lists.',
    },
    ('pickle', 'loads'): {
        'severity': Severity.HIGH,
        'type': 'Insecure Deserialization: pickle.loads()',
        'desc': 'Deserializing untrusted data with pickle can execute '
                'arbitrary code.',
        'rec':  'Use json or a safe serialization format. If pickle is '
                'necessary, use hmac signing to verify data integrity.',
    },
    ('pickle', 'load'): {
        'severity': Severity.HIGH,
        'type': 'Insecure Deserialization: pickle.load()',
        'desc': 'Deserializing untrusted data with pickle can execute '
                'arbitrary code.',
        'rec':  'Use json or a safe serialization format for untrusted data.',
    },
    ('subprocess', 'call'): {
        'severity': Severity.MEDIUM,
        'type': 'Subprocess Execution: subprocess.call()',
        'desc': 'subprocess.call() can be dangerous if shell=True is used '
                'with unsanitized input.',
        'rec':  'Always use shell=False and pass arguments as a list. '
                'Validate all input before passing to subprocess.',
    },
}

# Insecure imports
_INSECURE_IMPORTS = {
    'pickle': {
        'severity': Severity.MEDIUM,
        'type': 'Insecure Module Import: pickle',
        'desc': 'The pickle module can execute arbitrary code during '
                'deserialization of untrusted data.',
        'rec':  'Use json for data serialization when possible. '
                'If pickle is required, only deserialize trusted data.',
    },
    'marshal': {
        'severity': Severity.MEDIUM,
        'type': 'Insecure Module Import: marshal',
        'desc': 'marshal can execute code during deserialization and '
                'is not designed for untrusted data.',
        'rec':  'Use json or another safe serialization format.',
    },
    'shelve': {
        'severity': Severity.MEDIUM,
        'type': 'Insecure Module Import: shelve',
        'desc': 'shelve uses pickle internally and inherits its '
                'deserialization vulnerabilities.',
        'rec':  'Use a database or json-based storage instead.',
    },
    'telnetlib': {
        'severity': Severity.MEDIUM,
        'type': 'Insecure Protocol: telnetlib',
        'desc': 'Telnet transmits data (including credentials) in plaintext.',
        'rec':  'Use paramiko or ssh-based alternatives for remote access.',
    },
}


class SecurityVisitor(ast.NodeVisitor):
    """
    AST visitor that applies security rules to detect vulnerabilities.

    Usage:
        visitor = SecurityVisitor(source_lines)
        visitor.visit(tree)
        vulns = visitor.vulnerabilities
    """

    def __init__(self, source_lines: List[str]) -> None:
        super().__init__()
        self.vulnerabilities: List[Vulnerability] = []
        self.source_lines = source_lines

    def _get_snippet(self, lineno: int) -> str:
        """Return the source line (1-indexed) or a placeholder."""
        if 1 <= lineno <= len(self.source_lines):
            return self.source_lines[lineno - 1].strip()
        return "<unavailable>"

    # -- Rule: Dangerous function calls ----------------------------------------

    def visit_Call(self, node: ast.Call) -> None:
        # Direct calls  e.g.  eval(...)
        if isinstance(node.func, ast.Name):
            name = node.func.id
            if name in _DANGEROUS_CALLS:
                info = _DANGEROUS_CALLS[name]
                self.vulnerabilities.append(Vulnerability(
                    vuln_type=info['type'],
                    severity=info['severity'],
                    line=node.lineno,
                    column=node.col_offset,
                    code_snippet=self._get_snippet(node.lineno),
                    description=info['desc'],
                    recommendation=info['rec'],
                ))

        # Attribute calls  e.g.  os.system(...)
        elif isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            if isinstance(node.func.value, ast.Name):
                module = node.func.value.id
                key = (module, attr)
                if key in _DANGEROUS_ATTR_CALLS:
                    info = _DANGEROUS_ATTR_CALLS[key]
                    self.vulnerabilities.append(Vulnerability(
                        vuln_type=info['type'],
                        severity=info['severity'],
                        line=node.lineno,
                        column=node.col_offset,
                        code_snippet=self._get_snippet(node.lineno),
                        description=info['desc'],
                        recommendation=info['rec'],
                    ))

            # -- SQL Injection: cursor.execute() with string formatting --------
            if attr == 'execute' and node.args:
                first_arg = node.args[0]
                is_sql_injection = False
                detail_reason = ""

                # Pattern 1: f-string  →  cursor.execute(f"SELECT ... {var}")
                if isinstance(first_arg, ast.JoinedStr):
                    is_sql_injection = True
                    detail_reason = "f-string used to build SQL query"

                # Pattern 2: %-formatting  →  cursor.execute("SELECT ... %s" % var)
                elif isinstance(first_arg, ast.BinOp) and isinstance(first_arg.op, ast.Mod):
                    if isinstance(first_arg.left, ast.Constant) and isinstance(first_arg.left.value, str):
                        sql_kw = first_arg.left.value.upper()
                        if any(k in sql_kw for k in ('SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP')):
                            is_sql_injection = True
                            detail_reason = "%-formatting used to build SQL query"

                # Pattern 3: str.format()  →  cursor.execute("SELECT ...".format(var))
                elif (isinstance(first_arg, ast.Call)
                      and isinstance(first_arg.func, ast.Attribute)
                      and first_arg.func.attr == 'format'):
                    is_sql_injection = True
                    detail_reason = ".format() used to build SQL query"

                # Pattern 4: string concatenation  →  cursor.execute("SELECT " + var)
                elif isinstance(first_arg, ast.BinOp) and isinstance(first_arg.op, ast.Add):
                    is_sql_injection = True
                    detail_reason = "string concatenation used to build SQL query"

                if is_sql_injection:
                    self.vulnerabilities.append(Vulnerability(
                        vuln_type='SQL Injection Risk',
                        severity=Severity.HIGH,
                        line=node.lineno,
                        column=node.col_offset,
                        code_snippet=self._get_snippet(node.lineno),
                        description=f'Potential SQL injection: {detail_reason}. '
                                    f'User-controlled input may be interpolated '
                                    f'directly into the SQL statement.',
                        recommendation='Use parameterized queries with placeholders '
                                       '(e.g., cursor.execute("SELECT * FROM users '
                                       'WHERE id = ?", (user_id,))). Never build '
                                       'SQL strings from user input.',
                    ))

        self.generic_visit(node)

    # -- Rule: Hardcoded secrets -----------------------------------------------

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                var_name = target.id
                # Check if variable name looks like a secret
                if any(pat.search(var_name) for pat in _SECRET_PATTERNS):
                    # Check if value is a string literal (hardcoded)
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        self.vulnerabilities.append(Vulnerability(
                            vuln_type='Hardcoded Secret',
                            severity=Severity.MEDIUM,
                            line=node.lineno,
                            column=node.col_offset,
                            code_snippet=self._get_snippet(node.lineno),
                            description=f"Variable '{var_name}' appears to contain a "
                                        f"hardcoded secret value: '{node.value.value[:20]}...'",
                            recommendation='Store secrets in environment variables or a '
                                           'secure vault (e.g., python-dotenv, AWS Secrets '
                                           'Manager). Never commit secrets to source control.',
                        ))

        self.generic_visit(node)

    # -- Rule: Insecure imports ------------------------------------------------

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name in _INSECURE_IMPORTS:
                info = _INSECURE_IMPORTS[alias.name]
                self.vulnerabilities.append(Vulnerability(
                    vuln_type=info['type'],
                    severity=info['severity'],
                    line=node.lineno,
                    column=node.col_offset,
                    code_snippet=self._get_snippet(node.lineno),
                    description=info['desc'],
                    recommendation=info['rec'],
                ))
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module and node.module in _INSECURE_IMPORTS:
            info = _INSECURE_IMPORTS[node.module]
            self.vulnerabilities.append(Vulnerability(
                vuln_type=info['type'],
                severity=info['severity'],
                line=node.lineno,
                column=node.col_offset,
                code_snippet=self._get_snippet(node.lineno),
                description=info['desc'],
                recommendation=info['rec'],
            ))
        self.generic_visit(node)

    # -- Rule: assert used for validation (stripped in optimized bytecode) ------

    def visit_Assert(self, node: ast.Assert) -> None:
        self.vulnerabilities.append(Vulnerability(
            vuln_type='Assert Used for Validation',
            severity=Severity.LOW,
            line=node.lineno,
            column=node.col_offset,
            code_snippet=self._get_snippet(node.lineno),
            description='assert statements are removed when Python runs with '
                        'optimization (-O flag), bypassing the check entirely.',
            recommendation='Use explicit if/raise statements for input '
                           'validation and security checks.',
        ))
        self.generic_visit(node)

    # -- Rule: Bare except (catches everything including SystemExit) -----------

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is None:
            self.vulnerabilities.append(Vulnerability(
                vuln_type='Bare Except Clause',
                severity=Severity.LOW,
                line=node.lineno,
                column=node.col_offset,
                code_snippet=self._get_snippet(node.lineno),
                description='A bare "except:" catches all exceptions including '
                            'SystemExit and KeyboardInterrupt, which can mask '
                            'critical errors.',
                recommendation='Catch specific exceptions (e.g., except ValueError:) '
                               'or use "except Exception:" at minimum.',
            ))
        self.generic_visit(node)


# -- Public API ----------------------------------------------------------------

def analyze_security(source: str) -> AnalysisResult:
    """
    Run the full security analysis pipeline on Python source code.

    Returns an AnalysisResult containing any vulnerabilities found,
    the AST tree, and source line information.
    """
    result = AnalysisResult()
    result.source_lines = source.splitlines()

    # Parse the AST
    try:
        tree = ast.parse(source)
        result.ast_tree = tree
    except SyntaxError as exc:
        result.syntax_error = (
            f"Line {exc.lineno}, Column {exc.offset}: {exc.msg}"
        )
        return result

    # Run security visitor
    visitor = SecurityVisitor(result.source_lines)
    visitor.visit(tree)
    result.vulnerabilities = visitor.vulnerabilities

    # Sort by severity (HIGH first) then by line number
    severity_order = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2}
    result.vulnerabilities.sort(
        key=lambda v: (severity_order[v.severity], v.line)
    )

    return result


# -- Quick self-test -----------------------------------------------------------

if __name__ == '__main__':
    test_code = '''\
password = "admin123"
api_key = "sk-1234567890abcdef"

import pickle
import os

def login(user_input):
    eval(user_input)
    os.system("rm -rf /")

def process(data):
    try:
        result = pickle.loads(data)
    except:
        pass

assert user.is_admin, "Not admin"
'''
    result = analyze_security(test_code)
    print(f"Total vulnerabilities: {result.total}")
    print(f"  HIGH:   {result.high_count}")
    print(f"  MEDIUM: {result.medium_count}")
    print(f"  LOW:    {result.low_count}")
    print()
    for v in result.vulnerabilities:
        print(f"[{v.severity.value}] Line {v.line}: {v.vuln_type}")
        print(f"  Code:   {v.code_snippet}")
        print(f"  Detail: {v.description}")
        print(f"  Fix:    {v.recommendation}")
        print()
