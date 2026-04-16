"""
Lexical Analyzer Module (Phase 1)
=================================
Converts Python source code into a stream of classified tokens
using regular expressions.

Token Categories:
    KEYWORD, IDENTIFIER, STRING, INTEGER, OPERATOR,
    ASSIGNMENT, DELIMITER, NEWLINE, SKIP, MISMATCH
"""

import re
from dataclasses import dataclass
from typing import List


# ── Token Data Structure ─────────────────────────────────────────────────────

@dataclass
class Token:
    """Represents a single lexical token."""
    type: str       # e.g. KEYWORD, IDENTIFIER, OPERATOR …
    value: str      # the actual text matched
    line: int       # 1-based line number
    column: int     # 1-based column number

    def __repr__(self) -> str:
        return (
            f"Token(type={self.type!r}, value={self.value!r}, "
            f"line={self.line}, col={self.column})"
        )


# ── Lexer Class ──────────────────────────────────────────────────────────────

class Lexer:
    """
    Scans Python source text and produces a list of `Token` objects.

    Usage:
        lexer  = Lexer(source_code)
        tokens = lexer.tokenize()
    """

    # Python keywords we care about
    KEYWORDS = frozenset({
        'False', 'None', 'True', 'and', 'as', 'assert', 'async', 'await',
        'break', 'class', 'continue', 'def', 'del', 'elif', 'else',
        'except', 'finally', 'for', 'from', 'global', 'if', 'import',
        'in', 'is', 'lambda', 'nonlocal', 'not', 'or', 'pass', 'raise',
        'return', 'try', 'while', 'with', 'yield',
    })

    # Order matters: longer / more specific patterns first.
    # The SKIP rule explicitly strips whitespace (spaces, tabs) and
    # single-line comments (# ...) so they never appear in the token
    # stream.  This fulfils the lexical-analysis requirement of
    # "removing whitespace and comments before tokenization".
    TOKEN_SPECIFICATION = [
        ('STRING',      r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"[^"\n]*"|\'[^\'\n]*\''),
        ('FLOAT',       r'\d+\.\d*'),
        ('INTEGER',     r'\d+'),
        ('OPERATOR',    r'==|!=|<=|>=|<|>|\+|-|\*\*|\*|//|/|%|&|\||\^|~'),
        ('ASSIGNMENT',  r'\+=|-=|\*=|/=|//=|%=|\*\*=|&=|\|=|\^=|<<=|>>=|='),
        ('DELIMITER',   r'[(){}\[\]:;,.]'),
        ('IDENTIFIER',  r'[A-Za-z_]\w*'),
        ('NEWLINE',     r'\n'),
        ('SKIP',        r'[ \t]+|#[^\n]*'),       # ← removes whitespace & comments
        ('MISMATCH',    r'.'),                      # anything else → error
    ]

    def __init__(self, source: str) -> None:
        self.source = source
        self._master_re = self._compile_master_pattern()

    # ── Internal helpers ─────────────────────────────────────────────────

    def _compile_master_pattern(self) -> re.Pattern:
        """Build one compiled regex with named groups for every token type."""
        groups = '|'.join(
            f'(?P<{name}>{pattern})'
            for name, pattern in self.TOKEN_SPECIFICATION
        )
        return re.compile(groups)

    # ── Public API ───────────────────────────────────────────────────────

    def tokenize(self) -> List[Token]:
        """
        Scan `self.source` and return a list of tokens.

        Whitespace (spaces, tabs) and comments (# ...) are explicitly
        removed during scanning and do NOT appear in the output list.

        Raises `SyntaxError` on unexpected characters.
        """
        tokens: List[Token] = []
        line_num = 1
        line_start = 0

        for match in self._master_re.finditer(self.source):
            kind = match.lastgroup
            value = match.group()
            column = match.start() - line_start + 1

            if kind == 'NEWLINE':
                line_num += 1
                line_start = match.end()
                continue
            elif kind == 'SKIP':
                # Count any embedded newlines (multi-line comments won't
                # appear here, but guard anyway).
                newlines = value.count('\n')
                if newlines:
                    line_num += newlines
                    line_start = match.end() - (len(value) - value.rfind('\n') - 1)
                continue
            elif kind == 'MISMATCH':
                raise SyntaxError(
                    f"Unexpected character {value!r} at line {line_num}, "
                    f"column {column}"
                )

            # Re-classify identifiers that are really keywords
            if kind == 'IDENTIFIER' and value in self.KEYWORDS:
                kind = 'KEYWORD'

            tokens.append(Token(type=kind, value=value,
                                line=line_num, column=column))

        return tokens


# ── Quick self-test ──────────────────────────────────────────────────────────

if __name__ == '__main__':
    sample = '''\
password = "admin123"
def login(user_input):
    eval(user_input)
'''
    lexer = Lexer(sample)
    for tok in lexer.tokenize():
        print(tok)
