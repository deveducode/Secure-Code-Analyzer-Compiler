"""
Secure Code Analyzer -- Full Pipeline (Main Entry Point)
=========================================================
Pipeline:  Source File  ->  Lexer  ->  Syntax Analyzer  ->  AST Visitor
           ->  Security Analyzer  ->  Vulnerability Report

Usage:
    python main.py <path_to_python_file>
    python main.py                          # runs built-in sample
"""

import sys
import os
import json
from datetime import datetime

from lexer import Lexer
from parser_module import SyntaxAnalyzer
from ast_visitor import ASTVisitor
from security_analyzer import analyze_security


# -- Default sample code (used when no file argument is given) -----------------

SAMPLE_CODE = '''\
password = "admin123"
def login(user_input):
    eval(user_input)
'''


# -- Pipeline ------------------------------------------------------------------

def run_pipeline(source: str, filename: str = "<stdin>") -> None:
    """Execute the full analysis pipeline on *source*."""

    separator = "=" * 60

    # -- Stage 1: Lexical Analysis ---------------------------------------------
    print(f"\n{separator}")
    print("  STAGE 1 -- Lexical Analysis (Tokenization)")
    print(f"{separator}\n")

    lexer = Lexer(source)
    try:
        tokens = lexer.tokenize()
    except SyntaxError as exc:
        print(f"  [ERROR] Lexer error: {exc}")
        return

    # Print tokens grouped by line
    current_line = None
    for tok in tokens:
        if tok.line != current_line:
            current_line = tok.line
            print(f"  Line {current_line}:")
        print(f"    {tok.type:<12}  {tok.value!r}")

    print(f"\n  [OK] Total tokens: {len(tokens)}")

    # -- Stage 2: Syntax Analysis & AST Generation -----------------------------
    print(f"\n{separator}")
    print("  STAGE 2 -- Syntax Analysis (AST Generation)")
    print(f"{separator}\n")

    analyzer = SyntaxAnalyzer(source, filename=filename)
    try:
        tree = analyzer.parse()
    except SyntaxError as exc:
        print(f"  [ERROR] Parser error: {exc}")
        return

    analyzer.print_tree(tree)

    # -- Stage 3: AST Visitor (Node Traversal) ---------------------------------
    print(f"\n{separator}")
    print("  STAGE 3 -- AST Visitor (Node Traversal)")
    print(f"{separator}")

    visitor = ASTVisitor()
    visitor.visit(tree)
    visitor.report()

    # -- Stage 4: Security Analysis --------------------------------------------
    print(f"{separator}")
    print("  STAGE 4 -- Security Analysis (Vulnerability Detection)")
    print(f"{separator}\n")

    result = analyze_security(source)

    if result.syntax_error:
        print(f"  [ERROR] {result.syntax_error}")
        return

    if result.total == 0:
        print("  [OK] No security vulnerabilities detected.\n")
    else:
        print(f"  Vulnerabilities Found: {result.total}")
        print(f"    HIGH:   {result.high_count}")
        print(f"    MEDIUM: {result.medium_count}")
        print(f"    LOW:    {result.low_count}")
        print()

        for i, vuln in enumerate(result.vulnerabilities, 1):
            sev = vuln.severity.value
            print(f"  [{sev}] #{i}: {vuln.vuln_type}")
            print(f"    Location:       Line {vuln.line}, Column {vuln.column}")
            print(f"    Code:           {vuln.code_snippet}")
            print(f"    Description:    {vuln.description}")
            print(f"    Recommendation: {vuln.recommendation}")
            print()

    # -- Stage 5: Report Export ------------------------------------------------
    print(f"{separator}")
    print("  STAGE 5 -- Report Generation")
    print(f"{separator}\n")

    # Export as JSON
    report_data = {
        "report_title": "Secure Code Analyzer - Security Report",
        "generated_at": datetime.now().isoformat(),
        "source_file": filename,
        "analysis": result.to_dict(),
    }

    json_path = os.path.join(os.path.dirname(__file__), "security_report.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report_data, f, indent=2)
    print(f"  [OK] JSON report saved: {json_path}")

    # Export as plain text
    txt_path = os.path.join(os.path.dirname(__file__), "security_report.txt")
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("SECURE CODE ANALYZER - SECURITY REPORT\n")
        f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Source: {filename}\n")
        f.write("=" * 60 + "\n\n")
        f.write(f"SUMMARY\n")
        f.write(f"  Total Issues: {result.total}\n")
        f.write(f"  High:   {result.high_count}\n")
        f.write(f"  Medium: {result.medium_count}\n")
        f.write(f"  Low:    {result.low_count}\n\n")
        f.write("=" * 60 + "\n\n")
        for i, vuln in enumerate(result.vulnerabilities, 1):
            f.write(f"[{vuln.severity.value}] #{i}: {vuln.vuln_type}\n")
            f.write(f"  Location:       Line {vuln.line}\n")
            f.write(f"  Code:           {vuln.code_snippet}\n")
            f.write(f"  Description:    {vuln.description}\n")
            f.write(f"  Recommendation: {vuln.recommendation}\n\n")
    print(f"  [OK] Text report saved: {txt_path}")

    # -- Done ------------------------------------------------------------------
    print(f"\n{separator}")
    print("  Full pipeline analysis complete.")
    print(f"{separator}\n")


# -- CLI entry point -----------------------------------------------------------

def main() -> None:
    if len(sys.argv) > 1:
        filepath = sys.argv[1]

        if not os.path.isfile(filepath):
            print(f"Error: file not found -- {filepath}")
            sys.exit(1)

        if not filepath.endswith('.py'):
            print(f"Warning: '{filepath}' does not have a .py extension.\n")

        with open(filepath, encoding='utf-8') as fh:
            source = fh.read()

        filename = os.path.basename(filepath)
    else:
        print("No file provided -- using built-in sample code.\n")
        print("Sample source:")
        for i, line in enumerate(SAMPLE_CODE.splitlines(), 1):
            print(f"  {i:>3} | {line}")
        source = SAMPLE_CODE
        filename = "<sample>"

    run_pipeline(source, filename)


if __name__ == '__main__':
    main()
