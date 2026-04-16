"""
Report Generator Module
=======================
Generates downloadable security reports in JSON and PDF formats.
Integrates Turnitin-style layout with Security Score and Annotated Code.
"""

import json
import io
import uuid
from datetime import datetime
from typing import TYPE_CHECKING
from fpdf import FPDF

if TYPE_CHECKING:
    from security_analyzer import AnalysisResult

def generate_json_report(result: 'AnalysisResult', source: str) -> str:
    """Generate a JSON security report string."""
    report = {
        "report_title": "DevCode Security Analyzer - JSON Report",
        "generated_at": datetime.now().isoformat(),
        "analyzer_version": "1.0.0",
        "source_code": source,
        "analysis": result.to_dict(),
    }
    return json.dumps(report, indent=2)


def generate_text_report(result: 'AnalysisResult', source: str) -> str:
    """Generate a plain-text security report."""
    lines = []
    lines.append("=" * 70)
    lines.append("  DEVCODE SECURITY REPORT (Turnitin Style)")
    lines.append("=" * 70)
    lines.append(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("")

    if result.syntax_error:
        lines.append(f"  Syntax Error: {result.syntax_error}")
        return "\n".join(lines)

    lines.append(f"  Total Vulnerabilities: {result.total}")
    lines.append(f"    HIGH Severity:   {result.high_count}")
    lines.append(f"    MEDIUM Severity: {result.medium_count}")
    lines.append(f"    LOW Severity:    {result.low_count}")
    lines.append("")

    return "\n".join(lines)


def generate_pdf_report(result: 'AnalysisResult', source: str) -> bytes:
    """
    Generate a highly professional Turnitin-Style PDF security report using fpdf2.
    Contains: Submitter meta, Security Score, Annotated Code visually highlighted in red, 
    and a final recommendations appendix for secure coding.
    """
    pdf = FPDF(orientation='P', unit='mm', format='A4')
    
    # 1. Set explicit margins to define horizontal space (Fixes FPDFException)
    pdf.set_left_margin(15)
    pdf.set_right_margin(15)
    pdf.set_auto_page_break(auto=True, margin=15)
    
    # Add cover page
    pdf.add_page()
    
    # 2. Use 'epw' (Effective Page Width) for safe width calculations
    width = pdf.epw
    
    # Pre-calculate Security metrics
    source_lines = source.splitlines()
    total_lines = len(source_lines) if len(source_lines) > 0 else 1
    vuln_lines_set = {v.line for v in result.vulnerabilities}
    vuln_lines_count = len(vuln_lines_set)
    clean_lines_count = total_lines - vuln_lines_count
    
    security_score = (clean_lines_count / total_lines) * 100
    risk_index = (vuln_lines_count / total_lines) * 100
    
    author = "Devendra Singh"
    project_title = "Secure Code Analyzer Compiler"
    submission_id = str(uuid.uuid4()).upper()[:16]
    date_str = datetime.now().strftime('%B %d, %Y - %H:%M:%S')

    # ---- COVER PAGE (Turnitin Style) ----
    pdf.set_font("Helvetica", 'B', 24)
    pdf.set_text_color(40, 44, 52)
    pdf.cell(width, 20, "DevCode Security Analysis Report", new_x="LMARGIN", new_y="NEXT", align='C')
    
    pdf.set_font("Helvetica", 'I', 14)
    pdf.set_text_color(100, 100, 100)
    pdf.cell(width, 10, "Static Application Security Testing (SAST)", new_x="LMARGIN", new_y="NEXT", align='C')
    pdf.ln(15)

    # Submission Metadata Table
    pdf.set_font("Helvetica", 'B', 14)
    pdf.set_text_color(40, 44, 52)
    pdf.cell(width, 10, "Submission Details", new_x="LMARGIN", new_y="NEXT", align='L')
    pdf.set_draw_color(200, 200, 200)
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
    pdf.ln(4)

    def meta_row(label, value):
        pdf.set_font("Helvetica", 'B', 11)
        pdf.set_text_color(80, 80, 80)
        pdf.cell(width * 0.4, 8, label, align='L')
        pdf.set_font("Helvetica", '', 11)
        pdf.set_text_color(40, 44, 52)
        pdf.cell(width * 0.6, 8, value, new_x="LMARGIN", new_y="NEXT", align='L')

    meta_row("Submission Author:", author)
    meta_row("Project Title:", project_title)
    meta_row("Submission ID:", submission_id)
    meta_row("Date Generated:", date_str)
    meta_row("Total Lines Scanned:", str(total_lines))
    meta_row("Vulnerable Lines Detected:", str(vuln_lines_count))
    pdf.ln(15)

    # Security Score Block
    if security_score < 70:
        pdf.set_fill_color(255, 230, 230)
        score_color = (180, 0, 0)
    elif security_score < 95:
        pdf.set_fill_color(255, 250, 230)
        score_color = (200, 120, 0)
    else:
        pdf.set_fill_color(230, 255, 230)
        score_color = (0, 120, 0)

    pdf.set_font("Helvetica", 'B', 18)
    pdf.set_text_color(*score_color)
    pdf.cell(width, 20, f"SECURITY SCORE: {security_score:.1f}% CLEAN", fill=True, align='C', new_x="LMARGIN", new_y="NEXT")
    
    pdf.set_font("Helvetica", 'I', 11)
    pdf.set_text_color(100, 100, 100)
    pdf.cell(width, 8, f"Similarity / Risk Index: {risk_index:.1f}% Vulnerable", align='C', new_x="LMARGIN", new_y="NEXT")
    
    if result.syntax_error:
        pdf.set_font('Helvetica', 'B', 12)
        pdf.set_text_color(220, 50, 50)
        pdf.multi_cell(width, 6, f'Syntax Error Prevented Full Scan:\n{result.syntax_error}'.encode('latin-1', 'replace').decode('latin-1'))
        buf = io.BytesIO()
        pdf.output(buf)
        return buf.getvalue()

    # ---- ANNOTATED SOURCE CODE ----
    pdf.add_page()
    pdf.set_font("Helvetica", 'B', 14)
    pdf.set_text_color(40, 44, 52)
    pdf.cell(width, 10, "Annotated Source Code Profiling", new_x="LMARGIN", new_y="NEXT", align='L')
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
    pdf.ln(4)
    
    pdf.set_font("Helvetica", 'I', 9)
    pdf.set_text_color(100, 100, 100)
    pdf.cell(width, 6, "Highlighted lines indicate detected vulnerabilities within the execution flow.", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)

    # Map vulnerabilities by line
    vulns_by_line = {}
    for v in result.vulnerabilities:
        vulns_by_line.setdefault(v.line, []).append(v)

    pdf.set_font("Courier", '', 10)
    for i, line in enumerate(source_lines, 1):
        is_vuln = i in vulns_by_line
        # Safe encode
        safe_line = line.replace('\t', '    ').encode('latin-1', 'replace').decode('latin-1')
        
        num_w = 12
        code_w = width - num_w

        if is_vuln:
            # Highlight red background with red text
            pdf.set_font("Courier", 'B', 10)
            pdf.set_fill_color(255, 230, 230)
            pdf.set_text_color(180, 0, 0)
            pdf.cell(num_w, 6, str(i), fill=True, align='R')
            pdf.cell(code_w, 6, " " + safe_line, fill=True, new_x="LMARGIN", new_y="NEXT")
            
            # Print specific vulnerability tag immediately below
            for v in vulns_by_line[i]:
                pdf.set_font("Helvetica", 'B', 8)
                pdf.set_fill_color(255, 255, 255)
                pdf.set_text_color(220, 50, 50)
                tag = f"        ^-- [!] {v.vuln_type} ({v.severity.value})".encode('latin-1', 'replace').decode('latin-1')
                pdf.cell(width, 5, tag, new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("Courier", '', 10)
        else:
            # Clean grey line
            pdf.set_fill_color(245, 245, 245)
            pdf.set_text_color(140, 140, 140)
            pdf.cell(num_w, 5, str(i), fill=True, align='R')
            pdf.set_text_color(60, 60, 60)
            pdf.cell(code_w, 5, " " + safe_line, fill=True, new_x="LMARGIN", new_y="NEXT")

    # ---- RECOMMENDATIONS APPENDIX ----
    pdf.add_page()
    pdf.set_font("Helvetica", 'B', 14)
    pdf.set_text_color(40, 44, 52)
    pdf.cell(width, 10, "Appendix: Secure Coding Practices & Remediation", new_x="LMARGIN", new_y="NEXT", align='L')
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
    pdf.ln(6)

    if not result.vulnerabilities:
        pdf.set_font("Helvetica", 'I', 11)
        pdf.set_text_color(0, 150, 0)
        pdf.cell(width, 10, "Zero vulnerabilities detected! The code complies with SAST secure coding practices.", new_x="LMARGIN", new_y="NEXT")
    else:
        for i, vuln in enumerate(result.vulnerabilities, 1):
            # Title
            pdf.set_font("Helvetica", 'B', 11)
            pdf.set_text_color(220, 50, 50)
            title = f"#{i} Fix Line {vuln.line}: {vuln.vuln_type}".encode('latin-1', 'replace').decode('latin-1')
            pdf.cell(width, 8, title, new_x="LMARGIN", new_y="NEXT")
            
            # Risk
            pdf.set_font("Helvetica", '', 10)
            pdf.set_text_color(80, 80, 80)
            desc = f"Risk Context: {vuln.description}".encode('latin-1', 'replace').decode('latin-1')
            pdf.multi_cell(width, 5, desc)
            
            # Fix
            pdf.set_font("Helvetica", 'I', 10)
            pdf.set_text_color(0, 120, 0)
            rec = f"Secure Protocol: {vuln.recommendation}".encode('latin-1', 'replace').decode('latin-1')
            pdf.multi_cell(width, 5, rec)
            pdf.ln(6)

    buf = io.BytesIO()
    pdf.output(buf)
    return buf.getvalue()
