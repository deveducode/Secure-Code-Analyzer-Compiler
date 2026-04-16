"""
DevCode -- VS Code Styled Secure Code Analyzer
==============================================
"""

import ast
import json
import streamlit as st
from streamlit_ace import st_ace

from lexer import Lexer
from security_analyzer import analyze_security
from report_generator import generate_pdf_report

st.set_page_config(
    page_title="DEVCODE",
    page_icon="💻",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom CSS for VS Code One Dark Pro Theme Layout & Clickable Navigation
st.markdown("""
<style>
    /* Base resets */
    [data-testid="stAppViewContainer"] { background-color: #282c34; color: #abb2bf; }
    header[data-testid="stHeader"] { display: none; }
    .block-container {
        padding-top: 1rem !important;
        padding-bottom: 3rem !important;
        padding-left: 2rem !important;
        padding-right: 2rem !important;
        max-width: 100%;
    }
    
    /* Sidebar Styling */
    [data-testid="stSidebar"] { background-color: #21252b !important; border-right: 1px solid #181a1f !important; }
    
    /* DevCode Branding */
    .brand-title {
        font-family: 'Segoe UI', sans-serif;
        font-size: 2rem;
        font-weight: 900;
        color: #61afef;
        text-align: center;
        margin-top: 10px;
        margin-bottom: 10px;
        letter-spacing: 2px;
    }
    
    /* Turn Streamlit radio buttons into true VS Code Side Menus */
    div.row-widget.stRadio > div { flex-direction: column; gap: 5px; }
    div.row-widget.stRadio > div > label {
        padding: 10px 15px !important;
        background-color: transparent;
        border-radius: 6px;
        cursor: pointer;
        transition: 0.2s;
    }
    div.row-widget.stRadio > div > label:hover { background-color: #2c313a !important; }
    div[role="radiogroup"] > label > div:first-child { display: none; } /* Hide the radio circles */
    div[role="radiogroup"] > label p { font-weight: 600 !important; font-size: 1rem !important; }
    
    /* Streamlit Tabs to look like VS Code Panel */
    .stTabs [data-baseweb="tab-list"] { background-color: #1e2227; border-bottom: 1px solid #181a1f; gap: 15px; }
    .stTabs [data-baseweb="tab"] {
        color: #5c6370; text-transform: uppercase; font-family: 'Segoe UI', sans-serif;
        font-size: 0.8rem; font-weight: 600; background-color: transparent !important; border:none; border-bottom: 1px solid transparent; padding: 10px 10px 5px 10px; 
    }
    .stTabs [aria-selected="true"] { color: #e06c75 !important; border-bottom: 2px solid #e06c75 !important; }
    .stTabs [data-baseweb="tab-panel"] {
        background-color: #1e2227; margin: 0; padding: 10px; border: 1px solid #181a1f; border-top: none;
        height: 250px; overflow-y: auto;
    }

    /* Explorer styling */
    .explorer-project { font-family: 'Segoe UI', sans-serif; font-size: 0.85rem; font-weight: 700; color: #abb2bf; margin-top:15px; margin-bottom: 10px; }
    .explorer-item { font-family: Consolas, monospace; font-size: 0.85rem; color: #abb2bf; padding: 5px 15px; cursor: pointer; border-radius:4px; }
    .explorer-item:hover { background-color: #2c313a; }
    
    /* Problems Table */
    .problems-table { width: 100%; border-collapse: collapse; font-family: Consolas, monospace; font-size: 0.85rem; }
    .problems-table th { text-align: left; padding: 8px 15px; color: #5c6370; border-bottom: 1px solid #333842; }
    .problems-table td { padding: 8px 15px; border-bottom: 1px dashed #333842; vertical-align: top; }
    
    .sev-HIGH { color: #e06c75; font-weight: bold; }
    .sev-MEDIUM { color: #e5c07b; font-weight: bold; }
    .sev-LOW { color: #98c379; font-weight: bold; }
    
    /* Top Tabs */
    .top-tabs { display: flex; background-color: #21252b; border-bottom: 1px solid #181a1f; padding-left: 10px; margin-bottom:10px; }
    .main-tab { background-color: #282c34; color: #abb2bf; padding: 6px 20px; font-family: Consolas, monospace; font-size: 0.85rem; border-top: 2px solid #61afef; border-right: 1px solid #181a1f; margin-top:6px; }
    
    /* Status Bar */
    .status-bar { position: fixed; bottom: 0; left: 0; right: 0; height: 22px; background-color: #007acc; color: white; z-index: 9999; display: flex; justify-content: space-between; align-items: center; padding: 0 15px; font-family: 'Segoe UI', sans-serif; font-size: 0.75rem; }
    
    /* Hide some default paddings */
    div.element-container > div { outline: none; }
</style>
""", unsafe_allow_html=True)


# -- Default Code --
SAMPLE_CODE = '''\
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

if 'source_code' not in st.session_state:
    st.session_state.source_code = SAMPLE_CODE

# -- Sidebar: DEVCODE Navigation --
with st.sidebar:
    st.markdown('<div class="brand-title">DEVCODE</div>', unsafe_allow_html=True)
    
    nav = st.radio(
        "Activity Menu", 
        ["📂 Explorer", "🛡️ Security Analysis", "🌳 AST Visualizer", "⚙️ Settings"],
        label_visibility="collapsed"
    )
    
    st.markdown("<hr style='border-color: #333; margin:10px 0;'>", unsafe_allow_html=True)
    
    if nav == "📂 Explorer":
        st.markdown('<div class="explorer-project">▼ SECURE-COMPILER</div>', unsafe_allow_html=True)
        st.markdown('<div class="explorer-item"><span style="color:#e5c07b">🐍</span> ast_visitor.py</div>', unsafe_allow_html=True)
        st.markdown('<div class="explorer-item"><span style="color:#e5c07b">🐍</span> lexer.py</div>', unsafe_allow_html=True)
        st.markdown('<div class="explorer-item"><span style="color:#e5c07b">🐍</span> main.py</div>', unsafe_allow_html=True)
        st.markdown('<div class="explorer-item" style="background:#323842; color:#61afef"><span style="color:#e5c07b">🐍</span> app.py</div>', unsafe_allow_html=True)
        st.markdown('<div class="explorer-item"><span style="color:#e5c07b">🐍</span> report_generator.py</div>', unsafe_allow_html=True)
    
    elif nav == "🌳 AST Visualizer":
        st.markdown("### 🌳 Node Inspector")
        st.caption("Expand the nested `<details>` objects in the main screen to navigate the Active File's tree hierarchy.")
        
    elif nav == "⚙️ Settings":
        st.markdown("### ⚙️ Preferences")
        st.selectbox("Theme", ["One Dark Pro", "Monokai", "GitHub Dark"])
        st.checkbox("Enable Live Checking", value=True)
        st.selectbox("Runtime", ["Python 3.10"])


# -- Main Area Frame --
st.markdown("""
<div class="top-tabs">
    <div class="main-tab" style="color:#abb2bf"><span style="color:#e5c07b">🐍</span> app.py &nbsp;&times;</div>
</div>
""", unsafe_allow_html=True)


col1, col2 = st.columns([8, 2])
with col2:
    dl_placeholder = st.empty()


# -- Editor Component with Live Updating --
new_code = st_ace(
    value=st.session_state.source_code,
    language="python",
    theme="tomorrow_night", 
    height=400 if nav != "🌳 AST Visualizer" else 300,
    font_size=14,
    show_gutter=True,
    wrap=True,
    auto_update=True,  # LIVE CHECKING AS I TYPE
    key="editor"
)
st.session_state.source_code = new_code

# Perform Security Compilation Pipeline automatically every frame
res = analyze_security(new_code)


# -- Render PDF Turnitin Hook if Valid --
if res:
    try:
        pdf_bytes = generate_pdf_report(res, new_code)
        dl_placeholder.download_button(
            label="📥 DevCode Report PDF",
            data=pdf_bytes,
            file_name="DevCode_Security_Report.pdf",
            mime="application/pdf",
            use_container_width=True
        )
    except Exception as e:
        dl_placeholder.error("PDF engine error.")


if nav == "🌳 AST Visualizer":
    st.markdown("### 🌳 Collapsible Abstract Syntax Tree (AST Phase)")
    if res and res.ast_tree:
        def build_ast_html(node):
            if isinstance(node, ast.AST):
                node_name = type(node).__name__
                html = f"<details open><summary style='color:#61afef; cursor:pointer; font-family:Consolas,monospace; font-weight:bold;'>{node_name}</summary><div style='padding-left:20px; border-left:1px solid #333; margin-left:8px; padding-top:2px; padding-bottom:5px;'>"
                for field, value in ast.iter_fields(node):
                    if isinstance(value, list) and value:
                        html += f"<details open><summary style='color:#e5c07b; cursor:pointer; font-family:Consolas,monospace;'>{field} [List]</summary><div style='padding-left:20px; border-left:1px dashed #333; margin-left:8px;'>"
                        for item in value:
                            html += build_ast_html(item)
                        html += "</div></details>"
                    elif isinstance(value, ast.AST):
                        html += f"<details open><summary style='color:#e5c07b; cursor:pointer; font-family:Consolas,monospace;'>{field}</summary><div style='padding-left:20px; border-left:1px dashed #333; margin-left:8px;'>"
                        html += build_ast_html(value)
                        html += "</div></details>"
                    else:
                        html += f"<div style='color:#abb2bf; font-family:Consolas,monospace; padding-top:2px;'>{field}: <span style='color:#98c379;'>{repr(value)}</span></div>"
                html += "</div></details>"
                return html
            else:
                return f"<div style='color:#abb2bf; font-family:Consolas,monospace;'>{repr(node)}</div>"

        # Render HTML tree structure
        ast_html = f"<div style='background:#1e2227; padding:15px; border:1px solid #181a1f; overflow-y:auto; max-height:400px;'>{build_ast_html(res.ast_tree)}</div>"
        st.markdown(ast_html, unsafe_allow_html=True)
    else:
        st.info("Invalid syntax, unable to generate AST.")

else:
    # Render Bottom IDE Panel (Problems, Terminal, Security Score)
    t1, t2, t3 = st.tabs(["PROBLEMS", "🖥️ TERMINAL (Tokens)", "OUTPUT"])
    
    # ── PROBLEMS TAB (Security Phase) ──
    with t1:
        if res.syntax_error:
            st.markdown(f"<div style='color:#e06c75; font-family:Consolas,monospace; padding:10px;'>Syntax Error: {res.syntax_error}<br>Waiting for valid syntax execution...</div>", unsafe_allow_html=True)
        else:
            rows_html = ""
            for vuln in res.vulnerabilities:
                icon = "🔴" if vuln.severity.value == "HIGH" else ("🟡" if vuln.severity.value == "MEDIUM" else "🟢")
                rows_html += f"""
                <tr>
                    <td class="sev-{vuln.severity.value}">{icon} {vuln.severity.value}</td>
                    <td>{vuln.line}</td>
                    <td>
                        <span style="color:#abb2bf;">{vuln.vuln_type}</span><br>
                        <span style="color:#98c379; font-size:0.8rem; font-style:italic;">💡 {vuln.recommendation}</span>
                    </td>
                </tr>
                """
            
            if not rows_html:
                rows_html = "<tr><td colspan='3' style='text-align:center; padding: 20px; color:#98c379; font-family:Segoe UI, sans-serif;'>✅ No vulnerabilities found. Your code is secure!</td></tr>"
            
            # Security Score Formula
            total = len(new_code.splitlines()) or 1
            v_lines = len({v.line for v in res.vulnerabilities})
            score = ((total - v_lines) / total) * 100
            
            color = "#98c379" if score > 90 else ("#e5c07b" if score > 70 else "#e06c75")
            
            st.markdown(f"""
            <div style="font-family:'Segoe UI', sans-serif; display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
                <h4 style="color:#abb2bf; margin:0;">Security Panel</h4>
                <div style="color:{color}; font-weight:bold; font-size:1.1rem; border:1px solid #333842; padding:2px 10px; border-radius:4px;">Security Score: {score:.1f}%</div>
            </div>
            <table class="problems-table">
                <thead><tr><th width="15%">Severity</th><th width="8%">Line</th><th>Issue & Recommendation</th></tr></thead>
                <tbody>{rows_html}</tbody>
            </table>
            """, unsafe_allow_html=True)
    
    # ── TERMINAL TAB (Lexical Phase) ──
    with t2:
        st.markdown("<div style='font-family:Consolas,monospace; font-size:0.85rem; line-height:1.5;'>", unsafe_allow_html=True)
        try:
            lexer = Lexer(new_code)
            tokens = lexer.tokenize()
            term_html = "<span style='color:#5c6370;'>$ devcode run-lexer app.py (Live Token Stream)</span><br><br>"
            
            if tokens:
                for t in tokens:
                    c = "#ff79c6" if t.type == "KEYWORD" else ("#a5d6a7" if t.type == "STRING" else ("#82aaff" if t.type == "IDENTIFIER" else ("#e5c07b" if "OPERATOR" in t.type else "#abb2bf")))
                    term_html += f"<span style='color:#5c6370;'>[{t.line:02d}:{t.column:02d}]</span> &nbsp; <span style='color:{c}; font-weight:bold; width:100px; display:inline-block;'>{t.type}</span> &nbsp; <span style='color:#abb2bf;'>{repr(t.value)}</span><br>"
                term_html += "<br><span style='color:#98c379'>[SUCCESS] Token stream synchronized.</span>"
            else:
                term_html += "<span style='color:#5c6370;'>Empty script...</span>"
                
            st.markdown(term_html, unsafe_allow_html=True)
        except Exception as e:
            st.markdown(f"<span style='color:#e06c75'>Lexer Error: {e}</span>", unsafe_allow_html=True)
        st.markdown("</div>", unsafe_allow_html=True)

    with t3:
        st.code("Compiler Ready.\nConnected to Language Server.", language="text")

# -- Status Bar --
vuln_count = res.total if res else 0
status_html = f"""
<div class="status-bar">
    <div style="display:flex; gap: 15px;">
        <span>🔧 DEVCODE v1.0</span>
        <span title="{vuln_count} Issues">❌ {vuln_count} Problems</span>
        <span>⚠️ 0 Warnings</span>
        <span style="color:#fff; font-weight:bold;">🛡️ Live Checking: Active</span>
    </div>
    <div style="display:flex; gap: 15px;">
        <span>Spaces: 4</span>
        <span>UTF-8</span>
        <span>CRLF</span>
        <span>Python 3.10</span>
    </div>
</div>
"""
st.markdown(status_html, unsafe_allow_html=True)
