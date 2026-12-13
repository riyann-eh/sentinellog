"""Raycast "midnight command center" styling for the SentinelLog dashboard.

Presentation only: injects a CSS theme (from DESIGN.md / tokens.json) and exposes
small HTML + Altair render helpers used by ``dashboard/app.py``. No network calls,
no behaviour changes.

Fonts load via a CSS ``@import`` with full system fallbacks, so the dashboard
still renders offline (the import no-ops and the stack falls back to system-ui /
the platform monospace face).
"""

from __future__ import annotations

import html as _html
from typing import Iterable, Sequence

import altair as alt
import pandas as pd
import streamlit as st

# ---------------------------------------------------------------------------
# Palette (tokens.json) + required severity/status overrides
# ---------------------------------------------------------------------------

CANVAS = "#040506"       # Void Black
CARD = "#07080a"         # Ink
WELL = "#111214"         # Obsidian
BADGE_BG = "#1b1c1e"     # Graphite
BORDER = "#363739"       # hairline
SLATE = "#2f3031"
SMOKE = "#6a6b6c"        # muted text / offline
ASH = "#9c9c9d"          # secondary text
MIST = "#e6e6e6"         # neutral action fill
IRON = "#454647"         # text on Mist
WHITE = "#ffffff"
CORAL = "#ff6363"        # brand accent
EMBER = "#452324"        # destructive surface
INFO = "#56c2ff"
GREEN = "#59d499"

SEVERITY_COLORS = {
    "CRITICAL": "#ff6363",
    "HIGH": "#ff9f43",
    "MEDIUM": "#f5c451",
    "LOW": "#59d499",
}
STATUS_COLORS = {"open": "#ff9f43", "blocked": "#59d499", "closed": "#6a6b6c"}

FONT_UI = ("'Inter', ui-sans-serif, system-ui, -apple-system, 'Segoe UI', "
           "Roboto, sans-serif")
FONT_MONO = ("'Geist Mono', 'JetBrains Mono', ui-monospace, SFMono-Regular, "
             "Menlo, Monaco, Consolas, monospace")

# "keyboard key" elevation — inset highlight + hairline ring + inset bottom.
KEY_SHADOW = ("rgba(255,255,255,0.05) 0px 1px 0px 0px inset,"
              "rgba(255,255,255,0.12) 0px 0px 0px 1px,"
              "rgba(0,0,0,0.30) 0px -1px 0px 0px inset")


# ---------------------------------------------------------------------------
# CSS
# ---------------------------------------------------------------------------

def _css() -> str:
    return f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap');

:root {{
  --sl-canvas:{CANVAS}; --sl-card:{CARD}; --sl-well:{WELL}; --sl-badge:{BADGE_BG};
  --sl-border:{BORDER}; --sl-slate:{SLATE}; --sl-smoke:{SMOKE}; --sl-ash:{ASH};
  --sl-mist:{MIST}; --sl-iron:{IRON}; --sl-white:{WHITE};
  --sl-coral:{CORAL}; --sl-ember:{EMBER}; --sl-green:{GREEN}; --sl-info:{INFO};
  --sl-key:{KEY_SHADOW};
}}

/* ---- kill default Streamlit chrome -------------------------------------- */
#MainMenu, footer, [data-testid="stStatusWidget"] {{ display:none !important; }}
header[data-testid="stHeader"] {{ background:transparent !important; height:0 !important; }}
[data-testid="stToolbar"] {{ right:8px; }}
[data-testid="stDecoration"] {{ display:none !important; }}

/* ---- canvas + base type ------------------------------------------------- */
html, body, .stApp, [data-testid="stApp"], [data-testid="stMain"] {{
  background:{CANVAS} !important; }}
.stApp, .stApp p, .stApp span, .stApp label, .stApp li, .stApp div {{
  font-family:{FONT_UI}; color:{MIST}; }}
[data-testid="stMainBlockContainer"], .block-container {{
  padding:1.25rem 2.25rem 4rem !important; max-width:1320px !important; }}
[data-testid="stVerticalBlock"] {{ gap:0.75rem; }}
[data-testid="stHorizontalBlock"] {{ gap:0.9rem; }}

h1, h2, h3, h4 {{ font-family:{FONT_UI} !important; color:{WHITE} !important;
  font-weight:600 !important; letter-spacing:0.2px; }}
h1 {{ font-size:30px !important; }}
h2 {{ font-size:22px !important; }}
h3 {{ font-size:18px !important; }}
.stApp a {{ color:{ASH}; text-decoration:none; }}
.stApp a:hover {{ color:{WHITE}; }}
hr {{ border-color:{BORDER} !important; margin:0.6rem 0 1rem; }}
code, kbd, pre, pre code {{ font-family:{FONT_MONO} !important; }}
[data-testid="stCaptionContainer"], .stCaption {{
  color:{SMOKE} !important; font-family:{FONT_MONO} !important;
  font-size:12px !important; letter-spacing:0.3px; }}

/* nice dark scrollbars */
::-webkit-scrollbar {{ width:10px; height:10px; }}
::-webkit-scrollbar-track {{ background:{CANVAS}; }}
::-webkit-scrollbar-thumb {{ background:{SLATE}; border-radius:8px;
  border:2px solid {CANVAS}; }}
::-webkit-scrollbar-thumb:hover {{ background:{SMOKE}; }}

/* ---- command-bar header ------------------------------------------------- */
.sl-topbar {{ display:flex; align-items:center; justify-content:space-between;
  gap:16px; padding:10px 16px; margin:0 0 20px; background:{CARD};
  border:1px solid {BORDER}; border-radius:12px; box-shadow:var(--sl-key); }}
.sl-brand {{ display:flex; align-items:center; gap:10px; }}
.sl-diamond {{ width:16px; height:16px; background:{CORAL}; border-radius:3px;
  transform:rotate(45deg); box-shadow:0 0 14px 1px rgba(255,99,99,0.55); }}
.sl-brand .wm {{ color:{WHITE}; font-weight:600; font-size:15px; letter-spacing:0.2px; }}
.sl-brand .wm .dim {{ color:{SMOKE}; font-weight:500; }}
.sl-topmeta {{ display:flex; align-items:center; gap:18px;
  font-family:{FONT_MONO}; font-size:12px; color:{SMOKE}; }}
.sl-topmeta b {{ color:{MIST}; font-weight:500; }}

.sl-page-eyebrow {{ color:{SMOKE}; font-family:{FONT_MONO}; font-size:11px;
  text-transform:uppercase; letter-spacing:0.9px; margin:0 0 2px; }}

/* ---- sidebar ------------------------------------------------------------ */
[data-testid="stSidebar"] {{ background:{CARD}; border-right:1px solid {BORDER}; }}
[data-testid="stSidebar"] [data-testid="stSidebarUserContent"] {{ padding-top:1.1rem; }}
[data-testid="stSidebar"] h1 {{ font-size:16px !important; }}
.sl-side-logo {{ display:flex; align-items:center; gap:9px; padding:2px 4px 14px; }}
.sl-side-logo .wm {{ color:{WHITE}; font-weight:600; font-size:15px; }}

/* sidebar radio -> nav list */
[data-testid="stSidebar"] [data-testid="stRadio"] > label {{
  color:{SMOKE} !important; font-family:{FONT_MONO}; font-size:11px !important;
  text-transform:uppercase; letter-spacing:0.9px; }}
[data-testid="stSidebar"] [role="radiogroup"] {{ gap:3px; margin-top:6px; }}
[data-testid="stSidebar"] [role="radiogroup"] label {{
  width:100%; padding:7px 12px; border-radius:8px; margin:0; cursor:pointer;
  border:1px solid transparent; transition:background .12s, color .12s; }}
[data-testid="stSidebar"] [role="radiogroup"] label:hover {{ background:{WELL}; }}
[data-testid="stSidebar"] [role="radiogroup"] label > div:first-child {{
  display:none !important; }}  /* hide the radio dot */
[data-testid="stSidebar"] [role="radiogroup"] label div[data-testid="stMarkdownContainer"] p,
[data-testid="stSidebar"] [role="radiogroup"] label p {{
  font-size:14px !important; font-weight:500 !important; color:{ASH} !important; }}
[data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) {{
  background:{WELL}; border-color:{BORDER}; }}
[data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) p {{
  color:{WHITE} !important; }}

/* ---- inputs / selects / number ----------------------------------------- */
.stTextInput div[data-baseweb="input"],
.stTextInput div[data-baseweb="base-input"],
.stNumberInput div[data-baseweb="input"],
.stSelectbox div[data-baseweb="select"] > div,
[data-baseweb="select"] > div {{
  background:{WELL} !important; border:1px solid {BORDER} !important;
  border-radius:8px !important; box-shadow:none !important; }}
.stTextInput input, .stNumberInput input, [data-baseweb="input"] input {{
  color:{WHITE} !important; background:transparent !important;
  font-family:{FONT_UI} !important; font-size:14px !important; }}
.stTextInput input::placeholder {{ color:{SMOKE} !important; }}
[data-baseweb="select"] * {{ color:{MIST} !important; }}
[data-baseweb="input"]:focus-within, [data-baseweb="select"] > div:focus-within {{
  border-color:{SLATE} !important; }}
.stTextInput label, .stSelectbox label, .stNumberInput label,
[data-testid="stWidgetLabel"] p {{
  color:{ASH} !important; font-size:13px !important; font-weight:500 !important; }}
[data-testid="stNumberInputStepUp"], [data-testid="stNumberInputStepDown"] {{
  background:{WELL} !important; border-color:{BORDER} !important; color:{ASH} !important; }}

/* ---- buttons: neutral Mist fill ----------------------------------------- */
.stButton > button, .stFormSubmitButton > button,
[data-testid="stBaseButton-secondary"], [data-testid="stBaseButton-primary"] {{
  background:{MIST} !important; color:{IRON} !important;
  border:1px solid {MIST} !important; border-radius:8px !important;
  font-family:{FONT_UI} !important; font-weight:500 !important; font-size:14px !important;
  padding:8px 14px !important; box-shadow:none !important; transition:background .12s ease; }}
.stButton > button *, .stFormSubmitButton > button * {{ color:{IRON} !important;
  font-weight:500 !important; }}
.stButton > button:hover {{ background:{WHITE} !important; border-color:{WHITE} !important; }}
.stButton > button:focus, .stButton > button:active {{
  box-shadow:none !important; outline:none !important; color:{IRON} !important; }}

/* destructive "Block attacker" (keyed with key='block-<id>') */
div[class*="st-key-block-"] button {{
  background:{EMBER} !important; border:1px solid {CORAL} !important; }}
div[class*="st-key-block-"] button * {{ color:{CORAL} !important; }}
div[class*="st-key-block-"] button:hover {{ background:#5a2d2f !important;
  border-color:{CORAL} !important; }}

/* ---- alerts ------------------------------------------------------------- */
[data-testid="stAlert"], [data-testid="stAlertContainer"] {{
  background:{WELL} !important; border:1px solid {BORDER} !important;
  border-radius:12px !important; color:{MIST} !important; }}
[data-testid="stAlert"] * {{ font-family:{FONT_UI} !important; color:{MIST} !important; }}

/* ---- key-shadow cards --------------------------------------------------- */
.sl-card {{ background:{CARD}; border-radius:16px; padding:24px;
  box-shadow:var(--sl-key); margin-bottom:16px; }}
.sl-card h4 {{ margin:0 0 10px; }}

.sl-metric {{ background:{CARD}; border-radius:16px; padding:20px 22px;
  box-shadow:var(--sl-key); min-height:112px; display:flex; flex-direction:column;
  justify-content:space-between; }}
.sl-metric .lbl {{ color:{SMOKE}; font-family:{FONT_MONO}; font-size:11px;
  font-weight:500; text-transform:uppercase; letter-spacing:0.9px; }}
.sl-metric .val {{ color:{WHITE}; font-size:42px; font-weight:600;
  font-family:{FONT_MONO}; line-height:1; margin-top:12px; }}

/* ---- badges / pills / dots --------------------------------------------- */
.sl-badge {{ display:inline-block; border-radius:6px; padding:2px 9px;
  font-family:{FONT_MONO}; font-size:12px; font-weight:500; white-space:nowrap;
  line-height:1.5; }}
.sl-pill {{ display:inline-flex; align-items:center; border-radius:9999px;
  padding:4px 12px; margin:0 6px 6px 0; background:{WELL}; border:1px solid {BORDER};
  color:{ASH}; font-family:{FONT_MONO}; font-size:12px; }}
.sl-pill.stage {{ color:{MIST}; }}
.sl-score {{ font-family:{FONT_MONO}; font-weight:600; line-height:1; }}
.sl-dot {{ display:inline-block; width:8px; height:8px; border-radius:9999px;
  margin-right:7px; vertical-align:middle; }}
.sl-eyebrow {{ color:{SMOKE}; font-family:{FONT_MONO}; font-size:11px;
  text-transform:uppercase; letter-spacing:0.9px; margin-bottom:6px; }}

/* ---- list rows (newest incidents) -------------------------------------- */
.sl-list-row {{ display:flex; align-items:center; gap:14px; padding:10px 4px;
  border-bottom:1px solid rgba(54,55,57,0.5); }}
.sl-list-row:last-child {{ border-bottom:none; }}
.sl-list-row .t {{ color:{WHITE}; font-weight:500; font-size:14px; }}
.sl-list-row .m {{ color:{SMOKE}; font-family:{FONT_MONO}; font-size:12px; }}

/* ---- connection panel (sidebar) ---------------------------------------- */
.sl-conn {{ background:{WELL}; border:1px solid {BORDER}; border-radius:12px;
  padding:12px 14px; margin:6px 0 10px; }}
.sl-conn .row {{ display:flex; align-items:center; gap:8px; margin-bottom:8px; }}
.sl-conn .row:last-child {{ margin-bottom:0; }}
.sl-conn .k {{ color:{SMOKE}; font-family:{FONT_MONO}; font-size:11px;
  text-transform:uppercase; letter-spacing:0.6px; }}
.sl-conn .v {{ color:{MIST}; font-family:{FONT_MONO}; font-size:13px;
  margin-left:auto; }}
.sl-conn .hd {{ color:{WHITE}; font-weight:600; font-size:13px; }}

/* ---- mono data tables --------------------------------------------------- */
.sl-table-wrap {{ border:1px solid {BORDER}; border-radius:12px; overflow:auto;
  max-height:640px; margin-bottom:12px; box-shadow:var(--sl-key); }}
table.sl-table {{ width:100%; border-collapse:collapse; font-family:{FONT_MONO};
  font-size:12px; }}
table.sl-table thead th {{ position:sticky; top:0; background:{WELL};
  color:{ASH}; text-align:left; font-weight:500; text-transform:uppercase;
  letter-spacing:0.5px; font-size:11px; padding:9px 12px;
  border-bottom:1px solid {BORDER}; white-space:nowrap; z-index:1; }}
table.sl-table tbody td {{ color:{MIST}; padding:6px 12px;
  border-bottom:1px solid rgba(54,55,57,0.45); max-width:440px;
  overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }}
table.sl-table tbody tr:hover td {{ background:rgba(17,18,20,0.7); }}
table.sl-table tbody tr:last-child td {{ border-bottom:none; }}

/* ---- charts ------------------------------------------------------------- */
[data-testid="stVegaLiteChart"], [data-testid="stAltairChart"] {{
  background:{CARD}; border:1px solid {BORDER}; border-radius:16px;
  padding:14px; box-shadow:var(--sl-key); }}
</style>
"""


def inject() -> None:
    """Inject the theme CSS. Call once, right after ``st.set_page_config``."""
    st.markdown(_css(), unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Small HTML helpers
# ---------------------------------------------------------------------------

def _esc(v: object) -> str:
    return _html.escape("" if v is None else str(v))


def band(sev: int) -> str:
    if sev >= 90:
        return "CRITICAL"
    if sev >= 70:
        return "HIGH"
    if sev >= 40:
        return "MEDIUM"
    return "LOW"


def sev_badge(sev: int) -> str:
    b = band(sev)
    c = SEVERITY_COLORS[b]
    return (f"<span class='sl-badge' style='background:{c}26;color:{c};"
            f"border:1px solid {c}40'>{b} {sev}</span>")


def sev_label(b: str) -> str:
    c = SEVERITY_COLORS.get(b, SMOKE)
    return (f"<span class='sl-badge' style='background:{c}26;color:{c};"
            f"border:1px solid {c}40'>{_esc(b)}</span>")


def score_number(sev: int) -> str:
    b = band(sev)
    c = SEVERITY_COLORS[b]
    return (f"<span class='sl-score' style='color:{c};font-size:42px'>{sev}</span>"
            f"<span class='sl-eyebrow' style='display:inline;margin-left:8px'>/100 · {b}</span>")


def status_pill(status: str) -> str:
    c = STATUS_COLORS.get(str(status).lower(), SMOKE)
    return (f"<span class='sl-badge' style='background:{c}26;color:{c};"
            f"border:1px solid {c}40'>{_esc(status)}</span>")


def host_status(online: bool) -> str:
    c = GREEN if online else SMOKE
    label = "online" if online else "offline"
    return (f"<span><span class='sl-dot' style='background:{c}'></span>"
            f"<span style='color:{c};font-family:{FONT_MONO};font-size:12px'>{label}</span></span>")


def pills(items: Iterable[str], stage: bool = False) -> str:
    cls = "sl-pill stage" if stage else "sl-pill"
    inner = "".join(f"<span class='{cls}'>{_esc(x)}</span>" for x in items)
    return f"<div style='margin:4px 0 10px'>{inner or '<span class=sl-pill>—</span>'}</div>"


# ---------------------------------------------------------------------------
# Layout blocks
# ---------------------------------------------------------------------------

def topbar(meta: dict | None = None) -> None:
    """Raycast-style command bar across the top of the main area."""
    right = ""
    if meta:
        right = (
            f"<div class='sl-topmeta'>"
            f"<span>events <b>{_esc(meta.get('events', '—'))}</b></span>"
            f"<span>incidents <b>{_esc(meta.get('incidents', '—'))}</b></span>"
            f"<span>hosts <b>{_esc(meta.get('hosts', '—'))}</b></span>"
            f"<span>response <b style='color:{CORAL if meta.get('mode')=='LIVE' else ASH}'>"
            f"{_esc(meta.get('mode', '—'))}</b></span>"
            f"</div>"
        )
    st.markdown(
        f"<div class='sl-topbar'><div class='sl-brand'>"
        f"<span class='sl-diamond'></span>"
        f"<span class='wm'>Sentinel<span class='dim'>Log</span></span>"
        f"</div>{right}</div>",
        unsafe_allow_html=True,
    )


def sidebar_logo() -> None:
    st.sidebar.markdown(
        "<div class='sl-side-logo'><span class='sl-diamond'></span>"
        "<span class='wm'>SentinelLog</span></div>",
        unsafe_allow_html=True,
    )


def conn_panel(connected: bool, health: dict | None, mode: str = "", error: str = "") -> None:
    if connected and health:
        html = (
            "<div class='sl-conn'>"
            f"<div class='row'><span class='sl-dot' style='background:{GREEN}'></span>"
            f"<span class='hd'>Connected</span></div>"
            f"<div class='row'><span class='k'>events</span><span class='v'>{_esc(health['events'])}</span></div>"
            f"<div class='row'><span class='k'>incidents</span><span class='v'>{_esc(health['incidents'])}</span></div>"
            f"<div class='row'><span class='k'>hosts</span><span class='v'>{_esc(health['hosts'])}</span></div>"
            f"<div class='row'><span class='k'>response</span>"
            f"<span class='v' style='color:{CORAL if mode=='LIVE' else ASH}'>{_esc(mode)}</span></div>"
            "</div>"
        )
    else:
        html = (
            "<div class='sl-conn'>"
            f"<div class='row'><span class='sl-dot' style='background:{CORAL}'></span>"
            f"<span class='hd'>Disconnected</span></div>"
            f"<div class='row'><span class='k' style='font-family:{FONT_UI};text-transform:none'>"
            f"{_esc(error) or 'Cannot reach server.'}</span></div>"
            "</div>"
        )
    st.sidebar.markdown(html, unsafe_allow_html=True)


def card(html_inner: str) -> None:
    st.markdown(f"<div class='sl-card'>{html_inner}</div>", unsafe_allow_html=True)


def metric_card(label: str, value: object, accent: str | None = None) -> str:
    style = f"color:{accent}" if accent else ""
    return (f"<div class='sl-metric'><div class='lbl'>{_esc(label)}</div>"
            f"<div class='val' style='{style}'>{_esc(value)}</div></div>")


def mono_table(df: pd.DataFrame) -> str:
    cols = list(df.columns)
    head = "".join(f"<th>{_esc(c)}</th>" for c in cols)
    body = []
    for _, row in df.iterrows():
        tds = "".join(f"<td title='{_esc(v)}'>{_esc(v)}</td>" for v in row)
        body.append(f"<tr>{tds}</tr>")
    return (f"<div class='sl-table-wrap'><table class='sl-table'>"
            f"<thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table></div>")


def html_table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    head = "".join(f"<th>{h}</th>" for h in headers)
    body = []
    for r in rows:
        body.append("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>")
    return (f"<div class='sl-table-wrap'><table class='sl-table'>"
            f"<thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table></div>")


# ---------------------------------------------------------------------------
# Charts
# ---------------------------------------------------------------------------

def _dark(chart: alt.Chart) -> alt.Chart:
    return (chart
            .configure_view(strokeWidth=0, fill=CARD)
            .configure_axis(labelColor=ASH, titleColor=ASH, gridColor="#17181a",
                            domainColor=BORDER, tickColor=BORDER,
                            labelFont="JetBrains Mono, monospace", labelFontSize=11)
            .configure(background=CARD))


def severity_chart(counts: dict[str, int]) -> alt.Chart:
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    data = pd.DataFrame({"band": order, "count": [counts.get(b, 0) for b in order]})
    chart = (alt.Chart(data)
             .mark_bar(size=40, cornerRadiusEnd=5)
             .encode(
                 x=alt.X("band:N", sort=order, title=None, axis=alt.Axis(labelAngle=0)),
                 y=alt.Y("count:Q", title=None),
                 color=alt.Color("band:N", sort=order, legend=None,
                                 scale=alt.Scale(domain=order,
                                                 range=[SEVERITY_COLORS[b] for b in order])),
             )
             .properties(height=230))
    return _dark(chart)


def event_type_chart(series: pd.Series) -> alt.Chart:
    data = series.rename_axis("event_type").reset_index(name="count")
    chart = (alt.Chart(data)
             .mark_bar(size=16, cornerRadiusEnd=4, color=ASH)
             .encode(
                 x=alt.X("count:Q", title=None),
                 y=alt.Y("event_type:N", sort="-x", title=None),
             )
             .properties(height=max(140, 28 * len(data))))
    return _dark(chart)
