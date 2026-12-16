from __future__ import annotations

import html
import json

from backendsentinel.models import ScanResult


def render_html_report(result: ScanResult) -> str:
    arch = result.architecture
    findings_json = json.dumps([f.model_dump(mode="json") for f in result.findings])
    routes_json = json.dumps([r.model_dump(mode="json") for r in arch.routes])
    meta = {
        "root": arch.root,
        "languages": arch.languages,
        "frameworks": arch.frameworks,
        "finding_count": len(result.findings),
        "route_count": len(arch.routes),
        "scan_mode": result.scan_mode,
    }
    meta_json = json.dumps(meta)
    inv = html.escape(result.ai_investigation or "")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>BackendSentinel report</title>
  <style>
    :root {{
      --bg: #0f1419;
      --panel: #1a2332;
      --text: #e7ecf3;
      --muted: #8b9bb4;
      --critical: #ff6b6b;
      --high: #ffa94d;
      --medium: #ffd43b;
      --low: #74c0fc;
      --accent: #5c7cfa;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    header {{
      padding: 1.5rem 2rem;
      border-bottom: 1px solid #2a3548;
      background: linear-gradient(135deg, #1a2332 0%, #121820 100%);
    }}
    header h1 {{ margin: 0 0 0.25rem; font-size: 1.5rem; }}
    header p {{ margin: 0; color: var(--muted); }}
    main {{ padding: 1.5rem 2rem 3rem; max-width: 1100px; margin: 0 auto; }}
    .stats {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
      gap: 1rem;
      margin-bottom: 1.5rem;
    }}
    .stat {{
      background: var(--panel);
      border-radius: 10px;
      padding: 1rem;
      border: 1px solid #2a3548;
    }}
    .stat strong {{ display: block; font-size: 1.75rem; }}
    .stat span {{ color: var(--muted); font-size: 0.85rem; }}
    .finding {{
      background: var(--panel);
      border-radius: 10px;
      padding: 1rem 1.25rem;
      margin-bottom: 0.75rem;
      border-left: 4px solid var(--medium);
    }}
    .finding.critical {{ border-left-color: var(--critical); }}
    .finding.high {{ border-left-color: var(--high); }}
    .finding.medium {{ border-left-color: var(--medium); }}
    .finding.low {{ border-left-color: var(--low); }}
    .finding h3 {{ margin: 0 0 0.5rem; font-size: 1rem; }}
    .badge {{
      display: inline-block;
      font-size: 0.7rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      padding: 0.15rem 0.45rem;
      border-radius: 4px;
      background: #2a3548;
      color: var(--muted);
      margin-right: 0.35rem;
    }}
    pre.loc {{ margin: 0.5rem 0 0; font-size: 0.8rem; color: var(--muted); }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
    th, td {{ text-align: left; padding: 0.5rem; border-bottom: 1px solid #2a3548; }}
    th {{ color: var(--muted); font-weight: 500; }}
    section {{ margin-top: 2rem; }}
    .inv {{ white-space: pre-wrap; background: var(--panel); padding: 1rem; border-radius: 8px; }}
  </style>
</head>
<body>
  <header>
    <h1>BackendSentinel</h1>
    <p id="subtitle">Architecture-aware backend security report</p>
  </header>
  <main>
    <div class="stats" id="stats"></div>
    <section>
      <h2>Findings</h2>
      <div id="findings"></div>
    </section>
    <section>
      <h2>Indexed routes</h2>
      <table>
        <thead><tr><th>Method</th><th>Path</th><th>Auth</th><th>Location</th></tr></thead>
        <tbody id="routes"></tbody>
      </table>
    </section>
    {"<section><h2>AI investigation</h2><div class='inv'>" + inv + "</div></section>" if inv else ""}
  </main>
  <script>
    const meta = {meta_json};
    const findings = {findings_json};
    const routes = {routes_json};

    document.getElementById('subtitle').textContent =
      meta.root + ' · ' + meta.scan_mode;

    const statsEl = document.getElementById('stats');
    [
      ['Findings', meta.finding_count],
      ['Routes', meta.route_count],
      ['Frameworks', (meta.frameworks || []).join(', ') || '—'],
      ['Languages', (meta.languages || []).join(', ') || '—'],
    ].forEach(([label, val]) => {{
      const d = document.createElement('div');
      d.className = 'stat';
      d.innerHTML = '<strong>' + val + '</strong><span>' + label + '</span>';
      statsEl.appendChild(d);
    }});

    const fEl = document.getElementById('findings');
    if (!findings.length) {{
      fEl.innerHTML = '<p style="color:var(--muted)">No issues reported.</p>';
    }}
    findings.forEach(f => {{
      const div = document.createElement('div');
      div.className = 'finding ' + f.severity;
      const loc = (f.locations || [])[0];
      div.innerHTML =
        '<h3>' + f.id + ' — ' + f.title + '</h3>' +
        '<span class="badge">' + f.severity + '</span>' +
        '<span class="badge">' + f.category + '</span>' +
        '<p>' + f.description + '</p>' +
        '<p><strong>Impact:</strong> ' + f.impact + '</p>' +
        (loc ? '<pre class="loc">' + loc.path + ':' + loc.line_start + '</pre>' : '');
      fEl.appendChild(div);
    }});

    const rEl = document.getElementById('routes');
    routes.forEach(r => {{
      const tr = document.createElement('tr');
      const auth = r.authenticated === true ? 'yes' : r.authenticated === false ? 'no' : '?';
      tr.innerHTML =
        '<td>' + r.method + '</td><td>' + r.path + '</td><td>' + auth + '</td>' +
        '<td>' + r.location.path + ':' + r.location.line_start + '</td>';
      rEl.appendChild(tr);
    }});
  </script>
</body>
</html>"""