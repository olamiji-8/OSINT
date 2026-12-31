"""Lightweight local web UI for Cyber Validator using Python's built-in http.server."""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from cyber_validator.domain_check import check_domain
from cyber_validator.email_check import check_email
from cyber_validator.phone_check import check_phone

_HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Cyber Validator</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 760px; margin: 2rem auto; padding: 0 1rem; background: #0f172a; color: #e2e8f0; }
    h1 { color: #38bdf8; }
    .card { background: #1e293b; padding: 1.25rem; border-radius: 8px; margin-bottom: 1rem; }
    select, input, button { padding: 0.6rem; border-radius: 6px; border: 1px solid #334155; background: #0f172a; color: #e2e8f0; }
    button { background: #0284c7; border: none; cursor: pointer; font-weight: 600; }
    button:hover { background: #0369a1; }
    pre { background: #020617; padding: 1rem; border-radius: 6px; overflow-x: auto; }
  </style>
</head>
<body>
  <h1>Cyber Validator</h1>
  <div class="card">
    <form id="checkForm">
      <select id="type" name="type">
        <option value="email">Email</option>
        <option value="domain">Domain</option>
        <option value="phone">Phone</option>
      </select>
      <input id="target" name="target" type="text" placeholder="user@example.com / example.com / +14155552671" style="width: 60%;" required />
      <button type="submit">Validate</button>
    </form>
  </div>
  <pre id="output">Results will appear here...</pre>
  <script>
    document.getElementById('checkForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const type = document.getElementById('type').value;
      const target = document.getElementById('target').value;
      const out = document.getElementById('output');
      out.textContent = 'Running...';
      const res = await fetch(`/api/check?type=${encodeURIComponent(type)}&target=${encodeURIComponent(target)}`);
      const data = await res.json();
      out.textContent = JSON.stringify(data, null, 2);
    });
  </script>
</body>
</html>
"""


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(_HTML_PAGE.encode("utf-8"))
            return

        if parsed.path == "/api/check":
            qs = parse_qs(parsed.query)
            check_type = qs.get("type", [""])[0]
            target = qs.get("target", [""])[0]

            if check_type == "email":
                result = check_email(target)
            elif check_type == "domain":
                result = check_domain(target)
            elif check_type == "phone":
                result = check_phone(target)
            else:
                result = {"error": "Invalid type. Use email, domain, or phone."}

            body = json.dumps(result, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        pass


def serve_web(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Start the local Cyber Validator web UI."""
    server = HTTPServer((host, port), _Handler)
    print(f"Cyber Validator Web UI running at http://{host}:{port} (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()
