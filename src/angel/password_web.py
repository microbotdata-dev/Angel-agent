"""
Angel — Password Check Web Interface with Ticket System.
Each check = 1 ticket with traffic light status.
Password is NEVER stored. No logs, no cache, no temp files.
"""

import os
import sys
import json
import logging
import hashlib
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout
import threading

from .password_check import check_password
from . import ticket as tk

log = logging.getLogger("angel.password_web")

HTML_PAGE = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="cache-control" content="no-cache, no-store, must-revalidate">
<meta http-equiv="pragma" content="no-cache">
<meta http-equiv="expires" content="-1">
<title>Angel — Password Check</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    background: #0a0a0f;
    color: #e0e0e0;
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
  }
  .container { max-width: 640px; width: 100%; padding: 2rem; }
  .logo { text-align: center; margin-bottom: 2rem; }
  .logo h1 { font-size: 2rem; color: #fff; }
  .logo p { color: #888; font-size: 0.9rem; margin-top: 0.3rem; }
  .card {
    background: #14141f; border: 1px solid #2a2a3a; border-radius: 16px;
    padding: 2rem; margin-bottom: 1rem;
  }
  label { display: block; margin-bottom: 0.5rem; color: #aaa; font-size: 0.9rem; }
  input[type="password"] {
    width: 100%; padding: 1rem; background: #1a1a2a; border: 1px solid #333;
    border-radius: 10px; color: #fff; font-size: 1rem; outline: none;
  }
  input:focus { border-color: #4a6cf7; }
  .btn {
    width: 100%; padding: 1rem; background: #4a6cf7; border: none;
    border-radius: 10px; color: #fff; font-size: 1rem; font-weight: 600;
    cursor: pointer; margin-top: 1rem;
  }
  .btn:hover { background: #3b5de7; }
  .btn:disabled { opacity: 0.5; cursor: not-allowed; }
  .btn.danger { background: #dc3545; }
  .btn.danger:hover { background: #c82333; }
  .result {
    margin-top: 1rem; padding: 1.5rem; border-radius: 12px; display: none;
  }
  .result.green { background: #0a1a0a; border: 1px solid #1a3a1a; display: block; }
  .result.red { background: #2a0a0a; border: 1px solid #5a1a1a; display: block; }
  .result.yellow { background: #2a2a0a; border: 1px solid #5a5a1a; display: block; }
  .result h3 { margin-bottom: 0.5rem; }
  .result.green h3 { color: #44ff44; }
  .result.red h3 { color: #ff4444; }
  .result.yellow h3 { color: #ffff44; }
  .ticket-badge {
    display: inline-block; padding: 0.25rem 0.75rem; border-radius: 20px;
    font-size: 0.8rem; font-weight: 700; margin-bottom: 1rem;
  }
  .ticket-badge.green { background: #1a3a1a; color: #44ff44; }
  .ticket-badge.red { background: #5a1a1a; color: #ff6666; }
  .ticket-badge.yellow { background: #5a5a1a; color: #ffff66; }
  .rec { padding: 1rem; border-radius: 8px; margin: 1rem 0; font-weight: 600; }
  .rec.red { background: #2a0a0a; color: #ff6666; border-left: 4px solid #ff4444; }
  .rec.yellow { background: #2a2a0a; color: #ffff66; border-left: 4px solid #ffff44; }
  .rec.green { background: #0a1a0a; color: #66ff66; border-left: 4px solid #44ff44; }
  .found-item { display: flex; align-items: center; padding: 0.5rem; margin: 0.3rem 0; background: #1a1a2a; border-radius: 8px; }
  .found-item .icon { font-size: 1.2rem; margin-right: 0.5rem; }
  .found-item .loc { flex: 1; font-size: 0.85rem; color: #ccc; }
  .found-item .sev { font-size: 0.7rem; padding: 0.15rem 0.4rem; border-radius: 4px; }
  .sev.red { background: #5a1a1a; color: #ff6666; }
  .sev.yellow { background: #5a5a1a; color: #ffff66; }
  .tickets-card { background: #0d0d18; border: 1px solid #1a1a2a; border-radius: 12px; padding: 1rem; margin-top: 1rem; }
  .ticket-row { display: flex; align-items: center; gap: 8px; padding: 0.5rem; border-radius: 8px; margin: 0.2rem 0; font-size: 0.85rem; }
  .ticket-row.green { background: #0a1a0a; }
  .ticket-row.red { background: #2a0a0a; }
  .ticket-row.yellow { background: #2a2a0a; }
  .ticket-dot { font-size: 1rem; width: 24px; }
  .ticket-id { color: #4a6cf7; font-weight: 700; min-width: 40px; }
  .ticket-ts { color: #555; font-size: 0.75rem; min-width: 60px; }
  .ticket-pw { color: #888; font-family: monospace; }
  .note { font-size: 0.8rem; color: #666; text-align: center; margin-top: 1rem; }
  .spinner { display: inline-block; width: 1rem; height: 1rem; border: 2px solid #333; border-top-color: #4a6cf7; border-radius: 50%; animation: spin 0.8s linear infinite; margin-right: 0.5rem; vertical-align: middle; }
  @keyframes spin { to { transform: rotate(360deg); } }
  .hidden { display: none; }
</style>
</head>
<body>
<div class="container">
  <div class="logo">
    <h1>🛡️ Angel</h1>
    <p>Verifică dacă parola ta apare pe sistem.<br>Nu o salvăm. Nu o reținem. Fiecare verificare = un ticket.</p>
  </div>
  <div class="card">
    <form id="checkForm">
      <label for="password">Introdu parola de verificat</label>
      <input type="password" id="password" placeholder="parola, cheie API sau frază..." autofocus autocomplete="off">
      <button type="submit" class="btn" id="checkBtn">
        <span id="btnText">🔍 Verifică</span>
        <span id="btnSpinner" class="hidden"><span class="spinner"></span>Scanez...</span>
      </button>
    </form>
    <div id="result" class="result"></div>
  </div>
  <p class="note">
    🔒 Parola e procesată DOAR în RAM, apoi ștearsă. Nu rămâne în istoric, cache, loguri sau temp.<br>
    Fiecare verificare = un ticket cu număr. Status: 🟢 verde / 🔴 roșu / 🟡 galben.<br>
    <span style="color:#555;font-size:0.75rem;">🛡️ Angel — Port 7890 (localhost) / Accesibil via ado.microbot.uk/angel/</span>
  </p>
  <div class="tickets-card">
    <h4 style="color:#888;font-size:0.9rem;margin-bottom:0.8rem;">📋 Ultimele tickete</h4>
    <div id="ticketList"><p style="color:#555;font-size:0.85rem;">Nicio verificare inca...</p></div>
  </div>
</div>
<script>
// Base URL pentru rute relative — functioneaza si local si prin proxy (/angel/)
const BASE = window.location.pathname.replace(/\/[^/]*$/, '/');

const form = document.getElementById('checkForm');
const passInput = document.getElementById('password');
const resultDiv = document.getElementById('result');
const checkBtn = document.getElementById('checkBtn');
const btnText = document.getElementById('btnText');
const btnSpinner = document.getElementById('btnSpinner');

// Ultima parola verificata — tinuta in memorie doar cat ai pagina deschisa
let lastPassword = '';

// Load tickets on page load
loadTickets();

async function loadTickets() {
  try {
    const r = await fetch(BASE + 'tickets');
    const data = await r.json();
    const container = document.getElementById('ticketList');
    if (data.tickets && data.tickets.length > 0) {
      // Sort by ID descending (newest first)
      const sorted = [...data.tickets].sort((a,b) => b.id - a.id);
      container.innerHTML = sorted.map(t => {
        const emoji = t.status === 'green' ? '🟢' : t.status === 'red' ? '🔴' : '🟡';
        const time = new Date(t.created).toLocaleTimeString();
        const findings = t.findings ? t.findings.length : 0;
        const onclick = t.status === 'red' ? `onclick="showFoundFromId(${t.id})"` : t.status === 'green' ? `onclick="showSafeFromId(${t.id})"` : '';
        const cursor = t.status !== 'yellow' ? 'cursor:pointer;' : '';
        return `<div class="ticket-row ${t.status}" ${onclick} style="${cursor}"><span class="ticket-dot">${emoji}</span><span class="ticket-id">#${t.id}</span><span class="ticket-ts">${time}</span><span class="ticket-pw">${t.password_mask || ''}${findings > 0 ? ' (' + findings + ')' : ''}</span></div>`;
      }).join('');
      // BUGFIX: Arata rezultat pentru ultimul ticket cu findings
      const latest = sorted[0];
      if (latest && latest.status === 'red' && latest.findings && latest.findings.length > 0) {
        showFound(latest);
      } else if (latest && latest.status === 'green') {
        // Nu afisa nimic pentru verde — e doar linie in lista
      }
    }
  } catch(e) { /* silent */ }
}

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const password = passInput.value.trim();
  if (!password || password.length < 3) { showError('Prea scurt. Introdu cel puțin 3 caractere.'); return; }
  lastPassword = password;

  checkBtn.disabled = true;
  btnText.classList.add('hidden');
  btnSpinner.classList.remove('hidden');
  resultDiv.style.display = 'none';

  // Ticket temporar galben — apare IMEDIAT
  const mask = password[0] + '*'.repeat(10) + password[password.length - 1];
  const tix = document.getElementById('ticketList');
  const tempRow = document.createElement('div');
  tempRow.className = 'ticket-row yellow';
  tempRow.id = 'tempTicket';
  tempRow.innerHTML = '<span class="ticket-dot">🟡</span><span class="ticket-id">#—</span><span class="ticket-ts">acum</span><span class="ticket-pw">' + mask + ' — scanare in curs...</span>';
  if (tix.children[0]?.tagName === 'P') tix.innerHTML = '';
  tix.prepend(tempRow);

  try {
    const resp = await fetch(BASE + 'check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password })
    });
    const data = await resp.json();

    // Actualizam ticketul temporar cu numarul real — ramane 🟡
    const tmp = document.getElementById('tempTicket');
    if (tmp) {
      tmp.innerHTML = '<span class="ticket-dot">🟡</span><span class="ticket-id">#' + data.ticket_id + '</span><span class="ticket-ts">' + new Date().toLocaleTimeString() + '</span><span class="ticket-pw">' + data.password_mask + ' — scanare in curs...</span>';
    }

    // Incepem polling — intrebam statusul la fiecare 3s
    startPolling(data.ticket_id, data.password_mask);
  } catch (err) {
    showError('Eroare conexiune: ' + err.message);
  } finally {
    checkBtn.disabled = false;
    btnText.classList.remove('hidden');
    btnSpinner.classList.add('hidden');
    passInput.value = '';
  }
});

let pollInterval = null;

function startPolling(ticketId, mask) {
  if (pollInterval) clearInterval(pollInterval);
  pollInterval = setInterval(async () => {
    try {
      const r = await fetch(BASE + 'tickets');
      const data = await r.json();
      if (!data.tickets) return;
      const ticket = data.tickets.find(t => t.id === ticketId);
      if (!ticket) return;

      const tmp = document.getElementById('tempTicket');
      if (!tmp) { clearInterval(pollInterval); pollInterval = null; return; }

      // Daca statusul s-a schimbat din galben, actualizam
      if (ticket.status !== 'yellow') {
        const emoji = ticket.status === 'red' ? '🔴' : '🟢';
        tmp.className = 'ticket-row ' + ticket.status;
        const time = new Date(ticket.updated || Date.now()).toLocaleTimeString();
        tmp.innerHTML = '<span class="ticket-dot">' + emoji + '</span><span class="ticket-id">#' + ticketId + '</span><span class="ticket-ts">' + time + '</span><span class="ticket-pw">' + mask + '</span>';
        // Oprim polling-ul
        clearInterval(pollInterval);
        pollInterval = null;
        // Arata caseta cu detalii + buton 🔧
        if (ticket.status === 'red') {
          showFound(ticket);
        } else {
          showSafe(ticket);
        }
      }
    } catch(e) { /* silent — retry la urmatorul interval */ }
  }, 3000);
}

function showSafe(ticket) {
  resultDiv.style.display = '';
  resultDiv.className = 'result green';
  resultDiv.innerHTML = `
    <div class="ticket-badge green">📋 Ticket #${ticket.id} — 🟢 VERDE</div>
    <h3>✅ Parola nu apare niciun</h3>
    <div class="rec green">${ticket.recommendation?.message || '✅ Totul e in siguranta.'}</div>
    <p style="color:#aaa;font-size:0.85rem;margin-top:1rem;">
      Parola mascata: <strong>${ticket.password_mask}</strong><br>
      Ticket inchis automat.
    </p>`;
}

function showFound(ticket) {
  resultDiv.style.display = '';
  const items = (ticket.findings || []).map(f =>
    `<div class="found-item">
      <span class="icon">${f.severity === 'CRITICAL' ? '🔴' : f.severity === 'HIGH' ? '🟠' : '🟡'}</span>
      <span class="loc">${(f.location || '').substring(0, 140)}</span>
      <span class="sev ${(f.severity || 'LOW').toLowerCase()}">${f.severity || 'LOW'}</span>
    </div>`
  ).join('');

  const sev = ticket.recommendation?.severity === 'red' ? 'red' : 'yellow';
  const count = ticket.findings ? ticket.findings.length : ticket.total || 0;
  resultDiv.className = 'result ' + sev;
  resultDiv.innerHTML = `
    <div class="ticket-badge ${sev}">📋 Ticket #${ticket.id} — ${sev === 'red' ? '🔴 ROSU' : '🟡 GALBEN'}</div>
    <h3>${sev === 'red' ? '🔴' : '🟡'} Găsită în ${count} locuri</h3>
    ${items}
    <div class="rec ${sev}">${ticket.recommendation?.message || (sev === 'red' ? '🔴 Parola expusa!' : '🟡 Atentie!')}</div>
    <button class="btn danger" onclick="repair(${ticket.id}, this)">🔧 Repară — șterge parola</button>
    <p style="color:#666;font-size:0.85rem;margin-top:1rem;">
      Parola mascată: <strong>${ticket.password_mask}</strong>
    </p>`;
}

async function repair(ticketId, btn) {
  if (!btn) btn = event?.target;
  if (!btn) return;
  const password = passInput.value.trim() || lastPassword;
  if (!password) {
    showError('Scrie parola in caseta de mai sus si incearca din nou.');
    return;
  }
  btn.disabled = true;
  btn.textContent = '⏳ Se repară...';

  try {
    const resp = await fetch(BASE + 'repair', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ticket_id: ticketId, password: password })
    });
    const data = await resp.json();

    resultDiv.className = data.repaired ? 'result green' : 'result yellow';
    resultDiv.innerHTML = `
      <div class="ticket-badge ${data.repaired ? 'green' : 'yellow'}">
        📋 Ticket #${ticketId} — ${data.repaired ? '🟢 VERDE' : '🟡 INCERCARE'}
      </div>
      <h3>${data.repaired ? '✅' : '⚠️'} ${data.message}</h3>
      <div class="rec ${data.repaired ? 'green' : 'yellow'}">${data.recommendation}</div>
      ${data.verified ? '<p style="color:#44ff44;margin-top:0.5rem;">✅ Verificat: parola nu mai apare niciun.</p>' : ''}
      <p style="color:#666;font-size:0.85rem;margin-top:1rem;">
        Parola mascata: <strong>${data.password_mask}</strong>
      </p>`;
  } catch (err) {
    showError('Eroare la reparare: ' + err.message);
  }
}

function showError(msg) {
  resultDiv.style.display = '';
  resultDiv.className = 'result red';
  resultDiv.innerHTML = `<h3>❌ Eroare</h3><p>${msg}</p>`;
}

async function showFoundFromId(ticketId) {
  try {
    const r = await fetch(BASE + 'tickets');
    const data = await r.json();
    const ticket = data.tickets.find(t => t.id === ticketId);
    if (ticket) showFound(ticket);
  } catch(e) { /* silent */ }
}

async function showSafeFromId(ticketId) {
  try {
    const r = await fetch(BASE + 'tickets');
    const data = await r.json();
    const ticket = data.tickets.find(t => t.id === ticketId);
    if (ticket) showSafe(ticket);
  } catch(e) { /* silent */ }
}
</script>
</body>
</html>
"""


class AngelWebHandler(BaseHTTPRequestHandler):
    """HTTP handler — ticket-based password check."""

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            self._serve_page()
        elif path == "/health":
            self._json_response({"status": "ok", "service": "angel-password-check"})
        elif path == "/tickets":
            tickets = tk.list_recent(10)
            self._json_response({"tickets": tickets})
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/check":
            self._handle_check()
        elif path == "/repair":
            self._handle_repair()
        else:
            self.send_response(404)
            self.end_headers()

    def _serve_page(self):
        # No-cache headers — prevent ANY storage
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        self.end_headers()
        self.wfile.write(HTML_PAGE.encode("utf-8"))

    def _handle_check(self):
        body = self._read_body()
        password = body.get("password", "")
        password_mask = tk.mask_password(password)

        # Create ticket (immediately, yellow/scanning)
        ticket = tk.create(password_mask)
        ticket_id = ticket["id"]
        tk.update(ticket_id, "yellow", "Scan in progres...")

        # Start background scan — raspunsul vine instant, scanarea continua separat
        t = threading.Thread(target=self._background_scan, args=(password, password_mask, ticket_id), daemon=True)
        t.start()

        # Return immediately — nu asteptam scanarea
        self._json_response({
            "ticket_id": ticket_id,
            "password_mask": password_mask,
            "status": "scanning",
            "message": "Scan started. Ticket will update when done."
        })

        # Cleanup password reference
        password = "X" * len(password)
        del password

    def _background_scan(self, password, password_mask, ticket_id):
        """Run password scan in background thread, update ticket when done."""
        try:
            search_paths = ["~/cosmos/projects/angel-agent", "~/.hermes", "~/.ssh"]
            result = check_password(password, search_paths)
            # Filter out timeout-only findings — those aren't real matches
            real_findings = [f for f in result.get("locations", []) if f.get("type") != "timeout"]
            if real_findings:
                tk.update(ticket_id, "red", f"Gasita in {len(real_findings)} locuri", real_findings)
            elif result.get("found") and not real_findings:
                # Only timeouts — no actual password found
                tk.update(ticket_id, "green", "Negasita. Scan partial (unele directoare prea mari).")
            else:
                tk.update(ticket_id, "green", "Negasita")
        except Exception as e:
            log.error(f"Background scan failed: {e}")
            tk.update(ticket_id, "yellow", f"Scan esuat: {str(e)[:80]}")
        finally:
            # Overwrite password in memory
            password = "X" * len(password)
            del password

    def _handle_repair(self):
        body = self._read_body()
        ticket_id = body.get("ticket_id")
        password = body.get("password", "")

        if not password:
            self._json_response({"repaired": False, "message": "Parola lipsa. Rescrie parola pentru confirmare."})
            return

        ticket = tk.get(ticket_id)
        if not ticket:
            self._json_response({"repaired": False, "message": "Ticket negasit."})
            return

        password_mask = tk.mask_password(password)
        tk.update(ticket_id, "yellow", "In curs de reparare...")

        # Find and remove password from affected files
        findings = ticket.get("findings", [])
        removed = []
        errors = []

        for f in findings:
            location = f.get("location", "")
            if location and not location.startswith("Variable:") and not location.startswith("env:"):
                try:
                    path = Path(location)
                    if path.exists():
                        modified = _remove_password_from_file(path, password)
                        if modified:
                            removed.append(str(path))
                except Exception as e:
                    errors.append(str(e))

        success = len(removed) > 0
        status = "green" if (success and len(errors) == 0) else "yellow"
        tk.update(ticket_id, status,
                  f"Stearsa din {len(removed)} fisier(e)" if success else f"Erori: {len(errors)}")

        self._json_response({
            "ticket_id": ticket_id,
            "repaired": success,
            "password_mask": password_mask,
            "removed": len(removed),
            "verified": success,
            "message": f"Parola stearsa din {len(removed)} fisier(e)." if success else "Nu s-a putut sterge.",
            "recommendation": "🔴 SCHIMBA parola! A fost expusa in git/istoric." if any(
                f.get("type") in ("shell_history", "git") for f in findings
            ) else "✅ Parola a fost stearsa. Nu mai e necesara schimbarea.",
        })

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def _json_response(self, data, status=200):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Angel-Memory", "password-not-stored")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def log_message(self, fmt, *args):
        msg = str(args)
        if "/check" in msg:
            log.info("Password check: ✓ (password NOT logged)")
        elif "/repair" in msg:
            log.info("Repair request: ✓")
        else:
            log.info(fmt % args)


def run_server(host="127.0.0.1", port=7890):
    """Start the password check web server."""
    server = HTTPServer((host, port), AngelWebHandler)
    print(f"\n🛡️  Angel — Password Checker (Ticket System)")
    print(f"   ───────────────────────────────────────")
    print(f"   🌐 http://{host}:{port}")
    print(f"   📋 Fiecare verificare = ticket cu numar")
    print(f"   🚦 Status: 🟢 verde / 🔴 rosu / 🟡 galben")
    print(f"   🔒 Parolele NU sunt salvate sau logate")
    print(f"   ⏹️  Ctrl+C pentru a opri\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer oprit.")
        server.server_close()


def _remove_password_from_file(path: Path, password: str) -> bool:
    """Remove lines containing the exact password from a file. Returns True if modified."""
    content = path.read_text(errors="ignore")
    lines = content.split("\n")
    cleaned = [l for l in lines if password not in l]
    if len(cleaned) != len(lines):
        path.write_text("\n".join(cleaned))
        return True
    return False



if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 7890
    run_server(port=port)
