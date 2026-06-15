# Angel Agent — State

## Status: Activ (Faza 1 Implementată)

### Ce e gata ✅
- [x] Orchestrator principal (`core.py`)
- [x] Secret Scanner (fișiere plaintext)
- [x] Git Secret Scanner (gitleaks)
- [x] Credential Leak Check (HIBP + Firefox Monitor)
- [x] Port Monitor (lsof-based)
- [x] Process Monitor
- [x] File Integrity Monitor
- [x] Deep Scan (shell history, logs, env)
- [x] Learning Engine (feedback-driven)
- [x] Discord Notifier
- [x] Config YAML template
- [x] README.md public
- [x] GitHub repo creat
- [x] Integrare HexStrike AI (MCP port 8888)

### Ce rulează acum 🟢
- **Port:** 7890 (Angel Guardian API)
- **Cron:** Scan zilnic credențiale (6:30)
- **Garak scan:** Luni 8:00
- **Status API:** N/A (fara server HTTP dedicat, CLI-based)

### În așteptare ⏳
- [ ] Bug alert batching fix
- [ ] Web dashboard
- [ ] KeePass/Bitwarden integration
- [ ] Pre-commit hook installer
- [ ] LuLu/Santa integration
- [ ] Human Safety Layer
- [ ] Faza 2 (YARA-X, LuLu, Santa, BlockBlock, etc.)

### Decizii Recente
- OS: macOS (Linux support planificat)
- LLM analiză contextuală: Ollama local (Gemma 4)
- UI primar: Discord (rapid, deja folosit)
- Data dir: `~/.angel/`

## Ultimul Update
2 Iunie 2026 — Context.yaml creat, integrare cu HexStrike AI
