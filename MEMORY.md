# Angel Agent — Memory

## Istoric
- **Mai 2026:** Proiect inițiat — concept "Înger păzitor digital"
- **28 Mai 2026:** Plan arhitectural complet (PLAN.md) — 4 faze
- **29 Mai 2026:** Implementare Faza 1 — orchestrator + 6 senzori
- **1 Iun 2026:** Adăugat modul deep scan + learning engine
- **2 Iun 2026:** Context.yaml creat, integrare HexStrike AI

## Decizii Arhitecturale
1. **Python, nu bash** — logica complexă, JSON parsing, API calls
2. **Launchd, nu PM2** — serviciile de securitate trebuie să meargă independent
3. **Evenimente JSON, nu syslog** — mai ușor de procesat programatic
4. **Discord ca UI primar** — deja folosit, notificări în timp real
5. **Ollama local, nu API extern** — confidențialitate, zero cost
6. **Baseline dinamic** — Angel învață ce e normal, nu reguli statice
7. **KeePass** — toate credențialele în KeePass, niciodată plaintext

## Bug-uri Cunoscute
| Bug | Status | Detalii |
|-----|--------|---------|
| Alert batching | 🟠 Activ | Trimite 1 mesaj per leak în loc să le grupeze |
| Discord spam | 🟡 Parțial | La scanări deep, poate trimite multe alerte |

## Scane Programate
- **Zilnic 6:30** — Scanare credențiale (HIBP + Firefox Monitor)
- **Luni 8:00** — Garak LLM scan săptămânal
- **La eveniment** — Gitleaks pre-commit hook

## Vault
- KeePass: `~/cosmos/keepass/cosmos.kdbx`
- Acces: key-file-only (nu parolă)

## Costuri Lunare
- HIBP Pro API: ~$3.50/mo (opțional)
- VirusTotal API: Free (500 calls/zi)
- AlienVault OTX: Free
- IntelX: Free (50 queries/zi)
- NextDNS: Free (300k queries/lună)

## Riscuri Identificate
| Risc | Prob | Mitigare |
|------|------|----------|
| Fals pozitiv obosește | Ridicată | Tune thresholds, canal CRITICAL separat |
| Tool oprește fără știre | Medie | Health check în fiecare ciclu |
| Angel compromis | Scăzută | Permisiuni minime, fără root |
| Over-alerting → ignorare | Ridicată | Smart scoring, agregare alerte |
