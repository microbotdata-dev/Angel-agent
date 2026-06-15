# Angel Agent — Context Proiect

## Scop
Angel Agent — Îngerul păzitor digital. Agent AI de securitate personal care protejează identitatea digitală. Nu doar antivirus — cunoaște ce active ai și le monitorizează 24/7.

## Stack
- **Limbaj:** Python 3.9+
- **Arhitectură:** Monolit Python cu senzori modulari
- **Config:** YAML (`~/.angel/config.yaml`)
- **Port:** 7890 (Angel Guardian API)
- **OS:** macOS (Linux planificat)

## Module Principale
| Modul | Scop |
|-------|------|
| `secrets.py` | Scanare secrete în fișiere plaintext |
| `git_secrets.py` | Detectare secrete comise în git history |
| `credentials.py` | Verificare leaks via HIBP, Firefox Monitor |
| `ports.py` | Monitorizare porturi ascultate |
| `processes.py` | Monitorizare procese suspecte |
| `file_integrity.py` | Integritate fișiere critice |
| `deep.py` | Scanare adâncă (shell history, logs, env) |
| `learning.py` | Motor de învățare fără cod (feedback-driven) |
| `notifier.py` | Alertare Discord / Telegram / SMS |
| `core.py` | Orchestrator principal |

## Integrări
- HIBP API (k-anonymity, free)
- Firefox Monitor (free)
- Gitleaks (git secret scanning)
- Discord webhook (alerte)
- Ollama local (analisă contextuală)

## Git
- Repo: `~/cosmos/projects/angel-agent/`
- GitHub: ✅ Public (open source)
- Status: Activ — dezvoltare continuă
