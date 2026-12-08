# Hand-off Task 1-2 -> Task 4 (AG)

Da Stefano a Rebecca. Nota interna del gruppo: si può togliere dalla repo prima della consegna.

## File richiesti

| File | Percorso | Contenuto |
|---|---|---|
| LOADER.py | `script/LOADER.py` | caricamento, validazione e modello; `build_model()` ricostruisce tutto in memoria |
| system_model.json | `output/system_model.json` | modello completo: host, servizi, vulnerabilità, trust, flussi, scenari, goal, mitigazioni, findings |
| reachability.csv | `output/reachability.csv` | matrice completa in formato lungo: 1222 righe, 479 permessi (461 host->host + 18 egress) |
| reachable_services.csv | `output/reachable_services.csv` | superficie d'attacco: 155 coppie (sorgente, servizio) esposte, 93 con CVE o MC |
| security_goals.json | `output/security_goals.json` | G1-G3 ufficiali con motivazioni; P1-P5 solo proposti |

LOADER.py legge `data/network.json`, `data/assumptions.json` e `data/security_goals_rationale.json`.
Serve Python >= 3.10 con networkx (`pip install -r requirements.txt`).

## Come usarli in AG.py

Opzione A (consigliata): importare LOADER, così AG e STRIDE usano lo stesso modello e le stesse ipotesi.

```python
import sys
sys.path.insert(0, "script")
import LOADER

model = LOADER.build_model()                     # baseline: A1 attiva, traffico intra-zona negato
# model = LOADER.build_model(strict=True)        # variante senza SSH dedotto (A1 spenta)
# model = LOADER.build_model(intra_zone="allow") # variante a zone "piatte"

model.permissions[("H01", "H17", 8080)]   # {'rules': ['FW07'], 'basis': 'rule'}
model.sources_to("H13", 445)              # ['H03', 'H07', ..., 'H12']: chi raggiunge H13:445 in un hop
model.hosts["H20"]["vulnerabilities"]     # CVE con service_id, porta e scope (network/local)
model.trusts["T9"]                        # requires_privilege, grants, channel_ports, direct_path, ...
model.scenarios                           # S1 -> ['INTERNET'], S2 -> ['H10']
LOADER.exposed_service_rows(model)        # stesse righe di reachable_services.csv
```

Opzione B: leggere i file in `output/`.

- **reachable_services.csv**: `src_host, src_zone, dst_host, dst_zone, port, service_id, product, version, inferred, cves, misconfigurations, rule_ids, basis, boundary`. Una riga = la sorgente può aprire una connessione verso quel servizio. Per gli archi di exploit tieni le righe con `cves` o `misconfigurations` non vuoti; più valori sono separati da `;`.
- **reachability.csv**: `src_host, src_zone, dst_host, dst_zone, port, allowed, service_id, service_exposed, service_inferred, rule_ids, basis, note`. Contiene anche i permessi verso porte senza servizio e i servizi che nessuna regola raggiunge; `dst_host = INTERNET` indica egress.
- **system_model.json**: `hosts[]` (servizi con `scope`, `vulnerabilities`, `misconfigurations` con `grants`, `accounts`, `data_assets`), `trust_relations[]`, `attacker_scenarios[]` (`entry_nodes`), `goals[]`, `mitigations[]`, `findings[]`, `counts`.
- **security_goals.json**: usa `goals[]`; `proposed_goals[]` (P1-P5) solo se lo decidiamo insieme.

## Convenzioni del modello che contano per l'AG

- `INTERNET` è la posizione iniziale dell'attaccante S1 (privilegio none); S2 parte da H10 con privilegio user.
- Ordine dei privilegi: none < user < root.
- La raggiungibilità è a un solo hop, unidirezionale e senza transitività: le catene le costruisce l'AG.
- I servizi con porta 0 (polkit, sudo, kernel) sono locali. Le loro CVE (H09, H11, H18, H20, H21, H25) non compaiono in reachable_services: sono escalation user -> root sullo stesso host (in system_model.json hanno `scope: "local"`).
- **Trust relation**: con `requires_privilege` sul `from_host` si ottiene `grants` sul `to_host`.
  - `channel_ports` è la porta usata, `direct_path` dice se una regola collega direttamente from e to, `channel_reachable_from` dice da dove si può usare la credenziale.
  - T4 non ha canale: H17 non espone servizi di deploy.
  - T7 e T8 non hanno percorso diretto: la credenziale si può usare solo da corp-lan. Da decidere se ammettere questa "portabilità".
  - T1-T5 non dichiarano `requires`: assunto user (A5).
- **Privilegio ottenuto da ogni CVE**: `data/knowledge/cve_kb.json` (campi `privilege`, `effects`, `conditional`, `requirements`). Per esempio Struts dà user, EternalBlue root, Zerologon root (domain admin), CVE-2012-2122 user (superuser del DB). Usandolo come post-condizione, AG e STRIDE restano coerenti.
- **Exploit da trattare con cautela** (in STRIDE sono "conditional"):
  - CVE-2021-41773 su H01: RCE solo se CGI è abilitato.
  - CVE-2021-26855 su H03: per la RCE serve CVE-2021-27065, che non è nel JSON.
  - CVE-2021-44228 su H19: serve una callback in uscita, ma server-lan non ha egress.
  - CVE-2011-2523 su H05: la shell si apre sulla 6200 e nessuna regola la permette.
  - MC1 su H12, CVE su H23 e H24: nessuno li raggiunge con il traffico intra-zona negato.
- **Credenziali implicite non dichiarate come trust**: F4 (H17 -> H21), F5 (H18 -> H20), F7 (H18 -> H22). Possibili trust mancanti, da valutare come variante.

## Scelte da confermare insieme (cambiano il grafo)

| Id | Scelta | Default | Variante già calcolata |
|---|---|---|---|
| A1 | SSH dedotto su H20, H21, H22 (serve a F5-F7, T2, T3) | attiva | `output/variants/strict/` senza SSH: 146 coppie esposte, T2/T3 e tutte le minacce su H21 diventano conditional |
| A2 | traffico dentro la stessa zona negato | negato | `output/variants/flat_zones/` zone piatte: 594 permessi, 294 coppie esposte, 171 con CVE/MC |

Proposta: calcolare il rischio sul baseline e riportare `flat_zones` come analisi di sensibilità.

## Numeri di controllo dopo l'import

- 27 host, 7 zone, 28 regole: 461 permessi host->host + 18 egress
- 155 coppie (sorgente, servizio) esposte, 93 con CVE o MC
- 9 trust, 10 flussi, 2 scenari, 3 goal, 18 mitigazioni (246.700 EUR)
- Top-5 STRIDE da confrontare con i path più rischiosi dell'AG: Zerologon (H13), ProxyLogon (H03), Struts (H17), MC2 (H26), CVE-2012-2122 (H20)

## Per rigenerare

```bash
pip install -r requirements.txt
python script/LOADER.py           # output/ baseline
make variants                     # output/variants/strict e flat_zones
python -m pytest -v test/         # 47 test
```

Per Rageny ed Elena: `output/threat_table.csv` (129 minacce con ID stabili, evidenze e mitigazioni candidate)
e `output/validation_report.txt` (incongruenze di M12, M13 e M14).
