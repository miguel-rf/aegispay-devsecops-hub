# AegisPay — Ecosistema DevSecOps End-to-End (Hub Central)

[![Alcance](https://img.shields.io/badge/Normativa-DORA%20%7C%20CRA%20%7C%20RTS%202024%2F1774-blue)](#3-marco-regulatorio-europeo)
[![Stack](https://img.shields.io/badge/Stack-Go%20%7C%20Python%20%7C%20Azure%20%7C%20K8s%20%7C%20GH%20Actions-informational)](#2-mapa-de-repositorios)
[![Estado](https://img.shields.io/badge/Fase-Semanas%201--4%20Verificadas-brightgreen)](#4-panel-de-verificaci%C3%B3n-y-evidencias-medibles)

**AegisPay** es un laboratorio DevSecOps end-to-end con datos sintéticos (sin tarjetas ni dinero real) que simula una **entidad de pago autorizada en España** (DORA) con distribución comercial modelada de `aegispay-cli` y `pkg/sdk` para comercios de la UE (CRA). Está dividido en **5 repositorios especializados** + este Hub de arquitectura, gobernanza y evidencias medibles.

---

## 1. Arquitectura global del ecosistema (Estado Objetivo — Semanas 1–16)

```mermaid
flowchart LR
    R1["1. aegispay-api + cli-sdk\nGo: Idempotencia, Ledger ACID, FKs compuestas\npre-commit Betterleaks v2"] -->|Invoca reusable workflow SHA| R2["2. aegispay-golden-pipelines\nGH Actions + harden-runner + actions/attest"]
    R2 -->|Trivy JSON + govulncheck + Semgrep| R5["5. aegispay-sec-engine (Go)\ngate / watch / assess / report"]
    R5 -->|PR Gate diferencial vs main| R1
    R2 -->|Imagen + SBOM + Firma OIDC + Provenance| REG["GHCR Registry\nArtefactos firmados"]
    R2 -->|Token 1h GitHub App -> PR sha256| R4["4. aegispay-k8s-platform\nArgoCD + Kyverno 1.20 + Vault + Falco + Cilium"]
    R3["3. aegispay-cloud-azure\nTerraform + Entra OIDC + Azure Policy Deny + AKS"] -->|Identidad OIDC + Key Vault + AKS| R4
    R3 -->|Drift reactivo -> Event Grid| PY["Azure Function Python\nIdempotente + pytest/mypy/ruff"]
    REG -->|ImageValidatingPolicy| R4
    R4 -->|CronJob + Monitor externo| R5
    R4 -->|Falco eBPF + Incidentes| R5
    R5 -->|Borradores DORA/CRA + Revision humana| OBS["Evidencias & Observabilidad\nGrafana/Loki + Backups RTO/RPO"]
    PY -->|Alerta drift remediado| OBS
```

> Consulta también el diagrama del **estado implementado hoy (Semanas 1–2)** en [docs/threat-model/STRIDE.md](docs/threat-model/STRIDE.md#21-estado-actual-implementado-semanas-12--codespaces--ci).

---

## 2. Mapa de repositorios

| Repo | Nombre | Stack principal | Responsabilidad | Estado |
| :---: | :--- | :--- | :--- | :---: |
| **0** | [`aegispay-devsecops-hub`](https://github.com/miguel-rf/aegispay-devsecops-hub) | Markdown, Mermaid, STRIDE, ADRs | Documentación de arquitectura, modelo de amenazas, ADRs (`ADR-001` a `ADR-005`) y tablero de evidencias reales | 🟢 Activo (Sem. 1–4) |
| **1** | [`aegispay-api`](https://github.com/miguel-rf/aegispay-api) | **Go 1.27**, PostgreSQL 17, `distroless/static-debian13`, Betterleaks v2.0.3 | API fintech (idempotencia, ledger ACID, migraciones actualizables v0/v1, FKs compuestas, RLS, grants de columna, fairness lecturas/escrituras, CLI `exit 3`, `cmd/devtoken`) integrada al **Golden Gate ASPM + OWASP ZAP DAST** | 🟢 Activo (Sem. 1–4) |
| **2** | [`aegispay-golden-pipelines`](https://github.com/miguel-rf/aegispay-golden-pipelines) | **GitHub Actions**, `harden-runner`, `actionlint`, `zizmor`, Semgrep custom offline, `govulncheck`, Trivy JSON, OWASP ZAP | Workflows reutilizables endurecidos (SHA-pinned, `zizmor` 0 hallazgos), ASPM Gate (`v0.1.0`) y ZAP OpenAPI DAST; Supply Chain (Syft/Cosign/SLSA/GitHub App) en Sem. 5–6 | 🟢 Activo `v0.1.0` (Sem. 3–4) |
| **3** | `aegispay-cloud-azure` | **Azure**, Terraform/OpenTofu, OPA Rego, Azure Policy `Deny`, **Python**, Prowler | Landing Zone segura, Entra ID OIDC, prevención + auto-remediación y despliegue temporal AKS | ⏳ Semanas 11–12 |
| **4** | `aegispay-k8s-platform` | **Kubernetes** (`kind`+Cilium / AKS), ArgoCD, **Kyverno 1.20+**, Vault Injector, Falco, Loki/Grafana | Despliegue Zero Trust, verificación Cosign anti-Confused Deputy, secretos por pod y resiliencia DORA Art. 12 | ⏳ Semanas 7–10 |
| **5** | [`aegispay-sec-engine`](https://github.com/miguel-rf/aegispay-sec-engine) | **Go 1.27** (cero dependencias externas, `distroless` 3,94 MB) | Motor ASPM **`gate` (`v0.1.0` activo)**: multi-escáner, alias + grafo `related` KEV, caché OSV/KEV/EPSS, OpenVEX, excepciones con caducidad, baseline diff y exportador SARIF. `watch`/`assess`/`report` en Sem. 13–14 | 🟢 Activo `v0.1.0` (Sem. 3–4) |

---

## 3. Marco regulatorio europeo

AegisPay es un laboratorio con datos sintéticos. Para evaluar **DORA** se simula una entidad de pago autorizada en España; para evaluar el **CRA** se modela la distribución comercial de `aegispay-cli` y `pkg/sdk` a comercios de la UE y se documenta el papel de la API en sus funciones. Las obligaciones se evalúan por entidad, producto, versión y fecha de comercialización. Las evidencias técnicas acreditan controles concretos dentro del laboratorio.

* Detalle completo con enlaces primarios al DOUE/BOE y análisis de **DORA**, **RTS 2024/1774 (arts. 10, 12, 17)**, **CRA (`C/2026/6013`)**, **NIS2** y **ENS** en [ADR-001](docs/adr/ADR-001-regulatory-scope-dora-cra-nis2-ens.md).

---

## 4. Panel de verificación y evidencias medibles

> **Principio de rigor:** Ninguna cifra se publica hasta que ha sido ejecutada y verificada en CI/laboratorio con commit trazable.

| # | Escenario reproducible | Control validado | Resultado medido | Evidencia |
| :---: | :--- | :--- | :---: | :--- |
| **1** | Imagen sin firma o firmada por repo ajeno vía Repo 2 | Kyverno 1.20 `ImageValidatingPolicy` | ⏳ Pendiente (Sem. 7–8) | — |
| **2** | Pod privilegiado o con `hostPath` | Kyverno `ValidatingPolicy` (CEL Restricted) | ⏳ Pendiente (Sem. 7–8) | — |
| **3** | Conexión saliente desde PostgreSQL a internet | `NetworkPolicy` sobre Cilium/Calico | ⏳ Pendiente (Sem. 7–8) | — |
| **4** | Comportamiento anómalo en runtime (pod canario) | Falco eBPF → Loki/Grafana | ⏳ Pendiente (Sem. 9–10) | — |
| **5** | Reintento concurrente + claves distintas + migraciones actualizables v0/v1 con *backfill* + FKs compuestas (`23503`) + trigger `P0002` + RLS y grants de columna (`42501`) + 6/6 controles SQL de `ReconcileLedger` + fairness lecturas/escrituras (`429`/`503`) + CLI `exit 3` + `SDK → HTTP → PG17` | Ledger ACID, anti-BOLA, `govulncheck`, Betterleaks v2.0.3 (árbol, rango Git y auto-test real de `pre-commit`), `distroless/static-debian13:nonroot`, PVR y branch protection `main` (`enforce_admins=true`) | ✅ Verificado en CI (2026-12-29 · Go `1.27.5` · Unit/`-race`: **37 PASS** + `make -s dev-token` 1 línea · PG17: **43 PASS, 0 SKIP** incluyendo 6/6 SQL `ReconcileLedger` y upgrades v0/v1 · `govulncheck v1.11.0`: sin hallazgos alcanzables reportados en esta ejecución · Betterleaks `v2.0.3`: 506 reglas, `pre-commit` real `1/2/0` · Imagen: `nonroot:nonroot`, `inspect .Size` 5,01 MB / `save\|gzip` 4,99 MB, `--issue-dev-token` ausente `exit 2` · `main` protegida con **`enforce_admins=true`** + PVR habilitado) | [PR `#2`](https://github.com/miguel-rf/aegispay-api/pull/2) · [Commit `ed06031f`](https://github.com/miguel-rf/aegispay-api/commit/ed06031f4d88d79e0679b84e5337070fb1dd7868) · [CI Run `#52511533547`](https://github.com/miguel-rf/aegispay-api/actions/runs/52511533547) |
| **5b** | **ASPM Golden Gate + Benchmark + Self-Audit + OWASP ZAP DAST (Semanas 3–4):** ejecución cruzada `aegispay-api` → `aegispay-golden-pipelines@v0.1.0` → `aegispay-sec-engine@v0.1.0` | `sec-engine gate` (cero deps, deduplicación alias/`related` KEV, OpenVEX, excepciones caducadas, baseline diff, *fail-closed*), `harden-runner v2.24.1`, `actionlint v1.7.12`, `zizmor v1.34.0 --persona=auditor`, Semgrep custom offline y OWASP ZAP 2.17.1 | ✅ Verificado en CI (2026-12-30 · **Repo 5 Benchmark:** `18→12` deduplicados, `TP=7/FP=0/FN=0/TN=5`, **Precision 100 % · Recall 100 %**, imagen `3,94 MB` · **Repo 2 Self-Audit:** `zizmor` **0 hallazgos**, `actionlint` 0 avisos, Semgrep custom **`6/6` tests** · **Repo 1 PR #3:** 5/5 checks en verde, **ASPM Gate `🟢 PASS`** `0` bloqueados / `1` informativo, **OWASP ZAP 2.17.1:** **`119 PASS / 0 FAIL / 1 WARN`** · `enforce_admins=true` + PVR en Repos 1, 2 y 5) | [Repo 5 Run `#52759925296`](https://github.com/miguel-rf/aegispay-sec-engine/actions/runs/52759925296) · [Repo 2 Run `#52761559628`](https://github.com/miguel-rf/aegispay-golden-pipelines/actions/runs/52761559628) · [Repo 1 PR `#3`](https://github.com/miguel-rf/aegispay-api/pull/3) · [Golden Gate Run `#52762290778`](https://github.com/miguel-rf/aegispay-api/actions/runs/52762290778) |
| **6** | Rotación y expiración de credenciales PostgreSQL (incluido cierre abrupto) | Vault Agent Injector (`revokeOnShutdown` + TTL corto) | ⏳ Pendiente (Sem. 9–10) | — |
| **7** | Pérdida simulada de base de datos + conciliación `ReconcileLedger` | Resiliencia DORA Art. 12 (**RTO / RPO medidos**) | ⏳ Pendiente (Sem. 9–10) | — |
| **8** | Interrupción controlada del servicio de pagos | `aegispay-sec-engine assess` + `report` (borrador DORA) | ⏳ Pendiente (Sem. 13–14) | — |

---

## 5. Documentación viva

* **Modelo de amenazas (STRIDE):** [docs/threat-model/STRIDE.md](docs/threat-model/STRIDE.md)
* **Decisiones de arquitectura (ADRs):**
  * [ADR-001: Alcance normativo europeo (DORA, RTS 2024/1774, CRA C/2026/6013, NIS2 y ENS)](docs/adr/ADR-001-regulatory-scope-dora-cra-nis2-ens.md)
  * [ADR-002: Betterleaks v2, hook único y runbook de revocación](docs/adr/ADR-002-betterleaks-pre-commit-and-revocation.md)
  * [ADR-003: Firma JWT (HS256 en laboratorio vs. arquitectura asimétrica JWKS)](docs/adr/ADR-003-jwt-signing-and-issuer-boundary.md)
  * [ADR-004: Arquitectura ASPM de `aegispay-sec-engine` (cero dependencias, alias/`related` KEV y matriz `gate`)](docs/adr/ADR-004-aspm-sec-engine-architecture-and-decision-matrix.md)
  * [ADR-005: Hardening de Golden Pipelines (`zizmor`, `actionlint`, `harden-runner`, Semgrep offline y OWASP ZAP DAST)](docs/adr/ADR-005-golden-pipelines-hardening-and-self-audit.md)
