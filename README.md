# AegisPay — Ecosistema DevSecOps End-to-End (Hub Central)

[![Alcance](https://img.shields.io/badge/Normativa-DORA%20%7C%20CRA%20%7C%20RTS%202024%2F1774-blue)](#3-marco-regulatorio-europeo)
[![Stack](https://img.shields.io/badge/Stack-Go%20%7C%20Python%20%7C%20Azure%20%7C%20K8s%20%7C%20GH%20Actions-informational)](#2-mapa-de-repositorios)
[![Estado](https://img.shields.io/badge/Fase-Semanas%201--4%20Cerradas%20(v0.1.2%2Fv0.1.3)-brightgreen)](#4-panel-de-verificaci%C3%B3n-y-evidencias-medibles)

**AegisPay** es un laboratorio DevSecOps end-to-end con datos sintéticos (sin tarjetas ni dinero real) que simula una **entidad de pago autorizada en España** (DORA) con distribución comercial modelada de `aegispay-cli` y `pkg/sdk` para comercios de la UE (CRA). Está dividido en **5 repositorios especializados** + este Hub de arquitectura, gobernanza y evidencias medibles.

---

## 1. Arquitectura global del ecosistema (Estado Objetivo — Semanas 1–16)

```mermaid
flowchart LR
    R1["1. aegispay-api + cli-sdk\nGo: Idempotencia, Ledger ACID, FKs compuestas\npre-commit Betterleaks v2"] -->|Invoca reusable workflow SHA| R2["2. aegispay-golden-pipelines\nGH Actions + harden-runner + actions/attest"]
    R2 -->|Trivy JSON + govulncheck + Semgrep taint| R5["5. aegispay-sec-engine (Go)\ngate / watch / assess / report"]
    R5 -->|PR Gate anti-PPE + KEV-first| R1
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

> Consulta también el diagrama del **estado implementado hoy (Semanas 1–4)** en [docs/threat-model/STRIDE.md](docs/threat-model/STRIDE.md#21-estado-actual-implementado-semanas-14--codespaces--ci).

---

## 2. Mapa de repositorios

| Repo | Nombre | Stack principal | Responsabilidad | Estado |
| :---: | :--- | :--- | :--- | :---: |
| **0** | [`aegispay-devsecops-hub`](https://github.com/miguel-rf/aegispay-devsecops-hub) | Markdown, Mermaid, STRIDE (`T-01`–`T-13`), ADRs | Documentación de arquitectura, modelo de amenazas, ADRs (`ADR-001` a `ADR-005`) y tablero de evidencias reales | 🟢 Activo (Sem. 1–4) |
| **1** | [`aegispay-api`](https://github.com/miguel-rf/aegispay-api) | **Go 1.27**, PostgreSQL 17 (`@sha256`), `distroless/static-debian13`, Betterleaks v2.0.3 (`--no-allow-signatures`), `zizmor` | API fintech (idempotencia, ledger ACID, migraciones actualizables v0/v1, FKs compuestas, RLS, grants de columna, buckets independientes de fairness lectura/escritura, CLI `exit 3`, `cmd/devtoken`, `.aegispay/betterleaks.ignore`) integrada al **Golden Gate `v0.1.3` + `sec-engine v0.1.2`** | 🟢 Activo `774efe05` (Sem. 1–4) |
| **2** | [`aegispay-golden-pipelines`](https://github.com/miguel-rf/aegispay-golden-pipelines) | **GitHub Actions**, `harden-runner`, `actionlint`, `zizmor` (SHA-256), Semgrep *taint mode* (`@sha256`, `--network=none`, `--disable-nosem`, `comm -23`), `GOWORK=off govulncheck`, Trivy JSON, OWASP ZAP 2.17.1 (`@sha256`) | Workflows reutilizables endurecidos (SHA-pinned, anti-evasión nativo en escáneres, PRs `governance_only`, `zizmor` 0 hallazgos), ASPM Gate y ZAP DAST autenticado con prueba de pagos reales y supervivencia (`v0.1.3`); Supply Chain (Syft/Cosign/SLSA/GitHub App) en Sem. 5–6 | 🟢 Activo `v0.1.3` (`f158fcf6`) |
| **3** | `aegispay-cloud-azure` | **Azure**, Terraform/OpenTofu, OPA Rego, Azure Policy `Deny`, **Python**, Prowler | Landing Zone segura, Entra ID OIDC, prevención + auto-remediación y despliegue temporal AKS | ⏳ Semanas 11–12 |
| **4** | `aegispay-k8s-platform` | **Kubernetes** (`kind`+Cilium / AKS), ArgoCD, **Kyverno 1.20+**, Vault Injector, Falco, Loki/Grafana | Despliegue Zero Trust, verificación Cosign anti-Confused Deputy, secretos por pod y resiliencia DORA Art. 12 | ⏳ Semanas 7–10 |
| **5** | [`aegispay-sec-engine`](https://github.com/miguel-rf/aegispay-sec-engine) | **Go 1.27** (cero módulos externos en `go.mod`, `distroless` 3,97 MB) | Motor ASPM **`gate` (`v0.1.2` activo)**: deduplicación en 2 fases no transitivas, OSV por paquete + `partial`, KEV-first *fail-closed* con validación de IDs `CVE-`, coherencia Betterleaks `exit_code=10` y `ValueHash`, `path` en excepciones SAST/misconfig, desempate OpenVEX, `orReview` monotónico y SARIF 2.1.0. `watch`/`assess`/`report` en Sem. 13–14 | 🟢 Activo `v0.1.2` (`0c13496e`) |

---

## 3. Marco regulatorio europeo

AegisPay es un laboratorio con datos sintéticos. Para evaluar **DORA** se simula una entidad de pago autorizada en España; para evaluar el **CRA** se modela la distribución comercial de `aegispay-cli` y `pkg/sdk` a comercios de la UE y se documenta el papel de la API en sus funciones. Las obligaciones se evalúan por entidad, producto, versión y fecha de comercialización. Las evidencias técnicas acreditan controles concretos dentro del laboratorio.

* Detalle completo con enlaces primarios al DOUE/BOE y análisis de **DORA**, **RTS 2024/1774 (arts. 10, 12, 17)**, **CRA (`C/2026/6013`)**, **NIS2** y **ENS** en [ADR-001](docs/adr/ADR-001-regulatory-scope-dora-cra-nis2-ens.md).

---

## 4. Panel de verificación y evidencias medibles

> **Principio de rigor:** Ninguna cifra se publica hasta que ha sido ejecutada y verificada en CI/laboratorio con commit trazable en `main`.

| # | Escenario reproducible | Control validado | Resultado medido | Evidencia |
| :---: | :--- | :--- | :---: | :--- |
| **1** | Imagen sin firma o firmada por repo ajeno vía Repo 2 | Kyverno 1.20 `ImageValidatingPolicy` | ⏳ Pendiente (Sem. 7–8) | — |
| **2** | Pod privilegiado o con `hostPath` | Kyverno `ValidatingPolicy` (CEL Restricted) | ⏳ Pendiente (Sem. 7–8) | — |
| **3** | Conexión saliente desde PostgreSQL a internet | `NetworkPolicy` sobre Cilium/Calico | ⏳ Pendiente (Sem. 7–8) | — |
| **4** | Comportamiento anómalo en runtime (pod canario) | Falco eBPF → Loki/Grafana | ⏳ Pendiente (Sem. 9–10) | — |
| **5** | Reintento concurrente + claves distintas + migraciones actualizables v0/v1 con *backfill* + FKs compuestas (`23503`) + trigger `P0002` + RLS y grants de columna (`42501`) + 6/6 controles SQL de `ReconcileLedger` + buckets independientes de fairness lectura/escritura (`429`/`503`) + CLI `exit 3` + `SDK → HTTP → PG17` | Ledger ACID, anti-BOLA, `GOWORK=off govulncheck`, Betterleaks v2.0.3 (`--no-allow-signatures` + `.aegispay/betterleaks.ignore`, sin marcas inline, auto-test `pre-commit`), `actionlint` + `zizmor`, `postgres:17-alpine@sha256`, `distroless/static-debian13:nonroot`, PVR y `main` protegida (`enforce_admins=true`) | ✅ Verificado en `main` (2026-12-31 · Go `1.27.5` `check-latest` · Unit/`-race`: **37 PASS** incluyendo aislamiento bidireccional R/W + `make -s dev-token` 1 línea · PG17 (`@sha256:84962f84`): **43 PASS, 0 SKIP** incluyendo 6/6 SQL `ReconcileLedger` y upgrades v0/v1 · `actionlint v1.7.12` + `zizmor v1.34.0 --persona=auditor`: **`0` hallazgos** · Betterleaks `v2.0.3 --no-allow-signatures`: limpio (`pre-commit` real `1/2/0`) · Imagen: `nonroot:nonroot`, `inspect .Size` 5,01 MB / `save\|gzip` 4,99 MB, `--issue-dev-token` ausente `exit 2` · `main` protegida con **`enforce_admins=true`** + 5 checks + PVR) | [PR `#6`](https://github.com/miguel-rf/aegispay-api/pull/6) · [PR `#7`](https://github.com/miguel-rf/aegispay-api/pull/7) · [Commit `774efe05`](https://github.com/miguel-rf/aegispay-api/commit/774efe05b068bd4ec03651dd44ac5517ec6c71dd) · [CI `main` `#52949954138`](https://github.com/miguel-rf/aegispay-api/actions/runs/52949954138) |
| **5b** | **ASPM Golden Gate + Conformidad + Anti-evasión + Self-Audit + OWASP ZAP Auth+Payments DAST (Semanas 3–4 cerradas `v0.1.2`/`v0.1.3`):** ejecución cruzada `aegispay-api` → `aegispay-golden-pipelines@v0.1.3` → `aegispay-sec-engine@v0.1.2` | `sec-engine gate v0.1.2` (cero módulos externos, deduplicación en 2 fases, OSV por paquete + `partial`, KEV-first *fail-closed*, coherencia Betterleaks `rc=10`, `ValueHash`, `path` en excepciones, desempate OpenVEX, `orReview`), anti-evasión nativo (`--no-allow-signatures`, `GOWORK=off`, Semgrep `--disable-nosem` + `comm -23`), PRs `governance_only`, `harden-runner v2.24.1`, `actionlint` + `zizmor` en Repos 1/2/5 y ZAP 2.17.1 DAST autenticado con prueba de pagos reales y supervivencia | ✅ Verificado en `main` (2026-12-31 · **Repo 5 `v0.1.2` (`0c13496e`):** **`35` PASS `-race`**, **suite de conformidad `18→12`: `12/12` decisiones etiquetadas (`7` bloqueos esperados)**, 90 pares monotónicos + 6 permutaciones dedup + OSV por paquete/partial + KEV + VEX tie, bloqueo real en vivo sobre stdlib `go1.27.0` (`rc=1`), `zizmor` `0` hallazgos, imagen `3,97 MB` · **Repo 2 `v0.1.3` (`f158fcf6`):** `zizmor` **`0` hallazgos**, `actionlint` `0` avisos, Semgrep *taint mode* **`6/6` tests**, auto-test ZAP `high=1 / warn=0 / empty_obj_rejected=true` · **Repo 1 `main` (`774efe05`):** 5/5 checks en verde, **ASPM Gate `🟢 PASS`** (`0.1.2+0c13496e`, `4/4` escáneres `ok` + **CISA KEV live `1.882` entradas**, `0` bloqueos / `1` informativo `DS-0026`), **OWASP ZAP 2.17.1 Auth DAST:** pre-flight `4/4` rutas, `/readyz` `200` sin *panic*, **`114 PASS / 0 FAIL / 0 WARN`**, `High=0 Medium=0 Low=0`, **`zap_payments_created=1`**, **`idem_409_logged=105`**, **`auth_401_logged=0`** y **`zap_401_instances=0`** · `enforce_admins=true` + PVR en Repos 1, 2 y 5) | [Repo 5 `v0.1.2` `main` `#52949018780`](https://github.com/miguel-rf/aegispay-sec-engine/actions/runs/52949018780) · [Repo 2 `v0.1.3` `main` `#52949374213`](https://github.com/miguel-rf/aegispay-golden-pipelines/actions/runs/52949374213) · [Repo 1 `main` Golden Gate `#52949954766`](https://github.com/miguel-rf/aegispay-api/actions/runs/52949954766) |
| **6** | Rotación y expiración de credenciales PostgreSQL (incluido cierre abrupto) | Vault Agent Injector (`revokeOnShutdown` + TTL corto) | ⏳ Pendiente (Sem. 9–10) | — |
| **7** | Pérdida simulada de base de datos + conciliación `ReconcileLedger` | Resiliencia DORA Art. 12 (**RTO / RPO medidos**) | ⏳ Pendiente (Sem. 9–10) | — |
| **8** | Interrupción controlada del servicio de pagos | `aegispay-sec-engine assess` + `report` (borrador DORA) | ⏳ Pendiente (Sem. 13–14) | — |

---

## 5. Documentación viva

* **Modelo de amenazas (STRIDE `T-01`–`T-13`):** [docs/threat-model/STRIDE.md](docs/threat-model/STRIDE.md)
* **Decisiones de arquitectura (ADRs):**
  * [ADR-001: Alcance normativo europeo (DORA, RTS 2024/1774, CRA C/2026/6013, NIS2 y ENS)](docs/adr/ADR-001-regulatory-scope-dora-cra-nis2-ens.md)
  * [ADR-002: Betterleaks v2, hook único y runbook de revocación](docs/adr/ADR-002-betterleaks-pre-commit-and-revocation.md)
  * [ADR-003: Firma JWT (HS256 en laboratorio + `cmd/devtoken` segregado vs. JWKS asimétrico)](docs/adr/ADR-003-jwt-signing-and-issuer-boundary.md)
  * [ADR-004: Arquitectura ASPM de `aegispay-sec-engine` `v0.1.2` (deduplicación 2 fases, OSV por paquete y matriz monotónica)](docs/adr/ADR-004-aspm-sec-engine-architecture-and-decision-matrix.md)
  * [ADR-005: Hardening de Golden Pipelines `v0.1.3` (anti-evasión nativo, PRs de gobernanza y OWASP ZAP DAST verificado)](docs/adr/ADR-005-golden-pipelines-hardening-and-self-audit.md)
