# AegisPay — Ecosistema DevSecOps End-to-End (Hub Central)

[![Alcance](https://img.shields.io/badge/Normativa-DORA%20%7C%20CRA%20%7C%20NIS2%20%7C%20ENS-blue)](#3-marco-regulatorio-europeo)
[![Stack](https://img.shields.io/badge/Stack-Go%20%7C%20Python%20%7C%20Azure%20%7C%20K8s%20%7C%20GH%20Actions-informational)](#2-mapa-de-repositorios)
[![Estado](https://img.shields.io/badge/Fase-Semana%201%20En%20Construcci%C3%B3n-yellow)](#4-panel-de-verificaci%C3%B3n-y-evidencias-medibles)

**AegisPay** es un ecosistema DevSecOps completo que simula una entidad europea de pagos B2B (operando exclusivamente con dinero ficticio y datos sintéticos, sin tarjetas reales). Está diseñado como un **sistema de producción reproducible** dividido en **5 repositorios especializados** + este Hub de arquitectura, gobernanza y evidencias.

---

## 1. Arquitectura global del ecosistema

```mermaid
flowchart LR
    R1["1. aegispay-api + cli-sdk\nGo: Idempotencia, Ledger ACID, Anti-BOLA\npre-commit Betterleaks"] -->|Invoca reusable workflow SHA| R2["2. aegispay-golden-pipelines\nGH Actions + harden-runner + actions/attest"]
    R2 -->|Trivy JSON + govulncheck + Semgrep| R5["5. aegispay-sec-engine (Go)\ngate / watch / assess / report"]
    R5 -->|PR Gate diferencial vs main| R1
    R2 -->|Imagen + SBOM + Firma OIDC + Provenance| REG["GHCR Registry\nArtefactos firmados"]
    R2 -->|Token 1h GitHub App -> PR sha256| R4["4. aegispay-k8s-platform\nArgoCD + Kyverno 1.20.1 + Vault + Falco + Cilium"]
    R3["3. aegispay-cloud-azure\nTerraform + Entra OIDC + Azure Policy Deny + AKS"] -->|Identidad OIDC + Key Vault + AKS| R4
    R3 -->|Drift reactivo -> Event Grid| PY["Azure Function Python\nIdempotente + pytest/mypy/ruff"]
    REG -->|ImageValidatingPolicy Fulcio v2| R4
    R4 -->|CronJob + Monitor externo| R5
    R4 -->|Falco eBPF + Incidentes| R5
    R5 -->|Borradores DORA/CRA + Revision humana| OBS["Evidencias & Observabilidad\nGrafana/Loki + Backups RTO/RPO"]
    PY -->|Alerta drift remediado| OBS
```

---

## 2. Mapa de repositorios

| Repo | Nombre | Stack principal | Responsabilidad | Estado |
| :---: | :--- | :--- | :--- | :---: |
| **0** | [`aegispay-devsecops-hub`](https://github.com/miguel-rf/aegispay-devsecops-hub) | Markdown, Mermaid, STRIDE, ADRs | Documentación de arquitectura, modelo de amenazas, ADRs y tablero de evidencias reales | 🟢 Iniciado (Semana 1) |
| **1** | [`aegispay-api`](https://github.com/miguel-rf/aegispay-api) | **Go**, PostgreSQL, `distroless`, Betterleaks | API fintech (idempotencia, ledger de doble partida ACID, anti-BOLA, auditoría, `-race`) + `aegispay-cli` / SDK | 🟢 Iniciado (Semana 1) |
| **2** | `aegispay-golden-pipelines` | **GitHub Actions**, `harden-runner`, Semgrep, `govulncheck`, Trivy, ZAP, Syft, Cosign, `actions/attest` | Workflows reutilizables endurecidos, cadena de suministro y entrega GitOps vía GitHub App | ⏳ Semanas 3–6 |
| **3** | `aegispay-cloud-azure` | **Azure**, Terraform/OpenTofu, OPA Rego, Azure Policy `Deny`, **Python**, Prowler | Landing Zone segura, Entra ID OIDC, prevención + auto-remediación y despliegue temporal AKS | ⏳ Semanas 11–12 |
| **4** | `aegispay-k8s-platform` | **Kubernetes** (`kind`+Cilium / AKS), ArgoCD, **Kyverno 1.20.1+**, Vault Injector, Falco, Loki/Grafana | Despliegue Zero Trust, verificación Fulcio v2 anti-Confused Deputy, secretos por pod y resiliencia DORA Art. 12 | ⏳ Semanas 7–10 |
| **5** | `aegispay-sec-engine` | **Go** (CLI + CronJob K8s) | Motor ASPM (`gate`), vigilancia SBOM→OSV→KEV/EPSS (`watch`), evaluación (`assess`) y borradores DORA/CRA (`report`) | ⏳ Semanas 3–4 y 13–14 |

---

## 3. Marco regulatorio europeo

El alcance exacto y la separación entre **DORA**, **CRA (Comunicación CE C/2026/6013)**, **Directiva NIS2 (UE 2022/2555)** y **ENS** están detallados en [ADR-001](docs/adr/ADR-001-regulatory-scope-dora-cra-nis2-ens.md).

Resumen de activos:
* `aegispay-cli` y `pkg/sdk`: producto con elementos digitales (**CRA**).
* `aegispay-api`: interfaz consumida por el cliente (**potencial RDPS bajo CRA + DORA**).
* Ledger contable interno y gestión de infraestructura TIC (AKS, ArgoCD, Vault, Grafana, Kyverno, Trivy): **DORA** (incluido Art. 12 sobre copias de seguridad y recuperación).

---

## 4. Panel de verificación y evidencias medibles

> **Principio de rigor:** Ninguna cifra se publica hasta que ha sido medida y reproducida en laboratorio. Esta tabla se actualizará con resultados reales y enlaces a evidencias al completar cada fase.

| # | Escenario reproducible | Control validado | Resultado medido | Evidencia |
| :---: | :--- | :--- | :---: | :--- |
| **1** | Imagen sin firma o firmada por repo ajeno vía Repo 2 | Kyverno 1.20.1+ `ImageValidatingPolicy` (Fulcio v2) | ⏳ Pendiente (Sem. 7–8) | — |
| **2** | Pod privilegiado o con `hostPath` | Kyverno `ValidatingPolicy` (CEL Restricted) | ⏳ Pendiente (Sem. 7–8) | — |
| **3** | Conexión saliente desde PostgreSQL a internet | `NetworkPolicy` sobre Cilium/Calico | ⏳ Pendiente (Sem. 7–8) | — |
| **4** | Comportamiento anómalo en runtime (pod canario) | Falco eBPF → Loki/Grafana | ⏳ Pendiente (Sem. 9–10) | — |
| **5** | Reintento concurrente de pago con misma `Idempotency-Key` | Ledger ACID + `go test -race` (Repo 1) | 🟡 Listo para ejecutar en Codespaces | `aegispay-api/internal/ledger` |
| **6** | Rotación y expiración de credenciales PostgreSQL (incluido cierre abrupto) | Vault Agent Injector (`revokeOnShutdown` + TTL corto) | ⏳ Pendiente (Sem. 9–10) | — |
| **7** | Pérdida simulada de base de datos + verificación de saldo del ledger | Resiliencia DORA Art. 12 (**RTO / RPO medidos**) | ⏳ Pendiente (Sem. 9–10) | — |
| **8** | Interrupción controlada del servicio de pagos | `aegispay-sec-engine assess` + `report` (borrador DORA) | ⏳ Pendiente (Sem. 13–14) | — |

---

## 5. Documentación viva

* **Modelo de amenazas (STRIDE):** [docs/threat-model/STRIDE.md](docs/threat-model/STRIDE.md)
* **Decisiones de arquitectura (ADRs):**
  * [ADR-001: Alcance normativo (DORA, CRA C/2026/6013, NIS2 y ENS)](docs/adr/ADR-001-regulatory-scope-dora-cra-nis2-ens.md)
  * [ADR-002: Detección temprana de secretos con Betterleaks, pre-commit y runbook de revocación](docs/adr/ADR-002-betterleaks-pre-commit-and-revocation.md)
