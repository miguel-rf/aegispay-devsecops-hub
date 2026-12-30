# ADR-005: Hardening de Golden Pipelines (Repo 2), auto-auditoría `zizmor`/`actionlint` y DAST OpenAPI

* **Estado:** Aceptado (v0.1 — diciembre 2026)
* **Fecha:** 2026-12-30
* **Afecta a:** Repo 2 (`aegispay-golden-pipelines`) y todos los servicios consumidores (empezando por Repo 1 `aegispay-api`)

---

## Contexto

Un pipeline CI/CD comprometido invalida todos los controles de la aplicación (*OWASP CI/CD Top 10*). Además, delegar el consumo de workflows reutilizables por ramas mutables (`@main`) o usar Actions sin fijar por SHA introduce riesgo de compromiso silencioso de cadena de suministro.

---

## Decisión

1. **Controles obligatorios en todos los workflows reutilizables (`aegispay-golden-pipelines`):**
   * **Pinning inmutable por commit SHA de 40 caracteres** en cada `uses:` (tanto acciones de terceros como llamadas entre repositorios de AegisPay).
   * **`permissions: {}`** a nivel de workflow y permisos mínimos por job (`contents: read`).
   * **`persist-credentials: false`** en todos los `actions/checkout` (evita fuga de credenciales en artefactos, regla `artipacked`).
   * **Cero inyección de plantillas (`template-injection`):** toda entrada `${{ inputs.* }}` o contexto `${{ github.event.* }}` se transfiere exclusivamente mediante variables `env:` entrecomilladas.
   * **`step-security/harden-runner` (`v2.24.1`)** en cada job auditando el tráfico saliente (*egress*) y `cache: false` en `setup-go` dentro de PRs.
2. **Auto-auditoría continua del propio Repo 2:**
   * **`actionlint v1.7.12`** (incluyendo `shellcheck` integrado sobre todos los bloques `run:`).
   * **`zizmor v1.34.0 --offline --persona=auditor`** sobre `.github/workflows/` exigiendo **0 hallazgos** (ni siquiera avisos `low`).
   * **`semgrep --test`** sobre las [6 reglas fintech Go locales](https://github.com/miguel-rf/aegispay-golden-pipelines/blob/main/rules/semgrep/go-fintech-security.yaml) (`--metrics=off`, cero token externo, montaje `:ro`).
3. **Dos workflows reutilizables independientes en v0.1 (`b390fc59`):**
   * `go-service-pr-gate.yml`: orquesta Betterleaks v2 (árbol + rango Git), `govulncheck` SARIF, Trivy JSON (`vuln,misconfig`, `ignore-unfixed: false`) y Semgrep offline → **`aegispay-sec-engine gate`** (*fail-closed* con `$GITHUB_STEP_SUMMARY` y subida de evidencias).
   * `api-dast-zap.yml`: compila y levanta la API en loopback (`--memory` con secreto JWT efímero) y ejecuta **OWASP ZAP 2.17.1** contra `api/openapi.yaml`.
4. **Preparación directa para Semanas 5–6 (Supply Chain):** la estructura de workflow reutilizable aislado por SHA deja listo el terreno para añadir `Syft` (CycloneDX), firma keyless `Cosign OIDC`, `actions/attest` (SLSA) y apertura de PR GitOps vía GitHub App de 1 h hacia Repo 4.

---

## Evidencia medida (v0.1.0)

* **Auto-auditoría de Repo 2 ([CI Run `#52761559628`](https://github.com/miguel-rf/aegispay-golden-pipelines/actions/runs/52761559628)):** `actionlint v1.7.12` limpio, **`zizmor 1.34.0 --persona=auditor`: `No findings to report. Good job!`**, `Betterleaks v2.0.3` limpio (`506` reglas), `semgrep --test`: **`6/6` tests en verde**, branch protection `enforce_admins=True` y tag `v0.1.0`.
* **Integración real en `aegispay-api` ([PR `#3`](https://github.com/miguel-rf/aegispay-api/pull/3) · [Run `#52762290778`](https://github.com/miguel-rf/aegispay-api/actions/runs/52762290778)):**
  * `ASPM Golden Gate`: **`🟢 PASS`** (`0` bloqueados, `0` en revisión, `1` informativo).
  * `OWASP ZAP 2.17.1 OpenAPI DAST`: **`119 PASS`, `0 FAIL`, `1 WARN`** (`Cross-Origin-Resource-Policy`).
