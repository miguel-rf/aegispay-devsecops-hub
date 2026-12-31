# ADR-005: Hardening de Golden Pipelines (Repo 2 `v0.1.2`), anti-PPE, auto-auditoría `zizmor` y DAST autenticado

* **Estado:** Aceptado (`v0.1.2` — diciembre 2026)
* **Fecha:** 2026-12-31
* **Afecta a:** Repo 2 (`aegispay-golden-pipelines`) y todos los servicios consumidores (empezando por Repo 1 `aegispay-api`)

---

## Contexto

Un pipeline CI/CD comprometido invalida todos los controles de la aplicación (*OWASP CI/CD Top 10*). Además:
* Consumir workflows reutilizables por ramas mutables (`@main`) o contenedores por etiqueta mutable (`:latest` / `:1.190.0` sin digest) abre vectores de cadena de suministro.
* En Pull Requests, leer `.aegispay/sec-policy.json`, `.aegispay/exceptions.json`, `.aegispay/vex.openvex.json` o `.betterleaks.toml` desde la rama del autor permitiría a una PR debilitar sus propias reglas (*Poisoned Pipeline Execution*, **CICD-SEC-4**).
* Un escaneo DAST de OWASP ZAP sin autenticación válida contra una API protegida con JWT solo evalúa respuestas `401` y no la lógica de negocio; además, en ZAP (`HttpSenderAuthHeaderListener.java`), `ZAP_AUTH_HEADER_SITE` compara contra `getHostName()` **sin puerto** (`127.0.0.1`, no `127.0.0.1:8080`).

---

## Decisión

1. **Controles obligatorios de hardening en todos los workflows (Repos 1, 2 y 5):**
   * **Pinning inmutable por SHA de 40 caracteres** en cada `uses:` y **pinning por `@sha256:`** en todas las imágenes de contenedor (`semgrep/semgrep:1.190.0@sha256:7addb2e7...`, `ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1...`, `postgres:17-alpine@sha256:84962f84...`).
   * **`permissions: {}`** a nivel de workflow, `contents: read` por job, `concurrency:` con cancelación, `persist-credentials: false` en todos los `actions/checkout` y `cache: false` en `actions/setup-go`.
   * **Cero inyección de plantillas (`template-injection`):** todo `inputs.*` y `github.event.*` pasa exclusivamente por variables `env:` entrecomilladas.
   * **`step-security/harden-runner` (`v2.24.1`)** en modo `audit` en cada job de Golden Pipelines y subida curada de artefactos con `if-no-files-found: error`.
2. **Controles anti-PPE en `go-service-pr-gate.yml` (`v0.1.2`):**
   * En eventos `pull_request`, todos los archivos de gobernanza (`.aegispay/*`, `.betterleaks.toml`, `.semgrepignore`) se cargan estrictamente desde **`PR_BASE_SHA`** (sobrescribiendo la copia del workspace y copiándolos a `/tmp/aegispay-guardrails`).
   * Se **bloquean** nuevas supresiones inline añadidas en el diff de la PR (`betterleaks:allow`, `gitleaks:allow`, `nosemgrep`, `trivy:ignore`) y se emite `::warning::` visible cuando la PR modifica guardrails o workflows.
   * Cada escáner escribe en un subdirectorio dedicado (`/tmp/aegispay-out/*`), Betterleaks pasa **ambos** informes (`fs.json` y `git.json`) a `sec-engine`, y Semgrep OSS corre aislado con `--network=none --disable-version-check` ejecutando la regla SQLi en **`mode: taint`**.
   * *Límite honesto documentado en [STRIDE T-13](../threat-model/STRIDE.md):* en cuentas personales de GitHub no existen *Organization Required Workflows Rulesets*, por lo que modificaciones directas al workflow invocador de una PR se mitigan mediante `::warning::`, revisión humana y protección `enforce_admins: true` en `main`.
3. **Auto-auditoría continua en Repos 1, 2 y 5:**
   * **`actionlint v1.7.12`** (con `shellcheck` integrado).
   * **`zizmor v1.34.0 --offline --persona=auditor`** sobre `.github/workflows/` tras comprobar el **SHA-256** del tarball (`00033f081cb32597a3b65c1eb127d463fa2ea3a568ff3f0c0a0b7eeb4c0fed50`), exigiendo **`0` hallazgos**.
   * **`semgrep --network=none --test`** sobre las [6 reglas fintech Go locales](https://github.com/miguel-rf/aegispay-golden-pipelines/blob/main/rules/semgrep/go-fintech-security.yaml) (SQLi *taint mode*, TLS inseguro/1.0/1.1, JWT `WithoutClaimsValidation`, `ListenAndServeTLS`, flotantes monetarios).
   * **Auto-test del evaluador `jq` de ZAP** sobre informes sintéticos positivo (`High=1`) y negativo (`Warn=0`).
4. **DAST autenticado y *fail-closed* con OWASP ZAP 2.17.1 (`api-dast-zap.yml` `v0.1.2`):**
   * Compila la API en loopback (`--memory` con secreto JWT efímero aislado del contenedor ZAP) y emite un JWT de 15 min mediante `cmd/devtoken`.
   * Ejecuta un **pre-flight autenticado** verificando respuestas `200`/`201` en las **4/4 rutas protegidas** (`/v1/accounts`, `POST /v1/payments`, `GET /v1/payments/{id}`, `/v1/audit-events`).
   * Lanza ZAP con `-z "-silent"`, `ZAP_AUTH_HEADER_SITE=127.0.0.1` (hostname sin puerto conforme a `HttpSenderAuthHeaderListener.java`) y redacta el token de los informes antes de subir el artefacto.
   * **Falla en cerrado (`exit 1`)** ante cualquier alerta `High` (`riskcode >= 3`), fallo operativo de ZAP **o regresión de autenticación** (`auth_401_logged > 0` o `zap_401_instances > 0`).

---

## Evidencia medida (`v0.1.1` → `v0.1.2`)

* **Auto-auditoría de Repo 2 ([PR `#1`](https://github.com/miguel-rf/aegispay-golden-pipelines/pull/1) · [Run `#52789847154`](https://github.com/miguel-rf/aegispay-golden-pipelines/actions/runs/52789847154) → [PR `#2`](https://github.com/miguel-rf/aegispay-golden-pipelines/pull/2) · [Run `#52924847038`](https://github.com/miguel-rf/aegispay-golden-pipelines/actions/runs/52924847038) · tag `v0.1.2` `1dd0c83a`):**
  * `actionlint v1.7.12`: `0` avisos.
  * `zizmor v1.34.0 --persona=auditor` (SHA-256 verificado): **`No findings to report. Good job!`**.
  * `Betterleaks v2.0.3`: `506` reglas limpio.
  * `semgrep --network=none --test` (SQLi *taint mode*): **`6/6` tests en verde**.
  * Auto-test ZAP gate `jq`: `high_report_count=1 (expected 1), warn_report_count=0 (expected 0)`.
* **Integración en `aegispay-api` `main` ([PR `#4`](https://github.com/miguel-rf/aegispay-api/pull/4) + [PR `#5`](https://github.com/miguel-rf/aegispay-api/pull/5) · commit `30b9d3dc` · [Golden Gate Run `#52925535730`](https://github.com/miguel-rf/aegispay-api/actions/runs/52925535730) · [CI Run `#52925535013`](https://github.com/miguel-rf/aegispay-api/actions/runs/52925535013)):**
  * `zizmor v1.34.0 --persona=auditor` en Repo 1: **`0` hallazgos** (cubriendo `ci.yml` y `devsecops-golden-gate.yml`).
  * `ASPM Golden Gate` (`sec-engine 0.1.1+997d3140`): **`🟢 PASS`** (`4/4` escáneres `ok`, CISA KEV live `1.882` entradas, `0` bloqueos, `1` informativo).
  * `OWASP ZAP 2.17.1 Authenticated OpenAPI DAST`: pre-flight `4/4` rutas, **`114 PASS / 0 FAIL / 0 WARN`**, **`High=0 Medium=0 Low=0`**, **`auth_401_logged=0`** y **`zap_401_instances=0`** (tras corregir `ZAP_AUTH_HEADER_SITE=127.0.0.1`, bajando desde `832` rechazos `401` detectados por nuestra propia telemetría en `v0.1.1`).
