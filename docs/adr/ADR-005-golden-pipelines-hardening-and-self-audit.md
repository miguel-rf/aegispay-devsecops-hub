# ADR-005: Hardening de Golden Pipelines (Repo 2 `v0.1.3`), anti-evasión nativo, PRs de gobernanza y DAST verificado

* **Estado:** Aceptado (`v0.1.3` — cierre Semanas 3–4, diciembre 2026)
* **Fecha:** 2026-12-31
* **Afecta a:** Repo 2 (`aegispay-golden-pipelines`) y todos los servicios consumidores (empezando por Repo 1 `aegispay-api`)

---

## Contexto

Un pipeline CI/CD comprometido o evasivo invalida los controles de la aplicación (*OWASP CI/CD Top 10*). En concreto:
* Perseguir marcas en línea (`betterleaks:allow`, `nosemgrep`) solo mediante regex sobre `git diff` es evadible (`.gitattributes -diff`, commits intermedios, bytes no UTF-8, `.semgrepignore` en subcarpetas, ficheros `> 1 MB`, carpetas `build/`/`test/`, enlaces simbólicos o un `go.work` que sombrea `go.mod`).
* Leer siempre excepciones/VEX únicamente desde `PR_BASE_SHA` provoca un bloqueo muerto cuando un nuevo CVE (o un parche de seguridad de la stdlib Go) afecta a `main`: ni siquiera la PR que añade la excepción puede fusionarse sin desactivar la protección de rama.
* En OWASP ZAP DAST, no comprobar la supervivencia de la API tras el escaneo hace que un *crash*/*panic* pase en verde, y carecer de UUIDs reales en `openapi.yaml` impide que ZAP ejercite `POST /v1/payments` más allá de la validación `400`.

---

## Decisión

1. **Hardening base en todos los workflows de CI (Repos 1, 2 y 5):**
   * **Pinning inmutable por SHA de 40 caracteres** en cada `uses:` (validando formato `^[0-9a-f]{40}$` en `sec_engine_ref` y `rules_ref` dentro del propio workflow reutilizable).
   * **Pinning por digest `@sha256:` en todas las imágenes de servicio y escáneres que ejecuta la CI** (`semgrep/semgrep:1.190.0@sha256:7addb2e7...`, `ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1...`, `postgres:17-alpine@sha256:84962f84...`). *(Las imágenes base de los `Dockerfile` se fijan por digest al inicio de la Semana 5, antes de firmar artefactos).*
   * **`permissions: {}`** a nivel de workflow, `contents: read` por job, `concurrency:`, `persist-credentials: false`, `cache: false`, **`check-latest: true`** en `actions/setup-go` (evita quedarse anclado a parches antiguos en caché del runner), cero `template-injection`, **`step-security/harden-runner v2.24.1`** y subida curada de artefactos con `if-no-files-found: error`.
2. **Anti-evasión nativo en los escáneres y PRs de gobernanza (`go-service-pr-gate.yml` `v0.1.3`):**
   * **Betterleaks v2:** ejecuta `--no-allow-signatures` (ignora cualquier marca inline) y aplica únicamente huellas de valor SHA-256 aprobadas en `.aegispay/betterleaks.ignore` (en `aegispay-api` se retiraron las 3 marcas inline `# betterleaks:allow` de `ci.yml`).
   * **`govulncheck`:** ejecuta con `GOWORK=off` (alineado con el build del `Dockerfile`).
   * **Semgrep OSS:** ejecuta `--network=none --disable-version-check --disable-nosem --max-target-bytes=0`, elimina `.semgrepignore` anidados en subdirectorios y aserta con `comm -23` que **todo fichero `.go` versionado no-test aparece en `.paths.scanned`** (bloqueando omisiones en `build/`, `test/` o enlaces simbólicos).
   * **Trivy/tfsec:** detecta anotaciones `trivy:*ignore` / `tfsec:ignore` mediante `git diff --text` imprimiendo únicamente conteo y rutas afectadas (nunca líneas crudas de código ni secretos en logs).
   * **Gobernanza y desbloqueo de CVEs en `main`:** `.aegispay/sec-policy.json` (obligatoria, falla en cerrado si falta), `.betterleaks.toml`, `.semgrepignore` y *baseline* proceden **siempre de `PR_BASE_SHA`**. Si una PR modifica **exclusivamente** `.aegispay/exceptions.json`, `.aegispay/vex.openvex.json` o `.aegispay/betterleaks.ignore` (`governance_only`), se evalúa con sus propias dispensas emitiendo un `::warning::` explícito. Los avisos de `.aegispay` (base) se separan de los de `.github/*` (que piden revisión manual según [STRIDE T-13](../threat-model/STRIDE.md)).
3. **Auto-auditoría continua en Repos 1, 2 y 5:**
   * `actionlint v1.7.12` (con `shellcheck`), `zizmor v1.34.0 --offline --persona=auditor` (tarball verificado por SHA-256, **`0` hallazgos**), Betterleaks `--no-allow-signatures`, `semgrep --network=none --test` (`6/6` tests con SQLi *taint mode*) y auto-test del validador `jq -es` + umbral `High` de ZAP (positivo, negativo y objeto `{}` rechazado).
4. **OWASP ZAP 2.17.1 DAST autenticado, con prueba de tráfico real y supervivencia (`api-dast-zap.yml` `v0.1.3`):**
   * Levanta `aegispay-api --memory` con secreto JWT efímero aislado del contenedor ZAP, emite JWT de 15 min vía `cmd/devtoken`, verifica pre-flight autenticado `4/4` rutas e **inyecta los UUIDs reales `op_id`/`set_id` en su copia de `openapi.yaml`**.
   * Ejecuta ZAP (`-z "-silent"`, `ZAP_AUTH_HEADER_SITE=127.0.0.1` sin puerto conforme a `HttpSenderAuthHeaderListener.java`).
   * Sanea el JWT hacia un directorio separado `/tmp/zap-sanitized/` (verificando ausencia del token antes de habilitar la subida de artefactos).
   * **Falla en cerrado (`exit 1`)** si: (a) la API muere o registra `panic:` tras el escaneo (`/readyz` != `200`), (b) `zap-report.json` incumple el esquema `jq -es`, (c) ZAP no creó **al menos 1 pago real tras el pre-flight** (`zap_payments_created < 1`), (d) existe cualquier rechazo `401` (`auth_401_logged > 0` o `zap_401_instances > 0`), o (e) hay cualquier alerta `High` (`riskcode >= 3`).

---

## Evidencia medida (`v0.1.3` · `f158fcf6`)

* **Auto-auditoría post-merge de Repo 2 ([Run `#52949374213`](https://github.com/miguel-rf/aegispay-golden-pipelines/actions/runs/52949374213) · [PR `#3`](https://github.com/miguel-rf/aegispay-golden-pipelines/pull/3) · tag `v0.1.3` `f158fcf6`):** `actionlint` `0` avisos, `zizmor v1.34.0 --persona=auditor` **`0` hallazgos**, Betterleaks `--no-allow-signatures` limpio (`506` reglas), Semgrep *taint mode* **`6/6` tests**, auto-test ZAP `high=1 / warn=0 / empty_obj_rejected=true`.
* **Integración post-merge en `aegispay-api` `main` ([PR `#6`](https://github.com/miguel-rf/aegispay-api/pull/6) + [PR `#7`](https://github.com/miguel-rf/aegispay-api/pull/7) · commit `774efe05` · [Golden Gate `#52949954766`](https://github.com/miguel-rf/aegispay-api/actions/runs/52949954766) · [CI `#52949954138`](https://github.com/miguel-rf/aegispay-api/actions/runs/52949954138)):**
  * `zizmor v1.34.0 --persona=auditor` en Repo 1: **`0` hallazgos**.
  * `ASPM Golden Gate` (`sec-engine 0.1.2+0c13496e`): **`🟢 PASS`** (`4/4` escáneres `ok`, CISA KEV live `1.882` entradas, `0` bloqueos, `1` informativo).
  * `OWASP ZAP 2.17.1 Authenticated OpenAPI DAST`: pre-flight `4/4` rutas, `/readyz` `200` y `0` *panics* tras el escaneo, **`114 PASS / 0 FAIL / 0 WARN`**, `High=0 Medium=0 Low=0`, **`zap_payments_created=1`**, **`idem_409_logged=105`**, **`auth_401_logged=0`** y **`zap_401_instances=0`**.

---

## Pendientes explícitos para Semanas 5–6 (antes de firmar o promover artefactos)

* **Escaneo de la imagen construida por digest (Semana 5):** analizar la imagen Docker por `@sha256:` combinando **Trivy image + `govulncheck -mode=binary`** antes de firmarla con Cosign/SLSA (el gate actual analiza el código con el Go del runner, no el binario de la imagen).
* **Imágenes base y publicación segura (Semana 5):** fijar por `@sha256:` las imágenes base de los `Dockerfile` (`golang:1.27-bookworm` y `distroless/static-debian13:nonroot`) y desactivar `cancel-in-progress: true` en jobs de publicación/firma sobre `main`.
* **Code Scanning y retención (Semanas 5–6):** subir `gate.sarif` a GitHub Code Scanning y ampliar la retención de evidencias por encima de los 14 días actuales.
