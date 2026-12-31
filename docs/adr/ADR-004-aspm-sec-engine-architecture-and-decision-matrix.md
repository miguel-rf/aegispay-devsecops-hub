# ADR-004: Arquitectura ASPM de `aegispay-sec-engine` (`v0.1.1` `gate`), cero dependencias y matriz de decisión

* **Estado:** Aceptado (`v0.1.1` — diciembre 2026)
* **Fecha:** 2026-12-31
* **Afecta a:** Repo 5 (`aegispay-sec-engine`), Repo 2 (`aegispay-golden-pipelines`) y Repo 1 (`aegispay-api`)

---

## Contexto

Los escáneres individuales en CI/CD generan ruido o puntos ciegos cuando se evalúan de forma aislada:
* Trivy SARIF oculta `FixedVersion` dentro de texto libre; Trivy JSON lo expone estructurado, pero desconoce si el código Go invoca realmente el símbolo vulnerable.
* `govulncheck -format sarif` aporta alcanzabilidad simbólica (`level: error` vs. `warning`), pero no ofrece severidad CVSS/EPSS/KEV ni cubre capas no-Go (Dockerfile, OS) — y en vulnerabilidades de la stdlib Go puede carecer de puntuación CVSS explícita.
* Betterleaks v2.0.3 emite JSON propio (`{"schema_version":"1","findings":[{"rule_id","location":{"path"}}]}`), no SARIF nativo, y requiere ingerir tanto el árbol de trabajo (`fs`) como el rango de commits (`git`).
* Emparejar ingenuamente CISA KEV por texto falla en casos reales como `GO-2023-2102` / `CVE-2023-39325` / `GHSA-4374-p667-p6c8` frente a `CVE-2023-44487` (HTTP/2 Rapid Reset), donde la relación vive en el campo `related` de OSV y no como alias exacto.

---

## Decisión

1. **Go puro sin dependencias Go de terceros (`stdlib` únicamente):** `aegispay-sec-engine` `v0.1.1` prohíbe módulos externos en `go.mod` (asertado en CI). Esto reduce la superficie de cadena de suministro dentro del propio motor (quedando acotada al compilador Go, la imagen base Distroless y el runner), acelera la compilación en pipelines a ~1 segundo y permite operar en entornos con *egress* restringido.
2. **Decodificación JSON estricta de documento único (`DisallowUnknownFields` + `io.EOF` + `schema_version`):** aplicada a políticas, excepciones, OpenVEX, manifiesto de escáneres y baseline. Falla en cerrado (`exit 2`) ante errores tipográficos, JSON concatenado o ejecución sin ninguna fuente de entrada.
3. **Deduplicación acotada por `(objetivo, versión)` y precedencia monotónica `BLOCK > REVIEW > ALLOW_INFO`:**
   * Los identificadores equivalentes (`CVE` ↔ `GHSA` ↔ `GO-*`, incluyendo parsing case-insensitive de `GHSA` y `properties.tags` en SARIF) se fusionan mediante *Union-Find* solo dentro del mismo ámbito `(target, versión)` (evitando colapsar módulos independientes como `go.mod` vs. `svc/go.mod`), con selección determinista de CVSS v3 sobre v2.
   * Las referencias `related` de OSV (ej. `GO-2023-2102` → `related: ["CVE-2023-44487"]`) se preservan separadas (`RelatedKEV` y `RelatedEPSS`) sin reescribir el CVE. La evaluación garantiza monotonicidad estricta: añadir evidencia `RelatedKEV` o mayor alcanzabilidad nunca rebaja el veredicto (`BLOCK > REVIEW > ALLOW_INFO`, auditado sobre 90 pares de combinaciones en tests).
   * `block_on_reachable_unknown_severity: true` bloquea vulnerabilidades **alcanzables** (`REACHABLE`) sin severidad CVSS (ej. stdlib Go detectada solo por `govulncheck`), mientras que `HIGH` con exposición `UNKNOWN` y parche disponible pasa a `REVIEW`, y `EPSS >= 0.10` cubre también hallazgos `REACHABLE`.
4. **Inteligencia KEV-first *fail-closed* y trazabilidad:**
   * La consulta a **CISA KEV** se ejecuta primero con timeout dedicado (`12 s`), rechaza catálogos vacíos y fuerza `BLOCK` cuando `fail_closed_on_kev_unavailable: true` (en modo online). Cada ejecución registra `intel_statuses` (fuente, estado, recuento y marca temporal) y metadatos de procedencia (`--repo`, `--commit`, `--product`, `policy_sha256`).
   * OSV consulta `GHSA-` en minúsculas extrayendo `fixed` cuando falta y tratando `404` como ausencia normal sin degradar la salud del proveedor.
5. **Integridad de escáneres, Semgrep y gobernanza OpenVEX / excepciones:**
   * `required_scanners` en la política se reconcilia contra `scanners.json` y los artefactos realmente cargados (impidiendo omitir un escáner obligatorio).
   * Semgrep exige `executionSuccessful != false`, normaliza el prefijo `/src/` del contenedor y calcula huellas SAST independientes del número de línea (`SnippetHash`).
   * Betterleaks v2 valida `schema_version == "1"` e ingiere simultáneamente `--betterleaks-json` (árbol) y `--betterleaks-git-json` (commits).
   * **OpenVEX** exige coincidencia con `--product`, una de las **5 justificaciones oficiales OpenVEX v0.2.0**, selecciona la declaración de `timestamp` más reciente, prohíbe contradecir un símbolo `REACHABLE` de `govulncheck` y no exime KEV (`allow_vex_on_kev: false`).
   * **Excepciones** usan expiración exclusiva (`now >= expires_at`), tope máximo configurable (`max_exception_days: 90`), exención de secretos únicamente por huella exacta y `allow_kev: false` por defecto.
6. **Salidas endurecidas:** `gate-summary.md` aplica escape Markdown completo en todos los campos procedentes de artefactos no confiables (anti-inyección en `$GITHUB_STEP_SUMMARY`) y `gate.sarif` emite `partialFingerprints` estables (incluyendo secretos redactados).

---

## Evidencia medida (`v0.1.1` · `997d3140`)

* **Suite unitaria y de conformidad ([CI Run `#52788588325`](https://github.com/miguel-rf/aegispay-sec-engine/actions/runs/52788588325)):** `26` tests en verde con `-race`, `0` dependencias externas en `go.mod`, **suite de conformidad de política (`18` hallazgos crudos → `12` canónicos): `12/12` decisiones etiquetadas coincidentes (`7` bloqueos esperados)** y auditoría de monotonicidad `RelatedKEV` en **90 pares**.
* **Auto-auditoría CI del propio Repo 5:** `actionlint v1.7.12` limpio y `zizmor v1.34.0 --offline --persona=auditor` (binario verificado por SHA-256) con **`0` hallazgos**.
* **Interoperabilidad en vivo:**
  * Vulnerabilidad real alcanzable de la stdlib Go (`GOTOOLCHAIN=go1.27.0 govulncheck -format sarif`) → **`sec-engine_rc=1` (`BLOCK`)**.
  * Fuga sintética real con `betterleaks v2.0.3` → `betterleaks_rc=10` → **`sec-engine_rc=1` (`BLOCK`)**.
  * Ejecución integrada en `aegispay-api` `main` ([Run `#52925535730`](https://github.com/miguel-rf/aegispay-api/actions/runs/52925535730)): **`🟢 PASS`**, 4/4 escáneres obligatorios `ok`, **CISA KEV live `1.882` entradas**, `0` bloqueos, `1` informativo (`DS-0026` LOW `Dockerfile`).
* **Imagen Distroless:** `gcr.io/distroless/static-debian13:nonroot`, `User=nonroot:nonroot`, **`3,96 MB`** (`3.963.481` B `inspect .Size` / `3.953.995` B `save|gzip`).
