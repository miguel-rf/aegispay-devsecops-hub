# ADR-004: Arquitectura ASPM de `aegispay-sec-engine` (`v0.1.2` `gate`), cero módulos externos y matriz de decisión

* **Estado:** Aceptado (`v0.1.2` — cierre Semanas 3–4, diciembre 2026)
* **Fecha:** 2026-12-31
* **Afecta a:** Repo 5 (`aegispay-sec-engine`), Repo 2 (`aegispay-golden-pipelines`) y Repo 1 (`aegispay-api`)

---

## Contexto

Los escáneres individuales en CI/CD generan ruido o puntos ciegos cuando se evalúan de forma aislada:
* Trivy SARIF oculta `FixedVersion` dentro de texto libre; Trivy JSON lo expone estructurado, pero desconoce si el código Go invoca realmente el símbolo vulnerable.
* `govulncheck -format sarif` aporta alcanzabilidad simbólica (`level: error` vs. `warning`), pero no ofrece severidad CVSS/EPSS/KEV ni cubre capas no-Go (Dockerfile, OS) — y en vulnerabilidades de la stdlib Go puede carecer de puntuación CVSS explícita y de versión instalada.
* Betterleaks v2.0.3 emite JSON propio (`{"schema_version":"1","findings":[{"rule_id","match":{"fingerprint"},"location":{"path"}}]}`), no SARIF nativo, y requiere ingerir tanto el árbol de trabajo (`fs`) como el rango de commits (`git`).
* Emparejar ingenuamente CISA KEV por texto falla en casos reales como `GO-2023-2102` / `CVE-2023-39325` / `GHSA-4374-p667-p6c8` frente a `CVE-2023-44487` (HTTP/2 Rapid Reset), donde la relación vive en el campo `related` de OSV y no como alias exacto; además, un aviso OSV puede cubrir varios paquetes y varias ramas de mantenimiento simultáneamente.

---

## Decisión

1. **Go puro sin módulos Go de terceros (`stdlib` únicamente):** `aegispay-sec-engine` `v0.1.2` prohíbe dependencias externas en `go.mod` (asertado en CI). Reduce la superficie de cadena de suministro dentro del propio motor (quedando acotada al compilador Go, la imagen base Distroless y el runner), acelera la compilación en pipelines a ~1 segundo y permite operar en entornos con *egress* restringido.
2. **Contrato explícito de validación JSON y SARIF por formato:**
   * **Política, excepciones y OpenVEX:** decodificación de documento único con `DisallowUnknownFields` + `io.EOF`; `schema_version == "1"` obligatorio en política y excepciones.
   * **Manifiesto de escáneres (`scanners.json`):** documento único con `DisallowUnknownFields` + `io.EOF` (admite `schema_version` omitida o `"1"`, prohíbe nombres duplicados y códigos incoherentes).
   * **Baseline (`--baseline`):** documento único + `io.EOF` (acepta un `GateReport` previo o `{"fingerprints":[...]}`).
   * **SARIF de Semgrep y `govulncheck`:** exige versión exacta `2.1.0`, `runs > 0` y `executionSuccessful != false`.
   * Ejecutar `gate` sin ninguna entrada de escáner válida termina con `exit 2`.
3. **Deduplicación en dos fases no transitivas y precedencia monotónica `BLOCK > REVIEW > ALLOW_INFO`:**
   * **Fase 1 (instalaciones concretas):** *Union-Find* únicamente sobre hallazgos con `InstalledVersion` conocida bajo coincidencia exacta de versión, target compatible (`go.mod` vs. `svc/go.mod`) y paquete compatible (impidiendo que una observación sin versión colapse transitivamente `1.59.0` y `1.60.0`).
   * **Fase 2 (observaciones sin versión, p. ej. `govulncheck`):** solo se adjunta a un grupo concreto si existe **exactamente una** instalación compatible; ante `0` o `> 1` grupos compatibles se conserva separada sin depender del orden de entrada. La huella de vulnerabilidades incluye `InstalledVersion` cuando existe.
   * Las referencias `related` de OSV se preservan separadas (`RelatedKEV` y `RelatedEPSS`). La matriz de decisión mantiene monotonicidad estricta (auditada sobre 90 pares `RelatedKEV`): desactivar un interruptor `block_on_*` degrada a `REVIEW` (`orReview`), nunca a silencio `ALLOW_INFO`.
   * `block_on_reachable_unknown_severity: true` bloquea vulnerabilidades alcanzables sin CVSS (ej. stdlib Go); `RelatedKEV && REACHABLE` nunca se exime por *baseline* cuando `never_baseline_kev: true`.
4. **Inteligencia KEV-first *fail-closed*, OSV por paquete y observabilidad de truncamiento:**
   * **CISA KEV** se consulta primero con timeout dedicado (`12 s`), exige `> 0` identificadores `CVE-` válidos y bloquea en cerrado (`fail_closed_on_kev_unavailable: true`) en modo online cuando hay vulnerabilidades.
   * **OSV** consulta `GHSA-` en minúsculas, prioriza identificadores `GO-*`, reporta explícitamente `status: "partial"` si se excede el presupuesto de 50 consultas en vivo, ignora rangos `GIT`, guarda `PackageFixes` **por paquete** con todas sus ramas de mantenimiento (ej. `1.26.12, 1.27.5`) y **nunca** atribuye el parche de otro paquete a un componente sin arreglo.
5. **Coherencia de escáneres y gobernanza OpenVEX / excepciones:**
   * `required_scanners` se reconcilia contra `scanners.json` y los artefactos parseados; además, si `betterleaks` informa `exit_code=10` (detección) con `0` hallazgos brutos parseados (`fs + git`), el gate falla en cerrado (`MandatoryScannerFailure`).
   * **Secretos:** Betterleaks v2 extrae `match.fingerprint` en `ValueHash` (`json:"-"`, nunca publicado) de modo que la huella siga al valor del secreto y no al número de línea.
   * **Excepciones:** expiración exclusiva (`now >= expires_at`), tope `max_exception_days: 90`, exención de secretos solo por huella exacta de valor + `allow_secret`, `allow_kev: false` por defecto, y **`path` obligatorio** cuando `target_id` es una regla SAST/misconfig (nunca exención global al repositorio).
   * **OpenVEX:** exige coincidencia con `--product`, una de las 5 justificaciones oficiales OpenVEX v0.2.0, último `timestamp` **rechazando en cerrado cualquier empate de timestamp contradictorio** (`affected` vs. `not_affected`), anti-contradicción frente a `govulncheck REACHABLE` y veto sobre KEV (`allow_vex_on_kev: false`).
6. **Salidas endurecidas:** `gate-summary.md` aplica escape Markdown completo y `gate.sarif` emite `partialFingerprints` estables con secretos redactados.

---

## Evidencia medida (`v0.1.2` · `0c13496e`)

* **CI post-merge sobre `main` ([Run `#52949018780`](https://github.com/miguel-rf/aegispay-sec-engine/actions/runs/52949018780) · [PR `#2`](https://github.com/miguel-rf/aegispay-sec-engine/pull/2) · [Run `#52948682617`](https://github.com/miguel-rf/aegispay-sec-engine/actions/runs/52948682617)):**
  * **`35` tests PASS (`-race`)**, `0` módulos externos en `go.mod`, **suite de conformidad de política (`18` crudos → `12` canónicos): `12/12` decisiones etiquetadas (`7` bloqueos esperados)**, auditoría monotónica `RelatedKEV` (`90` pares), test de deduplicación sobre 6 permutaciones, OSV por paquete + `partial`, KEV inválido, coherencia Betterleaks `exit_code=10`, empates OpenVEX y matriz completa de reglas (incluido misconfig).
  * `actionlint v1.7.12` limpio y `zizmor v1.34.0 --offline --persona=auditor` (SHA-256 verificado): **`0` hallazgos**.
  * Interoperabilidad en vivo: stdlib real `go1.27.0` (`govulncheck -format sarif` → **`sec-engine_rc=1` BLOCK**) y fuga real `betterleaks v2.0.3` (`10 → 1`).
  * Imagen Distroless: `gcr.io/distroless/static-debian13:nonroot`, `User=nonroot:nonroot`, **`3,97 MB`** (`3.974.268` B `inspect .Size` / `3.965.342` B `save|gzip`), versión unificada `0.1.2`.
* **Ejecución integrada en `aegispay-api` `main` ([Run `#52949954766`](https://github.com/miguel-rf/aegispay-api/actions/runs/52949954766)):** **`🟢 PASS`** (`0.1.2+0c13496e`), `4/4` escáneres obligatorios `ok`, **CISA KEV live `1.882` entradas**, `0` bloqueos, `1` informativo (`DS-0026` LOW `Dockerfile`).
