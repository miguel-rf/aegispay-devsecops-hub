# ADR-004: Arquitectura ASPM de `aegispay-sec-engine` (v0.1 `gate`), cero dependencias y matriz de decisión

* **Estado:** Aceptado (v0.1 — diciembre 2026)
* **Fecha:** 2026-12-30
* **Afecta a:** Repo 5 (`aegispay-sec-engine`), Repo 2 (`aegispay-golden-pipelines`) y Repo 1 (`aegispay-api`)

---

## Contexto

Los escáneres individuales en CI/CD generan mucho ruido o decisiones ciegas:
* Trivy SARIF oculta `FixedVersion` dentro de texto libre; Trivy JSON lo expone estructurado, pero desconoce si el código Go invoca realmente el símbolo vulnerable.
* `govulncheck -format sarif` aporta alcanzabilidad simbólica (`level: error` vs. `warning`), pero no ofrece severidad CVSS/EPSS/KEV ni cubre capas no-Go (Dockerfile, OS).
* Betterleaks v2.0.3 emite JSON propio (`{"schema_version","findings":[{"rule_id","location":{"path"}}]}`), no SARIF nativo.
* Emparejar ingenuamente CISA KEV por texto falla en casos reales como `GO-2023-2102` / `CVE-2023-39325` / `GHSA-4374-p667-p6c8` frente a `CVE-2023-44487` (HTTP/2 Rapid Reset), donde la relación vive en el campo `related` de OSV y no como alias exacto.

---

## Decisión

1. **Go puro con cero dependencias externas (`stdlib` únicamente):** `aegispay-sec-engine` v0.1 prohíbe módulos de terceros en `go.mod` (verificado en CI). Esto elimina riesgo de cadena de suministro dentro del propio motor de seguridad, acelera la compilación en pipelines a ~1 segundo y permite operar en entornos con *egress* restringido.
2. **Políticas, excepciones y OpenVEX en JSON estricto (`DisallowUnknownFields`):** evita ambigüedades de YAML y falla en cerrado (*fail-closed*, `exit 2`) si un error tipográfico desactivaría silenciosamente una regla de bloqueo.
3. **Separación estricta entre `aliases` exactos y grafo `related`:**
   * Los identificadores equivalentes (`CVE` ↔ `GHSA` ↔ `GO-*`) se fusionan mediante *Union-Find* en un único hallazgo canónico combinando la mejor alcanzabilidad (`REACHABLE > NOT_REACHABLE > UNKNOWN`) y `FixedVersion` de Trivy JSON.
   * Las referencias `related` de OSV (ej. `GO-2023-2102` → `related: ["CVE-2023-44487"]`) se preservan por separado (`RelatedKEV`) sin falsear el CVE, bloqueando cuando el símbolo es alcanzable y marcando `REVIEW` cuando la exposición es desconocida.
4. **Reglas innegociables de *baseline* y *fail-closed*:**
   * Cualquier fallo de escáner obligatorio en el manifiesto `scanners.json` fuerza `BLOCK` (`exit 1`).
   * Los secretos confirmados (`Betterleaks`) y los CVEs en **CISA KEV** nunca se eximen por *baseline* de `main` por defecto.
   * Las excepciones requieren `owner`, `justification` y `expires_at` (RFC3339); las excepciones caducadas dejan de aplicarse automáticamente y se listan en el reporte.
   * Las declaraciones **OpenVEX** `not_affected` solo aplican a vulnerabilidades con `justification` o `impact_statement` explícito.
5. **Adaptador Betterleaks v2 → SARIF 2.1.0:** `sec-engine gate --out-sarif` exporta hallazgos unificados (incluyendo secretos redactados sin re-exponer el valor) en formato SARIF 2.1.0 válido.

---

## Evidencia medida (v0.1.0)

* **Benchmark versionado (`TestGateBenchmarkPrecisionAndFalseNegatives`):** `18` hallazgos crudos multi-escáner deduplicados a `12` canónicos → **`TP=7, FP=0, FN=0, TN=5` (`Precision 100.0 %`, `Recall 100.0 %`)** en [CI Run `#52759925296`](https://github.com/miguel-rf/aegispay-sec-engine/actions/runs/52759925296).
* **Interoperabilidad en vivo:** probado en CI contra salida real de `govulncheck v1.11.0 -format sarif` y `betterleaks v2.0.3 -o report.json` (caso limpio `exit 0` y caso fuga sintética `betterleaks rc=10` → `sec-engine rc=1`).
* **Imagen Distroless:** `gcr.io/distroless/static-debian13:nonroot`, `User=nonroot:nonroot`, `3,94 MB` (`3.941.912` B).
