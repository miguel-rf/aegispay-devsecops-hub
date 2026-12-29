# ADR-001: Delimitación del alcance normativo europeo (DORA, CRA, NIS2 y ENS)

* **Estado:** Aceptado
* **Fecha:** 2026-12-29
* **Afecta a:** Todo el ecosistema AegisPay (Repos 0–5)

---

## Contexto

En las ofertas de DevSecOps y Cloud Security en España y Europa se mencionan habitualmente **DORA**, **EU Cyber Resilience Act (CRA)**, **NIS2** y el **Esquema Nacional de Seguridad (ENS)** como si fueran intercambiables. Sin embargo, aplicar cualquiera de ellas sin rigor jurídico genera errores graves de arquitectura:

1. Una API pura de pagos ofrecida como SaaS suele quedar fuera del CRA salvo que opere como *Remote Data Processing Solution (RDPS)* esencial para un producto con elementos digitales.
2. La **Comunicación de la Comisión Europea C/2026/6013** (publicada el 17 de noviembre de 2026) ilustra expresamente esta frontera con el ejemplo de una aplicación bancaria: la API directa necesaria para el cliente puede ser RDPS bajo CRA, mientras que los sistemas contables internos segregados en segundo plano permanecen bajo DORA y no entran automáticamente como RDPS.
3. La misma guía aclara que la explotación de una dependencia de terceros en otros productos **no activa automáticamente** la obligación de notificación del fabricante bajo CRA si no existe explotación en su propio producto.
4. A diciembre de 2026, España todavía **no ha publicado en el BOE** la ley definitiva de transposición de la Directiva NIS2 (continúa tramitándose tras el Anteproyecto de enero de 2025, con procedimiento abierto por la Comisión Europea).

---

## Decisión

1. **Arquitectura de doble entregable en Repo 1:** AegisPay incluye tanto el servicio de pagos (`cmd/api`) como un cliente y SDK distribuibles para comercios (`cmd/aegispay-cli` y `pkg/sdk`). Esto justifica de forma realista y jurídicamente exacta la convivencia de ambos reglamentos:
   * **`aegispay-cli` / `pkg/sdk`:** Producto con elementos digitales → **CRA** (notificación activa desde 11 sept. 2026; SBOM y conformidad plena el 11 dic. 2027).
   * **`aegispay-api` (endpoints consumidos por el CLI/SDK):** Potencial **RDPS** bajo Art. 3(2) CRA + servicio financiero bajo **DORA**.
   * **Ledger contable interno y plataforma TIC** (PostgreSQL, AKS, ArgoCD, Vault, Grafana, Kyverno, Trivy): Gestión de riesgo TIC y resiliencia operativa bajo **DORA** (incluido Art. 12).
2. **Separación entre detección de vulnerabilidad e incidente notificable (Repo 5):** `aegispay-sec-engine` separa `watch` (exposición y remediación vía OSV/KEV/EPSS) de `assess` y `report` (evaluación de explotación real e impacto grave, generando borradores para **revisión humana obligatoria**):
   * **Plazos DORA:** Notificación inicial en **4 horas** desde la clasificación como incidente grave (límite general **24 horas** desde conocimiento, contemplando su excepción legal), informe intermedio en **72 horas** desde la notificación inicial, informe final en **1 mes** desde el último informe intermedio aplicable.
   * **Plazos CRA (SRP → CSIRT coordinador + ENISA):** Alerta temprana en **24 horas** desde conocimiento, notificación en **72 horas** desde conocimiento, informe final en **14 días** tras disponibilidad de medida correctiva (vulnerabilidades explotadas) o **1 mes** desde la notificación de 72 h (incidentes graves).
3. **Etiquetado honesto de NIS2 y ENS en políticas IaC (Repo 3):**
   * DORA prevalece como *lex specialis* para entidades financieras frente a obligaciones equivalentes de NIS2.
   * Las políticas OPA/Rego se referencian a artículos de la **Directiva (UE) 2022/2555** (ej. `NIS2-Dir-Art21`), sin inventar artículos de una ley española inexistente.
   * Los controles **ENS** (RD 311/2022) se documentan como marco de referencia aplicable cuando el proveedor opera sistemas o servicios para el sector público español.

---

## Consecuencias

* **Positivas:** El motor regulatorio y los controles técnicos resisten preguntas exigentes tanto de ingenieros de seguridad como de perfiles GRC/Compliance europeos.
* **Compromiso:** El motor `assess`/`report` no sustituye al CISO ni al equipo legal; produce borradores estructurados, trazables y auditables destinados a revisión humana.
