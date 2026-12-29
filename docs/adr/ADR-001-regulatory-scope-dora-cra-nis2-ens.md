# ADR-001: Delimitación del alcance normativo europeo (DORA, CRA, NIS2 y ENS)

* **Estado:** Aceptado (revisión v1.2 — diciembre 2026)
* **Fecha:** 2026-12-29
* **Afecta a:** Todo el ecosistema AegisPay (Repos 0–5)

> **Supuesto de laboratorio:** AegisPay es un laboratorio con datos sintéticos. Para evaluar **DORA** se simula una **entidad de pago autorizada en España** (sujeta a supervisión del Banco de España). Para evaluar el **CRA** se modela la distribución comercial de `aegispay-cli` y `pkg/sdk` (versión objetivo `1.0.0`, puesta a disposición de comercios de la UE en su fase comercial simulada) y se documenta el papel de la API en sus funciones. Las obligaciones se evalúan por entidad, producto, versión y fecha de comercialización. Las evidencias técnicas acreditan controles concretos dentro del laboratorio.

---

## Contexto y fuentes primarias

1. **DORA ([Reglamento (UE) 2022/2554](https://eur-lex.europa.eu/legal-content/ES/TXT/?uri=CELEX%3A32022R2554), arts. 2, 12 y 19):**
   * Conforme a la **EBA Q&A `2024_7290`**, el mero procesamiento técnico de pagos por sí solo no convierte a un prestador en entidad financiera del art. 2 de DORA (sin perjuicio de que pueda quedar encuadrado en el régimen de proveedores terceros de servicios TIC si presta servicio a entidades reguladas). En el modelo de AegisPay se simula explícitamente una **entidad de pago autorizada**, plenamente sujeta al art. 2.
   * Los requisitos técnicos concretos de seguridad TIC se desarrollan en el **[Reglamento Delegado (UE) 2024/1774](https://eur-lex.europa.eu/legal-content/EN/TXT/PDF/?uri=OJ%3AL_202401774#page=15)** (*RTS de gestión de riesgos TIC*):
     * **Art. 10 (Gestión de vulnerabilidades):** escaneo automatizado como mínimo semanal en **funciones críticas o importantes** (cubierto en Repo 1 mediante `schedule` semanal en CI + Dependabot, y extendido en Repo 5 mediante vigilancia continua).
     * **Art. 12 (Logging y detección):** registro de eventos de control de acceso y protección de los logs frente a alteraciones o borrados *(distinto del Art. 12 del Reglamento DORA base, relativo a copias de seguridad y recuperación)*.
     * **Art. 17 (Gestión de cambios):** segregación entre quien solicita y quien aprueba cambios *(en `aegispay-api` se aplica protección de rama sobre `main` con `enforce_admins: true` y 3 checks de CI obligatorios, impidiendo incluso al propietario hacer push directo; la única limitación organizativa declarada por ser un portfolio individual es la ausencia de una segunda persona revisora independiente)*.
   * Los criterios de clasificación de incidentes graves figuran en el **[Reglamento Delegado (UE) 2024/1772](https://eur-lex.europa.eu/legal-content/ES/TXT/PDF/?uri=OJ%3AL_202401772#page=7)** (arts. 6, 8 y 9) y los plazos de notificación en el **[Reglamento Delegado (UE) 2025/301](https://eur-lex.europa.eu/eli/reg_del/2025/301/oj/spa)** (art. 5, incluyendo las reglas de ajuste en fines de semana y festivos de los apdos. 4 a 6 para entidades no significativas cuando proceda) junto al [trámite del Banco de España](https://sedeelectronica.bde.es/sede/es/tramites/notificacion-incidentes-graves-ciberamenazas-importantes-p314.html) (que exige alta previa en el servicio **PIR**).
   * **Comunicación a clientes (DORA Art. 19.3):** cuando un incidente grave afecte a los intereses financieros de los clientes, la entidad debe informarles sin demora indebida sobre el incidente y las medidas adoptadas (contemplado como paso explícito en el runbook operativo y futuro `assess`).

2. **EU Cyber Resilience Act — CRA ([Reglamento (UE) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng), arts. 2, 3, 13, 14, 69 y 71) y Guía oficial CE `C/2026/6013` (17 nov. 2026):**
   * Las obligaciones de notificación del Art. 14 se aplican desde el **11 de septiembre de 2026** (vía Plataforma Única de Notificación dirigida al CSIRT coordinador y ENISA — [CRA reporting](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting)); la aplicación general (SBOM, conformidad y marcado CE) llega el **11 de diciembre de 2027**, considerando el régimen de modificación sustancial y la excepción del art. 69 para productos comercializados antes de esa fecha.
   * La [Guía C/2026/6013, sección 8.3.1 (ejemplo bancario)](https://publications.europa.eu/resource/cellar/dcbc848b-e227-11f1-aefc-01aa75ed71a1.0006.01/DOC_1#page=51) distingue la API directa necesaria para el cliente (potencial **RDPS** bajo art. 3(2)) de los sistemas contables internos segregados. **Matiz honesto de Semana 1–2:** mientras en `aegispay-api` la API HTTP y el ledger compartan binario y credencial de ejecución (`aegispay_app`), **se declara honestamente que el ledger comparte el mismo perímetro** hasta una eventual segregación en servicio independiente.
   * Conforme a [C/2026/6013, apdo. 218](https://publications.europa.eu/resource/cellar/dcbc848b-e227-11f1-aefc-01aa75ed71a1.0006.01/DOC_1#page=55), la explotación de una dependencia de terceros en otros productos **no activa automáticamente** la notificación CRA del fabricante si no ha sido explotada en su producto. No obstante, se integran tres obligaciones clave de diligencia y ciclo de vida del CRA:
     * **Art. 13.6:** notificar al mantenedor del componente de terceros cualquier vulnerabilidad identificada en sus dependencias, aunque no esté explotada en AegisPay.
     * **Art. 13.9:** mantener disponibles las actualizaciones de seguridad durante al menos **10 años** tras su publicación o el resto del período de soporte (lo que sea más largo), reflejado en `SECURITY.md`.
     * **Art. 14.8:** comunicar a los usuarios afectados la vulnerabilidad activamente explotada o el incidente grave y las medidas correctivas o de mitigación disponibles, en paralelo a la notificación oficial.

3. **Directiva NIS2 ([Directrices art. 4](https://eur-lex.europa.eu/legal-content/EN/TXT/PDF/?uri=CELEX%3A52023XC0918%2801%29#page=9)) y ENS ([RD 311/2022, art. 2.3](https://www.boe.es/buscar/pdf/2022/BOE-A-2022-7191-consolidado.pdf#page=11)):**
   * En el sector bancario, el Anexo I de NIS2 contempla **entidades de crédito**, no entidades de pago puras; además DORA actúa como *lex specialis* frente a obligaciones equivalentes. Por ello, **las políticas IaC de AegisPay se etiquetarán principalmente con artículos de DORA y del RTS 2024/1774** (junto a CIS Azure), evitando atribuir impropiamente NIS2 a la actividad de pagos.
   * Respecto al estado nacional de NIS2 en España: la [Comisión Europea remitió a España ante el TJUE el 8 de julio de 2026](https://digital-strategy.ec.europa.eu/es/news/commission-refers-ireland-spain-france-and-netherlands-court-justice-failing-transpose-rules) por falta de transposición; no se hacen afirmaciones categóricas sobre el estado del BOE sin comprobación fechada.
   * El **ENS** se utiliza en este laboratorio exclusivamente como **referencia técnica voluntaria** (solo resultaría exigible bajo un contrato concreto que soporte el ejercicio de competencias de una Administración Pública española, identificando entidad contratante y sistema afectado).

---

## Decisión

1. **Delimitación por componente (estado actual vs. evolución):**
   * `aegispay-cli` y `pkg/sdk`: producto con elementos digitales (**CRA** — acompañados de `LICENSE`, `SECURITY.md`, divulgación coordinada con distinción entre acuse CVD de 48 h y disparo inmediato del reloj de 24 h ante explotación activa, soporte mínimo de 5 años y disponibilidad de parches de 10 años bajo Art. 13.9).
   * `aegispay-api` (incluyendo ledger mientras comparta binario y rol `aegispay_app`): servicio de entidad de pago autorizada bajo **DORA + RTS 2024/1774** y potencial **RDPS** bajo **CRA** para las funciones esenciales del CLI/SDK.
   * Plataforma TIC (PostgreSQL, Azure/AKS, ArgoCD, Vault, Grafana, Kyverno, Trivy): gestión de riesgo TIC y resiliencia operativa bajo **DORA** (Art. 12 del Reglamento base + RTS 2024/1774).
2. **Separación de responsabilidades en `aegispay-sec-engine` (Repo 5):**
   * `gate` / `watch`: priorización técnica de vulnerabilidades (nunca emite notificaciones legales automáticas).
   * `assess` / `report`: evaluación formal de criterios de gravedad (2024/1772) y explotación real (`C/2026/6013`), produciendo borradores trazables para **revisión humana obligatoria** con estos plazos exactos:
     * **DORA (Reg. Delegado 2025/301, art. 5):** Notificación inicial en **4 h** desde clasificación como grave con límite general de **24 h** desde conocimiento (con excepción legal si la clasificación ocurre pasadas las 24 h, y reglas de fin de semana/festivo de los apdos. 5.4–5.6 cuando proceda); informe intermedio en **72 h** desde la notificación inicial; informe final en **1 mes** desde el último informe intermedio aplicable; comunicación a clientes sin demora indebida si afecta a sus intereses financieros (**Art. 19.3**).
     * **CRA (Art. 14):** Alerta temprana en **24 h** desde conocimiento; notificación en **72 h** desde conocimiento; informe final en **14 días** tras disponibilidad de medida correctiva (vulnerabilidades explotadas) o **1 mes** desde la notificación de 72 h (incidentes graves); aviso a usuarios afectados (**Art. 14.8**).

---

## Consecuencias

* **Positivas:** Elimina imprecisiones regulatorias habituales en portfolios DevSecOps, enlaza artículos reales del DOUE/BOE y declara con honestidad el alcance de laboratorio y las limitaciones de un proyecto individual.
* **Compromiso:** El motor `assess`/`report` es una herramienta de apoyo y trazabilidad; la calificación legal, el alta PIR y el envío oficial ante el Banco de España o la plataforma única de ENISA/CSIRT corresponden siempre a responsables humanos.
