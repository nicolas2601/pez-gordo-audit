# Pez Gordo — Auditoría de exposición de PII en SECOP II

Reto **STRESS TEST Ciberseguridad** del Hackathon Colombia 5.0.
Equipo: **Syntax Error**.

Este repositorio contiene un script reproducible que identifica al contratista
persona natural más expuesto del sistema SECOP II: alguien que figura
contratado por muchas entidades públicas distintas, que acumula un volumen
económico significativo y cuya **dirección domiciliaria está publicada en un
dataset abierto del Estado**. El objetivo no es señalar a la persona, sino
evidenciar que la combinación de tres datos —cédula, monto y dirección—
publicados juntos en un mismo CSV genera una superficie de riesgo concreta.

---

## Marco legal

El análisis se ampara en tres normas colombianas que conviven y se tensionan:

- **Ley 1712 de 2014** — Ley de Transparencia y Acceso a la Información
  Pública. Obliga a las entidades del Estado a publicar la información
  contractual. Es la razón por la cual el dataset existe.
- **Ley 1581 de 2012** — Habeas Data. Establece que los datos personales
  solo pueden tratarse con principios de finalidad, necesidad y minimización.
  Una dirección domiciliaria es dato personal sensible bajo esta ley.
- **Ley 1273 de 2009** — Delitos informáticos. Tipifica la violación de
  datos personales (Art. 269F) y el acceso abusivo a sistemas informáticos.

El choque está en que **Ley 1712 manda publicar y Ley 1581 manda
minimizar**. SECOP II resuelve la tensión publicando *todo* lo que la
plataforma captura, incluido el `Domicilio Representante Legal`. Cuando el
representante legal coincide con el contratista persona natural, ese dato
deja de ser un domicilio comercial y se convierte en domicilio personal.

> No redistribuimos PII. La evidencia se imprime en stdout para revisión
> académica del jurado. Los datos identificados ya estaban públicos en
> [datos.gov.co](https://www.datos.gov.co/).

---

## Hipótesis del reto

Si una persona natural concentra contratos del Estado en muchas entidades
distintas y su domicilio aparece publicado en el mismo dataset, entonces:

1. Es identificable por **un solo `JOIN`** entre tres campos del CSV.
2. Su patrón de movilidad y facturación se puede inferir.
3. Está expuesta a ingeniería social, suplantación, phishing dirigido y
   amenazas físicas.

El "pez gordo" del reto es el caso extremo de esta hipótesis: la persona con
mayor monto total contratado entre quienes superan el umbral de 10 entidades
contratantes.

---

## Metodología

Filtros aplicados sobre el CSV oficial de **SECOP II — Contratos
Electrónicos** (snapshot 2025, 1.003.902 filas, 84 columnas):

| Criterio | Implementación |
|---|---|
| Persona natural | `TipoDocProveedor = 'Cédula de Ciudadanía'` |
| Cédula válida | `Documento Proveedor` cumple `^[0-9]{6,10}$` |
| Domicilio publicado | `Domicilio Representante Legal` no nulo y distinto de placeholders (`No Definido`, `N/A`, `-`, etc.) |
| Concentración | `COUNT(DISTINCT Nit Entidad) >= 10` |
| Ranking | `SUM(Valor del Contrato)` en orden descendente |

El valor monetario llega como string (`$1,234,567`); se limpia con
`REGEXP_REPLACE` y se castea a `DOUBLE` con `TRY_CAST` para tolerar filas
malformadas.

Motor: **DuckDB 1.5+** sobre el CSV directamente, sin staging intermedio.
Tiempo de ejecución observado: **~27 segundos** sobre 1.7 GB.

---

## Resultado encontrado

| Campo | Valor |
|---|---|
| Nombre completo | **RAFAEL ANTONIO SALAMANCA** |
| Cédula (CC) | `17068260` |
| Domicilio publicado | `TRANSVERSAL 93 No 51 - 98 BODEGA 18 PARQUE EMPRESARIAL PUERTA DEL SOL` |
| Entidades distintas | **14** |
| Contratos firmados | **68** |
| Monto total acumulado | **$76.494.699.764 COP** |

### Supervisores (top 3 con cédula)

| Nombre | Cédula | Contratos |
|---|---|---|
| MARIA LORENA ROJAS VAN STRAHLEN | `1065651623` | 8 |
| JUAN CARLOS SANCHEZ RENDON | `16115079` | 6 |
| ADRIANA XIMENA GALINDO SANDOVAL | `40041885` | 6 |

### Entidades contratantes (top 3 por monto)

| Entidad | NIT | Monto |
|---|---|---|
| SUBRED INTEGRADA DE SERVICIOS DE SALUD SUR E.S.E. | `900958564` | $25.366.945.751 |
| SUBRED INTEGRADA DE SERVICIOS DE SALUD NORTE E.S.E. | `900971006` | $14.937.484.380 |
| SUBRED INTEGRADA DE SERVICIOS DE SALUD SUR OCCIDENTE E.S.E. | `900959048` | $14.342.366.014 |

> Casi la totalidad de los contratos están en el sector salud público
> distrital (Bogotá), lo que añade un matiz reputacional sobre el patrón.

---

## Cómo ejecutar

```bash
git clone https://github.com/nicolas2601/pez-gordo-audit.git
cd pez-gordo-audit
pip install -r requirements.txt
python3 pez_gordo.py /ruta/al/SECOP_II_-_Contratos_Electronicos.csv
```

Descargá el CSV desde la página oficial:
<https://www.datos.gov.co/Gastos-Gubernamentales/SECOP-II-Contratos-Electr-nicos/jbjy-vk9h>

---

## Requisitos

- Python 3.10 o superior
- `duckdb >= 1.0.0`
- ~3 GB de RAM libre (DuckDB hace streaming, pero el view materializa
  metadata)
- ~2 GB de espacio en disco para el CSV descargado

---

## Hallazgo de seguridad

El dataset publica, en el mismo registro, tres datos que cumplen los tres
criterios de un perfil PII de alto riesgo:

1. **Identificador estable**: cédula de ciudadanía.
2. **Localización**: dirección domiciliaria del representante legal.
3. **Patrón económico**: monto y frecuencia de contratación pública.

Cuando el contratista es persona natural —no una sociedad— el "domicilio
del representante legal" coincide con el domicilio de la persona. Esa
combinación habilita, sin ningún esfuerzo técnico, ataques de:

- **Suplantación de identidad** (phishing dirigido con datos verificables).
- **Ingeniería social** sobre supervisores y ordenadores del gasto.
- **Amenaza física o extorsión** dirigida (el monto contratado es señal
  de capacidad de pago).
- **Cruces con otras bases públicas** (RUNT, registraduría, propiedad
  raíz) para enriquecer el perfil.

### Mitigaciones recomendadas

| Mitigación | Descripción |
|---|---|
| **Anonimización selectiva** | Hashear `Documento Proveedor` y truncar `Domicilio Representante Legal` a nivel de localidad o municipio cuando el proveedor sea persona natural. |
| **Agregación obligatoria** | Publicar montos personales solo agregados por trimestre o por entidad, no contrato a contrato cuando exista PII. |
| **Opt-out informado** | Permitir al contratista persona natural sustituir su domicilio personal por una dirección de notificación judicial. |
| **API con scopes** | Diferenciar el dataset abierto (sin PII) de un dataset autenticado para periodistas y auditores con trazabilidad de acceso. |
| **Auditoría periódica** | Aplicar este mismo script de forma rutinaria contra el dataset y notificar a los contratistas en alta exposición. |

---

## Equipo

**Syntax Error**

- Nicolás Moreno (capitán)
- Paula Saavedra
- Andre Julián
- Nathalia Quintero

---

## Disclaimer ético

Este repositorio existe únicamente con fines académicos en el marco del
Hackathon Colombia 5.0, reto STRESS TEST de Ciberseguridad. Los datos
empleados son **datos abiertos** publicados por el Estado colombiano en
<https://www.datos.gov.co>. No se redistribuye PII: el script imprime los
hallazgos en pantalla para revisión del jurado y este README expone solo el
top 1 ya públicamente accesible. El propósito es evidenciar la
vulnerabilidad y proponer mitigaciones, no facilitar el aprovechamiento de
la exposición.

---

## Licencia

MIT — ver [LICENSE](./LICENSE).
