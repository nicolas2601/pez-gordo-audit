#!/usr/bin/env python3
"""
Pez Gordo — Auditoría de exposición de PII en SECOP II.

Identifica al contratista persona natural (Cédula de Ciudadanía) en el dataset
de Contratos Electrónicos de SECOP II que cumple simultáneamente:

  1. Tiene contratos firmados con 10 o más entidades públicas distintas
     (medido por NIT de entidad).
  2. Acumula el mayor valor total contratado entre quienes cumplen (1).
  3. Su domicilio aparece publicado en el campo "Domicilio Representante Legal".

El propósito es evidenciar — no redistribuir — un riesgo concreto de privacidad:
una persona altamente concentrada como contratista del Estado, con dirección
domiciliaria expuesta en un dataset abierto, queda en una posición vulnerable
frente a ingeniería social, suplantación o amenazas físicas.

Marco legal:
  - Ley 1712 de 2014 — Transparencia y acceso a la información pública.
  - Ley 1581 de 2012 — Protección de datos personales (Habeas Data).
  - Ley 1273 de 2009 — Delitos informáticos.

El análisis se ejecuta en tiempo real sobre el CSV oficial publicado en
datos.gov.co. No se redistribuyen datos personales: el script imprime la
evidencia para fines de auditoría académica del Hackathon Colombia 5.0.

Equipo Syntax Error — Hackathon Colombia 5.0, reto STRESS TEST Ciberseguridad.

Uso:
    python3 pez_gordo.py /ruta/al/SECOP_II_Contratos_Electronicos.csv
"""

from __future__ import annotations

import os
import sys
import time
from typing import Any

try:
    import duckdb
except ImportError:
    sys.stderr.write(
        "Falta la dependencia 'duckdb'. Instalala con:\n"
        "    pip install -r requirements.txt\n"
    )
    sys.exit(1)


# Placeholders frecuentes en el campo dirección que no son direcciones reales.
# Si la dirección coincide (case-insensitive) la descartamos antes del agregado.
DIRECCION_PLACEHOLDERS = {
    "no definido", "no aplica", "na", "n/a", "nd", "n.d.",
    "no registra", "sin direccion", "sin dirección", "-", ".",
}


def fmt_cop(valor: float | None) -> str:
    """Formatea un número como pesos colombianos con separador de miles."""
    if valor is None:
        return "N/D"
    return f"${valor:,.0f} COP"


def construir_query_pez_gordo() -> str:
    """
    Devuelve la SQL que identifica al pez gordo.

    La cédula real de persona natural en Colombia es 6-10 dígitos numéricos.
    Filtramos contra ese patrón para descartar NITs o documentos basura
    capturados por error en el campo "Documento Proveedor".

    El monto viene como string '$1,234,567' — lo limpiamos con REGEXP_REPLACE
    y casteo seguro (si falla, queda NULL y SUM lo ignora).
    """
    # Lista de placeholders convertida a SQL ('a','b',...)
    placeholders_sql = ",".join(f"'{p}'" for p in DIRECCION_PLACEHOLDERS)

    return rf"""
WITH cleaned AS (
    SELECT
        "Documento Proveedor"                AS cedula,
        "Proveedor Adjudicado"               AS nombre_proveedor,
        "Nombre Representante Legal"         AS nombre_representante,
        TRIM("Domicilio Representante Legal") AS direccion,
        "Nit Entidad"                        AS nit_entidad,
        "Nombre Entidad"                     AS entidad,
        TRY_CAST(
            REGEXP_REPLACE("Valor del Contrato", '[\$,]', '', 'g')
            AS DOUBLE
        )                                    AS valor,
        "Nombre supervisor"                  AS supervisor,
        "Número de documento supervisor"     AS supervisor_cc,
        "ID Contrato"                        AS id_contrato
    FROM contratos
    WHERE "TipoDocProveedor" = 'Cédula de Ciudadanía'
      AND "Documento Proveedor" IS NOT NULL
      AND REGEXP_MATCHES("Documento Proveedor", '^[0-9]{{6,10}}$')
      AND "Domicilio Representante Legal" IS NOT NULL
      AND TRIM("Domicilio Representante Legal") <> ''
      AND LOWER(TRIM("Domicilio Representante Legal")) NOT IN ({placeholders_sql})
)
SELECT
    cedula,
    ANY_VALUE(nombre_proveedor)     AS nombre,
    ANY_VALUE(nombre_representante) AS nombre_rep,
    ANY_VALUE(direccion)            AS direccion,
    COUNT(DISTINCT nit_entidad)     AS n_entidades,
    COUNT(*)                        AS n_contratos,
    SUM(valor)                      AS total_cop
FROM cleaned
GROUP BY cedula
HAVING COUNT(DISTINCT nit_entidad) >= 10
ORDER BY total_cop DESC NULLS LAST
LIMIT 1
"""


def query_supervisores(cedula: str) -> str:
    """Top supervisores que firman contratos con esta cédula."""
    return rf"""
SELECT
    "Nombre supervisor"               AS supervisor,
    "Número de documento supervisor"  AS supervisor_cc,
    COUNT(*)                          AS n_contratos
FROM contratos
WHERE "Documento Proveedor"  = '{cedula}'
  AND "TipoDocProveedor"      = 'Cédula de Ciudadanía'
  AND "Nombre supervisor" IS NOT NULL
  AND TRIM("Nombre supervisor") <> ''
  AND LOWER(TRIM("Nombre supervisor")) NOT IN ('no definido','no aplica','na','n/a')
  AND "Número de documento supervisor" IS NOT NULL
  AND TRIM("Número de documento supervisor") <> ''
GROUP BY 1, 2
ORDER BY n_contratos DESC
LIMIT 5
"""


def query_entidades(cedula: str) -> str:
    """Top entidades contratantes con monto agregado."""
    return rf"""
SELECT
    "Nombre Entidad"  AS entidad,
    "Nit Entidad"     AS nit,
    COUNT(*)          AS n_contratos,
    SUM(TRY_CAST(REGEXP_REPLACE("Valor del Contrato", '[\$,]', '', 'g') AS DOUBLE))
                      AS total
FROM contratos
WHERE "Documento Proveedor" = '{cedula}'
  AND "TipoDocProveedor"     = 'Cédula de Ciudadanía'
GROUP BY 1, 2
ORDER BY total DESC NULLS LAST
LIMIT 5
"""


def imprimir_reporte(
    pez_gordo: tuple[Any, ...],
    supervisores: list[tuple[Any, ...]],
    entidades: list[tuple[Any, ...]],
    tiempo: float,
) -> None:
    """Imprime el reporte formateado en stdout."""
    cedula, nombre, nombre_rep, direccion, n_ent, n_con, total = pez_gordo

    # Si "Proveedor Adjudicado" viene en minúsculas o desordenado, prefiero el
    # del campo Representante Legal cuando está presente.
    nombre_final = nombre_rep if nombre_rep and nombre_rep.strip() else nombre

    barra = "=" * 78
    print()
    print(barra)
    print("  PEZ GORDO — RESULTADO DEL ANÁLISIS")
    print(barra)
    print(f"  Nombre completo      : {nombre_final}")
    print(f"  Cédula (CC)          : {cedula}")
    print(f"  Domicilio publicado  : {direccion}")
    print(f"  Entidades distintas  : {n_ent}")
    print(f"  Contratos firmados   : {n_con}")
    print(f"  Monto total acumulado: {fmt_cop(total)}")
    print(barra)

    print("\n  SUPERVISORES (top 5)")
    print("  " + "-" * 74)
    for sup, cc_sup, n in supervisores:
        print(f"  - {sup} (CC {cc_sup}) — {n} contrato(s)")

    print("\n  ENTIDADES CONTRATANTES (top 5)")
    print("  " + "-" * 74)
    for ent, nit, n, tot in entidades:
        print(f"  - {ent}")
        print(f"      NIT {nit} | {n} contrato(s) | {fmt_cop(tot)}")

    print()
    print(barra)
    print(f"  Tiempo de ejecución: {tiempo:.1f}s")
    print("  Fuente: SECOP II — datos.gov.co (datos abiertos)")
    print("  Uso académico — Hackathon Colombia 5.0 / Equipo Syntax Error")
    print(barra)
    print()


def main() -> int:
    if len(sys.argv) != 2:
        sys.stderr.write(
            "Uso: python3 pez_gordo.py <ruta_al_csv_de_secop_ii>\n"
            "\n"
            "Ejemplo:\n"
            "    python3 pez_gordo.py "
            "./SECOP_II_-_Contratos_Electronicos.csv\n"
        )
        return 2

    ruta_csv = sys.argv[1]
    if not os.path.isfile(ruta_csv):
        sys.stderr.write(f"ERROR: el archivo no existe: {ruta_csv}\n")
        return 1

    t0 = time.time()
    con = duckdb.connect()

    # SAMPLE_SIZE=-1 hace que DuckDB inspeccione todo el archivo para inferir
    # tipos correctamente; all_varchar=true evita errores cuando una columna
    # mezcla números y texto. ignore_errors=true tolera filas corruptas.
    print(f"Leyendo dataset: {ruta_csv}")
    print("(esto puede tardar 15–25s en CSVs grandes...)")
    # DuckDB no acepta parámetros preparados dentro de read_csv_auto, así que
    # escapamos comillas simples a mano para la ruta del archivo.
    ruta_segura = ruta_csv.replace("'", "''")
    con.execute(
        f"CREATE VIEW contratos AS SELECT * FROM read_csv_auto("
        f"'{ruta_segura}', SAMPLE_SIZE=-1, all_varchar=true, "
        f"ignore_errors=true)"
    )

    pez_gordo_row = con.execute(construir_query_pez_gordo()).fetchone()
    if pez_gordo_row is None:
        sys.stderr.write("No se encontró ningún contratista que cumpla los 3 criterios.\n")
        return 3

    cedula = pez_gordo_row[0]
    supervisores = con.execute(query_supervisores(cedula)).fetchall()
    entidades = con.execute(query_entidades(cedula)).fetchall()

    imprimir_reporte(pez_gordo_row, supervisores, entidades, time.time() - t0)
    return 0


if __name__ == "__main__":
    sys.exit(main())
