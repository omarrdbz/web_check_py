# csv_generator.py — Generador de reportes CSV.
# Toma los resultados de todos los módulos de verificación y los
# aplana en un formato tabular para generar un CSV compatible con Excel.

import csv
import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from config import CATEGORIES, CSV_ENCODING, CSV_FILENAME_TEMPLATE

logger = logging.getLogger(__name__)

# Cabeceras del CSV
CSV_COLUMNS = ["url", "category", "check", "result", "value", "detail"]


def generate(audit_results: List[Dict[str, Any]], output_dir: str = ".") -> str:
    """Genera un reporte CSV a partir de los resultados de auditoría.

    Args:
        audit_results: lista de diccionarios, uno por URL auditada.
        output_dir: directorio donde se guardará el CSV.

    Returns:
        Ruta absoluta del archivo CSV generado.
    """
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = CSV_FILENAME_TEMPLATE.format(timestamp=timestamp)
    filepath = Path(output_dir) / filename

    rows = _flatten_results(audit_results)

    with open(filepath, "w", newline="", encoding=CSV_ENCODING) as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)

    total_rows = len(rows)
    logger.info(f"📄 Reporte CSV generado: {filepath} ({total_rows} filas)")
    return str(filepath.resolve())


def _flatten_results(audit_results: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    """Aplana los resultados anidados en filas planas para el CSV."""
    rows: List[Dict[str, str]] = []

    for site in audit_results:
        url = site["url"]

        # ── Encabezados de seguridad ──────────────────────────────
        for header in site.get("security_headers", []):
            rows.append({
                "url": url,
                "category": CATEGORIES["security_headers"],
                "check": header["header"],
                "result": header["assessment"],
                "value": header["value"],
                "detail": header["detail"],
            })

        # ── Certificado TLS ───────────────────────────────────────
        tls = site.get("tls_certificate", {})
        if tls:
            rows.append({
                "url": url,
                "category": CATEGORIES["tls_certificate"],
                "check": "Validez del certificado",
                "result": tls.get("assessment", "—"),
                "value": f"Expira: {tls.get('not_after', '—')}",
                "detail": tls.get("detail", "—"),
            })
            rows.append({
                "url": url,
                "category": CATEGORIES["tls_certificate"],
                "check": "Emisor",
                "result": "info",
                "value": tls.get("issuer", "—"),
                "detail": f"Sujeto: {tls.get('subject', '—')}",
            })
            rows.append({
                "url": url,
                "category": CATEGORIES["tls_certificate"],
                "check": "Subject Alternative Names",
                "result": "info",
                "value": tls.get("san", "—"),
                "detail": f"Serial: {tls.get('serial', '—')}",
            })

        # ── Versión de protocolo (TLS + HTTP/2) ───────────────────
        proto = site.get("protocol_version", {})
        if proto:
            rows.append({
                "url": url,
                "category": CATEGORIES["protocol_version"],
                "check": "Versión de TLS",
                "result": proto.get("tls_assessment", "—"),
                "value": proto.get("tls_version", "—"),
                "detail": proto.get("tls_detail", "—"),
            })
            rows.append({
                "url": url,
                "category": CATEGORIES["protocol_version"],
                "check": "Soporte HTTP/2",
                "result": proto.get("http2_assessment", "info"),
                "value": "Sí" if proto.get("http2_supported") else "No",
                "detail": proto.get("http2_detail", "—"),
            })
            # Reportar versiones obsoletas aceptadas
            for dep in proto.get("deprecated_tls", []):
                rows.append({
                    "url": url,
                    "category": CATEGORIES["protocol_version"],
                    "check": f"Acepta versión obsoleta: {dep}",
                    "result": "warn",
                    "value": dep,
                    "detail": f"El servidor aún acepta {dep} — debería deshabilitarse",
                })

        # ── Información del dominio ───────────────────────────────
        domain = site.get("domain_info", {})
        if domain:
            rows.append({
                "url": url,
                "category": CATEGORIES["domain_info"],
                "check": "Edad del dominio",
                "result": domain.get("assessment", "—"),
                "value": f"{domain.get('domain_age_days', 0)} días",
                "detail": domain.get("detail", "—"),
            })
            rows.append({
                "url": url,
                "category": CATEGORIES["domain_info"],
                "check": "Registrar",
                "result": "info",
                "value": domain.get("registrar", "—"),
                "detail": (
                    f"Org: {domain.get('registrant_org', '—')}, "
                    f"País: {domain.get('registrant_country', '—')}"
                ),
            })
            rows.append({
                "url": url,
                "category": CATEGORIES["domain_info"],
                "check": "Fechas de registro",
                "result": "info",
                "value": f"Creación: {domain.get('creation_date', '—')}",
                "detail": f"Expiración: {domain.get('expiration_date', '—')}",
            })

        # ── Reputación ────────────────────────────────────────────
        rep = site.get("reputation", {})
        if rep:
            rows.append({
                "url": url,
                "category": CATEGORIES["reputation"],
                "check": "DNSBL general",
                "result": rep.get("assessment", "—"),
                "value": (
                    f"{rep.get('listed_count', 0)}/{rep.get('total_checked', 0)} "
                    f"listas"
                ),
                "detail": rep.get("detail", "—"),
            })
            # Detalle por lista DNSBL (solo las que positivas)
            for entry in rep.get("dnsbl_results", []):
                if entry.get("listed"):
                    rows.append({
                        "url": url,
                        "category": CATEGORIES["reputation"],
                        "check": f"DNSBL: {entry['dnsbl']}",
                        "result": "fail",
                        "value": entry["ip"],
                        "detail": "IP listada en esta DNSBL",
                    })

        # ── Higiene de cookies ────────────────────────────────────
        cookies = site.get("cookie_hygiene", [])
        if cookies:
            for cookie in cookies:
                flags = []
                if cookie.get("secure"):
                    flags.append("Secure")
                if cookie.get("httponly"):
                    flags.append("HttpOnly")
                samesite = cookie.get("samesite", "—")
                if samesite != "—":
                    flags.append(f"SameSite={samesite}")

                rows.append({
                    "url": url,
                    "category": CATEGORIES["cookie_hygiene"],
                    "check": f"Cookie: {cookie['name']}",
                    "result": cookie.get("assessment", "—"),
                    "value": ", ".join(flags) if flags else "Sin flags de seguridad",
                    "detail": cookie.get("detail", "—"),
                })
        else:
            rows.append({
                "url": url,
                "category": CATEGORIES["cookie_hygiene"],
                "check": "Cookies",
                "result": "info",
                "value": "—",
                "detail": "No se encontraron cookies en la respuesta",
            })

        # ── Tecnologías detectadas ────────────────────────────────
        techs = site.get("technology", [])
        if techs:
            for tech in techs:
                rows.append({
                    "url": url,
                    "category": CATEGORIES["technology"],
                    "check": tech["header"],
                    "result": tech.get("assessment", "info"),
                    "value": tech["value"],
                    "detail": tech.get("detail", "—"),
                })
        else:
            rows.append({
                "url": url,
                "category": CATEGORIES["technology"],
                "check": "Detección general",
                "result": "pass",
                "value": "—",
                "detail": "No se detectaron encabezados que expongan tecnología",
            })

    return rows
