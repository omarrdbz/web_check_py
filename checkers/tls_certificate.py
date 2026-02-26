# tls_certificate.py — Verificador de certificado TLS.
# Se conecta al servidor por SSL/TLS y extrae información del certificado
# para validar vigencia, emisor y algoritmo de firma.

import logging
import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict

from config import REQUEST_TIMEOUT, TLS_EXPIRY_WARNING_DAYS

logger = logging.getLogger(__name__)


def check(hostname: str) -> Dict[str, Any]:
    """Verifica el certificado TLS de un host.

    Args:
        hostname: nombre de dominio a verificar (sin schema ni ruta).

    Returns:
        Diccionario con la información y evaluación del certificado.
    """
    result: Dict[str, Any] = {
        "valid": False,
        "issuer": "—",
        "subject": "—",
        "san": "—",
        "serial": "—",
        "signature_algorithm": "—",
        "not_before": "—",
        "not_after": "—",
        "days_remaining": 0,
        "assessment": "fail",
        "detail": "",
    }

    try:
        cert_info = _fetch_certificate(hostname)
    except Exception as e:
        result["detail"] = f"Error al conectar: {e}"
        logger.error(f"  ❌ TLS: {result['detail']}")
        return result

    # Extraer fechas
    not_before = _parse_cert_date(cert_info.get("notBefore", ""))
    not_after = _parse_cert_date(cert_info.get("notAfter", ""))
    now = datetime.now(timezone.utc)

    result["not_before"] = str(not_before) if not_before else "—"
    result["not_after"] = str(not_after) if not_after else "—"

    # Extraer emisor y sujeto
    result["issuer"] = _format_dn(cert_info.get("issuer", ()))
    result["subject"] = _format_dn(cert_info.get("subject", ()))
    result["serial"] = str(cert_info.get("serialNumber", "—"))

    # Subject Alternative Names
    san_entries = cert_info.get("subjectAltName", ())
    result["san"] = ", ".join(v for _, v in san_entries) if san_entries else "—"

    # Evaluar validez temporal
    if not_before and not_after:
        if now < not_before:
            result["assessment"] = "fail"
            result["detail"] = "Certificado aún no válido (fecha futura)"
        elif now > not_after:
            result["assessment"] = "fail"
            result["detail"] = "Certificado expirado"
        else:
            days_remaining = (not_after - now).days
            result["days_remaining"] = days_remaining
            result["valid"] = True

            if days_remaining <= TLS_EXPIRY_WARNING_DAYS:
                result["assessment"] = "warn"
                result["detail"] = (
                    f"Certificado válido pero próximo a expirar "
                    f"({days_remaining} días restantes)"
                )
            else:
                result["assessment"] = "pass"
                result["detail"] = (
                    f"Certificado válido, expira en {days_remaining} días"
                )
    else:
        result["detail"] = "No se pudieron parsear las fechas del certificado"

    # Registro en consola
    icon = {"pass": "✅", "warn": "⚠️", "fail": "❌"}.get(result["assessment"], "❌")
    logger.info(f"  {icon} TLS: {result['detail']}")

    return result


def _fetch_certificate(hostname: str) -> Dict[str, Any]:
    """Conecta al host y obtiene el certificado SSL en formato dict."""
    context = ssl.create_default_context()
    with socket.create_connection((hostname, 443), timeout=REQUEST_TIMEOUT) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as ssock:
            cert = ssock.getpeercert()
    return cert


def _parse_cert_date(date_str: str) -> datetime | None:
    """Parsea la fecha del certificado SSL al formato datetime."""
    if not date_str:
        return None
    try:
        # Formato estándar: 'Feb 25 00:00:00 2025 GMT'
        return datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        return None


def _format_dn(dn_tuple: tuple) -> str:
    """Formatea un Distinguished Name de certificado a cadena legible."""
    parts = []
    for rdn in dn_tuple:
        for attr_type, attr_value in rdn:
            parts.append(f"{attr_type}={attr_value}")
    return ", ".join(parts) if parts else "—"
