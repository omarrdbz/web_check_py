# protocol_version.py — Verificador de versión de protocolo TLS y HTTP.
# Detecta qué versión de TLS negocia el servidor y si soporta HTTP/2.
# TLS 1.0 y 1.1 son inseguros; TLS 1.2 es aceptable; TLS 1.3 es ideal.
# HTTP/2 es preferido sobre HTTP/1.1 por rendimiento y seguridad.

import logging
import socket
import ssl
from typing import Any, Dict, List

from config import REQUEST_TIMEOUT

logger = logging.getLogger(__name__)

# Versiones de TLS y su evaluación de seguridad
_TLS_ASSESSMENTS: Dict[str, tuple] = {
    "TLSv1":   ("fail", "TLS 1.0 — obsoleto e inseguro (POODLE, BEAST)"),
    "TLSv1.1": ("fail", "TLS 1.1 — obsoleto e inseguro"),
    "TLSv1.2": ("pass", "TLS 1.2 — seguro y ampliamente soportado"),
    "TLSv1.3": ("pass", "TLS 1.3 — versión más segura y moderna"),
}


def check(hostname: str) -> Dict[str, Any]:
    """Verifica la versión de TLS negociada y soporte de HTTP/2.

    Args:
        hostname: nombre de dominio a verificar.

    Returns:
        Diccionario con versión de TLS, soporte HTTP/2, y evaluación.
    """
    result: Dict[str, Any] = {
        "tls_version": "—",
        "tls_assessment": "fail",
        "tls_detail": "",
        "http2_supported": False,
        "http2_assessment": "info",
        "http2_detail": "",
        "deprecated_tls": [],
        "assessment": "fail",
        "detail": "",
    }

    # 1. Verificar la versión de TLS negociada y soporte HTTP/2
    try:
        tls_version, http2 = _negotiate_connection(hostname)
        result["tls_version"] = tls_version
        result["http2_supported"] = http2
    except Exception as e:
        result["tls_detail"] = f"Error al conectar: {e}"
        result["detail"] = result["tls_detail"]
        logger.error(f"  ❌ Protocolo: {result['detail']}")
        return result

    # Evaluar la versión TLS negociada
    assessment, detail = _TLS_ASSESSMENTS.get(
        tls_version, ("warn", f"Versión desconocida: {tls_version}")
    )
    result["tls_assessment"] = assessment
    result["tls_detail"] = detail

    icon = {"pass": "✅", "warn": "⚠️", "fail": "❌"}.get(assessment, "❌")
    logger.info(f"  {icon} Versión TLS: {tls_version} — {detail}")

    # Evaluar HTTP/2
    if http2:
        result["http2_assessment"] = "pass"
        result["http2_detail"] = "HTTP/2 soportado (ALPN h2)"
        logger.info(f"  ✅ HTTP/2: soportado")
    else:
        result["http2_assessment"] = "info"
        result["http2_detail"] = "HTTP/2 no soportado — usa HTTP/1.1"
        logger.info(f"  ℹ️ HTTP/2: no soportado (HTTP/1.1)")

    # 2. Verificar si acepta versiones inseguras (TLS 1.0, 1.1)
    deprecated = _check_deprecated_tls(hostname)
    result["deprecated_tls"] = deprecated

    if deprecated:
        deprecated_str = ", ".join(deprecated)
        logger.warning(
            f"  ⚠️ Acepta versiones obsoletas: {deprecated_str}"
        )

    # Evaluación general
    result["assessment"] = _overall_assessment(assessment, deprecated)
    result["detail"] = _build_summary(tls_version, http2, deprecated)

    return result


def _negotiate_connection(hostname: str) -> tuple:
    """Negocia la mejor conexión TLS disponible y detecta HTTP/2 vía ALPN.

    Retorna (tls_version, http2_supported).
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs()

    # Ofrecer h2 y http/1.1 vía ALPN para detectar soporte HTTP/2
    context.set_alpn_protocols(["h2", "http/1.1"])

    with socket.create_connection((hostname, 443), timeout=REQUEST_TIMEOUT) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as ssock:
            tls_version = ssock.version()  # ej. 'TLSv1.3'
            alpn = ssock.selected_alpn_protocol()  # 'h2' o 'http/1.1'
            http2 = alpn == "h2"

    return tls_version, http2


def _check_deprecated_tls(hostname: str) -> List[str]:
    """Intenta conectar con TLS 1.0 y 1.1 para ver si el servidor los acepta.

    Retorna lista de versiones obsoletas aceptadas.
    """
    deprecated_accepted: List[str] = []

    # Mapeo de versiones a sus constantes de protocolo máximo
    versions_to_check = [
        ("TLS 1.0", ssl.TLSVersion.TLSv1),
        ("TLS 1.1", ssl.TLSVersion.TLSv1_1),
    ]

    for version_name, max_version in versions_to_check:
        if _can_connect_with(hostname, max_version):
            deprecated_accepted.append(version_name)

    return deprecated_accepted


def _can_connect_with(hostname: str, max_version: int) -> bool:
    """Intenta conectar al host forzando una versión máxima de TLS."""
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_default_certs()
        context.maximum_version = max_version
        # Forzar también la versión mínima para asegurar que solo use esa
        context.minimum_version = max_version

        with socket.create_connection(
            (hostname, 443), timeout=REQUEST_TIMEOUT
        ) as sock:
            with context.wrap_socket(sock, server_hostname=hostname):
                return True  # Conexión exitosa = acepta esa versión

    except (ssl.SSLError, OSError, ConnectionError):
        return False  # No acepta esa versión (esperado y correcto)


def _overall_assessment(tls_assessment: str, deprecated: List[str]) -> str:
    """Calcula la evaluación general combinando TLS y versiones obsoletas."""
    if tls_assessment == "fail":
        return "fail"
    if deprecated:
        return "warn"
    return tls_assessment


def _build_summary(
    tls_version: str, http2: bool, deprecated: List[str]
) -> str:
    """Construye un resumen legible del resultado general."""
    parts = [f"Negocia {tls_version}"]

    if http2:
        parts.append("HTTP/2 ✓")
    else:
        parts.append("HTTP/1.1")

    if deprecated:
        parts.append(f"⚠ acepta obsoletos: {', '.join(deprecated)}")

    return " │ ".join(parts)
