# security_headers.py — Verificador de encabezados de seguridad HTTP.
# Evalúa la presencia y configuración correcta de cada encabezado,
# similar a lo que hace securityheaders.com pero de forma artesanal.
#
# Los encabezados se dividen en:
#   - Principales (CORE): afectan la calificación. Su ausencia = "fail".
#   - Adicionales (ADDITIONAL): informativos. Su ausencia = "info".

import logging
from typing import Any, Dict, List

from config import ADDITIONAL_SECURITY_HEADERS, CORE_SECURITY_HEADERS

logger = logging.getLogger(__name__)

# ── Tipo de resultado por encabezado ──────────────────────────────────
HeaderResult = Dict[str, Any]  # {present, value, assessment, detail}


def check(headers: Dict[str, str]) -> List[HeaderResult]:
    """Evalúa todos los encabezados de seguridad esperados.

    Args:
        headers: diccionario de encabezados HTTP de la respuesta.

    Returns:
        Lista de resultados, uno por cada encabezado esperado.
    """
    # Normalizamos los nombres a minúsculas para comparaciones seguras
    lower_headers = {k.lower(): v for k, v in headers.items()}
    results: List[HeaderResult] = []

    # Encabezados principales — su ausencia es un fallo
    logger.info("  ── Principales (afectan calificación) ──")
    for header_name, description in CORE_SECURITY_HEADERS:
        result = _evaluate_header(header_name, description, lower_headers, absent_level="fail")
        results.append(result)

    # Encabezados adicionales — su ausencia es solo informativa
    logger.info("  ── Adicionales (informativos) ──")
    for header_name, description in ADDITIONAL_SECURITY_HEADERS:
        result = _evaluate_header(header_name, description, lower_headers, absent_level="info")
        results.append(result)

    return results


def _evaluate_header(
    header_name: str,
    description: str,
    lower_headers: Dict[str, str],
    absent_level: str,
) -> HeaderResult:
    """Evalúa un encabezado individual y registra en consola.

    Args:
        header_name: nombre original del encabezado.
        description: descripción corta.
        lower_headers: encabezados normalizados a minúsculas.
        absent_level: nivel de evaluación si está ausente ('fail' o 'info').
    """
    value = lower_headers.get(header_name.lower(), "")
    present = bool(value)

    if present:
        assessment, detail = _assess_header(header_name, value)
    else:
        assessment = absent_level
        detail = (
            "Encabezado ausente"
            if absent_level == "fail"
            else "Encabezado ausente (opcional, recomendado)"
        )

    result: HeaderResult = {
        "header": header_name,
        "description": description,
        "present": present,
        "value": value if present else "—",
        "assessment": assessment,
        "detail": detail,
    }

    # Registro en consola con ícono según resultado
    icons = {"pass": "✅", "warn": "⚠️", "fail": "❌", "info": "ℹ️"}
    icon = icons.get(assessment, "❌")
    logger.info(f"  {icon} {header_name}: {detail}")

    return result


def _assess_header(name: str, value: str) -> tuple:
    """Evalúa si el valor de un encabezado específico es adecuado.

    Retorna (assessment, detail) donde assessment es 'pass', 'warn' o 'fail'.
    """
    name_lower = name.lower()

    # ── Strict-Transport-Security ─────────────────────────────────
    if name_lower == "strict-transport-security":
        return _assess_hsts(value)

    # ── Content-Security-Policy ───────────────────────────────────
    if name_lower == "content-security-policy":
        return _assess_csp(value)

    # ── X-Content-Type-Options ────────────────────────────────────
    if name_lower == "x-content-type-options":
        if value.strip().lower() == "nosniff":
            return "pass", "Configurado correctamente como 'nosniff'"
        return "warn", f"Valor inesperado: '{value}'"

    # ── X-Frame-Options ──────────────────────────────────────────
    if name_lower == "x-frame-options":
        val = value.strip().upper()
        if val in ("DENY", "SAMEORIGIN"):
            return "pass", f"Configurado como '{val}'"
        return "warn", f"Valor no recomendado: '{value}'"

    # ── Referrer-Policy ──────────────────────────────────────────
    if name_lower == "referrer-policy":
        if "unsafe-url" in value.lower():
            return "warn", "'unsafe-url' filtra información del referrer"
        return "pass", f"Configurado como '{value}'"

    # ── X-XSS-Protection ─────────────────────────────────────────
    if name_lower == "x-xss-protection":
        if "1" in value and "mode=block" in value.lower():
            return "pass", "Activado con mode=block"
        if value.strip() == "0":
            return "pass", "Desactivado (recomendado en navegadores modernos)"
        return "warn", f"Valor: '{value}' — considerar '0' o '1; mode=block'"

    # ── Para el resto: su sola presencia es positiva ─────────────
    return "pass", f"Presente con valor '{value}'"


def _assess_hsts(value: str) -> tuple:
    """Evalúa Strict-Transport-Security."""
    val_lower = value.lower()

    # Extraer max-age
    max_age = 0
    for part in val_lower.replace(";", " ").split():
        if part.startswith("max-age="):
            try:
                max_age = int(part.split("=")[1])
            except ValueError:
                return "warn", "No se pudo parsear max-age"

    if max_age < 2592000:  # menos de 30 días
        return "warn", f"max-age muy bajo ({max_age}s) — mínimo recomendado: 31536000"

    has_subdomains = "includesubdomains" in val_lower
    has_preload = "preload" in val_lower

    if max_age >= 31536000 and has_subdomains:
        suffix = " + preload" if has_preload else ""
        return "pass", f"max-age={max_age}, includeSubDomains{suffix}"

    details = []
    if max_age < 31536000:
        details.append(f"max-age={max_age} (ideal ≥ 31536000)")
    if not has_subdomains:
        details.append("falta includeSubDomains")
    return "warn", "; ".join(details)


def _assess_csp(value: str) -> tuple:
    """Evalúa Content-Security-Policy."""
    val_lower = value.lower()
    issues = []

    if "'unsafe-inline'" in val_lower:
        issues.append("permite 'unsafe-inline'")
    if "'unsafe-eval'" in val_lower:
        issues.append("permite 'unsafe-eval'")
    if "default-src *" in val_lower or "script-src *" in val_lower:
        issues.append("permite wildcard (*) en directivas críticas")

    if issues:
        return "warn", "CSP presente pero con debilidades: " + "; ".join(issues)
    return "pass", "CSP presente y sin debilidades obvias"
