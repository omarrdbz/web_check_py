# domain_info.py — Verificador de edad y propiedad del dominio.
# Consulta datos WHOIS para obtener fechas de registro, expiración,
# registrar y organización registrante.

import logging
from datetime import datetime, timezone
from typing import Any, Dict

import whois

from config import DOMAIN_AGE_SUSPICIOUS_DAYS

logger = logging.getLogger(__name__)


def check(domain: str) -> Dict[str, Any]:
    """Consulta WHOIS para obtener información del dominio.

    Args:
        domain: nombre de dominio a consultar (sin schema).

    Returns:
        Diccionario con edad, fechas y datos del registrante.
    """
    result: Dict[str, Any] = {
        "creation_date": "—",
        "expiration_date": "—",
        "registrar": "—",
        "registrant_org": "—",
        "registrant_country": "—",
        "domain_age_days": 0,
        "assessment": "fail",
        "detail": "",
    }

    try:
        w = whois.whois(domain)
    except Exception as e:
        result["detail"] = f"Error al consultar WHOIS: {e}"
        logger.error(f"  ❌ WHOIS: {result['detail']}")
        return result

    # Algunas respuestas WHOIS devuelven listas de fechas
    creation = _normalize_date(w.creation_date)
    expiration = _normalize_date(w.expiration_date)

    result["creation_date"] = str(creation) if creation else "—"
    result["expiration_date"] = str(expiration) if expiration else "—"
    result["registrar"] = w.registrar or "—"

    # Intentar extraer organización y país
    result["registrant_org"] = getattr(w, "org", None) or "—"
    result["registrant_country"] = getattr(w, "country", None) or "—"

    # Calcular edad del dominio
    if creation:
        now = datetime.now(timezone.utc)
        # Asegurar que creation tenga tzinfo
        if creation.tzinfo is None:
            creation = creation.replace(tzinfo=timezone.utc)
        age_days = (now - creation).days
        result["domain_age_days"] = age_days

        if age_days < DOMAIN_AGE_SUSPICIOUS_DAYS:
            result["assessment"] = "warn"
            result["detail"] = (
                f"Dominio muy reciente ({age_days} días) — podría ser sospechoso"
            )
        else:
            result["assessment"] = "pass"
            years = age_days // 365
            months = (age_days % 365) // 30
            result["detail"] = f"Dominio con {years} años y {months} meses de antigüedad"
    else:
        result["assessment"] = "warn"
        result["detail"] = "No se pudo determinar la fecha de creación"

    icon = {"pass": "✅", "warn": "⚠️", "fail": "❌"}.get(result["assessment"], "❌")
    logger.info(f"  {icon} WHOIS: {result['detail']}")

    return result


def _normalize_date(date_value) -> datetime | None:
    """Normaliza el valor de fecha de WHOIS (puede ser lista o datetime)."""
    if date_value is None:
        return None
    if isinstance(date_value, list):
        # Tomar la primera fecha válida
        for d in date_value:
            if isinstance(d, datetime):
                return d
        return None
    if isinstance(date_value, datetime):
        return date_value
    return None
