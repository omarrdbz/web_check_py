# technology_detection.py — Detección de tecnologías desde encabezados HTTP.
# Identifica el software del servidor, frameworks y tecnologías
# expuestas a través de los encabezados de respuesta.
# Señala cuáles revelan información de versión (riesgo de seguridad).

import logging
import re
from typing import Any, Dict, List

from config import TECHNOLOGY_HEADERS

logger = logging.getLogger(__name__)

# Patrón para detectar números de versión en los valores
_VERSION_PATTERN = re.compile(r"\d+\.\d+")


def check(headers: Dict[str, str]) -> List[Dict[str, Any]]:
    """Detecta tecnologías expuestas en los encabezados HTTP.

    Args:
        headers: diccionario de encabezados HTTP de la respuesta.

    Returns:
        Lista de tecnologías detectadas con evaluación de riesgo.
    """
    lower_headers = {k.lower(): (k, v) for k, v in headers.items()}
    results: List[Dict[str, Any]] = []

    for tech_header in TECHNOLOGY_HEADERS:
        entry = lower_headers.get(tech_header.lower())
        if entry is None:
            continue

        original_name, value = entry
        leaks_version = bool(_VERSION_PATTERN.search(value))

        assessment = "warn" if leaks_version else "info"
        detail = (
            "Expone información de versión — considerar ocultar"
            if leaks_version
            else "Presente sin versión explícita"
        )

        results.append({
            "header": original_name,
            "value": value,
            "leaks_version": leaks_version,
            "assessment": assessment,
            "detail": detail,
        })

        icon = "⚠️" if leaks_version else "ℹ️"
        logger.info(f"  {icon} {original_name}: {value}")

    if not results:
        logger.info("  ✅ No se detectaron encabezados que expongan tecnología")

    return results
