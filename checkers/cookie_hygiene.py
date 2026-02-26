# cookie_hygiene.py — Verificador de higiene de cookies.
# Analiza las cookies recibidas en la respuesta HTTP para evaluar
# si cuentan con los atributos de seguridad recomendados.

import logging
from http.cookiejar import Cookie
from typing import Any, Dict, List

import requests

logger = logging.getLogger(__name__)


def check(response: requests.Response) -> List[Dict[str, Any]]:
    """Evalúa la higiene de seguridad de cada cookie en la respuesta.

    Args:
        response: objeto Response de requests con las cookies.

    Returns:
        Lista de diccionarios con la evaluación de cada cookie.
    """
    results: List[Dict[str, Any]] = []

    if not response.cookies:
        logger.info("  ℹ️ No se encontraron cookies en la respuesta")
        return results

    for cookie in response.cookies:
        cookie_result = _analyze_cookie(cookie)
        results.append(cookie_result)

        icon = {"pass": "✅", "warn": "⚠️", "fail": "❌"}.get(
            cookie_result["assessment"], "❌"
        )
        logger.info(
            f"  {icon} Cookie '{cookie.name}': {cookie_result['detail']}"
        )

    return results


def _analyze_cookie(cookie: Cookie) -> Dict[str, Any]:
    """Evalúa los atributos de seguridad de una cookie individual.

    Verifica: Secure, HttpOnly, SameSite, prefijos __Secure- / __Host-.
    """
    issues: List[str] = []

    # Verificar flag Secure
    has_secure = bool(cookie.secure)
    if not has_secure:
        issues.append("falta flag 'Secure'")

    # Verificar flag HttpOnly
    # requests no expone HttpOnly directamente; lo obtenemos del header Set-Cookie
    has_httponly = _has_httponly(cookie)
    if not has_httponly:
        issues.append("falta flag 'HttpOnly'")

    # Verificar SameSite (no siempre disponible en el objeto cookie)
    samesite = _get_samesite(cookie)
    if samesite is None:
        issues.append("falta atributo 'SameSite'")
    elif samesite.lower() == "none" and not has_secure:
        issues.append("SameSite=None requiere flag 'Secure'")

    # Verificar prefijos de seguridad
    prefix_info = _check_prefixes(cookie.name, has_secure, cookie.path, cookie.domain)
    if prefix_info:
        issues.append(prefix_info)

    # Evaluación general
    if not issues:
        assessment = "pass"
        detail = "Todos los atributos de seguridad presentes"
    elif len(issues) <= 1:
        assessment = "warn"
        detail = "; ".join(issues)
    else:
        assessment = "fail"
        detail = "; ".join(issues)

    return {
        "name": cookie.name,
        "domain": cookie.domain or "—",
        "path": cookie.path or "/",
        "secure": has_secure,
        "httponly": has_httponly,
        "samesite": samesite or "—",
        "assessment": assessment,
        "detail": detail,
    }


def _has_httponly(cookie: Cookie) -> bool:
    """Determina si la cookie tiene el flag HttpOnly.

    El objeto Cookie de requests no expone HttpOnly directamente,
    así que revisamos los atributos internos.
    """
    # _rest es un dict con atributos adicionales del Set-Cookie
    rest = getattr(cookie, "_rest", {})
    # Buscar 'HttpOnly' o 'httponly' entre las claves
    for key in rest:
        if key.lower() == "httponly":
            return True
    return False


def _get_samesite(cookie: Cookie) -> str | None:
    """Extrae el valor del atributo SameSite de la cookie."""
    rest = getattr(cookie, "_rest", {})
    for key, value in rest.items():
        if key.lower() == "samesite":
            # El valor puede estar vacío o ser None si solo dice 'SameSite'
            return value if value else "Strict"
    return None


def _check_prefixes(name: str, secure: bool, path: str, domain: str) -> str:
    """Verifica el uso correcto de los prefijos __Secure- y __Host-.

    __Secure-: requiere flag Secure.
    __Host-: requiere flag Secure, path=/ y sin atributo Domain.
    """
    if name.startswith("__Host-"):
        problems = []
        if not secure:
            problems.append("requiere flag 'Secure'")
        if path != "/":
            problems.append("requiere path='/'")
        if domain:
            problems.append("no debe tener atributo 'Domain'")
        if problems:
            return f"Prefijo __Host- incorrecto: {', '.join(problems)}"

    elif name.startswith("__Secure-"):
        if not secure:
            return "Prefijo __Secure- requiere flag 'Secure'"

    return ""
