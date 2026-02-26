# 🔒 Web Security Audit Tool

Herramienta CLI en Python para auditar la seguridad de sitios web de forma **no invasiva**. Genera un reporte CSV que permite evaluar si un sitio cumple con los estándares mínimos de seguridad para autorizar o denegar su acceso en un entorno corporativo.

---

## ¿Por qué es necesaria esta revisión?

Cuando un usuario solicita acceso a un sitio web desde la red de la organización, necesitamos responder una pregunta fundamental: **¿es seguro permitirlo?**

Un sitio puede verse legítimo pero:
- No cifrar la comunicación (exponiendo contraseñas y datos)
- Haber sido registrado hace 2 días (posible phishing)
- Estar en listas negras de malware
- Rastrear al usuario sin su consentimiento mediante cookies inseguras

Esta herramienta automatiza las verificaciones que un analista de seguridad haría manualmente, reduciendo el tiempo de evaluación de ~30 minutos a **menos de 1 minuto**.

---

## Instalación y uso

```bash
# Instalar dependencias
pip install -r requirements.txt

# Auditar un sitio
python main.py https://ejemplo.com

# Auditar varios sitios
python main.py https://sitio1.com https://sitio2.com

# Guardar el CSV en otra carpeta
python main.py https://ejemplo.com -o ./reportes
```

El resultado es un archivo `audit_report_YYYYMMDD_HHMMSS.csv` que se puede abrir en Excel.

---

## 📊 Guía de interpretación del reporte

El CSV contiene estas columnas:

| Columna | Significado |
|---|---|
| `url` | El sitio auditado |
| `category` | Categoría de la verificación (ver abajo) |
| `check` | Qué se verificó específicamente |
| `result` | `pass` ✅ / `warn` ⚠️ / `fail` ❌ / `info` ℹ️ |
| `value` | El valor encontrado |
| `detail` | Explicación en español de lo que significa |

---

## 📋 Las 7 categorías explicadas

### 1. Encabezados de Seguridad

**¿Qué es?** Son instrucciones que el servidor web envía al navegador para decirle cómo comportarse de forma segura. Si faltan, el navegador queda expuesto a ataques comunes.

#### Encabezados principales (afectan la calificación)

| Encabezado | ¿Qué protege? | Si falta... |
|---|---|---|
| **Strict-Transport-Security** (HSTS) | Obliga al navegador a usar HTTPS siempre | La conexión podría ser interceptada en redes WiFi públicas |
| **Content-Security-Policy** (CSP) | Controla qué scripts y recursos puede cargar la página | Vulnerable a inyección de código malicioso (XSS) |
| **X-Content-Type-Options** | Evita que el navegador "adivine" el tipo de archivo | Un archivo malicioso podría ejecutarse como script |
| **X-Frame-Options** | Impide que el sitio se embeba en otras páginas | Ataques de clickjacking: el usuario cree que hace clic en un botón, pero está haciendo clic en otro sitio oculto |
| **Referrer-Policy** | Controla qué información se comparte al navegar a otro sitio | URLs con tokens o datos sensibles podrían filtrarse |
| **Permissions-Policy** | Restringe acceso a cámara, micrófono, geolocalización | Un script malicioso podría activar el micrófono del usuario |

> **Regla**: Si **3 o más** encabezados principales faltan → el sitio tiene configuración de seguridad deficiente.

#### Encabezados adicionales (informativos)

| Encabezado | Propósito |
|---|---|
| **X-XSS-Protection** | Filtro XSS del navegador. Está deprecado pero indica intención de seguridad |
| **Cross-Origin-Opener-Policy** (COOP) | Aísla la ventana del navegador de otros orígenes |
| **Cross-Origin-Resource-Policy** (CORP) | Controla quién puede cargar los recursos del sitio |
| **Cross-Origin-Embedder-Policy** (COEP) | Requisito para funciones avanzadas de aislamiento |

> Su ausencia **no** es un fallo. Son mejoras adicionales que indican madurez del sitio.

---

### 2. Certificado TLS

**¿Qué es?** Es el candado 🔒 que aparece en el navegador. Garantiza que la comunicación está cifrada y que estás hablando con el servidor correcto, no con un impostor.

| Resultado | Significado | Acción |
|---|---|---|
| `pass` — Válido, expira en X días | El certificado funciona correctamente | ✅ Sin problemas |
| `warn` — Próximo a expirar | Quedan menos de 30 días de vigencia | ⚠️ El sitio podría dejar de funcionar pronto |
| `fail` — Expirado | El certificado ya no es válido | ❌ **No acceder**. La conexión no es confiable |
| `fail` — Error al conectar | No se pudo establecer conexión segura | ❌ **No acceder**. El sitio no soporta HTTPS |

**Datos adicionales**: se reporta el emisor (quién firmó el certificado) y los dominios cubiertos (SAN). Los emisores reconocidos incluyen: Let's Encrypt, DigiCert, Cloudflare, Google Trust Services, Sectigo.

---

### 3. Versión de Protocolo (TLS y HTTP)

**¿Qué es?** Cuando tu navegador se conecta a un sitio, negocia una versión de protocolo TLS para cifrar la comunicación. Las versiones antiguas (TLS 1.0 y 1.1) tienen vulnerabilidades conocidas que permiten a un atacante descifrar el tráfico. Adicionalmente, HTTP/2 es una mejora sobre HTTP/1.1 que ofrece mejor rendimiento y seguridad.

#### Versión de TLS

| Versión | Evaluación | Significado |
|---|---|---|
| **TLS 1.3** | ✅ `pass` | La versión más moderna y segura. Conexión rápida y resistente a ataques |
| **TLS 1.2** | ✅ `pass` | Segura y ampliamente soportada. Estándar actual de la industria |
| **TLS 1.1** | ❌ `fail` | Obsoleta desde 2021. Vulnerable a ataques conocidos |
| **TLS 1.0** | ❌ `fail` | Obsoleta. Vulnerable a POODLE, BEAST y otros ataques |

> **Importante**: No basta con que el servidor negocie TLS 1.2 o 1.3. También se verifica que **no acepte conexiones con TLS 1.0 o 1.1**, ya que un atacante podría forzar un "downgrade" a la versión insegura.

#### Soporte HTTP/2

| Resultado | Significado |
|---|---|
| ✅ `pass` — HTTP/2 soportado | El servidor usa el protocolo moderno (más rápido, multiplexado) |
| ℹ️ `info` — Solo HTTP/1.1 | Funcional pero menos eficiente. No es un fallo de seguridad |

#### Versiones obsoletas aceptadas

Si el servidor aún acepta TLS 1.0 o 1.1, aparecerán filas adicionales con `warn`:

| Check | Significado |
|---|---|
| `Acepta versión obsoleta: TLS 1.0` | ⚠️ Un atacante podría forzar una conexión insegura |
| `Acepta versión obsoleta: TLS 1.1` | ⚠️ Misma vulnerabilidad, debe deshabilitarse en el servidor |

---

### 4. Edad y Propiedad del Dominio

**¿Qué es?** Información del registro público del dominio (WHOIS). Revela quién registró el sitio, cuándo, y hasta cuándo está pagado.

| Indicador | Buena señal | Mala señal |
|---|---|---|
| **Edad** | Varios años de antigüedad | Menos de 30 días (posible phishing) |
| **Registrar** | Registradores conocidos (GoDaddy, Namecheap, Cloudflare) | Registradores genéricos poco conocidos |
| **País** | Coincide con el país del negocio | País inesperado para el tipo de sitio |
| **Expiración** | Pagado por varios años adelante | Expira en menos de un mes |

> **⚠️ Alerta clave**: Un dominio de **menos de 30 días** es una señal fuerte de que podría ser un sitio de phishing o estafa. Los sitios legítimos rara vez tienen menos de un mes de antigüedad.

---

### 5. Reputación (DNSBL)

**¿Qué es?** Se consultan 5 listas negras públicas (DNSBL — DNS-based Blackhole Lists) que mantienen organizaciones antispam y antimalware. Si la IP del servidor aparece en alguna, significa que ha sido reportada por actividad maliciosa.

| Resultado | Significado | Acción |
|---|---|---|
| `pass` — 0 listas | No aparece en ninguna lista negra | ✅ Sin problemas |
| `warn` — 1-2 listas | Aparece en pocas listas | ⚠️ Investigar manualmente; puede ser falso positivo |
| `fail` — 3+ listas | Múltiples reportes de actividad maliciosa | ❌ **No acceder** sin investigación adicional |

**Listas consultadas**:
- **Spamhaus ZEN** — La lista más respetada de la industria
- **Barracuda** — Enfocada en spam y bots
- **SpamCop** — Reportes de usuarios reales
- **SORBS** — Proxies abiertos, spam, malware
- **Backscatterer** — Servidores que envían rebotes falsos

---

### 6. Higiene de Cookies

**¿Qué es?** Las cookies son pequeños archivos que el sitio guarda en tu navegador (inicio de sesión, preferencias, rastreo). Si no tienen los atributos de seguridad correctos, pueden ser robadas o manipuladas.

| Atributo | ¿Qué hace? | Si falta... |
|---|---|---|
| **Secure** | Solo se envía por HTTPS | La cookie viaja en texto plano — cualquiera en la red puede leerla |
| **HttpOnly** | JavaScript no puede acceder a ella | Un ataque XSS podría robar la sesión del usuario |
| **SameSite** | Controla cuándo se envía a otros sitios | Vulnerable a ataques CSRF (acciones no autorizadas en nombre del usuario) |

**Valores de SameSite**:
- `Strict` — Nunca se envía a otros sitios (más seguro)
- `Lax` — Solo se envía en navegación directa (buen balance)
- `None` — Se envía siempre (requiere `Secure`, se usa para servicios de terceros)

> Si un sitio no tiene cookies, aparece como `info` — no es ni bueno ni malo, simplemente no usa cookies en la respuesta inicial.

---

### 7. Detección de Tecnología

**¿Qué es?** Algunos servidores web revelan en sus encabezados qué software usan y su versión exacta. Esto es información valiosa para un atacante porque le permite buscar vulnerabilidades conocidas para esa versión específica.

| Resultado | Significado | Ejemplo |
|---|---|---|
| `info` — Sin versión | El servidor revela el software pero no la versión | `Server: nginx` → Riesgo bajo |
| `warn` — Con versión | Se expone la versión exacta | `Server: Apache/2.4.41` → Un atacante sabe exactamente qué exploits buscar |

**Headers que no deberían existir** (revelan información innecesaria):
- `X-Powered-By: PHP/8.1.2` → Delata el lenguaje y versión
- `X-AspNet-Version: 4.0.30319` → Delata el framework exacto
- `Server: Apache/2.4.51 (Ubuntu)` → Delata servidor, versión y SO

---

## 🚦 Matriz de decisión: ¿Aprobar o Denegar?

Use esta tabla para tomar la decisión final basándose en los resultados del reporte:

### Denegar inmediatamente ❌

Si **cualquiera** de estos se cumple:

| Condición | Por qué |
|---|---|
| Certificado TLS expirado o ausente | Comunicación no cifrada. Datos expuestos |
| Negocia TLS 1.0 o 1.1 como versión principal | Cifrado vulnerable, tráfico puede ser interceptado |
| Dominio de menos de 7 días | Probabilidad muy alta de phishing |
| 3+ listas DNSBL positivas | Múltiples reportes de actividad maliciosa |

### Revisar manualmente ⚠️

Si **cualquiera** de estos se cumple:

| Condición | Qué hacer |
|---|---|
| Dominio de 7-30 días | Verificar si la empresa/servicio es legítimo |
| 1-2 listas DNSBL positivas | Buscar el dominio en foros de seguridad |
| 4+ encabezados principales faltantes | El sitio no invierte en seguridad — evaluar el riesgo de los datos que se manejarán |
| Acepta TLS 1.0 o 1.1 (aunque negocie 1.2+) | El servidor debería deshabilitar versiones obsoletas |
| Cookies sin `Secure` ni `HttpOnly` | Solo preocupante si el sitio maneja login o datos sensibles |

### Aprobar ✅

Si **todas** estas condiciones se cumplen:

| Condición |
|---|
| Certificado TLS válido con 30+ días restantes |
| TLS 1.2 o 1.3 como versión negociada |
| No acepta versiones obsoletas (TLS 1.0/1.1) |
| Dominio con más de 30 días de antigüedad |
| 0 listas DNSBL positivas |
| Al menos 4 de 6 encabezados principales presentes |
| Cookies con atributos de seguridad (si aplica) |

---

## 🔮 Verificaciones adicionales recomendadas (automatizables)

Las siguientes verificaciones **no están incluidas** actualmente pero serían valiosas y son técnicamente automatizables:

| Verificación | Qué aportaría | Complejidad |
|---|---|---|
| **Análisis de redirecciones** | Detectar cadenas de redirección sospechosas (ej. `sitio-legitimo.com` → `malware.xyz`) | Baja |
| **Verificación de DNS (DNSSEC)** | Confirmar que las respuestas DNS no han sido manipuladas | Baja |
| **Registros SPF/DKIM/DMARC** | Evaluar si el dominio protege contra suplantación de correo | Media |
| **Escaneo de puertos comunes** | Detectar servicios innecesariamente expuestos (FTP, Telnet, bases de datos abiertas) | Media |
| **Detección de WAF** | Identificar si el sitio tiene un firewall de aplicación web (Cloudflare, AWS WAF, etc.) | Baja |
| **Certificate Transparency Logs** | Verificar si se han emitido certificados sospechosos para el dominio | Media |
| **Análisis de subdominios** | Descubrir subdominios que podrían estar abandonados y ser vulnerables (subdomain takeover) | Media |
| **Content hashing** | Comparar el contenido del sitio con sitios conocidos de phishing (similitud visual) | Alta |
| **CORS misconfiguration** | Detectar si el sitio permite acceso desde cualquier origen a sus APIs | Baja |

---

## Estructura del proyecto

```
Web_check/
├── main.py                       ← Punto de entrada CLI
├── config.py                     ← Configuración centralizada
├── requirements.txt              ← Dependencias
├── checkers/
│   ├── security_headers.py       ← 10 encabezados (6 principales + 4 adicionales)
│   ├── tls_certificate.py        ← Certificado SSL/TLS
│   ├── protocol_version.py       ← Versión de TLS + HTTP/2
│   ├── domain_info.py            ← WHOIS (edad y propiedad)
│   ├── reputation.py             ← DNSBL (5 listas negras)
│   ├── cookie_hygiene.py         ← Atributos de seguridad de cookies
│   └── technology_detection.py   ← Software expuesto en encabezados
└── report/
    └── csv_generator.py          ← Generador de reporte CSV
```

Cada módulo sigue el **principio de responsabilidad única**: una sola función `check()` como punto de entrada, un solo propósito por archivo.

---

## Limitaciones

- La auditoría solo analiza la **respuesta inicial** del sitio (página principal). No navega ni ejecuta JavaScript.
- Las cookies analizadas son solo las de la primera respuesta. Un sitio puede establecer más cookies después del login.
- WHOIS puede no estar disponible para ciertos dominios (`.gov`, algunos ccTLD).
- Las listas DNSBL pueden tener falsos positivos, especialmente en IPs de CDN compartidas (Cloudflare, AWS).
- La herramienta **no reemplaza** un análisis de seguridad completo — es una **primera línea de evaluación rápida**.
