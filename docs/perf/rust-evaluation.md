# ¿Portar el backend de AEGIS a Rust?

Fecha: 2026-12-10. Alcance: `cayde6-api` (FastAPI + SQLAlchemy async, Python 3.13).
Pregunta: con la regla nueva ("los servicios nuevos se escriben en Rust; lo que
ya corre se porta cuando toque"), ¿toca ya portar este servicio, entero o por partes?

Leyenda: **[medido]** = cifra de un experimento o de producción;
**[estimado]** = cálculo o juicio mío a partir de lo medido.

---

## Resumen

- Hoy el servicio gasta ~2,5 % de un núcleo y ~560 MB. Casi todo lo que sobra
  se puede quitar en Python, en una o dos semanas.
- El experimento compara, con el mismo algoritmo bueno (contadores indexados),
  Python puro y Rust: Rust es unas **4×** más rápido con el mismo código y unas
  **15×** con un prefiltro Aho-Corasick. Pero con la carga real (~2,7 eventos/s),
  ya arreglado en Python el núcleo de correlación cuesta **~0,02 % de un núcleo**.
  Lo que Rust puede ahorrar ahí es del orden de **0,02 % de un núcleo**.
- Recomendación: **no portar `cayde6-api` ahora**. Arreglar en Python
  (índice de correlación, índice en `threat_intel`, purga de `agent_events`,
  ML cargado bajo demanda). Escribir en Rust las piezas **nuevas** que encajen
  (p. ej. un futuro colector de EDR/NDR de alto volumen) y revisar esta decisión
  cuando se cumpla alguno de los disparadores de la sección 6.

---

## 1. De dónde sale el consumo actual

### 1.1 Lo medido en producción (Mac Pro, Xeon 2013)

| Métrica | Valor |
|---|---|
| CPU | ~80 min en 52 h = ~2,5 % de un núcleo de media, picos 3-4 % [medido] |
| RSS | ~560 MB estable, 24 hilos [medido] |
| Coste de importar la app | ~240 MB, de ellos ~100 MB numpy+scipy+sklearn [medido] |
| Memoria de ejecución | ~320 MB sin desglosar [medido] |
| Perfil | casi siempre en espera; cuando trabaja: intérprete, regex (`sre_ucs1_match`), JSON [medido] |
| Ingesta de logs | ~162 líneas/min (≈2,7/s) de 8 ficheros; 1/3 son logs del propio cayde6-api [medido] |
| BD | `threat_intel` recorrida entera ~87 veces/min (falta índice); `agent_events` 5,8 GB sin purga [medido] |

### 1.2 Reparto probable de la CPU [estimado]

- **Motor de correlación** (`services/correlation_engine.py`). Por cada regla
  cuyo filtro casa con el evento actual, `_check_rule` recorre la ventana
  compartida de 10.000 eventos (`deque(maxlen=MAX_EVENTS)`) y vuelve a aplicar
  tipo, grupo y filtro a cada uno. A 2,7 eventos/s la ventana siempre está
  llena (10.000 eventos ≈ 1 hora, más que cualquier ventana de regla, máx. 300 s),
  así que cada comprobación toca los 10.000. En el experimento esta forma de
  trabajar cuesta **~880 µs/evento** con 109 reglas web [medido, en máquina de
  desarrollo]. El motor real hace más (alias de campos en `_event_get`, minúsculas
  en cada comprobación, cadenas, contexto, confianza), así que en el Xeon serán
  ~1-2,5 ms/evento → **~0,3-0,7 % de un núcleo**, entre un 10 y un 30 % del total.
- **`threat_intel` sin índice**, ~87 recorridos completos por minuto: además del
  coste en PostgreSQL, si las filas se materializan como objetos ORM, cada recorrido
  es CPU de Python (construir objetos) y memoria transitoria. Candidato serio a
  buena parte del resto.
- **El vigilante de logs se lee a sí mismo**: 1/3 de las líneas son de cayde6-api.
  Cada línea que escribe genera trabajo de normalización (43 regex compiladas en
  `event_normalizer.py`) y correlación, que a su vez puede escribir más líneas.
- Programadores (APScheduler: 9 `add_job`), 56 `create_task` de fondo, el bus de
  eventos, la API que el dashboard consulta y JSON en las respuestas.

Es decir: el consumo no viene de que Python sea lento con la carga actual,
sino de **algoritmos y consultas que hacen trabajo de más**. Eso se arregla en
cualquier lenguaje, y en Python es más barato porque el código ya existe.

### 1.3 La memoria

- ~100 MB son numpy+scipy+sklearn que se cargan al arrancar solo por dos rutas:
  `services/behavioral_ml.py` (IsolationForest, importado en `main.py`) y
  `modules/quantum/adversarial_detector.py` (`scipy.stats`, importado por
  `api/quantum.py` al registrar el router). **Corrección al dato de partida**:
  `scipy` no lo importa `correlation_engine.py`, sino el módulo quantum.
  Importarlos bajo demanda ahorra esos ~100 MB sin tocar nada más [estimado sobre
  lo medido].
- Los ~320 MB de ejecución están sin desglosar; el núcleo de correlación con
  contadores ocupa muy poco (en el experimento, +6 MB de estado en Python y
  +2-3 MB en Rust con 500.000 eventos [medido]). Lo grande estará en cachés,
  resultados ORM, colas del bus y fragmentación del asignador. Hay que medirlo
  (`tracemalloc` por subsistema) antes de atribuirlo.

---

## 2. Tamaño del backend (lo que habría que portar)

### 2.1 Código [medido]

| Área | Líneas Python |
|---|---|
| `app/services/` (70 ficheros) | 36.022 |
| `app/api/` (38 ficheros, **263 endpoints** `@router.`) | 12.549 |
| `app/core/` | 7.173 |
| `app/modules/phantom/` (honeypots SSH/HTTP, rotación) | 4.063 |
| `app/modules/network/` | 1.941 |
| `app/modules/quantum/` | 1.277 |
| `app/modules/surface/` (nmap/nuclei) | 1.078 |
| `app/modules/response/` | 771 |
| `app/models/` + `schemas/` + `cli/` | 1.502 |
| **Total `app/`** | **67.782** |
| Camino caliente (log_watcher + event_normalizer + attack_detector + correlation_engine + rules_loader + events) | 9.697 |
| Reglas (YAML, reutilizables tal cual) | 238 ficheros (234 Sigma + 4 cadenas) |
| Migraciones Alembic | 5 |
| Tests (`backend/tests`, 104 ficheros, 18.869 líneas) | **1.425 tests** recogidos por pytest (+5 ficheros que no importan en este entorno) |

### 2.2 Dependencias y su equivalente en Rust

| Python | Uso en AEGIS | Rust | Valoración |
|---|---|---|---|
| FastAPI + Pydantic + uvicorn | 263 endpoints, validación, OpenAPI | axum + serde + utoipa | Maduro; reescritura mecánica pero larga |
| SQLAlchemy async + asyncpg + Alembic | Todo el modelo de datos | sqlx (+ `sqlx migrate`) o SeaORM | Maduro; hay que reescribir cada consulta y rehacer migraciones |
| scikit-learn IsolationForest | `behavioral_ml.py` | No hay equivalente maduro en linfa; crates pequeños (`extended-isolation-forest`) o exportar a ONNX y usar `ort`, o implementarlo (~300 líneas) | **Hueco**: riesgo de que el modelo no puntúe igual |
| scipy.stats (skew, kurtosis, binomtest, ks_2samp) | módulo quantum | `statrs` (parcial); KS y binomial exacta a mano | Hueco pequeño |
| numpy | quantum, ML | `ndarray` | Correcto |
| paramiko (servidor SSH) | honeypot SSH puerto 2222 | `russh` (servidor) | Existe; hay que recrear el comportamiento fingido (banners, shell falsa) y validar que los atacantes no lo distinguen |
| aiohttp | honeypot HTTP + 5 usos más | axum/hyper, reqwest | Maduro |
| Jinja2 | plantillas del honeypot en modo offline | `minijinja` | Casi compatible |
| APScheduler | escaneos, retención, cierres automáticos | `tokio-cron-scheduler` o bucles `tokio::time` | Correcto |
| httpx (18 módulos) | OpenRouter/OmniRoute, Pi firewall, intel | `reqwest`; para la API tipo OpenAI, `async-openai` | Maduro |
| nmap / nuclei (subprocess) | Surface | `tokio::process` | Trivial |
| PyYAML | reglas | `serde_yml` / `yaml-rust2` | Correcto (serde_yaml está abandonado) |
| `re` | reglas y normalizador | `regex` + `fancy-regex` | 2 reglas y 1 regex del normalizador usan lookaround/backrefs, que `regex` no soporta: hace falta `fancy-regex` y probar paridad de **36** patrones `_regex` |
| qdrant-client | RAG | `qdrant-client` (oficial) | Correcto |
| sentence-transformers | embeddings | `candle` u `ort` con el modelo exportado | **Hueco** de trabajo serio |
| reportlab | PDF de informes | `printpdf`, `typst` | **Rehacer** los informes |
| Faker | señuelos Honey-AI | `fake` | Correcto, menos variedad local |
| scapy, dnspython | NDR/DNS | `pnet`/`etherparse`, `hickory-dns` | Parcial |
| watchdog, psutil | FIM, métricas | `notify`, `sysinfo` | Correcto |
| slowapi, python-jose, passlib/bcrypt | rate limit, JWT, hashes | `tower_governor`, `jsonwebtoken`, `bcrypt` | Correcto |
| motor/pymongo, redis | | `mongodb`, `redis` | Correcto |

Nada es imposible, pero los huecos (IsolationForest, embeddings, PDF, honeypot
SSH) son justo los sitios donde la paridad de comportamiento es difícil de probar.

---

## 3. El experimento

Código: `rust-proto/correlation-bench/` (no es código de producción).
Reproducir: `PY=/ruta/a/python3.13 ./run.sh` (PyYAML solo para generar datos).

### 3.1 Diseño

- **Reglas reales**: `gen_data.py` exporta las reglas web del repo
  (`event_type` `http_request` y `web_request`, solo activas): **109 reglas,
  85 con umbral** (`count_threshold` + `time_window_seconds` + `group_by`
  source_ip, 3 con `unique_field: path`) y 24 de disparo inmediato con
  enfriamiento. Filtros soportados: `path_contains`, `path_contains_all`,
  `path_excludes`, `path_regex`, igualdad (`method`, `status`), `ua_contains`.
- **Eventos sintéticos**: 500.000 líneas de log de acceso, deterministas
  (semilla fija), a 20 eventos/s de tiempo simulado; 85 % tráfico normal
  desde 508 IP (192.0.2.0/24, 198.51.100.0/24), 15 % ataques desde 40 IP
  (203.0.113.0/24) con rutas construidas con los fragmentos de las propias reglas.
- **Mismo trabajo en los dos lenguajes**, leyendo los mismos ficheros en
  streaming (como un tail de log): regex de la línea → evento → filtro de cada
  regla → estado por (regla, IP): cola de marcas de tiempo (o (marca, valor) +
  contador de distintos), expulsión por ventana, enfriamiento, umbral.
  Limpieza de grupos inactivos cada 10.000 eventos.
- **Modos**:
  - `linear` (solo Python): el algoritmo **actual** en miniatura, ventana
    compartida de 10.000 eventos re-escaneada por cada regla que casa.
  - `indexed`: el algoritmo bueno, en Python puro y en Rust, mismo código.
  - `ac` (solo Rust): `indexed` + una sola pasada Aho-Corasick por evento sobre
    todos los fragmentos de las reglas (lo idiomático en Rust).
  - `parse`: solo la regex de la línea.
- **Paridad**: los cuatro modos disparan exactamente las mismas alertas
  (**49.282** sobre 500.000 eventos; **4.965** sobre 50.000 en el modo lineal) [medido].
  Eso confirma además que el algoritmo indexado es equivalente al actual.

Máquina: Intel i7-8700B 3,2 GHz (máquina de desarrollo, no el Xeon 2013 de
producción), Python 3.13 del entorno del backend, Rust 1.99 `--release` con LTO.
Tres repeticiones; doy el rango.

### 3.2 Resultados [medido]

| Implementación | eventos/s | µs/evento | RSS base | RSS pico | Estado añadido |
|---|---|---|---|---|---|
| Python, algoritmo actual (`linear`, 50k eventos) | ~1.140 | ~877 | 9,2 MB | 19,1 MB | ~10 MB |
| Python, contadores indexados | 18.400-20.600 | 49-54 | 9,0-9,6 MB | 15,1-15,6 MB | ~6 MB |
| Rust, mismo algoritmo | 71.900-86.800 | 11,5-13,9 | 2,8-3,4 MB | 5,1-5,8 MB | ~2,5 MB |
| Rust + Aho-Corasick | 290.000-325.000 | 3,1-3,4 | 2,8-3,5 MB | 5,4-6,0 MB | ~2,5 MB |
| Solo parseo, Python | 406.000-451.000 | 2,2-2,5 | | | |
| Solo parseo, Rust | 699.000-958.000 | 1,0-1,4 | | | |

Lectura:

1. **El salto grande es algorítmico**: de ~877 a ~50 µs/evento (**~18×**) sin
   salir de Python. Es lo que está haciendo ya el otro agente.
2. Con el mismo algoritmo, Rust es **~4×** más rápido. Con un prefiltro
   Aho-Corasick llega a **~15×** sobre Python indexado. En Python también cabría
   un prefiltro (p. ej. `pyahocorasick`, que es una extensión en C), que acortaría
   esa distancia; no lo he medido.
3. El parseo con regex ya es rápido en Python (2,3 µs): `re` es C. Rust gana
   solo ~2× ahí.
4. Memoria: el núcleo ocupa poco en los dos (6 MB frente a 2,5 MB de estado).
   La diferencia de verdad está en la base del proceso (un intérprete con la app
   cargada frente a un binario), no en el algoritmo.

### 3.3 Traducido a producción [estimado]

Carga real ≈ 2,7 eventos/s. El Xeon 2013 es más lento por núcleo que el i7 de
la prueba; asumo un factor 1,5-2×.

| Variante | CPU del núcleo de correlación |
|---|---|
| Actual (motor real, más pesado que el `linear` de la prueba) | ~0,3-0,7 % de un núcleo |
| Python indexado | ~0,02-0,03 % |
| Rust (indexado o AC) | ~0,001-0,01 % |

**Lo que Rust ahorraría después del arreglo en Python: ~0,02 % de un núcleo.**
Margen del Python indexado: ~20.000 eventos/s en el núcleo frente a 2,7 que
llegan (más de 5.000× de holgura). Una ráfaga de ataque 100 veces mayor que la
media seguiría por debajo del 1,5 % de un núcleo en este núcleo.

Lo que la prueba **no** mide: cadenas (`_evaluate_chains`), `CampaignTracker`,
contexto y confianza, confianza EDR, bus de eventos, escrituras a BD, IA. Son
costes por incidente (pocos), no por línea, y no cambian la conclusión.

---

## 4. Qué gana un arreglo bien hecho en Python [estimado]

| Arreglo | Esfuerzo | Ganancia |
|---|---|---|
| Correlación con contadores por (regla, grupo) en lugar del re-escaneo (en curso) | 3-5 días (en marcha) | −0,3-0,7 % de núcleo; el motor deja de crecer con la ventana |
| Índice en `threat_intel` (y caché en memoria si la consulta es por IP) | 0,5-1 día | Quita ~87 recorridos completos/min de PostgreSQL y de objetos ORM; probablemente la segunda partida de CPU |
| Purga/retención de `agent_events` (APScheduler ya existe, 90 días por defecto en otras tablas) | 1-2 días | −5,8 GB de disco; consultas y vacuums más baratos |
| Que el vigilante de logs no procese los logs de cayde6-api (o solo los de nivel ERROR) | 0,5-1 día | −1/3 de líneas y el riesgo de bucles de retroalimentación |
| Importar sklearn/scipy/numpy bajo demanda (`behavioral_ml`, `api/quantum`) | 0,5-1 día | **−~100 MB** de RSS al arrancar |
| Medir los ~320 MB de ejecución con `tracemalloc` por subsistema y acotar cachés | 2-3 días | Desconocido; probablemente decenas a ~100 MB |

Total: **~1,5-2,5 semanas-persona**. Resultado esperado: CPU media de ~2,5 % a
**<1 %** de un núcleo y RSS de ~560 a **~350-450 MB**, sin tocar la API, los
honeypots ni los 1.425 tests.

---

## 5. Opciones

Supuestos de esfuerzo [estimado]: una persona con experiencia en Rust y en
este código; para portar con tests y paridad, ~1.500-2.500 líneas Python por
semana; incluye reescribir/adaptar tests y un periodo de ejecución en paralelo.

### A. No portar; arreglar en Python (sección 4)

- Esfuerzo: **1,5-2,5 semanas-persona**.
- Ganancia: casi toda la que hay (CPU −60-80 %, RSS −100-200 MB).
- Riesgo: bajo. Mismo código, mismos tests, mismo despliegue.

### B. Extensión PyO3 para el núcleo de correlación

Portar a Rust el filtro de reglas + estado de ventanas (no las cadenas ni el
contexto) y llamarlo desde Python.

- Esfuerzo: **2-4 semanas-persona** (núcleo ~1.500-2.000 de las 5.256 líneas
  del motor + `maturin` + ruedas para macOS x86_64 y para la imagen Linux del
  stack Compose + tests de paridad contra los 234 YAML).
- Ganancia sobre A: **~0,02 % de un núcleo** y unos MB. Nada visible.
- Riesgos: cadena de compilación en el despliegue (en prod se compila en el
  Mac Pro y en Docker: hay que llevar Rust o ruedas precompiladas); dos
  lenguajes en un proceso (un pánico tumba la API); paridad de regex
  (`fancy-regex` para 3 patrones); el motor tiene semántica sutil (alias de
  tipos de evento, `_event_type_satisfies`, enfriamientos por regla) que ya ha
  tenido bugs en Python.

### C. Sidecar de ingesta y correlación en Rust

Un proceso nuevo que hace tail de logs, normaliza, correlaciona y envía
incidentes al backend Python (HTTP o cola).

- Esfuerzo: **6-10 semanas-persona** (log_watcher 1.272 + event_normalizer
  1.278 con 43 regex + correlation_engine 5.256 + la parte de attack_detector
  que hace de puerta de IP seguras, 1.444; protocolo con el backend; servicio
  PM2 y servicio Compose nuevos; tests de paridad).
- Ganancia sobre A: ~0,02-0,05 % de núcleo. La memoria **sube** (+5-20 MB de
  un proceso más) porque el backend Python no adelgaza: sigue cargando la API,
  el ORM, los honeypots y el ML.
- Riesgos: **duplicar la puerta de IP seguras** (`_is_safe_ip`, que hoy
  comparten todos los caminos de detección). Si las dos copias divergen, AEGIS
  puede volver a bloquear la propia oficina o dejar de bloquear a un atacante.
  Paridad de detección en 234 reglas. Un componente más que desplegar y vigilar.

### D. Reescritura completa

- Esfuerzo: **30-50 semanas-persona** (67.782 líneas, 263 endpoints, 1.425
  tests, migraciones nuevas, más los huecos: IsolationForest, embeddings,
  PDF, honeypot SSH con `russh`). Durante meses habría dos versiones, o la
  versión Python congelada.
- Ganancia: CPU de ~2,5 % (o <1 % tras A) a quizá 0,2-0,5 %; RSS de ~560 MB
  (o ~400 tras A) a quizá **40-100 MB**. Un binario más fácil de distribuir
  como producto (stack Compose).
- Riesgos: altos. Regresiones de detección sin red (los tests se reescriben a
  la vez que el código), honeypots distinguibles, modelos de ML que puntúan
  distinto, meses sin funciones nuevas. Lo que se gana, ~0,5 % de un núcleo y
  ~300-400 MB, no lo justifica en una máquina que no está apretada.

### Tabla resumen

| Opción | Semanas-persona | CPU (de ~2,5 % hoy) | RSS (de ~560 MB hoy) | Riesgo |
|---|---|---|---|---|
| A. Python bien arreglado | 1,5-2,5 | <1 % | ~350-450 MB | Bajo |
| B. A + PyO3 núcleo | +2-4 | ≈ A (−0,02 pp) | ≈ A | Medio |
| C. A + sidecar Rust | +6-10 | ≈ A (−0,05 pp) | A + 5-20 MB | Medio-alto |
| D. Reescritura | 30-50 | ~0,2-0,5 % | ~40-100 MB | Alto |

(Todas las cifras de esta tabla son **[estimado]**, apoyadas en las medidas de
la sección 3.)

---

## 6. Recomendación

**No portar `cayde6-api` ahora; hacer la opción A.** Con la regla del dueño
("lo que ya corre se porta cuando toque"), todavía no toca: el problema actual
es de algoritmos, índices y retención, y se resuelve en ~2 semanas en Python.
El experimento muestra que, ya arreglado, la parte más caliente cuesta ~0,02 %
de un núcleo; Rust no tiene nada que ganar ahí que se note.

Encaje con la regla "servicios nuevos en Rust":

- Si nace un componente **nuevo** de alto volumen (colector de eventos EDR de
  muchos endpoints, NDR por paquete, ingesta multi-cliente del producto), se
  escribe en Rust desde el principio, como servicio aparte con un contrato
  claro (p. ej. publica eventos normalizados al backend). El prototipo de
  `rust-proto/correlation-bench/` sirve de punto de partida para su núcleo.
- Lo que se añada dentro de `cayde6-api` (endpoints, reglas, lógica sobre la
  BD) sigue en Python: la razón dicha es que vive dentro de un servicio Python
  con 1.425 tests y partirlo cuesta más que lo que ahorra.

**Cuándo revisar** (cualquiera de estos):

1. La ingesta sostenida pasa de **~500 eventos/s** (hoy 2,7), o la latencia de
   correlación p99 pasa de ~100 ms tras el arreglo A. Primer paso entonces: B
   (PyO3) o un colector Rust nuevo, no la reescritura.
2. AEGIS se vende como producto autoinstalable y el consumo de memoria del
   stack (Compose) se convierte en requisito de venta: entonces D, por fases,
   empezando por un colector Rust y dejando la API para el final.
3. Tras la opción A la CPU media sigue por encima del **1,5 %** de un núcleo:
   volver a perfilar (py-spy) antes de decidir nada.
4. En cualquier caso, revisar en **6 meses (junio de 2027)** con cifras nuevas.
