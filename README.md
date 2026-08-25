# Secure Commerce Lab

E-commerce REST API construida con FastAPI, usada como base para un proyecto de
portafolio de Application Security / DevSecOps.

**Rama `feat/vulnerable-application`: laboratorio deliberadamente vulnerable.**
A partir de la base funcional de `main`, esta rama introduce vulnerabilidades de
forma controlada — una por commit, documentada, testeada y mitigable — para
demostrar: OWASP Top 10, OWASP API Security Top 10, Vulnerability Assessment,
Manual/Automated Security Testing, SAST, SCA, Secret Detection, DAST, CI/CD
Security Gates y Vulnerability Management.

Cada vulnerabilidad introducida está documentada en
[docs/security/](docs/security/), con su endpoint afectado, clasificación
OWASP/CWE, escenario de ataque, reproducción y mitigación.

| Vulnerabilidad | Documentación | Tests |
|---|---|---|
| BOLA / IDOR en `GET /orders/{id}` | [docs/security/bola.md](docs/security/bola.md) | [tests/security/test_bola.py](tests/security/test_bola.py) |
| SQL Injection en `GET /products?search=` | [docs/security/sql-injection.md](docs/security/sql-injection.md) | [tests/security/test_sql_injection.py](tests/security/test_sql_injection.py) |
| SSRF en `POST /products/{id}/image-preview` | [docs/security/ssrf.md](docs/security/ssrf.md) | [tests/security/test_ssrf.py](tests/security/test_ssrf.py) |
| Path Traversal en `GET /receipts?filename=` | [docs/security/path-traversal.md](docs/security/path-traversal.md) | [tests/security/test_path_traversal.py](tests/security/test_path_traversal.py) |
| Mass Assignment en `PUT /users/me` | [docs/security/mass-assignment.md](docs/security/mass-assignment.md) | [tests/security/test_mass_assignment.py](tests/security/test_mass_assignment.py) |
| Weak Password Policy en registro/cambio de password | [docs/security/weak-password-policy.md](docs/security/weak-password-policy.md) | [tests/security/test_weak_password_policy.py](tests/security/test_weak_password_policy.py) |
| Missing Rate Limit en `POST /auth/login` | [docs/security/missing-login-rate-limit.md](docs/security/missing-login-rate-limit.md) | [tests/security/test_missing_login_rate_limit.py](tests/security/test_missing_login_rate_limit.py) |
| JWT Weakness (verificación de firma deshabilitada) | [docs/security/jwt-weakness.md](docs/security/jwt-weakness.md) | [tests/security/test_jwt_weakness.py](tests/security/test_jwt_weakness.py) |

## Stack

- **Backend**: Python 3.12 + FastAPI
- **Base de datos**: PostgreSQL 16 + SQLAlchemy 2.0 (síncrono)
- **Migraciones**: Alembic
- **Auth**: JWT (PyJWT) + bcrypt
- **Contenedores**: Docker + Docker Compose
- **Tests**: pytest + FastAPI TestClient (SQLite en memoria)

## Estructura del proyecto

```
app/
├── main.py              # Entry point de FastAPI
├── api/
│   ├── deps.py           # Dependencias: get_db, get_current_user, get_current_admin_user
│   └── v1/                # Routers versión 1
├── core/                  # Config, seguridad (hash/JWT), excepciones
├── db/                    # Engine, sesión, Base declarativa
├── models/                # Modelos SQLAlchemy (ORM)
├── schemas/                # Modelos Pydantic (contratos de entrada/salida)
├── services/               # Lógica de negocio
└── repositories/           # Acceso a datos

alembic/                   # Migraciones de base de datos
tests/                      # Tests con pytest
docs/                        # Documentación adicional
```

Arquitectura en capas: `API -> Services -> Repositories -> Models`, con `Schemas`
como contrato de entrada/salida desacoplado de los modelos de base de datos. Más
detalle en [docs/architecture.md](docs/architecture.md).

## Cómo ejecutar el proyecto

1. Copia el archivo de variables de entorno y ajusta `SECRET_KEY`:

   ```bash
   cp .env.example .env
   # Genera un valor aleatorio para SECRET_KEY, por ejemplo:
   openssl rand -hex 32
   ```

2. Levanta el stack completo:

   ```bash
   docker compose up --build
   ```

3. La API queda disponible en:
   - Swagger UI: http://localhost:8000/docs
   - ReDoc: http://localhost:8000/redoc
   - Health check: http://localhost:8000/api/v1/health

Al arrancar, el contenedor `api` ejecuta automáticamente `alembic upgrade head`
antes de iniciar Uvicorn, así que la base de datos siempre queda migrada.

### Crear el primer usuario admin

No existe un endpoint de bootstrap de administrador (evita crear una puerta trasera
implícita). Para promover un usuario a `admin` durante esta fase de desarrollo:

```bash
docker compose exec db psql -U <POSTGRES_USER> -d <POSTGRES_DB> \
  -c "UPDATE users SET role='admin' WHERE email='tu-email@example.com';"
```

## Tests

```bash
docker compose exec api pytest -v
```

Los tests usan una base de datos SQLite en memoria (vía override de la dependencia
`get_db`), por lo que no requieren PostgreSQL levantado ni afectan datos reales.

## Migraciones

```bash
# Crear una nueva migración a partir de cambios en los modelos
docker compose exec api alembic revision --autogenerate -m "descripcion"

# Aplicar migraciones pendientes
docker compose exec api alembic upgrade head

# Revertir la última migración
docker compose exec api alembic downgrade -1
```

## Endpoints principales

| Recurso   | Rutas |
|-----------|-------|
| Auth      | `POST /api/v1/auth/register`, `POST /api/v1/auth/login` |
| Users     | `GET/PUT /api/v1/users/me` |
| Products  | `GET /api/v1/products`, `GET /api/v1/products/{id}`, `POST/PUT/DELETE` (admin) |
| Cart      | `GET /api/v1/cart`, `POST/PUT/DELETE /api/v1/cart/items[/{id}]` |
| Orders    | `POST /api/v1/orders`, `GET /api/v1/orders`, `GET /api/v1/orders/{id}` |
| Admin     | `GET /api/v1/admin/users`, `PATCH /api/v1/admin/users/{id}`, `GET /api/v1/admin/orders` |

Detalle completo de request/response en Swagger (`/docs`).

## Roadmap (fases futuras)

- [ ] Introducción controlada de vulnerabilidades (OWASP Top 10 / API Security Top 10)
- [ ] SAST (análisis estático)
- [ ] SCA (análisis de dependencias)
- [ ] Secret Detection
- [ ] DAST (análisis dinámico)
- [ ] CI/CD Security Gates (GitHub Actions)
- [ ] Vulnerability Management / remediación documentada
