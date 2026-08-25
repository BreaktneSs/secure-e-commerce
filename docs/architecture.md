# Arquitectura

## Capas

```
API (routers)  ->  Services (lógica de negocio)  ->  Repositories (acceso a datos)  ->  Models (SQLAlchemy)
                          ^
                     Schemas (Pydantic, contrato I/O)
```

- **API** (`app/api/`): parsea la request, valida con `schemas`, delega en el `service`
  correspondiente y traduce el resultado a una respuesta HTTP. No contiene lógica de
  negocio.
- **Services** (`app/services/`): reglas de negocio — verificación de stock, hashing de
  password, emisión de JWT, cálculo de totales de una orden. No conocen detalles de
  SQLAlchemy más allá de recibir una `Session`.
- **Repositories** (`app/repositories/`): única capa que ejecuta queries contra la
  base de datos. CRUD por entidad.
- **Models** (`app/models/`): definiciones SQLAlchemy ORM, reflejan las tablas.
- **Schemas** (`app/schemas/`): modelos Pydantic que definen el contrato de entrada y
  salida de la API. Están desacoplados de los `models` a propósito — por ejemplo,
  `UserRead` nunca expone `hashed_password`.

Esta separación permite que, en fases futuras, se introduzcan vulnerabilidades de
forma localizada en una capa (p. ej. una query vulnerable a SQL injection en un
`repository`, o un control de autorización roto en un `service`) sin tener que
reescribir el resto de la aplicación.

## Decisiones técnicas

### SQLAlchemy síncrono (no async)

Se eligió SQLAlchemy 2.0 en modo síncrono con `psycopg2-binary` en lugar de
SQLAlchemy async + `asyncpg`. Para el tamaño y objetivo de este proyecto (una API
educativa, no un sistema de alta concurrencia), el modo async añade complejidad
(gestión de engines/sesiones async, Alembic en modo async) sin un beneficio
proporcional. Prioriza legibilidad y facilidad de análisis de seguridad sobre
rendimiento.

### Hashing de contraseñas con `bcrypt` directo

Se usa la librería `bcrypt` directamente en `app/core/security.py` en lugar de
`passlib`. `passlib` está prácticamente sin mantenimiento y tiene incompatibilidades
conocidas con versiones recientes de `bcrypt`. Una capa fina propia es más
transparente y fácil de auditar.

### JWT con `PyJWT`

Algoritmo `HS256`, secreto simétrico en `.env`. Es la opción más simple y estándar
para un solo servicio emisor/verificador de tokens. El payload incluye `sub` (id de
usuario) y `role`, usado para el control de acceso basado en roles.

### IDs autoincrementales (no UUID)

Se usan IDs enteros autoincrementales por simplicidad. La enumerabilidad de IDs es
un tema de seguridad (IDOR) que se abordará deliberadamente en la fase de
introducción de vulnerabilidades — no es un descuido de esta fase.

### Carrito implícito por usuario

No existe una entidad `Cart` separada; `CartItem` referencia directamente a
`user_id`. Cada usuario tiene, en la práctica, un único carrito implícito. Esto
evita modelar una tabla `carts` vacía sin aportar comportamiento adicional.

### Snapshot de precio en `OrderItem`

`OrderItem.unit_price` guarda el precio del producto en el momento de la compra,
independiente del precio actual en `Product`. Esto es una necesidad de negocio (una
orden histórica no debe cambiar de valor si el precio del producto se actualiza
después), no una optimización prematura.

### `lazy="selectin"` para `Order.items`

La relación `Order.items` (colección uno-a-muchos) usa `selectin` en lugar de
`joined`. Un `joined` eager load sobre una colección, combinado con `OFFSET`/`LIMIT`
en la query del padre, produce resultados incorrectos (el `LIMIT` se aplica a las
filas del JOIN, no a órdenes distintas). Las relaciones muchos-a-uno (`CartItem.product`,
`OrderItem.product`) sí usan `joined`, donde este problema no aplica.

### Base de datos de tests con SQLite en memoria

Los tests (`tests/conftest.py`) sobreescriben la dependencia `get_db` para usar
SQLite en memoria en lugar de PostgreSQL. Esto permite correr la suite de tests
rápido y sin depender de un contenedor de base de datos levantado. Se evitan tipos
específicos de PostgreSQL en los modelos para mantener esta compatibilidad.
