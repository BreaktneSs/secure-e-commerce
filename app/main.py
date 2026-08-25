from fastapi import FastAPI, Request

from app.api.v1.router import api_router
from app.core.config import settings

app = FastAPI(title=settings.PROJECT_NAME)


# FIXED(ZAP DAST findings - see docs/security-pipeline.md > DAST (OWASP ZAP)):
# neither header is set by FastAPI/Starlette by default. X-Content-Type-Options
# stops browsers from MIME-sniffing a response into an unintended content
# type; Cross-Origin-Resource-Policy=same-origin stops this API's responses
# from being loaded cross-origin by default (no CORS middleware is
# configured here, so there's no legitimate cross-origin consumer to
# accommodate today - loosen this deliberately if one is ever added).
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    return response


app.include_router(api_router, prefix=settings.API_V1_PREFIX)
