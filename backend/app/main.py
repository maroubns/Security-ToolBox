from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.middleware import SlowAPIMiddleware
from app.api.routes import router
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.exceptions.handlers import register_exception_handlers

configure_logging(); settings=get_settings()
app=FastAPI(title=settings.app_name, version='2.0.0', description='Professional web cybersecurity toolbox')
app.state.limiter = Limiter(key_func=get_remote_address, default_limits=["120/minute"])
app.add_middleware(SlowAPIMiddleware)
app.add_middleware(CORSMiddleware, allow_origins=settings.allowed_origins, allow_credentials=True, allow_methods=['*'], allow_headers=['*'])
register_exception_handlers(app)
app.include_router(router, prefix='/api')
