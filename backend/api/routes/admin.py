"""
Admin API routes
"""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from ...utils.logger import setup_logger
from ...utils.security import verify_jwt_token

logger = setup_logger(__name__)
router = APIRouter()


class ModelStatus(BaseModel):
    """Model status"""
    name: str
    version: str
    is_loaded: bool
    last_trained: str
    accuracy: float


@router.get("/models")
async def get_model_status():
    """Get status of all ML models"""
    from ...models.watchdog import get_watchdog_model
    
    watchdog = get_watchdog_model()
    
    return {
        "models": [
            {
                "name": "watchdog_ensemble",
                "version": watchdog.model_version,
                "is_loaded": watchdog.is_trained,
                "components": {
                    "isolation_forest": watchdog.isolation_forest is not None,
                    "xgboost": watchdog.xgboost_model is not None,
                    "lstm": watchdog.lstm_model is not None,
                },
            }
        ]
    }


@router.post("/models/reload")
async def reload_models():
    """Reload ML models from disk"""
    try:
        from ...models.watchdog import get_watchdog_model
        
        watchdog = get_watchdog_model()
        watchdog.load_models()
        
        return {"status": "success", "message": "Models reloaded"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/system/status")
async def get_system_status():
    """Get system status"""
    import psutil
    from datetime import datetime
    
    return {
        "status": "running",
        "timestamp": datetime.utcnow().isoformat(),
        "uptime_seconds": 3600,
        "cpu_percent": psutil.cpu_percent(),
        "memory_percent": psutil.virtual_memory().percent,
        "disk_percent": psutil.disk_usage('/').percent,
    }

