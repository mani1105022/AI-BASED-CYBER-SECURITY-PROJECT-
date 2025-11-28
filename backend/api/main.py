"""
FastAPI Main Application
Real-time threat detection API with WebSocket streaming
"""
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from contextlib import asynccontextmanager
from typing import List, Dict, Any
import asyncio
from datetime import datetime

from ..utils.config import get_settings
from ..utils.logger import setup_logger, logger as base_logger
from ..utils.database import init_databases, close_databases
from ..utils.security import verify_jwt_token

# Import routes
from .routes import threats, dashboard, chat, admin

settings = get_settings()
logger = setup_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown events"""
    # Startup
    logger.info("Starting application...")
    await init_databases()
    logger.info("Application started successfully")
    
    yield
    
    # Shutdown
    logger.info("Shutting down application...")
    await close_databases()
    logger.info("Application shutdown complete")


# Create FastAPI app
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="AI-Based Cybersecurity Threat Prediction Agent",
    lifespan=lifespan
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.API_CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Health check
@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "version": settings.APP_VERSION,
    }


# Root endpoint
@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "docs": "/docs",
        "health": "/health",
    }


# WebSocket connection manager
class ConnectionManager:
    """Manage WebSocket connections"""
    
    def __init__(self):
        self.active_connections: List[WebSocket] = []
        logger.info("ConnectionManager initialized")
    
    async def connect(self, websocket: WebSocket):
        """Accept new WebSocket connection"""
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info(f"New WebSocket connection. Total: {len(self.active_connections)}")
    
    def disconnect(self, websocket: WebSocket):
        """Remove WebSocket connection"""
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
            logger.info(f"WebSocket disconnected. Total: {len(self.active_connections)}")
    
    async def broadcast(self, message: Dict[str, Any]):
        """Broadcast message to all connected clients"""
        disconnected = []
        
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception as e:
                logger.error(f"Error broadcasting to client: {e}")
                disconnected.append(connection)
        
        # Remove disconnected clients
        for conn in disconnected:
            self.disconnect(conn)
    
    async def send_personal_message(self, message: Dict[str, Any], websocket: WebSocket):
        """Send message to specific client"""
        try:
            await websocket.send_json(message)
        except Exception as e:
            logger.error(f"Error sending message: {e}")


manager = ConnectionManager()


# WebSocket endpoint for real-time threat streaming
@app.websocket("/ws/threats")
async def websocket_threats(websocket: WebSocket):
    """
    WebSocket endpoint for streaming threat detection events
    """
    await manager.connect(websocket)
    
    try:
        # Send initial connection message
        await manager.send_personal_message({
            "type": "connection",
            "status": "connected",
            "timestamp": datetime.utcnow().isoformat(),
        }, websocket)
        
        # Keep connection alive and handle incoming messages
        while True:
            try:
                # Receive message from client
                data = await websocket.receive_json()
                
                # Handle different message types
                if data.get("type") == "ping":
                    await manager.send_personal_message({
                        "type": "pong",
                        "timestamp": datetime.utcnow().isoformat(),
                    }, websocket)
                
                elif data.get("type") == "subscribe":
                    # Client wants to subscribe to specific threat types
                    await manager.send_personal_message({
                        "type": "subscribed",
                        "filters": data.get("filters", {}),
                    }, websocket)
                
            except WebSocketDisconnect:
                break
            except Exception as e:
                logger.error(f"Error in WebSocket loop: {e}")
                await asyncio.sleep(1)
    
    finally:
        manager.disconnect(websocket)


# WebSocket endpoint for chat
@app.websocket("/ws/chat")
async def websocket_chat(websocket: WebSocket):
    """WebSocket endpoint for chat interface with LLM"""
    from ..bedrock_agent.investigator import get_investigator
    
    await websocket.accept()
    
    investigator = get_investigator()
    
    try:
        await websocket.send_json({
            "type": "connection",
            "message": "Connected to AI Security Analyst",
        })
        
        while True:
            try:
                data = await websocket.receive_json()
                
                if data.get("type") == "query":
                    query = data.get("message", "")
                    context = data.get("context")
                    
                    # Get response from LLM
                    response = await investigator.chat_query(query, context)
                    
                    await websocket.send_json({
                        "type": "response",
                        "message": response,
                        "timestamp": datetime.utcnow().isoformat(),
                    })
            
            except WebSocketDisconnect:
                break
            except Exception as e:
                logger.error(f"Error in chat WebSocket: {e}")
                await websocket.send_json({
                    "type": "error",
                    "message": "An error occurred processing your request"
                })
    
    finally:
        logger.info("Chat WebSocket disconnected")


# Include routers
app.include_router(threats.router, prefix="/api/threats", tags=["threats"])
app.include_router(dashboard.router, prefix="/api/dashboard", tags=["dashboard"])
app.include_router(chat.router, prefix="/api/chat", tags=["chat"])
app.include_router(admin.router, prefix="/api/admin", tags=["admin"])


# Background task for packet collection
async def packet_collection_task():
    """Background task to collect and process packets"""
    from ..streaming.packet_collector import SimulatedPacketCollector
    from ..streaming.feature_engineering import StreamingFeatureEngineer
    from ..models.watchdog import get_watchdog_model
    from ..neo4j_graph.network_graph import get_network_graph
    from ..responses.response_orchestrator import get_response_orchestrator
    from ..ingestion.schemas import ThreatEvent
    
    logger.info("Starting packet collection task...")
    
    # Initialize components
    collector = SimulatedPacketCollector(buffer_size=100)
    feature_engineer = StreamingFeatureEngineer(window_size=100)
    watchdog = get_watchdog_model()
    network_graph = await get_network_graph()
    orchestrator = get_response_orchestrator()
    
    async def process_packet(packet_features):
        """Process individual packet"""
        try:
            # Extract features
            features_dict = feature_engineer.extract_features(packet_features)
            features_array = feature_engineer.to_numpy_array(features_dict)
            
            # Predict threat
            prediction = await watchdog.predict(features_array)
            
            # Update network graph
            await network_graph.process_packet_features(packet_features)
            
            # Create threat event
            threat_event = ThreatEvent(
                packet_features=packet_features,
                prediction=prediction,
            )
            
            # If threat detected, handle response
            if prediction.is_threat:
                logger.warning(f"Threat detected: {prediction.threat_type} (confidence: {prediction.confidence_score:.2%})")
                
                # Execute response
                response_result = await orchestrator.handle_threat(threat_event)
                threat_event.response_actions_taken = response_result.get('actions_executed', [])
            
            # Broadcast to connected clients
            await manager.broadcast({
                "type": "threat_event",
                "event": {
                    "timestamp": threat_event.created_at.isoformat(),
                    "is_threat": prediction.is_threat,
                    "threat_type": prediction.threat_type,
                    "severity": prediction.severity,
                    "confidence": prediction.confidence_score,
                    "src_ip": packet_features.src_ip,
                    "dst_ip": packet_features.dst_ip,
                    "protocol": packet_features.protocol,
                }
            })
        
        except Exception as e:
            logger.error(f"Error processing packet: {e}")
    
    # Set callback
    collector.callback = process_packet
    
    # Start collection
    collector.start()
    
    # Keep task running
    try:
        while True:
            await asyncio.sleep(60)
            logger.debug(f"Packet collector status: {collector.get_buffer_stats()}")
    except asyncio.CancelledError:
        logger.info("Packet collection task cancelled")
        collector.stop()


# Start background tasks
@app.on_event("startup")
async def start_background_tasks():
    """Start background tasks"""
    asyncio.create_task(packet_collection_task())


# Global exception handler
@app.exception_handler(Exception)
async def global_exception_handler(request, exc):
    """Handle all uncaught exceptions"""
    logger.error(f"Unhandled exception: {exc}")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": "Internal server error",
            "message": str(exc) if settings.DEBUG else "An error occurred",
        }
    )


if __name__ == "__main__":
    import uvicorn
    
    uvicorn.run(
        "api.main:app",
        host=settings.API_HOST,
        port=settings.API_PORT,
        reload=settings.DEBUG,
        log_level=settings.LOG_LEVEL.lower(),
    )

