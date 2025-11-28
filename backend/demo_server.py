"""
Standalone Demo Server - Runs without database dependencies
For demonstration and testing purposes
"""
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from typing import List, Dict, Any
import asyncio
import random
from datetime import datetime, timedelta
from pydantic import BaseModel

# Create FastAPI app
app = FastAPI(
    title="Cybersecurity Threat Prediction Agent - Demo",
    version="1.0.0",
    description="AI-Based Cybersecurity Threat Detection System (Standalone Demo)"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory storage for demo
threat_events = []
connected_websockets: List[WebSocket] = []

# Threat types for simulation
THREAT_TYPES = ["Brute Force", "Port Scan", "DoS", "DDoS", "Malware", "SQL Injection", "Reconnaissance"]
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

# Pydantic models
class PacketFeatures(BaseModel):
    protocol: str
    src_ip: str
    dst_ip: str
    src_port: int = 0
    dst_port: int = 0
    packet_length: int = 0

# Root endpoint
@app.get("/")
async def root():
    return {
        "name": "Cybersecurity Threat Prediction Agent",
        "version": "1.0.0",
        "status": "running",
        "mode": "demo",
        "docs": "/docs",
        "health": "/health"
    }

# Health check
@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "version": "1.0.0"
    }

# Dashboard stats
@app.get("/api/dashboard/stats")
async def get_dashboard_stats():
    return {
        "total_packets_analyzed": 1250000 + len(threat_events) * 100,
        "threats_detected": len([t for t in threat_events if t["is_threat"]]),
        "threats_blocked": len([t for t in threat_events if t["is_threat"]]) - 5,
        "active_threats": min(5, len([t for t in threat_events if t["is_threat"]])),
        "uptime_hours": 168,
        "detection_rate": 0.985,
        "false_positive_rate": 0.005,
        "avg_response_time_ms": 450
    }

# Threat timeline
@app.get("/api/dashboard/timeline")
async def get_threat_timeline(hours: int = 24):
    timeline = []
    now = datetime.utcnow()
    
    for i in range(hours):
        timestamp = now - timedelta(hours=hours-i)
        timeline.append({
            "timestamp": timestamp.isoformat(),
            "total_threats": 10 + (i % 5) * 2,
            "critical": (i % 5),
            "high": (i % 3) * 2,
            "medium": (i % 4) * 3,
            "low": 5,
        })
    
    return timeline

# Threat distribution
@app.get("/api/dashboard/threat-distribution")
async def get_threat_distribution():
    return {
        "Brute Force": 45,
        "Port Scan": 32,
        "DoS": 18,
        "Malware": 12,
        "SQL Injection": 8,
        "XSS": 5,
        "Reconnaissance": 22,
        "Benign": 98520,
    }

# Top sources
@app.get("/api/dashboard/top-sources")
async def get_top_sources(limit: int = 10):
    sources = []
    for i in range(limit):
        sources.append({
            "ip": f"192.168.{i}.{100+i}",
            "threat_count": 50 - i*3,
            "last_seen": (datetime.utcnow() - timedelta(minutes=i*10)).isoformat(),
            "severity": ["CRITICAL", "HIGH", "MEDIUM"][i % 3],
        })
    return sources

# Recent threats
@app.get("/api/threats/recent")
async def get_recent_threats(limit: int = 50, severity: str = None):
    recent = threat_events[-limit:] if threat_events else []
    if severity:
        recent = [t for t in recent if t["severity"] == severity.upper()]
    return list(reversed(recent))

# Detect threat
@app.post("/api/threats/detect")
async def detect_threat(packet: PacketFeatures):
    # Simulate threat detection
    is_threat = random.random() > 0.7  # 30% threats
    confidence = random.uniform(0.6, 0.98) if is_threat else random.uniform(0.1, 0.5)
    
    threat_event = {
        "id": f"threat_{len(threat_events)}",
        "timestamp": datetime.utcnow().isoformat(),
        "is_threat": is_threat,
        "threat_type": random.choice(THREAT_TYPES) if is_threat else "Benign",
        "severity": random.choice(SEVERITIES) if is_threat else "INFO",
        "confidence": confidence,
        "src_ip": packet.src_ip,
        "dst_ip": packet.dst_ip,
        "protocol": packet.protocol,
    }
    
    threat_events.append(threat_event)
    
    # Broadcast to WebSocket clients
    asyncio.create_task(broadcast_threat(threat_event))
    
    return {
        "packet_features": packet.dict(),
        "prediction": {
            "is_threat": is_threat,
            "threat_type": threat_event["threat_type"],
            "confidence_score": confidence,
            "severity": threat_event["severity"],
            "model_name": "watchdog_ensemble_demo",
            "model_version": "1.0.0"
        }
    }

# Chat query
@app.post("/api/chat/query")
async def chat_query(request: Dict[str, Any]):
    message = request.get("message", "")
    
    # Simple responses
    responses = {
        "threat": "Currently monitoring network traffic. Recent analysis shows normal activity with a few low-severity anomalies detected.",
        "status": "System is running in demo mode. All core detection algorithms are operational.",
        "help": "I can help you understand threats, explain detections, and provide security recommendations. Try asking about specific threat types or IPs.",
    }
    
    # Simple keyword matching
    response_text = "I'm an AI Security Analyst running in demo mode. I can answer questions about threats, network security, and help investigate incidents. What would you like to know?"
    
    for keyword, resp in responses.items():
        if keyword in message.lower():
            response_text = resp
            break
    
    return {
        "message": response_text,
        "timestamp": datetime.utcnow().isoformat()
    }

# WebSocket for real-time threats
@app.websocket("/ws/threats")
async def websocket_threats(websocket: WebSocket):
    await websocket.accept()
    connected_websockets.append(websocket)
    
    # Send initial connection message
    await websocket.send_json({
        "type": "connection",
        "status": "connected",
        "message": "Real-time threat monitoring active",
        "timestamp": datetime.utcnow().isoformat(),
    })
    
    try:
        while True:
            try:
                # Keep connection alive and handle incoming messages
                data = await asyncio.wait_for(websocket.receive_json(), timeout=1.0)
                
                if data.get("type") == "ping":
                    await websocket.send_json({
                        "type": "pong",
                        "timestamp": datetime.utcnow().isoformat(),
                    })
            except asyncio.TimeoutError:
                continue
            except WebSocketDisconnect:
                break
    except Exception as e:
        print(f"WebSocket error: {e}")
    finally:
        if websocket in connected_websockets:
            connected_websockets.remove(websocket)

async def broadcast_threat(threat_event: Dict[str, Any]):
    """Broadcast threat to all connected WebSocket clients"""
    message = {
        "type": "threat_event",
        "event": threat_event
    }
    
    disconnected = []
    for ws in connected_websockets:
        try:
            await ws.send_json(message)
        except:
            disconnected.append(ws)
    
    # Remove disconnected clients
    for ws in disconnected:
        if ws in connected_websockets:
            connected_websockets.remove(ws)

# Background task to generate simulated threats
async def generate_simulated_threats():
    """Generate simulated threat events"""
    await asyncio.sleep(5)  # Wait for startup
    
    while True:
        try:
            # Generate random threat
            is_threat = random.random() > 0.8  # 20% threats
            
            threat_event = {
                "id": f"threat_{len(threat_events)}",
                "timestamp": datetime.utcnow().isoformat(),
                "is_threat": is_threat,
                "threat_type": random.choice(THREAT_TYPES) if is_threat else "Benign",
                "severity": random.choice(SEVERITIES) if is_threat else "INFO",
                "confidence": random.uniform(0.7, 0.98) if is_threat else random.uniform(0.1, 0.5),
                "src_ip": f"192.168.1.{random.randint(100, 200)}",
                "dst_ip": f"10.0.0.{random.randint(50, 100)}",
                "protocol": random.choice(["TCP", "UDP", "HTTP", "HTTPS"]),
            }
            
            if is_threat:
                threat_events.append(threat_event)
                await broadcast_threat(threat_event)
            
            # Generate threat every 3-8 seconds
            await asyncio.sleep(random.uniform(3, 8))
        except Exception as e:
            print(f"Error generating threat: {e}")
            await asyncio.sleep(5)

@app.on_event("startup")
async def startup_event():
    """Start background tasks"""
    print("=" * 60)
    print("🛡️  Cybersecurity Threat Prediction Agent - Demo Server")
    print("=" * 60)
    print()
    print("✅ Server started successfully!")
    print()
    print("📍 Access Points:")
    print("   • API Docs:    http://localhost:8000/docs")
    print("   • Dashboard:   http://localhost:3000 (start frontend separately)")
    print("   • Health:      http://localhost:8000/health")
    print()
    print("🔍 Mode: DEMO (Running without databases)")
    print("   • Using simulated threat data")
    print("   • Real-time WebSocket streaming active")
    print("   • All API endpoints functional")
    print()
    print("=" * 60)
    
    # Start background threat generator
    asyncio.create_task(generate_simulated_threats())

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)

