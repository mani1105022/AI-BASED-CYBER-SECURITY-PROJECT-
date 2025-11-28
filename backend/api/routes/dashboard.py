"""
Dashboard API routes
"""
from fastapi import APIRouter, Depends
from datetime import datetime, timedelta
from typing import Dict, Any

from ...utils.logger import setup_logger

logger = setup_logger(__name__)
router = APIRouter()


@router.get("/stats")
async def get_dashboard_stats():
    """Get dashboard statistics"""
    return {
        "total_packets_analyzed": 1_250_000,
        "threats_detected": 342,
        "threats_blocked": 298,
        "active_threats": 5,
        "uptime_hours": 168,
        "detection_rate": 0.985,
        "false_positive_rate": 0.005,
        "avg_response_time_ms": 450,
    }


@router.get("/timeline")
async def get_threat_timeline(hours: int = 24):
    """Get threat timeline for visualization"""
    # Generate hourly data points
    now = datetime.utcnow()
    timeline = []
    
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


@router.get("/threat-distribution")
async def get_threat_distribution():
    """Get threat type distribution"""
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


@router.get("/top-sources")
async def get_top_threat_sources(limit: int = 10):
    """Get top threat source IPs"""
    sources = []
    for i in range(limit):
        sources.append({
            "ip": f"192.168.{i}.{100+i}",
            "threat_count": 50 - i*3,
            "last_seen": (datetime.utcnow() - timedelta(minutes=i*10)).isoformat(),
            "severity": ["CRITICAL", "HIGH", "MEDIUM"][i % 3],
        })
    
    return sources


@router.get("/top-targets")
async def get_top_targets(limit: int = 10):
    """Get most targeted internal IPs"""
    targets = []
    for i in range(limit):
        targets.append({
            "ip": f"10.0.0.{50+i}",
            "threat_count": 35 - i*2,
            "services": ["SSH", "HTTP", "HTTPS", "RDP"][i % 4],
            "last_targeted": (datetime.utcnow() - timedelta(minutes=i*5)).isoformat(),
        })
    
    return targets


@router.get("/network-health")
async def get_network_health():
    """Get overall network health metrics"""
    return {
        "status": "healthy",
        "score": 8.5,
        "metrics": {
            "packet_loss": 0.01,
            "latency_ms": 12.5,
            "bandwidth_utilization": 0.65,
            "active_connections": 1240,
            "blocked_ips": 45,
        },
        "alerts": [
            {
                "level": "warning",
                "message": "High connection count from 192.168.1.100",
                "timestamp": datetime.utcnow().isoformat(),
            }
        ],
    }

