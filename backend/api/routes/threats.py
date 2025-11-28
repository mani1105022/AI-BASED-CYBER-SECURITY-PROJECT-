"""
Threat detection API routes
"""
from fastapi import APIRouter, Depends, HTTPException, Query
from typing import List, Optional
from datetime import datetime, timedelta

from ...utils.security import verify_jwt_token
from ...utils.logger import setup_logger
from ...ingestion.schemas import ThreatEvent, NetworkPacketFeatures
from ...models.watchdog import get_watchdog_model
from ...bedrock_agent.investigator import get_investigator
from ...neo4j_graph.network_graph import get_network_graph

logger = setup_logger(__name__)
router = APIRouter()


@router.post("/detect", response_model=ThreatEvent)
async def detect_threat(
    packet: NetworkPacketFeatures,
    # token_payload: dict = Depends(verify_jwt_token)
):
    """
    Detect threat from network packet features
    
    Args:
        packet: Network packet features
        
    Returns:
        Threat event with prediction
    """
    try:
        from ...streaming.feature_engineering import StreamingFeatureEngineer
        
        # Extract features
        feature_engineer = StreamingFeatureEngineer()
        features_dict = feature_engineer.extract_features(packet)
        features_array = feature_engineer.to_numpy_array(features_dict)
        
        # Predict
        watchdog = get_watchdog_model()
        prediction = await watchdog.predict(features_array)
        
        # Create event
        threat_event = ThreatEvent(
            packet_features=packet,
            prediction=prediction,
        )
        
        # If threat, investigate
        if prediction.is_threat and prediction.confidence_score > 0.7:
            investigator = get_investigator()
            investigation = await investigator.investigate_threat(threat_event)
            threat_event.llm_analysis = investigation['analysis']
            threat_event.recommended_actions = investigation['recommended_actions']
            threat_event.prediction.mitre_attack_techniques = investigation['mitre_attack_techniques']
        
        logger.info(f"Threat detection complete: {prediction.threat_type} ({prediction.confidence_score:.2%})")
        return threat_event
        
    except Exception as e:
        logger.error(f"Error detecting threat: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/recent", response_model=List[dict])
async def get_recent_threats(
    limit: int = Query(50, ge=1, le=1000),
    severity: Optional[str] = None,
    # token_payload: dict = Depends(verify_jwt_token)
):
    """
    Get recent threat events
    
    Args:
        limit: Maximum number of events to return
        severity: Filter by severity level
        
    Returns:
        List of recent threat events
    """
    # In production: Query from database
    # For now, return mock data
    threats = [
        {
            "id": f"threat_{i}",
            "timestamp": (datetime.utcnow() - timedelta(minutes=i*5)).isoformat(),
            "threat_type": ["Brute Force", "Port Scan", "DoS", "Malware"][i % 4],
            "severity": ["HIGH", "MEDIUM", "CRITICAL", "LOW"][i % 4],
            "confidence": 0.85 + (i % 10) * 0.01,
            "src_ip": f"192.168.1.{100 + i}",
            "dst_ip": f"10.0.0.{50 + i}",
        }
        for i in range(min(limit, 50))
    ]
    
    if severity:
        threats = [t for t in threats if t["severity"] == severity.upper()]
    
    return threats


@router.get("/{threat_id}")
async def get_threat_details(
    threat_id: str,
    # token_payload: dict = Depends(verify_jwt_token)
):
    """Get detailed information about a specific threat"""
    # In production: Query from database
    return {
        "id": threat_id,
        "timestamp": datetime.utcnow().isoformat(),
        "threat_type": "Brute Force",
        "severity": "HIGH",
        "confidence": 0.92,
        "src_ip": "192.168.1.100",
        "dst_ip": "10.0.0.50",
        "analysis": "Detected multiple failed login attempts",
        "mitre_techniques": ["T1110", "T1078"],
        "recommended_actions": [
            "Block source IP",
            "Reset compromised credentials",
            "Enable MFA",
        ],
    }


@router.post("/{threat_id}/investigate")
async def investigate_threat(
    threat_id: str,
    # token_payload: dict = Depends(verify_jwt_token)
):
    """Trigger LLM investigation for a threat"""
    try:
        # In production: Fetch threat event from database
        # For now, create mock event
        from ...ingestion.schemas import ThreatPrediction, AttackType, ThreatSeverity
        
        mock_event = ThreatEvent(
            id=threat_id,
            packet_features=NetworkPacketFeatures(
                protocol="TCP",
                src_ip="192.168.1.100",
                dst_ip="10.0.0.50",
                src_port=54321,
                dst_port=22,
                packet_length=1200,
            ),
            prediction=ThreatPrediction(
                is_threat=True,
                threat_type=AttackType.BRUTE_FORCE,
                confidence_score=0.92,
                severity=ThreatSeverity.HIGH,
                model_name="watchdog",
                model_version="1.0.0",
            )
        )
        
        investigator = get_investigator()
        investigation = await investigator.investigate_threat(mock_event)
        
        return investigation
        
    except Exception as e:
        logger.error(f"Error investigating threat: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{threat_id}/blast-radius")
async def get_blast_radius(
    threat_id: str,
    max_hops: int = Query(3, ge=1, le=5),
    # token_payload: dict = Depends(verify_jwt_token)
):
    """Get blast radius for a threat"""
    try:
        # In production: Get IP from threat event
        ip_address = "192.168.1.100"
        
        network_graph = await get_network_graph()
        blast_radius = await network_graph.calculate_blast_radius(ip_address, max_hops)
        
        return blast_radius
        
    except Exception as e:
        logger.error(f"Error calculating blast radius: {e}")
        raise HTTPException(status_code=500, detail=str(e))

