"""
Pydantic schemas for network traffic data and threat events
"""
from pydantic import BaseModel, Field, validator
from typing import Optional, Dict, Any, List
from datetime import datetime
from enum import Enum


class ProtocolType(str, Enum):
    """Network protocol types"""
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    HTTP = "HTTP"
    HTTPS = "HTTPS"
    DNS = "DNS"
    SSH = "SSH"
    FTP = "FTP"
    SMTP = "SMTP"
    OTHER = "OTHER"


class ThreatSeverity(str, Enum):
    """Threat severity levels"""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class AttackType(str, Enum):
    """Types of network attacks"""
    DOS = "DoS"
    DDOS = "DDoS"
    PORT_SCAN = "Port Scan"
    BRUTE_FORCE = "Brute Force"
    SQL_INJECTION = "SQL Injection"
    XSS = "Cross-Site Scripting"
    MALWARE = "Malware"
    RANSOMWARE = "Ransomware"
    PHISHING = "Phishing"
    MAN_IN_MIDDLE = "Man-in-the-Middle"
    BOTNET = "Botnet"
    EXFILTRATION = "Data Exfiltration"
    PRIVILEGE_ESCALATION = "Privilege Escalation"
    RECONNAISSANCE = "Reconnaissance"
    BENIGN = "Benign"


class NetworkPacketFeatures(BaseModel):
    """Features extracted from network packet"""
    
    # Basic packet information
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    protocol: ProtocolType
    src_ip: str = Field(..., description="Source IP address")
    dst_ip: str = Field(..., description="Destination IP address")
    src_port: Optional[int] = Field(None, ge=0, le=65535)
    dst_port: Optional[int] = Field(None, ge=0, le=65535)
    
    # Packet statistics
    packet_length: int = Field(..., ge=0)
    header_length: int = Field(default=0, ge=0)
    payload_length: int = Field(default=0, ge=0)
    
    # Flow statistics (updated in sliding window)
    flow_duration: float = Field(default=0.0, ge=0)
    flow_pkts_per_sec: float = Field(default=0.0, ge=0)
    flow_bytes_per_sec: float = Field(default=0.0, ge=0)
    
    # Forward flow (client to server)
    fwd_packets: int = Field(default=0, ge=0)
    fwd_bytes: int = Field(default=0, ge=0)
    fwd_packet_length_mean: float = Field(default=0.0)
    fwd_packet_length_std: float = Field(default=0.0)
    fwd_packet_length_max: float = Field(default=0.0)
    fwd_packet_length_min: float = Field(default=0.0)
    
    # Backward flow (server to client)
    bwd_packets: int = Field(default=0, ge=0)
    bwd_bytes: int = Field(default=0, ge=0)
    bwd_packet_length_mean: float = Field(default=0.0)
    bwd_packet_length_std: float = Field(default=0.0)
    bwd_packet_length_max: float = Field(default=0.0)
    bwd_packet_length_min: float = Field(default=0.0)
    
    # TCP flags
    fin_flag_count: int = Field(default=0, ge=0)
    syn_flag_count: int = Field(default=0, ge=0)
    rst_flag_count: int = Field(default=0, ge=0)
    psh_flag_count: int = Field(default=0, ge=0)
    ack_flag_count: int = Field(default=0, ge=0)
    urg_flag_count: int = Field(default=0, ge=0)
    
    # Additional features
    down_up_ratio: float = Field(default=0.0)
    avg_packet_size: float = Field(default=0.0)
    active_mean: float = Field(default=0.0)
    active_std: float = Field(default=0.0)
    idle_mean: float = Field(default=0.0)
    idle_std: float = Field(default=0.0)
    
    # Metadata
    raw_data: Optional[Dict[str, Any]] = None
    
    @validator('src_ip', 'dst_ip')
    def validate_ip(cls, v):
        """Validate IP address format"""
        import ipaddress
        try:
            ipaddress.ip_address(v)
            return v
        except ValueError:
            raise ValueError(f"Invalid IP address: {v}")
    
    class Config:
        json_schema_extra = {
            "example": {
                "timestamp": "2024-01-15T10:30:00Z",
                "protocol": "TCP",
                "src_ip": "192.168.1.100",
                "dst_ip": "10.0.0.50",
                "src_port": 54321,
                "dst_port": 80,
                "packet_length": 1500,
                "flow_duration": 2.5,
                "fwd_packets": 10,
                "bwd_packets": 8,
            }
        }


class ThreatPrediction(BaseModel):
    """Threat prediction result from ML model"""
    
    # Prediction
    is_threat: bool
    threat_type: AttackType
    confidence_score: float = Field(..., ge=0.0, le=1.0)
    severity: ThreatSeverity
    
    # Model information
    model_name: str
    model_version: str
    prediction_time: datetime = Field(default_factory=datetime.utcnow)
    
    # Feature importance
    top_features: Optional[Dict[str, float]] = None
    
    # Anomaly scores from different models
    isolation_forest_score: Optional[float] = None
    xgboost_probability: Optional[float] = None
    lstm_score: Optional[float] = None
    
    # Context
    related_ips: List[str] = Field(default_factory=list)
    mitre_attack_techniques: List[str] = Field(default_factory=list)


class ThreatEvent(BaseModel):
    """Complete threat event with packet features and prediction"""
    
    id: Optional[str] = None
    packet_features: NetworkPacketFeatures
    prediction: ThreatPrediction
    
    # Investigation details (filled by LLM)
    llm_analysis: Optional[str] = None
    recommended_actions: List[str] = Field(default_factory=list)
    blast_radius: Optional[Dict[str, Any]] = None
    
    # Response tracking
    auto_response_applied: bool = False
    response_actions_taken: List[str] = Field(default_factory=list)
    requires_human_review: bool = False
    
    # Metadata
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)
    
    class Config:
        json_schema_extra = {
            "example": {
                "packet_features": {
                    "protocol": "TCP",
                    "src_ip": "192.168.1.100",
                    "dst_ip": "10.0.0.50",
                    "src_port": 54321,
                    "dst_port": 445,
                },
                "prediction": {
                    "is_threat": True,
                    "threat_type": "Brute Force",
                    "confidence_score": 0.95,
                    "severity": "HIGH",
                    "model_name": "watchdog_ensemble",
                    "model_version": "1.0.0",
                }
            }
        }


class DatasetRecord(BaseModel):
    """Schema for CICIDS2017 and UNSW-NB15 datasets"""
    
    # Will be dynamically populated based on dataset
    features: Dict[str, Any]
    label: str
    dataset_name: str
    record_id: Optional[str] = None
    
    def to_network_features(self) -> NetworkPacketFeatures:
        """Convert dataset record to NetworkPacketFeatures"""
        # Mapping logic will be implemented in preprocessing
        pass


class EmbeddingRecord(BaseModel):
    """Vector embedding with metadata for RAG"""
    
    id: str
    embedding: List[float]
    metadata: Dict[str, Any]
    text: str
    source: str  # "cicids2017", "unsw-nb15", "mitre", etc.
    created_at: datetime = Field(default_factory=datetime.utcnow)

