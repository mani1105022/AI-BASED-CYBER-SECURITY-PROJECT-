# API Reference

Base URL: `http://localhost:8000` (development) or `https://api.your-domain.com` (production)

## Authentication

Most endpoints require JWT authentication. Include the token in the Authorization header:

```
Authorization: Bearer <your_jwt_token>
```

To obtain a token, use the `/auth/login` endpoint (to be implemented).

## Endpoints

### Health Check

#### GET `/health`

Check API health status.

**Response**:
```json
{
  "status": "healthy",
  "timestamp": "2024-01-15T10:30:00Z",
  "version": "1.0.0"
}
```

---

### Threat Detection

#### POST `/api/threats/detect`

Detect threat from network packet features.

**Request Body**:
```json
{
  "protocol": "TCP",
  "src_ip": "192.168.1.100",
  "dst_ip": "10.0.0.50",
  "src_port": 54321,
  "dst_port": 22,
  "packet_length": 1200,
  "flow_duration": 2.5,
  "fwd_packets": 10,
  "bwd_packets": 8
}
```

**Response**:
```json
{
  "packet_features": { ... },
  "prediction": {
    "is_threat": true,
    "threat_type": "Brute Force",
    "confidence_score": 0.92,
    "severity": "HIGH",
    "model_name": "watchdog_ensemble",
    "model_version": "1.0.0"
  },
  "llm_analysis": "Analysis of detected brute force attack...",
  "recommended_actions": [
    "Block source IP",
    "Reset credentials",
    "Enable MFA"
  ]
}
```

#### GET `/api/threats/recent`

Get recent threat events.

**Query Parameters**:
- `limit` (int): Maximum results (default: 50, max: 1000)
- `severity` (string): Filter by severity (CRITICAL, HIGH, MEDIUM, LOW)

**Response**:
```json
[
  {
    "id": "threat_001",
    "timestamp": "2024-01-15T10:30:00Z",
    "threat_type": "Brute Force",
    "severity": "HIGH",
    "confidence": 0.92,
    "src_ip": "192.168.1.100",
    "dst_ip": "10.0.0.50"
  }
]
```

#### GET `/api/threats/{threat_id}`

Get detailed information about a specific threat.

**Response**:
```json
{
  "id": "threat_001",
  "timestamp": "2024-01-15T10:30:00Z",
  "threat_type": "Brute Force",
  "severity": "HIGH",
  "confidence": 0.92,
  "src_ip": "192.168.1.100",
  "dst_ip": "10.0.0.50",
  "analysis": "Detected multiple failed login attempts...",
  "mitre_techniques": ["T1110", "T1078"],
  "recommended_actions": [...]
}
```

#### POST `/api/threats/{threat_id}/investigate`

Trigger LLM investigation for a threat.

**Response**:
```json
{
  "analysis": "Detailed threat analysis...",
  "mitre_attack_techniques": ["T1110", "T1078"],
  "recommended_actions": [...],
  "investigation_time": "2024-01-15T10:30:00Z",
  "model_used": "anthropic.claude-3-sonnet-20240229-v1:0",
  "rag_used": true
}
```

#### GET `/api/threats/{threat_id}/blast-radius`

Get blast radius for a threat.

**Query Parameters**:
- `max_hops` (int): Maximum hops to explore (default: 3, max: 5)

**Response**:
```json
{
  "source_ip": "192.168.1.100",
  "total_affected": 15,
  "already_compromised": 2,
  "at_risk": 13,
  "max_distance": 3,
  "affected_nodes": [
    {
      "ip": "10.0.0.50",
      "type": "server",
      "distance": 1
    }
  ],
  "critical_paths": [
    ["192.168.1.100", "10.0.0.50", "10.0.0.75"]
  ],
  "risk_score": 0.68
}
```

---

### Dashboard

#### GET `/api/dashboard/stats`

Get dashboard statistics.

**Response**:
```json
{
  "total_packets_analyzed": 1250000,
  "threats_detected": 342,
  "threats_blocked": 298,
  "active_threats": 5,
  "uptime_hours": 168,
  "detection_rate": 0.985,
  "false_positive_rate": 0.005,
  "avg_response_time_ms": 450
}
```

#### GET `/api/dashboard/timeline`

Get threat timeline for visualization.

**Query Parameters**:
- `hours` (int): Number of hours to retrieve (default: 24)

**Response**:
```json
[
  {
    "timestamp": "2024-01-15T10:00:00Z",
    "total_threats": 12,
    "critical": 1,
    "high": 3,
    "medium": 5,
    "low": 3
  }
]
```

#### GET `/api/dashboard/threat-distribution`

Get threat type distribution.

**Response**:
```json
{
  "Brute Force": 45,
  "Port Scan": 32,
  "DoS": 18,
  "Malware": 12,
  "SQL Injection": 8,
  "XSS": 5,
  "Reconnaissance": 22,
  "Benign": 98520
}
```

#### GET `/api/dashboard/top-sources`

Get top threat source IPs.

**Query Parameters**:
- `limit` (int): Maximum results (default: 10)

**Response**:
```json
[
  {
    "ip": "192.168.1.100",
    "threat_count": 50,
    "last_seen": "2024-01-15T10:30:00Z",
    "severity": "HIGH"
  }
]
```

#### GET `/api/dashboard/top-targets`

Get most targeted internal IPs.

**Query Parameters**:
- `limit` (int): Maximum results (default: 10)

**Response**:
```json
[
  {
    "ip": "10.0.0.50",
    "threat_count": 35,
    "services": "SSH",
    "last_targeted": "2024-01-15T10:30:00Z"
  }
]
```

---

### Chat

#### POST `/api/chat/query`

Send query to AI security analyst.

**Request Body**:
```json
{
  "message": "What are the top threats right now?",
  "context": {
    "user_id": "analyst_001",
    "session_id": "session_123"
  }
}
```

**Response**:
```json
{
  "message": "Currently detecting 3 high-severity threats: 2 brute force attempts and 1 port scan...",
  "timestamp": "2024-01-15T10:30:00Z"
}
```

#### GET `/api/chat/history`

Get chat history.

**Query Parameters**:
- `limit` (int): Maximum messages (default: 50)

**Response**:
```json
{
  "history": [
    {
      "role": "user",
      "message": "What are the top threats right now?",
      "timestamp": "2024-01-15T10:30:00Z"
    },
    {
      "role": "assistant",
      "message": "Currently detecting 3 high-severity threats...",
      "timestamp": "2024-01-15T10:30:02Z"
    }
  ]
}
```

---

### Admin

#### GET `/api/admin/models`

Get status of ML models.

**Response**:
```json
{
  "models": [
    {
      "name": "watchdog_ensemble",
      "version": "1.0.0",
      "is_loaded": true,
      "components": {
        "isolation_forest": true,
        "xgboost": true,
        "lstm": true
      }
    }
  ]
}
```

#### POST `/api/admin/models/reload`

Reload ML models from disk.

**Response**:
```json
{
  "status": "success",
  "message": "Models reloaded"
}
```

#### GET `/api/admin/system/status`

Get system status.

**Response**:
```json
{
  "status": "running",
  "timestamp": "2024-01-15T10:30:00Z",
  "uptime_seconds": 3600,
  "cpu_percent": 45.2,
  "memory_percent": 62.8,
  "disk_percent": 35.1
}
```

---

## WebSocket Endpoints

### `/ws/threats`

Real-time threat event streaming.

**Connection**: `ws://localhost:8000/ws/threats`

**Messages Received**:
```json
{
  "type": "threat_event",
  "event": {
    "timestamp": "2024-01-15T10:30:00Z",
    "is_threat": true,
    "threat_type": "Brute Force",
    "severity": "HIGH",
    "confidence": 0.92,
    "src_ip": "192.168.1.100",
    "dst_ip": "10.0.0.50"
  }
}
```

**Messages Sent**:
```json
{
  "type": "subscribe",
  "filters": {
    "severity": ["HIGH", "CRITICAL"]
  }
}
```

### `/ws/chat`

WebSocket chat with AI analyst.

**Connection**: `ws://localhost:8000/ws/chat`

**Messages Sent**:
```json
{
  "type": "query",
  "message": "What's happening with IP 192.168.1.100?",
  "context": {}
}
```

**Messages Received**:
```json
{
  "type": "response",
  "message": "IP 192.168.1.100 has been flagged...",
  "timestamp": "2024-01-15T10:30:00Z"
}
```

---

## Error Responses

All endpoints return errors in this format:

```json
{
  "error": "Error type",
  "message": "Detailed error message",
  "status_code": 400
}
```

**Common Status Codes**:
- `400`: Bad Request - Invalid input
- `401`: Unauthorized - Missing or invalid token
- `403`: Forbidden - Insufficient permissions
- `404`: Not Found - Resource doesn't exist
- `500`: Internal Server Error - Server-side error

---

## Rate Limiting

- **Default**: 60 requests per minute per IP
- **Authenticated**: 1000 requests per minute per user
- **WebSocket**: 100 connections per IP

Rate limit headers:
```
X-RateLimit-Limit: 60
X-RateLimit-Remaining: 45
X-RateLimit-Reset: 1705315200
```

