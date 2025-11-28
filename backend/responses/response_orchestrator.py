"""
Automated Response Orchestrator
Executes response actions based on threat severity and confidence
"""
import asyncio
from typing import List, Dict, Any, Optional
from datetime import datetime
from enum import Enum

from ..utils.config import get_settings
from ..utils.logger import setup_logger
from ..ingestion.schemas import ThreatEvent, ThreatSeverity

settings = get_settings()
logger = setup_logger(__name__)


class ResponseAction(str, Enum):
    """Available response actions"""
    BLOCK_IP = "block_ip"
    BLOCK_PORT = "block_port"
    KILL_CONNECTION = "kill_connection"
    ISOLATE_HOST = "isolate_host"
    ALERT_SOC = "alert_soc"
    ALERT_VOICE = "alert_voice"
    LOG_INCIDENT = "log_incident"
    QUARANTINE = "quarantine"
    SNAPSHOT_SYSTEM = "snapshot_system"
    COLLECT_FORENSICS = "collect_forensics"


class ResponseOrchestrator:
    """Orchestrate automated responses to threats"""
    
    def __init__(self):
        """Initialize response orchestrator"""
        self.action_handlers = {
            ResponseAction.BLOCK_IP: self._block_ip,
            ResponseAction.BLOCK_PORT: self._block_port,
            ResponseAction.KILL_CONNECTION: self._kill_connection,
            ResponseAction.ISOLATE_HOST: self._isolate_host,
            ResponseAction.ALERT_SOC: self._alert_soc,
            ResponseAction.ALERT_VOICE: self._alert_voice,
            ResponseAction.LOG_INCIDENT: self._log_incident,
            ResponseAction.QUARANTINE: self._quarantine_host,
            ResponseAction.SNAPSHOT_SYSTEM: self._snapshot_system,
            ResponseAction.COLLECT_FORENSICS: self._collect_forensics,
        }
        
        # Response history
        self.response_history: List[Dict[str, Any]] = []
        
        logger.info("ResponseOrchestrator initialized")
    
    async def handle_threat(self, threat_event: ThreatEvent) -> Dict[str, Any]:
        """
        Handle threat event and execute appropriate responses
        
        Args:
            threat_event: Threat event to handle
            
        Returns:
            Response execution results
        """
        try:
            confidence = threat_event.prediction.confidence_score
            severity = threat_event.prediction.severity
            
            # Determine response strategy
            actions = self._determine_response_actions(threat_event)
            
            # Check if automatic response is allowed
            if confidence >= settings.AUTO_BLOCK_THRESHOLD:
                # High confidence - execute immediately
                logger.info(f"High confidence ({confidence:.2%}) - executing automatic response")
                results = await self._execute_actions(threat_event, actions, auto=True)
                
            elif confidence >= settings.REQUIRE_APPROVAL_THRESHOLD:
                # Medium confidence - require approval
                logger.info(f"Medium confidence ({confidence:.2%}) - requiring approval")
                results = {
                    'requires_approval': True,
                    'recommended_actions': [a.value for a in actions],
                    'approval_required_for': 'medium_confidence_threat',
                }
                
                # Still send alerts
                await self._alert_soc(threat_event, actions)
                
            else:
                # Low confidence - log only
                logger.info(f"Low confidence ({confidence:.2%}) - logging only")
                results = await self._execute_actions(
                    threat_event,
                    [ResponseAction.LOG_INCIDENT, ResponseAction.ALERT_SOC],
                    auto=True
                )
            
            # Update threat event
            threat_event.auto_response_applied = results.get('auto', False)
            threat_event.requires_human_review = results.get('requires_approval', False)
            threat_event.response_actions_taken = results.get('actions_executed', [])
            
            # Record in history
            self._record_response(threat_event, results)
            
            return results
            
        except Exception as e:
            logger.error(f"Error handling threat: {e}")
            return {
                'error': str(e),
                'actions_executed': [],
            }
    
    def _determine_response_actions(self, threat_event: ThreatEvent) -> List[ResponseAction]:
        """Determine appropriate response actions based on threat"""
        actions = []
        
        threat_type = threat_event.prediction.threat_type
        severity = threat_event.prediction.severity
        
        # Always log and alert
        actions.append(ResponseAction.LOG_INCIDENT)
        actions.append(ResponseAction.ALERT_SOC)
        
        # Severity-based actions
        if severity == ThreatSeverity.CRITICAL:
            actions.extend([
                ResponseAction.BLOCK_IP,
                ResponseAction.KILL_CONNECTION,
                ResponseAction.ISOLATE_HOST,
                ResponseAction.ALERT_VOICE,
                ResponseAction.COLLECT_FORENSICS,
                ResponseAction.SNAPSHOT_SYSTEM,
            ])
        
        elif severity == ThreatSeverity.HIGH:
            actions.extend([
                ResponseAction.BLOCK_IP,
                ResponseAction.KILL_CONNECTION,
                ResponseAction.ALERT_VOICE,
                ResponseAction.COLLECT_FORENSICS,
            ])
        
        elif severity == ThreatSeverity.MEDIUM:
            actions.extend([
                ResponseAction.BLOCK_IP,
            ])
        
        # Threat-specific actions
        if "BRUTE_FORCE" in threat_type.upper() or "DOS" in threat_type.upper():
            actions.append(ResponseAction.BLOCK_IP)
            actions.append(ResponseAction.BLOCK_PORT)
        
        if "MALWARE" in threat_type.upper() or "RANSOMWARE" in threat_type.upper():
            actions.append(ResponseAction.ISOLATE_HOST)
            actions.append(ResponseAction.QUARANTINE)
        
        # Remove duplicates
        return list(set(actions))
    
    async def _execute_actions(
        self,
        threat_event: ThreatEvent,
        actions: List[ResponseAction],
        auto: bool = False
    ) -> Dict[str, Any]:
        """Execute list of response actions"""
        results = {
            'auto': auto,
            'actions_executed': [],
            'actions_failed': [],
            'execution_time': datetime.utcnow().isoformat(),
        }
        
        # Execute actions in parallel where possible
        tasks = []
        for action in actions:
            handler = self.action_handlers.get(action)
            if handler:
                tasks.append(self._execute_single_action(action, handler, threat_event))
        
        # Wait for all actions to complete
        action_results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Process results
        for action, result in zip(actions, action_results):
            if isinstance(result, Exception):
                logger.error(f"Action {action} failed: {result}")
                results['actions_failed'].append({
                    'action': action.value,
                    'error': str(result)
                })
            elif result:
                results['actions_executed'].append(action.value)
        
        logger.info(f"Executed {len(results['actions_executed'])}/{len(actions)} actions successfully")
        return results
    
    async def _execute_single_action(
        self,
        action: ResponseAction,
        handler,
        threat_event: ThreatEvent
    ) -> bool:
        """Execute a single action with error handling"""
        try:
            await handler(threat_event, [action])
            return True
        except Exception as e:
            logger.error(f"Error executing {action}: {e}")
            return False
    
    # Action handlers
    
    async def _block_ip(self, threat_event: ThreatEvent, actions: List[ResponseAction]) -> bool:
        """Block IP address in firewall/security group"""
        ip_to_block = threat_event.packet_features.src_ip
        
        logger.info(f"Blocking IP address: {ip_to_block}")
        
        try:
            # In production: Update AWS Security Group, firewall rules, etc.
            # Example: boto3 EC2 client to modify security group
            
            # For now, just log
            logger.warning(f"SIMULATION: Would block IP {ip_to_block}")
            
            # Add to blocklist
            # await redis.sadd("blocked_ips", ip_to_block)
            
            return True
            
        except Exception as e:
            logger.error(f"Error blocking IP: {e}")
            return False
    
    async def _block_port(self, threat_event: ThreatEvent, actions: List[ResponseAction]) -> bool:
        """Block port in firewall"""
        port = threat_event.packet_features.dst_port
        
        logger.info(f"Blocking port: {port}")
        logger.warning(f"SIMULATION: Would block port {port}")
        
        return True
    
    async def _kill_connection(self, threat_event: ThreatEvent, actions: List[ResponseAction]) -> bool:
        """Terminate active connection"""
        src_ip = threat_event.packet_features.src_ip
        dst_ip = threat_event.packet_features.dst_ip
        
        logger.info(f"Killing connection: {src_ip} -> {dst_ip}")
        logger.warning(f"SIMULATION: Would kill connection {src_ip} -> {dst_ip}")
        
        # In production: Use tcpkill, iptables, or firewall API
        
        return True
    
    async def _isolate_host(self, threat_event: ThreatEvent, actions: List[ResponseAction]) -> bool:
        """Isolate compromised host from network"""
        ip = threat_event.packet_features.src_ip
        
        logger.critical(f"Isolating host: {ip}")
        logger.warning(f"SIMULATION: Would isolate host {ip}")
        
        # In production: Update network ACLs, VLAN, etc.
        
        return True
    
    async def _alert_soc(self, threat_event: ThreatEvent, actions: List[ResponseAction]) -> bool:
        """Send alert to SOC team"""
        logger.info("Sending alert to SOC team")
        
        try:
            # Send email
            if settings.ALERT_EMAIL:
                # In production: Use SES, SendGrid, etc.
                logger.info(f"Would send email to {settings.ALERT_EMAIL}")
            
            # Send webhook (Slack, Teams, etc.)
            if settings.ALERT_WEBHOOK:
                # In production: POST to webhook
                import httpx
                # await httpx.post(settings.ALERT_WEBHOOK, json={...})
                logger.info("Would send webhook notification")
            
            return True
            
        except Exception as e:
            logger.error(f"Error sending SOC alert: {e}")
            return False
    
    async def _alert_voice(self, threat_event: ThreatEvent, actions: List[ResponseAction]) -> bool:
        """Trigger voice alert via Retell AI"""
        logger.info("Triggering voice alert")
        
        try:
            # In production: Call Retell API to initiate voice call
            message = f"Attention: {threat_event.prediction.severity} severity {threat_event.prediction.threat_type} detected from {threat_event.packet_features.src_ip}"
            
            logger.info(f"Voice alert: {message}")
            
            return True
            
        except Exception as e:
            logger.error(f"Error sending voice alert: {e}")
            return False
    
    async def _log_incident(self, threat_event: ThreatEvent, actions: List[ResponseAction]) -> bool:
        """Log incident to database"""
        logger.info("Logging incident")
        
        try:
            # In production: Write to PostgreSQL, SIEM, etc.
            incident_log = {
                'timestamp': threat_event.created_at.isoformat(),
                'threat_type': threat_event.prediction.threat_type,
                'severity': threat_event.prediction.severity,
                'confidence': threat_event.prediction.confidence_score,
                'src_ip': threat_event.packet_features.src_ip,
                'dst_ip': threat_event.packet_features.dst_ip,
            }
            
            logger.info(f"Incident logged: {incident_log}")
            
            return True
            
        except Exception as e:
            logger.error(f"Error logging incident: {e}")
            return False
    
    async def _quarantine_host(self, threat_event: ThreatEvent, actions: List[ResponseAction]) -> bool:
        """Quarantine infected host"""
        ip = threat_event.packet_features.src_ip
        
        logger.critical(f"Quarantining host: {ip}")
        logger.warning(f"SIMULATION: Would quarantine host {ip}")
        
        return True
    
    async def _snapshot_system(self, threat_event: ThreatEvent, actions: List[ResponseAction]) -> bool:
        """Take system snapshot for forensics"""
        logger.info("Taking system snapshot")
        logger.warning("SIMULATION: Would take system snapshot")
        
        # In production: Trigger AWS EBS snapshot, VM snapshot, etc.
        
        return True
    
    async def _collect_forensics(self, threat_event: ThreatEvent, actions: List[ResponseAction]) -> bool:
        """Collect forensic data"""
        logger.info("Collecting forensic data")
        logger.warning("SIMULATION: Would collect forensics")
        
        # In production: Collect memory dump, network capture, logs, etc.
        
        return True
    
    def _record_response(self, threat_event: ThreatEvent, results: Dict[str, Any]):
        """Record response in history"""
        record = {
            'timestamp': datetime.utcnow().isoformat(),
            'threat_id': threat_event.id,
            'threat_type': threat_event.prediction.threat_type,
            'severity': threat_event.prediction.severity,
            'confidence': threat_event.prediction.confidence_score,
            'results': results,
        }
        
        self.response_history.append(record)
        
        # Keep only last 1000 records
        if len(self.response_history) > 1000:
            self.response_history = self.response_history[-1000:]


# Global instance
_orchestrator_instance: Optional[ResponseOrchestrator] = None


def get_response_orchestrator() -> ResponseOrchestrator:
    """Get global response orchestrator instance"""
    global _orchestrator_instance
    
    if _orchestrator_instance is None:
        _orchestrator_instance = ResponseOrchestrator()
    
    return _orchestrator_instance

