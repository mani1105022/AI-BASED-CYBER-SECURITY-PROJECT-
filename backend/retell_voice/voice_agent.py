"""
Retell AI Voice Agent Integration
Provides voice interface for SOC analysts
"""
import asyncio
from typing import Optional, Dict, Any
import httpx

from ..utils.config import get_settings
from ..utils.logger import setup_logger
from ..bedrock_agent.investigator import get_investigator

settings = get_settings()
logger = setup_logger(__name__)


class RetellVoiceAgent:
    """Retell AI voice agent for cybersecurity alerts"""
    
    def __init__(self):
        """Initialize Retell voice agent"""
        self.api_key = settings.RETELL_API_KEY
        self.agent_id = settings.RETELL_AGENT_ID
        self.base_url = "https://api.retellai.com/v1"
        
        if not self.api_key:
            logger.warning("Retell API key not configured")
        
        self.client = httpx.AsyncClient(
            base_url=self.base_url,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            timeout=30.0
        )
        
        logger.info("RetellVoiceAgent initialized")
    
    async def initiate_call(
        self,
        phone_number: str,
        message: str,
        metadata: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Initiate outbound voice call
        
        Args:
            phone_number: Recipient phone number
            message: Message to deliver
            metadata: Additional metadata
            
        Returns:
            Call details
        """
        if not self.api_key:
            logger.warning("Retell API not configured. Skipping call.")
            return {"status": "skipped", "reason": "api_not_configured"}
        
        try:
            payload = {
                "agent_id": self.agent_id,
                "to_phone": phone_number,
                "initial_message": message,
                "metadata": metadata or {},
            }
            
            response = await self.client.post("/calls", json=payload)
            response.raise_for_status()
            
            call_data = response.json()
            logger.info(f"Initiated Retell call: {call_data.get('call_id')}")
            
            return call_data
            
        except httpx.HTTPError as e:
            logger.error(f"Error initiating Retell call: {e}")
            return {"status": "error", "error": str(e)}
    
    async def send_critical_alert(
        self,
        threat_type: str,
        severity: str,
        src_ip: str,
        confidence: float,
        phone_number: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Send critical security alert via voice call
        
        Args:
            threat_type: Type of threat
            severity: Severity level
            src_ip: Source IP address
            confidence: Detection confidence
            phone_number: Phone number to call (optional)
            
        Returns:
            Call result
        """
        # Generate voice-friendly message
        message = f"""
        Attention. This is CyberShield security system.
        
        A {severity} severity threat has been detected.
        
        Threat type: {threat_type}.
        Source IP: {src_ip}.
        Detection confidence: {int(confidence * 100)} percent.
        
        Automated response actions have been initiated.
        Please review the security dashboard for details.
        
        This is an automated alert from CyberShield.
        """
        
        # Use default SOC phone number if not provided
        if not phone_number:
            phone_number = "+1234567890"  # Configure in production
        
        metadata = {
            "threat_type": threat_type,
            "severity": severity,
            "src_ip": src_ip,
            "confidence": confidence,
            "alert_type": "critical_threat",
        }
        
        return await self.initiate_call(phone_number, message, metadata)
    
    async def handle_voice_query(
        self,
        query: str,
        call_id: str
    ) -> str:
        """
        Handle voice query from analyst during call
        
        Args:
            query: Voice query transcribed to text
            call_id: Retell call ID
            
        Returns:
            Voice response
        """
        try:
            # Use LLM investigator to generate response
            investigator = get_investigator()
            response = await investigator.chat_query(query)
            
            # Make response more voice-friendly
            voice_response = self._make_voice_friendly(response)
            
            return voice_response
            
        except Exception as e:
            logger.error(f"Error handling voice query: {e}")
            return "I'm sorry, I encountered an error processing your request. Please try again or check the web dashboard."
    
    def _make_voice_friendly(self, text: str) -> str:
        """Convert technical text to voice-friendly format"""
        # Replace technical terms with pronunciations
        replacements = {
            "IP": "I P",
            "TCP": "T C P",
            "UDP": "U D P",
            "HTTP": "H T T P",
            "HTTPS": "H T T P S",
            "DoS": "D O S",
            "DDoS": "D DOS",
            "SQL": "S Q L",
            "XSS": "cross site scripting",
        }
        
        for old, new in replacements.items():
            text = text.replace(old, new)
        
        # Limit length for voice
        if len(text) > 500:
            text = text[:497] + "..."
        
        return text
    
    async def register_webhook(self, webhook_url: str) -> Dict[str, Any]:
        """
        Register webhook for incoming call events
        
        Args:
            webhook_url: Webhook URL to receive events
            
        Returns:
            Registration result
        """
        try:
            payload = {
                "agent_id": self.agent_id,
                "webhook_url": webhook_url,
                "events": ["call_started", "call_ended", "transcript"]
            }
            
            response = await self.client.post("/webhooks", json=payload)
            response.raise_for_status()
            
            return response.json()
            
        except httpx.HTTPError as e:
            logger.error(f"Error registering webhook: {e}")
            return {"status": "error", "error": str(e)}
    
    async def close(self):
        """Close HTTP client"""
        await self.client.aclose()


# Global instance
_retell_agent: Optional[RetellVoiceAgent] = None


def get_retell_agent() -> RetellVoiceAgent:
    """
    Get global Retell agent instance
    
    Returns:
        RetellVoiceAgent instance
    """
    global _retell_agent
    
    if _retell_agent is None:
        _retell_agent = RetellVoiceAgent()
    
    return _retell_agent

