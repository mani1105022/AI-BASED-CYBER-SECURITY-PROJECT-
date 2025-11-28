"""
Bedrock LLM Investigator Agent
Uses Claude for threat analysis and reasoning with RAG
"""
import boto3
import json
from typing import Dict, Any, List, Optional
from datetime import datetime

from ..utils.config import get_settings
from ..utils.logger import setup_logger
from ..utils.security import InputValidator, PIIMasker
from ..ingestion.schemas import ThreatEvent, NetworkPacketFeatures, ThreatPrediction
from ..rag_vector_db.vector_store import get_vector_store

settings = get_settings()
logger = setup_logger(__name__)


class BedrockInvestigator:
    """LLM-powered threat investigator using AWS Bedrock"""
    
    # System prompt for the investigator agent
    SYSTEM_PROMPT = """You are an expert Cybersecurity Analyst Agent specializing in network threat detection and incident response.

Your capabilities:
- Analyze network traffic patterns and identify security threats
- Map attacks to MITRE ATT&CK framework
- Provide actionable recommendations for threat mitigation
- Explain complex threats in clear, concise language
- Assist SOC analysts in incident investigation

Guidelines:
- Be precise and factual in your analysis
- Cite specific indicators of compromise (IOCs)
- Prioritize threats by severity and potential impact
- Recommend specific response actions
- Use technical terminology appropriately
- Be concise - SOC analysts need quick, actionable intelligence

When analyzing threats:
1. Identify the attack type and technique
2. Assess the potential impact and blast radius
3. Map to relevant MITRE ATT&CK techniques
4. Recommend immediate response actions
5. Suggest prevention measures

You have access to historical threat intelligence through RAG (Retrieval-Augmented Generation).
Use this context to inform your analysis."""
    
    def __init__(self):
        """Initialize Bedrock client"""
        try:
            self.bedrock = boto3.client(
                service_name='bedrock-runtime',
                region_name=settings.AWS_REGION,
                aws_access_key_id=settings.AWS_ACCESS_KEY_ID,
                aws_secret_access_key=settings.AWS_SECRET_ACCESS_KEY
            )
            
            self.model_id = settings.AWS_BEDROCK_MODEL
            
            # Vector store for RAG
            self.vector_store = None
            try:
                self.vector_store = get_vector_store()
            except Exception as e:
                logger.warning(f"Vector store not available: {e}")
            
            logger.info(f"BedrockInvestigator initialized with model: {self.model_id}")
            
        except Exception as e:
            logger.error(f"Error initializing Bedrock client: {e}")
            raise
    
    async def investigate_threat(
        self,
        threat_event: ThreatEvent,
        include_rag: bool = True
    ) -> Dict[str, Any]:
        """
        Investigate a threat event using LLM reasoning
        
        Args:
            threat_event: Threat event to investigate
            include_rag: Whether to include RAG context
            
        Returns:
            Investigation results
        """
        try:
            # Build investigation prompt
            prompt = self._build_investigation_prompt(threat_event)
            
            # Get RAG context if enabled
            rag_context = ""
            if include_rag and self.vector_store:
                rag_context = await self._get_rag_context(threat_event)
            
            # Combine prompt with RAG context
            full_prompt = f"{rag_context}\n\n{prompt}" if rag_context else prompt
            
            # Sanitize prompt
            full_prompt = InputValidator.sanitize_prompt(full_prompt)
            
            # Call Bedrock
            response = await self._call_bedrock(full_prompt)
            
            # Parse response
            analysis = self._parse_llm_response(response)
            
            # Extract MITRE techniques
            mitre_techniques = self._extract_mitre_techniques(analysis)
            
            # Generate recommendations
            recommendations = self._extract_recommendations(analysis)
            
            result = {
                'analysis': analysis,
                'mitre_attack_techniques': mitre_techniques,
                'recommended_actions': recommendations,
                'investigation_time': datetime.utcnow().isoformat(),
                'model_used': self.model_id,
                'rag_used': include_rag and bool(rag_context),
            }
            
            logger.info(f"Investigation complete for threat: {threat_event.prediction.threat_type}")
            return result
            
        except Exception as e:
            logger.error(f"Error during investigation: {e}")
            return {
                'analysis': f"Error during investigation: {str(e)}",
                'mitre_attack_techniques': [],
                'recommended_actions': ["Manual investigation required"],
                'error': str(e)
            }
    
    def _build_investigation_prompt(self, threat_event: ThreatEvent) -> str:
        """Build investigation prompt from threat event"""
        packet = threat_event.packet_features
        prediction = threat_event.prediction
        
        # Mask PII
        src_ip = PIIMasker.mask_text(packet.src_ip) if settings.ENABLE_PII_MASKING else packet.src_ip
        dst_ip = PIIMasker.mask_text(packet.dst_ip) if settings.ENABLE_PII_MASKING else packet.dst_ip
        
        prompt = f"""Investigate the following network threat:

THREAT DETECTION:
- Threat Type: {prediction.threat_type}
- Confidence: {prediction.confidence_score:.2%}
- Severity: {prediction.severity}
- Detection Time: {prediction.prediction_time.isoformat()}

NETWORK TRAFFIC DETAILS:
- Source: {src_ip}:{packet.src_port}
- Destination: {dst_ip}:{packet.dst_port}
- Protocol: {packet.protocol}
- Packet Length: {packet.packet_length} bytes
- Flow Duration: {packet.flow_duration:.2f}s
- Forward Packets: {packet.fwd_packets}
- Backward Packets: {packet.bwd_packets}
- Flow Rate: {packet.flow_pkts_per_sec:.2f} pkts/s

TCP FLAGS:
- SYN: {packet.syn_flag_count}
- ACK: {packet.ack_flag_count}
- FIN: {packet.fin_flag_count}
- RST: {packet.rst_flag_count}

MODEL SCORES:
- Isolation Forest: {prediction.isolation_forest_score or 'N/A'}
- XGBoost Probability: {prediction.xgboost_probability or 'N/A'}
- LSTM Score: {prediction.lstm_score or 'N/A'}

Please provide:
1. Detailed analysis of this threat
2. Potential attack vectors and techniques
3. MITRE ATT&CK technique mapping (format: T#### - Name)
4. Recommended immediate response actions
5. Long-term prevention measures
6. Estimated blast radius and potential impact

Be concise and actionable."""
        
        return prompt
    
    async def _get_rag_context(self, threat_event: ThreatEvent) -> str:
        """Retrieve relevant context from vector database"""
        try:
            # Create query text
            query_text = f"""
            {threat_event.prediction.threat_type} attack from {threat_event.packet_features.src_ip}
            to {threat_event.packet_features.dst_ip} on port {threat_event.packet_features.dst_port}
            """
            
            # Generate query embedding (simplified - use same method as ingestion)
            # In production, use proper embedding model
            query_embedding = [0.1] * 768  # Placeholder
            
            # Query vector store
            results = await self.vector_store.query(
                query_embedding=query_embedding,
                top_k=5,
                filter_dict={'source': 'dataset'}
            )
            
            if not results:
                return ""
            
            # Build context from results
            context_parts = ["RELEVANT HISTORICAL THREATS:"]
            for i, result in enumerate(results, 1):
                context_parts.append(f"\n{i}. {result['text']}")
                context_parts.append(f"   Similarity: {result['score']:.2f}")
            
            return "\n".join(context_parts)
            
        except Exception as e:
            logger.warning(f"Error retrieving RAG context: {e}")
            return ""
    
    async def _call_bedrock(self, prompt: str) -> str:
        """Call AWS Bedrock API"""
        try:
            # Prepare request based on model type
            if "claude" in self.model_id.lower():
                body = {
                    "anthropic_version": "bedrock-2023-05-31",
                    "max_tokens": 2000,
                    "temperature": 0.3,
                    "system": self.SYSTEM_PROMPT,
                    "messages": [
                        {
                            "role": "user",
                            "content": prompt
                        }
                    ]
                }
            else:
                # Fallback format
                body = {
                    "prompt": f"{self.SYSTEM_PROMPT}\n\nUser: {prompt}\n\nAssistant:",
                    "max_tokens_to_sample": 2000,
                    "temperature": 0.3,
                }
            
            # Invoke model
            response = self.bedrock.invoke_model(
                modelId=self.model_id,
                body=json.dumps(body)
            )
            
            # Parse response
            response_body = json.loads(response['body'].read())
            
            # Extract text based on model type
            if "claude" in self.model_id.lower():
                text = response_body['content'][0]['text']
            else:
                text = response_body.get('completion', '')
            
            return text
            
        except Exception as e:
            logger.error(f"Error calling Bedrock: {e}")
            raise
    
    def _parse_llm_response(self, response: str) -> str:
        """Parse and clean LLM response"""
        # Remove any potential harmful content
        cleaned = InputValidator.validate_input(response, max_length=10000)
        return cleaned.strip()
    
    def _extract_mitre_techniques(self, analysis: str) -> List[str]:
        """Extract MITRE ATT&CK techniques from analysis"""
        import re
        
        # Look for T#### patterns
        pattern = r'T\d{4}(?:\.\d{3})?'
        techniques = re.findall(pattern, analysis)
        
        # Remove duplicates while preserving order
        seen = set()
        unique_techniques = []
        for t in techniques:
            if t not in seen:
                seen.add(t)
                unique_techniques.append(t)
        
        return unique_techniques
    
    def _extract_recommendations(self, analysis: str) -> List[str]:
        """Extract action recommendations from analysis"""
        recommendations = []
        
        # Look for numbered lists or bullet points
        import re
        
        # Match lines starting with numbers or bullets
        patterns = [
            r'^\d+\.\s+(.+)$',  # 1. Action
            r'^[-*•]\s+(.+)$',   # - Action or • Action
        ]
        
        for line in analysis.split('\n'):
            for pattern in patterns:
                match = re.match(pattern, line.strip())
                if match:
                    recommendations.append(match.group(1))
        
        # If no structured recommendations found, provide defaults
        if not recommendations:
            recommendations = [
                "Monitor the source IP for additional suspicious activity",
                "Review logs for related incidents",
                "Consider blocking the source IP if threat persists",
                "Update threat intelligence feeds",
                "Conduct full incident investigation"
            ]
        
        return recommendations[:10]  # Limit to top 10
    
    async def generate_incident_summary(
        self,
        threat_event: ThreatEvent,
        investigation_results: Dict[str, Any]
    ) -> str:
        """
        Generate concise incident summary for voice/chat interface
        
        Args:
            threat_event: Threat event
            investigation_results: Investigation results
            
        Returns:
            Concise summary text
        """
        prompt = f"""Summarize this security incident in 2-3 sentences for a voice alert:

Threat Type: {threat_event.prediction.threat_type}
Severity: {threat_event.prediction.severity}
Confidence: {threat_event.prediction.confidence_score:.0%}

Analysis: {investigation_results.get('analysis', 'No analysis available')}

Provide a clear, concise summary suitable for voice notification."""
        
        try:
            response = await self._call_bedrock(prompt)
            return response.strip()
        except Exception as e:
            logger.error(f"Error generating summary: {e}")
            return f"Security alert: {threat_event.prediction.threat_type} detected with {threat_event.prediction.severity} severity."
    
    async def chat_query(self, query: str, context: Optional[Dict[str, Any]] = None) -> str:
        """
        Handle chat query from SOC analyst
        
        Args:
            query: User query
            context: Optional context (recent threats, etc.)
            
        Returns:
            Response text
        """
        # Sanitize query
        query = InputValidator.sanitize_prompt(query)
        
        # Build prompt with context
        if context:
            context_str = json.dumps(context, indent=2)
            prompt = f"Context:\n{context_str}\n\nQuestion: {query}"
        else:
            prompt = query
        
        try:
            response = await self._call_bedrock(prompt)
            return response
        except Exception as e:
            logger.error(f"Error processing chat query: {e}")
            return "I apologize, but I'm having trouble processing your request. Please try rephrasing your question."


# Global investigator instance
_investigator_instance: Optional[BedrockInvestigator] = None


def get_investigator() -> BedrockInvestigator:
    """
    Get global Bedrock investigator instance
    
    Returns:
        BedrockInvestigator instance
    """
    global _investigator_instance
    
    if _investigator_instance is None:
        _investigator_instance = BedrockInvestigator()
    
    return _investigator_instance

