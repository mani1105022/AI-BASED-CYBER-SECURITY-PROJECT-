"""
Network graph analytics using Neo4j
Track relationships between nodes and analyze blast radius
"""
from typing import List, Dict, Any, Optional
from datetime import datetime

from ..utils.database import get_neo4j
from ..utils.logger import setup_logger
from ..ingestion.schemas import NetworkPacketFeatures, ThreatEvent

logger = setup_logger(__name__)


class NetworkGraph:
    """Network graph operations using Neo4j"""
    
    def __init__(self):
        """Initialize network graph"""
        self.neo4j = None
        logger.info("NetworkGraph initialized")
    
    async def initialize(self):
        """Initialize Neo4j connection"""
        self.neo4j = await get_neo4j()
    
    async def add_node(
        self,
        ip_address: str,
        node_type: str = "host",
        properties: Optional[Dict[str, Any]] = None
    ) -> bool:
        """
        Add or update a node in the network graph
        
        Args:
            ip_address: IP address
            node_type: Type of node (host, server, router, etc.)
            properties: Additional node properties
            
        Returns:
            Success status
        """
        try:
            async with self.neo4j.get_session() as session:
                props = properties or {}
                props.update({
                    'ip_address': ip_address,
                    'node_type': node_type,
                    'last_seen': datetime.utcnow().isoformat(),
                })
                
                query = """
                MERGE (n:Node {ip_address: $ip_address})
                SET n += $properties
                RETURN n
                """
                
                await session.run(query, ip_address=ip_address, properties=props)
                logger.debug(f"Added/updated node: {ip_address}")
                return True
                
        except Exception as e:
            logger.error(f"Error adding node: {e}")
            return False
    
    async def add_connection(
        self,
        src_ip: str,
        dst_ip: str,
        protocol: str,
        port: int,
        properties: Optional[Dict[str, Any]] = None
    ) -> bool:
        """
        Add connection between two nodes
        
        Args:
            src_ip: Source IP
            dst_ip: Destination IP
            protocol: Protocol type
            port: Destination port
            properties: Additional connection properties
            
        Returns:
            Success status
        """
        try:
            # Ensure both nodes exist
            await self.add_node(src_ip)
            await self.add_node(dst_ip)
            
            async with self.neo4j.get_session() as session:
                props = properties or {}
                props.update({
                    'protocol': protocol,
                    'port': port,
                    'timestamp': datetime.utcnow().isoformat(),
                })
                
                query = """
                MATCH (src:Node {ip_address: $src_ip})
                MATCH (dst:Node {ip_address: $dst_ip})
                MERGE (src)-[r:CONNECTS_TO]->(dst)
                ON CREATE SET r = $properties, r.connection_count = 1
                ON MATCH SET r += $properties, r.connection_count = r.connection_count + 1
                RETURN r
                """
                
                await session.run(
                    query,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    properties=props
                )
                
                logger.debug(f"Added connection: {src_ip} -> {dst_ip}:{port}")
                return True
                
        except Exception as e:
            logger.error(f"Error adding connection: {e}")
            return False
    
    async def mark_node_compromised(self, ip_address: str, threat_event: ThreatEvent) -> bool:
        """
        Mark a node as compromised
        
        Args:
            ip_address: IP address of compromised node
            threat_event: Associated threat event
            
        Returns:
            Success status
        """
        try:
            async with self.neo4j.get_session() as session:
                query = """
                MATCH (n:Node {ip_address: $ip_address})
                SET n.compromised = true,
                    n.threat_type = $threat_type,
                    n.threat_severity = $severity,
                    n.compromised_at = $timestamp
                RETURN n
                """
                
                await session.run(
                    query,
                    ip_address=ip_address,
                    threat_type=threat_event.prediction.threat_type,
                    severity=threat_event.prediction.severity,
                    timestamp=datetime.utcnow().isoformat()
                )
                
                logger.info(f"Marked node as compromised: {ip_address}")
                return True
                
        except Exception as e:
            logger.error(f"Error marking node compromised: {e}")
            return False
    
    async def calculate_blast_radius(self, ip_address: str, max_hops: int = 3) -> Dict[str, Any]:
        """
        Calculate blast radius from a compromised node
        
        Args:
            ip_address: IP address of compromised node
            max_hops: Maximum number of hops to explore
            
        Returns:
            Blast radius information
        """
        try:
            async with self.neo4j.get_session() as session:
                # Find all nodes within max_hops
                query = """
                MATCH path = (source:Node {ip_address: $ip_address})-[:CONNECTS_TO*1..%d]-(target:Node)
                WITH target, length(path) as distance
                ORDER BY distance
                RETURN target.ip_address as ip, 
                       target.node_type as type,
                       target.compromised as compromised,
                       distance
                """ % max_hops
                
                result = await session.run(query, ip_address=ip_address)
                records = await result.data()
                
                # Analyze blast radius
                affected_nodes = []
                already_compromised = []
                at_risk_nodes = []
                
                for record in records:
                    node_info = {
                        'ip': record['ip'],
                        'type': record['type'],
                        'distance': record['distance'],
                    }
                    
                    if record.get('compromised'):
                        already_compromised.append(node_info)
                    else:
                        at_risk_nodes.append(node_info)
                    
                    affected_nodes.append(node_info)
                
                # Get critical paths
                critical_query = """
                MATCH path = (source:Node {ip_address: $ip_address})-[:CONNECTS_TO*1..%d]->(target:Node)
                WHERE target.node_type IN ['server', 'database', 'critical']
                RETURN [node in nodes(path) | node.ip_address] as path_nodes,
                       length(path) as path_length
                ORDER BY path_length
                LIMIT 10
                """ % max_hops
                
                critical_result = await session.run(critical_query, ip_address=ip_address)
                critical_paths = await critical_result.data()
                
                blast_radius = {
                    'source_ip': ip_address,
                    'total_affected': len(affected_nodes),
                    'already_compromised': len(already_compromised),
                    'at_risk': len(at_risk_nodes),
                    'max_distance': max(r['distance'] for r in records) if records else 0,
                    'affected_nodes': affected_nodes,
                    'critical_paths': [p['path_nodes'] for p in critical_paths],
                    'risk_score': self._calculate_risk_score(len(affected_nodes), len(critical_paths)),
                }
                
                logger.info(f"Calculated blast radius for {ip_address}: {blast_radius['total_affected']} nodes affected")
                return blast_radius
                
        except Exception as e:
            logger.error(f"Error calculating blast radius: {e}")
            return {
                'source_ip': ip_address,
                'error': str(e),
                'total_affected': 0,
            }
    
    def _calculate_risk_score(self, affected_count: int, critical_paths: int) -> float:
        """Calculate risk score based on blast radius"""
        # Simple scoring: normalize affected count and weight critical paths
        base_score = min(affected_count / 100.0, 1.0) * 0.7
        critical_score = min(critical_paths / 10.0, 1.0) * 0.3
        return base_score + critical_score
    
    async def get_node_connections(self, ip_address: str, limit: int = 50) -> List[Dict[str, Any]]:
        """
        Get all connections for a node
        
        Args:
            ip_address: IP address
            limit: Maximum number of connections to return
            
        Returns:
            List of connections
        """
        try:
            async with self.neo4j.get_session() as session:
                query = """
                MATCH (n:Node {ip_address: $ip_address})-[r:CONNECTS_TO]-(other:Node)
                RETURN other.ip_address as target_ip,
                       type(r) as relationship,
                       r.protocol as protocol,
                       r.port as port,
                       r.connection_count as count,
                       r.timestamp as last_seen
                ORDER BY r.connection_count DESC
                LIMIT $limit
                """
                
                result = await session.run(query, ip_address=ip_address, limit=limit)
                records = await result.data()
                
                connections = [
                    {
                        'target_ip': r['target_ip'],
                        'protocol': r['protocol'],
                        'port': r['port'],
                        'count': r['count'],
                        'last_seen': r['last_seen'],
                    }
                    for r in records
                ]
                
                return connections
                
        except Exception as e:
            logger.error(f"Error getting node connections: {e}")
            return []
    
    async def find_anomalous_connections(self, threshold: int = 100) -> List[Dict[str, Any]]:
        """
        Find anomalous connection patterns
        
        Args:
            threshold: Minimum connection count to consider anomalous
            
        Returns:
            List of anomalous connections
        """
        try:
            async with self.neo4j.get_session() as session:
                # Find nodes with unusually high connection counts
                query = """
                MATCH (n:Node)-[r:CONNECTS_TO]->(target:Node)
                WITH n, count(r) as conn_count
                WHERE conn_count > $threshold
                RETURN n.ip_address as ip,
                       n.node_type as type,
                       conn_count
                ORDER BY conn_count DESC
                LIMIT 20
                """
                
                result = await session.run(query, threshold=threshold)
                records = await result.data()
                
                anomalies = [
                    {
                        'ip': r['ip'],
                        'type': r['type'],
                        'connection_count': r['conn_count'],
                        'anomaly_type': 'high_connection_count',
                    }
                    for r in records
                ]
                
                return anomalies
                
        except Exception as e:
            logger.error(f"Error finding anomalies: {e}")
            return []
    
    async def process_packet_features(self, features: NetworkPacketFeatures) -> bool:
        """
        Process packet features and update graph
        
        Args:
            features: Network packet features
            
        Returns:
            Success status
        """
        # Add nodes and connection
        await self.add_node(features.src_ip, node_type="client")
        await self.add_node(features.dst_ip, node_type="server")
        
        await self.add_connection(
            src_ip=features.src_ip,
            dst_ip=features.dst_ip,
            protocol=features.protocol,
            port=features.dst_port or 0,
            properties={
                'packet_length': features.packet_length,
                'flow_duration': features.flow_duration,
            }
        )
        
        return True


# Global instance
_network_graph_instance: Optional[NetworkGraph] = None


async def get_network_graph() -> NetworkGraph:
    """
    Get global network graph instance
    
    Returns:
        NetworkGraph instance
    """
    global _network_graph_instance
    
    if _network_graph_instance is None:
        _network_graph_instance = NetworkGraph()
        await _network_graph_instance.initialize()
    
    return _network_graph_instance

