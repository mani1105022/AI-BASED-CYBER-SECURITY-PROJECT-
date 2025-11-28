"""
Real-time feature engineering for streaming data
"""
import numpy as np
from typing import List, Dict, Any
from datetime import datetime, timedelta
from collections import defaultdict, deque

from ..utils.logger import setup_logger
from ..ingestion.schemas import NetworkPacketFeatures

logger = setup_logger(__name__)


class StreamingFeatureEngineer:
    """Engineer features from streaming packet data"""
    
    def __init__(self, window_size: int = 100):
        """
        Initialize feature engineer
        
        Args:
            window_size: Size of sliding window for statistics
        """
        self.window_size = window_size
        
        # Sliding windows per flow
        self.flow_windows: Dict[tuple, deque] = defaultdict(lambda: deque(maxlen=window_size))
        
        # Connection tracking
        self.connection_states: Dict[tuple, dict] = {}
        
        # Time-based windows (last minute, last 5 minutes)
        self.time_window_1min: deque = deque()
        self.time_window_5min: deque = deque()
        
        logger.info(f"StreamingFeatureEngineer initialized with window_size={window_size}")
    
    def extract_features(self, packet: NetworkPacketFeatures) -> Dict[str, Any]:
        """
        Extract enhanced features from packet with sliding window context
        
        Args:
            packet: Network packet features
            
        Returns:
            Dictionary of engineered features
        """
        flow_key = self._get_flow_key(packet)
        
        # Add to sliding window
        self.flow_windows[flow_key].append(packet)
        
        # Add to time windows
        self._update_time_windows(packet)
        
        # Extract features
        features = {
            # Basic features
            'packet_length': packet.packet_length,
            'protocol_encoded': self._encode_protocol(packet.protocol),
            'src_port': packet.src_port or 0,
            'dst_port': packet.dst_port or 0,
            
            # Flow-based features
            **self._extract_flow_features(flow_key),
            
            # Statistical features
            **self._extract_statistical_features(flow_key),
            
            # Port-based features
            **self._extract_port_features(packet),
            
            # Time-based features
            **self._extract_temporal_features(packet),
            
            # Connection state features
            **self._extract_connection_features(flow_key, packet),
        }
        
        return features
    
    def _get_flow_key(self, packet: NetworkPacketFeatures) -> tuple:
        """Generate flow key for packet"""
        return (
            packet.src_ip,
            packet.dst_ip,
            packet.src_port or 0,
            packet.dst_port or 0,
            packet.protocol
        )
    
    def _encode_protocol(self, protocol: str) -> int:
        """Encode protocol as integer"""
        protocol_map = {
            'TCP': 6,
            'UDP': 17,
            'ICMP': 1,
            'HTTP': 80,
            'HTTPS': 443,
            'DNS': 53,
            'SSH': 22,
            'FTP': 21,
            'SMTP': 25,
            'OTHER': 0,
        }
        return protocol_map.get(protocol, 0)
    
    def _extract_flow_features(self, flow_key: tuple) -> Dict[str, float]:
        """Extract features from flow window"""
        window = self.flow_windows[flow_key]
        
        if not window:
            return {
                'flow_packet_count': 0,
                'flow_duration': 0.0,
                'flow_bytes_total': 0,
                'flow_rate': 0.0,
            }
        
        packets = list(window)
        duration = (packets[-1].timestamp - packets[0].timestamp).total_seconds()
        
        return {
            'flow_packet_count': len(packets),
            'flow_duration': duration,
            'flow_bytes_total': sum(p.packet_length for p in packets),
            'flow_rate': len(packets) / duration if duration > 0 else 0,
        }
    
    def _extract_statistical_features(self, flow_key: tuple) -> Dict[str, float]:
        """Extract statistical features from sliding window"""
        window = self.flow_windows[flow_key]
        
        if len(window) < 2:
            return {
                'packet_length_mean': 0.0,
                'packet_length_std': 0.0,
                'packet_length_max': 0.0,
                'packet_length_min': 0.0,
                'inter_arrival_time_mean': 0.0,
                'inter_arrival_time_std': 0.0,
            }
        
        packets = list(window)
        lengths = np.array([p.packet_length for p in packets])
        
        # Inter-arrival times
        timestamps = [p.timestamp for p in packets]
        inter_arrival_times = [
            (timestamps[i] - timestamps[i-1]).total_seconds()
            for i in range(1, len(timestamps))
        ]
        
        return {
            'packet_length_mean': float(np.mean(lengths)),
            'packet_length_std': float(np.std(lengths)),
            'packet_length_max': float(np.max(lengths)),
            'packet_length_min': float(np.min(lengths)),
            'inter_arrival_time_mean': float(np.mean(inter_arrival_times)) if inter_arrival_times else 0.0,
            'inter_arrival_time_std': float(np.std(inter_arrival_times)) if inter_arrival_times else 0.0,
        }
    
    def _extract_port_features(self, packet: NetworkPacketFeatures) -> Dict[str, int]:
        """Extract port-based features"""
        # Well-known ports
        well_known_ports = {20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 3389}
        
        # Suspicious ports (commonly used in attacks)
        suspicious_ports = {1433, 3306, 5432, 6379, 27017, 9200}
        
        dst_port = packet.dst_port or 0
        src_port = packet.src_port or 0
        
        return {
            'is_well_known_port': 1 if dst_port in well_known_ports else 0,
            'is_suspicious_port': 1 if dst_port in suspicious_ports else 0,
            'is_ephemeral_src': 1 if src_port >= 49152 else 0,
            'port_diff': abs(dst_port - src_port),
        }
    
    def _extract_temporal_features(self, packet: NetworkPacketFeatures) -> Dict[str, int]:
        """Extract time-based features"""
        timestamp = packet.timestamp
        
        return {
            'hour_of_day': timestamp.hour,
            'day_of_week': timestamp.weekday(),
            'is_weekend': 1 if timestamp.weekday() >= 5 else 0,
            'is_business_hours': 1 if 9 <= timestamp.hour <= 17 else 0,
        }
    
    def _extract_connection_features(self, flow_key: tuple, packet: NetworkPacketFeatures) -> Dict[str, Any]:
        """Extract TCP connection state features"""
        if flow_key not in self.connection_states:
            self.connection_states[flow_key] = {
                'state': 'NEW',
                'syn_count': 0,
                'ack_count': 0,
                'fin_count': 0,
                'rst_count': 0,
            }
        
        state = self.connection_states[flow_key]
        
        # Update counts based on TCP flags
        state['syn_count'] += packet.syn_flag_count
        state['ack_count'] += packet.ack_flag_count
        state['fin_count'] += packet.fin_flag_count
        state['rst_count'] += packet.rst_flag_count
        
        # Determine connection state
        if state['syn_count'] > 0 and state['ack_count'] == 0:
            state['state'] = 'SYN_SENT'
        elif state['syn_count'] > 0 and state['ack_count'] > 0:
            state['state'] = 'ESTABLISHED'
        elif state['fin_count'] > 0:
            state['state'] = 'CLOSING'
        elif state['rst_count'] > 0:
            state['state'] = 'RESET'
        
        # Encode state
        state_encoding = {
            'NEW': 0,
            'SYN_SENT': 1,
            'ESTABLISHED': 2,
            'CLOSING': 3,
            'RESET': 4,
        }
        
        return {
            'connection_state': state_encoding[state['state']],
            'syn_count': state['syn_count'],
            'ack_count': state['ack_count'],
            'fin_count': state['fin_count'],
            'rst_count': state['rst_count'],
            'syn_ack_ratio': state['syn_count'] / max(state['ack_count'], 1),
        }
    
    def _update_time_windows(self, packet: NetworkPacketFeatures):
        """Update time-based windows"""
        now = packet.timestamp
        
        # Add to windows
        self.time_window_1min.append((now, packet))
        self.time_window_5min.append((now, packet))
        
        # Remove old entries
        cutoff_1min = now - timedelta(minutes=1)
        cutoff_5min = now - timedelta(minutes=5)
        
        while self.time_window_1min and self.time_window_1min[0][0] < cutoff_1min:
            self.time_window_1min.popleft()
        
        while self.time_window_5min and self.time_window_5min[0][0] < cutoff_5min:
            self.time_window_5min.popleft()
    
    def get_window_stats(self) -> Dict[str, int]:
        """Get statistics about current windows"""
        return {
            'active_flows': len(self.flow_windows),
            'packets_1min': len(self.time_window_1min),
            'packets_5min': len(self.time_window_5min),
            'tracked_connections': len(self.connection_states),
        }
    
    def extract_features_batch(self, packets: List[NetworkPacketFeatures]) -> List[Dict[str, Any]]:
        """
        Extract features for batch of packets
        
        Args:
            packets: List of network packet features
            
        Returns:
            List of feature dictionaries
        """
        return [self.extract_features(packet) for packet in packets]
    
    def to_numpy_array(self, features_dict: Dict[str, Any]) -> np.ndarray:
        """
        Convert feature dictionary to numpy array for ML model input
        
        Args:
            features_dict: Dictionary of features
            
        Returns:
            Numpy array of feature values
        """
        # Define feature order (must match training)
        feature_order = [
            'packet_length', 'protocol_encoded', 'src_port', 'dst_port',
            'flow_packet_count', 'flow_duration', 'flow_bytes_total', 'flow_rate',
            'packet_length_mean', 'packet_length_std', 'packet_length_max', 'packet_length_min',
            'inter_arrival_time_mean', 'inter_arrival_time_std',
            'is_well_known_port', 'is_suspicious_port', 'is_ephemeral_src', 'port_diff',
            'hour_of_day', 'day_of_week', 'is_weekend', 'is_business_hours',
            'connection_state', 'syn_count', 'ack_count', 'fin_count', 'rst_count', 'syn_ack_ratio',
        ]
        
        # Extract values in order
        values = [features_dict.get(key, 0) for key in feature_order]
        
        return np.array(values, dtype=np.float32)

