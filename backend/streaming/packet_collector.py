"""
Real-time packet collection using Scapy
"""
import asyncio
from typing import Optional, Callable, List
from datetime import datetime
from collections import deque
import threading

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

from ..utils.logger import setup_logger
from ..ingestion.schemas import NetworkPacketFeatures, ProtocolType

logger = setup_logger(__name__)


class PacketCollector:
    """Collect network packets in real-time"""
    
    def __init__(
        self,
        interface: str = "eth0",
        buffer_size: int = 100,
        callback: Optional[Callable] = None
    ):
        """
        Initialize packet collector
        
        Args:
            interface: Network interface to monitor
            buffer_size: Size of sliding window buffer
            callback: Async callback function for processed packets
        """
        if not SCAPY_AVAILABLE:
            raise ImportError("Scapy not available. Install with: pip install scapy")
        
        self.interface = interface
        self.buffer_size = buffer_size
        self.callback = callback
        
        # Sliding window buffer
        self.packet_buffer: deque = deque(maxlen=buffer_size)
        
        # Flow tracking for statistics
        self.flows: dict = {}  # (src_ip, dst_ip, src_port, dst_port, proto) -> stats
        
        # Control flags
        self.is_running = False
        self._sniff_thread: Optional[threading.Thread] = None
        
        logger.info(f"PacketCollector initialized on interface: {interface}")
    
    def start(self):
        """Start packet collection"""
        if self.is_running:
            logger.warning("Packet collector already running")
            return
        
        self.is_running = True
        logger.info("Starting packet collection...")
        
        # Start sniffing in separate thread
        self._sniff_thread = threading.Thread(target=self._sniff_packets, daemon=True)
        self._sniff_thread.start()
    
    def stop(self):
        """Stop packet collection"""
        self.is_running = False
        if self._sniff_thread:
            self._sniff_thread.join(timeout=5)
        logger.info("Packet collection stopped")
    
    def _sniff_packets(self):
        """Sniff packets using Scapy"""
        try:
            sniff(
                iface=self.interface,
                prn=self._process_packet,
                store=False,
                stop_filter=lambda x: not self.is_running
            )
        except PermissionError:
            logger.error("Insufficient permissions to capture packets. Run with sudo/administrator privileges.")
        except Exception as e:
            logger.error(f"Error during packet sniffing: {e}")
    
    def _process_packet(self, packet):
        """Process individual packet"""
        try:
            if not packet.haslayer(IP):
                return
            
            # Extract features
            features = self._extract_features(packet)
            
            if features:
                # Add to buffer
                self.packet_buffer.append(features)
                
                # Update flow statistics
                self._update_flow_stats(features)
                
                # Trigger callback if provided
                if self.callback:
                    asyncio.run(self.callback(features))
                
        except Exception as e:
            logger.debug(f"Error processing packet: {e}")
    
    def _extract_features(self, packet) -> Optional[NetworkPacketFeatures]:
        """Extract features from Scapy packet"""
        try:
            ip_layer = packet[IP]
            
            features_dict = {
                'timestamp': datetime.utcnow(),
                'src_ip': ip_layer.src,
                'dst_ip': ip_layer.dst,
                'packet_length': len(packet),
            }
            
            # Protocol and ports
            if packet.haslayer(TCP):
                tcp_layer = packet[TCP]
                features_dict.update({
                    'protocol': 'TCP',
                    'src_port': tcp_layer.sport,
                    'dst_port': tcp_layer.dport,
                    'syn_flag_count': 1 if tcp_layer.flags.S else 0,
                    'ack_flag_count': 1 if tcp_layer.flags.A else 0,
                    'fin_flag_count': 1 if tcp_layer.flags.F else 0,
                    'rst_flag_count': 1 if tcp_layer.flags.R else 0,
                    'psh_flag_count': 1 if tcp_layer.flags.P else 0,
                    'urg_flag_count': 1 if tcp_layer.flags.U else 0,
                })
            
            elif packet.haslayer(UDP):
                udp_layer = packet[UDP]
                features_dict.update({
                    'protocol': 'UDP',
                    'src_port': udp_layer.sport,
                    'dst_port': udp_layer.dport,
                })
            
            elif packet.haslayer(ICMP):
                features_dict['protocol'] = 'ICMP'
            
            else:
                features_dict['protocol'] = 'OTHER'
            
            # Add payload length
            if packet.haslayer('Raw'):
                features_dict['payload_length'] = len(packet['Raw'].load)
            
            return NetworkPacketFeatures(**features_dict)
            
        except Exception as e:
            logger.debug(f"Error extracting features: {e}")
            return None
    
    def _update_flow_stats(self, features: NetworkPacketFeatures):
        """Update flow statistics for feature engineering"""
        flow_key = (
            features.src_ip,
            features.dst_ip,
            features.src_port,
            features.dst_port,
            features.protocol
        )
        
        if flow_key not in self.flows:
            self.flows[flow_key] = {
                'start_time': features.timestamp,
                'last_time': features.timestamp,
                'fwd_packets': 0,
                'fwd_bytes': 0,
                'bwd_packets': 0,
                'bwd_bytes': 0,
                'packet_lengths': [],
            }
        
        flow = self.flows[flow_key]
        flow['last_time'] = features.timestamp
        
        # Determine direction (forward = client to server)
        is_forward = features.src_port > features.dst_port
        
        if is_forward:
            flow['fwd_packets'] += 1
            flow['fwd_bytes'] += features.packet_length
        else:
            flow['bwd_packets'] += 1
            flow['bwd_bytes'] += features.packet_length
        
        flow['packet_lengths'].append(features.packet_length)
        
        # Calculate statistics
        duration = (flow['last_time'] - flow['start_time']).total_seconds()
        if duration > 0:
            features.flow_duration = duration
            features.flow_pkts_per_sec = (flow['fwd_packets'] + flow['bwd_packets']) / duration
            features.flow_bytes_per_sec = (flow['fwd_bytes'] + flow['bwd_bytes']) / duration
        
        features.fwd_packets = flow['fwd_packets']
        features.fwd_bytes = flow['fwd_bytes']
        features.bwd_packets = flow['bwd_packets']
        features.bwd_bytes = flow['bwd_bytes']
        
        if flow['packet_lengths']:
            import numpy as np
            lengths = np.array(flow['packet_lengths'])
            features.avg_packet_size = float(np.mean(lengths))
            
            # Separate forward and backward statistics
            # (simplified - in production, track separately)
            features.fwd_packet_length_mean = float(np.mean(lengths))
            features.fwd_packet_length_std = float(np.std(lengths))
            features.fwd_packet_length_max = float(np.max(lengths))
            features.fwd_packet_length_min = float(np.min(lengths))
    
    def get_buffer_stats(self) -> dict:
        """Get statistics about the current buffer"""
        return {
            'buffer_size': len(self.packet_buffer),
            'max_size': self.buffer_size,
            'active_flows': len(self.flows),
            'is_running': self.is_running,
        }
    
    def get_recent_packets(self, count: int = 10) -> List[NetworkPacketFeatures]:
        """Get most recent packets from buffer"""
        return list(self.packet_buffer)[-count:]
    
    def clear_old_flows(self, max_age_seconds: int = 300):
        """Remove flows older than max_age_seconds"""
        now = datetime.utcnow()
        to_remove = []
        
        for flow_key, flow_data in self.flows.items():
            age = (now - flow_data['last_time']).total_seconds()
            if age > max_age_seconds:
                to_remove.append(flow_key)
        
        for key in to_remove:
            del self.flows[key]
        
        if to_remove:
            logger.debug(f"Cleaned up {len(to_remove)} old flows")


# Simulation mode for testing
class SimulatedPacketCollector(PacketCollector):
    """Simulated packet collector for testing without network access"""
    
    def __init__(self, **kwargs):
        # Don't initialize Scapy
        self.buffer_size = kwargs.get('buffer_size', 100)
        self.callback = kwargs.get('callback')
        self.packet_buffer = deque(maxlen=self.buffer_size)
        self.flows = {}
        self.is_running = False
        logger.info("SimulatedPacketCollector initialized")
    
    def start(self):
        """Start simulated packet generation"""
        if self.is_running:
            return
        
        self.is_running = True
        logger.info("Starting simulated packet generation...")
        
        # Start generation in separate thread
        self._gen_thread = threading.Thread(target=self._generate_packets, daemon=True)
        self._gen_thread.start()
    
    def _generate_packets(self):
        """Generate simulated packets"""
        import random
        import time
        
        protocols = ['TCP', 'UDP', 'HTTP', 'HTTPS', 'DNS']
        
        while self.is_running:
            try:
                # Generate random packet
                features = NetworkPacketFeatures(
                    timestamp=datetime.utcnow(),
                    protocol=random.choice(protocols),
                    src_ip=f"192.168.1.{random.randint(1, 254)}",
                    dst_ip=f"10.0.0.{random.randint(1, 254)}",
                    src_port=random.randint(1024, 65535),
                    dst_port=random.choice([80, 443, 22, 53, 3389]),
                    packet_length=random.randint(64, 1500),
                    flow_duration=random.uniform(0.1, 10.0),
                    fwd_packets=random.randint(1, 100),
                    bwd_packets=random.randint(1, 100),
                )
                
                self.packet_buffer.append(features)
                
                if self.callback:
                    asyncio.run(self.callback(features))
                
                # Generate 100 packets per second
                time.sleep(0.01)
                
            except Exception as e:
                logger.error(f"Error generating simulated packet: {e}")

