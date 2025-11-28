"""
Static data ingestion from CICIDS2017, UNSW-NB15 datasets
Processes CSV/PCAP files and generates embeddings
"""
import pandas as pd
import numpy as np
from typing import List, Dict, Any, Optional
from pathlib import Path
import asyncio
from datetime import datetime
import hashlib
import boto3
from botocore.exceptions import ClientError

from ..utils.config import get_settings
from ..utils.logger import setup_logger
from .schemas import DatasetRecord, NetworkPacketFeatures, EmbeddingRecord

settings = get_settings()
logger = setup_logger(__name__)


class StaticDataIngestion:
    """Handle static dataset ingestion and preprocessing"""
    
    def __init__(self):
        self.s3_client = None
        if settings.AWS_ACCESS_KEY_ID:
            self.s3_client = boto3.client(
                's3',
                region_name=settings.AWS_REGION,
                aws_access_key_id=settings.AWS_ACCESS_KEY_ID,
                aws_secret_access_key=settings.AWS_SECRET_ACCESS_KEY
            )
    
    async def watch_s3_bucket(self, bucket_name: str, prefix: str = ""):
        """
        Watch S3 bucket for new files
        
        Args:
            bucket_name: S3 bucket name
            prefix: Object key prefix
        """
        logger.info(f"Watching S3 bucket: {bucket_name}/{prefix}")
        
        while True:
            try:
                response = self.s3_client.list_objects_v2(
                    Bucket=bucket_name,
                    Prefix=prefix
                )
                
                if 'Contents' in response:
                    for obj in response['Contents']:
                        key = obj['Key']
                        if key.endswith(('.csv', '.json', '.pcap')):
                            logger.info(f"Processing new file: {key}")
                            await self.process_s3_file(bucket_name, key)
                
                # Check every 60 seconds
                await asyncio.sleep(60)
                
            except ClientError as e:
                logger.error(f"S3 error: {e}")
                await asyncio.sleep(60)
    
    async def process_s3_file(self, bucket: str, key: str):
        """
        Download and process file from S3
        
        Args:
            bucket: S3 bucket name
            key: Object key
        """
        try:
            # Download file
            local_path = f"/tmp/{Path(key).name}"
            self.s3_client.download_file(bucket, key, local_path)
            
            # Process based on file type
            if key.endswith('.csv'):
                await self.ingest_csv(local_path)
            elif key.endswith('.json'):
                await self.ingest_json(local_path)
            elif key.endswith('.pcap'):
                await self.ingest_pcap(local_path)
            
            logger.info(f"Successfully processed: {key}")
            
        except Exception as e:
            logger.error(f"Error processing {key}: {e}")
    
    async def ingest_csv(self, file_path: str, dataset_name: str = "unknown") -> List[NetworkPacketFeatures]:
        """
        Ingest CSV dataset (CICIDS2017, UNSW-NB15)
        
        Args:
            file_path: Path to CSV file
            dataset_name: Name of the dataset
            
        Returns:
            List of processed network features
        """
        logger.info(f"Ingesting CSV: {file_path}")
        
        try:
            # Read CSV with pandas
            df = pd.read_csv(file_path)
            logger.info(f"Loaded {len(df)} records from {file_path}")
            
            # Clean column names
            df.columns = df.columns.str.strip().str.lower().str.replace(' ', '_')
            
            # Detect dataset type
            if 'label' in df.columns:
                if any('BENIGN' in str(val) or 'DDoS' in str(val) for val in df['label'].unique()):
                    dataset_name = "cicids2017"
                else:
                    dataset_name = "unsw-nb15"
            
            # Convert to NetworkPacketFeatures
            features_list = []
            
            for idx, row in df.iterrows():
                try:
                    features = self._map_row_to_features(row, dataset_name)
                    features_list.append(features)
                except Exception as e:
                    logger.warning(f"Error processing row {idx}: {e}")
                    continue
                
                # Log progress every 1000 records
                if (idx + 1) % 1000 == 0:
                    logger.info(f"Processed {idx + 1}/{len(df)} records")
            
            logger.info(f"Successfully ingested {len(features_list)} features")
            return features_list
            
        except Exception as e:
            logger.error(f"Error ingesting CSV {file_path}: {e}")
            raise
    
    def _map_row_to_features(self, row: pd.Series, dataset_name: str) -> NetworkPacketFeatures:
        """
        Map dataset row to NetworkPacketFeatures
        
        Args:
            row: Pandas series representing a row
            dataset_name: Dataset identifier
            
        Returns:
            NetworkPacketFeatures instance
        """
        # Common field mappings
        field_mappings = {
            'cicids2017': {
                'src_ip': ['source_ip', 'src_ip', 'source'],
                'dst_ip': ['destination_ip', 'dst_ip', 'destination'],
                'src_port': ['source_port', 'src_port'],
                'dst_port': ['destination_port', 'dst_port'],
                'protocol': ['protocol', 'proto'],
                'packet_length': ['total_length_of_fwd_packets', 'packet_length', 'tot_fwd_pkts'],
                'flow_duration': ['flow_duration'],
            },
            'unsw-nb15': {
                'src_ip': ['srcip', 'src_ip'],
                'dst_ip': ['dstip', 'dst_ip'],
                'src_port': ['sport', 'src_port'],
                'dst_port': ['dsport', 'dst_port'],
                'protocol': ['proto', 'protocol'],
                'packet_length': ['sbytes', 'packet_size'],
            }
        }
        
        mappings = field_mappings.get(dataset_name, field_mappings['cicids2017'])
        
        def get_value(field_options: List[str], default=None):
            """Get value from row using multiple field name options"""
            for field in field_options:
                if field in row.index:
                    val = row[field]
                    if pd.notna(val):
                        return val
            return default
        
        # Extract features
        features_dict = {
            'timestamp': datetime.utcnow(),
            'src_ip': str(get_value(mappings['src_ip'], '0.0.0.0')),
            'dst_ip': str(get_value(mappings['dst_ip'], '0.0.0.0')),
            'src_port': int(get_value(mappings['src_port'], 0)),
            'dst_port': int(get_value(mappings['dst_port'], 0)),
            'protocol': self._map_protocol(str(get_value(mappings['protocol'], 'TCP'))),
            'packet_length': int(get_value(mappings['packet_length'], 0)),
            'flow_duration': float(get_value(mappings.get('flow_duration', []), 0.0)),
        }
        
        # Add additional numerical features if available
        numerical_fields = [
            'fwd_packets', 'bwd_packets', 'flow_pkts_per_sec',
            'flow_bytes_per_sec', 'fwd_packet_length_mean',
            'syn_flag_count', 'ack_flag_count'
        ]
        
        for field in numerical_fields:
            if field in row.index and pd.notna(row[field]):
                features_dict[field] = float(row[field])
        
        return NetworkPacketFeatures(**features_dict)
    
    def _map_protocol(self, protocol_str: str) -> str:
        """Map protocol string to ProtocolType"""
        protocol_upper = str(protocol_str).upper().strip()
        
        # Protocol number to name mapping
        protocol_numbers = {
            '6': 'TCP',
            '17': 'UDP',
            '1': 'ICMP',
        }
        
        if protocol_upper in protocol_numbers:
            return protocol_numbers[protocol_upper]
        
        # Return as-is if valid, otherwise OTHER
        valid_protocols = ['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'DNS', 'SSH', 'FTP', 'SMTP']
        return protocol_upper if protocol_upper in valid_protocols else 'OTHER'
    
    async def ingest_json(self, file_path: str) -> List[NetworkPacketFeatures]:
        """
        Ingest JSON log file
        
        Args:
            file_path: Path to JSON file
            
        Returns:
            List of processed network features
        """
        logger.info(f"Ingesting JSON: {file_path}")
        
        try:
            # Read JSON
            with open(file_path, 'r') as f:
                import json
                data = json.load(f)
            
            # Handle both single object and array
            if not isinstance(data, list):
                data = [data]
            
            features_list = []
            for record in data:
                # Convert JSON to NetworkPacketFeatures
                try:
                    features = NetworkPacketFeatures(**record)
                    features_list.append(features)
                except Exception as e:
                    logger.warning(f"Error parsing JSON record: {e}")
            
            logger.info(f"Successfully ingested {len(features_list)} JSON records")
            return features_list
            
        except Exception as e:
            logger.error(f"Error ingesting JSON {file_path}: {e}")
            raise
    
    async def ingest_pcap(self, file_path: str) -> List[NetworkPacketFeatures]:
        """
        Ingest PCAP file using pyshark
        
        Args:
            file_path: Path to PCAP file
            
        Returns:
            List of processed network features
        """
        logger.info(f"Ingesting PCAP: {file_path}")
        
        try:
            import pyshark
            
            # Open PCAP file
            capture = pyshark.FileCapture(file_path)
            
            features_list = []
            for packet in capture:
                try:
                    features = self._parse_packet(packet)
                    if features:
                        features_list.append(features)
                except Exception as e:
                    logger.debug(f"Error parsing packet: {e}")
                    continue
            
            capture.close()
            logger.info(f"Successfully ingested {len(features_list)} packets from PCAP")
            return features_list
            
        except ImportError:
            logger.error("pyshark not available. Install with: pip install pyshark")
            raise
        except Exception as e:
            logger.error(f"Error ingesting PCAP {file_path}: {e}")
            raise
    
    def _parse_packet(self, packet) -> Optional[NetworkPacketFeatures]:
        """Parse pyshark packet to NetworkPacketFeatures"""
        try:
            # Extract basic info
            features_dict = {
                'timestamp': datetime.fromtimestamp(float(packet.sniff_timestamp)),
                'packet_length': int(packet.length),
            }
            
            # IP layer
            if hasattr(packet, 'ip'):
                features_dict['src_ip'] = packet.ip.src
                features_dict['dst_ip'] = packet.ip.dst
                features_dict['protocol'] = 'TCP'  # Default
            else:
                return None
            
            # Transport layer
            if hasattr(packet, 'tcp'):
                features_dict['protocol'] = 'TCP'
                features_dict['src_port'] = int(packet.tcp.srcport)
                features_dict['dst_port'] = int(packet.tcp.dstport)
            elif hasattr(packet, 'udp'):
                features_dict['protocol'] = 'UDP'
                features_dict['src_port'] = int(packet.udp.srcport)
                features_dict['dst_port'] = int(packet.udp.dstport)
            elif hasattr(packet, 'icmp'):
                features_dict['protocol'] = 'ICMP'
            
            return NetworkPacketFeatures(**features_dict)
            
        except Exception as e:
            logger.debug(f"Error parsing packet: {e}")
            return None
    
    def generate_embedding_id(self, text: str) -> str:
        """Generate unique ID for embedding"""
        return hashlib.sha256(text.encode()).hexdigest()[:16]
    
    async def generate_embeddings(
        self,
        features_list: List[NetworkPacketFeatures],
        batch_size: int = 100
    ) -> List[EmbeddingRecord]:
        """
        Generate embeddings using Amazon Titan
        
        Args:
            features_list: List of network features
            batch_size: Batch size for processing
            
        Returns:
            List of embedding records
        """
        logger.info(f"Generating embeddings for {len(features_list)} features")
        
        try:
            # Initialize Bedrock client
            bedrock = boto3.client(
                service_name='bedrock-runtime',
                region_name=settings.AWS_REGION,
                aws_access_key_id=settings.AWS_ACCESS_KEY_ID,
                aws_secret_access_key=settings.AWS_SECRET_ACCESS_KEY
            )
            
            embeddings = []
            
            # Process in batches
            for i in range(0, len(features_list), batch_size):
                batch = features_list[i:i+batch_size]
                
                for features in batch:
                    # Create text representation
                    text = self._features_to_text(features)
                    
                    # Generate embedding using Titan
                    response = bedrock.invoke_model(
                        modelId='amazon.titan-embed-text-v1',
                        body={
                            "inputText": text
                        }
                    )
                    
                    embedding_vector = response['embedding']
                    
                    # Create embedding record
                    embedding_record = EmbeddingRecord(
                        id=self.generate_embedding_id(text),
                        embedding=embedding_vector,
                        text=text,
                        metadata=features.dict(),
                        source="dataset"
                    )
                    
                    embeddings.append(embedding_record)
                
                logger.info(f"Generated embeddings for {min(i+batch_size, len(features_list))}/{len(features_list)}")
            
            return embeddings
            
        except Exception as e:
            logger.error(f"Error generating embeddings: {e}")
            # Fallback to simple embeddings
            return await self._generate_simple_embeddings(features_list)
    
    async def _generate_simple_embeddings(self, features_list: List[NetworkPacketFeatures]) -> List[EmbeddingRecord]:
        """Generate simple numerical embeddings as fallback"""
        embeddings = []
        
        for features in features_list:
            text = self._features_to_text(features)
            
            # Simple embedding: normalized feature values
            embedding_vector = [
                features.packet_length / 1500.0,  # Normalize by typical MTU
                features.flow_duration / 100.0,
                features.fwd_packets / 100.0,
                features.bwd_packets / 100.0,
                # Add more normalized features...
            ]
            
            # Pad to fixed size (768 dimensions like Titan)
            embedding_vector.extend([0.0] * (768 - len(embedding_vector)))
            
            embedding_record = EmbeddingRecord(
                id=self.generate_embedding_id(text),
                embedding=embedding_vector[:768],
                text=text,
                metadata=features.dict(),
                source="dataset"
            )
            
            embeddings.append(embedding_record)
        
        return embeddings
    
    def _features_to_text(self, features: NetworkPacketFeatures) -> str:
        """Convert features to text representation for embedding"""
        return f"""
        Network traffic from {features.src_ip}:{features.src_port} to {features.dst_ip}:{features.dst_port}
        Protocol: {features.protocol}
        Packet length: {features.packet_length} bytes
        Flow duration: {features.flow_duration}s
        Forward packets: {features.fwd_packets}, Backward packets: {features.bwd_packets}
        """

