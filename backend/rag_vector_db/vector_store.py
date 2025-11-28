"""
Vector store integration for Pinecone and OpenSearch
"""
from typing import List, Dict, Any, Optional
from abc import ABC, abstractmethod
import numpy as np

from ..utils.config import get_settings
from ..utils.logger import setup_logger
from ..ingestion.schemas import EmbeddingRecord

settings = get_settings()
logger = setup_logger(__name__)


class VectorStore(ABC):
    """Abstract base class for vector stores"""
    
    @abstractmethod
    async def upsert(self, embeddings: List[EmbeddingRecord]) -> bool:
        """Insert or update embeddings"""
        pass
    
    @abstractmethod
    async def query(
        self,
        query_embedding: List[float],
        top_k: int = 5,
        filter_dict: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """Query similar vectors"""
        pass
    
    @abstractmethod
    async def delete(self, ids: List[str]) -> bool:
        """Delete vectors by ID"""
        pass


class PineconeVectorStore(VectorStore):
    """Pinecone vector store implementation"""
    
    def __init__(self):
        """Initialize Pinecone client"""
        try:
            import pinecone
            
            pinecone.init(
                api_key=settings.PINECONE_API_KEY,
                environment=settings.PINECONE_ENVIRONMENT
            )
            
            # Get or create index
            if settings.PINECONE_INDEX_NAME not in pinecone.list_indexes():
                pinecone.create_index(
                    name=settings.PINECONE_INDEX_NAME,
                    dimension=768,  # Titan embeddings dimension
                    metric="cosine"
                )
                logger.info(f"Created Pinecone index: {settings.PINECONE_INDEX_NAME}")
            
            self.index = pinecone.Index(settings.PINECONE_INDEX_NAME)
            logger.info("Pinecone vector store initialized")
            
        except ImportError:
            raise ImportError("Pinecone not installed. Install with: pip install pinecone-client")
        except Exception as e:
            logger.error(f"Error initializing Pinecone: {e}")
            raise
    
    async def upsert(self, embeddings: List[EmbeddingRecord]) -> bool:
        """
        Insert or update embeddings in Pinecone
        
        Args:
            embeddings: List of embedding records
            
        Returns:
            Success status
        """
        try:
            vectors = [
                (
                    emb.id,
                    emb.embedding,
                    {
                        'text': emb.text,
                        'source': emb.source,
                        'created_at': emb.created_at.isoformat(),
                        **emb.metadata
                    }
                )
                for emb in embeddings
            ]
            
            # Upsert in batches of 100
            batch_size = 100
            for i in range(0, len(vectors), batch_size):
                batch = vectors[i:i+batch_size]
                self.index.upsert(vectors=batch)
                logger.debug(f"Upserted batch {i//batch_size + 1}/{(len(vectors)-1)//batch_size + 1}")
            
            logger.info(f"Successfully upserted {len(embeddings)} embeddings to Pinecone")
            return True
            
        except Exception as e:
            logger.error(f"Error upserting to Pinecone: {e}")
            return False
    
    async def query(
        self,
        query_embedding: List[float],
        top_k: int = 5,
        filter_dict: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """
        Query similar vectors from Pinecone
        
        Args:
            query_embedding: Query vector
            top_k: Number of results to return
            filter_dict: Metadata filters
            
        Returns:
            List of matching results with scores
        """
        try:
            results = self.index.query(
                vector=query_embedding,
                top_k=top_k,
                include_metadata=True,
                filter=filter_dict
            )
            
            matches = []
            for match in results['matches']:
                matches.append({
                    'id': match['id'],
                    'score': match['score'],
                    'metadata': match['metadata'],
                    'text': match['metadata'].get('text', ''),
                })
            
            logger.debug(f"Query returned {len(matches)} results")
            return matches
            
        except Exception as e:
            logger.error(f"Error querying Pinecone: {e}")
            return []
    
    async def delete(self, ids: List[str]) -> bool:
        """
        Delete vectors from Pinecone
        
        Args:
            ids: List of vector IDs to delete
            
        Returns:
            Success status
        """
        try:
            self.index.delete(ids=ids)
            logger.info(f"Deleted {len(ids)} vectors from Pinecone")
            return True
        except Exception as e:
            logger.error(f"Error deleting from Pinecone: {e}")
            return False


class OpenSearchVectorStore(VectorStore):
    """OpenSearch vector store implementation"""
    
    def __init__(self):
        """Initialize OpenSearch client"""
        try:
            from opensearchpy import OpenSearch, RequestsHttpConnection
            from requests_aws4auth import AWS4Auth
            import boto3
            
            # AWS authentication
            credentials = boto3.Session().get_credentials()
            awsauth = AWS4Auth(
                credentials.access_key,
                credentials.secret_key,
                settings.AWS_REGION,
                'es',
                session_token=credentials.token
            )
            
            # OpenSearch client
            self.client = OpenSearch(
                hosts=[{'host': settings.OPENSEARCH_ENDPOINT.replace('https://', ''), 'port': 443}],
                http_auth=awsauth,
                use_ssl=True,
                verify_certs=True,
                connection_class=RequestsHttpConnection
            )
            
            # Index name
            self.index_name = "cybersec-threats"
            
            # Create index if not exists
            if not self.client.indices.exists(index=self.index_name):
                self._create_index()
            
            logger.info("OpenSearch vector store initialized")
            
        except ImportError:
            raise ImportError("OpenSearch dependencies not installed. Install with: pip install opensearch-py requests-aws4auth")
        except Exception as e:
            logger.error(f"Error initializing OpenSearch: {e}")
            raise
    
    def _create_index(self):
        """Create OpenSearch index with k-NN mapping"""
        index_body = {
            "settings": {
                "index": {
                    "knn": True,
                    "knn.algo_param.ef_search": 512
                }
            },
            "mappings": {
                "properties": {
                    "embedding": {
                        "type": "knn_vector",
                        "dimension": 768,
                        "method": {
                            "name": "hnsw",
                            "space_type": "cosinesimil",
                            "engine": "nmslib"
                        }
                    },
                    "text": {"type": "text"},
                    "source": {"type": "keyword"},
                    "created_at": {"type": "date"},
                    "metadata": {"type": "object", "enabled": True}
                }
            }
        }
        
        self.client.indices.create(index=self.index_name, body=index_body)
        logger.info(f"Created OpenSearch index: {self.index_name}")
    
    async def upsert(self, embeddings: List[EmbeddingRecord]) -> bool:
        """
        Insert or update embeddings in OpenSearch
        
        Args:
            embeddings: List of embedding records
            
        Returns:
            Success status
        """
        try:
            from opensearchpy.helpers import bulk
            
            actions = [
                {
                    "_index": self.index_name,
                    "_id": emb.id,
                    "_source": {
                        "embedding": emb.embedding,
                        "text": emb.text,
                        "source": emb.source,
                        "created_at": emb.created_at.isoformat(),
                        "metadata": emb.metadata
                    }
                }
                for emb in embeddings
            ]
            
            success, failed = bulk(self.client, actions)
            logger.info(f"Upserted {success} embeddings to OpenSearch, {len(failed)} failed")
            return len(failed) == 0
            
        except Exception as e:
            logger.error(f"Error upserting to OpenSearch: {e}")
            return False
    
    async def query(
        self,
        query_embedding: List[float],
        top_k: int = 5,
        filter_dict: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """
        Query similar vectors from OpenSearch
        
        Args:
            query_embedding: Query vector
            top_k: Number of results to return
            filter_dict: Metadata filters
            
        Returns:
            List of matching results with scores
        """
        try:
            query_body = {
                "size": top_k,
                "query": {
                    "knn": {
                        "embedding": {
                            "vector": query_embedding,
                            "k": top_k
                        }
                    }
                }
            }
            
            # Add filters if provided
            if filter_dict:
                query_body["query"] = {
                    "bool": {
                        "must": [query_body["query"]],
                        "filter": [
                            {"term": {key: value}}
                            for key, value in filter_dict.items()
                        ]
                    }
                }
            
            response = self.client.search(index=self.index_name, body=query_body)
            
            matches = []
            for hit in response['hits']['hits']:
                matches.append({
                    'id': hit['_id'],
                    'score': hit['_score'],
                    'metadata': hit['_source'].get('metadata', {}),
                    'text': hit['_source'].get('text', ''),
                })
            
            logger.debug(f"Query returned {len(matches)} results")
            return matches
            
        except Exception as e:
            logger.error(f"Error querying OpenSearch: {e}")
            return []
    
    async def delete(self, ids: List[str]) -> bool:
        """
        Delete vectors from OpenSearch
        
        Args:
            ids: List of vector IDs to delete
            
        Returns:
            Success status
        """
        try:
            from opensearchpy.helpers import bulk
            
            actions = [
                {
                    "_op_type": "delete",
                    "_index": self.index_name,
                    "_id": doc_id
                }
                for doc_id in ids
            ]
            
            success, failed = bulk(self.client, actions, raise_on_error=False)
            logger.info(f"Deleted {success} vectors from OpenSearch")
            return len(failed) == 0
            
        except Exception as e:
            logger.error(f"Error deleting from OpenSearch: {e}")
            return False


# Factory function
def get_vector_store() -> VectorStore:
    """
    Get vector store instance based on configuration
    
    Returns:
        VectorStore instance
    """
    if settings.PINECONE_API_KEY:
        return PineconeVectorStore()
    elif settings.OPENSEARCH_ENDPOINT:
        return OpenSearchVectorStore()
    else:
        raise ValueError("No vector store configured. Set PINECONE_API_KEY or OPENSEARCH_ENDPOINT")

