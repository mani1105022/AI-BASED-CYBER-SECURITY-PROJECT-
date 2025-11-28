"""
Configuration management using Pydantic Settings
"""
from pydantic_settings import BaseSettings
from typing import List, Optional
from functools import lru_cache


class Settings(BaseSettings):
    """Application settings"""
    
    # Application
    APP_NAME: str = "Cybersecurity Threat Prediction Agent"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"
    
    # API Configuration
    API_HOST: str = "0.0.0.0"
    API_PORT: int = 8000
    API_SECRET_KEY: str
    API_CORS_ORIGINS: List[str] = ["http://localhost:3000"]
    
    # AWS Configuration
    AWS_REGION: str = "us-east-1"
    AWS_ACCESS_KEY_ID: Optional[str] = None
    AWS_SECRET_ACCESS_KEY: Optional[str] = None
    AWS_BEDROCK_MODEL: str = "anthropic.claude-3-sonnet-20240229-v1:0"
    
    # S3 Configuration
    S3_BUCKET_NAME: str = "cybersec-data-bucket"
    S3_MODELS_BUCKET: str = "cybersec-models"
    
    # Database Configuration
    POSTGRES_HOST: str = "localhost"
    POSTGRES_PORT: int = 5432
    POSTGRES_DB: str = "cybersec_db"
    POSTGRES_USER: str = "admin"
    POSTGRES_PASSWORD: str
    
    @property
    def DATABASE_URL(self) -> str:
        return f"postgresql+asyncpg://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}@{self.POSTGRES_HOST}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
    
    # Redis Configuration
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379
    REDIS_PASSWORD: Optional[str] = None
    
    # Neo4j Configuration
    NEO4J_URI: str = "bolt://localhost:7687"
    NEO4J_USER: str = "neo4j"
    NEO4J_PASSWORD: str
    
    # Vector Database (Pinecone)
    PINECONE_API_KEY: Optional[str] = None
    PINECONE_ENVIRONMENT: str = "us-east-1-aws"
    PINECONE_INDEX_NAME: str = "cybersec-threats"
    
    # OpenSearch (Alternative)
    OPENSEARCH_ENDPOINT: Optional[str] = None
    OPENSEARCH_USERNAME: Optional[str] = None
    OPENSEARCH_PASSWORD: Optional[str] = None
    
    # MLflow Configuration
    MLFLOW_TRACKING_URI: str = "http://localhost:5000"
    MLFLOW_EXPERIMENT_NAME: str = "cybersec-threat-detection"
    
    # Retell AI Configuration
    RETELL_API_KEY: Optional[str] = None
    RETELL_AGENT_ID: Optional[str] = None
    
    # Model Configuration
    WATCHDOG_MODEL_PATH: str = "./ml/models/watchdog_v1.pkl"
    ISOLATION_FOREST_CONTAMINATION: float = 0.01
    XGBOOST_N_ESTIMATORS: int = 100
    LSTM_SEQUENCE_LENGTH: int = 50
    
    # Feature Engineering
    SLIDING_WINDOW_SIZE: int = 100
    FEATURE_UPDATE_INTERVAL: int = 1
    
    # Security
    ENABLE_PII_MASKING: bool = True
    MAX_PROMPT_LENGTH: int = 4000
    RATE_LIMIT_PER_MINUTE: int = 60
    
    # Response Automation
    AUTO_BLOCK_THRESHOLD: float = 0.9
    REQUIRE_APPROVAL_THRESHOLD: float = 0.7
    ALERT_EMAIL: str = "soc-team@your-org.com"
    ALERT_WEBHOOK: Optional[str] = None
    
    # Monitoring
    SENTRY_DSN: Optional[str] = None
    
    class Config:
        env_file = ".env"
        case_sensitive = True


@lru_cache()
def get_settings() -> Settings:
    """Get cached settings instance"""
    return Settings()

