"""
Database connection managers for PostgreSQL, Redis, and Neo4j
"""
from typing import AsyncGenerator, Optional
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase
import redis.asyncio as aioredis
from neo4j import AsyncGraphDatabase
from contextlib import asynccontextmanager
from .config import get_settings
from .logger import setup_logger

settings = get_settings()
logger = setup_logger(__name__)


# SQLAlchemy Base
class Base(DeclarativeBase):
    """Base class for SQLAlchemy models"""
    pass


# PostgreSQL Engine
engine = create_async_engine(
    settings.DATABASE_URL,
    echo=settings.DEBUG,
    pool_size=10,
    max_overflow=20,
    pool_pre_ping=True,
)

AsyncSessionLocal = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """
    Dependency to get database session
    
    Yields:
        Database session
    """
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception as e:
            await session.rollback()
            logger.error(f"Database session error: {e}")
            raise
        finally:
            await session.close()


# Redis Connection
class RedisManager:
    """Redis connection manager"""
    
    def __init__(self):
        self._redis: Optional[aioredis.Redis] = None
    
    async def connect(self):
        """Establish Redis connection"""
        if self._redis is None:
            self._redis = await aioredis.from_url(
                f"redis://{settings.REDIS_HOST}:{settings.REDIS_PORT}",
                password=settings.REDIS_PASSWORD,
                encoding="utf-8",
                decode_responses=True,
            )
            logger.info("Redis connection established")
    
    async def disconnect(self):
        """Close Redis connection"""
        if self._redis:
            await self._redis.close()
            logger.info("Redis connection closed")
    
    @property
    def client(self) -> aioredis.Redis:
        """Get Redis client"""
        if self._redis is None:
            raise RuntimeError("Redis not connected. Call connect() first.")
        return self._redis


redis_manager = RedisManager()


async def get_redis() -> aioredis.Redis:
    """
    Dependency to get Redis client
    
    Returns:
        Redis client instance
    """
    return redis_manager.client


# Neo4j Connection
class Neo4jManager:
    """Neo4j connection manager"""
    
    def __init__(self):
        self._driver = None
    
    async def connect(self):
        """Establish Neo4j connection"""
        if self._driver is None:
            self._driver = AsyncGraphDatabase.driver(
                settings.NEO4J_URI,
                auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD)
            )
            # Verify connectivity
            await self._driver.verify_connectivity()
            logger.info("Neo4j connection established")
    
    async def disconnect(self):
        """Close Neo4j connection"""
        if self._driver:
            await self._driver.close()
            logger.info("Neo4j connection closed")
    
    @asynccontextmanager
    async def get_session(self):
        """
        Get Neo4j session context manager
        
        Yields:
            Neo4j async session
        """
        if self._driver is None:
            raise RuntimeError("Neo4j not connected. Call connect() first.")
        
        async with self._driver.session() as session:
            yield session


neo4j_manager = Neo4jManager()


async def get_neo4j():
    """
    Dependency to get Neo4j manager
    
    Returns:
        Neo4j manager instance
    """
    return neo4j_manager


# Startup and shutdown events
async def init_databases():
    """Initialize all database connections"""
    logger.info("Initializing database connections...")
    await redis_manager.connect()
    await neo4j_manager.connect()
    logger.info("All database connections initialized")


async def close_databases():
    """Close all database connections"""
    logger.info("Closing database connections...")
    await redis_manager.disconnect()
    await neo4j_manager.disconnect()
    logger.info("All database connections closed")

