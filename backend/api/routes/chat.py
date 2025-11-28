"""
Chat API routes for LLM interaction
"""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import Optional, Dict, Any

from ...utils.logger import setup_logger
from ...bedrock_agent.investigator import get_investigator

logger = setup_logger(__name__)
router = APIRouter()


class ChatQuery(BaseModel):
    """Chat query model"""
    message: str
    context: Optional[Dict[str, Any]] = None


class ChatResponse(BaseModel):
    """Chat response model"""
    message: str
    timestamp: str


@router.post("/query", response_model=ChatResponse)
async def chat_query(query: ChatQuery):
    """
    Send query to AI security analyst
    
    Args:
        query: User query with optional context
        
    Returns:
        AI response
    """
    try:
        investigator = get_investigator()
        response = await investigator.chat_query(query.message, query.context)
        
        from datetime import datetime
        return ChatResponse(
            message=response,
            timestamp=datetime.utcnow().isoformat()
        )
        
    except Exception as e:
        logger.error(f"Error processing chat query: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/history")
async def get_chat_history(limit: int = 50):
    """Get chat history"""
    # In production: Fetch from database
    return {
        "history": [
            {
                "role": "user",
                "message": "What are the top threats right now?",
                "timestamp": "2024-01-15T10:30:00Z",
            },
            {
                "role": "assistant",
                "message": "Currently detecting 3 high-severity threats: 2 brute force attempts and 1 port scan.",
                "timestamp": "2024-01-15T10:30:02Z",
            }
        ]
    }

