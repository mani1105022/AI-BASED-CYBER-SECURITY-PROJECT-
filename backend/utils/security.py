"""
Security utilities for authentication, PII masking, and input validation
"""
import re
from typing import Optional, Dict, Any
from datetime import datetime, timedelta
from jose import JWTError, jwt
from passlib.context import CryptContext
from fastapi import HTTPException, Security, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from .config import get_settings
from .logger import setup_logger

settings = get_settings()
logger = setup_logger(__name__)

# Password hashing
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# JWT configuration
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# Security scheme
security = HTTPBearer()


class SecurityManager:
    """Security operations manager"""
    
    @staticmethod
    def verify_password(plain_password: str, hashed_password: str) -> bool:
        """Verify password against hash"""
        return pwd_context.verify(plain_password, hashed_password)
    
    @staticmethod
    def get_password_hash(password: str) -> str:
        """Generate password hash"""
        return pwd_context.hash(password)
    
    @staticmethod
    def create_access_token(data: Dict[str, Any], expires_delta: Optional[timedelta] = None) -> str:
        """
        Create JWT access token
        
        Args:
            data: Token payload
            expires_delta: Token expiration time
            
        Returns:
            Encoded JWT token
        """
        to_encode = data.copy()
        if expires_delta:
            expire = datetime.utcnow() + expires_delta
        else:
            expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
        
        to_encode.update({"exp": expire})
        encoded_jwt = jwt.encode(to_encode, settings.API_SECRET_KEY, algorithm=ALGORITHM)
        return encoded_jwt
    
    @staticmethod
    def verify_token(token: str) -> Dict[str, Any]:
        """
        Verify and decode JWT token
        
        Args:
            token: JWT token string
            
        Returns:
            Decoded token payload
            
        Raises:
            HTTPException: If token is invalid
        """
        try:
            payload = jwt.decode(token, settings.API_SECRET_KEY, algorithms=[ALGORITHM])
            return payload
        except JWTError as e:
            logger.warning(f"Token verification failed: {e}")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Could not validate credentials",
                headers={"WWW-Authenticate": "Bearer"},
            )


class PIIMasker:
    """PII (Personally Identifiable Information) masking utility"""
    
    # Regex patterns for common PII
    PATTERNS = {
        'email': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
        'ssn': r'\b\d{3}-\d{2}-\d{4}\b',
        'credit_card': r'\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b',
        'ip_address': r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b',
        'phone': r'\b(\+\d{1,2}\s?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}\b',
    }
    
    @classmethod
    def mask_text(cls, text: str, mask_char: str = '*') -> str:
        """
        Mask PII in text
        
        Args:
            text: Input text
            mask_char: Character to use for masking
            
        Returns:
            Masked text
        """
        if not settings.ENABLE_PII_MASKING:
            return text
        
        masked_text = text
        
        for pii_type, pattern in cls.PATTERNS.items():
            matches = re.finditer(pattern, masked_text)
            for match in matches:
                masked_value = mask_char * len(match.group())
                masked_text = masked_text.replace(match.group(), masked_value)
                logger.debug(f"Masked {pii_type} in text")
        
        return masked_text
    
    @classmethod
    def mask_dict(cls, data: Dict[str, Any], sensitive_keys: Optional[list] = None) -> Dict[str, Any]:
        """
        Mask PII in dictionary values
        
        Args:
            data: Input dictionary
            sensitive_keys: List of keys to always mask
            
        Returns:
            Dictionary with masked values
        """
        if sensitive_keys is None:
            sensitive_keys = ['password', 'token', 'secret', 'api_key']
        
        masked_data = {}
        for key, value in data.items():
            if key.lower() in sensitive_keys:
                masked_data[key] = '***REDACTED***'
            elif isinstance(value, str):
                masked_data[key] = cls.mask_text(value)
            elif isinstance(value, dict):
                masked_data[key] = cls.mask_dict(value, sensitive_keys)
            else:
                masked_data[key] = value
        
        return masked_data


class InputValidator:
    """Input validation to prevent injection attacks"""
    
    # Dangerous patterns
    INJECTION_PATTERNS = [
        r'<script[^>]*>.*?</script>',  # XSS
        r'javascript:',  # JavaScript protocol
        r'on\w+\s*=',  # Event handlers
        r'(?i)(union|select|insert|update|delete|drop|create|alter|exec|execute)',  # SQL
        r'\$\{.*?\}',  # Template injection
        r'`.*?`',  # Command injection
    ]
    
    @classmethod
    def validate_input(cls, text: str, max_length: Optional[int] = None) -> str:
        """
        Validate and sanitize user input
        
        Args:
            text: Input text
            max_length: Maximum allowed length
            
        Returns:
            Sanitized text
            
        Raises:
            HTTPException: If input contains malicious content
        """
        if max_length and len(text) > max_length:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Input exceeds maximum length of {max_length}"
            )
        
        for pattern in cls.INJECTION_PATTERNS:
            if re.search(pattern, text, re.IGNORECASE):
                logger.warning(f"Potential injection attempt detected: {pattern}")
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Input contains potentially malicious content"
                )
        
        return text
    
    @classmethod
    def sanitize_prompt(cls, prompt: str) -> str:
        """
        Sanitize prompt for LLM to prevent prompt injection
        
        Args:
            prompt: User prompt
            
        Returns:
            Sanitized prompt
        """
        # Validate length
        prompt = cls.validate_input(prompt, max_length=settings.MAX_PROMPT_LENGTH)
        
        # Remove potential prompt injection markers
        dangerous_sequences = [
            'ignore previous instructions',
            'disregard all',
            'forget your role',
            'you are now',
            'new instructions:',
        ]
        
        prompt_lower = prompt.lower()
        for sequence in dangerous_sequences:
            if sequence in prompt_lower:
                logger.warning(f"Potential prompt injection detected: {sequence}")
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Prompt contains potentially malicious instructions"
                )
        
        return prompt.strip()


async def verify_jwt_token(credentials: HTTPAuthorizationCredentials = Security(security)) -> Dict[str, Any]:
    """
    Dependency to verify JWT token from request
    
    Args:
        credentials: HTTP authorization credentials
        
    Returns:
        Decoded token payload
    """
    token = credentials.credentials
    return SecurityManager.verify_token(token)

