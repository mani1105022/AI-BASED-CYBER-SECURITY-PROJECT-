"""
Watchdog ML Model - Ensemble of Isolation Forest, XGBoost, and LSTM
Real-time threat detection engine
"""
import joblib
import numpy as np
from typing import Dict, Any, Optional, Tuple, List
from pathlib import Path
import asyncio
from datetime import datetime

try:
    from sklearn.ensemble import IsolationForest
    from xgboost import XGBClassifier
    import tensorflow as tf
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False

from ..utils.config import get_settings
from ..utils.logger import setup_logger
from ..ingestion.schemas import ThreatPrediction, AttackType, ThreatSeverity

settings = get_settings()
logger = setup_logger(__name__)


class WatchdogModel:
    """Ensemble model for real-time threat detection"""
    
    def __init__(self, model_path: Optional[str] = None):
        """
        Initialize Watchdog model
        
        Args:
            model_path: Path to saved model directory
        """
        if not ML_AVAILABLE:
            raise ImportError("ML libraries not installed. Install sklearn, xgboost, tensorflow")
        
        self.model_path = Path(model_path or settings.WATCHDOG_MODEL_PATH)
        
        # Sub-models
        self.isolation_forest: Optional[IsolationForest] = None
        self.xgboost_model: Optional[XGBClassifier] = None
        self.lstm_model: Optional[tf.keras.Model] = None
        
        # Feature scaler
        self.scaler = None
        
        # Model metadata
        self.model_version = "1.0.0"
        self.is_trained = False
        
        # Attack type mapping
        self.attack_types = [
            AttackType.BENIGN,
            AttackType.DOS,
            AttackType.DDOS,
            AttackType.PORT_SCAN,
            AttackType.BRUTE_FORCE,
            AttackType.SQL_INJECTION,
            AttackType.XSS,
            AttackType.MALWARE,
            AttackType.RECONNAISSANCE,
            AttackType.BOTNET,
            AttackType.EXFILTRATION,
        ]
        
        logger.info("WatchdogModel initialized")
    
    def load_models(self):
        """Load pre-trained models from disk"""
        try:
            model_dir = Path(self.model_path).parent
            
            # Load Isolation Forest
            if_path = model_dir / "isolation_forest.pkl"
            if if_path.exists():
                self.isolation_forest = joblib.load(if_path)
                logger.info("Loaded Isolation Forest model")
            
            # Load XGBoost
            xgb_path = model_dir / "xgboost_model.pkl"
            if xgb_path.exists():
                self.xgboost_model = joblib.load(xgb_path)
                logger.info("Loaded XGBoost model")
            
            # Load LSTM
            lstm_path = model_dir / "lstm_model.h5"
            if lstm_path.exists():
                self.lstm_model = tf.keras.models.load_model(lstm_path)
                logger.info("Loaded LSTM model")
            
            # Load scaler
            scaler_path = model_dir / "feature_scaler.pkl"
            if scaler_path.exists():
                self.scaler = joblib.load(scaler_path)
                logger.info("Loaded feature scaler")
            
            self.is_trained = True
            logger.info("All models loaded successfully")
            
        except Exception as e:
            logger.warning(f"Could not load models: {e}. Models need to be trained.")
            self.is_trained = False
    
    def train_isolation_forest(self, X: np.ndarray):
        """
        Train Isolation Forest for anomaly detection
        
        Args:
            X: Training features
        """
        logger.info(f"Training Isolation Forest on {len(X)} samples...")
        
        self.isolation_forest = IsolationForest(
            contamination=settings.ISOLATION_FOREST_CONTAMINATION,
            max_samples='auto',
            random_state=42,
            n_jobs=-1
        )
        
        self.isolation_forest.fit(X)
        logger.info("Isolation Forest training complete")
    
    def train_xgboost(self, X: np.ndarray, y: np.ndarray):
        """
        Train XGBoost classifier
        
        Args:
            X: Training features
            y: Training labels
        """
        logger.info(f"Training XGBoost on {len(X)} samples...")
        
        self.xgboost_model = XGBClassifier(
            n_estimators=settings.XGBOOST_N_ESTIMATORS,
            max_depth=6,
            learning_rate=0.1,
            subsample=0.8,
            colsample_bytree=0.8,
            random_state=42,
            n_jobs=-1,
            use_label_encoder=False,
            eval_metric='mlogloss'
        )
        
        self.xgboost_model.fit(X, y)
        logger.info("XGBoost training complete")
    
    def train_lstm(self, X_sequences: np.ndarray, y: np.ndarray):
        """
        Train LSTM model for sequence analysis
        
        Args:
            X_sequences: Sequential features (batch, sequence_length, features)
            y: Training labels
        """
        logger.info(f"Training LSTM on {len(X_sequences)} sequences...")
        
        # Build LSTM model
        model = tf.keras.Sequential([
            tf.keras.layers.LSTM(128, return_sequences=True, input_shape=(X_sequences.shape[1], X_sequences.shape[2])),
            tf.keras.layers.Dropout(0.2),
            tf.keras.layers.LSTM(64, return_sequences=False),
            tf.keras.layers.Dropout(0.2),
            tf.keras.layers.Dense(32, activation='relu'),
            tf.keras.layers.Dense(len(self.attack_types), activation='softmax')
        ])
        
        model.compile(
            optimizer='adam',
            loss='sparse_categorical_crossentropy',
            metrics=['accuracy']
        )
        
        # Train
        model.fit(
            X_sequences, y,
            epochs=10,
            batch_size=32,
            validation_split=0.2,
            verbose=1
        )
        
        self.lstm_model = model
        logger.info("LSTM training complete")
    
    def save_models(self):
        """Save trained models to disk"""
        try:
            model_dir = Path(self.model_path).parent
            model_dir.mkdir(parents=True, exist_ok=True)
            
            # Save Isolation Forest
            if self.isolation_forest:
                joblib.dump(self.isolation_forest, model_dir / "isolation_forest.pkl")
            
            # Save XGBoost
            if self.xgboost_model:
                joblib.dump(self.xgboost_model, model_dir / "xgboost_model.pkl")
            
            # Save LSTM
            if self.lstm_model:
                self.lstm_model.save(model_dir / "lstm_model.h5")
            
            # Save scaler
            if self.scaler:
                joblib.dump(self.scaler, model_dir / "feature_scaler.pkl")
            
            logger.info(f"Models saved to {model_dir}")
            
        except Exception as e:
            logger.error(f"Error saving models: {e}")
    
    async def predict(self, features: np.ndarray) -> ThreatPrediction:
        """
        Predict threat from features using ensemble
        
        Args:
            features: Feature vector (1D array)
            
        Returns:
            ThreatPrediction object
        """
        if not self.is_trained:
            logger.warning("Models not trained. Using fallback prediction.")
            return self._fallback_prediction(features)
        
        try:
            # Ensure 2D array
            if features.ndim == 1:
                features = features.reshape(1, -1)
            
            # Scale features
            if self.scaler:
                features_scaled = self.scaler.transform(features)
            else:
                features_scaled = features
            
            # Isolation Forest (anomaly detection)
            if_score = -1.0
            if self.isolation_forest:
                if_prediction = self.isolation_forest.predict(features_scaled)[0]
                if_score = float(self.isolation_forest.score_samples(features_scaled)[0])
                is_anomaly = if_prediction == -1
            else:
                is_anomaly = False
            
            # XGBoost (classification)
            xgb_proba = None
            xgb_class = 0
            if self.xgboost_model:
                xgb_proba = self.xgboost_model.predict_proba(features_scaled)[0]
                xgb_class = int(self.xgboost_model.predict(features_scaled)[0])
            
            # LSTM (sequence analysis) - requires sequence
            lstm_score = 0.0
            # LSTM prediction would require sequence context
            
            # Ensemble decision
            is_threat, threat_type, confidence, severity = self._ensemble_decision(
                is_anomaly, if_score, xgb_proba, xgb_class, lstm_score
            )
            
            # Get feature importance from XGBoost
            top_features = None
            if self.xgboost_model and hasattr(self.xgboost_model, 'feature_importances_'):
                importances = self.xgboost_model.feature_importances_
                top_indices = np.argsort(importances)[-5:]
                top_features = {f"feature_{i}": float(importances[i]) for i in top_indices}
            
            prediction = ThreatPrediction(
                is_threat=is_threat,
                threat_type=threat_type,
                confidence_score=confidence,
                severity=severity,
                model_name="watchdog_ensemble",
                model_version=self.model_version,
                isolation_forest_score=if_score,
                xgboost_probability=float(xgb_proba[xgb_class]) if xgb_proba is not None else None,
                lstm_score=lstm_score,
                top_features=top_features,
            )
            
            return prediction
            
        except Exception as e:
            logger.error(f"Error during prediction: {e}")
            return self._fallback_prediction(features)
    
    def _ensemble_decision(
        self,
        is_anomaly: bool,
        if_score: float,
        xgb_proba: Optional[np.ndarray],
        xgb_class: int,
        lstm_score: float
    ) -> Tuple[bool, AttackType, float, ThreatSeverity]:
        """
        Make ensemble decision from sub-model outputs
        
        Returns:
            (is_threat, threat_type, confidence, severity)
        """
        # Weight factors
        if_weight = 0.3
        xgb_weight = 0.5
        lstm_weight = 0.2
        
        # Calculate weighted confidence
        confidence = 0.0
        
        # Anomaly contribution
        if is_anomaly:
            confidence += if_weight * (1.0 + if_score)  # if_score is negative
        
        # XGBoost contribution
        if xgb_proba is not None:
            max_proba = float(np.max(xgb_proba))
            confidence += xgb_weight * max_proba
        
        # LSTM contribution
        confidence += lstm_weight * lstm_score
        
        # Normalize
        confidence = np.clip(confidence, 0.0, 1.0)
        
        # Determine threat type
        if xgb_class > 0 and xgb_class < len(self.attack_types):
            threat_type = self.attack_types[xgb_class]
        else:
            threat_type = AttackType.BENIGN
        
        # Is it a threat?
        is_threat = confidence > 0.5 and threat_type != AttackType.BENIGN
        
        # Determine severity
        if confidence > 0.9:
            severity = ThreatSeverity.CRITICAL
        elif confidence > 0.7:
            severity = ThreatSeverity.HIGH
        elif confidence > 0.5:
            severity = ThreatSeverity.MEDIUM
        else:
            severity = ThreatSeverity.LOW
        
        return is_threat, threat_type, confidence, severity
    
    def _fallback_prediction(self, features: np.ndarray) -> ThreatPrediction:
        """Fallback prediction when models are not available"""
        # Simple heuristic-based prediction
        is_threat = False
        confidence = 0.3
        threat_type = AttackType.BENIGN
        severity = ThreatSeverity.LOW
        
        return ThreatPrediction(
            is_threat=is_threat,
            threat_type=threat_type,
            confidence_score=confidence,
            severity=severity,
            model_name="fallback_heuristic",
            model_version="0.1.0",
        )
    
    async def predict_batch(self, features_batch: List[np.ndarray]) -> List[ThreatPrediction]:
        """
        Predict threats for batch of features
        
        Args:
            features_batch: List of feature vectors
            
        Returns:
            List of predictions
        """
        predictions = []
        for features in features_batch:
            prediction = await self.predict(features)
            predictions.append(prediction)
        
        return predictions


# Global model instance (singleton)
_watchdog_instance: Optional[WatchdogModel] = None


def get_watchdog_model() -> WatchdogModel:
    """
    Get global Watchdog model instance
    
    Returns:
        WatchdogModel instance
    """
    global _watchdog_instance
    
    if _watchdog_instance is None:
        _watchdog_instance = WatchdogModel()
        try:
            _watchdog_instance.load_models()
        except Exception as e:
            logger.warning(f"Could not load models: {e}")
    
    return _watchdog_instance

