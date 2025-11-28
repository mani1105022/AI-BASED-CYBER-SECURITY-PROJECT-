"""
Training script for Watchdog ML models
Trains Isolation Forest, XGBoost, and LSTM models on CICIDS2017/UNSW-NB15 datasets
"""
import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), '../..'))

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
import joblib
import mlflow
import mlflow.sklearn
import mlflow.tensorflow
from pathlib import Path

from backend.models.watchdog import WatchdogModel
from backend.utils.logger import setup_logger

logger = setup_logger(__name__)


def load_dataset(dataset_path: str) -> tuple:
    """Load and preprocess dataset"""
    logger.info(f"Loading dataset from {dataset_path}")
    
    # For demonstration - in production, load actual CICIDS2017 or UNSW-NB15
    df = pd.read_csv(dataset_path)
    
    # Separate features and labels
    X = df.drop(['label'], axis=1, errors='ignore')
    y = df['label'] if 'label' in df.columns else None
    
    # Handle missing values
    X = X.fillna(0)
    
    # Select numeric columns only
    X = X.select_dtypes(include=[np.number])
    
    logger.info(f"Loaded {len(X)} samples with {X.shape[1]} features")
    
    return X, y


def train_models(X_train, X_test, y_train, y_test, model_path: str):
    """Train all Watchdog models"""
    
    # Initialize MLflow
    mlflow.set_experiment("cybersec-threat-detection")
    
    with mlflow.start_run():
        # Log parameters
        mlflow.log_param("training_samples", len(X_train))
        mlflow.log_param("test_samples", len(X_test))
        mlflow.log_param("features", X_train.shape[1])
        
        # Initialize Watchdog
        watchdog = WatchdogModel(model_path)
        
        # Feature scaling
        scaler = StandardScaler()
        X_train_scaled = scaler.fit_transform(X_train)
        X_test_scaled = scaler.transform(X_test)
        
        watchdog.scaler = scaler
        
        # Train Isolation Forest
        logger.info("Training Isolation Forest...")
        watchdog.train_isolation_forest(X_train_scaled)
        
        # Evaluate Isolation Forest
        if_predictions = watchdog.isolation_forest.predict(X_test_scaled)
        if_anomalies = (if_predictions == -1).sum()
        mlflow.log_metric("isolation_forest_anomalies", if_anomalies)
        logger.info(f"Isolation Forest detected {if_anomalies} anomalies")
        
        # Train XGBoost
        if y_train is not None:
            logger.info("Training XGBoost...")
            
            # Encode labels
            from sklearn.preprocessing import LabelEncoder
            le = LabelEncoder()
            y_train_encoded = le.fit_transform(y_train)
            y_test_encoded = le.transform(y_test)
            
            watchdog.train_xgboost(X_train_scaled, y_train_encoded)
            
            # Evaluate XGBoost
            xgb_predictions = watchdog.xgboost_model.predict(X_test_scaled)
            xgb_accuracy = accuracy_score(y_test_encoded, xgb_predictions)
            
            mlflow.log_metric("xgboost_accuracy", xgb_accuracy)
            logger.info(f"XGBoost accuracy: {xgb_accuracy:.4f}")
            
            # Classification report
            logger.info("\nClassification Report:")
            print(classification_report(y_test_encoded, xgb_predictions, 
                                       target_names=le.classes_))
        
        # Train LSTM (on sequences)
        # logger.info("Training LSTM...")
        # Create sequences from data (simplified)
        # watchdog.train_lstm(sequences, y_train)
        
        # Save models
        logger.info(f"Saving models to {model_path}")
        watchdog.save_models()
        
        # Log models to MLflow
        mlflow.sklearn.log_model(watchdog.isolation_forest, "isolation_forest")
        mlflow.sklearn.log_model(watchdog.xgboost_model, "xgboost")
        
        logger.info("Training complete!")
        
        return watchdog


def main():
    """Main training function"""
    # Paths
    data_dir = Path("data/raw")
    model_dir = Path("ml/models")
    model_dir.mkdir(parents=True, exist_ok=True)
    
    # Check for dataset
    dataset_files = list(data_dir.glob("*.csv"))
    
    if not dataset_files:
        logger.warning("No dataset files found. Creating synthetic data for demonstration...")
        
        # Create synthetic dataset
        np.random.seed(42)
        n_samples = 10000
        n_features = 28  # Match our feature engineering output
        
        X = np.random.randn(n_samples, n_features)
        
        # Create labels (80% benign, 20% threats)
        y = np.random.choice(['Benign', 'DoS', 'Port Scan', 'Brute Force'], 
                            size=n_samples, 
                            p=[0.8, 0.1, 0.05, 0.05])
        
        # Save synthetic dataset
        df = pd.DataFrame(X, columns=[f'feature_{i}' for i in range(n_features)])
        df['label'] = y
        synthetic_path = data_dir / "synthetic_dataset.csv"
        df.to_csv(synthetic_path, index=False)
        
        dataset_path = synthetic_path
        logger.info(f"Created synthetic dataset: {synthetic_path}")
    else:
        dataset_path = dataset_files[0]
        logger.info(f"Using dataset: {dataset_path}")
    
    # Load data
    X, y = load_dataset(str(dataset_path))
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y if y is not None else None
    )
    
    # Train models
    model_path = str(model_dir / "watchdog_v1.pkl")
    watchdog = train_models(X_train, X_test, y_train, y_test, model_path)
    
    logger.info("="*50)
    logger.info("Training pipeline completed successfully!")
    logger.info(f"Models saved to: {model_dir}")
    logger.info("="*50)


if __name__ == "__main__":
    main()

