#!/usr/bin/env python3
"""
ML Inference Engine
Real-time machine learning inference for network intrusion detection
Processes features from Kafka and generates predictions using trained models
"""

import os
import sys
import json
import time
import logging
import threading
import queue
import pickle
import joblib
import numpy as np
import pandas as pd
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Tuple, Union
from dataclasses import dataclass
from pathlib import Path
import warnings
from collections import deque

# Suppress sklearn warnings
warnings.filterwarnings('ignore')

try:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.preprocessing import StandardScaler, LabelEncoder
    from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
except ImportError:
    print("Scikit-learn not installed. Install with: pip install scikit-learn")
    sys.exit(1)

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("ML_Inference")

@dataclass
class ModelMetrics:
    """
    Model performance metrics
    """
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    predictions_count: int
    processing_time_avg: float
    last_updated: str

@dataclass
class PredictionResult:
    """
    ML prediction result
    """
    flow_id: str
    prediction: str
    confidence: float
    probabilities: Dict[str, float]
    features_used: Dict[str, float]
    model_version: str
    processing_time_ms: float
    timestamp: str
    risk_score: float
    anomaly_indicators: List[str]

class MLInferenceEngine:
    """
    High-performance ML inference engine for real-time intrusion detection
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {
            "model_path": "./intrusion_detection_model.joblib",
            "scaler_path": "./feature_scaler.joblib",
            "label_encoder_path": "./label_encoder.joblib",
            "feature_columns_path": "./feature_columns.json",
            "model_version": "1.0.0",
            "batch_size": 100,
            "max_queue_size": 10000,
            "prediction_threshold": 0.5,
            "anomaly_threshold": 0.8,
            "performance_monitoring": True,
            "model_reload_interval": 3600,  # 1 hour
            "feature_validation": True,
            "prediction_caching": True,
            "cache_size": 1000
        }
        
        # Model components
        self.model = None
        self.scaler = None
        self.label_encoder = None
        self.feature_columns = None
        self.model_loaded = False
        self.model_load_time = None
        
        # CICIDS2017 feature names (65 features)
        self.cicids_features = [
            'Destination Port', 'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
            'Total Length of Fwd Packets', 'Total Length of Bwd Packets', 'Fwd Packet Length Max',
            'Fwd Packet Length Min', 'Fwd Packet Length Mean', 'Fwd Packet Length Std',
            'Bwd Packet Length Max', 'Bwd Packet Length Min', 'Bwd Packet Length Mean',
            'Bwd Packet Length Std', 'Flow Bytes/s', 'Flow Packets/s', 'Flow IAT Mean',
            'Flow IAT Std', 'Flow IAT Max', 'Flow IAT Min', 'Fwd IAT Total', 'Fwd IAT Mean',
            'Fwd IAT Std', 'Fwd IAT Max', 'Fwd IAT Min', 'Bwd IAT Total', 'Bwd IAT Mean',
            'Bwd IAT Std', 'Bwd IAT Max', 'Bwd IAT Min', 'Fwd PSH Flags', 'Fwd URG Flags',
            'Fwd Header Length', 'Bwd Header Length', 'Fwd Packets/s', 'Bwd Packets/s',
            'Min Packet Length', 'Max Packet Length', 'Packet Length Mean', 'Packet Length Std',
            'Packet Length Variance', 'FIN Flag Count', 'SYN Flag Count', 'RST Flag Count',
            'PSH Flag Count', 'ACK Flag Count', 'URG Flag Count', 'CWE Flag Count',
            'ECE Flag Count', 'Down/Up Ratio', 'Average Packet Size', 'Avg Fwd Segment Size',
            'Avg Bwd Segment Size', 'Fwd Header Length.1', 'Fwd Avg Bytes/Bulk',
            'Fwd Avg Packets/Bulk', 'Fwd Avg Bulk Rate', 'Bwd Avg Bytes/Bulk',
            'Bwd Avg Packets/Bulk', 'Bwd Avg Bulk Rate', 'Subflow Fwd Packets',
            'Subflow Fwd Bytes', 'Subflow Bwd Packets', 'Subflow Bwd Bytes',
            'Init_Win_bytes_forward', 'Init_Win_bytes_backward', 'act_data_pkt_fwd',
            'min_seg_size_forward', 'Active Mean', 'Active Std', 'Active Max', 'Active Min',
            'Idle Mean', 'Idle Std', 'Idle Max', 'Idle Min'
        ]
        
        # Attack classes from CICIDS2017
        self.attack_classes = [
            'BENIGN', 'BOTNET', 'DDoS', 'DoS', 'FTP-Patator', 'PortScan', 'SSH-Patator'
        ]
        
        # Processing queues
        self.feature_queue = queue.Queue(maxsize=self.config["max_queue_size"])
        self.prediction_queue = queue.Queue(maxsize=self.config["max_queue_size"])
        
        # Performance tracking
        self.metrics = ModelMetrics(
            accuracy=0.0,
            precision=0.0,
            recall=0.0,
            f1_score=0.0,
            predictions_count=0,
            processing_time_avg=0.0,
            last_updated=datetime.now().isoformat()
        )
        
        # Statistics
        self.stats = {
            "predictions_made": 0,
            "benign_predictions": 0,
            "malicious_predictions": 0,
            "high_confidence_predictions": 0,
            "processing_time_ms": deque(maxlen=1000),
            "error_count": 0,
            "model_reloads": 0,
            "cache_hits": 0,
            "cache_misses": 0
        }
        
        # Prediction cache
        self.prediction_cache = {} if self.config["prediction_caching"] else None
        
        # Threading control
        self.running = False
        self.processing_threads = []
        
        # Anomaly detection thresholds
        self.anomaly_indicators = {
            "high_packet_rate": lambda f: f.get('Flow Packets/s', 0) > 1000,
            "high_byte_rate": lambda f: f.get('Flow Bytes/s', 0) > 1000000,
            "long_duration": lambda f: f.get('Flow Duration', 0) > 300,
            "unusual_port": lambda f: f.get('Destination Port', 0) in [1433, 3389, 5432, 6379],
            "syn_flood": lambda f: f.get('SYN Flag Count', 0) > 100,
            "port_scan": lambda f: f.get('Destination Port', 0) < 1024 and f.get('Total Fwd Packets', 0) < 5
        }
    
    def load_model(self) -> bool:
        """
        Load the trained ML model and preprocessing components
        """
        try:
            start_time = time.time()
            
            # Load main model
            if os.path.exists(self.config["model_path"]):
                logger.info(f"Loading model from {self.config['model_path']}")
                self.model = joblib.load(self.config["model_path"])
                logger.info(f"Model loaded: {type(self.model).__name__}")
            else:
                logger.error(f"Model file not found: {self.config['model_path']}")
                return False
            
            # Load scaler (optional)
            if os.path.exists(self.config["scaler_path"]):
                self.scaler = joblib.load(self.config["scaler_path"])
                logger.info("Feature scaler loaded")
            else:
                logger.warning("No scaler found, using raw features")
            
            # Load label encoder (optional)
            if os.path.exists(self.config["label_encoder_path"]):
                self.label_encoder = joblib.load(self.config["label_encoder_path"])
                logger.info("Label encoder loaded")
            else:
                logger.warning("No label encoder found, using model output directly")
            
            # Load feature columns (optional)
            if os.path.exists(self.config["feature_columns_path"]):
                with open(self.config["feature_columns_path"], 'r') as f:
                    self.feature_columns = json.load(f)
                logger.info(f"Feature columns loaded: {len(self.feature_columns)} features")
            else:
                self.feature_columns = self.cicids_features
                logger.info("Using default CICIDS2017 feature columns")
            
            # Validate model
            if hasattr(self.model, 'predict') and hasattr(self.model, 'predict_proba'):
                self.model_loaded = True
                self.model_load_time = datetime.now()
                load_time = time.time() - start_time
                logger.info(f"Model loaded successfully in {load_time:.2f} seconds")
                
                # Log model information
                if hasattr(self.model, 'n_features_in_'):
                    logger.info(f"Model expects {self.model.n_features_in_} features")
                if hasattr(self.model, 'classes_'):
                    logger.info(f"Model classes: {self.model.classes_}")
                
                return True
            else:
                logger.error("Loaded model does not have required methods")
                return False
                
        except Exception as e:
            logger.error(f"Failed to load model: {e}")
            return False
    
    def preprocess_features(self, features: Dict[str, Any]) -> Optional[np.ndarray]:
        """
        Preprocess features for model inference
        
        Args:
            features: Raw feature dictionary
            
        Returns:
            Preprocessed feature array or None if validation fails
        """
        try:
            # Extract feature values in correct order
            feature_values = []
            
            for feature_name in self.feature_columns:
                value = features.get(feature_name, 0.0)
                
                # Handle missing or invalid values
                if value is None or (isinstance(value, str) and value.lower() in ['nan', 'inf', '-inf']):
                    value = 0.0
                elif isinstance(value, str):
                    try:
                        value = float(value)
                    except ValueError:
                        value = 0.0
                
                # Handle infinite values
                if np.isinf(value) or np.isnan(value):
                    value = 0.0
                
                feature_values.append(float(value))
            
            # Convert to numpy array
            feature_array = np.array(feature_values).reshape(1, -1)
            
            # Apply scaling if available
            if self.scaler is not None:
                feature_array = self.scaler.transform(feature_array)
            
            # Validate feature array
            if self.config["feature_validation"]:
                if not self._validate_features(feature_array):
                    logger.warning("Feature validation failed")
                    return None
            
            return feature_array
            
        except Exception as e:
            logger.error(f"Error preprocessing features: {e}")
            return None
    
    def _validate_features(self, features: np.ndarray) -> bool:
        """
        Validate preprocessed features
        
        Args:
            features: Preprocessed feature array
            
        Returns:
            True if features are valid
        """
        try:
            # Check for NaN or infinite values
            if np.any(np.isnan(features)) or np.any(np.isinf(features)):
                return False
            
            # Check feature count
            if features.shape[1] != len(self.feature_columns):
                logger.warning(f"Feature count mismatch: expected {len(self.feature_columns)}, got {features.shape[1]}")
                return False
            
            # Check for reasonable value ranges
            if np.any(features < -1e6) or np.any(features > 1e6):
                logger.warning("Features contain extreme values")
                return False
            
            return True
            
        except Exception as e:
            logger.error(f"Feature validation error: {e}")
            return False
    
    def predict(self, features: Dict[str, Any], flow_id: str = None) -> Optional[PredictionResult]:
        """
        Make prediction for given features
        
        Args:
            features: Feature dictionary
            flow_id: Optional flow identifier
            
        Returns:
            Prediction result or None if prediction fails
        """
        if not self.model_loaded:
            logger.error("Model not loaded")
            return None
        
        start_time = time.time()
        
        try:
            # Generate flow ID if not provided
            if flow_id is None:
                flow_id = f"flow_{int(time.time() * 1000)}"
            
            # Check cache
            if self.prediction_cache is not None:
                cache_key = self._generate_cache_key(features)
                if cache_key in self.prediction_cache:
                    self.stats["cache_hits"] += 1
                    cached_result = self.prediction_cache[cache_key]
                    cached_result.flow_id = flow_id  # Update flow ID
                    cached_result.timestamp = datetime.now().isoformat()
                    return cached_result
                else:
                    self.stats["cache_misses"] += 1
            
            # Preprocess features
            processed_features = self.preprocess_features(features)
            if processed_features is None:
                self.stats["error_count"] += 1
                return None
            
            # Make prediction
            prediction_proba = self.model.predict_proba(processed_features)[0]
            prediction_class_idx = np.argmax(prediction_proba)
            
            # Get class name
            if hasattr(self.model, 'classes_'):
                prediction_class = self.model.classes_[prediction_class_idx]
            else:
                prediction_class = self.attack_classes[prediction_class_idx] if prediction_class_idx < len(self.attack_classes) else "UNKNOWN"
            
            # Calculate confidence
            confidence = float(prediction_proba[prediction_class_idx])
            
            # Create probability dictionary
            if hasattr(self.model, 'classes_'):
                probabilities = {str(cls): float(prob) for cls, prob in zip(self.model.classes_, prediction_proba)}
            else:
                probabilities = {cls: float(prob) for cls, prob in zip(self.attack_classes[:len(prediction_proba)], prediction_proba)}
            
            # Calculate risk score
            risk_score = self._calculate_risk_score(prediction_class, confidence, features)
            
            # Detect anomaly indicators
            anomaly_indicators = self._detect_anomalies(features)
            
            # Calculate processing time
            processing_time_ms = (time.time() - start_time) * 1000
            
            # Create prediction result
            result = PredictionResult(
                flow_id=flow_id,
                prediction=str(prediction_class),
                confidence=confidence,
                probabilities=probabilities,
                features_used=features,
                model_version=self.config["model_version"],
                processing_time_ms=processing_time_ms,
                timestamp=datetime.now().isoformat(),
                risk_score=risk_score,
                anomaly_indicators=anomaly_indicators
            )
            
            # Update statistics
            self.stats["predictions_made"] += 1
            self.stats["processing_time_ms"].append(processing_time_ms)
            
            if prediction_class == "BENIGN":
                self.stats["benign_predictions"] += 1
            else:
                self.stats["malicious_predictions"] += 1
            
            if confidence > self.config["prediction_threshold"]:
                self.stats["high_confidence_predictions"] += 1
            
            # Cache result
            if self.prediction_cache is not None and len(self.prediction_cache) < self.config["cache_size"]:
                self.prediction_cache[cache_key] = result
            
            return result
            
        except Exception as e:
            logger.error(f"Prediction error: {e}")
            self.stats["error_count"] += 1
            return None
    
    def _generate_cache_key(self, features: Dict[str, Any]) -> str:
        """
        Generate cache key for features
        """
        # Use a subset of key features for caching
        key_features = [
            'Total Fwd Packets', 'Total Backward Packets',
            'Flow Duration', 'Flow Bytes/s', 'Destination Port'
        ]
        
        key_values = [str(features.get(f, 0)) for f in key_features]
        return "_".join(key_values)
    
    def _calculate_risk_score(self, prediction: str, confidence: float, features: Dict[str, Any]) -> float:
        """
        Calculate risk score based on prediction and features
        
        Args:
            prediction: Predicted class
            confidence: Prediction confidence
            features: Feature dictionary
            
        Returns:
            Risk score between 0.0 and 1.0
        """
        try:
            base_risk = 0.0
            
            # Base risk from prediction
            if prediction == "BENIGN":
                base_risk = 0.1
            elif prediction in ["DDoS", "DoS"]:
                base_risk = 0.9
            elif prediction in ["BOTNET", "PortScan"]:
                base_risk = 0.8
            elif prediction in ["FTP-Patator", "SSH-Patator"]:
                base_risk = 0.7
            else:
                base_risk = 0.5
            
            # Adjust by confidence
            risk_score = base_risk * confidence
            
            # Additional risk factors
            if features.get('Flow Packets/s', 0) > 1000:
                risk_score = min(1.0, risk_score + 0.1)
            
            if features.get('Flow Bytes/s', 0) > 1000000:
                risk_score = min(1.0, risk_score + 0.1)
            
            if features.get('SYN Flag Count', 0) > 50:
                risk_score = min(1.0, risk_score + 0.2)
            
            return float(risk_score)
            
        except Exception as e:
            logger.error(f"Risk score calculation error: {e}")
            return 0.5
    
    def _detect_anomalies(self, features: Dict[str, Any]) -> List[str]:
        """
        Detect anomaly indicators in features
        
        Args:
            features: Feature dictionary
            
        Returns:
            List of detected anomaly indicators
        """
        anomalies = []
        
        try:
            for indicator_name, check_func in self.anomaly_indicators.items():
                if check_func(features):
                    anomalies.append(indicator_name)
        except Exception as e:
            logger.error(f"Anomaly detection error: {e}")
        
        return anomalies
    
    def batch_predict(self, features_list: List[Dict[str, Any]]) -> List[Optional[PredictionResult]]:
        """
        Make batch predictions
        
        Args:
            features_list: List of feature dictionaries
            
        Returns:
            List of prediction results
        """
        results = []
        
        for i, features in enumerate(features_list):
            flow_id = f"batch_flow_{i}_{int(time.time() * 1000)}"
            result = self.predict(features, flow_id)
            results.append(result)
        
        return results
    
    def start_inference_engine(self, num_threads: int = 4) -> bool:
        """
        Start the inference engine with multiple processing threads
        
        Args:
            num_threads: Number of processing threads
        """
        try:
            # Load model
            if not self.load_model():
                return False
            
            self.running = True
            
            # Start processing threads
            for i in range(num_threads):
                thread = threading.Thread(
                    target=self._processing_worker,
                    args=(f"worker_{i}",),
                    daemon=True
                )
                thread.start()
                self.processing_threads.append(thread)
            
            # Start model reload thread
            reload_thread = threading.Thread(target=self._model_reload_worker, daemon=True)
            reload_thread.start()
            self.processing_threads.append(reload_thread)
            
            logger.info(f"ML inference engine started with {num_threads} workers")
            return True
            
        except Exception as e:
            logger.error(f"Failed to start inference engine: {e}")
            return False
    
    def _processing_worker(self, worker_name: str):
        """
        Worker thread for processing predictions
        
        Args:
            worker_name: Name of the worker thread
        """
        logger.info(f"Started processing worker: {worker_name}")
        
        while self.running:
            try:
                # Get features from queue (blocking with timeout)
                features, flow_id, callback = self.feature_queue.get(timeout=1.0)
                
                # Make prediction
                result = self.predict(features, flow_id)
                
                # Call callback if provided
                if callback and result:
                    callback(result)
                
                # Put result in output queue
                if result:
                    self.prediction_queue.put(result)
                
                self.feature_queue.task_done()
                
            except queue.Empty:
                continue
            except Exception as e:
                logger.error(f"Worker {worker_name} error: {e}")
    
    def _model_reload_worker(self):
        """
        Worker thread for periodic model reloading
        """
        while self.running:
            try:
                time.sleep(self.config["model_reload_interval"])
                
                # Check if model file has been updated
                if os.path.exists(self.config["model_path"]):
                    model_mtime = os.path.getmtime(self.config["model_path"])
                    
                    if self.model_load_time is None or model_mtime > self.model_load_time.timestamp():
                        logger.info("Reloading updated model")
                        if self.load_model():
                            self.stats["model_reloads"] += 1
                            logger.info("Model reloaded successfully")
                        else:
                            logger.error("Failed to reload model")
                
            except Exception as e:
                logger.error(f"Model reload worker error: {e}")
    
    def submit_features(self, features: Dict[str, Any], flow_id: str = None, 
                       callback: Callable = None) -> bool:
        """
        Submit features for asynchronous prediction
        
        Args:
            features: Feature dictionary
            flow_id: Optional flow identifier
            callback: Optional callback function for result
            
        Returns:
            True if features were queued successfully
        """
        try:
            self.feature_queue.put((features, flow_id, callback), timeout=1.0)
            return True
        except queue.Full:
            logger.warning("Feature queue is full, dropping request")
            return False
        except Exception as e:
            logger.error(f"Error submitting features: {e}")
            return False
    
    def get_prediction_result(self, timeout: float = 1.0) -> Optional[PredictionResult]:
        """
        Get prediction result from output queue
        
        Args:
            timeout: Timeout in seconds
            
        Returns:
            Prediction result or None if timeout
        """
        try:
            return self.prediction_queue.get(timeout=timeout)
        except queue.Empty:
            return None
    
    def stop_inference_engine(self):
        """
        Stop the inference engine
        """
        logger.info("Stopping ML inference engine")
        
        self.running = False
        
        # Wait for processing threads
        for thread in self.processing_threads:
            thread.join(timeout=5)
        
        logger.info("ML inference engine stopped")
    
    def get_stats(self) -> Dict[str, Any]:
        """
        Get inference engine statistics
        """
        stats = self.stats.copy()
        
        # Calculate average processing time
        if self.stats["processing_time_ms"]:
            stats["avg_processing_time_ms"] = np.mean(self.stats["processing_time_ms"])
            stats["max_processing_time_ms"] = np.max(self.stats["processing_time_ms"])
            stats["min_processing_time_ms"] = np.min(self.stats["processing_time_ms"])
        else:
            stats["avg_processing_time_ms"] = 0.0
            stats["max_processing_time_ms"] = 0.0
            stats["min_processing_time_ms"] = 0.0
        
        # Calculate prediction rates
        total_predictions = stats["predictions_made"]
        if total_predictions > 0:
            stats["benign_rate"] = stats["benign_predictions"] / total_predictions
            stats["malicious_rate"] = stats["malicious_predictions"] / total_predictions
            stats["high_confidence_rate"] = stats["high_confidence_predictions"] / total_predictions
        else:
            stats["benign_rate"] = 0.0
            stats["malicious_rate"] = 0.0
            stats["high_confidence_rate"] = 0.0
        
        # Add model information
        stats["model_loaded"] = self.model_loaded
        stats["model_version"] = self.config["model_version"]
        stats["feature_count"] = len(self.feature_columns) if self.feature_columns else 0
        
        return stats
    
    def health_check(self) -> Dict[str, Any]:
        """
        Perform health check on inference engine
        """
        health_status = {
            "model_loaded": self.model_loaded,
            "processing_threads": len(self.processing_threads),
            "feature_queue_size": self.feature_queue.qsize(),
            "prediction_queue_size": self.prediction_queue.qsize(),
            "error_rate": 0.0,
            "avg_processing_time": 0.0,
            "predictions_per_minute": 0.0
        }
        
        try:
            # Calculate error rate
            total_operations = self.stats["predictions_made"] + self.stats["error_count"]
            if total_operations > 0:
                health_status["error_rate"] = self.stats["error_count"] / total_operations
            
            # Calculate average processing time
            if self.stats["processing_time_ms"]:
                health_status["avg_processing_time"] = np.mean(self.stats["processing_time_ms"])
            
            # Estimate predictions per minute (rough calculation)
            if self.stats["processing_time_ms"]:
                avg_time_s = np.mean(self.stats["processing_time_ms"]) / 1000
                if avg_time_s > 0:
                    health_status["predictions_per_minute"] = 60 / avg_time_s
            
        except Exception as e:
            logger.error(f"Health check error: {e}")
        
        return health_status


if __name__ == "__main__":
    # Example usage
    config = {
        "model_path": "./intrusion_detection_model.joblib",
        "model_version": "1.0.0",
        "batch_size": 50
    }
    
    engine = MLInferenceEngine(config)
    
    try:
        # Start inference engine
        if engine.start_inference_engine(num_threads=2):
            print("ML inference engine started. Testing predictions...")
            
            # Test prediction
            test_features = {
                'Destination Port': 80,
                'Flow Duration': 1.5,
                'Total Fwd Packets': 10,
                'Total Backward Packets': 8,
                'Total Length of Fwd Packets': 1024,
                'Total Length of Bwd Packets': 512,
                'Flow Bytes/s': 1024.0,
                'Flow Packets/s': 12.0
            }
            
            # Fill remaining features with defaults
            for feature in engine.cicids_features:
                if feature not in test_features:
                    test_features[feature] = 0.0
            
            # Make prediction
            result = engine.predict(test_features, "test_flow_001")
            
            if result:
                print(f"Prediction: {result.prediction}")
                print(f"Confidence: {result.confidence:.3f}")
                print(f"Risk Score: {result.risk_score:.3f}")
                print(f"Processing Time: {result.processing_time_ms:.2f}ms")
                print(f"Anomaly Indicators: {result.anomaly_indicators}")
            
            # Print statistics
            stats = engine.get_stats()
            print(f"\nEngine Statistics: {json.dumps(stats, indent=2)}")
            
            # Health check
            health = engine.health_check()
            print(f"\nHealth Status: {json.dumps(health, indent=2)}")
        
    except KeyboardInterrupt:
        print("\nStopping inference engine...")
    finally:
        engine.stop_inference_engine()