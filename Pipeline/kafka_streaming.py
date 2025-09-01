#!/usr/bin/env python3
"""
Kafka Streaming Pipeline
Handles real-time streaming of network features from Suricata to ML inference
Provides high-throughput, fault-tolerant data streaming for intrusion detection
"""

import os
import sys
import json
import time
import logging
import threading
import queue
import asyncio
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Callable, Union
from dataclasses import dataclass, asdict
import pandas as pd
import numpy as np
from pathlib import Path

try:
    from kafka import KafkaProducer, KafkaConsumer, KafkaAdminClient
    from kafka.admin import ConfigResource, ConfigResourceType, NewTopic
    from kafka.errors import KafkaError, TopicAlreadyExistsError
except ImportError:
    print("Kafka-python not installed. Install with: pip install kafka-python")
    sys.exit(1)

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("Kafka_Streaming")

@dataclass
class NetworkFeatures:
    """
    Data class for network flow features
    """
    timestamp: str
    flow_id: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    features: Dict[str, float]
    metadata: Dict[str, Any] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'NetworkFeatures':
        return cls(**data)

@dataclass
class MLPrediction:
    """
    Data class for ML model predictions
    """
    timestamp: str
    flow_id: str
    prediction: str
    confidence: float
    probabilities: Dict[str, float]
    features_used: Dict[str, float]
    model_version: str
    processing_time_ms: float
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'MLPrediction':
        return cls(**data)

class KafkaStreamingPipeline:
    """
    High-performance Kafka streaming pipeline for real-time intrusion detection
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {
            "bootstrap_servers": ["localhost:9092"],
            "topics": {
                "raw_features": "network-features",
                "ml_predictions": "ml-predictions",
                "alerts": "security-alerts",
                "stats": "pipeline-stats"
            },
            "producer_config": {
                "acks": "all",
                "retries": 3,
                "batch_size": 16384,
                "linger_ms": 10,
                "buffer_memory": 33554432,
                "compression_type": "snappy",
                "max_in_flight_requests_per_connection": 5
            },
            "consumer_config": {
                "auto_offset_reset": "latest",
                "enable_auto_commit": True,
                "auto_commit_interval_ms": 1000,
                "session_timeout_ms": 30000,
                "heartbeat_interval_ms": 3000,
                "max_poll_records": 500,
                "fetch_min_bytes": 1,
                "fetch_max_wait_ms": 500
            },
            "topic_config": {
                "num_partitions": 3,
                "replication_factor": 1,
                "retention_ms": 86400000,  # 24 hours
                "segment_ms": 3600000,     # 1 hour
                "cleanup_policy": "delete"
            },
            "batch_size": 100,
            "max_queue_size": 10000,
            "processing_timeout": 30.0
        }
        
        self.producer = None
        self.consumers = {}
        self.admin_client = None
        self.running = False
        
        # Statistics tracking
        self.stats = {
            "messages_produced": 0,
            "messages_consumed": 0,
            "features_processed": 0,
            "predictions_generated": 0,
            "alerts_triggered": 0,
            "errors_count": 0,
            "throughput_msgs_per_sec": 0.0,
            "latency_ms": 0.0,
            "last_update": datetime.now().isoformat()
        }
        
        # Message queues for async processing
        self.feature_queue = queue.Queue(maxsize=self.config["max_queue_size"])
        self.prediction_queue = queue.Queue(maxsize=self.config["max_queue_size"])
        
        # Callbacks for message processing
        self.feature_callbacks = []
        self.prediction_callbacks = []
        self.alert_callbacks = []
    
    def initialize_kafka(self) -> bool:
        """
        Initialize Kafka producer, consumer, and admin client
        """
        try:
            # Initialize admin client
            self.admin_client = KafkaAdminClient(
                bootstrap_servers=self.config["bootstrap_servers"],
                client_id="ml-ids-admin"
            )
            
            # Create topics if they don't exist
            self._create_topics()
            
            # Initialize producer
            producer_config = {
                "bootstrap_servers": self.config["bootstrap_servers"],
                "client_id": "ml-ids-producer",
                "value_serializer": lambda v: json.dumps(v).encode('utf-8'),
                "key_serializer": lambda k: k.encode('utf-8') if k else None,
                **self.config["producer_config"]
            }
            
            self.producer = KafkaProducer(**producer_config)
            
            logger.info("Kafka producer initialized successfully")
            return True
            
        except Exception as e:
            logger.error(f"Failed to initialize Kafka: {e}")
            return False
    
    def _create_topics(self):
        """
        Create Kafka topics if they don't exist
        """
        try:
            topics_to_create = []
            
            for topic_name in self.config["topics"].values():
                topic = NewTopic(
                    name=topic_name,
                    num_partitions=self.config["topic_config"]["num_partitions"],
                    replication_factor=self.config["topic_config"]["replication_factor"],
                    topic_configs={
                        "retention.ms": str(self.config["topic_config"]["retention_ms"]),
                        "segment.ms": str(self.config["topic_config"]["segment_ms"]),
                        "cleanup.policy": self.config["topic_config"]["cleanup_policy"]
                    }
                )
                topics_to_create.append(topic)
            
            # Create topics
            result = self.admin_client.create_topics(topics_to_create, validate_only=False)
            
            for topic, future in result.items():
                try:
                    future.result()  # Block until topic is created
                    logger.info(f"Topic '{topic}' created successfully")
                except TopicAlreadyExistsError:
                    logger.info(f"Topic '{topic}' already exists")
                except Exception as e:
                    logger.error(f"Failed to create topic '{topic}': {e}")
                    
        except Exception as e:
            logger.error(f"Error creating topics: {e}")
    
    def create_consumer(self, topic: str, group_id: str, callback: Callable = None) -> bool:
        """
        Create a Kafka consumer for a specific topic
        
        Args:
            topic: Topic name to consume from
            group_id: Consumer group ID
            callback: Optional callback function for message processing
        """
        try:
            consumer_config = {
                "bootstrap_servers": self.config["bootstrap_servers"],
                "group_id": group_id,
                "client_id": f"ml-ids-consumer-{group_id}",
                "value_deserializer": lambda m: json.loads(m.decode('utf-8')),
                "key_deserializer": lambda k: k.decode('utf-8') if k else None,
                **self.config["consumer_config"]
            }
            
            consumer = KafkaConsumer(topic, **consumer_config)
            
            self.consumers[f"{topic}_{group_id}"] = {
                "consumer": consumer,
                "callback": callback,
                "thread": None
            }
            
            logger.info(f"Consumer created for topic '{topic}' with group '{group_id}'")
            return True
            
        except Exception as e:
            logger.error(f"Failed to create consumer for topic '{topic}': {e}")
            return False
    
    def start_consumer(self, topic: str, group_id: str) -> bool:
        """
        Start consuming messages from a topic
        
        Args:
            topic: Topic name
            group_id: Consumer group ID
        """
        consumer_key = f"{topic}_{group_id}"
        
        if consumer_key not in self.consumers:
            logger.error(f"Consumer not found for topic '{topic}' and group '{group_id}'")
            return False
        
        try:
            consumer_info = self.consumers[consumer_key]
            
            # Start consumer thread
            consumer_info["thread"] = threading.Thread(
                target=self._consume_messages,
                args=(consumer_info["consumer"], consumer_info["callback"]),
                daemon=True
            )
            consumer_info["thread"].start()
            
            logger.info(f"Started consumer for topic '{topic}'")
            return True
            
        except Exception as e:
            logger.error(f"Failed to start consumer for topic '{topic}': {e}")
            return False
    
    def _consume_messages(self, consumer: KafkaConsumer, callback: Callable = None):
        """
        Consume messages from Kafka topic
        
        Args:
            consumer: Kafka consumer instance
            callback: Optional callback function
        """
        try:
            while self.running:
                message_batch = consumer.poll(timeout_ms=1000)
                
                for topic_partition, messages in message_batch.items():
                    for message in messages:
                        try:
                            # Update statistics
                            self.stats["messages_consumed"] += 1
                            
                            # Process message
                            if callback:
                                callback(message.value, message.key, message.timestamp)
                            
                        except Exception as e:
                            logger.error(f"Error processing message: {e}")
                            self.stats["errors_count"] += 1
                
                # Update throughput statistics
                self._update_throughput_stats()
                
        except Exception as e:
            logger.error(f"Error in message consumption: {e}")
    
    def produce_features(self, features: Union[NetworkFeatures, Dict[str, Any]], 
                        key: str = None) -> bool:
        """
        Produce network features to Kafka
        
        Args:
            features: Network features data
            key: Optional message key
        """
        try:
            if isinstance(features, NetworkFeatures):
                message_data = features.to_dict()
            else:
                message_data = features
            
            # Add timestamp if not present
            if "timestamp" not in message_data:
                message_data["timestamp"] = datetime.now().isoformat()
            
            # Send to Kafka
            future = self.producer.send(
                self.config["topics"]["raw_features"],
                value=message_data,
                key=key
            )
            
            # Optional: Wait for confirmation (blocking)
            # future.get(timeout=10)
            
            self.stats["messages_produced"] += 1
            self.stats["features_processed"] += 1
            
            return True
            
        except Exception as e:
            logger.error(f"Failed to produce features: {e}")
            self.stats["errors_count"] += 1
            return False
    
    def produce_prediction(self, prediction: Union[MLPrediction, Dict[str, Any]], 
                          key: str = None) -> bool:
        """
        Produce ML prediction to Kafka
        
        Args:
            prediction: ML prediction data
            key: Optional message key
        """
        try:
            if isinstance(prediction, MLPrediction):
                message_data = prediction.to_dict()
            else:
                message_data = prediction
            
            # Add timestamp if not present
            if "timestamp" not in message_data:
                message_data["timestamp"] = datetime.now().isoformat()
            
            # Send to Kafka
            future = self.producer.send(
                self.config["topics"]["ml_predictions"],
                value=message_data,
                key=key
            )
            
            self.stats["messages_produced"] += 1
            self.stats["predictions_generated"] += 1
            
            return True
            
        except Exception as e:
            logger.error(f"Failed to produce prediction: {e}")
            self.stats["errors_count"] += 1
            return False
    
    def produce_alert(self, alert_data: Dict[str, Any], key: str = None) -> bool:
        """
        Produce security alert to Kafka
        
        Args:
            alert_data: Alert information
            key: Optional message key
        """
        try:
            # Add timestamp if not present
            if "timestamp" not in alert_data:
                alert_data["timestamp"] = datetime.now().isoformat()
            
            # Send to Kafka
            future = self.producer.send(
                self.config["topics"]["alerts"],
                value=alert_data,
                key=key
            )
            
            self.stats["messages_produced"] += 1
            self.stats["alerts_triggered"] += 1
            
            return True
            
        except Exception as e:
            logger.error(f"Failed to produce alert: {e}")
            self.stats["errors_count"] += 1
            return False
    
    def batch_produce_features(self, features_list: List[Union[NetworkFeatures, Dict[str, Any]]]) -> int:
        """
        Batch produce multiple feature sets
        
        Args:
            features_list: List of feature data
            
        Returns:
            Number of successfully produced messages
        """
        success_count = 0
        
        for features in features_list:
            if self.produce_features(features):
                success_count += 1
        
        # Flush producer to ensure messages are sent
        self.producer.flush()
        
        return success_count
    
    def register_feature_callback(self, callback: Callable[[Dict[str, Any], str, int], None]):
        """
        Register callback for feature message processing
        
        Args:
            callback: Function to call with (message_value, message_key, timestamp)
        """
        self.feature_callbacks.append(callback)
    
    def register_prediction_callback(self, callback: Callable[[Dict[str, Any], str, int], None]):
        """
        Register callback for prediction message processing
        
        Args:
            callback: Function to call with (message_value, message_key, timestamp)
        """
        self.prediction_callbacks.append(callback)
    
    def register_alert_callback(self, callback: Callable[[Dict[str, Any], str, int], None]):
        """
        Register callback for alert message processing
        
        Args:
            callback: Function to call with (message_value, message_key, timestamp)
        """
        self.alert_callbacks.append(callback)
    
    def _update_throughput_stats(self):
        """
        Update throughput and latency statistics
        """
        current_time = datetime.now()
        
        # Calculate messages per second (simple moving average)
        if hasattr(self, '_last_stats_update'):
            time_diff = (current_time - self._last_stats_update).total_seconds()
            if time_diff > 0:
                msg_diff = self.stats["messages_consumed"] - getattr(self, '_last_msg_count', 0)
                self.stats["throughput_msgs_per_sec"] = msg_diff / time_diff
        
        self._last_stats_update = current_time
        self._last_msg_count = self.stats["messages_consumed"]
        self.stats["last_update"] = current_time.isoformat()
    
    def start_pipeline(self) -> bool:
        """
        Start the complete Kafka streaming pipeline
        """
        try:
            # Initialize Kafka
            if not self.initialize_kafka():
                return False
            
            self.running = True
            
            # Create consumers for different topics
            self.create_consumer(
                self.config["topics"]["raw_features"],
                "feature-processor",
                self._process_feature_message
            )
            
            self.create_consumer(
                self.config["topics"]["ml_predictions"],
                "prediction-processor",
                self._process_prediction_message
            )
            
            self.create_consumer(
                self.config["topics"]["alerts"],
                "alert-processor",
                self._process_alert_message
            )
            
            # Start consumers
            self.start_consumer(self.config["topics"]["raw_features"], "feature-processor")
            self.start_consumer(self.config["topics"]["ml_predictions"], "prediction-processor")
            self.start_consumer(self.config["topics"]["alerts"], "alert-processor")
            
            # Start statistics reporting thread
            self.stats_thread = threading.Thread(target=self._report_stats, daemon=True)
            self.stats_thread.start()
            
            logger.info("Kafka streaming pipeline started successfully")
            return True
            
        except Exception as e:
            logger.error(f"Failed to start Kafka pipeline: {e}")
            return False
    
    def _process_feature_message(self, message_value: Dict[str, Any], message_key: str, timestamp: int):
        """
        Process feature messages
        """
        for callback in self.feature_callbacks:
            try:
                callback(message_value, message_key, timestamp)
            except Exception as e:
                logger.error(f"Error in feature callback: {e}")
    
    def _process_prediction_message(self, message_value: Dict[str, Any], message_key: str, timestamp: int):
        """
        Process prediction messages
        """
        for callback in self.prediction_callbacks:
            try:
                callback(message_value, message_key, timestamp)
            except Exception as e:
                logger.error(f"Error in prediction callback: {e}")
    
    def _process_alert_message(self, message_value: Dict[str, Any], message_key: str, timestamp: int):
        """
        Process alert messages
        """
        for callback in self.alert_callbacks:
            try:
                callback(message_value, message_key, timestamp)
            except Exception as e:
                logger.error(f"Error in alert callback: {e}")
    
    def _report_stats(self):
        """
        Periodically report pipeline statistics
        """
        while self.running:
            try:
                # Produce statistics to Kafka
                stats_data = self.get_stats()
                self.producer.send(
                    self.config["topics"]["stats"],
                    value=stats_data
                )
                
                logger.info(f"Pipeline Stats: {json.dumps(stats_data, indent=2)}")
                
            except Exception as e:
                logger.error(f"Error reporting stats: {e}")
            
            time.sleep(10)  # Report every 10 seconds
    
    def stop_pipeline(self):
        """
        Stop the Kafka streaming pipeline
        """
        logger.info("Stopping Kafka streaming pipeline")
        
        self.running = False
        
        # Close producer
        if self.producer:
            self.producer.flush()
            self.producer.close()
        
        # Close consumers
        for consumer_info in self.consumers.values():
            if consumer_info["consumer"]:
                consumer_info["consumer"].close()
            if consumer_info["thread"]:
                consumer_info["thread"].join(timeout=5)
        
        # Close admin client
        if self.admin_client:
            self.admin_client.close()
        
        logger.info("Kafka streaming pipeline stopped")
    
    def get_stats(self) -> Dict[str, Any]:
        """
        Get pipeline statistics
        """
        return self.stats.copy()
    
    def health_check(self) -> Dict[str, Any]:
        """
        Perform health check on Kafka components
        """
        health_status = {
            "kafka_connection": False,
            "producer_status": False,
            "consumer_count": 0,
            "topics_available": [],
            "last_message_time": None,
            "error_rate": 0.0
        }
        
        try:
            # Check Kafka connection
            if self.admin_client:
                metadata = self.admin_client.describe_cluster()
                health_status["kafka_connection"] = True
            
            # Check producer
            if self.producer:
                health_status["producer_status"] = True
            
            # Check consumers
            health_status["consumer_count"] = len(self.consumers)
            
            # Check topics
            if self.admin_client:
                topics = self.admin_client.list_topics()
                health_status["topics_available"] = list(topics)
            
            # Calculate error rate
            total_messages = self.stats["messages_produced"] + self.stats["messages_consumed"]
            if total_messages > 0:
                health_status["error_rate"] = self.stats["errors_count"] / total_messages
            
        except Exception as e:
            logger.error(f"Health check failed: {e}")
        
        return health_status


if __name__ == "__main__":
    # Example usage
    config = {
        "bootstrap_servers": ["localhost:9092"],
        "topics": {
            "raw_features": "network-features",
            "ml_predictions": "ml-predictions",
            "alerts": "security-alerts",
            "stats": "pipeline-stats"
        }
    }
    
    pipeline = KafkaStreamingPipeline(config)
    
    # Example feature callback
    def process_features(message_value, message_key, timestamp):
        print(f"Received features: {message_value.get('flow_id', 'unknown')}")
    
    # Example prediction callback
    def process_predictions(message_value, message_key, timestamp):
        prediction = message_value.get('prediction', 'unknown')
        confidence = message_value.get('confidence', 0.0)
        print(f"Prediction: {prediction} (confidence: {confidence:.2f})")
    
    # Register callbacks
    pipeline.register_feature_callback(process_features)
    pipeline.register_prediction_callback(process_predictions)
    
    try:
        # Start pipeline
        if pipeline.start_pipeline():
            print("Kafka streaming pipeline started. Press Ctrl+C to stop.")
            
            # Example: Produce some test data
            test_features = NetworkFeatures(
                timestamp=datetime.now().isoformat(),
                flow_id="test_flow_001",
                src_ip="192.168.1.100",
                dst_ip="10.0.0.1",
                src_port=12345,
                dst_port=80,
                protocol="TCP",
                features={
                    "Total Fwd Packets": 10,
                    "Total Backward Packets": 8,
                    "Flow Duration": 1.5,
                    "Flow Bytes/s": 1024.0
                }
            )
            
            # Produce test features
            pipeline.produce_features(test_features)
            
            # Keep running
            while True:
                time.sleep(1)
        
    except KeyboardInterrupt:
        print("\nStopping pipeline...")
    finally:
        pipeline.stop_pipeline()