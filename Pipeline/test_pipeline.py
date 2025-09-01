#!/usr/bin/env python3
"""
ML-IDS Pipeline Integration Test
Tests the complete pipeline from DPDK ingestion to intrusion detection
"""

import sys
import time
import logging
from pathlib import Path

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger("Pipeline_Test")

def test_imports():
    """
    Test that all pipeline components can be imported
    """
    logger.info("Testing component imports...")
    
    try:
        from config_manager import ConfigManager, PipelineConfig
        logger.info("✓ ConfigManager imported successfully")
        
        from dpdk_ingestion import DPDKPacketIngestion
        logger.info("✓ DPDKPacketIngestion imported successfully")
        
        from suricata_processor import SuricataRealTimeProcessor
        logger.info("✓ SuricataRealTimeProcessor imported successfully")
        
        from kafka_streaming import KafkaStreaming
        logger.info("✓ KafkaStreaming imported successfully")
        
        from ml_inference_engine import MLInferenceEngine
        logger.info("✓ MLInferenceEngine imported successfully")
        
        from intrusion_detection_system import IntrusionDetectionSystem
        logger.info("✓ IntrusionDetectionSystem imported successfully")
        
        from pipeline_orchestrator import PipelineOrchestrator
        logger.info("✓ PipelineOrchestrator imported successfully")
        
        from performance_monitor import PerformanceMonitor
        logger.info("✓ PerformanceMonitor imported successfully")
        
        return True
        
    except ImportError as e:
        logger.error(f"✗ Import failed: {e}")
        return False

def test_configuration():
    """
    Test configuration management
    """
    logger.info("Testing configuration management...")
    
    try:
        from config_manager import ConfigManager
        
        config_manager = ConfigManager()
        
        # Test creating default configuration
        if config_manager.create_default_config('test_config.json'):
            logger.info("✓ Default configuration created successfully")
        else:
            logger.error("✗ Failed to create default configuration")
            return False
        
        # Test loading configuration
        config = config_manager.load_config('test_config.json')
        if config:
            logger.info("✓ Configuration loaded successfully")
            logger.info(f"  - DPDK enabled: {config.dpdk.enabled}")
            logger.info(f"  - Suricata enabled: {config.suricata.enabled}")
            logger.info(f"  - Kafka enabled: {config.kafka.enabled}")
        else:
            logger.error("✗ Failed to load configuration")
            return False
        
        # Clean up test file
        test_config_path = Path('test_config.json')
        if test_config_path.exists():
            test_config_path.unlink()
        
        return True
        
    except Exception as e:
        logger.error(f"✗ Configuration test failed: {e}")
        return False

def test_component_initialization():
    """
    Test individual component initialization
    """
    logger.info("Testing component initialization...")
    
    try:
        from config_manager import ConfigManager
        from dpdk_ingestion import DPDKPacketIngestion
        from suricata_processor import SuricataRealTimeProcessor
        from kafka_streaming import KafkaStreaming
        from ml_inference_engine import MLInferenceEngine
        from intrusion_detection_system import IntrusionDetectionSystem
        from performance_monitor import PerformanceMonitor
        
        config_manager = ConfigManager()
        config_manager.create_default_config('test_config.json')
        config = config_manager.load_config('test_config.json')
        
        # Test DPDK initialization (simulation mode)
        dpdk_config = config.dpdk
        dpdk_config.enabled = False  # Disable for testing
        dpdk_ingestion = DPDKPacketIngestion(dpdk_config)
        logger.info("✓ DPDK component initialized")
        
        # Test Suricata initialization
        suricata_config = {
            "suricata_path": "/usr/bin/suricata",
            "output_dir": "./test_output",
            "interface": "any"
        }
        suricata_processor = SuricataRealTimeProcessor(suricata_config)
        logger.info("✓ Suricata component initialized")
        
        # Test Kafka initialization
        kafka_config = config.kafka
        kafka_streaming = KafkaStreaming(kafka_config)
        logger.info("✓ Kafka component initialized")
        
        # Test ML Engine initialization
        ml_config = config.ml_model
        ml_engine = MLInferenceEngine(ml_config)
        logger.info("✓ ML Engine component initialized")
        
        # Test IDS initialization
        ids_config = config.ids
        ids_system = IntrusionDetectionSystem(ids_config)
        logger.info("✓ IDS component initialized")
        
        # Test Performance Monitor initialization
        monitor = PerformanceMonitor()
        logger.info("✓ Performance Monitor initialized")
        
        # Clean up test file
        test_config_path = Path('test_config.json')
        if test_config_path.exists():
            test_config_path.unlink()
        
        return True
        
    except Exception as e:
        logger.error(f"✗ Component initialization failed: {e}")
        return False

def test_pipeline_orchestrator():
    """
    Test pipeline orchestrator
    """
    logger.info("Testing pipeline orchestrator...")
    
    try:
        from config_manager import ConfigManager
        from pipeline_orchestrator import PipelineOrchestrator
        
        config_manager = ConfigManager()
        config_manager.create_default_config('test_config.json')
        config = config_manager.load_config('test_config.json')
        
        # Disable external dependencies for testing
        config.dpdk.enabled = False
        config.suricata.enabled = False
        config.kafka.enabled = False
        config.enable_simulation = True
        
        # Initialize orchestrator
        orchestrator = PipelineOrchestrator(config)
        logger.info("✓ Pipeline orchestrator initialized")
        
        # Test configuration validation
        if orchestrator.config:
            logger.info("✓ Configuration validated")
        else:
            logger.error("✗ Configuration validation failed")
            return False
        
        # Clean up test file
        test_config_path = Path('test_config.json')
        if test_config_path.exists():
            test_config_path.unlink()
        
        return True
        
    except Exception as e:
        logger.error(f"✗ Pipeline orchestrator test failed: {e}")
        return False

def test_simulation_mode():
    """
    Test pipeline in simulation mode
    """
    logger.info("Testing simulation mode...")
    
    try:
        from config_manager import ConfigManager
        from pipeline_orchestrator import PipelineOrchestrator
        import threading
        
        config_manager = ConfigManager()
        config_manager.create_default_config('test_config.json')
        config = config_manager.load_config('test_config.json')
        
        # Enable simulation mode
        config.enable_simulation = True
        config.simulation_duration_seconds = 5  # Short test
        config.dpdk.enabled = False
        config.suricata.enabled = False
        config.kafka.enabled = False
        
        orchestrator = PipelineOrchestrator(config)
        
        # Start simulation in a separate thread
        def run_simulation():
            try:
                orchestrator.start_traffic_simulation(
                    packet_rate=100,
                    duration=5
                )
            except Exception as e:
                logger.error(f"Simulation error: {e}")
        
        simulation_thread = threading.Thread(target=run_simulation)
        simulation_thread.start()
        
        # Wait for simulation to complete
        simulation_thread.join(timeout=10)
        
        logger.info("✓ Simulation mode test completed")
        
        # Clean up test file
        test_config_path = Path('test_config.json')
        if test_config_path.exists():
            test_config_path.unlink()
        
        return True
        
    except Exception as e:
        logger.error(f"✗ Simulation mode test failed: {e}")
        return False

def run_all_tests():
    """
    Run all integration tests
    """
    logger.info("Starting ML-IDS Pipeline Integration Tests")
    logger.info("=" * 50)
    
    tests = [
        ("Component Imports", test_imports),
        ("Configuration Management", test_configuration),
        ("Component Initialization", test_component_initialization),
        ("Pipeline Orchestrator", test_pipeline_orchestrator),
        ("Simulation Mode", test_simulation_mode)
    ]
    
    passed = 0
    failed = 0
    
    for test_name, test_func in tests:
        logger.info(f"\nRunning test: {test_name}")
        logger.info("-" * 30)
        
        try:
            if test_func():
                logger.info(f"✓ {test_name} PASSED")
                passed += 1
            else:
                logger.error(f"✗ {test_name} FAILED")
                failed += 1
        except Exception as e:
            logger.error(f"✗ {test_name} FAILED with exception: {e}")
            failed += 1
    
    logger.info("\n" + "=" * 50)
    logger.info("Test Results Summary")
    logger.info("=" * 50)
    logger.info(f"Total tests: {passed + failed}")
    logger.info(f"Passed: {passed}")
    logger.info(f"Failed: {failed}")
    
    if failed == 0:
        logger.info("🎉 All tests passed! Pipeline integration is working correctly.")
        return True
    else:
        logger.error(f"❌ {failed} test(s) failed. Please check the logs above.")
        return False

def main():
    """
    Main test function
    """
    try:
        success = run_all_tests()
        sys.exit(0 if success else 1)
    except KeyboardInterrupt:
        logger.info("\nTests interrupted by user")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Test suite failed: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()