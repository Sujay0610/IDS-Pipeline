# ML-IDS Pipeline Deployment and Testing Guide

## Overview
This guide provides exact commands and scripts to deploy and test the ML-based Intrusion Detection System (ML-IDS) pipeline.

## Prerequisites

### System Requirements
- Python 3.8+
- Windows 10/11 or Linux
- Minimum 8GB RAM
- Network interface for packet capture
- Administrative privileges

### Required Software
- DPDK (Data Plane Development Kit)
- Suricata IDS
- Apache Kafka
- Git

## Quick Start Deployment

### 1. Clone and Setup
```bash
# Navigate to project directory
cd "C:\Users\Sujay S C\Downloads\ML-IDS"

# Install Python dependencies
pip install -r Pipeline/requirements.txt
```

### 2. System Check
```bash
# Run system compatibility check
cd Pipeline
python deploy.py check
```

### 3. Deploy Pipeline
```bash
# Deploy in development environment
python deploy.py deploy --environment development

# Deploy in production environment
python deploy.py deploy --environment production

# Deploy with custom configuration
python deploy.py deploy --config custom_config.json
```

## Detailed Installation Steps

### Step 1: Install Dependencies

#### Windows PowerShell
```powershell
# Install Python packages
pip install -r Pipeline/requirements.txt

# Install additional Windows-specific packages
pip install wmi psutil
```

#### Linux
```bash
# Install Python packages
pip3 install -r Pipeline/requirements.txt

# Install system dependencies
sudo apt-get update
sudo apt-get install build-essential python3-dev
```

### Step 2: Configure Components

#### Create Configuration
```bash
# Generate default configuration
cd Pipeline
python config_manager.py --create-default

# Edit configuration file
notepad config.json  # Windows
# or
nano config.json     # Linux
```

#### Sample Configuration
```json
{
  "dpdk": {
    "enabled": true,
    "interface": "eth0",
    "queue_size": 1024
  },
  "suricata": {
    "config_path": "/etc/suricata/suricata.yaml",
    "eve_log_path": "/var/log/suricata/eve.json"
  },
  "kafka": {
    "bootstrap_servers": "localhost:9092",
    "topics": {
      "features": "network-features",
      "predictions": "ml-predictions",
      "alerts": "security-alerts"
    }
  },
  "ml": {
    "model_path": "intrusion_detection_model.joblib",
    "threshold": 0.7
  }
}
```

### Step 3: Start Services

#### Start Kafka (if not running)
```bash
# Windows
bin\windows\kafka-server-start.bat config\server.properties

# Linux
bin/kafka-server-start.sh config/server.properties
```

#### Start Suricata
```bash
# Windows
suricata.exe -c suricata.yaml -i "Ethernet"

# Linux
sudo suricata -c /etc/suricata/suricata.yaml -i eth0
```

## Testing the Pipeline

### 1. Component Testing
```bash
# Test individual components
cd Pipeline
python test_pipeline.py
```

### 2. Integration Testing
```bash
# Run full pipeline test
python pipeline_orchestrator.py --test

# Run with simulation mode
python pipeline_orchestrator.py --simulate
```

### 3. Performance Testing
```bash
# Run performance benchmarks
python performance_monitor.py --benchmark

# Run stress test
python performance_monitor.py --stress-test
```

## Running the Pipeline

### 1. Start Pipeline Orchestrator
```bash
# Start with default configuration
cd Pipeline
python pipeline_orchestrator.py

# Start with custom configuration
python pipeline_orchestrator.py --config custom_config.json

# Start in simulation mode for testing
python pipeline_orchestrator.py --simulate
```

### 2. Monitor Pipeline Status
```bash
# Check deployment status
python deploy.py status

# Monitor performance
python performance_monitor.py --monitor
```

### 3. View Logs
```bash
# View pipeline logs
tail -f logs/pipeline.log

# View component-specific logs
tail -f logs/ml_inference.log
tail -f logs/intrusion_detection.log
```

## Troubleshooting

### Common Issues and Solutions

#### 1. Import Errors
```bash
# Reinstall dependencies
pip install --force-reinstall -r Pipeline/requirements.txt

# Check Python path
python -c "import sys; print(sys.path)"
```

#### 2. Permission Issues
```bash
# Windows: Run as Administrator
# Linux: Use sudo for network operations
sudo python pipeline_orchestrator.py
```

#### 3. Network Interface Issues
```bash
# List available interfaces
python -c "import psutil; print(psutil.net_if_addrs().keys())"

# Test interface connectivity
ping -c 4 8.8.8.8
```

#### 4. Kafka Connection Issues
```bash
# Test Kafka connectivity
python -c "from kafka import KafkaProducer; KafkaProducer(bootstrap_servers=['localhost:9092'])"

# Check Kafka topics
kafka-topics.sh --list --bootstrap-server localhost:9092
```

## Deployment Scripts

### Windows Deployment Script (deploy_windows.bat)
```batch
@echo off
echo Starting ML-IDS Pipeline Deployment...

cd /d "C:\Users\Sujay S C\Downloads\ML-IDS\Pipeline"

echo Installing dependencies...
pip install -r requirements.txt

echo Running system check...
python deploy.py check

echo Deploying pipeline...
python deploy.py deploy --environment production

echo Starting pipeline...
python pipeline_orchestrator.py

pause
```

### Linux Deployment Script (deploy_linux.sh)
```bash
#!/bin/bash
echo "Starting ML-IDS Pipeline Deployment..."

cd "$(dirname "$0")/Pipeline"

echo "Installing dependencies..."
pip3 install -r requirements.txt

echo "Running system check..."
python3 deploy.py check

echo "Deploying pipeline..."
python3 deploy.py deploy --environment production

echo "Starting pipeline..."
python3 pipeline_orchestrator.py
```

## Testing Scripts

### Comprehensive Test Script (run_tests.py)
```python
#!/usr/bin/env python3
import subprocess
import sys
import os

def run_test(command, description):
    print(f"\n{'='*50}")
    print(f"Running: {description}")
    print(f"Command: {command}")
    print(f"{'='*50}")
    
    result = subprocess.run(command, shell=True, capture_output=True, text=True)
    
    if result.returncode == 0:
        print(f"✅ {description} - PASSED")
        print(result.stdout)
    else:
        print(f"❌ {description} - FAILED")
        print(result.stderr)
    
    return result.returncode == 0

def main():
    os.chdir('Pipeline')
    
    tests = [
        ("python deploy.py check", "System Check"),
        ("python test_pipeline.py", "Component Testing"),
        ("python pipeline_orchestrator.py --test", "Integration Testing"),
        ("python performance_monitor.py --benchmark", "Performance Testing")
    ]
    
    passed = 0
    total = len(tests)
    
    for command, description in tests:
        if run_test(command, description):
            passed += 1
    
    print(f"\n{'='*50}")
    print(f"Test Results: {passed}/{total} tests passed")
    print(f"{'='*50}")
    
    return passed == total

if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)
```

## Monitoring and Maintenance

### 1. Health Checks
```bash
# Check pipeline health
curl http://localhost:8080/health

# Check component status
python -c "from pipeline_orchestrator import PipelineOrchestrator; p = PipelineOrchestrator(); print(p.get_status())"
```

### 2. Log Rotation
```bash
# Rotate logs (Linux)
logrotate /etc/logrotate.d/ml-ids

# Manual log cleanup
find logs/ -name "*.log" -mtime +7 -delete
```

### 3. Performance Monitoring
```bash
# Generate performance report
python performance_monitor.py --report

# Monitor real-time metrics
python performance_monitor.py --live
```

## Security Considerations

### 1. Network Security
- Run with minimal privileges
- Use secure Kafka configurations
- Enable SSL/TLS for communications

### 2. Data Protection
- Encrypt sensitive logs
- Implement proper access controls
- Regular security updates

## Support and Documentation

### Getting Help
- Check logs in `logs/` directory
- Review configuration in `config.json`
- Run diagnostic commands above
- Consult README.md for detailed documentation

### Useful Commands Reference
```bash
# Quick status check
python deploy.py status

# Restart pipeline
python pipeline_orchestrator.py --restart

# Emergency stop
pkill -f pipeline_orchestrator

# View real-time alerts
tail -f logs/alerts.log

# Check system resources
python -c "import psutil; print(f'CPU: {psutil.cpu_percent()}%, Memory: {psutil.virtual_memory().percent}%')"
```

This guide provides comprehensive instructions for deploying, testing, and maintaining the ML-IDS pipeline. Follow the steps sequentially for best results.