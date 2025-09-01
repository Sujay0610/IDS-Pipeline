#!/usr/bin/env python3
"""
Suricata Real-time Processor
Integrates with DPDK packet ingestion for real-time feature extraction
Extracts CICIDS2017-compatible features from network traffic
"""

import os
import sys
import json
import time
import logging
import threading
import subprocess
import tempfile
import queue
import pandas as pd
import numpy as np
from datetime import datetime
from typing import Dict, List, Any, Optional, Callable
from pathlib import Path
import yaml
import socket
import struct

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("Suricata_Processor")

class SuricataRealTimeProcessor:
    """
    Real-time Suricata processor for feature extraction
    Integrates with DPDK packet capture for high-performance analysis
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {
            "suricata_path": "/usr/bin/suricata",
            "suricata_config": "/etc/suricata/suricata.yaml",
            "rules_dir": "/var/lib/suricata/rules",
            "output_dir": "./suricata_output",
            "interface": "any",
            "runmode": "autofp",
            "capture_mode": "pcap",  # pcap, af-packet, netmap
            "eve_log_types": ["alert", "flow", "netflow", "stats"],
            "feature_extraction_interval": 1.0,  # seconds
            "max_flows_per_batch": 1000
        }
        
        self.feature_queue = queue.Queue(maxsize=10000)
        self.flow_cache = {}
        self.running = False
        self.suricata_process = None
        self.eve_log_path = None
        
        # CICIDS2017 feature mapping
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
        
        self.stats = {
            "flows_processed": 0,
            "features_extracted": 0,
            "alerts_generated": 0,
            "processing_rate": 0.0
        }
    
    def setup_suricata_config(self) -> str:
        """
        Create optimized Suricata configuration for real-time processing
        """
        try:
            # Create output directory
            os.makedirs(self.config["output_dir"], exist_ok=True)
            
            # Custom Suricata configuration
            config_template = {
                "vars": {
                    "address-groups": {
                        "HOME_NET": "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]",
                        "EXTERNAL_NET": "!$HOME_NET",
                        "HTTP_SERVERS": "$HOME_NET",
                        "SMTP_SERVERS": "$HOME_NET",
                        "SQL_SERVERS": "$HOME_NET",
                        "DNS_SERVERS": "$HOME_NET",
                        "TELNET_SERVERS": "$HOME_NET",
                        "AIM_SERVERS": "$EXTERNAL_NET",
                        "DC_SERVERS": "$HOME_NET",
                        "DNP3_SERVER": "$HOME_NET",
                        "DNP3_CLIENT": "$HOME_NET",
                        "MODBUS_CLIENT": "$HOME_NET",
                        "MODBUS_SERVER": "$HOME_NET",
                        "ENIP_CLIENT": "$HOME_NET",
                        "ENIP_SERVER": "$HOME_NET"
                    },
                    "port-groups": {
                        "HTTP_PORTS": "80",
                        "SHELLCODE_PORTS": "!80",
                        "ORACLE_PORTS": "1521",
                        "SSH_PORTS": "22",
                        "DNP3_PORTS": "[20000,502]",
                        "MODBUS_PORTS": "502",
                        "FILE_DATA_PORTS": "[$HTTP_PORTS,110,143]",
                        "FTP_PORTS": "21",
                        "GENEVE_PORTS": "6081",
                        "VXLAN_PORTS": "4789",
                        "TEREDO_PORTS": "3544"
                    }
                },
                "default-log-dir": self.config["output_dir"],
                "stats": {
                    "enabled": True,
                    "interval": 8
                },
                "outputs": [
                    {
                        "eve-log": {
                            "enabled": True,
                            "filetype": "regular",
                            "filename": "eve.json",
                            "types": [
                                {"alert": {"tagged-packets": True}},
                                {"flow": {"memcap": "64mb"}},
                                {"netflow": None},
                                {"stats": {"totals": True, "threads": False, "deltas": False}}
                            ]
                        }
                    }
                ],
                "logging": {
                    "default-log-level": "notice",
                    "default-output-filter": None,
                    "outputs": [
                        {
                            "console": {
                                "enabled": True
                            }
                        },
                        {
                            "file": {
                                "enabled": True,
                                "level": "info",
                                "filename": os.path.join(self.config["output_dir"], "suricata.log")
                            }
                        }
                    ]
                },
                "af-packet": [
                    {
                        "interface": self.config["interface"],
                        "threads": "auto",
                        "cluster-id": 99,
                        "cluster-type": "cluster_flow",
                        "defrag": True,
                        "use-mmap": True,
                        "tpacket-v3": True,
                        "ring-size": 2048,
                        "block-size": 32768,
                        "block-timeout": 10,
                        "use-emergency-flush": True
                    }
                ],
                "pcap": [
                    {
                        "interface": self.config["interface"],
                        "threads": "auto",
                        "promisc": True,
                        "snaplen": 1518
                    }
                ],
                "app-layer": {
                    "protocols": {
                        "tls": {
                            "enabled": True,
                            "detection-ports": {
                                "dp": "443"
                            }
                        },
                        "http": {
                            "enabled": True,
                            "libhtp": {
                                "default-config": {
                                    "personality": "IDS",
                                    "request-body-limit": "100kb",
                                    "response-body-limit": "100kb",
                                    "request-body-minimal-inspect-size": "32kb",
                                    "request-body-inspect-window": "4kb",
                                    "response-body-minimal-inspect-size": "40kb",
                                    "response-body-inspect-window": "16kb",
                                    "response-body-decompress-layer-limit": 2,
                                    "http-body-inline": "auto",
                                    "swf-decompression": {
                                        "enabled": True,
                                        "type": "both",
                                        "compress-depth": 100000,
                                        "decompress-depth": 100000
                                    },
                                    "double-decode-path": False,
                                    "double-decode-query": False
                                }
                            }
                        },
                        "ftp": {
                            "enabled": True
                        },
                        "ssh": {
                            "enabled": True
                        },
                        "smtp": {
                            "enabled": True,
                            "raw-extraction": False,
                            "mime": {
                                "decode-mime": True,
                                "decode-base64": True,
                                "decode-quoted-printable": True,
                                "header-value-depth": 2000,
                                "extract-urls": True,
                                "body-md5": False
                            },
                            "inspected-tracker": {
                                "content-limit": 100000,
                                "content-inspect-min-size": 32768,
                                "content-inspect-window": 4096
                            }
                        },
                        "dns": {
                            "tcp": {
                                "enabled": True,
                                "detection-ports": {
                                    "dp": "53"
                                }
                            },
                            "udp": {
                                "enabled": True,
                                "detection-ports": {
                                    "dp": "53"
                                }
                            }
                        }
                    }
                },
                "threading": {
                    "set-cpu-affinity": False,
                    "cpu-affinity": [
                        {
                            "management-cpu-set": {
                                "cpu": ["0"]
                            }
                        },
                        {
                            "receive-cpu-set": {
                                "cpu": ["0"]
                            }
                        },
                        {
                            "worker-cpu-set": {
                                "cpu": ["all"]
                            }
                        }
                    ],
                    "detect-thread-ratio": 1.0
                },
                "flow": {
                    "memcap": "128mb",
                    "hash-size": 65536,
                    "prealloc": 10000,
                    "emergency-recovery": 30
                },
                "flow-timeouts": {
                    "default": {
                        "new": 30,
                        "established": 300,
                        "closed": 0,
                        "bypassed": 100,
                        "emergency-new": 10,
                        "emergency-established": 100,
                        "emergency-closed": 0,
                        "emergency-bypassed": 50
                    },
                    "tcp": {
                        "new": 60,
                        "established": 600,
                        "closed": 60,
                        "bypassed": 100,
                        "emergency-new": 5,
                        "emergency-established": 100,
                        "emergency-closed": 10,
                        "emergency-bypassed": 50
                    },
                    "udp": {
                        "new": 30,
                        "established": 300,
                        "bypassed": 100,
                        "emergency-new": 10,
                        "emergency-established": 100,
                        "emergency-bypassed": 50
                    },
                    "icmp": {
                        "new": 30,
                        "established": 300,
                        "bypassed": 100,
                        "emergency-new": 10,
                        "emergency-established": 100,
                        "emergency-bypassed": 50
                    }
                }
            }
            
            # Write configuration file
            config_path = os.path.join(self.config["output_dir"], "suricata_realtime.yaml")
            with open(config_path, 'w') as f:
                yaml.dump(config_template, f, default_flow_style=False)
            
            logger.info(f"Suricata configuration created: {config_path}")
            return config_path
            
        except Exception as e:
            logger.error(f"Failed to create Suricata configuration: {e}")
            return None
    
    def start_suricata_process(self, pcap_file: Optional[str] = None) -> bool:
        """
        Start Suricata process for real-time analysis
        
        Args:
            pcap_file: Optional PCAP file for offline analysis
        """
        try:
            config_path = self.setup_suricata_config()
            if not config_path:
                return False
            
            self.eve_log_path = os.path.join(self.config["output_dir"], "eve.json")
            
            # Build Suricata command
            cmd = [
                self.config["suricata_path"],
                "-c", config_path,
                "-l", self.config["output_dir"],
                "--runmode", self.config["runmode"]
            ]
            
            if pcap_file:
                # Offline mode
                cmd.extend(["-r", pcap_file])
            else:
                # Live capture mode
                cmd.extend(["-i", self.config["interface"]])
            
            logger.info(f"Starting Suricata: {' '.join(cmd)}")
            
            # Start Suricata process
            self.suricata_process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True
            )
            
            # Wait a moment for Suricata to initialize
            time.sleep(2)
            
            if self.suricata_process.poll() is None:
                logger.info("Suricata process started successfully")
                return True
            else:
                stdout, stderr = self.suricata_process.communicate()
                logger.error(f"Suricata failed to start: {stderr}")
                return False
                
        except Exception as e:
            logger.error(f"Failed to start Suricata process: {e}")
            return False
    
    def monitor_eve_log(self, callback: Callable[[Dict], None]):
        """
        Monitor Suricata EVE log for real-time events
        
        Args:
            callback: Function to call for each EVE log entry
        """
        logger.info(f"Monitoring EVE log: {self.eve_log_path}")
        
        try:
            # Wait for EVE log file to be created
            while not os.path.exists(self.eve_log_path) and self.running:
                time.sleep(0.1)
            
            if not self.running:
                return
            
            # Monitor log file
            with open(self.eve_log_path, 'r') as f:
                # Seek to end of file
                f.seek(0, 2)
                
                while self.running:
                    line = f.readline()
                    if line:
                        try:
                            event = json.loads(line.strip())
                            if callback:
                                callback(event)
                        except json.JSONDecodeError as e:
                            logger.warning(f"Failed to parse EVE log line: {e}")
                    else:
                        time.sleep(0.01)  # Small delay when no new data
                        
        except Exception as e:
            logger.error(f"Error monitoring EVE log: {e}")
    
    def extract_flow_features(self, flow_event: Dict) -> Optional[Dict]:
        """
        Extract CICIDS2017-compatible features from Suricata flow event
        
        Args:
            flow_event: Suricata flow event from EVE log
            
        Returns:
            Dictionary of extracted features
        """
        try:
            if flow_event.get('event_type') != 'flow':
                return None
            
            flow = flow_event.get('flow', {})
            
            # Basic flow information
            features = {
                'Destination Port': flow_event.get('dest_port', 0),
                'Flow Duration': self._calculate_flow_duration(flow),
                'Total Fwd Packets': flow.get('pkts_toserver', 0),
                'Total Backward Packets': flow.get('pkts_toclient', 0),
                'Total Length of Fwd Packets': flow.get('bytes_toserver', 0),
                'Total Length of Bwd Packets': flow.get('bytes_toclient', 0)
            }
            
            # Calculate derived features
            total_packets = features['Total Fwd Packets'] + features['Total Backward Packets']
            total_bytes = features['Total Length of Fwd Packets'] + features['Total Length of Bwd Packets']
            
            if total_packets > 0:
                features['Flow Packets/s'] = total_packets / max(features['Flow Duration'], 0.001)
                features['Average Packet Size'] = total_bytes / total_packets
            else:
                features['Flow Packets/s'] = 0
                features['Average Packet Size'] = 0
            
            if features['Flow Duration'] > 0:
                features['Flow Bytes/s'] = total_bytes / features['Flow Duration']
            else:
                features['Flow Bytes/s'] = 0
            
            # Initialize remaining features with default values
            for feature_name in self.cicids_features:
                if feature_name not in features:
                    features[feature_name] = 0
            
            # Protocol-specific features
            if flow_event.get('proto') == 'TCP':
                tcp_info = flow_event.get('tcp', {})
                features['SYN Flag Count'] = 1 if tcp_info.get('syn') else 0
                features['FIN Flag Count'] = 1 if tcp_info.get('fin') else 0
                features['RST Flag Count'] = 1 if tcp_info.get('rst') else 0
                features['PSH Flag Count'] = 1 if tcp_info.get('psh') else 0
                features['ACK Flag Count'] = 1 if tcp_info.get('ack') else 0
                features['URG Flag Count'] = 1 if tcp_info.get('urg') else 0
            
            return features
            
        except Exception as e:
            logger.error(f"Error extracting flow features: {e}")
            return None
    
    def _calculate_flow_duration(self, flow: Dict) -> float:
        """
        Calculate flow duration from Suricata flow data
        """
        try:
            start_time = flow.get('start')
            end_time = flow.get('end')
            
            if start_time and end_time:
                start_dt = datetime.fromisoformat(start_time.replace('Z', '+00:00'))
                end_dt = datetime.fromisoformat(end_time.replace('Z', '+00:00'))
                duration = (end_dt - start_dt).total_seconds()
                return max(duration, 0.001)  # Minimum 1ms
            
            return 0.001  # Default minimum duration
            
        except Exception:
            return 0.001
    
    def process_eve_event(self, event: Dict):
        """
        Process individual EVE log event
        
        Args:
            event: Suricata EVE log event
        """
        try:
            event_type = event.get('event_type')
            
            if event_type == 'flow':
                features = self.extract_flow_features(event)
                if features:
                    self.feature_queue.put(features)
                    self.stats['flows_processed'] += 1
                    self.stats['features_extracted'] += 1
            
            elif event_type == 'alert':
                self.stats['alerts_generated'] += 1
                logger.info(f"Alert: {event.get('alert', {}).get('signature', 'Unknown')}")
            
            elif event_type == 'stats':
                # Update processing statistics
                stats = event.get('stats', {})
                logger.debug(f"Suricata stats: {stats}")
                
        except Exception as e:
            logger.error(f"Error processing EVE event: {e}")
    
    def start_real_time_processing(self, pcap_file: Optional[str] = None) -> bool:
        """
        Start real-time Suricata processing
        
        Args:
            pcap_file: Optional PCAP file for offline analysis
        """
        try:
            # Start Suricata process
            if not self.start_suricata_process(pcap_file):
                return False
            
            # Start monitoring
            self.running = True
            
            # Start EVE log monitoring thread
            self.monitor_thread = threading.Thread(
                target=self.monitor_eve_log,
                args=(self.process_eve_event,),
                daemon=True
            )
            self.monitor_thread.start()
            
            logger.info("Suricata real-time processing started")
            return True
            
        except Exception as e:
            logger.error(f"Failed to start real-time processing: {e}")
            return False
    
    def get_features_batch(self, max_features: int = None) -> List[Dict]:
        """
        Get batch of extracted features
        
        Args:
            max_features: Maximum number of features to return
            
        Returns:
            List of feature dictionaries
        """
        features = []
        max_count = max_features or self.config['max_flows_per_batch']
        
        try:
            while len(features) < max_count and not self.feature_queue.empty():
                features.append(self.feature_queue.get_nowait())
        except queue.Empty:
            pass
        
        return features
    
    def stop_processing(self):
        """
        Stop Suricata processing
        """
        logger.info("Stopping Suricata processing")
        
        self.running = False
        
        # Stop Suricata process
        if self.suricata_process:
            self.suricata_process.terminate()
            try:
                self.suricata_process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.suricata_process.kill()
        
        # Wait for monitor thread
        if hasattr(self, 'monitor_thread'):
            self.monitor_thread.join(timeout=5)
        
        logger.info("Suricata processing stopped")
    
    def get_stats(self) -> Dict[str, Any]:
        """
        Get processing statistics
        """
        return self.stats.copy()
    
    def cleanup(self):
        """
        Cleanup resources
        """
        if self.running:
            self.stop_processing()
        
        logger.info("Suricata processor cleanup completed")


if __name__ == "__main__":
    # Example usage
    config = {
        "suricata_path": "/usr/bin/suricata",
        "output_dir": "./suricata_realtime_output",
        "interface": "eth0",
        "runmode": "autofp"
    }
    
    processor = SuricataRealTimeProcessor(config)
    
    try:
        # Start processing
        if processor.start_real_time_processing():
            print("Suricata real-time processing started. Press Ctrl+C to stop.")
            
            # Process for demonstration
            start_time = time.time()
            while time.time() - start_time < 30:  # Run for 30 seconds
                features = processor.get_features_batch(10)
                if features:
                    print(f"Extracted {len(features)} feature sets")
                    for feature_set in features:
                        print(f"  Flow: {feature_set['Total Fwd Packets']} fwd, {feature_set['Total Backward Packets']} bwd packets")
                
                time.sleep(1)
            
            # Print statistics
            stats = processor.get_stats()
            print(f"Processing Statistics: {json.dumps(stats, indent=2)}")
        
    except KeyboardInterrupt:
        print("\nStopping processing...")
    finally:
        processor.cleanup()