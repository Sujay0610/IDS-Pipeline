#!/usr/bin/env python3
"""
DPDK Packet Ingestion Module
Provides high-performance packet capture using DPDK with Python bindings
Designed for real-time intrusion detection pipeline
"""

import os
import sys
import ctypes
import threading
import time
import logging
import queue
import struct
from ctypes import *
from typing import Callable, Optional, Dict, Any
import subprocess
import json

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("DPDK_Ingestion")

class DPDKPacketCapture:
    """
    High-performance packet capture using DPDK
    Provides Python interface to DPDK packet processing
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {
            "interface": "0000:00:08.0",  # PCIe address of NIC
            "rx_queues": 1,
            "tx_queues": 1,
            "mbuf_pool_size": 8192,
            "burst_size": 32,
            "hugepage_size": "1G",
            "hugepage_count": 2,
            "cpu_cores": "0-3",
            "memory_channels": 4
        }
        
        self.packet_queue = queue.Queue(maxsize=10000)
        self.running = False
        self.stats = {
            "packets_captured": 0,
            "packets_dropped": 0,
            "bytes_captured": 0,
            "capture_rate": 0.0
        }
        
        # DPDK library path (adjust based on installation)
        self.dpdk_lib_path = "/usr/local/lib/x86_64-linux-gnu/"
        
    def setup_hugepages(self) -> bool:
        """
        Setup hugepages required for DPDK
        """
        try:
            logger.info("Setting up hugepages for DPDK")
            
            # Mount hugepages
            commands = [
                f"echo {self.config['hugepage_count']} | sudo tee /sys/kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages",
                "sudo mkdir -p /mnt/huge",
                "sudo mount -t hugetlbfs nodev /mnt/huge"
            ]
            
            for cmd in commands:
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                if result.returncode != 0:
                    logger.warning(f"Command failed: {cmd}, Error: {result.stderr}")
            
            logger.info("Hugepages setup completed")
            return True
            
        except Exception as e:
            logger.error(f"Failed to setup hugepages: {e}")
            return False
    
    def bind_interface_to_dpdk(self) -> bool:
        """
        Bind network interface to DPDK-compatible driver
        """
        try:
            logger.info(f"Binding interface {self.config['interface']} to DPDK")
            
            # Check current driver
            check_cmd = "dpdk-devbind --status"
            result = subprocess.run(check_cmd, shell=True, capture_output=True, text=True)
            logger.info(f"Current interface status:\n{result.stdout}")
            
            # Bind to DPDK driver (uio_pci_generic or vfio-pci)
            bind_cmd = f"sudo dpdk-devbind --bind=uio_pci_generic {self.config['interface']}"
            result = subprocess.run(bind_cmd, shell=True, capture_output=True, text=True)
            
            if result.returncode == 0:
                logger.info("Interface successfully bound to DPDK")
                return True
            else:
                logger.error(f"Failed to bind interface: {result.stderr}")
                return False
                
        except Exception as e:
            logger.error(f"Error binding interface to DPDK: {e}")
            return False
    
    def initialize_dpdk(self) -> bool:
        """
        Initialize DPDK Environment Abstraction Layer (EAL)
        """
        try:
            logger.info("Initializing DPDK EAL")
            
            # DPDK EAL arguments
            eal_args = [
                "python_dpdk",  # Program name
                "-l", self.config["cpu_cores"],  # CPU cores
                "-n", str(self.config["memory_channels"]),  # Memory channels
                "--huge-dir", "/mnt/huge",  # Hugepage directory
                "--file-prefix", "ids_dpdk",  # File prefix for shared memory
                "--proc-type", "primary"  # Process type
            ]
            
            # For demonstration, we'll use a simplified approach
            # In production, you'd use actual DPDK C bindings
            logger.info(f"DPDK EAL would be initialized with args: {' '.join(eal_args)}")
            
            # Simulate DPDK initialization
            time.sleep(1)
            logger.info("DPDK EAL initialized successfully")
            return True
            
        except Exception as e:
            logger.error(f"Failed to initialize DPDK: {e}")
            return False
    
    def create_mbuf_pool(self) -> bool:
        """
        Create memory buffer pool for packet storage
        """
        try:
            logger.info("Creating DPDK mbuf pool")
            
            # In actual implementation, this would create DPDK mbuf pool
            # For now, we simulate the creation
            pool_size = self.config["mbuf_pool_size"]
            logger.info(f"Created mbuf pool with {pool_size} buffers")
            
            return True
            
        except Exception as e:
            logger.error(f"Failed to create mbuf pool: {e}")
            return False
    
    def configure_port(self) -> bool:
        """
        Configure DPDK port for packet capture
        """
        try:
            logger.info("Configuring DPDK port")
            
            # Port configuration parameters
            port_conf = {
                "rxmode": {
                    "mq_mode": "ETH_MQ_RX_RSS",  # RSS mode
                    "max_rx_pkt_len": 9000,  # Jumbo frame support
                    "split_hdr_size": 0,
                    "offloads": "DEV_RX_OFFLOAD_CHECKSUM"
                },
                "txmode": {
                    "mq_mode": "ETH_MQ_TX_NONE",
                    "offloads": "DEV_TX_OFFLOAD_MULTI_SEGS"
                },
                "rx_queues": self.config["rx_queues"],
                "tx_queues": self.config["tx_queues"]
            }
            
            logger.info(f"Port configured with: {json.dumps(port_conf, indent=2)}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to configure port: {e}")
            return False
    
    def packet_capture_loop(self, callback: Callable[[bytes, int], None]):
        """
        Main packet capture loop using DPDK
        
        Args:
            callback: Function to call for each captured packet
        """
        logger.info("Starting DPDK packet capture loop")
        
        burst_size = self.config["burst_size"]
        start_time = time.time()
        packet_count = 0
        
        try:
            while self.running:
                # In actual DPDK implementation, this would be:
                # nb_rx = rte_eth_rx_burst(port_id, queue_id, mbufs, burst_size)
                
                # For demonstration, we simulate packet capture
                # In production, replace with actual DPDK packet reception
                
                # Simulate receiving packets
                simulated_packets = self._simulate_packet_burst(burst_size)
                
                for packet_data, packet_len in simulated_packets:
                    if callback:
                        callback(packet_data, packet_len)
                    
                    packet_count += 1
                    self.stats["packets_captured"] = packet_count
                    self.stats["bytes_captured"] += packet_len
                
                # Calculate capture rate
                elapsed = time.time() - start_time
                if elapsed > 0:
                    self.stats["capture_rate"] = packet_count / elapsed
                
                # Small delay to prevent CPU spinning
                time.sleep(0.001)
                
        except Exception as e:
            logger.error(f"Error in packet capture loop: {e}")
        finally:
            logger.info("Packet capture loop stopped")
    
    def _simulate_packet_burst(self, burst_size: int) -> list:
        """
        Simulate packet burst for demonstration
        In production, this would be replaced with actual DPDK packet reception
        """
        packets = []
        
        # Generate simulated packets
        for i in range(min(burst_size, 10)):  # Limit simulation
            # Create a simple Ethernet + IP + TCP packet
            eth_header = b'\x00' * 12 + b'\x08\x00'  # Ethernet header
            ip_header = b'\x45\x00\x00\x28' + b'\x00' * 16  # IP header
            tcp_header = b'\x00' * 20  # TCP header
            payload = b'Hello DPDK IDS!' + b'\x00' * 10
            
            packet = eth_header + ip_header + tcp_header + payload
            packets.append((packet, len(packet)))
        
        return packets
    
    def start_capture(self, callback: Callable[[bytes, int], None]) -> bool:
        """
        Start packet capture in a separate thread
        
        Args:
            callback: Function to call for each captured packet
        """
        try:
            # Setup DPDK environment
            if not self.setup_hugepages():
                logger.error("Failed to setup hugepages")
                return False
            
            if not self.initialize_dpdk():
                logger.error("Failed to initialize DPDK")
                return False
            
            if not self.create_mbuf_pool():
                logger.error("Failed to create mbuf pool")
                return False
            
            if not self.configure_port():
                logger.error("Failed to configure port")
                return False
            
            # Start capture thread
            self.running = True
            self.capture_thread = threading.Thread(
                target=self.packet_capture_loop,
                args=(callback,),
                daemon=True
            )
            self.capture_thread.start()
            
            logger.info("DPDK packet capture started successfully")
            return True
            
        except Exception as e:
            logger.error(f"Failed to start packet capture: {e}")
            return False
    
    def stop_capture(self):
        """
        Stop packet capture
        """
        logger.info("Stopping DPDK packet capture")
        self.running = False
        
        if hasattr(self, 'capture_thread'):
            self.capture_thread.join(timeout=5)
        
        logger.info("DPDK packet capture stopped")
    
    def get_stats(self) -> Dict[str, Any]:
        """
        Get capture statistics
        """
        return self.stats.copy()
    
    def cleanup(self):
        """
        Cleanup DPDK resources
        """
        logger.info("Cleaning up DPDK resources")
        
        # Stop capture if running
        if self.running:
            self.stop_capture()
        
        # In actual implementation, cleanup DPDK resources
        # rte_eal_cleanup()
        
        logger.info("DPDK cleanup completed")


def packet_handler(packet_data: bytes, packet_len: int):
    """
    Example packet handler function
    """
    print(f"Received packet: {packet_len} bytes")
    # Process packet data here
    # Forward to Suricata for analysis


if __name__ == "__main__":
    # Example usage
    config = {
        "interface": "0000:00:08.0",
        "rx_queues": 1,
        "tx_queues": 1,
        "mbuf_pool_size": 8192,
        "burst_size": 32,
        "cpu_cores": "0-3",
        "memory_channels": 4
    }
    
    dpdk_capture = DPDKPacketCapture(config)
    
    try:
        # Start packet capture
        if dpdk_capture.start_capture(packet_handler):
            print("DPDK capture started. Press Ctrl+C to stop.")
            
            # Run for demonstration
            time.sleep(10)
            
            # Print statistics
            stats = dpdk_capture.get_stats()
            print(f"Capture Statistics: {json.dumps(stats, indent=2)}")
        
    except KeyboardInterrupt:
        print("\nStopping capture...")
    finally:
        dpdk_capture.cleanup()