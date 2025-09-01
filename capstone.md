# Capstone.md

# **High-Performance Intrusion Detection System (IDS)**

## **Overview**
This project develops a high-performance Intrusion Detection System (IDS) integrating **DPDK**, **Suricata**, and **machine learning** for real-time packet capture, feature extraction, and classification of malicious traffic. By leveraging DPDK for high-speed packet ingestion and Suricata for real-time feature extraction, the system ensures robust and efficient detection capabilities.

---

## **Key Objectives**
1. **High-Speed Packet Capture:** Utilize DPDK for efficient, zero-packet-loss ingestion of network traffic.
2. **Real-Time Feature Extraction:** Employ Suricata's powerful packet inspection engine to extract relevant features.
3. **ML-Based Detection:** Leverage trained machine learning models to classify traffic as benign or malicious.
4. **Real-Time Alerts:** Generate actionable alerts for suspicious activity while logging critical insights.
5. **Performance Optimization:** Ensure minimal latency and maximum throughput during operations.

---

## **Workflow**

1. **Packet Ingestion (DPDK):**
   - Configure DPDK for direct packet capture from the network interface card (NIC).
   - Transfer packets to Suricata for further processing through a custom pipeline.

2. **Feature Extraction (Suricata):**
   - Use Suricata as a real-time intrusion detection engine.
   - Extract features from packets, including:
     - Flow metadata (e.g., source/destination IP, protocol).
     - Timing data (e.g., flow duration).
     - Payload statistics (e.g., byte size, entropy).
   - Configure Suricata to log feature data in JSON format for easy integration.

3. **Data Processing and Normalization:**
   - Parse Suricata's JSON output using a custom Python parser.
   - Normalize features for compatibility with machine learning models.

4. **Model Training and Inference:**
   - **Training Phase:**
     - Train models on public datasets like **CICIDS2017** or **UNSW-NB15**.
     - Use feature engineering techniques to enhance model performance.
   - **Inference Phase:**
     - Deploy the trained model for real-time packet classification.
     - Integrate the inference engine with Suricata’s output pipeline.

5. **Decision Engine:**
   - Combine ML model predictions with rule-based logic to decide:
     - Whether to forward, block, or log packets.
   - Generate alerts for packets flagged as malicious.

6. **Alert and Log Management:**
   - Store alerts in a centralized system (e.g., ElasticSearch or Splunk).
   - Enable visualization dashboards for security analysts.

7. **Performance Evaluation:**
   - Simulate traffic using tools like `tcpreplay`.
   - Measure system performance metrics:
     - **Latency:** Time taken for packet processing.
     - **Throughput:** Number of packets processed per second.
     - **Accuracy:** Precision and recall of malicious traffic detection.

---

## **Technology Stack**

### **Tools and Frameworks**
1. **DPDK:** High-performance packet processing.
2. **Suricata:** Open-source IDS/IPS engine for feature extraction.
3. **Python:** For feature parsing, preprocessing, and ML pipeline integration.
4. **Machine Learning Frameworks:** Scikit-learn, TensorFlow, or PyTorch.
5. **Visualization Tools:** Kibana or Grafana for alert management.

### **Public Datasets**
1. **CICIDS2017:** Comprehensive dataset for intrusion detection research.
   - [Download CICIDS2017 Dataset](https://www.unb.ca/cic/datasets)
2. **CICIDS2018:** Comprehensive dataset for intrusion detection research.
   - [Download CICIDS2018 Dataset](https://www.unb.ca/cic/datasets)
---


## **Performance Benchmarks**
- **Packet Throughput:** >1 million packets per second.
- **Latency:** <10ms per packet from capture to classification.
- **Detection Accuracy:** >95% for known attack types.
- **Scalability:** Handles large-scale traffic with minimal performance degradation.

