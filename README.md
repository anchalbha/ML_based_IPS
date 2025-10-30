# Intrusion Prevention System 

## Overview
This project is a machine learning–based Intrusion Prevention System (IPS) built and tested on Kali Linux.  
The IPS captures live network traffic, classifies packets using a trained Random Forest model, and automatically blocks sources identified as malicious using the system firewall (iptables). Detection and blocking events are logged to files for review.

## Features
- Real-time packet capture using Scapy  
- Machine learning classification with a Random Forest model (scikit-learn)  
- Feature extraction based on the NSL-KDD dataset  
- Automatic blocking of malicious sources via iptables  
- Detection and block events are logged to files for monitoring

## How it works
1. **Offline training:** A Random Forest classifier is trained using the NSL-KDD dataset. Categorical features are encoded and numerical features are scaled. The trained model, encoders, and scaler are persisted with `joblib`.  
2. **Live capture:** The runtime script uses Scapy to sniff live packets and extracts the same features used during training.  
3. **Preprocessing:** Extracted features are encoded and scaled using the saved encoders and scaler.  
4. **Prediction:** The preprocessed feature vector is passed to the Random Forest model to predict whether the traffic is normal or malicious.  
5. **Prevention:** If the model predicts malicious activity, the source IP is logged and an iptables rule is added to drop future packets from that source.  
6. **Logging:** All classifications and block events are recorded in log files for later analysis.

## Usage
1. Create and activate the virtual environment with the required Python packages (scapy, pandas, scikit-learn, joblib).
    Example:
   - source ~/ips-project/venv/bin/activate
2. Run the IPS in live mode:
   - sudo env "PATH=$VIRTUAL_ENV/bin:$PATH" python scripts/run_ips.py
  The script will run continuously until interrupted (Ctrl+C).

##Logs
- ips_detections.log — records each packet classification event (normal / alert) with a timestamp.
- blocked_history.log — records timestamps of sources that the IPS blocked (the file contains block event entries, not printed here).
   
##Tech stack
- Kali Linux
- Python (Scapy, pandas, scikit-learn, joblib)
- NSL-KDD dataset
- iptables (Linux kernel firewall)

##Disclaimer
This repository is part of an academic cybersecurity project demonstrating the implementation of a Machine Learning–based Intrusion Prevention System (IPS) on Kali Linux.
It is designed solely for educational and research purposes to showcase network monitoring, feature extraction, and automated blocking techniques in a controlled environment.
