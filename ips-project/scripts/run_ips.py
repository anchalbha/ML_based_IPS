#!/usr/bin/env python3
import joblib, pandas as pd, os
from scapy.all import sniff, IP, TCP, UDP
import subprocess, time

MODEL_DIR = "models"
LOGFILE = "ips_detections.log"
BLOCK_LOG = "blocked_history.log"

# Load artifacts
feature_cols = joblib.load(os.path.join(MODEL_DIR, "feature_columns.pkl"))
scaler = joblib.load(os.path.join(MODEL_DIR, "scaler.pkl"))
clf = joblib.load(os.path.join(MODEL_DIR, "ips_model.pkl"))

# Load encoders
categorical_cols = ['protocol_type', 'service', 'flag']
encoders = {}
for col in categorical_cols:
    le_path = os.path.join(MODEL_DIR, f"le_{col}.pkl")
    encoders[col] = joblib.load(le_path)

# Keep track of blocked IPs to avoid repeating iptables commands
blocked_ips = set()

def log_event(line, logfile):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(logfile, "a") as f:
        f.write(f"{ts} {line}\n")
    print(line)

def process_packet(pkt):
    # Only process IP packets
    if not pkt.haslayer(IP):
        return

    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst

    if pkt.haslayer(TCP):
        proto = 'tcp'
        service = str(pkt[TCP].dport)
        flag = str(pkt[TCP].flags)
        src_bytes = len(pkt[TCP].payload)
        dst_bytes = len(pkt[TCP].payload)
    elif pkt.haslayer(UDP):
        proto = 'udp'
        service = str(pkt[UDP].dport)
        flag = '0'
        src_bytes = len(pkt[UDP].payload)
        dst_bytes = len(pkt[UDP].payload)
    else:
        proto = 'other'
        service = 'other'
        flag = '0'
        src_bytes = 0
        dst_bytes = 0

    row = {
        'duration': 0,
        'protocol_type': proto,
        'service': service,
        'flag': flag,
        'src_bytes': src_bytes,
        'dst_bytes': dst_bytes,
        'land':0,'wrong_fragment':0,'urgent':0,'hot':0,'num_failed_logins':0,'logged_in':0,
        'num_compromised':0,'root_shell':0,'su_attempted':0,'num_root':0,'num_file_creations':0,
        'num_shells':0,'num_access_files':0,'num_outbound_cmds':0,'is_host_login':0,'is_guest_login':0,
        'count':0,'srv_count':0,'serror_rate':0,'srv_serror_rate':0,'rerror_rate':0,'srv_rerror_rate':0,
        'same_srv_rate':0,'diff_srv_rate':0,'srv_diff_host_rate':0,'dst_host_count':0,'dst_host_srv_count':0,
        'dst_host_same_srv_rate':0,'dst_host_diff_srv_rate':0,'dst_host_same_src_port_rate':0,
        'dst_host_srv_diff_host_rate':0,'dst_host_serror_rate':0,'dst_host_srv_serror_rate':0,
        'dst_host_rerror_rate':0,'dst_host_srv_rerror_rate':0,
        'label':'normal',
        'difficulty':0
    }

    df = pd.DataFrame([row])

    # Encode categorical safely
    for col in categorical_cols:
        le = encoders[col]
        val = str(df.at[0, col])
        if val in le.classes_:
            df[col] = le.transform([val])[0]
        else:
            df[col] = -1

    X = df[feature_cols]
    X_scaled = scaler.transform(X)
    pred = clf.predict(X_scaled)[0]

    if pred == 1:
        log_event(f"[ALERT] Attack detected from {src_ip} -> {dst_ip}", LOGFILE)
        if src_ip not in blocked_ips:
            try:
                subprocess.run(["/sbin/iptables", "-A", "INPUT", "-s", src_ip, "-j", "DROP"], check=True)
                log_event(f"[BLOCKED] {src_ip} added to iptables", BLOCK_LOG)
                blocked_ips.add(src_ip)
            except Exception as e:
                log_event(f"[ERROR] Failed to add iptables rule for {src_ip}: {e}", LOGFILE)
    else:
        log_event(f"[OK] Normal traffic {src_ip} -> {dst_ip}", LOGFILE)

if __name__ == "__main__":
    log_event("Starting live IPS with logging (Ctrl+C to stop).", LOGFILE)
    sniff(prn=process_packet, store=0)
