import time, threading
from collections import defaultdict, deque
from scapy.all import sniff, IP, TCP, UDP
import pandas as pd
import joblib
from django.conf import settings
import os

# ================= LOAD MODEL =================
model_path = os.path.join(settings.BASE_DIR, 'nsl_kdd_model.pkl')
feature_columns_path = os.path.join(settings.BASE_DIR, 'feature_columns.pkl')

model = joblib.load(model_path)
FEATURE_COLUMNS = joblib.load(feature_columns_path)

# ================= GLOBAL STATE =================
flows = defaultdict(list)
dst_history = defaultdict(lambda: deque(maxlen=100))
lock = threading.Lock()
running = False
sniffer_thread = None

WINDOW_SECONDS = 2

PORT_SERVICE_MAP = {80:"http",443:"https",21:"ftp",22:"ssh",25:"smtp",53:"domain",110:"pop3"}

# ================= HELPERS =================
def service_from_port(port):
    return PORT_SERVICE_MAP.get(port, "other")

def normalize_protocol(p):
    return "tcp" if p=="tcp" else "udp" if p=="udp" else "other"

# ================= PACKET CAPTURE =================
def process_packet(pkt):
    if IP not in pkt:
        return

    ip = pkt[IP]
    proto, sport, dport, flags, size = "other", 0, 0, 0, 0

    if TCP in pkt:
        proto="tcp"; sport=pkt[TCP].sport; dport=pkt[TCP].dport
        flags=int(pkt[TCP].flags); size=len(pkt[TCP].payload)

    elif UDP in pkt:
        proto="udp"; sport=pkt[UDP].sport; dport=pkt[UDP].dport
        size=len(pkt[UDP].payload)

    key=(ip.src,ip.dst,sport,dport,proto)
    ts=time.time()

    with lock:
        flows[key].append((ts,size,flags))
        dst_history[ip.dst].append((ts,key))

# ================= FEATURE BUILDER =================
# def build_latest_feature():
#     with lock:
#         if not flows:
#             return None
#         key=list(flows.keys())[-1]
#         pkts=flows[key]

#     times=[p[0] for p in pkts]
#     duration=max(times)-min(times)
#     src_bytes=sum(p[1] for p in pkts)

#     row={
#         "duration":max(duration,0.1),
#         "protocol_type":key[4],
#         "service":service_from_port(key[3]),
#         "src_bytes":src_bytes,
#         "dst_bytes":int(src_bytes*0.3),
#         "count":len(pkts),
#         "srv_count":len(pkts),
#         "serror_rate":0,
#         "srv_serror_rate":0,
#         "rerror_rate":0,
#         "srv_rerror_rate":0,
#         "same_srv_rate":1,
#         "diff_srv_rate":0,
#         "srv_diff_host_rate":0,
#         "dst_host_count":len(dst_history[key[1]]),
#         "dst_host_srv_count":len(dst_history[key[1]]),
#         "dst_host_same_srv_rate":1,
#         "dst_host_diff_srv_rate":0,
#         "dst_host_same_src_port_rate":0,
#         "dst_host_srv_diff_host_rate":0,
#         "dst_host_serror_rate":0,
#         "dst_host_srv_serror_rate":0,
#         "dst_host_rerror_rate":0,
#         "dst_host_srv_rerror_rate":0
#     }

#     row["count"] = max(row["count"], 1)
#     row["srv_count"] = max(row["srv_count"], 1)

#     return row

def build_latest_feature():
    now = time.time()

    with lock:
        if not flows:
            return None
        key = list(flows.keys())[-1]
        pkts = flows[key]

    src, dst, sport, dport, proto = key

    times = [p[0] for p in pkts]
    duration = max(times) - min(times)
    src_bytes = sum(p[1] for p in pkts)
    dst_bytes = int(src_bytes * 0.3)

    # ---------- NSL window ----------
    win_start = now - WINDOW_SECONDS
    win = [k for ts,k in dst_history[dst] if ts >= win_start]

    count = len(win)
    srv_count = sum(1 for k in win if k[3] == dport)
    total = max(1, count)

    # ---------- error flags ----------
    serror = 0
    for k in win:
        for p in flows.get(k, []):
            if p[2] & 0x04:   # RST
                serror += 1
                break

    dst_list = list(dst_history[dst])
    dst_host_count = len(dst_list)
    dst_host_srv_count = sum(1 for _,k in dst_list if k[3] == dport)

    row = {
        "duration": max(duration,0.1),
        "protocol_type": proto,
        "service": service_from_port(dport),
        "src_bytes": src_bytes,
        "dst_bytes": dst_bytes,
        "count": count,
        "srv_count": srv_count,
        "serror_rate": serror / total,
        "srv_serror_rate": serror / total,
        "rerror_rate": serror / total,
        "srv_rerror_rate": serror / total,
        "same_srv_rate": srv_count / total,
        "diff_srv_rate": (count - srv_count) / total,
        "srv_diff_host_rate": 0,
        "dst_host_count": dst_host_count,
        "dst_host_srv_count": dst_host_srv_count,
        "dst_host_same_srv_rate": dst_host_srv_count / max(1,dst_host_count),
        "dst_host_diff_srv_rate": 1 - (dst_host_srv_count / max(1,dst_host_count)),
        "dst_host_same_src_port_rate": 0,
        "dst_host_srv_diff_host_rate": 0,
        "dst_host_serror_rate": serror / total,
        "dst_host_srv_serror_rate": serror / total,
        "dst_host_rerror_rate": serror / total,
        "dst_host_srv_rerror_rate": serror / total,
    }

    return row


# ================= ML PREDICT =================
def detect_intrusion(row):
    if not row:
        return "WAITING", 0

    row["protocol_type"] = normalize_protocol(row["protocol_type"])
    row = sanitize_categorical(row)

    for col in ["protocol_type","service"]:
        if row[col] not in ["tcp","udp","icmp","http","ftp","smtp","domain","ssh","other"]:
            row[col] = "other"

    aligned = {col: row.get(col, 0) for col in FEATURE_COLUMNS}

    df = pd.DataFrame([aligned]).astype(object)

    proba = model.predict_proba(df)[0]
    classes = model.classes_

    # If binary model
    if len(classes) == 2:
        attack_index = list(classes).index(1) if 1 in classes else 1
        prob = proba[attack_index]
    else:
        # Multi-class NSL-KDD → anything not "normal" is attack
        normal_index = list(classes).index("normal") if "normal" in classes else 0
        prob = 1 - proba[normal_index]

    if prob < 0.35: return "Benign", round(prob,3)
    if prob < 0.65: return "Suspicious", round(prob,3)
    return "Malicious", round(prob,3)


# ================= BACKGROUND THREAD =================
def sniffer():
    sniff(prn=process_packet,store=False,filter="ip")

def start_ids():
    global running,sniffer_thread
    if running: return
    running=True
    flows.clear(); dst_history.clear()
    sniffer_thread=threading.Thread(target=sniffer,daemon=True)
    sniffer_thread.start()

def stop_ids():
    global running
    running=False

def get_latest_prediction():
    row=build_latest_feature()
    if not row:
        return None,None
    return detect_intrusion(row)

def sanitize_categorical(row):
    """Prevent sklearn encoder crash on unseen values"""
    for col in ["protocol_type", "service"]:
        if col in row:
            if row[col] is None:
                row[col] = "other"
            row[col] = str(row[col])

    return row
