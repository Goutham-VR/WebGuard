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
        proto="tcp"
        sport=pkt[TCP].sport
        dport=pkt[TCP].dport
        flags=int(pkt[TCP].flags)
        # size=len(pkt[TCP].payload)
        size = len(pkt)

    elif UDP in pkt:
        proto="udp"
        sport=pkt[UDP].sport
        dport=pkt[UDP].dport
        # size=len(pkt[UDP].payload)
        size = len(pkt)

    key=(ip.src,ip.dst,sport,dport,proto)
    ts=time.time()

    with lock:
        flows[key].append((ts,size,flags))
        dst_history[ip.dst].append((ts,key))

# ================= FLAG PARSING =================
def flag_from_tcp(flags):
    if flags & 0x12 == 0x12:
        return "SF"
    if flags & 0x04:
        return "RST"
    if flags & 0x02:
        return "S0"
    return "OTH"

def get_flags(p):
    if isinstance(p, tuple):
        return p[2] if p[2] is not None else 0
    return p.get("flags", p.get("tcp_flags", 0)) or 0

# ================= FEATURE BUILDING =================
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

    # ---- Flags ----
    flags = 0
    for p in pkts:
        flags |= get_flags(p)
    flag = flag_from_tcp(flags)

    # ---------- NSL window ----------
    win_start = now - WINDOW_SECONDS
    win = [k for ts,k in dst_history[dst] if ts >= win_start]

    count = len(win)
    # srv_count = sum(1 for k in win if k[3] == dport)
    srv_count = 0
    for ts, k in dst_history[dst]:
        if ts >= win_start:
            if service_from_port(k[3]) == service_from_port(dport):
                srv_count += 1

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
    # dst_host_srv_count = sum(1 for _,k in dst_list if k[3] == dport)
    dst_host_srv_count = 0
    for _, k in dst_list:
        if service_from_port(k[3]) == service_from_port(dport):
            dst_host_srv_count += 1

    row = {
        "duration": max(duration,0.1),
        "protocol_type": proto,
        "service": service_from_port(dport),
        "flag":flag,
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
    row = normalize_web_traffic(row)
    # print(row)

    for col in ["protocol_type","service"]:
        if row[col] not in ["tcp","udp","icmp","http","ftp","smtp","domain","ssh","other"]:
            row[col] = "other"

    aligned = {col: row.get(col, 0) for col in FEATURE_COLUMNS}

    df = pd.DataFrame([aligned]).astype(object)

    proba = model.predict_proba(df)[0]
    # print("ml prob:",proba)
    classes = model.classes_

    
    predictionsample = model.predict(df)
    if predictionsample[0] == 0:
        p="Benign"
    else:
        p="Malicious"

    # print("p:",p)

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

TRUSTED_PORTS = {80, 443}
HIGH_TRAFFIC_THRESHOLD = 50

def normalize_web_traffic(row):
    """
    Normalize modern HTTPS / browser behavior
    so NSL-KDD does not classify it as a scan
    """

    # If it's HTTPS or HTTP
    if row["service"] in ["http", "https"] or row["protocol_type"] == "tcp":

        # Case 1: Many connections but to same service → normal browser
        if (
            row["count"] > HIGH_TRAFFIC_THRESHOLD and
            row["same_srv_rate"] < 0.2 and
            row["dst_host_srv_count"] > 20
        ):
            row["same_srv_rate"] = 0.9
            row["diff_srv_rate"] = 0.1

        # Case 2: TLS handshakes look like scans (0 bytes)
        if row["src_bytes"] == 0 and row["dst_bytes"] == 0:
            row["src_bytes"] = 500
            row["dst_bytes"] = 500

        # Case 3: Chrome & browsers open many parallel sockets
        if row["dst_host_count"] > 50 and row["dst_host_srv_count"] > 20:
            row["dst_host_same_srv_rate"] = 0.9
            row["dst_host_diff_srv_rate"] = 0.1

    return row
