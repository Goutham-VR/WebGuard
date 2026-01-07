from django.shortcuts import render,redirect
from Guest.models import *
from User.models import *
from User.forms import DomainScanForm
import os, joblib, re
from django.conf import settings
from User.ml_model import extract_features, compute_risk
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
import sys
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.metrics import accuracy_score, classification_report
import threading
import time
import socket
from collections import defaultdict, deque, Counter
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP
import whois
import json
import re
from User.nsl_kdd_engine import start_ids, get_latest_prediction,build_latest_feature
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
import requests
import base64

#load virus total api for osing in scan view

# VIRUSTOTAL_API_KEY = "25438efdfead0686bcc3308bee90af744ad874cc10198d198fb4bbbb73b5bfbe"
# VIRUSTOTAL_API_KEY = "070e3a719355b7a3679053f10ffda499e28cc5742e3b6196983b8e031bfed39a"
VIRUSTOTAL_API_KEY ="332df73d18bcbbec8d83f0cb8f508574926f11e3cc04539c67c99d5583a5c4ea"


HEADERS = {
    "x-apikey": VIRUSTOTAL_API_KEY
}

# Create your views here.
def home(request):
    if "uid" not in request.session:
        return redirect('Guest:login')
    return render(request,'User/Home.html')

def profile(request):
    if "uid" not in request.session:
        return redirect('Guest:login')
    userdata=tbl_user.objects.get(id=request.session['uid'])
    return render(request,'User/Myprofile.html',{'userdata':userdata})

def editprofile(request):
    userdata=tbl_user.objects.get(id=request.session['uid'])
    if request.method=="POST":
        uname=request.POST.get('txt_name')
        uemail=request.POST.get('txt_email')
        ucontact=request.POST.get('txt_contact')
        userdata.user_name=uname
        userdata.user_email=uemail
        userdata.user_contact=ucontact
        userdata.save()
        return render(request,'User/EditProfile.html',{'msg':"Profile Updated"})
    else:
        return render(request,'User/EditProfile.html',{'userdata':userdata})

def changepassword(request):
    userdata=tbl_user.objects.get(id=request.session['uid'])
    dbpass=userdata.user_password
    if request.method=="POST":
        old=request.POST.get('txt_current_password')
        new=request.POST.get('txt_new_password')
        cpass=request.POST.get('txt_confirm_password')
        if old==dbpass:
            if new==cpass:
                userdata.user_password=new
                userdata.save()
                return render(request,'User/ChangePassword.html',{'msg':"Profile Updated"})
            else:
                return render(request,'User/ChangePassword.html',{'msg1':"New and Confirm Passwords do not match"})
        else:
            return render(request,'User/ChangePassword.html',{'msg1':"Current Password is incorrect"})
    else:
        return render(request,'User/ChangePassword.html',{'userdata':userdata})

#Logout
def Logout(request):
    del request.session["uid"]
    return redirect("Guest:login")

#ML Section + OSINT Integration
# load model lazily for first use
MODEL = None


def scan(request):
    # Submit URL to VirusTotal
    if request.method == "POST":
        url = request.POST.get("url")
        submit_url = "https://www.virustotal.com/api/v3/urls"
        response = requests.post(submit_url, headers=HEADERS, data={"url": url})
        response.raise_for_status()

        analysis_id = response.json()["data"]["id"]

        # Wait for analysis
        time.sleep(3)

        # Fetch report
        report_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
        report = requests.get(report_url, headers=HEADERS)
        report.raise_for_status()

        stats = report.json()["data"]["attributes"]["stats"]

        malicious = stats["malicious"]
        suspicious = stats["suspicious"]
        harmless = stats["harmless"]

        # Verdict
        if malicious > 0 or suspicious > 2:
            verdict = "Malicious"
            color = "red"
        else:
            verdict = "Benign"
            color = "green"

        result = {
            "url": url,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "verdict": verdict,
            "color": color
        }
        return render(request, 'User/Scan.html', {'result':result})
    else:
        return render(request, 'User/Scan.html',)


#NSL KDD + OSINTPrediction

model_path = os.path.join(settings.BASE_DIR, 'nsl_kdd_model.pkl')
feature_columns_path = os.path.join(settings.BASE_DIR, 'feature_columns.pkl')
model = joblib.load(model_path)
feature_columns = joblib.load(feature_columns_path)

@csrf_exempt
def nslkdd_api_trigger(request):

    # Allow only POST
    if request.method != "POST":
        return JsonResponse({"error": "POST only"}, status=405)
    # Safe JSON parsing
    try:
        data = json.loads(request.body.decode("utf-8") or "{}")
    except json.JSONDecodeError:
        data = {}
    visited_url = data.get("url", "unknown")
    # Start IDS (safe, idempotent)
    start_ids()

    # Prediction
    row = build_latest_feature()
    # print(row)
    label, probability = get_latest_prediction()


    #osint feature
    total=0
    malicious=0
    suspicious=0
    harmless=0

    url=visited_url
    submit_url = "https://www.virustotal.com/api/v3/urls"
    response = requests.post(submit_url, headers=HEADERS, data={"url": url})
    response.raise_for_status()

    analysis_id = response.json()["data"]["id"]

    time.sleep(3)

    report_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
    report = requests.get(report_url, headers=HEADERS)
    report.raise_for_status()
    stats = report.json()["data"]["attributes"]["stats"]
    malicious = stats["malicious"]
    suspicious = stats["suspicious"]
    harmless = stats["harmless"]
    print("VT Scan Results - Malicious:",malicious,
          "Suspicious:",suspicious,
          "Harmless:",harmless)

    total = malicious + suspicious + harmless
    print("VT Scan Total Detections:",total)

    if total > 0:
        vt_probability = round((malicious + suspicious) / total, 3)
    else:
        vt_probability = 0.0

    # Safety defaults
    if vt_probability is None:
        vt_probability = 0.0

    if probability is None:
        probability = 0.0

    if malicious >= 3:
        vt_label = "Malicious"

    elif malicious > 0:
        vt_label = "Suspicious"

    elif suspicious >= 3:
        vt_label = "Suspicious"

    elif suspicious > 0:
        vt_label = "Suspicious"

    else:
        vt_label = "Benign"


    # Combine ML and OSINT for final verdict

    # Convert ML label to probability
    # ML Score
    ml_score = probability
    print("ML Model Probability:",ml_score)
    print("ML Model Result:",label)

    # VT score weighted by confidence
    vt_confidence = min(1, total / 60)
    vt_score = vt_probability * vt_confidence
    print("OSINT Probability:",vt_score)
    print("OSINT Label:",vt_label)

    # Final fused score
    final_risk = round((0.7 * ml_score) + (0.3 * vt_score), 3)

    # ================= ZERO DAY DETECTOR =================
    zero_day = False

    if (
        label == "Malicious" and           # ML sees attack
        vt_label == "Benign" and           # VirusTotal sees clean
        probability > 0.6 and              # ML is confident
        vt_probability < 0.1               # OSINT strongly disagrees
    ):
        zero_day = True
        print(">>> ZERO DAY THREAT DETECTED! <<<")

    # Decision engine
    if zero_day:
        final_verdict = "Zero-Day Malicious Attack"
    elif final_risk >= 0.75:
        final_verdict = "Malicious"
    elif final_risk >= 0.4:
        final_verdict = "Suspicious"
    else:
        final_verdict = "Benign"

    # Reputation override
    if vt_label == "Malicious":
        final_verdict = "Malicious"
    elif vt_label == "Suspicious" and final_verdict == "Benign":
        final_verdict = "Suspicious"
    
    print("Final fused risk score ML + OSINT:",final_risk)
    print("Final Verdict ML + OSINT:",final_verdict)

    

    # Store only if row exists
    if row and final_verdict is not None:
    
        LiveTraffic.objects.create(
            duration=row["duration"],
            protocol_type=row["protocol_type"],
            service=row["service"],
            flag=row["flag"],
            src_bytes=row["src_bytes"],
            dst_bytes=row["dst_bytes"],
            count=row["count"],
            srv_count=row["srv_count"],
            serror_rate=row["serror_rate"],
            srv_serror_rate=row["srv_serror_rate"],
            rerror_rate=row["rerror_rate"],
            srv_rerror_rate=row["srv_rerror_rate"],
            same_srv_rate=row["same_srv_rate"],
            diff_srv_rate=row["diff_srv_rate"],
            srv_diff_host_rate=row["srv_diff_host_rate"],
            dst_host_count=row["dst_host_count"],
            dst_host_srv_count=row["dst_host_srv_count"],
            dst_host_same_srv_rate=row["dst_host_same_srv_rate"],
            dst_host_diff_srv_rate=row["dst_host_diff_srv_rate"],
            dst_host_same_src_port_rate=row["dst_host_same_src_port_rate"],
            dst_host_srv_diff_host_rate=row["dst_host_srv_diff_host_rate"],
            dst_host_serror_rate=row["dst_host_serror_rate"],
            dst_host_srv_serror_rate=row["dst_host_srv_serror_rate"],
            dst_host_rerror_rate=row["dst_host_rerror_rate"],
            dst_host_srv_rerror_rate=row["dst_host_srv_rerror_rate"],
            ml_prediction=label,
            osint_prediction=vt_label,
            final_prediction=final_verdict,
            attack_ml_probability=float(probability),
            attack_api_probability=float(vt_probability),
            visited_url=visited_url,
            zero_day=zero_day
        )

    return JsonResponse({
        "prediction": final_verdict,
        "probability": round(final_risk, 3),
        # "vt_probability": round(vt_probability, 3),
        "url": visited_url
        })


# End of NSL KDD + OSINT Integration

# oldcode
# outlier detection view

# def is_valid_ip(value):
#     ip_regex = r'^(\d{1,3}\.){3}\d{1,3}$'
#     return re.match(ip_regex, value)

# def is_valid_domain(value):
#     domain_regex = r'^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$'
#     return re.match(domain_regex, value)

# def is_valid_url(value):
#     url_regex = r'^(https?://)?([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(/.*)?$'
#     return re.match(url_regex, value)

# def is_valid_hash(value):
#     hash_regex = r'^([A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})$'
#     return re.match(hash_regex, value)

# def load_model():
#     global MODEL
#     if MODEL is None:
#         model_path = os.path.join(settings.BASE_DIR, 'WebGuard', 'ml_model.pkl')
#         MODEL = joblib.load(model_path)
#     return MODEL

# def extract_features(domain: str):
#     suspicious_keywords = ['login','secure','verify','update','account']
#     return [
#         len(domain),
#         sum(c.isdigit() for c in domain),
#         domain.count('-'),
#         domain.count('.'),
#         1 if any(k in domain.lower() for k in suspicious_keywords) else 0
#     ]