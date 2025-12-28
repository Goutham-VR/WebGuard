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

from django.shortcuts import render
from User.nsl_kdd_engine import start_ids, get_latest_prediction,build_latest_feature
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
import requests
import base64

#load virus total api for osing in scan view
VIRUSTOTAL_API_KEY = "25438efdfead0686bcc3308bee90af744ad874cc10198d198fb4bbbb73b5bfbe"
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

#ML Section
# load model lazily for first use
MODEL = None
def load_model():
    global MODEL
    if MODEL is None:
        model_path = os.path.join(settings.BASE_DIR, 'WebGuard', 'ml_model.pkl')
        MODEL = joblib.load(model_path)
    return MODEL

def extract_features(domain: str):
    suspicious_keywords = ['login','secure','verify','update','account']
    return [
        len(domain),
        sum(c.isdigit() for c in domain),
        domain.count('-'),
        domain.count('.'),
        1 if any(k in domain.lower() for k in suspicious_keywords) else 0
    ]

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


# outlier detection view
import re

def is_valid_ip(value):
    ip_regex = r'^(\d{1,3}\.){3}\d{1,3}$'
    return re.match(ip_regex, value)

def is_valid_domain(value):
    domain_regex = r'^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$'
    return re.match(domain_regex, value)

def is_valid_url(value):
    url_regex = r'^(https?://)?([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(/.*)?$'
    return re.match(url_regex, value)

def is_valid_hash(value):
    # MD5, SHA1, SHA256
    hash_regex = r'^([A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})$'
    return re.match(hash_regex, value)

def outlier(request):
    indicators = Indicator.objects.filter(added_by=request.session['uid']).order_by('-created_at')

    if request.method == 'POST':
        indicator_value = request.POST.get('indicator', '').strip()
        itype = request.POST.get('itype', 'ip').strip()
        user = tbl_user.objects.get(id=request.session['uid'])

        if not indicator_value:
            return render(request, 'User/DomainScan.html', {
                'error': 'Indicator value required.',
                'indicators': indicators
            })

        # ---------------------------
        # VALIDATION BASED ON TYPE
        # ---------------------------        
        if itype == "ip" and not is_valid_ip(indicator_value):
            return render(request, 'User/DomainScan.html', {
                'error': 'Invalid IP address.',
                'indicators': indicators
            })

        if itype == "domain" and not is_valid_domain(indicator_value):
            return render(request, 'User/DomainScan.html', {
                'error': 'Invalid domain name.',
                'indicators': indicators
            })

        if itype == "url" and not is_valid_url(indicator_value):
            return render(request, 'User/DomainScan.html', {
                'error': 'Invalid URL format.',
                'indicators': indicators
            })

        if itype == "hash" and not is_valid_hash(indicator_value):
            return render(request, 'User/DomainScan.html', {
                'error': 'Invalid hash (MD5/SHA1/SHA256 only).',
                'indicators': indicators
            })

        # ---------------------------
        # ML RISK SCORE
        # ---------------------------
        score = compute_risk(indicator_value)

        Indicator.objects.create(
            indicator=indicator_value,
            itype=itype,
            score=score,
            added_by=user
        )

        return render(request, 'User/DomainScan.html', {'indicators': indicators})

    return render(request, 'User/DomainScan.html', {'indicators': indicators})


def indicators_list(request):
    indicators = Indicator.objects.filter(added_by=request.session['uid']).order_by('-created_at')
    return render(request, 'User/indicators.html', {'indicators': indicators})



#NSL KDD Prediction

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
    result, probability = get_latest_prediction()

    #osint feature
    url=visited_url
    # 1 Submit URL to VirusTotal
    submit_url = "https://www.virustotal.com/api/v3/urls"
    response = requests.post(submit_url, headers=HEADERS, data={"url": url})
    response.raise_for_status()

    analysis_id = response.json()["data"]["id"]

    # 2 Wait for analysis
    time.sleep(3)
    # 3 fetch report
    report_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
    report = requests.get(report_url, headers=HEADERS)
    report.raise_for_status()
    stats = report.json()["data"]["attributes"]["stats"]
    malicious = stats["malicious"]
    suspicious = stats["suspicious"]
    harmless = stats["harmless"]
    
    print("Malicious:",malicious)
    print("Suspicious:",suspicious)
    print("Harmless:",harmless)

    # 4 Verdict
    if malicious > 0 or suspicious > 2:
        verdict = "Malicious"
        color = "red"
    else:
        verdict = "Benign"
        color = "green"

    # Store only if row exists
    if row and result is not None:
        LiveTraffic.objects.create(
            duration=row["duration"],
            protocol_type=row["protocol_type"],
            service=row["service"],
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
            prediction=result,
            attack_probability=float(probability),
            visited_url=visited_url
        )
        
    # if "test-attack" in visited_url:
    #     result = "Malicious"
    #     probability = 0.95
    # verdict = "Malicious"

    if  verdict == "Malicious":
        result = "Malicious"
    elif verdict == "Benign":
        result = "Benign"
    else:
        result = result

    return JsonResponse({
        "prediction": result,
        "probability": probability,
        "url": visited_url,
    })


