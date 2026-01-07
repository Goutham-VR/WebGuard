from django.shortcuts import render,redirect
from Admin.models import *
from Guest.models import *
from User.models import *
from django.db.models import Count, Avg
from django.db.models.functions import TruncHour
import json
# Create your views here.

def dashboard(request):
    #  Session Protection
    if "aid" not in request.session:
        return redirect('Guest:login')

    admindata = tbl_admin.objects.get(id=request.session['aid'])
    userdata = tbl_user.objects.count()

    #  Global Stats
    total = LiveTraffic.objects.count()
    malicious = LiveTraffic.objects.filter(final_prediction="Malicious").count()
    suspicious = LiveTraffic.objects.filter(final_prediction="Suspicious").count()
    benign = LiveTraffic.objects.filter(final_prediction="Benign").count()
    zero_day = LiveTraffic.objects.filter(zero_day=True).count()

    #  Risk Averages
    avg_ml = LiveTraffic.objects.aggregate(Avg("attack_ml_probability"))["attack_ml_probability__avg"] or 0
    avg_osint = LiveTraffic.objects.aggregate(Avg("attack_api_probability"))["attack_api_probability__avg"] or 0

    #  Top Attacked URLs (ignore empty)
    top_urls = LiveTraffic.objects.exclude(visited_url__isnull=True)\
        .exclude(visited_url="")\
        .values("visited_url")\
        .annotate(count=Count("visited_url"))\
        .order_by("-count")[:5]

    #  Protocol distribution
    protocols = LiveTraffic.objects.exclude(protocol_type__isnull=True)\
        .values("protocol_type")\
        .annotate(count=Count("protocol_type"))
    
    zero_day_heatmap = (
    LiveTraffic.objects
    .filter(zero_day=1)
    .annotate(hour=TruncHour("timestamp"))
    .values("hour")
    .annotate(count=Count("id"))
    .order_by("hour")
    )

    # Convert into JS-friendly structure
    heatmap_data = {}
    for row in zero_day_heatmap:
        date = row["hour"].strftime("%Y-%m-%d")
        hour = row["hour"].hour
        heatmap_data.setdefault(date, {})
        heatmap_data[date][hour] = row["count"]

    print("Heatmap Data:", heatmap_data)

    # ⏱ Live Timeline (latest 50)
    timeline = LiveTraffic.objects.order_by("-timestamp")[:50]

    #  Final context
    context = {
        "total": total,
        "malicious": malicious,
        "suspicious": suspicious,
        "benign": benign,
        "zero_day": zero_day,
        "avg_ml": round(avg_ml, 3),
        "avg_osint": round(avg_osint, 3),
        "top_urls": top_urls,
        "protocols": protocols,
        "timeline": timeline,
        "udata": userdata,
        "admindata": admindata
    }
    
    return render(request, "Admin/Dashboard.html", context)

def registration(request):
    data=tbl_admin.objects.all()
    if request.method=='POST':
        name=request.POST.get('txt_name')
        email=request.POST.get('txt_email')
        password=request.POST.get('txt_password')

        tbl_admin.objects.create(admin_name=name,admin_email=email,admin_password=password)

        return render(request,'Admin/Registration.html',{'msg':'Registration Successful'})
        # return redirect('Admin:registration')
    else:
        return render(request,'Admin/Registration.html',{'data':data})

def Userlist(request):
    if "aid" not in request.session:
        return redirect('Guest:login')
    userdata=tbl_user.objects.all()
    return render(request,'Admin/Userlist.html',{'userdata':userdata})

def Block(request,id):
    userdata=tbl_user.objects.get(id=id)
    userdata.user_status=1
    userdata.save()
    return redirect('Admin:Userlist')

def Unblock(request,id):
    userdata=tbl_user.objects.get(id=id)
    userdata.user_status=0
    userdata.save()
    return redirect('Admin:Userlist')

    #Logout
def logout(request):
    del request.session["aid"]
    return redirect("Guest:login")