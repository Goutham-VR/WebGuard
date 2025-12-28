from django.shortcuts import render,redirect
from Admin.models import *
from Guest.models import *
# Create your views here.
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

def dashboard(request):
    if "aid" not in request.session:
        return redirect('Guest:login')
    admindata=tbl_admin.objects.get(id=request.session['aid'])
    userdata=tbl_user.objects.all().count()
    return render(request,'Admin/Dashboard.html',{'admindata':admindata,'udata':userdata})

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