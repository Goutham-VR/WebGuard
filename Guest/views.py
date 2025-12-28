from django.shortcuts import redirect, render
from Guest.models import *
from Admin.models import *
import datetime
# Create your views here.


def index(request):
    return render(request,'Guest/Index.html')

def login(request):
    date=datetime.datetime.now()
    print(date)
    if request.method=='POST':
      email=request.POST.get('txt_email')
      password=request.POST.get('txt_password')
      admincount=tbl_admin.objects.filter(admin_email=email,admin_password=password).count()
      usercount=tbl_user.objects.filter(user_email=email,user_password=password).count()
      if admincount>0:
         admindata=tbl_admin.objects.get(admin_email=email,admin_password=password)
         request.session['aid']=admindata.id
         return redirect('Admin:Dashboard')
      elif usercount>0:
         userdata=tbl_user.objects.get(user_email=email,user_password=password)
         if userdata.user_status==0:
         
            userdata.user_lastlogin=date
            userdata.save()
            request.session['uid']=userdata.id
            return redirect('User:home')
         else:
            return render(request,'Guest/Login.html',{'msg':'Your Account is Blocked'})
      else:
         return render(request,'Guest/Login.html',{'msg':'Invalid Email or Password'})
    else:
       return render(request,'Guest/Login.html')
    
def userregistration(request):
    if request.method=='POST':
         name=request.POST.get('txt_name')
         email=request.POST.get('txt_email')
         contact=request.POST.get('txt_contact')
         password=request.POST.get('txt_password')
         photo=request.FILES['txt_photo']
         
         tbl_user.objects.create(
               user_name=name,
               user_email=email,
               user_contact=contact,
               user_password=password,
               user_photo=photo,
               user_dateofjoined=datetime.datetime.now()
             
         )
         return render(request,'Guest/UserRegistration.html',{'msg':'Registration Successful'})
    else:
         return render(request,'Guest/UserRegistration.html')
    
