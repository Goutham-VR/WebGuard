from django.urls import path
from Guest import views

app_name="Guest"

urlpatterns = [
    path('', views.index,name="index"),
    path('Login/', views.login,name="login"),
    path('UserRegistration/', views.userregistration, name="userregistration"),
    
]