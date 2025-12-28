from django.urls import path
from Admin import views

app_name="Admin"

urlpatterns = [
    path('Dashboard/', views.dashboard,name="Dashboard"),
    path('Registration/', views.registration,name="registration"),
    path('Userlist/', views.Userlist,name="Userlist"),
    path('Block/<int:id>/', views.Block,name="Block"),
    path('Unblock/<int:id>/', views.Unblock,name="Unblock"),
    path('logout/', views.logout,name="logout"),
    
]