from django.urls import path
from User import views
app_name="User"

urlpatterns = [
    path('Home/', views.home,name="home"),
    path('profile/', views.profile,name="profile"),
    path('editprofile/', views.editprofile,name="editprofile"),
    path('changepassword/', views.changepassword,name="changepassword"),
    path('scan/', views.scan, name='scan'),
    path('Logout/', views.Logout,name="Logout"),
    path('outlier/', views.outlier, name='outlier'),
    path('indicators/', views.indicators_list, name='indicators'),
    path("api/nslkdd/trigger/", views.nslkdd_api_trigger, name="nslkdd_api"),
]