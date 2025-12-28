from django.db import models

# Create your models here.
class tbl_user(models.Model):
    user_name=models.CharField(max_length=100)
    user_email=models.CharField(max_length=100)
    user_contact=models.CharField(max_length=50)
    user_photo=models.FileField(upload_to='Assets/UserDocs/')
    user_lastlogin=models.DateTimeField(null=True,blank=True)
    user_password=models.CharField(max_length=100)
    user_status=models.IntegerField(default=0)
    user_dateofjoined=models.DateTimeField(null=True,blank=True)