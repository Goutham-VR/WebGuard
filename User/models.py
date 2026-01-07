from django.db import models
from Guest.models import *

# Create your models here.
class ScanLog(models.Model):
    user = models.ForeignKey(tbl_user, on_delete=models.CASCADE, null=True, blank=True)
    domain = models.CharField(max_length=255)
    result = models.CharField(max_length=50)
    scan_date=models.DateTimeField(auto_now_add=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.domain} - {self.result}"

class LiveTraffic(models.Model):
    timestamp = models.DateTimeField(auto_now_add=True)
    duration = models.FloatField(null=True)
    protocol_type = models.CharField(max_length=10,null=True)
    service = models.CharField(max_length=50,null=True)
    flag = models.CharField(max_length=10,null=True)
    src_bytes = models.IntegerField(null=True)
    dst_bytes = models.IntegerField(null=True)
    count = models.IntegerField(null=True)
    srv_count = models.IntegerField(null=True)
    serror_rate = models.FloatField(null=True)
    srv_serror_rate = models.FloatField(null=True)
    rerror_rate = models.FloatField(null=True)
    srv_rerror_rate = models.FloatField(null=True)
    same_srv_rate = models.FloatField(null=True)
    diff_srv_rate = models.FloatField(null=True)
    srv_diff_host_rate = models.FloatField(null=True)
    dst_host_count = models.IntegerField(null=True)
    dst_host_srv_count = models.IntegerField(null=True)
    dst_host_same_srv_rate = models.FloatField(null=True)
    dst_host_diff_srv_rate = models.FloatField(null=True)
    dst_host_same_src_port_rate = models.FloatField(null=True)
    dst_host_srv_diff_host_rate = models.FloatField(null=True)
    dst_host_serror_rate = models.FloatField(null=True)
    dst_host_srv_serror_rate = models.FloatField(null=True)
    dst_host_rerror_rate = models.FloatField(null=True)
    dst_host_srv_rerror_rate = models.FloatField(null=True)
    visited_url = models.CharField(max_length=255, null=True, blank=True)
    attack_ml_probability = models.FloatField(null=True)
    attack_api_probability = models.FloatField(null=True)
    ml_prediction = models.CharField(max_length=20,null=True)
    osint_prediction = models.CharField(max_length=20,null=True)
    final_prediction = models.CharField(max_length=20,null=True)
    zero_day = models.BooleanField(default=False)


    def __str__(self):
        return f"{self.timestamp} - {self.prediction}"
