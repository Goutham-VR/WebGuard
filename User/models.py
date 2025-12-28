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

class Indicator(models.Model):
    TYPE_CHOICES = (('ip', 'IP'), ('domain', 'Domain'), ('url', 'URL'), ('hash', 'Hash'))
    indicator = models.CharField(max_length=255)
    itype = models.CharField(max_length=20, choices=TYPE_CHOICES)
    score = models.FloatField(default=0.0)
    added_by = models.ForeignKey(tbl_user, on_delete=models.CASCADE)
    created_at = models.DateTimeField(auto_now_add=True)

from django.db import models

class LiveTraffic(models.Model):
    timestamp = models.DateTimeField(auto_now_add=True)

    duration = models.FloatField()
    protocol_type = models.CharField(max_length=10)
    service = models.CharField(max_length=50)

    src_bytes = models.IntegerField()
    dst_bytes = models.IntegerField()

    count = models.IntegerField()
    srv_count = models.IntegerField()

    serror_rate = models.FloatField()
    srv_serror_rate = models.FloatField()
    rerror_rate = models.FloatField()
    srv_rerror_rate = models.FloatField()

    same_srv_rate = models.FloatField()
    diff_srv_rate = models.FloatField()
    srv_diff_host_rate = models.FloatField()

    dst_host_count = models.IntegerField()
    dst_host_srv_count = models.IntegerField()
    dst_host_same_srv_rate = models.FloatField()
    dst_host_diff_srv_rate = models.FloatField()
    dst_host_same_src_port_rate = models.FloatField()
    dst_host_srv_diff_host_rate = models.FloatField()

    dst_host_serror_rate = models.FloatField()
    dst_host_srv_serror_rate = models.FloatField()
    dst_host_rerror_rate = models.FloatField()
    dst_host_srv_rerror_rate = models.FloatField()

    prediction = models.CharField(max_length=20)
    attack_probability = models.FloatField()
    visited_url = models.CharField(max_length=255, null=True, blank=True)


    def __str__(self):
        return f"{self.timestamp} - {self.prediction}"
