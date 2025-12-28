
from django import forms

class DomainScanForm(forms.Form):
    domain = forms.CharField(max_length=255, widget=forms.TextInput(attrs={ 'placeholder': 'example.com' }))