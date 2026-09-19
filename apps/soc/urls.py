from django.urls import path

from . import views

app_name = "soc"

urlpatterns = [
    path("<slug:slug>/", views.soc_dashboard, name="dashboard"),
    path("<slug:slug>/sync/", views.sync_now, name="sync_now"),
]
