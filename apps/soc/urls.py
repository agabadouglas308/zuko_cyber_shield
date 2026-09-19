from django.urls import path

from . import views, views_alerts

app_name = "soc"

urlpatterns = [
    path("<slug:slug>/", views.soc_dashboard, name="dashboard"),
    path("<slug:slug>/sync/", views.sync_now, name="sync_now"),
    path("<slug:slug>/alerts/", views_alerts.AlertListView.as_view(), name="alerts"),
    path("alerts/<int:pk>/", views_alerts.alert_detail, name="alert_detail"),
    path("alerts/<int:pk>/triage/", views_alerts.alert_triage, name="alert_triage"),
    path("alerts/<int:pk>/respond/", views_alerts.alert_respond, name="alert_respond"),
    path("<slug:slug>/responses/", views_alerts.response_history, name="response_history"),
]
