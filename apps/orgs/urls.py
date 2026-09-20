from django.urls import path

from . import views, views_msp

app_name = "orgs"

urlpatterns = [
    path("msp/<slug:msp_slug>/clients/", views_msp.MspClientListView.as_view(), name="msp_clients"),
    path("msp/<slug:msp_slug>/clients/new/", views_msp.msp_client_create, name="msp_client_create"),
    path("<slug:slug>/dashboard/", views.dashboard, name="dashboard"),
    path("<slug:slug>/members/", views.MembersView.as_view(), name="members"),
    path("<slug:slug>/invite/", views.invite_create, name="invite_create"),
    path("<slug:slug>/invite/<str:token>/created/", views.invite_created, name="invite_created"),
    path("<slug:slug>/invite/<str:token>/revoke/", views.invite_revoke, name="invite_revoke"),
    path("invitations/<str:token>/", views.invite_accept, name="invite_accept"),
]
