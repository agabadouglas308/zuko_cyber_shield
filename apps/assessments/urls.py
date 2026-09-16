from django.urls import path

from . import views

app_name = "assessments"

urlpatterns = [
    path("", views.AssessmentListView.as_view(), name="list"),
    path("assessments/new/", views.AssessmentCreateView.as_view(), name="create"),
    path("assessments/<int:pk>/", views.AssessmentDetailView.as_view(), name="detail"),
    path("assessments/<int:pk>/finalize/", views.assessment_finalize, name="finalize"),
    path("results/<int:pk>/edit/", views.ControlResultUpdateView.as_view(), name="result_edit"),
]

# Append:
from . import pdf as pdf_views

urlpatterns += [
    path("assessments/<int:pk>/ssp.pdf", pdf_views.ssp_pdf, name="ssp_pdf"),
    path("assessments/<int:pk>/poam.pdf", pdf_views.poam_pdf, name="poam_pdf"),
]
