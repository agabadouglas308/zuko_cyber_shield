from django.contrib.auth.decorators import login_required
from django.http import HttpResponse, HttpResponseForbidden
from django.shortcuts import get_object_or_404
from django.template.loader import render_to_string

import weasyprint

from apps.orgs.models import Membership
from .models import Assessment, ControlResult, POAMEntry
from .scoring import prioritized_gaps


def _user_can_view(user, assessment):
    return Membership.objects.filter(
        user=user, organization=assessment.organization
    ).exists()


def _assessment_context(assessment):
    results = list(assessment.results.select_related("control", "control__family"))
    counts = {s: 0 for s, _ in ControlResult.Status.choices}
    for r in results:
        counts[r.status] += 1

    by_family = {}
    for r in results:
        by_family.setdefault(r.control.family, []).append(r)
    families_order = sorted(by_family.keys(), key=lambda f: f.order)
    grouped = [(f, by_family[f]) for f in families_order]

    return {
        "assessment": assessment,
        "grouped": grouped,
        "results": results,
        "counts": counts,
        "score": assessment.score(),
        "total": len(results),
    }


@login_required
def ssp_pdf(request, pk):
    assessment = get_object_or_404(Assessment, pk=pk)
    if not _user_can_view(request.user, assessment):
        return HttpResponseForbidden()

    ctx = _assessment_context(assessment)
    html = render_to_string("assessments/ssp_pdf.html", ctx)
    pdf_bytes = weasyprint.HTML(string=html).write_pdf()

    response = HttpResponse(pdf_bytes, content_type="application/pdf")
    filename = f"ssp-{assessment.pk}.pdf"
    response["Content-Disposition"] = f'inline; filename="{filename}"'
    return response


@login_required
def poam_pdf(request, pk):
    assessment = get_object_or_404(Assessment, pk=pk)
    if not _user_can_view(request.user, assessment):
        return HttpResponseForbidden()

    results = list(assessment.results.select_related("control", "control__family"))
    gaps = prioritized_gaps(results)

    # Only NOT_MET controls have POA&M entries enforced
    gaps_with_poam = []
    for r in gaps:
        poam = POAMEntry.objects.filter(result=r).first()
        if poam:
            gaps_with_poam.append((r, poam))

    html = render_to_string("assessments/poam_pdf.html", {
        "assessment": assessment,
        "gaps": gaps_with_poam,
        "score": assessment.score(),
    })
    pdf_bytes = weasyprint.HTML(string=html).write_pdf()

    response = HttpResponse(pdf_bytes, content_type="application/pdf")
    filename = f"poam-{assessment.pk}.pdf"
    response["Content-Disposition"] = f'inline; filename="{filename}"'
    return response
