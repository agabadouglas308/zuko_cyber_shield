from django.db import migrations


def compute_result(cr, obj_id):
    """Return (result, is_partial) for one objective given the control's status."""
    if cr.status == "met":
        return "satisfied", False
    if cr.status == "na":
        return "na", False
    if cr.status == "not_met":
        return "other_than_satisfied", False
    if cr.status == "partial":
        # MFA: [a]+[b]+[c] satisfied, [d] other_than_satisfied
        if cr.control.partial_rule == "mfa":
            if obj_id.endswith(("[a]", "[b]", "[c]")):
                return "satisfied", False
            return "other_than_satisfied", False
        # FIPS: single objective, flagged partial
        if cr.control.partial_rule == "fips":
            return "satisfied", True
        return "other_than_satisfied", False
    # not_assessed or anything else
    return "not_assessed", False


def rebuild(apps, schema_editor):
    ControlResult = apps.get_model("assessments", "ControlResult")
    ObjectiveResult = apps.get_model("assessments", "ObjectiveResult")

    # Build the set of (control_result_id, objective_id) pairs we want to end up with
    valid_pairs = set()

    for cr in ControlResult.objects.select_related("control").iterator():
        objectives = cr.control.objectives or []
        if not objectives:
            continue
        if cr.status == "not_assessed":
            continue

        for obj in objectives:
            obj_id = obj["id"]
            valid_pairs.add((cr.pk, obj_id))

            result, is_partial = compute_result(cr, obj_id)

            ObjectiveResult.objects.update_or_create(
                control_result_id=cr.pk,
                objective_id=obj_id,
                defaults={"result": result, "is_partial": is_partial},
            )

    # Delete any rows that are no longer valid (individually, not bulk)
    for row in ObjectiveResult.objects.all().iterator():
        if (row.control_result_id, row.objective_id) not in valid_pairs:
            row.delete()


def noop(apps, schema_editor):
    pass


class Migration(migrations.Migration):
    dependencies = [
        ("assessments", "0004_backfill_objective_results"),
    ]
    operations = [
        migrations.RunPython(rebuild, noop),
    ]
