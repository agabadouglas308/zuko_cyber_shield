from django.db import migrations


def backfill(apps, schema_editor):
    ControlResult = apps.get_model("assessments", "ControlResult")
    ObjectiveResult = apps.get_model("assessments", "ObjectiveResult")

    for cr in ControlResult.objects.select_related("control"):
        objectives = cr.control.objectives or []
        if not objectives:
            continue

        for obj in objectives:
            obj_id = obj["id"]

            if cr.status == "met":
                result = "satisfied"
                is_partial = False
            elif cr.status == "not_met":
                result = "other_than_satisfied"
                is_partial = False
            elif cr.status == "na":
                result = "na"
                is_partial = False
            elif cr.status == "partial":
                result = "other_than_satisfied"
                if cr.control.partial_rule == "mfa":
                    if obj_id.endswith("[a]") or obj_id.endswith("[b]"):
                        result = "satisfied"
                        is_partial = False
                elif cr.control.partial_rule == "fips":
                    is_partial = True
            else:
                continue

            ObjectiveResult.objects.get_or_create(
                control_result=cr,
                objective_id=obj_id,
                defaults={
                    "result": result,
                    "is_partial": is_partial,
                },
            )


def unbackfill(apps, schema_editor):
    ObjectiveResult = apps.get_model("assessments", "ObjectiveResult")
    ObjectiveResult.objects.all().delete()


class Migration(migrations.Migration):
    dependencies = [
        ("assessments", "0003_objectiveresult_is_partial"),
    ]
    operations = [
        migrations.RunPython(backfill, unbackfill),
    ]
