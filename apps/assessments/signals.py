from django.db.models.signals import post_save, post_delete
from django.dispatch import receiver

from .derivation import apply_derived_status
from .models import ObjectiveResult


@receiver(post_save, sender=ObjectiveResult)
def _recompute_on_objective_save(sender, instance, **kwargs):
    apply_derived_status(instance.control_result, save=True)


@receiver(post_delete, sender=ObjectiveResult)
def _recompute_on_objective_delete(sender, instance, **kwargs):
    apply_derived_status(instance.control_result, save=True)
