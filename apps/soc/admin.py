from django.contrib import admin

from .models import SocAgent, SyncRun


@admin.register(SocAgent)
class SocAgentAdmin(admin.ModelAdmin):
    list_display = ("agent_id", "name", "status", "ip", "organization", "last_keepalive")
    list_filter = ("status", "organization", "wazuh_group")
    search_fields = ("agent_id", "name", "ip")
    readonly_fields = ("created_at", "updated_at")


@admin.register(SyncRun)
class SyncRunAdmin(admin.ModelAdmin):
    list_display = (
        "started_at", "status", "agents_seen",
        "agents_added", "agents_updated", "triggered_by",
    )
    list_filter = ("status",)
    readonly_fields = [f.name for f in SyncRun._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
