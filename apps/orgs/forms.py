from django import forms

from .models import Invitation, Membership, Organization


class InvitationForm(forms.ModelForm):
    class Meta:
        model = Invitation
        fields = ["email", "role"]
        widgets = {
            "email": forms.EmailInput(attrs={
                "class": "mt-1 w-full rounded border border-slate-300 px-3 py-2 text-sm",
                "placeholder": "colleague@example.com",
            }),
            "role": forms.Select(attrs={
                "class": "mt-1 w-full rounded border border-slate-300 px-3 py-2 text-sm",
            }),
        }

    def __init__(self, *args, organization=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.organization = organization

    def clean_email(self):
        from django.db.models import Q
        email = self.cleaned_data["email"].strip().lower()
        # Match by email OR username, in case accounts were created with the
        # email as their username (a common pattern).
        if Membership.objects.filter(
            Q(organization=self.organization, user__email__iexact=email)
            | Q(organization=self.organization, user__username__iexact=email)
        ).exists():
            raise forms.ValidationError("This person is already a member.")
        if Invitation.objects.filter(
            organization=self.organization, email__iexact=email, accepted_at__isnull=True,
        ).exists():
            raise forms.ValidationError("An invite is already pending for this email.")
        return email


class AcceptInvitationForm(forms.Form):
    """Placeholder form for the accept page — actual work happens in the view."""
    pass


class ClientOrganizationForm(forms.ModelForm):
    class Meta:
        model = Organization
        fields = ["name", "slug", "wazuh_group"]
        widgets = {
            "name": forms.TextInput(attrs={
                "class": "mt-1 w-full rounded border border-slate-300 px-3 py-2 text-sm",
                "placeholder": "Acme Manufacturing Ltd",
            }),
            "slug": forms.TextInput(attrs={
                "class": "mt-1 w-full rounded border border-slate-300 px-3 py-2 text-sm",
                "placeholder": "acme",
            }),
            "wazuh_group": forms.TextInput(attrs={
                "class": "mt-1 w-full rounded border border-slate-300 px-3 py-2 text-sm",
                "placeholder": "acme",
            }),
        }
        help_texts = {
            "slug": "Short identifier used in URLs. Lowercase, hyphens allowed.",
            "wazuh_group": "Wazuh agent group this client's endpoints belong to.",
        }

    def __init__(self, *args, msp=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.msp = msp

    def clean_slug(self):
        slug = self.cleaned_data["slug"].strip().lower()
        if Organization.objects.filter(slug=slug).exists():
            raise forms.ValidationError("That slug is already in use.")
        return slug

    def clean_wazuh_group(self):
        group = (self.cleaned_data.get("wazuh_group") or "").strip()
        if group and Organization.objects.filter(wazuh_group=group).exists():
            raise forms.ValidationError(
                "That Wazuh group is already assigned to another client."
            )
        return group


# Import Organization at top of forms.py
