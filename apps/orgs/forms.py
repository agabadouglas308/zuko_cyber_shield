from django import forms

from .models import Invitation, Membership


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
