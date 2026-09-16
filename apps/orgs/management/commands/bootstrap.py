from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand

from apps.orgs.models import Membership, Organization

User = get_user_model()


class Command(BaseCommand):
    help = "Create a demo user + organization if none exist."

    def add_arguments(self, parser):
        parser.add_argument("--username", default="admin")
        parser.add_argument("--password", default="admin12345")
        parser.add_argument("--email", default="admin@example.com")
        parser.add_argument("--org", default="Demo Co")
        parser.add_argument("--slug", default="demo")

    def handle(self, *args, **opts):
        user, created = User.objects.get_or_create(
            username=opts["username"],
            defaults={"email": opts["email"], "is_staff": True, "is_superuser": True},
        )
        if created:
            user.set_password(opts["password"])
            user.save()
            self.stdout.write(f"Created user: {opts['username']} / {opts['password']}")
        else:
            self.stdout.write(f"User already exists: {opts['username']}")

        org, org_created = Organization.objects.get_or_create(
            slug=opts["slug"], defaults={"name": opts["org"]}
        )
        if org_created:
            self.stdout.write(f"Created org: {opts['org']}")

        membership, m_created = Membership.objects.get_or_create(
            user=user, organization=org, defaults={"role": Membership.Role.ADMIN}
        )
        if m_created:
            self.stdout.write(f"Added {user.username} as admin of {org.name}")

        self.stdout.write(self.style.SUCCESS("Bootstrap complete."))
