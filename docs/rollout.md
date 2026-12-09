# Rolling out SCPs safely

1. **Inventory.** Use CloudTrail/Athena or IAM Access Analyzer unused-access findings to learn what each OU actually
   calls before you restrict it. Region lock especially: find which regions are really in use.
2. **Create a sandbox OU** with two or three non-production accounts. Attach the policy there first.
3. **Test with the table in `guardrail-catalog.md`.** Confirm both the deny and the break-glass path.
4. **Alert on SCP denies** (`AccessDenied` with an SCP explicit-deny message) for a week. Fix legitimate workflows by
   adjusting the policy or exempted role, not by removing the guardrail.
5. **Promote** to a non-prod OU, then prod OUs, one policy at a time. Never attach several new SCPs in one change.
6. **Keep a break-glass role** outside normal federation, protected by hardware MFA, with alerts on every use.
7. **Remember limits:** five SCPs per target, 5,120 characters per policy, SCPs do not apply to the management
   account or to service-linked roles.
8. **Review quarterly.** Drop controls nobody needs; add the ones your incidents taught you.
