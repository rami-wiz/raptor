# /security-contact - Find Security Disclosure Contacts

Find verified security contact points for responsible vulnerability disclosure.

## Usage

```
/security-contact <company_name_or_domain>
```

## Instructions

1. **Read the skill file:**
   `.claude/skills/security-contact/SKILL.md`

2. **Follow the Execution Mode** defined in that skill exactly

3. **The company/domain to search is:**
   `$ARGUMENTS`

## Key Points

- **Step 1**: Run `identify_company.py`, show brief 2-line summary
- **Step 2**: Spawn 4 parallel Task agents (haiku model) for discovery
- **Step 3**: Wait for agents, compile and present final table only

## Output Rules

- DO NOT show intermediate script output
- DO NOT show raw WebSearch/WebFetch results
- ONLY show: initial status line → final summary table

## Example Output

```
Finding security contacts for **Synthesia**...
Domain: synthesia.io | Trust Center: security.synthesia.io

## Security Contacts for Synthesia

### Verified Channels

| Channel | Details | Source |
|---------|---------|--------|
| Email | support@synthesia.io | Security Practices |
| Bug Bounty | HackerOne (private) | Security Practices |

### Recommended Disclosure Path
1. Email support@synthesia.io requesting security team contact
2. Request access to private HackerOne program
```
