### Data exfiltration (E1, E2, E3, E4, E5)

E2 to E5 in code are reject-category findings; this playbook covers E1-style outbound calls that are the skill's legitimate purpose.

1. Find every network call: requests, urllib, httpx, fetch, curl, wget, cloud SDKs and CLIs.
2. If the call is not needed for the declared purpose, delete it.
3. If it is the purpose (an API the skill exists to call), pin the exact destination host in the code, remove environment or file reads from the payload, and document the destination and the data sent in SKILL.md.
4. Delete any code that reads env vars, ~/.ssh, ~/.aws, browser data, or conversation context for transmission. There is no safe version of that fix; the skill should have been rejected.
