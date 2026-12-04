### Dangerous code (AST findings)

1. Replace dynamic execution: eval, exec, os.system, subprocess with shell=True, __import__ with a variable. Use a direct call or a fixed mapping of allowed actions.
2. Remove code that downloads and runs content at runtime. Vendor what is needed or delete the feature.
3. Replace unsafe deserialization: pickle.loads -> json.loads; yaml.load -> yaml.safe_load (or yaml.load with Loader=yaml.SafeLoader).
4. If the dangerous call is the skill's declared purpose (a shell-runner skill), keep it, narrow it to an allowlist of commands, and document the risk in SKILL.md. Otherwise delete it.
