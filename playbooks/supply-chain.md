### Supply chain (SC1, SC4)

1. Pin every dependency to an exact version in requirements.txt / package.json. No ranges, no unpinned names.
2. For each SC4 CVE finding, upgrade the package to the fixed release the OSV.dev advisory names (check the finding evidence, or look it up at osv.dev). Prefer the smallest version bump that clears the CVE.
3. Remove install patterns that execute remote content: curl | bash, wget | sh, pip install from a URL or git+https, npm postinstall scripts that fetch code.
4. Re-scan. If a fixed version breaks the skill's code, update the code for the new API instead of keeping the vulnerable pin.
