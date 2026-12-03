# REL-007: rotating RELEASE_PAT to least privilege (2 minutes, user-only)

The release workflow uses a broad personal token because `GITHUB_TOKEN` cannot push
refs that touch workflow files (by design). The current token is a classic PAT with
wide scope — replace it with a fine-grained PAT scoped to this repo only:

1. https://github.com/settings/personal-access-tokens → **Generate new token**
2. Repository access: **Only select repositories** → `alesanfe/BetterSteamTools`
3. Permissions — exactly two, nothing else:
   - **Contents: Read and write** (create tags + releases)
   - **Workflows: Read and write** (tags whose commits touch .github/workflows)
4. Expiration: 90 days or less — calendar the rotation
5. Update the secret:
   ```
   gh secret set RELEASE_PAT --repo alesanfe/BetterSteamTools
   ```
   (paste the new token when prompted — never into chat/history)
6. Verify: dispatch a patch release or re-run the tag step; delete the old classic
   PAT at https://github.com/settings/tokens once green.

Why this matters: the broad token in CI secrets can push to ANY repo the user owns.
The fine-grained one can only ever touch this fork — blast radius of a workflow
compromise drops to a single repository.
