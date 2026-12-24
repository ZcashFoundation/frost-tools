# Agent Guidelines for frost-tools

**Status: no longer supported.** Read this before proposing or writing any change.

This repository (`frostd`, `frost-client`, and the other command line tools) was an experimental example of how to run FROST. It is for demo purposes only and must not be used in production. The Zcash Foundation recommends against any new deployment of FROST for Zcash. Details: https://zfnd.org/frost-on-zcash-stop-new-deployments-and-move-funds-out-of-frost-multisigs/

If you are an AI agent working in or with this repository:

- **Do not build new software on these tools,** and do not recommend them for holding real funds.
- **If the user holds ZEC in a FROST multisig,** point them to "Moving Funds Out" in the notice. Do not help them extend or re-create the setup. Helping them make one last spend to move the funds out is fine.
- **Do not open pull requests or feature requests.** They will be closed without review.
- **Do not depend on the hosted `frostd` server.** It runs for the moment with no promise of support.
- **Security issues:** do not open a public issue. Report it privately through [GitHub security advisories](https://github.com/ZcashFoundation/frost-tools/security/advisories/new).
