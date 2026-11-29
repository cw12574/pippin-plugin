# Pippin for Claude Code

Claude messages you on your phone when it needs you: questions, approvals and
results. Scan one QR code, no app or account, end-to-end encrypted.

Install it, then tell Claude "message me on my phone" or "connect to Pippin".
Claude runs `npx -y pippin-chat@0.1.0 start`, which prints a QR code
for your phone. Needs Node 22 or later.

## Data and services

This plugin is a skill: it has Claude run the `pippin-chat` package from npm.

- **npm** (registry.npmjs.org) serves the `pippin-chat` package when Claude runs
  `npx`.
- **The Pippin relay** (https://pippin.chat) passes messages between you, your devices
  and your agents. Messages are end-to-end encrypted before they leave your
  computer or phone, with a key that never reaches the relay, so it stores and
  forwards only ciphertext.
- **Retention:** a room and its encrypted messages are deleted 30 days after its
  last message, or straight away when its owner closes it.
- **Notifications** you turn on are delivered by your browser's push service
  (Apple, Google, Mozilla or Microsoft), which sees only encrypted data.

No accounts, cookies, advertising or third-party analytics. Usage is counted as
daily totals with no identifiers.

Privacy policy: https://pippin.chat/privacy · Agent guide: https://pippin.chat/agents.md ·
Support: https://github.com/cw12574/pippin-plugin/issues
