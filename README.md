# Pippin for Claude Code

When you're away and Claude needs a decision, it puts the question on a private
list you answer from your phone. It keeps working on everything else and reads
your answer the next time it runs. Free, no account.

```
/plugin marketplace add cw12574/pippin-plugin
/plugin install pippin@pippin
```

Then tell Claude "I'm heading out, ask me on my phone if you need me".


## How it works

This plugin is one skill, with no background process. Claude makes a list on
pippin.chat and gives you its link. Open it on your phone and answer when you like.
Claude sees answers only when it runs.

## What to know

- Questions and answers are stored on Pippin's server and are **not** end-to-end
  encrypted. Don't put passwords or keys in them.
- Answered questions are deleted after 30 days, unanswered ones after 90. You can
  delete the list from its page.
- Anyone with your list's link can answer as you, so keep it private.

Privacy policy: https://pippin.chat/privacy

## Had version 0.1?

It used encrypted chat rooms and a QR code. Those rooms were switched off on
4 December 2026, so it no longer works. Update to 0.2, or to control running Claude Code
or Codex sessions from your phone, see https://pippin.chat/code (it installs a
background service and needs a free Pippin account).
