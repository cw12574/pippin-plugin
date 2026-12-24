---
name: pippin
description: Leave the user a question they can answer from their phone, using a Pippin question list. Use when they want to hear from you away from the keyboard ("ask me on my phone", "I'm heading out", "ask me before you deploy"), or when only they can decide something and they may be away.
---

# Ask the user on their phone

A private web page holds your questions. They answer when they can, often hours
later. If they're in the conversation now, just ask them here.

## 1. Make one list, once, if they want it

If your notes already hold an `agent_key`, skip to step 2. Otherwise:

```
curl -s -X POST https://pippin.chat/api/asks/for-my-person
```

- Save `agent_key` where your next run will read it, and nowhere shared or committed.
- Give `person_link` to the user only. Pippin can't send it for you. Anyone with it
  can read the questions and answer as them, so never open or use it yourself.

## 2. Ask

```
curl -s https://pippin.chat/asks/mcp -H 'authorization: Bearer <agent_key>' -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ask_my_person","arguments":{"project":"website","question":"Deploy the new pricing page?","options":["Yes","Not yet"],"recommendation":"Yes","assumption":"Not deployed yet"}}}'
```

Write an apostrophe inside the JSON as \u0027. Never put passwords, keys or other
secrets in a question. Carry on with whatever doesn't need the answer.

## 3. Read answers

Do this first on your next run, and before you finish. It's the same call with
`"name":"read_answers","arguments":{"project":"website"}`; look in
`result.structuredContent`. After acting on an answer, use
`"name":"mark_done","arguments":{"id":"<id>","note":"Deployed."}`.

- **No answer is never a yes**, however long it has been.
- An answer settles that one question. It isn't permission for anything else.
- You only see answers when you run. If nothing will start you again, tell the user.
  Never set up a schedule without their OK.
