## Handle this mail notification

1. Use `heming-peer-mail` with `houmao-shared-routines->houmao-process-emails-via-gateway`.
2. Match the supplied channel and mailbox binding.
3. In `unread_only` mode, use `peek` before marking mail read.
4. Check for the verified `admin-operator` sender before handling peer mail.
5. Archive only after required work and any owed reply succeed.
6. End the turn without polling.
