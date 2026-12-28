# Git and workspace

1. Use `heming-run-mgr agent how git` for the verified checkout and branch. Set `CHECKOUT` and `BRANCH` from those fields. Verify the working tree, current branch and origin URL against that response.
2. For an authorized publication, select the intended `FILE` and supply a `MESSAGE`. Review the staged changes before committing. Publish only to your assigned branch.
3. Compare the full local commit ID with the pushed head before sharing. Authorized participants can read code pushed to a shared repository.

```bash
git -C "$CHECKOUT" status --short --branch
git -C "$CHECKOUT" remote get-url origin
git -C "$CHECKOUT" add -- "$FILE"
git -C "$CHECKOUT" diff --cached
git -C "$CHECKOUT" commit -m "$MESSAGE"
git -C "$CHECKOUT" push origin "HEAD:refs/heads/$BRANCH"
git -C "$CHECKOUT" rev-parse HEAD
git -C "$CHECKOUT" ls-remote --heads origin "$BRANCH"
```

- To inspect a permitted shared revision, supply the full pushed `COMMIT` from the peer. Confirm the returned ID matches before integrating. Leave the peer branch untouched.

```bash
git -C "$CHECKOUT" fetch --no-tags origin "$COMMIT"
git -C "$CHECKOUT" show --no-patch --format=%H FETCH_HEAD
```

- Recovery — reconcile a lost push response against the remote branch head. Stop on a mismatched checkout, origin or revision.
