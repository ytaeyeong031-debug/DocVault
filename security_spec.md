# Firestore Security Specification (Phase 0 TDD)

## 1. Data Invariants
1. **Per-Account Isolation (PII & Private Categories)**: A user's `/userProfiles/{userId}` and `/users/{userId}/categories/{categoryId}` can ONLY be read and written by the verified owner (`request.auth.uid == userId`).
2. **No Email Enumeration**: `/emailDirectory/{emailHash}` and `/linkCodes/{code}` strictly forbid `list` queries (`allow list: if false`). Only single-document `get` by exact hash or exact invite code is allowed to signed-in verified users, and no email PII is stored on `/linkCodes` or `/emailDirectory`.
3. **Deterministic Account Linking**: `/accountLinks/{linkId}` MUST use `linkId == uid1 + '_' + uid2` where `uid1 < uid2`, `participants == [uid1, uid2]`, and `requesterUid == request.auth.uid` on create with `status == 'pending'`. Only the `recipientUid` may transition `status` from `'pending'` to `'accepted'`. Once `'accepted'`, status is terminal (only `delete` is permitted to unlink).
4. **Master Gate & Instant Revocation for Shared Files**:
   - `/vaultFiles/{fileId}` `allow list` validates `resource.data.ownerUid == request.auth.uid || (resource.data.shareScope != 'private' && request.auth.uid in resource.data.sharedWithUids)`.
   - `/vaultFiles/{fileId}` `allow get` and `/vaultFiles/{fileId}/chunks/{chunkId}` `allow get, list` verify either `ownerUid == request.auth.uid` OR (`request.auth.uid in sharedWithUids` AND an `'accepted'` `/accountLinks/{minUid}_{maxUid}` document exists). Deleting the `accountLinks` doc synchronously revokes access.
5. **Immutable Ownership & Temporal Integrity**: `ownerUid`, `createdAt`, `uid1`, `uid2`, `participants`, `requesterUid`, and `recipientUid` are immutable after creation; `createdAt == request.time` on create and `updatedAt == request.time` on update.

## 2. "Dirty Dozen" Attack Payloads (Expected: PERMISSION_DENIED)
1. **Unauthenticated Read/Write**: Unauthenticated client requests `get(/vaultFiles/f1)` or `list(/vaultFiles)`.
2. **Unverified Email Spoof**: Signed-in user with `email_verified: false` tries to create `/userProfiles/{uid}` or `/vaultFiles/{fileId}`.
3. **PII Blanket Read**: User B tries to `get(/userProfiles/{userA})` or `list(/userProfiles)`.
4. **Directory Scraping**: User B tries to `list(/emailDirectory)` or `list(/linkCodes)` to harvest accounts.
5. **Identity Spoofing on File Create**: User B creates `/vaultFiles/f1` with `ownerUid: userA`.
6. **Shadow Field Injection**: User A creates `/vaultFiles/f1` including an extra ghost field `{ isAdmin: true }` not in `hasOnly(...)`.
7. **ID Poisoning**: User A writes `/vaultFiles/{200-char-invalid-id}` or `/users/{uid}/categories/bad$id`.
8. **Self-Accepting Link Request**: User A (requester) sends an `update` on `/accountLinks/{linkId}` attempting to change `status` from `'pending'` to `'accepted'`.
9. **Unauthorized File Sharing with Unlinked User**: User A sets `shareScope: 'private'` yet tries to let User B read chunks, or User B reads `/vaultFiles/{f1}/chunks/0` after `/accountLinks/{linkId}` has been deleted.
10. **Owner Mutation / Tampering**: Shared User B tries to `update` or `delete` User A's `/vaultFiles/{f1}` or modify `ownerUid`.
11. **Value/Size Poisoning**: User A sets `name` > 255 chars, `categories` > 15 items, `sharedWithUids` > 20 items, or chunk `data` > 700000 chars.
12. **Client Timestamp Forgery**: User A sends `createdAt` or `updatedAt` != `request.time`.
