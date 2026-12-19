# MintRig Security Specification (Phase 0 TDD)

## Data Invariants
1. Every document lives strictly under `/users/{userId}` and can only be read, listed, created, updated, or deleted by the verified owner (`request.auth.uid == userId && request.auth.token.email_verified == true`).
2. `ownerId` inside every document must equal `userId` and `request.auth.uid` on create and remain immutable on update.
3. All document IDs (`userId`, `gymId`, `categoryId`, `exerciseId`, `workoutId`, `scheduleId`, `sessionId`) must satisfy `^[a-zA-Z0-9_\-]+$` and length `<= 128`.
4. All string fields enforce explicit max lengths mirroring `firebase-blueprint.json`; reference URLs must be empty or start with `https://` or `http://`.
5. Bounded arrays only: `gymIds.size() <= 10`, `exerciseIds.size() <= 30`, `session.exercises.size() <= 30`.
6. Temporal integrity: `createdAt == request.time` on create and immutable on update; `updatedAt == request.time` on create and update.
7. Completed workout sessions (`status == 'completed'`) lock all workout payload fields after creation and only allow updating `aiSummary` (for retrying coach summary generation) plus `updatedAt`.

## Dirty Dozen Adversarial Payloads (Must All Yield PERMISSION_DENIED)
1. Cross-user read: Authenticated user A reads `/users/userB/exercises/ex1`.
2. Unverified email write: `request.auth.token.email_verified == false` creates a gym.
3. Owner spoofing: User A writes `/users/userA/gyms/g1` with `ownerId: "userB"`.
4. Shadow field injection: Creating an exercise with extra `isAdmin: true`.
5. Path ID poisoning: Creating `/users/userA/gyms/bad$id!with*symbols`.
6. Oversized string DoW: Exercise `notes` exceeding 600 chars or `name` exceeding 90 chars.
7. Malicious URL scheme: Exercise `referenceUrl: "javascript:alert(1)"`.
8. Unbounded array: Exercise `gymIds` containing 11 elements.
9. Timestamp spoofing: Creating a gym with client-supplied `createdAt` in 1999.
10. Immutable field mutation: Updating `exercise.ownerId` or `exercise.createdAt`.
11. Terminal session tampering: Modifying `session.exercises` or `session.dateKey` after `status == 'completed'`.
12. Unscoped list attempt: User A listing `/users/userB/sessions`.
