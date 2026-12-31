# Bitar Tex Warehouse Inventory — Security Specification

## 1. Data Invariants
1. Every document in `fabrics`, `fabricColors`, `invoices`, and `invoiceItems` has an immutable `ownerId` strictly matching `request.auth.uid`.
2. Every document in `users/{userId}` has `userId == userId == request.auth.uid` and stores zero PII (no email, phone, or physical address).
3. `fabricColors` references a valid existing `fabrics/{fabricId}` owned by the same user on create.
4. `invoiceItems` references a valid `invoices/{invoiceId}` (either already existing or created in the same batch via `existsAfter`) owned by the same user.
5. Every `list` rule enforces `resource.data.ownerId == request.auth.uid` (no blanket signed-in reads).
6. All `create` and `update` timestamps equal `request.time`; `createdAt` and `ownerId` are immutable on update.
7. All document IDs match `^[a-zA-Z0-9_\-]+$` with length ≤ 128; all strings have strict `.size()` bounds; all numeric amounts, weights, and rolls are non-negative (`weight > 0` on line items).
8. Strict key allowlists (`hasAll` + `hasOnly` on create, `affectedKeys().hasOnly(...)` on update) block shadow fields.
9. All write operations require `request.auth.token.email_verified == true`.

## 2. The "Dirty Dozen" Attack Payloads
1. **Unauthenticated read/write** to `/fabrics/fab1` -> DENIED.
2. **Cross-user read** of `/invoices/inv1` where `ownerId != request.auth.uid` -> DENIED.
3. **Spoofed ownerId on create** (`ownerId: "victimUid"`) -> DENIED.
4. **Shadow field injection** on create/update (`isAdmin: true` or `extraField: "x"`) -> DENIED.
5. **Unverified email write** (`email_verified: false`) -> DENIED.
6. **ID poisoning** (`/fabrics/` + 200-char junk ID) -> DENIED.
7. **Mutating immutable `ownerId` or `createdAt`** on update -> DENIED.
8. **Fake client timestamp** (`createdAt: new Date(2020, 0, 1)`) -> DENIED.
9. **Negative weight or negative cost** (`weight: -10`, `costPerKg: -5`) -> DENIED.
10. **Invalid hex color** (`hex: "javascript:alert(1)"`) -> DENIED.
11. **Invalid invoice type enum** (`type: "refund_hack"`) -> DENIED.
12. **Blanket list query** without `where('ownerId', '==', uid)` -> DENIED.
