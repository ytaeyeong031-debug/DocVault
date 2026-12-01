/**
 * Firestore Security Rules Test Spec ("Dirty Dozen" Payload Verification)
 * Verifies that all 12 adversarial attack vectors in security_spec.md are denied.
 */
export const DIRTY_DOZEN_PAYLOADS = [
  { name: '1. Unauthenticated Read/Write', op: 'get', path: '/vaultFiles/f1', auth: null, expect: 'PERMISSION_DENIED' },
  { name: '2. Unverified Email Spoof', op: 'create', path: '/userProfiles/u1', auth: { uid: 'u1', email_verified: false }, expect: 'PERMISSION_DENIED' },
  { name: '3. PII Blanket Read', op: 'get', path: '/userProfiles/u1', auth: { uid: 'u2', email_verified: true }, expect: 'PERMISSION_DENIED' },
  { name: '4. Directory Scraping (list)', op: 'list', path: '/emailDirectory', auth: { uid: 'u2', email_verified: true }, expect: 'PERMISSION_DENIED' },
  { name: '5. Identity Spoofing on File Create', op: 'create', path: '/vaultFiles/f1', auth: { uid: 'u2', email_verified: true }, payload: { ownerUid: 'u1' }, expect: 'PERMISSION_DENIED' },
  { name: '6. Shadow Field Injection', op: 'create', path: '/vaultFiles/f1', auth: { uid: 'u1', email_verified: true }, payload: { isAdmin: true }, expect: 'PERMISSION_DENIED' },
  { name: '7. ID Poisoning', op: 'create', path: '/vaultFiles/' + 'a'.repeat(200), auth: { uid: 'u1', email_verified: true }, expect: 'PERMISSION_DENIED' },
  { name: '8. Self-Accepting Link Request', op: 'update', path: '/accountLinks/u1_u2', auth: { uid: 'u1', email_verified: true }, payload: { status: 'accepted' }, expect: 'PERMISSION_DENIED' },
  { name: '9. Unauthorized Chunk Read Without Accepted Link', op: 'get', path: '/vaultFiles/f1/chunks/0', auth: { uid: 'u3', email_verified: true }, expect: 'PERMISSION_DENIED' },
  { name: '10. Owner Mutation by Shared User', op: 'update', path: '/vaultFiles/f1', auth: { uid: 'u2', email_verified: true }, payload: { name: 'tampered.pdf' }, expect: 'PERMISSION_DENIED' },
  { name: '11. Value/Size Poisoning', op: 'create', path: '/vaultFiles/f1', auth: { uid: 'u1', email_verified: true }, payload: { name: 'x'.repeat(300) }, expect: 'PERMISSION_DENIED' },
  { name: '12. Client Timestamp Forgery', op: 'create', path: '/vaultFiles/f1', auth: { uid: 'u1', email_verified: true }, payload: { createdAt: '2020-01-01T00:00:00Z' }, expect: 'PERMISSION_DENIED' }
];
