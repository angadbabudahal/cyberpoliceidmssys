# Security Specification - Nepal Police Cyber Bureau

## Data Invariants
- A `Complaint` must have a valid `incidentType` and `status`.
- Only `Pending` complaints can be created by unauthenticated users (or authenticated citizens).
- Only Bureau Officers can update the `status` and `priority` of a complaint.
- `InvestigationLog` can ONLY be created by Bureau Officers.
- `isVerified` is a system-level flag (or set via a trusted verification mock).

## The Dirty Dozen (Test Payloads)

1. **Identity Spoofing**: Attempt to create a complaint with `isVerified: true` directly.
2. **Status Escalation**: Complainant attempts to change status from `Pending` to `Resolved`.
3. **Ghost Fields**: Attempt to add `adminNotes` field to a public complaint creation.
4. **ID Poisoning**: Attempt to create a log with a 2KB junk string as `complaintId`.
5. **Unauthorized Logging**: A citizen attempting to add a log to their own case.
6. **Immutable Field Attack**: Attempt to change `createdAt` on an existing complaint.
7. **Resource Poisoning**: Sending a 1MB string in `complainantName`.
8. **Orphaned Logs**: Creating a log for a non-existent `complaintId`.
9. **Priority Tamper**: Citizen attempting to set `priority: "High"`.
10. **Data Scraping**: Authenticated citizen trying to list all complaints.
11. **PII Leak**: Non-officer trying to read another user's complaint using 'get'.
12. **Verified Spoof**: authenticated user but `email_verified` is false (if we use email).

## Test Runner (firestore.rules.test.ts)

*Note: This is a conceptual test runner for rule validation.*

```ts
// Tests cases for denial of the above payloads.
// 1. Complaint creation with isVerified: true should fail.
// 2. Complaint update of status by owner should fail if not an officer.
// ...
```
