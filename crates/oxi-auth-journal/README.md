# oxi-auth-journal

The erasure journal of `oxi-auth` in an S3-compatible storage, for a project that has no journal of its own.

An old copy of the database still has everybody who was erased since. The journal is what the module reads after a restore to erase them again. It lives apart from the database and holds numbers only: no address, no phone, no name.

A project that already keeps such a journal implements `ErasureJournal` over it and does not need this crate.

## What the storage needs

RustFS 1.0.5 or newer, or another S3-compatible storage with `If-None-Match` on writes, versions, and Object Lock.

1. **Another machine than the database.** `sites.database` and `sites.journal` are names of machines or sites, chosen by whoever runs them: `west-1`, `east-office`. They are not addresses. Two containers next to each other have different addresses and burn down together, and nobody but you knows that. The same name twice is refused, and so is a storage at the address of the database.
2. **A bucket with Object Lock**, created with it, and a default retention in the mode `COMPLIANCE`. The term is at least as long as the oldest copy of the database lives. `Lock::Without` starts without it and says so at every start.
3. **Two access keys.** The server gets the first one, the cleaning command the second one.

| Right | Server | Cleaning |
|---|---|---|
| `s3:PutObject`, `s3:GetObject`, `s3:GetObjectVersion` | yes | yes |
| `s3:ListBucketVersions`, `s3:GetBucketVersioning`, `s3:GetBucketObjectLockConfiguration` | yes | yes |
| `s3:GetObjectRetention` | no | yes |
| `s3:DeleteObjectVersion` | **no** | yes |
| `s3:PutBucketObjectLockConfiguration`, `s3:PutBucketVersioning`, `s3:BypassGovernanceRetention` | **no** | **no** |

The server tries at every start whether its key can do what it must not. It writes the settings that are there already and deletes a version that is not there, so nothing changes. What it finds comes back as `Weakness` and goes to the technical journal as `erasure_journal_weak`.

## How it works

```text
lines/<number of the erasure>    the line, and the link the chain ended with before it
chain/<20 digits>                digest of the former link, digest of the line, time
anchor/<20 digits>               the last link that was cleaned away
```

- **Every object is written once** and signed with HMAC-SHA256 together with its name. Two servers cannot take one place in the chain.
- **A receipt is given after both writes.** Between them there is a line without a link and without a receipt. A repeat gives it its link, and so does a reader.
- **A reader checks everything:** the signature, the former link, the digest of the line, and that nobody wrote over an object or deleted it. The bucket keeps the first version, but an ordinary read would show the new one. Whatever is wrong comes back as `Unreadable` with its place, and the service stays closed.
- **What nobody can see:** without Object Lock somebody with the right to delete can remove the last line together with its link. The chain ends earlier and looks whole.

## Signing keys

At least 32 random bytes each, by name. A new key becomes `current`, and the former ones stay for as long as there are lines they have signed: without its key a line cannot be read.

## Cleaning

`Cleaner` is for a command, not for the server. It removes the oldest lines up to the first one that has to stay; `keep_line` of the core decides that. It leaves a signed anchor with the moment since which the journal is complete. A copy of the database made before that moment is refused by the recovery.

Do not clean while a restored database reads the journal. A line that goes away between two requests of a reader looks destroyed; reading once more shows the truth.
