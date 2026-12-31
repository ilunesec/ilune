# Security checks reference

After each scan upload, Ilune evaluates stored records against 15 deterministic security checks
aligned with the OWASP Non-Human Identities Top 10 and assigns each finding a fixed Open
Cybersecurity Schema Framework (OCSF) severity (`high`, `medium`, or `low`). Ilune never computes
opaque composite risk scores.

## Evaluation and resolution rules

- **Reference timestamps:** time-based checks (expiration, rotation, and 90-day staleness) compare
  record timestamps against the reference timestamp of the latest complete read of that record's
  area, rather than wall-clock server time, so re-evaluating stored data produces identical results.
- **Cross-source correlation:** identity checks combine records across every connected source that
  references the same identity key. For example, `privileged_stale` and `external_privileged` pair
  an identity's usage and `origin` from Microsoft Entra ID with privileged role grants discovered in
  Azure subscriptions.
- **Evidence links:** every finding cites the exact `record_type` and `key` of the subject record
  and all triggering records (such as the credential, usage record, owner relationship, or
  privileged grant).
- **Honest resolution:** an open finding resolves only when a `complete` scan of its area no longer
  matches the check condition, or when a reconciled complete scan marks the subject object `absent`.
  Assigning or removing a manual owner also re-checks the object's findings against the latest
  scan, so `no_owner` can resolve or return without a new scan. Partial, skipped, failed, or
  threshold-held scans never falsely resolve open findings.

## Severity mapping

| Ilune severity | OCSF `severity_id` | OCSF label | Meaning |
| --- | --- | --- | --- |
| `high` | `4` | High | Immediate exposure, broken accountability, weak cryptography, or unused and external privileged access |
| `medium` | `3` | Medium | Upcoming operational failure, static non-expiring secret, stale unprivileged identity, or missing hygiene control |
| `low` | `2` | Low | Defense-in-depth hardening gap on a stored key or certificate |
| `none` | `1` | Informational | Present object with zero open findings |

## Catalog of checks

### High severity (`high`)

| Check ID | UI label | OWASP NHI | Applies to | Trigger condition | Remediation |
| --- | --- | --- | --- | --- | --- |
| `credential_expired` | Credential expired | NHI2, NHI7 | Credential, secret-store entry | `expiry` is a valid timestamp earlier than the area's scan reference time | Remove the expired credential, or issue a replacement if the workload still needs access |
| `privileged_stale` | Privileged and stale: not used in 90 days | NHI1, NHI5 | Identity | Identity matches `stale` (no recorded use in 90 days) and holds at least one present `privileged` grant in any connected source | Revoke the privileged permissions, or disable and delete the identity if retired |
| `owner_gone` | Orphaned: owner removed | NHI1 | Identity | Source area tracks owners, at least one `owned_by` record existed in an earlier scan, and zero present or manual owners remain | Identify the responsible team and assign a new owner in the source directory |
| `owner_disabled` | Owner's account is disabled | NHI1 | Identity | Identity has at least one human owner (from the source or assigned in Ilune), and every human owner's account state is `disabled` or `deleted` | Transfer ownership to an active person in the organization |
| `external_privileged` | Privileged third-party app | NHI3, NHI5 | Identity | Identity `origin` is `third_party` and it holds at least one present `privileged` grant in any connected source | Audit vendor access requirements and remove unnecessary privileged roles or permissions |
| `key_too_small` | Key too small | NHI7 | Secret-store entry (`key` or `certificate`) | RSA key size is under `2048` bits, or elliptic-curve key uses a known curve under `256` bits (`P-192` or `P-224`) | Issue a replacement key with RSA 2048+ bits or EC `P-256` or larger, migrate workloads, and disable the weak key |
| `weak_signature_algorithm` | Certificate signed with SHA-1, MD5 or MD2 | NHI7 | Secret-store entry (`certificate`) | Certificate `signature_algorithm` hashes with `MD2`, `MD5`, or `SHA1` (such as `SHA1-RSA` or `ECDSA-SHA1`) | Reissue and deploy a certificate signed with SHA-256 or stronger, then remove the old certificate |

### Medium severity (`medium`)

| Check ID | UI label | OWASP NHI | Applies to | Trigger condition | Remediation |
| --- | --- | --- | --- | --- | --- |
| `credential_expiring` | Credential expires within 30 days | NHI2 | Credential, secret-store entry | `expiry` is on or after the scan reference time and less than 30 days ahead | Add a new credential, cut workloads over to it, and delete the expiring credential before outage |
| `secret_no_expiry` | Long-lived secret: never expires | NHI7 | Credential (`secret`), secret-store entry (`secret`) | Record is a secret with `expiry` explicitly set to `none` | Replace with a time-bounded secret or migrate to workload identity federation with zero stored secrets |
| `stale` | Stale: not used in 90 days | NHI1 | Identity | Every measured usage record across sources shows `last_used_at` more than 90 days ago (or empty on a `_lifetime` usage window for an identity created more than 90 days ago) | Confirm with the owner and disable, then delete, the identity if unused |
| `no_owner` | Orphaned: no owner | NHI1 | Identity | Source area emits `owned_by` relationships, zero upstream owners have ever been seen, and no manual owner is assigned in Ilune | Add an owner in the upstream source, or assign an owner in Ilune when the source cannot record one |
| `key_not_rotated` | Key not rotated in 90 days | NHI2, NHI7 | Resource credential (`key`) | Resource-held key (such as an Azure storage account shared key) has `created_at` more than 90 days before the scan reference time | Move clients to the secondary key, regenerate the aged key, or disable shared-key access in favor of directory roles |
| `sas_no_expiry_policy` | No expiry policy for shared access links | NHI5, NHI7 | Identity (`azure.storage_account`) | Storage account permits shared-key access (`allow_shared_key_access=true`) and defines no `sas_expiration_period` | Configure an upper-bound SAS expiration policy on the storage account, or disable shared-key access |

### Low severity (`low`)

| Check ID | UI label | OWASP NHI | Applies to | Trigger condition | Remediation |
| --- | --- | --- | --- | --- | --- |
| `certificate_not_auto_renewed` | Certificate not set to renew | NHI2 | Secret-store entry (`certificate`) | Store supports automatic renewal for the certificate (`renewable=true`), and `auto_renew` is `false` | Enable automatic renewal in the certificate's vault policy, or document manual renewal ownership |
| `key_exportable` | Private key can be exported | NHI4, NHI7 | Secret-store entry (`key` or `certificate`) | `key_info.exportable` is `true` (on Key Vault certificates, allows callers with secret-read access to download the private key) | Re-create or renew with a non-exportable key policy unless a service such as App Service or Front Door must import the PFX |

## False-positive safeguards

Ilune suppresses checks whenever upstream metadata cannot prove a violation:

- **Unknown last use is never flagged stale:** if no connected source shows when an identity was
  last used (such as an Entra Free tenant where `sign_in_activity` is `skipped`), if any connected
  source observed activity within 90 days, or if an empty `last_used_at` comes from a rolling window
  shorter than the identity's lifetime (or an identity created fewer than 90 days ago), Ilune does
  not trigger `stale` or `privileged_stale`.
- **Keys and certificates without end dates are not flagged as `secret_no_expiry`:** only static
  secrets (`credential` of kind `secret` or `secret_entry` of class `secret`) match
  `secret_no_expiry`. Unknown expiration timestamps match no expiration check.
- **Unrecorded owners are never flagged as `no_owner`:** object kinds from areas that do not emit
  `owned_by` relationships (such as Key Vault entries and Azure storage accounts) show ownership as
  **Not recorded** and skip `no_owner`, `owner_gone`, and `owner_disabled`.
- **Unknown cryptographic parameters are not guessed:** symmetric keys, unrecorded RSA bit lengths,
  curves outside Ilune's JOSE curve table (`P-192`, `P-224`, `P-256`, `P-256K`, `P-384`, `P-521`),
  and signature algorithms reported only as raw OIDs do not trigger `key_too_small` or
  `weak_signature_algorithm`.
