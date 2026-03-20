# Sterilis

Medical Device Certification and Recall Management System — lifecycle tracking from cleanroom to clinic.

Sterilis is a Clarity smart contract deployed on the Stacks blockchain that provides an immutable, auditable record of medical device lifecycle events. From initial production batch registration through certification, distribution, clinical activation, and end-of-life decommissioning, every state transition is recorded on-chain. Recall notices are first-class objects with structured severity classifications, targeted device flagging, acknowledgement tracking, and formal closure workflows.

---

## Table of Contents

- [Features](#features)
- [Architecture Overview](#architecture-overview)
- [Roles](#roles)
- [Device Lifecycle](#device-lifecycle)
- [Certification Classes](#certification-classes)
- [Recall Severity Classes](#recall-severity-classes)
- [Error Codes](#error-codes)
- [Contract Functions](#contract-functions)
  - [Initialization](#initialization)
  - [Role Management](#role-management)
  - [Batch Registration](#batch-registration)
  - [Device Registration](#device-registration)
  - [Certification](#certification)
  - [Device Lifecycle Transitions](#device-lifecycle-transitions)
  - [Recall Management](#recall-management)
  - [Read-Only Functions](#read-only-functions)
- [Data Structures](#data-structures)
- [Audit Log](#audit-log)
- [Installation](#installation)
- [Deployment](#deployment)
- [Testing](#testing)
- [Security Considerations](#security-considerations)

---

## Features

- **Production batch tracking** — Register cleanroom batches with lot numbers, quantities, and cleanroom classification before individual devices are registered.
- **Device registration** — Each device receives a unique on-chain ID keyed to a serial number. Serial uniqueness is enforced by the contract.
- **Tiered certification** — Issue, renew, and revoke certifications classified as Class I (low risk), Class II (moderate risk), or Class III (high risk / life-sustaining).
- **Structured lifecycle transitions** — Devices advance through a defined state machine: Manufactured → Certified → Distributed → In-Use → Recalled / Decommissioned.
- **Recall management** — Initiate recalls by model or batch, flag individual devices, collect structured acknowledgements from distributors and clinics, and formally close recalls with a recorded resolution.
- **Role-based access control** — Six named roles enforce who may perform which operations. The contract deployer is permanently treated as an administrator.
- **Immutable audit log** — Every mutating action writes a timestamped, actor-attributed entry to an append-only on-chain audit log.
- **Device readiness verification** — A single read-only call returns a complete readiness snapshot: status, certification validity, and a boolean ready-for-use flag.
- **Clarity 2 compatible** — Uses `stacks-block-height` and is compatible with Clarity version 2 and later.

---

## Architecture Overview

```
Roles
  └─ grant-role / revoke-role / bootstrap-admin

Batches
  └─ register-batch

Devices
  └─ register-device
       └─ issue-certification ──► renew-certification
            └─ mark-distributed
                 └─ activate-at-clinic
                      └─ decommission-device

Recalls
  └─ initiate-recall
       └─ flag-devices-for-recall
            └─ acknowledge-recall
                 └─ close-recall

Audit Log  (written by every public function)
```

All state is stored in on-chain maps. There are no off-chain components required for the contract itself to function.

---

## Roles

| Role Code | Name | Description |
|-----------|------|-------------|
| 1 | ADMIN | Full administrative access; may grant and revoke any role. |
| 2 | MANUFACTURER | Registers batches and devices; marks devices as distributed; may decommission; may initiate recalls. |
| 3 | CERTIFIER | Issues, renews, and revokes certifications. |
| 4 | REGULATOR | Initiates and closes recalls; revokes certifications; decommissions devices. |
| 5 | DISTRIBUTOR | Marks devices as distributed; activates devices at clinics; acknowledges recalls. |
| 6 | CLINIC | Activates devices; decommissions devices; acknowledges recalls. |

The contract deployer (`CONTRACT-OWNER`) is implicitly treated as an admin in every authorization check and does not require a role entry in the roles map.

---

## Device Lifecycle

```
STATUS-MANUFACTURED (1)
        |
        | issue-certification
        v
STATUS-CERTIFIED (2)
        |
        | mark-distributed
        v
STATUS-DISTRIBUTED (3)
        |
        | activate-at-clinic
        v
STATUS-IN-USE (4)
        |
        |─── decommission-device ──► STATUS-DECOMMISSIONED (6)
        |
        └─── flag-devices-for-recall ──► STATUS-RECALLED (5)

Any non-decommissioned device may be decommissioned.
Recalled or decommissioned devices cannot receive new certifications.
```

---

## Certification Classes

| Code | Constant | Risk Level |
|------|----------|------------|
| 1 | CERT-CLASS-I | Low risk |
| 2 | CERT-CLASS-II | Moderate risk |
| 3 | CERT-CLASS-III | High risk / life-sustaining |

The certification class is set at device registration and carries through to every certification issued for that device.

---

## Recall Severity Classes

| Code | Constant | Meaning |
|------|----------|---------|
| 1 | RECALL-CLASS-I | Serious or adverse health consequences probable |
| 2 | RECALL-CLASS-II | Temporary or reversible adverse health consequences possible |
| 3 | RECALL-CLASS-III | Unlikely to cause adverse health consequences |

---

## Error Codes

| Code | Constant | Description |
|------|----------|-------------|
| u100 | ERR-NOT-AUTHORIZED | Caller does not hold the required role. |
| u101 | ERR-ALREADY-REGISTERED | Serial number already exists in the registry. |
| u102 | ERR-DEVICE-NOT-FOUND | No device record exists for the given ID. |
| u103 | ERR-INVALID-STATUS | Device is not in the required status for this operation. |
| u104 | ERR-CERT-NOT-FOUND | Certification record not found or is not active. |
| u105 | ERR-CERT-EXPIRED | The active certification has passed its expiry block. |
| u106 | ERR-RECALL-NOT-FOUND | No recall record exists for the given ID. |
| u107 | ERR-RECALL-CLOSED | Operation requires an active recall but the record is closed. |
| u108 | ERR-ALREADY-ACKNOWLEDGED | Caller has already submitted an acknowledgement for this recall. |
| u109 | ERR-INVALID-ROLE | The supplied role code is not a recognized value. |
| u110 | ERR-ROLE-NOT-FOUND | The target principal has no role record to revoke. |
| u111 | ERR-SELF-ASSIGN | An admin cannot grant themselves a role. |
| u112 | ERR-INVALID-EXPIRY | The supplied expiry block is not in the future. |
| u113 | ERR-DEVICE-RECALLED | Operation is not permitted on a recalled device. |
| u114 | ERR-DEVICE-DECOMMISSIONED | Operation is not permitted on a decommissioned device. |
| u115 | ERR-BATCH-NOT-FOUND | The referenced batch ID does not exist. |
| u116 | ERR-INVALID-STRING | A required string parameter was empty or a numeric value was zero. |

---

## Contract Functions

### Initialization

#### `bootstrap-admin`

```clarity
(define-public (bootstrap-admin (admin principal)) (response bool uint))
```

Grants the ADMIN role to an additional principal. May only be called by the contract deployer (`CONTRACT-OWNER`). The contract deployer cannot bootstrap themselves. Use this once after deployment to register a secondary administrator.

| Parameter | Type | Description |
|-----------|------|-------------|
| admin | principal | The principal to grant the admin role. |

**Authorization:** Contract owner only.

---

### Role Management

#### `grant-role`

```clarity
(define-public (grant-role (who principal) (role uint)) (response bool uint))
```

Assigns a named role to a principal. An admin cannot assign a role to themselves.

| Parameter | Type | Description |
|-----------|------|-------------|
| who | principal | The principal receiving the role. |
| role | uint | Role code (1–6). See [Roles](#roles). |

**Authorization:** ADMIN or contract owner.

---

#### `revoke-role`

```clarity
(define-public (revoke-role (who principal)) (response bool uint))
```

Removes a role from a principal. The principal must have an existing role entry.

| Parameter | Type | Description |
|-----------|------|-------------|
| who | principal | The principal whose role is being removed. |

**Authorization:** ADMIN or contract owner.

---

### Batch Registration

#### `register-batch`

```clarity
(define-public (register-batch
  (model-number    (string-ascii 64))
  (lot-number      (string-ascii 32))
  (production-date uint)
  (quantity        uint)
  (cleanroom-class (string-ascii 16))
  (notes           (string-ascii 256)))
  (response uint uint))
```

Creates a production batch record. Devices registered under this batch will reference this batch ID. Returns the new batch ID.

| Parameter | Type | Description |
|-----------|------|-------------|
| model-number | string-ascii 64 | Model identifier shared across devices in the batch. |
| lot-number | string-ascii 32 | Manufacturer lot or run number. |
| production-date | uint | Production date encoded as a block height or Unix timestamp. |
| quantity | uint | Number of units in the batch. Must be greater than zero. |
| cleanroom-class | string-ascii 16 | ISO cleanroom classification (e.g., "ISO-7"). |
| notes | string-ascii 256 | Free-text notes. |

**Authorization:** MANUFACTURER or ADMIN.

---

### Device Registration

#### `register-device`

```clarity
(define-public (register-device
  (serial-number (string-ascii 64))
  (model-number  (string-ascii 64))
  (batch-id      uint)
  (cert-class    uint)
  (description   (string-ascii 256)))
  (response uint uint))
```

Registers a single medical device on-chain. Serial numbers must be globally unique. The batch must exist before a device can be registered against it. Returns the new device ID.

| Parameter | Type | Description |
|-----------|------|-------------|
| serial-number | string-ascii 64 | Unique device serial number. |
| model-number | string-ascii 64 | Model identifier. |
| batch-id | uint | ID of the production batch this device belongs to. |
| cert-class | uint | Certification risk class (1, 2, or 3). |
| description | string-ascii 256 | Human-readable device description. |

**Authorization:** MANUFACTURER or ADMIN.

---

### Certification

#### `issue-certification`

```clarity
(define-public (issue-certification
  (device-id  uint)
  (expires-at uint)
  (standard   (string-ascii 64))
  (notes      (string-ascii 256)))
  (response uint uint))
```

Issues a new certification for a device. The device must be in MANUFACTURED status (not recalled or decommissioned). The expiry block must be in the future. Advances device status to CERTIFIED and sets the active certification ID. Returns the new certification ID.

| Parameter | Type | Description |
|-----------|------|-------------|
| device-id | uint | ID of the device being certified. |
| expires-at | uint | Block height at which the certification expires. |
| standard | string-ascii 64 | Regulatory standard met (e.g., "ISO 13485:2016"). |
| notes | string-ascii 256 | Free-text certification notes. |

**Authorization:** CERTIFIER or ADMIN.

---

#### `renew-certification`

```clarity
(define-public (renew-certification
  (device-id      uint)
  (old-cert-id    uint)
  (new-expires-at uint)
  (standard       (string-ascii 64))
  (notes          (string-ascii 256)))
  (response uint uint))
```

Deactivates an existing certification and issues a replacement with a new expiry. The device must be in an active state (not recalled or decommissioned) and the old certification must belong to the specified device. Returns the new certification ID.

| Parameter | Type | Description |
|-----------|------|-------------|
| device-id | uint | ID of the device. |
| old-cert-id | uint | ID of the certification being replaced. |
| new-expires-at | uint | Block height at which the new certification expires. |
| standard | string-ascii 64 | Regulatory standard for the renewed certification. |
| notes | string-ascii 256 | Notes. |

**Authorization:** CERTIFIER or ADMIN.

---

#### `revoke-certification`

```clarity
(define-public (revoke-certification (cert-id uint) (reason (string-ascii 256)))
  (response bool uint))
```

Revokes an active certification. If the revoked certification is the device's active certification, the device status reverts to MANUFACTURED and its active certification ID is cleared.

| Parameter | Type | Description |
|-----------|------|-------------|
| cert-id | uint | ID of the certification to revoke. |
| reason | string-ascii 256 | Reason for revocation, recorded on-chain. |

**Authorization:** CERTIFIER, REGULATOR, or ADMIN.

---

### Device Lifecycle Transitions

#### `mark-distributed`

```clarity
(define-public (mark-distributed
  (device-id   uint)
  (distributor principal)
  (notes       (string-ascii 256)))
  (response bool uint))
```

Advances a CERTIFIED device to DISTRIBUTED status and records the distributor principal. Requires the active certification to be non-expired.

| Parameter | Type | Description |
|-----------|------|-------------|
| device-id | uint | ID of the device. |
| distributor | principal | Principal of the distributing party. |
| notes | string-ascii 256 | Shipping or handoff notes. |

**Authorization:** MANUFACTURER, DISTRIBUTOR, or ADMIN.

---

#### `activate-at-clinic`

```clarity
(define-public (activate-at-clinic
  (device-id uint)
  (clinic    principal)
  (notes     (string-ascii 256)))
  (response bool uint))
```

Advances a DISTRIBUTED device to IN-USE status and records the clinic principal. Requires the active certification to be non-expired.

| Parameter | Type | Description |
|-----------|------|-------------|
| device-id | uint | ID of the device. |
| clinic | principal | Principal of the receiving clinic. |
| notes | string-ascii 256 | Installation or acceptance notes. |

**Authorization:** CLINIC, DISTRIBUTOR, or ADMIN.

---

#### `decommission-device`

```clarity
(define-public (decommission-device (device-id uint) (notes (string-ascii 256)))
  (response bool uint))
```

Permanently sets a device to DECOMMISSIONED status. Valid from any status except DECOMMISSIONED.

| Parameter | Type | Description |
|-----------|------|-------------|
| device-id | uint | ID of the device. |
| notes | string-ascii 256 | Reason or notes for decommissioning. |

**Authorization:** MANUFACTURER, REGULATOR, CLINIC, or ADMIN.

---

### Recall Management

#### `initiate-recall`

```clarity
(define-public (initiate-recall
  (model-number (string-ascii 64))
  (batch-id-opt (optional uint))
  (severity     uint)
  (reason       (string-ascii 512))
  (instructions (string-ascii 512)))
  (response uint uint))
```

Opens a new recall notice. Recalls can target all devices of a model number, or optionally be scoped to a specific batch. Severity must be a valid recall class code (1, 2, or 3). Returns the new recall ID.

| Parameter | Type | Description |
|-----------|------|-------------|
| model-number | string-ascii 64 | Model identifier affected by the recall. |
| batch-id-opt | optional uint | Optional batch scope. `none` targets all batches. |
| severity | uint | Recall class code (1 = most severe). |
| reason | string-ascii 512 | Clinical or safety reason for the recall. |
| instructions | string-ascii 512 | Instructions for distributors and clinics. |

**Authorization:** REGULATOR or MANUFACTURER (or ADMIN).

---

#### `flag-devices-for-recall`

```clarity
(define-public (flag-devices-for-recall
  (recall-id  uint)
  (device-ids (list 50 uint)))
  (response bool uint))
```

Marks a list of up to 50 specific devices as RECALLED under an active recall notice. Each affected device is recorded in the device recall index (capped at 20 recall entries per device).

| Parameter | Type | Description |
|-----------|------|-------------|
| recall-id | uint | ID of the active recall. |
| device-ids | list of up to 50 uint | Device IDs to flag as recalled. |

**Authorization:** REGULATOR or MANUFACTURER (or ADMIN).

---

#### `acknowledge-recall`

```clarity
(define-public (acknowledge-recall
  (recall-id  uint)
  (device-ids (list 50 uint))
  (notes      (string-ascii 256)))
  (response bool uint))
```

Records that the calling distributor or clinic has received and acknowledged a recall notice. Each principal may acknowledge a given recall only once.

| Parameter | Type | Description |
|-----------|------|-------------|
| recall-id | uint | ID of the active recall being acknowledged. |
| device-ids | list of up to 50 uint | Device IDs held by the acknowledging party. |
| notes | string-ascii 256 | Acknowledgement notes or remediation plan. |

**Authorization:** DISTRIBUTOR or CLINIC (or ADMIN).

---

#### `close-recall`

```clarity
(define-public (close-recall (recall-id uint) (resolution (string-ascii 256)))
  (response bool uint))
```

Closes an active recall, recording the resolution and the closing regulator. Once closed, no further acknowledgements may be submitted.

| Parameter | Type | Description |
|-----------|------|-------------|
| recall-id | uint | ID of the active recall. |
| resolution | string-ascii 256 | Description of how the recall was resolved. |

**Authorization:** REGULATOR or ADMIN.

---

### Read-Only Functions

#### `get-device`

```clarity
(define-read-only (get-device (device-id uint)) (optional { ... }))
```

Returns the full device record for a given device ID, or `none` if not found.

---

#### `get-device-id-by-serial`

```clarity
(define-read-only (get-device-id-by-serial (serial-number (string-ascii 64))) (optional uint))
```

Looks up the on-chain device ID for a given serial number.

---

#### `get-device-by-serial`

```clarity
(define-read-only (get-device-by-serial (serial-number (string-ascii 64))) (optional { ... }))
```

Returns the full device record for a given serial number, or `none` if not found.

---

#### `get-certification`

```clarity
(define-read-only (get-certification (cert-id uint)) (optional { ... }))
```

Returns the full certification record for a given certification ID.

---

#### `get-active-cert-for-device`

```clarity
(define-read-only (get-active-cert-for-device (device-id uint)) (optional { ... }))
```

Returns the currently active certification for a device, or `none` if the device has no active certification.

---

#### `is-cert-valid`

```clarity
(define-read-only (is-cert-valid (device-id uint)) bool)
```

Returns `true` if the device has an active certification that has not yet expired at the current block height.

---

#### `get-recall`

```clarity
(define-read-only (get-recall (recall-id uint)) (optional { ... }))
```

Returns the full recall record for a given recall ID.

---

#### `get-recall-acknowledgement`

```clarity
(define-read-only (get-recall-acknowledgement (recall-id uint) (party principal)) (optional { ... }))
```

Returns the acknowledgement record submitted by a specific party for a given recall.

---

#### `get-batch`

```clarity
(define-read-only (get-batch (batch-id uint)) (optional { ... }))
```

Returns the production batch record for a given batch ID.

---

#### `get-role-info`

```clarity
(define-read-only (get-role-info (who principal)) (optional { role: uint, granted-by: principal, granted-at: uint }))
```

Returns the role record for a principal, including who granted it and at which block.

---

#### `get-device-recalls`

```clarity
(define-read-only (get-device-recalls (device-id uint)) (list 20 uint))
```

Returns a list of recall IDs that have affected a specific device (up to 20 entries).

---

#### `get-audit-entry`

```clarity
(define-read-only (get-audit-entry (audit-id uint)) (optional { ... }))
```

Returns a single audit log entry by ID.

---

#### `get-stats`

```clarity
(define-read-only (get-stats)
  { total-devices: uint, total-recalls: uint, total-certs-issued: uint,
    next-device-id: uint, next-cert-id: uint, next-recall-id: uint,
    next-batch-id: uint, next-audit-id: uint })
```

Returns aggregate contract statistics including counts and the next available ID for each entity type.

---

#### `get-device-status-code`

```clarity
(define-read-only (get-device-status-code (device-id uint)) (response (string-ascii 16) uint))
```

Returns the device lifecycle status as a human-readable string: `"MANUFACTURED"`, `"CERTIFIED"`, `"DISTRIBUTED"`, `"IN-USE"`, `"RECALLED"`, `"DECOMMISSIONED"`, or `"UNKNOWN"`.

---

#### `verify-device-readiness`

```clarity
(define-read-only (verify-device-readiness (device-id uint))
  (response { device-id: uint, status: uint, cert-valid: bool, ready-for-use: bool } uint))
```

Returns a complete readiness snapshot for a device. `ready-for-use` is `true` when the device holds a valid non-expired certification and is in CERTIFIED, DISTRIBUTED, or IN-USE status.

---

## Data Structures

### Device Record

| Field | Type | Description |
|-------|------|-------------|
| device-id | uint | Auto-incremented unique device identifier. |
| serial-number | string-ascii 64 | Manufacturer serial number (unique). |
| model-number | string-ascii 64 | Device model. |
| batch-id | uint | Parent production batch. |
| manufacturer | principal | Registering manufacturer principal. |
| status | uint | Current lifecycle status code. |
| cert-class | uint | Certification risk class (1–3). |
| active-cert-id | uint | ID of the active certification (0 if none). |
| distributor | optional principal | Assigned distributor. |
| clinic | optional principal | Assigned clinic. |
| registered-at | uint | Block height of registration. |
| last-updated-at | uint | Block height of last state change. |
| description | string-ascii 256 | Device description. |

### Certification Record

| Field | Type | Description |
|-------|------|-------------|
| cert-id | uint | Auto-incremented unique certification ID. |
| device-id | uint | Associated device. |
| issued-by | principal | Certifying principal. |
| issued-at | uint | Block height of issuance. |
| expires-at | uint | Block height of expiry. |
| cert-class | uint | Risk class inherited from device. |
| standard | string-ascii 64 | Regulatory standard. |
| is-active | bool | Whether this certification is currently active. |
| revoked-at | optional uint | Block height of revocation. |
| revoked-by | optional principal | Principal who revoked. |
| revoke-reason | string-ascii 256 | Reason for revocation. |
| notes | string-ascii 256 | Issuance notes. |

### Recall Record

| Field | Type | Description |
|-------|------|-------------|
| recall-id | uint | Auto-incremented unique recall ID. |
| initiated-by | principal | Initiating principal. |
| initiated-at | uint | Block height of initiation. |
| severity | uint | Recall class (1 = most severe). |
| status | uint | Active (1) or Closed (2). |
| model-number | string-ascii 64 | Affected model. |
| batch-id | optional uint | Affected batch (if batch-scoped). |
| reason | string-ascii 512 | Clinical reason. |
| instructions | string-ascii 512 | Remediation instructions. |
| closed-at | optional uint | Block height of closure. |
| closed-by | optional principal | Closing regulator. |
| resolution | string-ascii 256 | Resolution description. |

### Batch Record

| Field | Type | Description |
|-------|------|-------------|
| batch-id | uint | Auto-incremented unique batch ID. |
| manufacturer | principal | Registering principal. |
| model-number | string-ascii 64 | Model identifier. |
| lot-number | string-ascii 32 | Production lot. |
| production-date | uint | Date encoded as block height or timestamp. |
| quantity | uint | Number of units. |
| cleanroom-class | string-ascii 16 | ISO cleanroom class. |
| notes | string-ascii 256 | Additional notes. |

---

## Audit Log

Every public function emits an audit entry. Each entry records:

| Field | Description |
|-------|-------------|
| audit-id | Sequential ID. |
| event-type | Numeric code identifying the event. |
| actor | `tx-sender` at the time of the call. |
| device-id | Associated device (if applicable). |
| cert-id | Associated certification (if applicable). |
| recall-id | Associated recall (if applicable). |
| batch-id | Associated batch (if applicable). |
| recorded-at | `stacks-block-height` at call time. |
| notes | Contextual note passed by the caller. |

Audit event type codes:

| Code | Event |
|------|-------|
| 1 | Device or batch registered |
| 2 | Certification issued |
| 3 | Certification revoked |
| 4 | Device distributed |
| 5 | Device activated at clinic |
| 6 | Recall initiated / devices flagged |
| 7 | Recall acknowledged |
| 8 | Recall closed |
| 9 | Device decommissioned |
| 10 | Role granted |
| 11 | Role revoked |
| 12 | Certification renewed |

---

## Installation

### Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) v2.0 or later
- [Node.js](https://nodejs.org/) v18 or later (for testing with Vitest)
- Git

### Clone and initialize

```bash
git clone https://github.com/your-org/sterilis.git
cd sterilis
clarinet check
```

`clarinet check` validates the Clarity syntax and runs static analysis against all contracts in the project.

### Project structure

```
sterilis/
  contracts/
    sterilis.clar          # Main contract
  tests/
    sterilis.test.ts       # Vitest test suite
  Clarinet.toml            # Clarinet project configuration
  settings/
    Devnet.toml            # Local devnet settings
    Testnet.toml           # Testnet deployment settings
    Mainnet.toml           # Mainnet deployment settings
```

### Add the contract to Clarinet.toml

If creating a new Clarinet project from scratch, add the following entry to `Clarinet.toml`:

```toml
[contracts.sterilis]
path = "contracts/sterilis.clar"
clarity_version = 2
epoch = "2.5"
```

---

## Deployment

### Local devnet

Start a local Stacks devnet and deploy all contracts:

```bash
clarinet integrate
```

This launches a local Bitcoin node, Stacks node, and API server. The contract is deployed automatically from `contracts/sterilis.clar` using the address configured in `settings/Devnet.toml`.

### Testnet

1. Ensure your deployer wallet is funded with testnet STX from the [Stacks testnet faucet](https://explorer.hiro.so/sandbox/faucet?chain=testnet).
2. Update `settings/Testnet.toml` with your deployer address.
3. Deploy:

```bash
clarinet deployments apply --testnet
```

4. Confirm deployment in the [Stacks Testnet Explorer](https://explorer.hiro.so/?chain=testnet).

### Mainnet

1. Ensure your deployer wallet holds sufficient STX to cover deployment fees.
2. Update `settings/Mainnet.toml` with your deployer address.
3. Generate and review the deployment plan:

```bash
clarinet deployments generate --mainnet
```

4. Apply the deployment:

```bash
clarinet deployments apply --mainnet
```

5. Confirm deployment in the [Stacks Explorer](https://explorer.hiro.so/).

### Post-deployment initialization

After deployment, perform the following steps using `clarinet console` or a Stacks transaction broadcaster:

**1. Bootstrap a secondary administrator (optional):**

```clarity
(contract-call? .sterilis bootstrap-admin 'SP2SECONDARY_ADMIN_ADDRESS)
```

**2. Grant roles to operational principals:**

```clarity
;; Grant manufacturer role
(contract-call? .sterilis grant-role 'SP_MANUFACTURER_ADDRESS u2)

;; Grant certifier role
(contract-call? .sterilis grant-role 'SP_CERTIFIER_ADDRESS u3)

;; Grant regulator role
(contract-call? .sterilis grant-role 'SP_REGULATOR_ADDRESS u4)

;; Grant distributor role
(contract-call? .sterilis grant-role 'SP_DISTRIBUTOR_ADDRESS u5)

;; Grant clinic role
(contract-call? .sterilis grant-role 'SP_CLINIC_ADDRESS u6)
```

**3. Register the first production batch (as manufacturer):**

```clarity
(contract-call? .sterilis register-batch
  "MODEL-X100"
  "LOT-2026-001"
  u100000
  u500
  "ISO-7"
  "Initial production run Q1 2026")
```

**4. Register devices from the batch:**

```clarity
(contract-call? .sterilis register-device
  "SN-X100-0001"
  "MODEL-X100"
  u1
  u2
  "Class II cardiac monitoring device")
```

---

## Testing

Run the full test suite against a simulated chain:

```bash
clarinet test
```

Run a specific test file:

```bash
clarinet test tests/sterilis.test.ts
```

Run tests with coverage reporting:

```bash
clarinet test --coverage
```

The test suite should cover:

- Role management (grant, revoke, self-assign guard, invalid role codes)
- Batch registration (valid and invalid inputs)
- Device registration (uniqueness enforcement, batch existence check)
- Full happy-path lifecycle (manufacture → certify → distribute → activate → decommission)
- Certification issuance, renewal, and revocation (including active cert reset on revoke)
- Recall initiation, device flagging, acknowledgement, and closure
- Authorization guards for every public function
- Edge cases: expired certs, recalled devices, decommissioned devices, duplicate acknowledgements

---

## Security Considerations

- **Role enforcement** — Every state-mutating function checks `tx-sender` against the required role before executing. There is no delegated call mechanism, so `tx-sender` always reflects the originating wallet.
- **Serial uniqueness** — The `serial-to-device` index ensures that registering the same serial number twice fails at the contract level.
- **Certification expiry** — `mark-distributed` and `activate-at-clinic` both verify that the active certification has not expired before allowing the transition. Expiry is evaluated against `stacks-block-height`, not a trusted timestamp.
- **Recall immutability** — Recalls cannot be deleted, only closed. The full history of every recall, including all acknowledgements, remains on-chain indefinitely.
- **Audit log append-only** — Audit entries are written with incrementing IDs and are never overwritten or deleted by any contract function.
- **Status machine enforcement** — Lifecycle transitions are guarded by strict status checks. For example, a device cannot be distributed unless it is in CERTIFIED status, preventing accidental or malicious out-of-order transitions.
- **Device recall cap** — The device recall index is capped at 20 entries per device to prevent unbounded storage growth. The recall record itself has no cap.
- **Self-assign guard** — Administrators cannot grant roles to themselves, preventing privilege escalation through role re-assignment.
- **Contract owner permanence** — The `CONTRACT-OWNER` constant is set to `tx-sender` at deployment time and cannot be changed after deployment. Take care to deploy from the intended long-term administrator wallet.