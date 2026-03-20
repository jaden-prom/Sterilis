;; Sterilis - Medical Device Certification and Recall Management System
;; Lifecycle tracking from cleanroom to clinic
;; Clarity 2+ compatible (uses stacks-block-height)

;; ============================================================
;; CONSTANTS
;; ============================================================

(define-constant CONTRACT-OWNER tx-sender)

;; Error codes
(define-constant ERR-NOT-AUTHORIZED         (err u100))
(define-constant ERR-ALREADY-REGISTERED     (err u101))
(define-constant ERR-DEVICE-NOT-FOUND       (err u102))
(define-constant ERR-INVALID-STATUS         (err u103))
(define-constant ERR-CERT-NOT-FOUND         (err u104))
(define-constant ERR-CERT-EXPIRED           (err u105))
(define-constant ERR-RECALL-NOT-FOUND       (err u106))
(define-constant ERR-RECALL-CLOSED          (err u107))
(define-constant ERR-ALREADY-ACKNOWLEDGED   (err u108))
(define-constant ERR-INVALID-ROLE           (err u109))
(define-constant ERR-ROLE-NOT-FOUND         (err u110))
(define-constant ERR-SELF-ASSIGN            (err u111))
(define-constant ERR-INVALID-EXPIRY         (err u112))
(define-constant ERR-DEVICE-RECALLED        (err u113))
(define-constant ERR-DEVICE-DECOMMISSIONED  (err u114))
(define-constant ERR-BATCH-NOT-FOUND        (err u115))
(define-constant ERR-INVALID-STRING         (err u116))

;; Device lifecycle status codes
(define-constant STATUS-MANUFACTURED   u1)
(define-constant STATUS-CERTIFIED      u2)
(define-constant STATUS-DISTRIBUTED    u3)
(define-constant STATUS-IN-USE         u4)
(define-constant STATUS-RECALLED       u5)
(define-constant STATUS-DECOMMISSIONED u6)

;; Role codes
(define-constant ROLE-ADMIN        u1)
(define-constant ROLE-MANUFACTURER u2)
(define-constant ROLE-CERTIFIER    u3)
(define-constant ROLE-REGULATOR    u4)
(define-constant ROLE-DISTRIBUTOR  u5)
(define-constant ROLE-CLINIC       u6)

;; Certification class codes
(define-constant CERT-CLASS-I   u1)  ;; Low risk
(define-constant CERT-CLASS-II  u2)  ;; Moderate risk
(define-constant CERT-CLASS-III u3)  ;; High risk / life-sustaining

;; Recall severity codes
(define-constant RECALL-CLASS-I   u1)  ;; Serious adverse health consequences
(define-constant RECALL-CLASS-II  u2)  ;; Temporary adverse health consequences
(define-constant RECALL-CLASS-III u3)  ;; Unlikely to cause adverse health consequences

;; Recall status codes
(define-constant RECALL-STATUS-ACTIVE u1)
(define-constant RECALL-STATUS-CLOSED u2)

;; Audit event type codes
(define-constant AUDIT-DEVICE-REGISTERED      u1)
(define-constant AUDIT-CERT-ISSUED            u2)
(define-constant AUDIT-CERT-REVOKED           u3)
(define-constant AUDIT-DEVICE-DISTRIBUTED     u4)
(define-constant AUDIT-DEVICE-ACTIVATED       u5)
(define-constant AUDIT-RECALL-INITIATED       u6)
(define-constant AUDIT-RECALL-ACKNOWLEDGED    u7)
(define-constant AUDIT-RECALL-CLOSED          u8)
(define-constant AUDIT-DEVICE-DECOMMISSIONED  u9)
(define-constant AUDIT-ROLE-GRANTED           u10)
(define-constant AUDIT-ROLE-REVOKED           u11)
(define-constant AUDIT-CERT-RENEWED           u12)

;; ============================================================
;; DATA VARIABLES
;; ============================================================

(define-data-var next-device-id     uint u1)
(define-data-var next-cert-id       uint u1)
(define-data-var next-recall-id     uint u1)
(define-data-var next-batch-id      uint u1)
(define-data-var next-audit-id      uint u1)
(define-data-var total-devices      uint u0)
(define-data-var total-recalls      uint u0)
(define-data-var total-certs-issued uint u0)

;; ============================================================
;; DATA MAPS
;; ============================================================

;; Role assignments: principal -> role record
(define-map roles
  principal
  { role: uint, granted-by: principal, granted-at: uint })

;; Production batches: batch-id -> batch info
(define-map batches
  uint
  { batch-id:        uint,
    manufacturer:    principal,
    model-number:    (string-ascii 64),
    lot-number:      (string-ascii 32),
    production-date: uint,
    quantity:        uint,
    cleanroom-class: (string-ascii 16),
    notes:           (string-ascii 256) })

;; Medical devices: device-id -> device record
(define-map devices
  uint
  { device-id:       uint,
    serial-number:   (string-ascii 64),
    model-number:    (string-ascii 64),
    batch-id:        uint,
    manufacturer:    principal,
    status:          uint,
    cert-class:      uint,
    active-cert-id:  uint,
    distributor:     (optional principal),
    clinic:          (optional principal),
    registered-at:   uint,
    last-updated-at: uint,
    description:     (string-ascii 256) })

;; Serial number index: serial -> device-id (ensures uniqueness)
(define-map serial-to-device
  (string-ascii 64)
  uint)

;; Certifications: cert-id -> certification record
(define-map certifications
  uint
  { cert-id:       uint,
    device-id:     uint,
    issued-by:     principal,
    issued-at:     uint,
    expires-at:    uint,
    cert-class:    uint,
    standard:      (string-ascii 64),
    is-active:     bool,
    revoked-at:    (optional uint),
    revoked-by:    (optional principal),
    revoke-reason: (string-ascii 256),
    notes:         (string-ascii 256) })

;; Recalls: recall-id -> recall record
(define-map recalls
  uint
  { recall-id:    uint,
    initiated-by: principal,
    initiated-at: uint,
    severity:     uint,
    status:       uint,
    model-number: (string-ascii 64),
    batch-id:     (optional uint),
    reason:       (string-ascii 512),
    instructions: (string-ascii 512),
    closed-at:    (optional uint),
    closed-by:    (optional principal),
    resolution:   (string-ascii 256) })

;; Recall acknowledgements: (recall-id, principal) -> ack record
(define-map recall-acknowledgements
  { recall-id: uint, party: principal }
  { acknowledged-at: uint,
    device-ids:      (list 50 uint),
    notes:           (string-ascii 256) })

;; Device recall index: device-id -> list of recall-ids affecting it
(define-map device-recall-index
  uint
  (list 20 uint))

;; Audit log: audit-id -> audit entry
(define-map audit-log
  uint
  { audit-id:    uint,
    event-type:  uint,
    actor:       principal,
    device-id:   (optional uint),
    cert-id:     (optional uint),
    recall-id:   (optional uint),
    batch-id:    (optional uint),
    recorded-at: uint,
    notes:       (string-ascii 256) })

;; ============================================================
;; PRIVATE HELPERS
;; ============================================================

(define-private (get-role (who principal))
  (match (map-get? roles who)
    entry (get role entry)
    u0))

(define-private (has-role (who principal) (role uint))
  (is-eq (get-role who) role))

(define-private (is-admin (who principal))
  (or (is-eq who CONTRACT-OWNER) (has-role who ROLE-ADMIN)))

(define-private (is-manufacturer (who principal))
  (or (is-admin who) (has-role who ROLE-MANUFACTURER)))

(define-private (is-certifier (who principal))
  (or (is-admin who) (has-role who ROLE-CERTIFIER)))

(define-private (is-regulator (who principal))
  (or (is-admin who) (has-role who ROLE-REGULATOR)))

(define-private (is-distributor (who principal))
  (or (is-admin who) (has-role who ROLE-DISTRIBUTOR)))

(define-private (is-clinic (who principal))
  (or (is-admin who) (has-role who ROLE-CLINIC)))

(define-private (emit-audit
    (event-type    uint)
    (device-id-opt (optional uint))
    (cert-id-opt   (optional uint))
    (recall-id-opt (optional uint))
    (batch-id-opt  (optional uint))
    (notes         (string-ascii 256)))
  (let ((audit-id (var-get next-audit-id)))
    (map-set audit-log audit-id
      { audit-id:    audit-id,
        event-type:  event-type,
        actor:       tx-sender,
        device-id:   device-id-opt,
        cert-id:     cert-id-opt,
        recall-id:   recall-id-opt,
        batch-id:    batch-id-opt,
        recorded-at: stacks-block-height,
        notes:       notes })
    (var-set next-audit-id (+ audit-id u1))
    audit-id))

(define-private (valid-role-code (role uint))
  (or (is-eq role ROLE-ADMIN)
      (is-eq role ROLE-MANUFACTURER)
      (is-eq role ROLE-CERTIFIER)
      (is-eq role ROLE-REGULATOR)
      (is-eq role ROLE-DISTRIBUTOR)
      (is-eq role ROLE-CLINIC)))

(define-private (device-is-active (status uint))
  (not (or (is-eq status STATUS-RECALLED)
           (is-eq status STATUS-DECOMMISSIONED))))

;; Append a recall-id to a device's recall index (capped at 20 entries)
(define-private (record-device-recall (device-id uint) (recall-id uint))
  (let ((existing (default-to (list) (map-get? device-recall-index device-id))))
    (match (as-max-len? (append existing recall-id) u20)
      updated (map-set device-recall-index device-id updated)
      false)))

;; Helper used by fold in flag-devices-for-recall
(define-private (flag-single-device (recall-id uint) (device-id uint))
  (match (map-get? devices device-id)
    device
      (begin
        (map-set devices device-id
          (merge device
            { status:          STATUS-RECALLED,
              last-updated-at: stacks-block-height }))
        (record-device-recall device-id recall-id))
    false))

;; Fold accumulator wrapper: passes recall-id through as the accumulator
(define-private (flag-single-device-fold (device-id uint) (recall-id uint))
  (begin
    (flag-single-device recall-id device-id)
    recall-id))

;; ============================================================
;; ROLE MANAGEMENT
;; ============================================================

;; Grant a role to a principal (admin only)
(define-public (grant-role (who principal) (role uint))
  (begin
    (asserts! (is-admin tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq who tx-sender)) ERR-SELF-ASSIGN)
    (asserts! (valid-role-code role) ERR-INVALID-ROLE)
    (map-set roles who
      { role:       role,
        granted-by: tx-sender,
        granted-at: stacks-block-height })
    (emit-audit AUDIT-ROLE-GRANTED none none none none "role granted")
    (ok true)))

;; Revoke a role from a principal (admin only)
(define-public (revoke-role (who principal))
  (begin
    (asserts! (is-admin tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (is-some (map-get? roles who)) ERR-ROLE-NOT-FOUND)
    (map-delete roles who)
    (emit-audit AUDIT-ROLE-REVOKED none none none none "role revoked")
    (ok true)))

;; ============================================================
;; BATCH REGISTRATION
;; ============================================================

;; Register a production batch (manufacturer only)
(define-public (register-batch
    (model-number    (string-ascii 64))
    (lot-number      (string-ascii 32))
    (production-date uint)
    (quantity        uint)
    (cleanroom-class (string-ascii 16))
    (notes           (string-ascii 256)))
  (begin
    (asserts! (is-manufacturer tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (> (len model-number) u0) ERR-INVALID-STRING)
    (asserts! (> (len lot-number) u0) ERR-INVALID-STRING)
    (asserts! (> quantity u0) ERR-INVALID-STRING)
    (let ((batch-id (var-get next-batch-id)))
      (map-set batches batch-id
        { batch-id:        batch-id,
          manufacturer:    tx-sender,
          model-number:    model-number,
          lot-number:      lot-number,
          production-date: production-date,
          quantity:        quantity,
          cleanroom-class: cleanroom-class,
          notes:           notes })
      (var-set next-batch-id (+ batch-id u1))
      (emit-audit AUDIT-DEVICE-REGISTERED none none none (some batch-id) "batch registered")
      (ok batch-id))))

;; ============================================================
;; DEVICE REGISTRATION
;; ============================================================

;; Register a single medical device (manufacturer only)
(define-public (register-device
    (serial-number (string-ascii 64))
    (model-number  (string-ascii 64))
    (batch-id      uint)
    (cert-class    uint)
    (description   (string-ascii 256)))
  (begin
    (asserts! (is-manufacturer tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (> (len serial-number) u0) ERR-INVALID-STRING)
    (asserts! (> (len model-number) u0) ERR-INVALID-STRING)
    (asserts! (is-none (map-get? serial-to-device serial-number)) ERR-ALREADY-REGISTERED)
    (asserts! (is-some (map-get? batches batch-id)) ERR-BATCH-NOT-FOUND)
    (asserts! (or (is-eq cert-class CERT-CLASS-I)
                  (is-eq cert-class CERT-CLASS-II)
                  (is-eq cert-class CERT-CLASS-III))
              ERR-INVALID-STATUS)
    (let ((device-id (var-get next-device-id)))
      (map-set devices device-id
        { device-id:       device-id,
          serial-number:   serial-number,
          model-number:    model-number,
          batch-id:        batch-id,
          manufacturer:    tx-sender,
          status:          STATUS-MANUFACTURED,
          cert-class:      cert-class,
          active-cert-id:  u0,
          distributor:     none,
          clinic:          none,
          registered-at:   stacks-block-height,
          last-updated-at: stacks-block-height,
          description:     description })
      (map-set serial-to-device serial-number device-id)
      (var-set next-device-id (+ device-id u1))
      (var-set total-devices (+ (var-get total-devices) u1))
      (emit-audit AUDIT-DEVICE-REGISTERED (some device-id) none none (some batch-id) "device registered")
      (ok device-id))))

;; ============================================================
;; CERTIFICATION
;; ============================================================

;; Issue a certification for a device (certifier only)
(define-public (issue-certification
    (device-id  uint)
    (expires-at uint)
    (standard   (string-ascii 64))
    (notes      (string-ascii 256)))
  (begin
    (asserts! (is-certifier tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (> (len standard) u0) ERR-INVALID-STRING)
    (asserts! (> expires-at stacks-block-height) ERR-INVALID-EXPIRY)
    (let ((device (unwrap! (map-get? devices device-id) ERR-DEVICE-NOT-FOUND)))
      (asserts! (not (is-eq (get status device) STATUS-DECOMMISSIONED)) ERR-DEVICE-DECOMMISSIONED)
      (asserts! (not (is-eq (get status device) STATUS-RECALLED)) ERR-DEVICE-RECALLED)
      (let ((cert-id (var-get next-cert-id)))
        (map-set certifications cert-id
          { cert-id:       cert-id,
            device-id:     device-id,
            issued-by:     tx-sender,
            issued-at:     stacks-block-height,
            expires-at:    expires-at,
            cert-class:    (get cert-class device),
            standard:      standard,
            is-active:     true,
            revoked-at:    none,
            revoked-by:    none,
            revoke-reason: "",
            notes:         notes })
        (map-set devices device-id
          (merge device
            { status:          STATUS-CERTIFIED,
              active-cert-id:  cert-id,
              last-updated-at: stacks-block-height }))
        (var-set next-cert-id (+ cert-id u1))
        (var-set total-certs-issued (+ (var-get total-certs-issued) u1))
        (emit-audit AUDIT-CERT-ISSUED (some device-id) (some cert-id) none none "certification issued")
        (ok cert-id)))))

;; Renew an existing certification (certifier only)
(define-public (renew-certification
    (device-id      uint)
    (old-cert-id    uint)
    (new-expires-at uint)
    (standard       (string-ascii 64))
    (notes          (string-ascii 256)))
  (begin
    (asserts! (is-certifier tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (> new-expires-at stacks-block-height) ERR-INVALID-EXPIRY)
    (let ((device   (unwrap! (map-get? devices device-id) ERR-DEVICE-NOT-FOUND))
          (old-cert (unwrap! (map-get? certifications old-cert-id) ERR-CERT-NOT-FOUND)))
      (asserts! (is-eq (get device-id old-cert) device-id) ERR-CERT-NOT-FOUND)
      (asserts! (device-is-active (get status device)) ERR-INVALID-STATUS)
      ;; Deactivate the old cert
      (map-set certifications old-cert-id
        (merge old-cert { is-active: false }))
      ;; Issue a replacement cert
      (let ((new-cert-id (var-get next-cert-id)))
        (map-set certifications new-cert-id
          { cert-id:       new-cert-id,
            device-id:     device-id,
            issued-by:     tx-sender,
            issued-at:     stacks-block-height,
            expires-at:    new-expires-at,
            cert-class:    (get cert-class device),
            standard:      standard,
            is-active:     true,
            revoked-at:    none,
            revoked-by:    none,
            revoke-reason: "",
            notes:         notes })
        (map-set devices device-id
          (merge device
            { active-cert-id:  new-cert-id,
              last-updated-at: stacks-block-height }))
        (var-set next-cert-id (+ new-cert-id u1))
        (var-set total-certs-issued (+ (var-get total-certs-issued) u1))
        (emit-audit AUDIT-CERT-RENEWED (some device-id) (some new-cert-id) none none "certification renewed")
        (ok new-cert-id)))))

;; Revoke a certification (certifier or regulator)
(define-public (revoke-certification (cert-id uint) (reason (string-ascii 256)))
  (begin
    (asserts! (or (is-certifier tx-sender) (is-regulator tx-sender)) ERR-NOT-AUTHORIZED)
    (let ((cert (unwrap! (map-get? certifications cert-id) ERR-CERT-NOT-FOUND)))
      (asserts! (get is-active cert) ERR-CERT-NOT-FOUND)
      (map-set certifications cert-id
        (merge cert
          { is-active:    false,
            revoked-at:   (some stacks-block-height),
            revoked-by:   (some tx-sender),
            revoke-reason: reason }))
      ;; Revert device to MANUFACTURED status when the active cert is revoked
      (let ((device (unwrap! (map-get? devices (get device-id cert)) ERR-DEVICE-NOT-FOUND)))
        (if (is-eq (get active-cert-id device) cert-id)
          (map-set devices (get device-id cert)
            (merge device
              { status:          STATUS-MANUFACTURED,
                active-cert-id:  u0,
                last-updated-at: stacks-block-height }))
          false))
      (emit-audit AUDIT-CERT-REVOKED (some (get device-id cert)) (some cert-id) none none reason)
      (ok true))))

;; ============================================================
;; DEVICE LIFECYCLE TRANSITIONS
;; ============================================================

;; Mark a certified device as distributed (manufacturer or distributor)
(define-public (mark-distributed
    (device-id   uint)
    (distributor principal)
    (notes       (string-ascii 256)))
  (begin
    (asserts! (or (is-manufacturer tx-sender) (is-distributor tx-sender)) ERR-NOT-AUTHORIZED)
    (let ((device (unwrap! (map-get? devices device-id) ERR-DEVICE-NOT-FOUND)))
      (asserts! (is-eq (get status device) STATUS-CERTIFIED) ERR-INVALID-STATUS)
      (let ((cert (unwrap! (map-get? certifications (get active-cert-id device)) ERR-CERT-NOT-FOUND)))
        (asserts! (get is-active cert) ERR-CERT-NOT-FOUND)
        (asserts! (> (get expires-at cert) stacks-block-height) ERR-CERT-EXPIRED))
      (map-set devices device-id
        (merge device
          { status:          STATUS-DISTRIBUTED,
            distributor:     (some distributor),
            last-updated-at: stacks-block-height }))
      (emit-audit AUDIT-DEVICE-DISTRIBUTED (some device-id) none none none notes)
      (ok true))))

;; Activate a device at a clinic (distributor or clinic)
(define-public (activate-at-clinic
    (device-id uint)
    (clinic    principal)
    (notes     (string-ascii 256)))
  (begin
    (asserts! (or (is-clinic tx-sender) (is-distributor tx-sender)) ERR-NOT-AUTHORIZED)
    (let ((device (unwrap! (map-get? devices device-id) ERR-DEVICE-NOT-FOUND)))
      (asserts! (is-eq (get status device) STATUS-DISTRIBUTED) ERR-INVALID-STATUS)
      (let ((cert (unwrap! (map-get? certifications (get active-cert-id device)) ERR-CERT-NOT-FOUND)))
        (asserts! (get is-active cert) ERR-CERT-NOT-FOUND)
        (asserts! (> (get expires-at cert) stacks-block-height) ERR-CERT-EXPIRED))
      (map-set devices device-id
        (merge device
          { status:          STATUS-IN-USE,
            clinic:          (some clinic),
            last-updated-at: stacks-block-height }))
      (emit-audit AUDIT-DEVICE-ACTIVATED (some device-id) none none none notes)
      (ok true))))

;; Decommission a device permanently (manufacturer, regulator, or clinic)
(define-public (decommission-device (device-id uint) (notes (string-ascii 256)))
  (begin
    (asserts!
      (or (is-manufacturer tx-sender)
          (is-regulator tx-sender)
          (is-clinic tx-sender))
      ERR-NOT-AUTHORIZED)
    (let ((device (unwrap! (map-get? devices device-id) ERR-DEVICE-NOT-FOUND)))
      (asserts! (not (is-eq (get status device) STATUS-DECOMMISSIONED)) ERR-DEVICE-DECOMMISSIONED)
      (map-set devices device-id
        (merge device
          { status:          STATUS-DECOMMISSIONED,
            last-updated-at: stacks-block-height }))
      (emit-audit AUDIT-DEVICE-DECOMMISSIONED (some device-id) none none none notes)
      (ok true))))

;; ============================================================
;; RECALL MANAGEMENT
;; ============================================================

;; Initiate a product recall (regulator or manufacturer)
(define-public (initiate-recall
    (model-number (string-ascii 64))
    (batch-id-opt (optional uint))
    (severity     uint)
    (reason       (string-ascii 512))
    (instructions (string-ascii 512)))
  (begin
    (asserts! (or (is-regulator tx-sender) (is-manufacturer tx-sender)) ERR-NOT-AUTHORIZED)
    (asserts! (> (len model-number) u0) ERR-INVALID-STRING)
    (asserts! (> (len reason) u0) ERR-INVALID-STRING)
    (asserts! (or (is-eq severity RECALL-CLASS-I)
                  (is-eq severity RECALL-CLASS-II)
                  (is-eq severity RECALL-CLASS-III))
              ERR-INVALID-STATUS)
    (let ((recall-id (var-get next-recall-id)))
      (map-set recalls recall-id
        { recall-id:    recall-id,
          initiated-by: tx-sender,
          initiated-at: stacks-block-height,
          severity:     severity,
          status:       RECALL-STATUS-ACTIVE,
          model-number: model-number,
          batch-id:     batch-id-opt,
          reason:       reason,
          instructions: instructions,
          closed-at:    none,
          closed-by:    none,
          resolution:   "" })
      (var-set next-recall-id (+ recall-id u1))
      (var-set total-recalls (+ (var-get total-recalls) u1))
      (emit-audit AUDIT-RECALL-INITIATED none none (some recall-id) none "recall initiated")
      (ok recall-id))))

;; Flag specific devices as recalled under an active recall notice
(define-public (flag-devices-for-recall
    (recall-id  uint)
    (device-ids (list 50 uint)))
  (begin
    (asserts! (or (is-regulator tx-sender) (is-manufacturer tx-sender)) ERR-NOT-AUTHORIZED)
    (let ((recall (unwrap! (map-get? recalls recall-id) ERR-RECALL-NOT-FOUND)))
      (asserts! (is-eq (get status recall) RECALL-STATUS-ACTIVE) ERR-RECALL-CLOSED)
      (fold flag-single-device-fold device-ids recall-id)
      (emit-audit AUDIT-RECALL-INITIATED none none (some recall-id) none "devices flagged for recall")
      (ok true))))

;; Acknowledge receipt of a recall notice (distributor or clinic)
(define-public (acknowledge-recall
    (recall-id  uint)
    (device-ids (list 50 uint))
    (notes      (string-ascii 256)))
  (begin
    (asserts! (or (is-distributor tx-sender) (is-clinic tx-sender)) ERR-NOT-AUTHORIZED)
    (let ((recall (unwrap! (map-get? recalls recall-id) ERR-RECALL-NOT-FOUND)))
      (asserts! (is-eq (get status recall) RECALL-STATUS-ACTIVE) ERR-RECALL-CLOSED)
      (asserts!
        (is-none (map-get? recall-acknowledgements { recall-id: recall-id, party: tx-sender }))
        ERR-ALREADY-ACKNOWLEDGED)
      (map-set recall-acknowledgements
        { recall-id: recall-id, party: tx-sender }
        { acknowledged-at: stacks-block-height,
          device-ids:      device-ids,
          notes:           notes })
      (emit-audit AUDIT-RECALL-ACKNOWLEDGED none none (some recall-id) none notes)
      (ok true))))

;; Close a recall and record resolution (regulator only)
(define-public (close-recall (recall-id uint) (resolution (string-ascii 256)))
  (begin
    (asserts! (is-regulator tx-sender) ERR-NOT-AUTHORIZED)
    (let ((recall (unwrap! (map-get? recalls recall-id) ERR-RECALL-NOT-FOUND)))
      (asserts! (is-eq (get status recall) RECALL-STATUS-ACTIVE) ERR-RECALL-CLOSED)
      (map-set recalls recall-id
        (merge recall
          { status:     RECALL-STATUS-CLOSED,
            closed-at:  (some stacks-block-height),
            closed-by:  (some tx-sender),
            resolution: resolution }))
      (emit-audit AUDIT-RECALL-CLOSED none none (some recall-id) none resolution)
      (ok true))))

;; ============================================================
;; READ-ONLY FUNCTIONS
;; ============================================================

;; Get device record by ID
(define-read-only (get-device (device-id uint))
  (map-get? devices device-id))

;; Get device ID by serial number
(define-read-only (get-device-id-by-serial (serial-number (string-ascii 64)))
  (map-get? serial-to-device serial-number))

;; Get device record by serial number
(define-read-only (get-device-by-serial (serial-number (string-ascii 64)))
  (match (map-get? serial-to-device serial-number)
    device-id (map-get? devices device-id)
    none))

;; Get certification record by ID
(define-read-only (get-certification (cert-id uint))
  (map-get? certifications cert-id))

;; Get the currently active certification for a device
(define-read-only (get-active-cert-for-device (device-id uint))
  (match (map-get? devices device-id)
    device
      (let ((cert-id (get active-cert-id device)))
        (if (is-eq cert-id u0)
          none
          (match (map-get? certifications cert-id)
            cert (if (get is-active cert) (some cert) none)
            none)))
    none))

;; Check whether a device's certification is currently valid
(define-read-only (is-cert-valid (device-id uint))
  (match (get-active-cert-for-device device-id)
    cert (and (get is-active cert)
              (> (get expires-at cert) stacks-block-height))
    false))

;; Get recall record by ID
(define-read-only (get-recall (recall-id uint))
  (map-get? recalls recall-id))

;; Get a recall acknowledgement for a specific party
(define-read-only (get-recall-acknowledgement (recall-id uint) (party principal))
  (map-get? recall-acknowledgements { recall-id: recall-id, party: party }))

;; Get production batch by ID
(define-read-only (get-batch (batch-id uint))
  (map-get? batches batch-id))

;; Get role info for a principal
(define-read-only (get-role-info (who principal))
  (map-get? roles who))

;; Get list of recall-ids that have affected a specific device
(define-read-only (get-device-recalls (device-id uint))
  (default-to (list) (map-get? device-recall-index device-id)))

;; Get an audit log entry by ID
(define-read-only (get-audit-entry (audit-id uint))
  (map-get? audit-log audit-id))

;; Get contract-wide statistics
(define-read-only (get-stats)
  { total-devices:      (var-get total-devices),
    total-recalls:      (var-get total-recalls),
    total-certs-issued: (var-get total-certs-issued),
    next-device-id:     (var-get next-device-id),
    next-cert-id:       (var-get next-cert-id),
    next-recall-id:     (var-get next-recall-id),
    next-batch-id:      (var-get next-batch-id),
    next-audit-id:      (var-get next-audit-id) })

;; Get device status as a human-readable string
(define-read-only (get-device-status-code (device-id uint))
  (match (map-get? devices device-id)
    device
      (let ((s (get status device)))
        (if (is-eq s STATUS-MANUFACTURED)   (ok "MANUFACTURED")
        (if (is-eq s STATUS-CERTIFIED)      (ok "CERTIFIED")
        (if (is-eq s STATUS-DISTRIBUTED)    (ok "DISTRIBUTED")
        (if (is-eq s STATUS-IN-USE)         (ok "IN-USE")
        (if (is-eq s STATUS-RECALLED)       (ok "RECALLED")
        (if (is-eq s STATUS-DECOMMISSIONED) (ok "DECOMMISSIONED")
        (ok "UNKNOWN"))))))))
    ERR-DEVICE-NOT-FOUND))

;; Full device readiness check: certified, cert not expired, not recalled/decommissioned
(define-read-only (verify-device-readiness (device-id uint))
  (match (map-get? devices device-id)
    device
      (let ((status  (get status device))
            (cert-ok (is-cert-valid device-id)))
        (ok { device-id:     device-id,
              status:        status,
              cert-valid:    cert-ok,
              ready-for-use: (and cert-ok
                                  (or (is-eq status STATUS-CERTIFIED)
                                      (is-eq status STATUS-DISTRIBUTED)
                                      (is-eq status STATUS-IN-USE))) }))
    ERR-DEVICE-NOT-FOUND))

;; ============================================================
;; INITIALIZATION
;; ============================================================

;; Bootstrap: grant admin role to an additional administrator.
;; The contract deployer is always treated as admin via is-admin checks.
(define-public (bootstrap-admin (admin principal))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq admin CONTRACT-OWNER)) ERR-SELF-ASSIGN)
    (map-set roles admin
      { role:       ROLE-ADMIN,
        granted-by: CONTRACT-OWNER,
        granted-at: stacks-block-height })
    (emit-audit AUDIT-ROLE-GRANTED none none none none "bootstrap admin")
    (ok true)))
