;; therapeutic-intelligence-registry

;; Registry system for controlled health information management

(define-constant contract-deployer tx-sender)

(define-constant ERROR_DEPLOYER_REQUIRED (err u400))
(define-constant ERROR_ENTRY_MISSING (err u401))
(define-constant ERROR_ENTRY_DUPLICATE (err u402))
(define-constant ERROR_PARAMETER_INVALID (err u403))
(define-constant ERROR_THRESHOLD_BREACH (err u404))
(define-constant ERROR_ACCESS_DENIED (err u405))
(define-constant ERROR_AUTH_FAILED (err u406))
(define-constant ERROR_TAG_FORMAT (err u407))
(define-constant ERROR_PERMISSION_LEVEL (err u408))

(define-data-var registry-entry-counter uint u0)

(define-map vault-access-control
  { entry-key: uint, accessor-principal: principal }
  { access-granted: bool }
)

(define-map health-data-vault
  { entry-key: uint }
  {
    subject-code: (string-ascii 64),
    custodian-principal: principal,
    payload-bytes: uint,
    timestamp-block: uint,
    medical-summary: (string-ascii 128),
    metadata-labels: (list 10 (string-ascii 32))
  }
)

(define-public (update-health-entry 
  (entry-key uint)
  (revised-subject-code (string-ascii 64))
  (revised-payload-bytes uint)
  (revised-medical-summary (string-ascii 128))
  (revised-metadata-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (current-vault-entry (unwrap! (map-get? health-data-vault { entry-key: entry-key }) ERROR_ENTRY_MISSING))
    )
    (asserts! (entry-exists entry-key) ERROR_ENTRY_MISSING)
    (asserts! (is-eq (get custodian-principal current-vault-entry) tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (> (len revised-subject-code) u0) ERROR_PARAMETER_INVALID)
    (asserts! (< (len revised-subject-code) u65) ERROR_PARAMETER_INVALID)
    (asserts! (> revised-payload-bytes u0) ERROR_THRESHOLD_BREACH)
    (asserts! (< revised-payload-bytes u1000000000) ERROR_THRESHOLD_BREACH)
    (asserts! (> (len revised-medical-summary) u0) ERROR_PARAMETER_INVALID)
    (asserts! (< (len revised-medical-summary) u129) ERROR_PARAMETER_INVALID)
    (asserts! (are-labels-valid revised-metadata-labels) ERROR_TAG_FORMAT)

    (map-set health-data-vault
      { entry-key: entry-key }
      (merge current-vault-entry { 
        subject-code: revised-subject-code, 
        payload-bytes: revised-payload-bytes, 
        medical-summary: revised-medical-summary, 
        metadata-labels: revised-metadata-labels 
      })
    )
    (ok true)
  )
)

(define-public (transfer-custodianship (entry-key uint) (successor-principal principal))
  (let
    (
      (active-vault-entry (unwrap! (map-get? health-data-vault { entry-key: entry-key }) ERROR_ENTRY_MISSING))
    )
    (asserts! (entry-exists entry-key) ERROR_ENTRY_MISSING)
    (asserts! (is-eq (get custodian-principal active-vault-entry) tx-sender) ERROR_ACCESS_DENIED)

    (map-set health-data-vault
      { entry-key: entry-key }
      (merge active-vault-entry { custodian-principal: successor-principal })
    )
    (ok true)
  )
)

(define-public (grant-time-bound-access 
  (entry-key uint)
  (beneficiary-principal principal)
  (duration-blocks uint)
  (clearance-tier uint)
)
  (let
    (
      (vault-entry (unwrap! (map-get? health-data-vault { entry-key: entry-key }) ERROR_ENTRY_MISSING))
      (entry-custodian (get custodian-principal vault-entry))
      (access-expiry-block (+ block-height duration-blocks))
    )
    (asserts! (entry-exists entry-key) ERROR_ENTRY_MISSING)
    (asserts! (or 
      (is-eq tx-sender entry-custodian) 
      (is-eq tx-sender contract-deployer)
    ) ERROR_ACCESS_DENIED)

    (asserts! (> duration-blocks u0) ERROR_PARAMETER_INVALID)
    (asserts! (<= duration-blocks u1440) ERROR_PARAMETER_INVALID)
    (asserts! (and (>= clearance-tier u1) (<= clearance-tier u3)) ERROR_PERMISSION_LEVEL)

    (asserts! (not (is-eq beneficiary-principal tx-sender)) ERROR_AUTH_FAILED)

    (let
      (
        (can-read (>= clearance-tier u1))
        (can-write (>= clearance-tier u2))
        (can-admin (>= clearance-tier u3))
      )

      (if can-admin
        (asserts! (is-eq tx-sender contract-deployer) ERROR_DEPLOYER_REQUIRED)
        true
      )

      (map-set vault-access-control
        { entry-key: entry-key, accessor-principal: beneficiary-principal }
        { access-granted: can-read }
      )

      (let
        (
          (access-metadata {
            grantor-principal: tx-sender,
            grant-block: block-height,
            expiry-block: access-expiry-block,
            tier-level: clearance-tier,
            entry-size: (get payload-bytes vault-entry)
          })
        )

        (let
          (
            (bytes-limit (if (is-eq clearance-tier u3) 
              u1000000000
              (if (is-eq clearance-tier u2)
                u100000
                u10000
              )
            ))
            (actual-bytes (get payload-bytes vault-entry))
          )

          (asserts! (<= actual-bytes bytes-limit) ERROR_THRESHOLD_BREACH)

          (asserts! (> access-expiry-block block-height) ERROR_PARAMETER_INVALID)

          (let
            (
              (security-score (+ 
                (* clearance-tier u10)
                (if (> duration-blocks u720) u50 u0)
                (if (> actual-bytes u50000) u30 u0)
              ))
            )

            (asserts! (< security-score u150) ERROR_PERMISSION_LEVEL)

            (ok { 
              access-enabled: true,
              grantee-principal: beneficiary-principal,
              tier-level: clearance-tier,
              validity-duration: duration-blocks,
              expiration-height: access-expiry-block,
              security-rating: security-score,
              issued-at-height: block-height,
              issued-by-principal: tx-sender
            })
          )
        )
      )
    )
  )
)

(define-private (audit-vault-entry 
  (entry-key uint) 
  (audit-context { entries-checked: uint, anomalies-found: uint, size-cap: uint, max-key: uint })
)
  (if (> entry-key (get max-key audit-context))
    audit-context
    (let
      (
        (vault-entry (map-get? health-data-vault { entry-key: entry-key }))
      )
      (match vault-entry
        located-entry
        (let
          (
            (bytes-amount (get payload-bytes located-entry))
            (block-created (get timestamp-block located-entry))
            (has-anomaly (or 
              (> bytes-amount (get size-cap audit-context))
              (< block-created (- block-height u1000))
              (< (len (get subject-code located-entry)) u5)
            ))
          )
          { 
            entries-checked: (+ (get entries-checked audit-context) u1),
            anomalies-found: (if has-anomaly 
              (+ (get anomalies-found audit-context) u1)
              (get anomalies-found audit-context)),
            size-cap: (get size-cap audit-context),
            max-key: (get max-key audit-context)
          }
        )
        { 
          entries-checked: (+ (get entries-checked audit-context) u1),
          anomalies-found: (+ (get anomalies-found audit-context) u1),
          size-cap: (get size-cap audit-context),
          max-key: (get max-key audit-context)
        }
      )
    )
  )
)

(define-public (verify-multiphase-access 
  (entry-key uint)
  (verification-token uint)
  (anticipated-size-range uint)
)
  (let
    (
      (vault-entry (unwrap! (map-get? health-data-vault { entry-key: entry-key }) ERROR_ENTRY_MISSING))
      (actual-payload-bytes (get payload-bytes vault-entry))
      (entry-custodian (get custodian-principal vault-entry))
      (creation-height (get timestamp-block vault-entry))
      (verification-hash (+ entry-key actual-payload-bytes block-height))
    )
    (asserts! (entry-exists entry-key) ERROR_ENTRY_MISSING)
    (asserts! (is-eq entry-custodian tx-sender) ERROR_ACCESS_DENIED)

    (asserts! (> verification-token u0) ERROR_PARAMETER_INVALID)
    (asserts! (< verification-token u999999) ERROR_PARAMETER_INVALID)
    (asserts! (> anticipated-size-range u0) ERROR_THRESHOLD_BREACH)

    (asserts! 
      (and 
        (>= actual-payload-bytes (- anticipated-size-range u1000))
        (<= actual-payload-bytes (+ anticipated-size-range u1000))
      ) 
      ERROR_THRESHOLD_BREACH
    )

    (asserts! (> block-height creation-height) ERROR_PARAMETER_INVALID)

    (asserts! 
      (is-eq 
        (mod verification-token u1000) 
        (mod verification-hash u1000)
      ) 
      ERROR_AUTH_FAILED
    )

    (map-set vault-access-control
      { entry-key: entry-key, accessor-principal: tx-sender }
      { access-granted: true }
    )

    (ok { 
      verification-passed: true, 
      computed-hash: verification-hash, 
      verified-at-height: block-height 
    })
  )
)


(define-private (is-label-valid (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

(define-private (are-labels-valid (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter is-label-valid labels)) (len labels))
  )
)

(define-private (fetch-payload-bytes (entry-key uint))
  (default-to u0
    (get payload-bytes
      (map-get? health-data-vault { entry-key: entry-key })
    )
  )
)

(define-private (entry-exists (entry-key uint))
  (is-some (map-get? health-data-vault { entry-key: entry-key }))
)

(define-private (is-custodian (entry-key uint) (principal-address principal))
  (match (map-get? health-data-vault { entry-key: entry-key })
    vault-entry (is-eq (get custodian-principal vault-entry) principal-address)
    false
  )
)

(define-public (register-health-entry 
  (subject-code (string-ascii 64))
  (payload-bytes uint)
  (medical-summary (string-ascii 128))
  (metadata-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (next-entry-key (+ (var-get registry-entry-counter) u1))
    )
    (asserts! (> (len subject-code) u0) ERROR_PARAMETER_INVALID)
    (asserts! (< (len subject-code) u65) ERROR_PARAMETER_INVALID)
    (asserts! (> payload-bytes u0) ERROR_THRESHOLD_BREACH)
    (asserts! (< payload-bytes u1000000000) ERROR_THRESHOLD_BREACH)
    (asserts! (> (len medical-summary) u0) ERROR_PARAMETER_INVALID)
    (asserts! (< (len medical-summary) u129) ERROR_PARAMETER_INVALID)
    (asserts! (are-labels-valid metadata-labels) ERROR_TAG_FORMAT)

    (map-insert health-data-vault
      { entry-key: next-entry-key }
      {
        subject-code: subject-code,
        custodian-principal: tx-sender,
        payload-bytes: payload-bytes,
        timestamp-block: block-height,
        medical-summary: medical-summary,
        metadata-labels: metadata-labels
      }
    )

    (map-insert vault-access-control
      { entry-key: next-entry-key, accessor-principal: tx-sender }
      { access-granted: true }
    )

    (var-set registry-entry-counter next-entry-key)
    (ok next-entry-key)
  )
)


