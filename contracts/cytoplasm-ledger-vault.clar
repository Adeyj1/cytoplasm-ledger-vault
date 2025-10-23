;; cytoplasm-ledger-protocol - secure patient information management

;; System status indicators for transaction outcomes
(define-constant STATUS_ENTITY_ABSENT (err u401))
(define-constant STATUS_ENTITY_COLLISION (err u402))
(define-constant STATUS_PAYLOAD_CONSTRAINT_BREACH (err u403))
(define-constant STATUS_VOLUME_PARAMETER_INVALID (err u404))
(define-constant STATUS_PERMISSION_VIOLATION (err u405))
(define-constant STATUS_CREDENTIAL_MISMATCH (err u406))
(define-constant STATUS_PRIVILEGED_ACCESS_REQUIRED (err u400))
(define-constant STATUS_TAXONOMY_ERROR (err u407))
(define-constant STATUS_AUTHORIZATION_DEFICIT (err u408))

;; Root authority designation
(define-constant ROOT_AUTHORITY tx-sender)

;; Sequential identifier tracking mechanism
(define-data-var sequential-identifier-tracker uint u0)

;; Principal storage construct for patient information entries
(define-map patient-vault-entries
  { entry-identifier: uint }
  {
    subject-descriptor: (string-ascii 64),
    credential-holder: principal,
    volume-metric: uint,
    timestamp-reference: uint,
    diagnostic-content: (string-ascii 128),
    taxonomy-markers: (list 10 (string-ascii 32))
  }
)

;; Authorization matrix for entry visibility control
(define-map visibility-authorization-matrix
  { entry-identifier: uint, requesting-entity: principal }
  { permission-granted: bool }
)

;; Auxiliary verification routines

;; Determines existence status of specified entry
(define-private (entry-presence-confirmed? (entry-identifier uint))
  (is-some (map-get? patient-vault-entries { entry-identifier: entry-identifier }))
)

;; Confirms credential match for entry modification rights
(define-private (credential-verification-passed? (entry-identifier uint) (credential-holder principal))
  (match (map-get? patient-vault-entries { entry-identifier: entry-identifier })
    entry-payload (is-eq (get credential-holder entry-payload) credential-holder)
    false
  )
)

;; Extracts volume metric from specified entry
(define-private (extract-volume-metric (entry-identifier uint))
  (default-to u0
    (get volume-metric
      (map-get? patient-vault-entries { entry-identifier: entry-identifier })
    )
  )
)

;; Validates taxonomy marker structure compliance
(define-private (taxonomy-marker-valid? (marker (string-ascii 32)))
  (and 
    (> (len marker) u0)
    (< (len marker) u33)
  )
)

;; Validates complete taxonomy marker collection
(define-private (taxonomy-collection-validated (markers (list 10 (string-ascii 32))))
  (and
    (> (len markers) u0)
    (<= (len markers) u10)
    (is-eq (len (filter taxonomy-marker-valid? markers)) (len markers))
  )
)

;; Interaction endpoints for external callers

;; Establishes new patient information entry
(define-public (establish-vault-entry 
  (subject-descriptor (string-ascii 64))
  (volume-metric uint)
  (diagnostic-content (string-ascii 128))
  (taxonomy-markers (list 10 (string-ascii 32)))
)
  (let
    (
      (fresh-identifier (+ (var-get sequential-identifier-tracker) u1))
    )
    (asserts! (> (len subject-descriptor) u0) STATUS_PAYLOAD_CONSTRAINT_BREACH)
    (asserts! (< (len subject-descriptor) u65) STATUS_PAYLOAD_CONSTRAINT_BREACH)
    (asserts! (> volume-metric u0) STATUS_VOLUME_PARAMETER_INVALID)
    (asserts! (< volume-metric u1000000000) STATUS_VOLUME_PARAMETER_INVALID)
    (asserts! (> (len diagnostic-content) u0) STATUS_PAYLOAD_CONSTRAINT_BREACH)
    (asserts! (< (len diagnostic-content) u129) STATUS_PAYLOAD_CONSTRAINT_BREACH)
    (asserts! (taxonomy-collection-validated taxonomy-markers) STATUS_TAXONOMY_ERROR)

    (map-insert patient-vault-entries
      { entry-identifier: fresh-identifier }
      {
        subject-descriptor: subject-descriptor,
        credential-holder: tx-sender,
        volume-metric: volume-metric,
        timestamp-reference: block-height,
        diagnostic-content: diagnostic-content,
        taxonomy-markers: taxonomy-markers
      }
    )

    (map-insert visibility-authorization-matrix
      { entry-identifier: fresh-identifier, requesting-entity: tx-sender }
      { permission-granted: true }
    )

    (var-set sequential-identifier-tracker fresh-identifier)
    (ok fresh-identifier)
  )
)

;; Modifies existing vault entry with updated information
(define-public (modify-vault-entry 
  (entry-identifier uint)
  (updated-subject-descriptor (string-ascii 64))
  (updated-volume-metric uint)
  (updated-diagnostic-content (string-ascii 128))
  (updated-taxonomy-markers (list 10 (string-ascii 32)))
)
  (let
    (
      (current-entry (unwrap! (map-get? patient-vault-entries { entry-identifier: entry-identifier }) STATUS_ENTITY_ABSENT))
    )
    (asserts! (entry-presence-confirmed? entry-identifier) STATUS_ENTITY_ABSENT)
    (asserts! (is-eq (get credential-holder current-entry) tx-sender) STATUS_PERMISSION_VIOLATION)
    (asserts! (> (len updated-subject-descriptor) u0) STATUS_PAYLOAD_CONSTRAINT_BREACH)
    (asserts! (< (len updated-subject-descriptor) u65) STATUS_PAYLOAD_CONSTRAINT_BREACH)
    (asserts! (> updated-volume-metric u0) STATUS_VOLUME_PARAMETER_INVALID)
    (asserts! (< updated-volume-metric u1000000000) STATUS_VOLUME_PARAMETER_INVALID)
    (asserts! (> (len updated-diagnostic-content) u0) STATUS_PAYLOAD_CONSTRAINT_BREACH)
    (asserts! (< (len updated-diagnostic-content) u129) STATUS_PAYLOAD_CONSTRAINT_BREACH)
    (asserts! (taxonomy-collection-validated updated-taxonomy-markers) STATUS_TAXONOMY_ERROR)

    (map-set patient-vault-entries
      { entry-identifier: entry-identifier }
      (merge current-entry { 
        subject-descriptor: updated-subject-descriptor, 
        volume-metric: updated-volume-metric, 
        diagnostic-content: updated-diagnostic-content, 
        taxonomy-markers: updated-taxonomy-markers 
      })
    )
    (ok true)
  )
)

;; Extends visibility permissions to designated entity
(define-public (extend-entry-visibility (entry-identifier uint) (target-entity principal))
  (let
    (
      (entry-payload (unwrap! (map-get? patient-vault-entries { entry-identifier: entry-identifier }) STATUS_ENTITY_ABSENT))
    )
    (asserts! (is-eq (get credential-holder entry-payload) tx-sender) STATUS_PERMISSION_VIOLATION)

    (ok true)
  )
)

;; Aggregates credential authority across multiple entries
(define-public (aggregate-credential-authority 
  (credential-holder principal) 
  (entry-identifiers (list 10 uint))
  (threshold-minimum uint)
)
  (let
    (
      (authority-tally (fold tally-credential-entries entry-identifiers u0))
      (inspection-scope (len entry-identifiers))
    )
    (asserts! (> (len entry-identifiers) u0) STATUS_PAYLOAD_CONSTRAINT_BREACH)
    (asserts! (<= (len entry-identifiers) u10) STATUS_PAYLOAD_CONSTRAINT_BREACH)
    (asserts! (> threshold-minimum u0) STATUS_VOLUME_PARAMETER_INVALID)
    (asserts! (<= threshold-minimum (len entry-identifiers)) STATUS_VOLUME_PARAMETER_INVALID)

    (asserts! (or
      (is-eq tx-sender credential-holder)
      (is-eq tx-sender ROOT_AUTHORITY)
    ) STATUS_PERMISSION_VIOLATION)

    (asserts! (>= authority-tally threshold-minimum) STATUS_CREDENTIAL_MISMATCH)

    (ok {
      physician: credential-holder,
      authorized-records: authority-tally,
      total-records-checked: inspection-scope,
      authority-percentage: (/ (* authority-tally u100) inspection-scope),
      validation-block: block-height
    })
  )
)

;; Validates entry authenticity and ownership parameters
(define-public (validate-entry-authenticity (entry-identifier uint) (projected-volume uint) (projected-credential-holder principal))
  (let
    (
      (entry-payload (unwrap! (map-get? patient-vault-entries { entry-identifier: entry-identifier }) STATUS_ENTITY_ABSENT))
      (observed-volume (get volume-metric entry-payload))
      (observed-credential-holder (get credential-holder entry-payload))
      (genesis-timestamp (get timestamp-reference entry-payload))
    )
    (asserts! (entry-presence-confirmed? entry-identifier) STATUS_ENTITY_ABSENT)
    (asserts! (> projected-volume u0) STATUS_VOLUME_PARAMETER_INVALID)
    (asserts! (< projected-volume u1000000000) STATUS_VOLUME_PARAMETER_INVALID)

    (asserts! (is-eq observed-volume projected-volume) STATUS_VOLUME_PARAMETER_INVALID)
    (asserts! (is-eq observed-credential-holder projected-credential-holder) STATUS_CREDENTIAL_MISMATCH)
    (asserts! (>= genesis-timestamp u1) STATUS_PAYLOAD_CONSTRAINT_BREACH)

    (asserts! (or 
      (is-eq tx-sender observed-credential-holder)
      (is-some (map-get? visibility-authorization-matrix { entry-identifier: entry-identifier, requesting-entity: tx-sender }))
    ) STATUS_PERMISSION_VIOLATION)

    (ok {
      verified: true,
      magnitude: observed-volume,
      physician: observed-credential-holder,
      creation-block: genesis-timestamp
    })
  )
)

;; Auxiliary tallying function for authority aggregation
(define-private (tally-credential-entries (entry-identifier uint) (running-tally uint))
  (match (map-get? patient-vault-entries { entry-identifier: entry-identifier })
    entry-payload
      (if (is-eq (get credential-holder entry-payload) tx-sender)
        (+ running-tally u1)
        running-tally
      )
    running-tally
  )
)

;; Reassigns credential ownership to alternate holder
(define-public (reassign-credential-ownership (entry-identifier uint) (successor-credential-holder principal))
  (let
    (
      (existing-entry (unwrap! (map-get? patient-vault-entries { entry-identifier: entry-identifier }) STATUS_ENTITY_ABSENT))
    )
    (asserts! (entry-presence-confirmed? entry-identifier) STATUS_ENTITY_ABSENT)
    (asserts! (is-eq (get credential-holder existing-entry) tx-sender) STATUS_PERMISSION_VIOLATION)

    (map-set patient-vault-entries
      { entry-identifier: entry-identifier }
      (merge existing-entry { credential-holder: successor-credential-holder })
    )
    (ok true)
  )
)

;; Retrieves taxonomy markers from specified entry
(define-public (retrieve-taxonomy-markers (entry-identifier uint))
  (let
    (
      (entry-payload (unwrap! (map-get? patient-vault-entries { entry-identifier: entry-identifier }) STATUS_ENTITY_ABSENT))
    )
    (ok (get taxonomy-markers entry-payload))
  )
)

;; Returns credential holder for specified entry
(define-public (retrieve-credential-holder (entry-identifier uint))
  (let
    (
      (entry-payload (unwrap! (map-get? patient-vault-entries { entry-identifier: entry-identifier }) STATUS_ENTITY_ABSENT))
    )
    (ok (get credential-holder entry-payload))
  )
)

;; Returns timestamp reference for entry genesis
(define-public (retrieve-genesis-timestamp (entry-identifier uint))
  (let
    (
      (entry-payload (unwrap! (map-get? patient-vault-entries { entry-identifier: entry-identifier }) STATUS_ENTITY_ABSENT))
    )
    (ok (get timestamp-reference entry-payload))
  )
)

;; Returns aggregate entry count across vault
(define-public (retrieve-aggregate-entry-count)
  (ok (var-get sequential-identifier-tracker))
)

;; Returns volume metric for specified entry
(define-public (retrieve-volume-metric (entry-identifier uint))
  (let
    (
      (entry-payload (unwrap! (map-get? patient-vault-entries { entry-identifier: entry-identifier }) STATUS_ENTITY_ABSENT))
    )
    (ok (get volume-metric entry-payload))
  )
)

