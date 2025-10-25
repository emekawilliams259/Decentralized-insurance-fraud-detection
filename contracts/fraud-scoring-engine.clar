;; Fraud Scoring Engine Smart Contract
;; Analyzes claim patterns, detects anomalies, flags suspicious claims,
;; coordinates investigation, and triggers claim denial or investigation

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-unauthorized (err u103))
(define-constant err-invalid-score (err u104))
(define-constant err-claim-processed (err u105))
(define-constant err-investigation-active (err u106))

;; Fraud score thresholds
(define-constant fraud-threshold-high u80)
(define-constant fraud-threshold-medium u50)

;; Data Variables
(define-data-var insurer-count uint u0)
(define-data-var claim-count uint u0)
(define-data-var investigation-count uint u0)
(define-data-var fraud-pattern-count uint u0)
(define-data-var total-fraud-detected uint u0)
(define-data-var total-fraud-prevented uint u0)

;; Data Maps
(define-map insurers
  principal
  {
    name: (string-ascii 100),
    registered-at: uint,
    claims-submitted: uint,
    fraud-detected: uint,
    total-payouts: uint,
    fraud-prevented-amount: uint,
    active: bool
  }
)

(define-map claims
  uint
  {
    insurer: principal,
    claimant-id: (string-ascii 50),
    claim-type: (string-ascii 50),
    claim-amount: uint,
    submitted-at: uint,
    fraud-score: uint,
    status: (string-ascii 20),
    flagged: bool,
    investigation-id: (optional uint)
  }
)

(define-map claim-details
  uint
  {
    incident-date: uint,
    location: (string-ascii 100),
    description: (string-ascii 200),
    supporting-docs: (string-ascii 100)
  }
)

(define-map fraud-patterns
  uint
  {
    pattern-type: (string-ascii 50),
    description: (string-ascii 200),
    risk-weight: uint,
    detection-count: uint,
    added-by: principal,
    added-at: uint
  }
)

(define-map investigations
  uint
  {
    claim-id: uint,
    insurer: principal,
    investigator: principal,
    started-at: uint,
    status: (string-ascii 20),
    findings: (optional (string-ascii 200)),
    fraud-confirmed: bool,
    completed-at: uint
  }
)

(define-map claimant-history
  (string-ascii 50)
  {
    total-claims: uint,
    approved-claims: uint,
    denied-claims: uint,
    total-claimed-amount: uint,
    fraud-flags: uint,
    risk-score: uint
  }
)

(define-map claim-pattern-matches
  { claim-id: uint, pattern-id: uint }
  {
    match-score: uint,
    matched-at: uint
  }
)

(define-map insurer-collaboration
  { insurer-a: principal, insurer-b: principal }
  {
    data-shared: bool,
    investigations-collaborated: uint
  }
)

;; Read-only functions
(define-read-only (get-insurer (insurer-addr principal))
  (map-get? insurers insurer-addr)
)

(define-read-only (get-claim (claim-id uint))
  (map-get? claims claim-id)
)

(define-read-only (get-claim-details (claim-id uint))
  (map-get? claim-details claim-id)
)

(define-read-only (get-fraud-pattern (pattern-id uint))
  (map-get? fraud-patterns pattern-id)
)

(define-read-only (get-investigation (investigation-id uint))
  (map-get? investigations investigation-id)
)

(define-read-only (get-claimant-history (claimant-id (string-ascii 50)))
  (map-get? claimant-history claimant-id)
)

(define-read-only (get-pattern-match (claim-id uint) (pattern-id uint))
  (map-get? claim-pattern-matches { claim-id: claim-id, pattern-id: pattern-id })
)

(define-read-only (get-statistics)
  (ok {
    insurers: (var-get insurer-count),
    claims: (var-get claim-count),
    investigations: (var-get investigation-count),
    fraud-detected: (var-get total-fraud-detected),
    fraud-prevented: (var-get total-fraud-prevented)
  })
)

;; Public functions
(define-public (register-insurer (name (string-ascii 100)))
  (let
    (
      (insurer-addr tx-sender)
    )
    (asserts! (is-none (map-get? insurers insurer-addr)) err-already-exists)
    (map-set insurers insurer-addr
      {
        name: name,
        registered-at: block-height,
        claims-submitted: u0,
        fraud-detected: u0,
        total-payouts: u0,
        fraud-prevented-amount: u0,
        active: true
      }
    )
    (var-set insurer-count (+ (var-get insurer-count) u1))
    (ok true)
  )
)

(define-public (submit-claim
  (claimant-id (string-ascii 50))
  (claim-type (string-ascii 50))
  (claim-amount uint)
  (incident-date uint)
  (location (string-ascii 100))
  (description (string-ascii 200))
  )
  (let
    (
      (insurer-addr tx-sender)
      (insurer-data (unwrap! (map-get? insurers insurer-addr) err-unauthorized))
      (claim-id (+ (var-get claim-count) u1))
      (history (default-to 
        { total-claims: u0, approved-claims: u0, denied-claims: u0, 
          total-claimed-amount: u0, fraud-flags: u0, risk-score: u0 }
        (map-get? claimant-history claimant-id)
      ))
    )
    (asserts! (get active insurer-data) err-unauthorized)
    
    (map-set claims claim-id
      {
        insurer: insurer-addr,
        claimant-id: claimant-id,
        claim-type: claim-type,
        claim-amount: claim-amount,
        submitted-at: block-height,
        fraud-score: u0,
        status: "pending",
        flagged: false,
        investigation-id: none
      }
    )
    
    (map-set claim-details claim-id
      {
        incident-date: incident-date,
        location: location,
        description: description,
        supporting-docs: ""
      }
    )
    
    (map-set claimant-history claimant-id
      (merge history
        {
          total-claims: (+ (get total-claims history) u1),
          total-claimed-amount: (+ (get total-claimed-amount history) claim-amount)
        }
      )
    )
    
    (map-set insurers insurer-addr
      (merge insurer-data
        { claims-submitted: (+ (get claims-submitted insurer-data) u1) }
      )
    )
    
    (var-set claim-count claim-id)
    (ok claim-id)
  )
)

(define-public (calculate-fraud-score (claim-id uint))
  (let
    (
      (claim-data (unwrap! (map-get? claims claim-id) err-not-found))
      (history (default-to
        { total-claims: u0, approved-claims: u0, denied-claims: u0,
          total-claimed-amount: u0, fraud-flags: u0, risk-score: u0 }
        (map-get? claimant-history (get claimant-id claim-data))
      ))
      (base-score (get risk-score history))
      (amount-factor (if (> (get claim-amount claim-data) u100000) u20 u0))
      (history-factor (if (> (get fraud-flags history) u0) u30 u0))
      (calculated-score (+ base-score (+ amount-factor history-factor)))
    )
    (asserts! (is-eq (get insurer claim-data) tx-sender) err-unauthorized)
    (asserts! (is-eq (get status claim-data) "pending") err-claim-processed)
    
    (map-set claims claim-id
      (merge claim-data { fraud-score: calculated-score })
    )
    (ok calculated-score)
  )
)

(define-public (flag-suspicious-claim (claim-id uint))
  (let
    (
      (claim-data (unwrap! (map-get? claims claim-id) err-not-found))
      (history (unwrap! (map-get? claimant-history (get claimant-id claim-data)) err-not-found))
    )
    (asserts! (is-eq (get insurer claim-data) tx-sender) err-unauthorized)
    (asserts! (>= (get fraud-score claim-data) fraud-threshold-medium) err-invalid-score)
    
    (map-set claims claim-id
      (merge claim-data
        {
          flagged: true,
          status: "flagged"
        }
      )
    )
    
    (map-set claimant-history (get claimant-id claim-data)
      (merge history
        { fraud-flags: (+ (get fraud-flags history) u1) }
      )
    )
    
    (ok true)
  )
)

(define-public (initiate-investigation (claim-id uint) (investigator principal))
  (let
    (
      (claim-data (unwrap! (map-get? claims claim-id) err-not-found))
      (investigation-id (+ (var-get investigation-count) u1))
    )
    (asserts! (is-eq (get insurer claim-data) tx-sender) err-unauthorized)
    (asserts! (get flagged claim-data) err-unauthorized)
    (asserts! (is-none (get investigation-id claim-data)) err-investigation-active)
    
    (map-set investigations investigation-id
      {
        claim-id: claim-id,
        insurer: tx-sender,
        investigator: investigator,
        started-at: block-height,
        status: "active",
        findings: none,
        fraud-confirmed: false,
        completed-at: u0
      }
    )
    
    (map-set claims claim-id
      (merge claim-data
        {
          status: "investigating",
          investigation-id: (some investigation-id)
        }
      )
    )
    
    (var-set investigation-count investigation-id)
    (ok investigation-id)
  )
)

(define-public (record-investigation-findings
  (investigation-id uint)
  (findings (string-ascii 200))
  (fraud-confirmed bool)
  )
  (let
    (
      (investigation-data (unwrap! (map-get? investigations investigation-id) err-not-found))
      (claim-data (unwrap! (map-get? claims (get claim-id investigation-data)) err-not-found))
    )
    (asserts! (is-eq (get investigator investigation-data) tx-sender) err-unauthorized)
    (asserts! (is-eq (get status investigation-data) "active") err-claim-processed)
    
    (map-set investigations investigation-id
      (merge investigation-data
        {
          status: "completed",
          findings: (some findings),
          fraud-confirmed: fraud-confirmed,
          completed-at: block-height
        }
      )
    )
    
    (if fraud-confirmed
      (begin
        (var-set total-fraud-detected (+ (var-get total-fraud-detected) u1))
        (var-set total-fraud-prevented (+ (var-get total-fraud-prevented) (get claim-amount claim-data)))
        true
      )
      false
    )
    (ok true)
  )
)

(define-public (approve-claim (claim-id uint))
  (let
    (
      (claim-data (unwrap! (map-get? claims claim-id) err-not-found))
      (insurer-data (unwrap! (map-get? insurers (get insurer claim-data)) err-not-found))
      (history (unwrap! (map-get? claimant-history (get claimant-id claim-data)) err-not-found))
    )
    (asserts! (is-eq (get insurer claim-data) tx-sender) err-unauthorized)
    (asserts! (not (get flagged claim-data)) err-unauthorized)
    (asserts! (< (get fraud-score claim-data) fraud-threshold-medium) err-invalid-score)
    
    (map-set claims claim-id
      (merge claim-data { status: "approved" })
    )
    
    (map-set claimant-history (get claimant-id claim-data)
      (merge history
        { approved-claims: (+ (get approved-claims history) u1) }
      )
    )
    
    (map-set insurers (get insurer claim-data)
      (merge insurer-data
        { total-payouts: (+ (get total-payouts insurer-data) (get claim-amount claim-data)) }
      )
    )
    
    (ok true)
  )
)

(define-public (deny-claim (claim-id uint) (reason (string-ascii 200)))
  (let
    (
      (claim-data (unwrap! (map-get? claims claim-id) err-not-found))
      (insurer-data (unwrap! (map-get? insurers (get insurer claim-data)) err-not-found))
      (history (unwrap! (map-get? claimant-history (get claimant-id claim-data)) err-not-found))
    )
    (asserts! (is-eq (get insurer claim-data) tx-sender) err-unauthorized)
    
    (map-set claims claim-id
      (merge claim-data { status: "denied" })
    )
    
    (map-set claimant-history (get claimant-id claim-data)
      (merge history
        { denied-claims: (+ (get denied-claims history) u1) }
      )
    )
    
    (if (get flagged claim-data)
      (map-set insurers (get insurer claim-data)
        (merge insurer-data
          {
            fraud-detected: (+ (get fraud-detected insurer-data) u1),
            fraud-prevented-amount: (+ (get fraud-prevented-amount insurer-data) (get claim-amount claim-data))
          }
        )
      )
      true
    )
    
    (ok true)
  )
)

(define-public (add-fraud-pattern
  (pattern-type (string-ascii 50))
  (description (string-ascii 200))
  (risk-weight uint)
  )
  (let
    (
      (pattern-id (+ (var-get fraud-pattern-count) u1))
    )
    (asserts! (is-eq contract-owner tx-sender) err-owner-only)
    (asserts! (<= risk-weight u100) err-invalid-score)
    
    (map-set fraud-patterns pattern-id
      {
        pattern-type: pattern-type,
        description: description,
        risk-weight: risk-weight,
        detection-count: u0,
        added-by: tx-sender,
        added-at: block-height
      }
    )
    
    (var-set fraud-pattern-count pattern-id)
    (ok pattern-id)
  )
)

(define-public (update-claimant-risk (claimant-id (string-ascii 50)) (new-risk-score uint))
  (let
    (
      (history (unwrap! (map-get? claimant-history claimant-id) err-not-found))
    )
    (asserts! (is-eq contract-owner tx-sender) err-owner-only)
    (asserts! (<= new-risk-score u100) err-invalid-score)
    
    (map-set claimant-history claimant-id
      (merge history { risk-score: new-risk-score })
    )
    (ok true)
  )
)


;; title: fraud-scoring-engine
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

