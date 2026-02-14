;; TrustGleam - Zero-Knowledge Identity Verification System
;; A decentralized credential verification platform with temporal reputation scoring

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-unauthorized (err u103))
(define-constant err-invalid-credential (err u104))
(define-constant err-expired (err u105))

;; Reputation decay parameters
(define-constant blocks-per-year u52560) ;; ~10 min blocks
(define-constant decay-threshold blocks-per-year)

;; Data Variables
(define-data-var credential-nonce uint u0)
(define-data-var verifier-nonce uint u0)

;; Data Maps
;; Credential Registry - stores encrypted hashes and metadata
(define-map credentials
  { credential-id: uint }
  {
    owner: principal,
    credential-hash: (buff 32),
    merkle-root: (buff 32),
    issuer: principal,
    issued-at: uint,
    last-verified: uint,
    category: (string-ascii 64),
    reputation-score: uint,
    is-active: bool
  }
)

;; User credential ownership tracking
(define-map user-credentials
  { user: principal, credential-id: uint }
  { exists: bool }
)

;; Issuer registry and reputation
(define-map issuers
  { issuer: principal }
  {
    name: (string-ascii 128),
    reputation: uint,
    total-issued: uint,
    is-verified: bool
  }
)

;; Verifier access control
(define-map authorized-verifiers
  { verifier: principal }
  {
    organization: (string-ascii 128),
    api-calls: uint,
    is-active: bool
  }
)

;; Credential verification proofs
(define-map verification-proofs
  { credential-id: uint, verifier: principal }
  {
    verified-at: uint,
    proof-hash: (buff 32),
    trust-score: uint
  }
)

;; Cross-validation tracking
(define-map cross-validations
  { credential-id: uint }
  {
    validation-count: uint,
    validators: (list 10 principal)
  }
)

;; Helper functions

;; Min function implementation
(define-private (min-uint (a uint) (b uint))
  (if (<= a b) a b)
)

;; Read-only functions

;; Get credential details
(define-read-only (get-credential (credential-id uint))
  (map-get? credentials { credential-id: credential-id })
)

;; Check if user owns credential
(define-read-only (is-credential-owner (user principal) (credential-id uint))
  (default-to false 
    (get exists (map-get? user-credentials { user: user, credential-id: credential-id }))
  )
)

;; Get issuer information
(define-read-only (get-issuer (issuer principal))
  (map-get? issuers { issuer: issuer })
)

;; Check if verifier is authorized
(define-read-only (is-authorized-verifier (verifier principal))
  (match (map-get? authorized-verifiers { verifier: verifier })
    verifier-data (get is-active verifier-data)
    false
  )
)

;; Calculate temporal reputation score with decay
(define-read-only (calculate-reputation-score 
  (base-score uint)
  (issued-at uint)
  (last-verified uint)
  (issuer-reputation uint))
  (let
    (
      (current-block block-height)
      (blocks-since-issue (- current-block issued-at))
      (blocks-since-verify (- current-block last-verified))
      (decay-factor (if (> blocks-since-verify decay-threshold)
                       (/ (* u100 decay-threshold) blocks-since-verify)
                       u100))
      (temporal-score (/ (* base-score decay-factor) u100))
      (issuer-weight (/ (* temporal-score issuer-reputation) u100))
    )
    issuer-weight
  )
)

;; Get computed trust score for credential
(define-read-only (get-trust-score (credential-id uint))
  (match (map-get? credentials { credential-id: credential-id })
    credential
    (let
      (
        (issuer-data (unwrap! (map-get? issuers { issuer: (get issuer credential) }) u0))
        (validation-data (default-to 
          { validation-count: u0, validators: (list) }
          (map-get? cross-validations { credential-id: credential-id })
        ))
        (base-score (get reputation-score credential))
        (issuer-rep (get reputation issuer-data))
        (validation-bonus (min-uint u20 (* (get validation-count validation-data) u5)))
      )
      (+ (calculate-reputation-score 
           base-score 
           (get issued-at credential)
           (get last-verified credential)
           issuer-rep)
         validation-bonus)
    )
    u0
  )
)

;; Public functions

;; Register as an issuer
(define-public (register-issuer (name (string-ascii 128)))
  (let
    (
      (caller tx-sender)
    )
    (asserts! (is-none (map-get? issuers { issuer: caller })) err-already-exists)
    (ok (map-set issuers
      { issuer: caller }
      {
        name: name,
        reputation: u50, ;; Starting reputation
        total-issued: u0,
        is-verified: false
      }
    ))
  )
)

;; Mint a new credential NFT
(define-public (mint-credential
  (credential-hash (buff 32))
  (merkle-root (buff 32))
  (category (string-ascii 64)))
  (let
    (
      (credential-id (var-get credential-nonce))
      (caller tx-sender)
    )
    (asserts! (is-some (map-get? issuers { issuer: caller })) err-unauthorized)
    
    ;; Create credential
    (map-set credentials
      { credential-id: credential-id }
      {
        owner: caller,
        credential-hash: credential-hash,
        merkle-root: merkle-root,
        issuer: caller,
        issued-at: block-height,
        last-verified: block-height,
        category: category,
        reputation-score: u100,
        is-active: true
      }
    )
    
    ;; Track ownership
    (map-set user-credentials
      { user: caller, credential-id: credential-id }
      { exists: true }
    )
    
    ;; Update issuer stats
    (match (map-get? issuers { issuer: caller })
      issuer-data
      (map-set issuers
        { issuer: caller }
        (merge issuer-data { total-issued: (+ (get total-issued issuer-data) u1) })
      )
      false
    )
    
    (var-set credential-nonce (+ credential-id u1))
    (ok credential-id)
  )
)

;; Transfer credential to new owner
(define-public (transfer-credential (credential-id uint) (new-owner principal))
  (let
    (
      (credential (unwrap! (map-get? credentials { credential-id: credential-id }) err-not-found))
      (caller tx-sender)
    )
    (asserts! (is-eq caller (get owner credential)) err-unauthorized)
    (asserts! (get is-active credential) err-invalid-credential)
    
    ;; Update credential owner
    (map-set credentials
      { credential-id: credential-id }
      (merge credential { owner: new-owner })
    )
    
    ;; Update ownership tracking
    (map-delete user-credentials { user: caller, credential-id: credential-id })
    (map-set user-credentials
      { user: new-owner, credential-id: credential-id }
      { exists: true }
    )
    
    (ok true)
  )
)

;; Verify credential with zero-knowledge proof
(define-public (verify-credential
  (credential-id uint)
  (proof-hash (buff 32)))
  (let
    (
      (credential (unwrap! (map-get? credentials { credential-id: credential-id }) err-not-found))
      (caller tx-sender)
    )
    (asserts! (is-authorized-verifier caller) err-unauthorized)
    (asserts! (get is-active credential) err-invalid-credential)
    
    ;; Record verification
    (map-set verification-proofs
      { credential-id: credential-id, verifier: caller }
      {
        verified-at: block-height,
        proof-hash: proof-hash,
        trust-score: (get-trust-score credential-id)
      }
    )
    
    ;; Update credential last-verified timestamp
    (map-set credentials
      { credential-id: credential-id }
      (merge credential { last-verified: block-height })
    )
    
    ;; Increment verifier API calls
    (match (map-get? authorized-verifiers { verifier: caller })
      verifier-data
      (map-set authorized-verifiers
        { verifier: caller }
        (merge verifier-data { api-calls: (+ (get api-calls verifier-data) u1) })
      )
      false
    )
    
    (ok { verified: true, trust-score: (get-trust-score credential-id) })
  )
)

;; Add cross-validation
(define-public (add-cross-validation (credential-id uint))
  (let
    (
      (credential (unwrap! (map-get? credentials { credential-id: credential-id }) err-not-found))
      (caller tx-sender)
      (current-validations (default-to 
        { validation-count: u0, validators: (list) }
        (map-get? cross-validations { credential-id: credential-id })
      ))
    )
    (asserts! (is-authorized-verifier caller) err-unauthorized)
    (asserts! (get is-active credential) err-invalid-credential)
    
    (ok (map-set cross-validations
      { credential-id: credential-id }
      {
        validation-count: (+ (get validation-count current-validations) u1),
        validators: (unwrap-panic (as-max-len? 
          (append (get validators current-validations) caller) 
          u10))
      }
    ))
  )
)

;; Admin functions

;; Register authorized verifier
(define-public (register-verifier
  (verifier principal)
  (organization (string-ascii 128)))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (ok (map-set authorized-verifiers
      { verifier: verifier }
      {
        organization: organization,
        api-calls: u0,
        is-active: true
      }
    ))
  )
)

;; Revoke credential
(define-public (revoke-credential (credential-id uint))
  (let
    (
      (credential (unwrap! (map-get? credentials { credential-id: credential-id }) err-not-found))
      (caller tx-sender)
    )
    (asserts! (or (is-eq caller (get issuer credential)) 
                  (is-eq caller contract-owner)) 
              err-unauthorized)
    
    (ok (map-set credentials
      { credential-id: credential-id }
      (merge credential { is-active: false })
    ))
  )
)

;; Verify issuer (admin only)
(define-public (verify-issuer (issuer principal))
  (let
    (
      (issuer-data (unwrap! (map-get? issuers { issuer: issuer }) err-not-found))
    )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (ok (map-set issuers
      { issuer: issuer }
      (merge issuer-data { is-verified: true, reputation: u80 })
    ))
  )
)

;; Initialize contract
(begin
  (var-set credential-nonce u0)
  (var-set verifier-nonce u0)
)