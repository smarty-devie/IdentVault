;; title: IdentVault
;; version: 1.0.0
;; summary: Digital identity protocol for decentralized verification systems
;; description: A privacy-preserving identity vault enabling credential management,
;;              verification services, and trust scoring on the Stacks blockchain.

;; ============================================
;; TRAITS
;; ============================================

;; ============================================
;; CONSTANTS
;; ============================================

;; Contract owner
(define-constant CONTRACT-OWNER tx-sender)

;; Error codes
(define-constant ERR-NOT-AUTHORIZED (err u100))
(define-constant ERR-IDENTITY-EXISTS (err u101))
(define-constant ERR-IDENTITY-NOT-FOUND (err u102))
(define-constant ERR-CREDENTIAL-EXISTS (err u103))
(define-constant ERR-CREDENTIAL-NOT-FOUND (err u104))
(define-constant ERR-ISSUER-NOT-REGISTERED (err u105))
(define-constant ERR-CREDENTIAL-EXPIRED (err u106))
(define-constant ERR-CREDENTIAL-REVOKED (err u107))
(define-constant ERR-INVALID-PARAMS (err u108))
(define-constant ERR-SELF-VERIFICATION (err u109))
(define-constant ERR-ALREADY-VERIFIED (err u110))
(define-constant ERR-NOT-ISSUER (err u111))

;; Credential status
(define-constant STATUS-ACTIVE u1)
(define-constant STATUS-REVOKED u2)
(define-constant STATUS-EXPIRED u3)

;; Credential types
(define-constant CRED-TYPE-KYC u1)
(define-constant CRED-TYPE-PROOF-OF-HUMANITY u2)
(define-constant CRED-TYPE-PROFESSIONAL u3)
(define-constant CRED-TYPE-EDUCATION u4)
(define-constant CRED-TYPE-MEMBERSHIP u5)

;; Trust score limits
(define-constant MAX-TRUST-SCORE u1000)
(define-constant MIN-TRUST-SCORE u0)
(define-constant BASE-TRUST-SCORE u100)

;; ============================================
;; DATA VARIABLES
;; ============================================

;; Total identities registered
(define-data-var total-identities uint u0)

;; Total credentials issued
(define-data-var total-credentials uint u0)

;; Total registered issuers
(define-data-var total-issuers uint u0)

;; Protocol fee (in microstx)
(define-data-var protocol-fee uint u1000000)

;; Protocol paused state
(define-data-var protocol-paused bool false)

;; ============================================
;; DATA MAPS
;; ============================================

;; Identity registry - maps user principal to identity data
(define-map identities
    principal
    {
        did: (string-ascii 64),           ;; Decentralized Identifier
        created-at: uint,                  ;; Block height when created
        updated-at: uint,                  ;; Last update block height
        trust-score: uint,                 ;; Reputation score (0-1000)
        credential-count: uint,            ;; Number of credentials held
        verified-count: uint,              ;; Number of verifications received
        is-active: bool,                   ;; Identity active status
        metadata-hash: (buff 32)           ;; IPFS/Arweave hash for extended data
    }
)

;; Registered credential issuers
(define-map issuers
    principal
    {
        name: (string-ascii 64),
        issuer-type: uint,
        issued-count: uint,
        registered-at: uint,
        is-verified: bool,
        trust-level: uint                  ;; 1-5 trust level
    }
)

;; Credentials issued to identities
(define-map credentials
    { holder: principal, credential-id: uint }
    {
        issuer: principal,
        credential-type: uint,
        issued-at: uint,
        expires-at: uint,
        status: uint,
        data-hash: (buff 32),              ;; Hash of credential data
        verification-count: uint
    }
)

;; User credential counter (to generate credential IDs)
(define-map user-credential-counter
    principal
    uint
)

;; Verification records - who verified whom for what credential
(define-map verifications
    { verifier: principal, holder: principal, credential-id: uint }
    {
        verified-at: uint,
        verification-hash: (buff 32)
    }
)

;; Access control - who can view identity details
(define-map access-grants
    { owner: principal, grantee: principal }
    {
        granted-at: uint,
        expires-at: uint,
        access-level: uint                 ;; 1=basic, 2=full
    }
)

;; ============================================
;; PRIVATE FUNCTIONS
;; ============================================

;; Check if caller is contract owner
(define-private (is-contract-owner)
    (is-eq tx-sender CONTRACT-OWNER)
)

;; Check if identity exists
(define-private (identity-exists (user principal))
    (is-some (map-get? identities user))
)

;; Check if issuer is registered
(define-private (is-registered-issuer (issuer principal))
    (is-some (map-get? issuers issuer))
)

;; Calculate new trust score with bounds
(define-private (calculate-trust-score (current-score uint) (adjustment int))
    (let (
        (new-score (if (< adjustment 0)
            (if (>= current-score (to-uint (* -1 adjustment)))
                (- current-score (to-uint (* -1 adjustment)))
                MIN-TRUST-SCORE
            )
            (+ current-score (to-uint adjustment))
        ))
    )
        (if (> new-score MAX-TRUST-SCORE)
            MAX-TRUST-SCORE
            new-score
        )
    )
)

;; Get next credential ID for user
(define-private (get-next-credential-id (user principal))
    (let ((current-id (default-to u0 (map-get? user-credential-counter user))))
        (+ current-id u1)
    )
)

;; ============================================
;; PUBLIC FUNCTIONS
;; ============================================

;; Register a new identity
(define-public (register-identity (did (string-ascii 64)) (metadata-hash (buff 32)))
    (let (
        (caller tx-sender)
    )
        ;; Check protocol not paused
        (asserts! (not (var-get protocol-paused)) ERR-NOT-AUTHORIZED)
        ;; Check identity doesn't already exist
        (asserts! (not (identity-exists caller)) ERR-IDENTITY-EXISTS)
        ;; Check DID is not empty
        (asserts! (> (len did) u0) ERR-INVALID-PARAMS)

        ;; Create identity
        (map-set identities caller {
            did: did,
            created-at: stacks-block-height,
            updated-at: stacks-block-height,
            trust-score: BASE-TRUST-SCORE,
            credential-count: u0,
            verified-count: u0,
            is-active: true,
            metadata-hash: metadata-hash
        })

        ;; Update counter
        (var-set total-identities (+ (var-get total-identities) u1))

        (ok true)
    )
)

;; Register as a credential issuer
(define-public (register-issuer (name (string-ascii 64)) (issuer-type uint))
    (let (
        (caller tx-sender)
    )
        ;; Check protocol not paused
        (asserts! (not (var-get protocol-paused)) ERR-NOT-AUTHORIZED)
        ;; Check not already registered
        (asserts! (not (is-registered-issuer caller)) ERR-IDENTITY-EXISTS)
        ;; Validate issuer type
        (asserts! (and (>= issuer-type u1) (<= issuer-type u5)) ERR-INVALID-PARAMS)

        ;; Register issuer
        (map-set issuers caller {
            name: name,
            issuer-type: issuer-type,
            issued-count: u0,
            registered-at: stacks-block-height,
            is-verified: false,
            trust-level: u1
        })

        (var-set total-issuers (+ (var-get total-issuers) u1))

        (ok true)
    )
)

;; Issue a credential to a user
(define-public (issue-credential
    (holder principal)
    (credential-type uint)
    (expires-at uint)
    (data-hash (buff 32))
)
    (let (
        (caller tx-sender)
        (issuer-data (unwrap! (map-get? issuers caller) ERR-ISSUER-NOT-REGISTERED))
        (credential-id (get-next-credential-id holder))
    )
        ;; Check protocol not paused
        (asserts! (not (var-get protocol-paused)) ERR-NOT-AUTHORIZED)
        ;; Check holder has identity
        (asserts! (identity-exists holder) ERR-IDENTITY-NOT-FOUND)
        ;; Validate credential type
        (asserts! (and (>= credential-type u1) (<= credential-type u5)) ERR-INVALID-PARAMS)
        ;; Check expiry is in future
        (asserts! (> expires-at stacks-block-height) ERR-INVALID-PARAMS)

        ;; Create credential
        (map-set credentials { holder: holder, credential-id: credential-id } {
            issuer: caller,
            credential-type: credential-type,
            issued-at: stacks-block-height,
            expires-at: expires-at,
            status: STATUS-ACTIVE,
            data-hash: data-hash,
            verification-count: u0
        })

        ;; Update user credential counter
        (map-set user-credential-counter holder credential-id)

        ;; Update issuer stats
        (map-set issuers caller (merge issuer-data {
            issued-count: (+ (get issued-count issuer-data) u1)
        }))

        ;; Update holder identity
        (match (map-get? identities holder)
            identity-data
            (map-set identities holder (merge identity-data {
                credential-count: (+ (get credential-count identity-data) u1),
                updated-at: stacks-block-height
            }))
            true
        )

        ;; Update total credentials
        (var-set total-credentials (+ (var-get total-credentials) u1))

        (ok credential-id)
    )
)

;; Verify a credential (third-party verification)
(define-public (verify-credential (holder principal) (credential-id uint) (verification-hash (buff 32)))
    (let (
        (caller tx-sender)
        (credential-data (unwrap!
            (map-get? credentials { holder: holder, credential-id: credential-id })
            ERR-CREDENTIAL-NOT-FOUND
        ))
    )
        ;; Check protocol not paused
        (asserts! (not (var-get protocol-paused)) ERR-NOT-AUTHORIZED)
        ;; Cannot verify own credential
        (asserts! (not (is-eq caller holder)) ERR-SELF-VERIFICATION)
        ;; Check credential is active
        (asserts! (is-eq (get status credential-data) STATUS-ACTIVE) ERR-CREDENTIAL-REVOKED)
        ;; Check credential not expired
        (asserts! (> (get expires-at credential-data) stacks-block-height) ERR-CREDENTIAL-EXPIRED)
        ;; Check not already verified by this verifier
        (asserts! (is-none (map-get? verifications { verifier: caller, holder: holder, credential-id: credential-id })) ERR-ALREADY-VERIFIED)

        ;; Record verification
        (map-set verifications { verifier: caller, holder: holder, credential-id: credential-id } {
            verified-at: stacks-block-height,
            verification-hash: verification-hash
        })

        ;; Update credential verification count
        (map-set credentials { holder: holder, credential-id: credential-id }
            (merge credential-data {
                verification-count: (+ (get verification-count credential-data) u1)
            })
        )

        ;; Update holder trust score and verified count
        (match (map-get? identities holder)
            identity-data
            (map-set identities holder (merge identity-data {
                trust-score: (calculate-trust-score (get trust-score identity-data) 10),
                verified-count: (+ (get verified-count identity-data) u1),
                updated-at: stacks-block-height
            }))
            true
        )

        (ok true)
    )
)

;; Revoke a credential (only issuer can revoke)
(define-public (revoke-credential (holder principal) (credential-id uint))
    (let (
        (caller tx-sender)
        (credential-data (unwrap!
            (map-get? credentials { holder: holder, credential-id: credential-id })
            ERR-CREDENTIAL-NOT-FOUND
        ))
    )
        ;; Only issuer can revoke
        (asserts! (is-eq caller (get issuer credential-data)) ERR-NOT-ISSUER)
        ;; Check not already revoked
        (asserts! (not (is-eq (get status credential-data) STATUS-REVOKED)) ERR-CREDENTIAL-REVOKED)

        ;; Update credential status
        (map-set credentials { holder: holder, credential-id: credential-id }
            (merge credential-data {
                status: STATUS-REVOKED
            })
        )

        ;; Reduce holder trust score
        (match (map-get? identities holder)
            identity-data
            (map-set identities holder (merge identity-data {
                trust-score: (calculate-trust-score (get trust-score identity-data) -50),
                updated-at: stacks-block-height
            }))
            true
        )

        (ok true)
    )
)

;; Grant access to view identity
(define-public (grant-access (grantee principal) (expires-at uint) (access-level uint))
    (let (
        (caller tx-sender)
    )
        ;; Check caller has identity
        (asserts! (identity-exists caller) ERR-IDENTITY-NOT-FOUND)
        ;; Validate access level
        (asserts! (and (>= access-level u1) (<= access-level u2)) ERR-INVALID-PARAMS)
        ;; Check expiry is in future
        (asserts! (> expires-at stacks-block-height) ERR-INVALID-PARAMS)

        ;; Create access grant
        (map-set access-grants { owner: caller, grantee: grantee } {
            granted-at: stacks-block-height,
            expires-at: expires-at,
            access-level: access-level
        })

        (ok true)
    )
)

;; Revoke access
(define-public (revoke-access (grantee principal))
    (let (
        (caller tx-sender)
    )
        ;; Delete access grant
        (map-delete access-grants { owner: caller, grantee: grantee })
        (ok true)
    )
)

;; Update identity metadata
(define-public (update-identity-metadata (new-metadata-hash (buff 32)))
    (let (
        (caller tx-sender)
        (identity-data (unwrap! (map-get? identities caller) ERR-IDENTITY-NOT-FOUND))
    )
        ;; Check protocol not paused
        (asserts! (not (var-get protocol-paused)) ERR-NOT-AUTHORIZED)

        ;; Update metadata
        (map-set identities caller (merge identity-data {
            metadata-hash: new-metadata-hash,
            updated-at: stacks-block-height
        }))

        (ok true)
    )
)

;; Deactivate identity
(define-public (deactivate-identity)
    (let (
        (caller tx-sender)
        (identity-data (unwrap! (map-get? identities caller) ERR-IDENTITY-NOT-FOUND))
    )
        (map-set identities caller (merge identity-data {
            is-active: false,
            updated-at: stacks-block-height
        }))

        (ok true)
    )
)

;; Reactivate identity
(define-public (reactivate-identity)
    (let (
        (caller tx-sender)
        (identity-data (unwrap! (map-get? identities caller) ERR-IDENTITY-NOT-FOUND))
    )
        (map-set identities caller (merge identity-data {
            is-active: true,
            updated-at: stacks-block-height
        }))

        (ok true)
    )
)

;; ============================================
;; ADMIN FUNCTIONS
;; ============================================

;; Verify an issuer (admin only)
(define-public (verify-issuer (issuer principal) (trust-level uint))
    (let (
        (issuer-data (unwrap! (map-get? issuers issuer) ERR-ISSUER-NOT-REGISTERED))
    )
        ;; Only contract owner
        (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
        ;; Validate trust level
        (asserts! (and (>= trust-level u1) (<= trust-level u5)) ERR-INVALID-PARAMS)

        ;; Update issuer
        (map-set issuers issuer (merge issuer-data {
            is-verified: true,
            trust-level: trust-level
        }))

        (ok true)
    )
)

;; Pause protocol (admin only)
(define-public (pause-protocol)
    (begin
        (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
        (var-set protocol-paused true)
        (ok true)
    )
)

;; Unpause protocol (admin only)
(define-public (unpause-protocol)
    (begin
        (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
        (var-set protocol-paused false)
        (ok true)
    )
)

;; Update protocol fee (admin only)
(define-public (set-protocol-fee (new-fee uint))
    (begin
        (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
        (var-set protocol-fee new-fee)
        (ok true)
    )
)

;; ============================================
;; READ-ONLY FUNCTIONS
;; ============================================

;; Get identity by principal
(define-read-only (get-identity (user principal))
    (map-get? identities user)
)

;; Get issuer info
(define-read-only (get-issuer (issuer principal))
    (map-get? issuers issuer)
)

;; Get credential
(define-read-only (get-credential (holder principal) (credential-id uint))
    (map-get? credentials { holder: holder, credential-id: credential-id })
)

;; Check if credential is valid (active and not expired)
(define-read-only (is-credential-valid (holder principal) (credential-id uint))
    (match (map-get? credentials { holder: holder, credential-id: credential-id })
        credential-data
        (and
            (is-eq (get status credential-data) STATUS-ACTIVE)
            (> (get expires-at credential-data) stacks-block-height)
        )
        false
    )
)

;; Get verification record
(define-read-only (get-verification (verifier principal) (holder principal) (credential-id uint))
    (map-get? verifications { verifier: verifier, holder: holder, credential-id: credential-id })
)

;; Check access permission
(define-read-only (check-access (owner principal) (grantee principal))
    (match (map-get? access-grants { owner: owner, grantee: grantee })
        grant-data
        (and
            (> (get expires-at grant-data) stacks-block-height)
        )
        false
    )
)

;; Get access grant details
(define-read-only (get-access-grant (owner principal) (grantee principal))
    (map-get? access-grants { owner: owner, grantee: grantee })
)

;; Get user credential count
(define-read-only (get-user-credential-count (user principal))
    (default-to u0 (map-get? user-credential-counter user))
)

;; Get trust score
(define-read-only (get-trust-score (user principal))
    (match (map-get? identities user)
        identity-data (get trust-score identity-data)
        u0
    )
)

;; Get protocol stats
(define-read-only (get-protocol-stats)
    {
        total-identities: (var-get total-identities),
        total-credentials: (var-get total-credentials),
        total-issuers: (var-get total-issuers),
        protocol-fee: (var-get protocol-fee),
        is-paused: (var-get protocol-paused)
    }
)

;; Check if identity is active
(define-read-only (is-identity-active (user principal))
    (match (map-get? identities user)
        identity-data (get is-active identity-data)
        false
    )
)

;; Check if user has identity
(define-read-only (has-identity (user principal))
    (is-some (map-get? identities user))
)

;; Check if principal is verified issuer
(define-read-only (is-verified-issuer (issuer principal))
    (match (map-get? issuers issuer)
        issuer-data (get is-verified issuer-data)
        false
    )
)
